"""DistilBERT token classification for the existing private detector API."""
import json
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from time import perf_counter

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from context_rules import refine_context

PII_TYPES = {
    "PERSON": "PERSON_NAME",
    "ADDRESS": "HOME_ADDRESS",
    "PASSPORT": "PASSPORT",
    "DATE_OF_BIRTH": "DATE_OF_BIRTH",
    # ID_NUMBER is broad: record numbers may also be classified as NATIONAL_ID.
    "ID_NUMBER": "NATIONAL_ID",
    "SSN": "NATIONAL_ID",
}


@dataclass(slots=True)
class TokenPrediction:
    start: int
    end: int
    group: str | None
    begin: bool
    probability: float
    context_tokens: int
    word_id: int | None


def decode(text, predictions, threshold, selected):
    byte_offsets = [0]
    for character in text:
        byte_offsets.append(byte_offsets[-1] + len(character.encode("utf-8")))
    entities = []
    group = None
    start = 0
    end = 0
    probabilities = []

    def finish():
        if group is None:
            return
        confidence = sum(probabilities) / len(probabilities)
        if confidence >= threshold:
            entities.append({
                "type": group,
                "value": text[start:end],
                "start": start,
                "end": end,
                "confidence": confidence,
            })

    # Use the most confident WordPiece to label the entire word. This avoids
    # embedding a vault token inside a word that strict restore cannot match.
    words = []
    for part in sorted(predictions.values(), key=lambda p: (p.start, p.end)):
        if words and part.word_id is not None and part.word_id == words[-1].word_id:
            word = words[-1]
            word.end = part.end
            if part.probability > word.probability:
                word.group, word.begin, word.probability = part.group, part.begin, part.probability
        else:
            words.append(part)
    for token in words:
        if not (0 <= token.start < token.end <= len(text)) or token.start < end:
            raise ValueError("Invalid tokenizer offset")
        # I after O or another type starts a new span. Each B starts a new span.
        if token.begin or group != token.group:
            finish()
            group = token.group
            start = token.start
            probabilities = []
        if group is not None:
            probabilities.append(token.probability)
        end = token.end
    finish()
    entities = refine_context(text, entities, selected)
    for entity in entities:
        entity["start"] = byte_offsets[entity["start"]]
        entity["end"] = byte_offsets[entity["end"]]
    return entities


class DistilBertDetector:
    name = "distilbert-v5-int8"

    def __init__(self, model_path: str, threads: int, batch_size: int):
        checkpoint = Path(model_path)
        model = checkpoint / "model_quantized.onnx"
        window, overlap = 256, 64
        config = json.loads((checkpoint / "config.json").read_text())
        if window > config["max_position_embeddings"]:
            raise ValueError("Invalid window or stride")
        if min(threads, batch_size) < 1:
            raise ValueError("Positive threads and batch size required")
        self.labels = {int(key): label for key, label in config["id2label"].items()}
        self.tokenizer = Tokenizer.from_file(str(checkpoint / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=window, stride=overlap)
        self.tokenizer.no_padding()
        self.pad_id = self.tokenizer.token_to_id("[PAD]")
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self.session = ort.InferenceSession(str(model), options, providers=["CPUExecutionProvider"])
        self.lock = Lock()
        self.batch_size = batch_size

    def detect_batch(self, texts, types, threshold, timing, ensure_client_connected):
        queued = perf_counter()
        selected = set(types)
        with self.lock:
            timing.queue_wait_ms = round((perf_counter() - queued) * 1000, 2)
            ensure_client_connected()
            started = perf_counter()
            try:
                return self.infer(texts, selected, threshold, ensure_client_connected)
            finally:
                timing.inference_ms = round((perf_counter() - started) * 1000, 2)

    def infer(self, texts, selected, threshold, ensure_client_connected):
        predictions = [{} for _ in texts]
        windows = []
        for doc, text in enumerate(texts):
            ensure_client_connected()
            if text.strip():
                encoded = self.tokenizer.encode(text)
                windows.extend((doc, chunk) for chunk in [encoded, *encoded.overflowing])
        for i in range(0, len(windows), self.batch_size):
            ensure_client_connected()
            self.predict(windows[i:i + self.batch_size], predictions, selected)
        ensure_client_connected()
        return [
            decode(text, pred, threshold, selected)
            for text, pred in zip(texts, predictions, strict=True)
        ]

    def predict(self, windows, predictions, selected):
        width = max(len(chunk.ids) for _, chunk in windows)
        ids = np.full((len(windows), width), self.pad_id, dtype=np.int64)
        attention = np.zeros_like(ids)
        for index, (_, chunk) in enumerate(windows):
            ids[index, :len(chunk.ids)] = chunk.ids
            attention[index, :len(chunk.ids)] = 1
        logits = self.session.run(["logits"], {"input_ids": ids, "attention_mask": attention})[0]
        labels = logits.argmax(axis=-1)
        # Probability of argmax without materializing a full softmax array.
        probabilities = 1 / np.exp(logits - logits.max(axis=-1, keepdims=True)).sum(axis=-1)
        for index, (doc, chunk) in enumerate(windows):
            offsets = chunk.offsets
            word_ids = chunk.word_ids
            for position, (start, end) in enumerate(offsets):
                if start == end:  # Special [CLS], [SEP] tokens.
                    continue
                # Pick the most central occurrence from overlapping windows BEFORE BIO decoding.
                # An O prediction also competes; overlap is not an extra chance to emit a token.
                context_tokens = min(position - 1, len(offsets) - 2 - position)
                previous = predictions[doc].get((start, end))
                if previous is not None and previous.context_tokens >= context_tokens:
                    continue
                tag = self.labels[int(labels[index, position])]
                prefix, _, raw_type = tag.partition("-")
                group = PII_TYPES.get(raw_type)
                predictions[doc][start, end] = TokenPrediction(
                    start, end, group if group in selected else None, prefix == "B",
                    float(probabilities[index, position]), context_tokens, word_ids[position],
                )
