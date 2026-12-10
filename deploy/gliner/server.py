import hmac
import json
import os
import socket
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Lock

import torch
from gliner2 import AutoExtractor


LABELS = {
    "PERSON_NAME": "full_name",
    "HOME_ADDRESS": "address",
    "NATIONAL_ID": "national_id_number",
    "DATE_OF_BIRTH": "date_of_birth",
    "PASSPORT": "passport_number",
}
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_BATCH_TEXTS = 16


class Detector:
    def __init__(self, model_path: str, threads: int, batch_size: int):
        if batch_size < 1:
            raise ValueError("GLINER_BATCH_SIZE must be a positive integer")
        self.batch_size = batch_size
        torch.set_num_threads(threads)
        self.model = AutoExtractor.from_pretrained(model_path, map_location="cpu")
        self.lock = Lock()

    def detect_batch(self, texts: list[str], types: list[str], threshold: float) -> list[list[dict]]:
        entities_by_text: list[list[dict]] = [[] for _ in texts]
        documents = [(index, text) for index, text in enumerate(texts) if text.strip()]
        if not documents:
            return entities_by_text

        with self.lock:
            results = self.model.batch_extract_entities_long(
                [text for _, text in documents],
                [LABELS[pii_type] for pii_type in types],
                threshold=threshold,
                chunk_size=256,
                chunk_overlap=24,
                batch_size=self.batch_size,
                include_confidence=True,
                include_spans=True,
            )

        for (index, text), result in zip(documents, results, strict=True):
            entities_by_text[index] = self.document_entities(text, types, threshold, result["entities"])
        return entities_by_text

    @staticmethod
    def document_entities(text: str, types: list[str], threshold: float, result: dict) -> list[dict]:
        # GLiNER gives Python character offsets. llm-hasher uses UTF-8 byte offsets.
        byte_offsets = [0]
        for character in text:
            byte_offsets.append(byte_offsets[-1] + len(character.encode("utf-8")))

        entities = []
        for pii_type in types:
            for entity in result.get(LABELS[pii_type], []):
                start, end = entity["start"], entity["end"]
                if not (0 <= start < end <= len(text)) or text[start:end] != entity["text"]:
                    raise ValueError("Invalid model span")
                if entity["confidence"] >= threshold:
                    entities.append({
                        "type": pii_type,
                        "value": entity["text"],
                        "start": byte_offsets[start],
                        "end": byte_offsets[end],
                        "confidence": entity["confidence"],
                    })
        # Preserve the wider span when detections start at the same offset.
        return sorted(entities, key=lambda entity: (entity["start"], -entity["end"]))


class RequestHandler(BaseHTTPRequestHandler):
    timeout = 10

    def reply(self, status: HTTPStatus, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/readyz":
            self.reply(HTTPStatus.OK, {"status": "ok"})
        else:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path not in ("/detect", "/detect/batch"):
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        if self.server.api_token and not hmac.compare_digest(
            self.headers.get("Authorization", "").encode("latin-1"),
            b"Bearer " + self.server.api_token,
        ):
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "service credentials required"})
            return
        if not self.server.pending.acquire(blocking=False):
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "detector capacity reached"})
            return

        try:
            self.detect_and_reply()
        finally:
            self.server.pending.release()

    def detect_and_reply(self) -> None:
        is_batch = self.path == "/detect/batch"
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length > MAX_REQUEST_BYTES:
                self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request too large"})
                return
            if content_length <= 0:
                raise ValueError("Missing request body")
            payload = json.loads(self.rfile.read(content_length))
            texts = payload["texts"] if is_batch else [payload["text"]]
            types, threshold = payload["types"], payload["threshold"]
            if (
                not isinstance(texts, list)
                or not 1 <= len(texts) <= MAX_BATCH_TEXTS
                or not all(isinstance(text, str) for text in texts)
                or not isinstance(types, list)
                or not types
                or not all(isinstance(pii_type, str) and pii_type in LABELS for pii_type in types)
                or type(threshold) not in (float, int)
                or not 0 <= threshold <= 1
            ):
                raise ValueError("Invalid detection parameters")
        except (ValueError, KeyError, TypeError):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid detection request"})
            return

        try:
            entities = self.server.detector.detect_batch(texts, types, threshold)
        except Exception as error:
            # Errors can contain input text. Log the exception type only.
            print(f"Detection failed: {type(error).__name__}", flush=True)
            self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "detection failed"})
            return

        self.reply(HTTPStatus.OK, {"entities": entities if is_batch else entities[0]})

    def log_message(self, format, *args) -> None:
        pass


class DetectorServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def __init__(self, port: int, detector: Detector, api_token: str, max_pending: int):
        if max_pending < 1:
            raise ValueError("GLINER_MAX_PENDING must be a positive integer")
        self.detector = detector
        self.api_token = api_token.encode("utf-8")
        self.pending = BoundedSemaphore(max_pending)
        super().__init__(("::", port), RequestHandler)


if __name__ == "__main__":
    threads = int(os.environ.get("GLINER_CPU_THREADS", "4"))
    batch_size = int(os.environ.get("GLINER_BATCH_SIZE", "4"))
    detector = Detector(
        model_path=os.environ.get("GLINER_MODEL_DIR", "/opt/gliner-model"),
        threads=threads,
        batch_size=batch_size,
    )
    port = int(os.environ.get("PORT", "8090"))
    max_pending = int(os.environ.get("GLINER_MAX_PENDING", "16"))
    with DetectorServer(port, detector, os.environ.get("GLINER_API_TOKEN", ""), max_pending) as server:
        print(f"GLiNER ready on port {port} (cpu_threads={threads}, batch_size={batch_size})", flush=True)
        server.serve_forever()
