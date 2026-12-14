import hmac
import json
import os
import re
import select
import socket
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Lock
from time import perf_counter


LABELS = {
    "PERSON_NAME": "full_name",
    "HOME_ADDRESS": "address",
    "NATIONAL_ID": "national_id_number",
    "DATE_OF_BIRTH": "date_of_birth",
    "PASSPORT": "passport_number",
}
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_BATCH_TEXTS = 16
REQUEST_ID_PATTERN = re.compile(r"[A-Z2-7]{26}")


def elapsed_ms(start: float) -> float:
    return round((perf_counter() - start) * 1000, 2)


@dataclass
class DetectionTiming:
    document_count: int | None = None
    input_chars: int | None = None
    queue_wait_ms: float | None = None
    inference_ms: float | None = None
    error_type: str | None = None


class ClientDisconnected(Exception):
    """The detector no longer has a client to return a result to."""


class GLiNERDetector:
    name = "gliner2"

    def __init__(self, model_path: str, threads: int, batch_size: int):
        import torch
        from gliner2 import AutoExtractor

        if batch_size < 1:
            raise ValueError("DETECTOR_BATCH_SIZE must be a positive integer")
        self.batch_size = batch_size
        torch.set_num_threads(threads)
        self.model = AutoExtractor.from_pretrained(model_path, map_location="cpu")
        self.lock = Lock()

    def detect_batch(
        self,
        texts: list[str],
        types: list[str],
        threshold: float,
        timing: DetectionTiming,
        ensure_client_connected: Callable[[], None],
    ) -> list[list[dict]]:
        entities_by_text: list[list[dict]] = [[] for _ in texts]
        documents = [(index, text) for index, text in enumerate(texts) if text.strip()]
        if not documents:
            return entities_by_text

        queued_at = perf_counter()
        with self.lock:
            timing.queue_wait_ms = elapsed_ms(queued_at)
            ensure_client_connected()
            inference_started_at = perf_counter()
            try:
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
            finally:
                timing.inference_ms = elapsed_ms(inference_started_at)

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
        started_at = perf_counter()
        request_id = self.headers.get("X-Request-ID", "")
        timing = DetectionTiming()
        status = None
        outcome = "error"
        try:
            if not self.server.pending.acquire(blocking=False):
                status = HTTPStatus.SERVICE_UNAVAILABLE
                outcome = "capacity_reached"
                self.reply(status, {"error": "detector capacity reached"})
                return

            try:
                status, payload = self.detect(timing)
                self.reply(status, payload)
                outcome = "success" if status == HTTPStatus.OK else "error"
            finally:
                self.server.pending.release()
        except ClientDisconnected:
            outcome = (
                "client_disconnected_before_inference"
                if timing.inference_ms is None
                else "client_disconnected_during_inference"
            )
        except (BrokenPipeError, ConnectionResetError):
            outcome = "client_disconnected"
            raise
        finally:
            print(json.dumps({
                "message": "gliner_detection",
                "model": self.server.detector.name,
                "request_id": request_id if REQUEST_ID_PATTERN.fullmatch(request_id) else None,
                "route": self.path,
                "outcome": outcome,
                "attempted_http_status": status,
                "total_ms": elapsed_ms(started_at),
                "document_count": timing.document_count,
                "input_chars": timing.input_chars,
                "queue_wait_ms": timing.queue_wait_ms,
                "inference_ms": timing.inference_ms,
                "error_type": timing.error_type,
            }), flush=True)

    def ensure_client_connected(self) -> None:
        # The request body is already read. A zero-byte peek means the peer
        # closed its write side. The hasher keeps it open while awaiting a reply.
        poller = select.poll()
        poller.register(self.connection, select.POLLIN)
        if not poller.poll(0):
            return

        # A readiness notification must never make the model lock wait on I/O.
        timeout = self.connection.gettimeout()
        try:
            self.connection.setblocking(False)
            if not self.connection.recv(1, socket.MSG_PEEK):
                raise ClientDisconnected
        except BlockingIOError:
            return
        except ConnectionError:
            raise ClientDisconnected from None
        finally:
            self.connection.settimeout(timeout)

    def detect(self, timing: DetectionTiming) -> tuple[HTTPStatus, dict]:
        is_batch = self.path == "/detect/batch"
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length > MAX_REQUEST_BYTES:
                return HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request too large"}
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
            return HTTPStatus.BAD_REQUEST, {"error": "invalid detection request"}

        timing.document_count = len(texts)
        timing.input_chars = sum(len(text) for text in texts)
        try:
            entities = self.server.detector.detect_batch(
                texts, types, threshold, timing, self.ensure_client_connected
            )
        except ClientDisconnected:
            raise
        except Exception as error:
            # Errors can contain input text. Log the exception type only.
            timing.error_type = type(error).__name__
            print(f"Detection failed: {timing.error_type}", flush=True)
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "detection failed"}

        return HTTPStatus.OK, {"entities": entities if is_batch else entities[0]}

    def log_message(self, format, *args) -> None:
        pass


class DetectorServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def __init__(self, port: int, detector, api_token: str, max_pending: int):
        if max_pending < 1:
            raise ValueError("DETECTOR_MAX_PENDING must be a positive integer")
        self.detector = detector
        self.api_token = api_token.encode("utf-8")
        self.pending = BoundedSemaphore(max_pending)
        super().__init__(("::", port), RequestHandler)


def setting(name: str, default: str) -> int:
    return int(os.getenv("DETECTOR_" + name) or os.getenv("GLINER_" + name) or default)


if __name__ == "__main__":
    model = os.getenv("DETECTOR_MODEL", "distilbert")
    threads = setting("CPU_THREADS", "4")
    batch_size = setting("BATCH_SIZE", "8")
    api_token = os.getenv("GLINER_API_TOKEN", "")
    if model == "distilbert":
        from distilbert import DistilBertDetector

        detector = DistilBertDetector("/opt/distilbert", threads, batch_size)
        api_token = os.getenv("DISTILBERT_API_TOKEN") or api_token
    elif model == "gliner":
        detector = GLiNERDetector(os.getenv("GLINER_MODEL_DIR", "/opt/gliner-model"), threads, batch_size)
    else:
        raise ValueError("DETECTOR_MODEL must be distilbert or gliner")

    port = int(os.getenv("PORT", "8090"))
    with DetectorServer(port, detector, api_token, setting("MAX_PENDING", "16")) as server:
        print(f"{detector.name} ready on port {port} (cpu_threads={threads}, batch_size={batch_size})", flush=True)
        server.serve_forever()
