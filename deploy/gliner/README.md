# Local contextual detection

llm-hasher v1.2 uses [ChadTollison/pii-distilbert-v5](https://huggingface.co/ChadTollison/pii-distilbert-v5)
by default. The detector runs on CPU using ONNX Runtime. Its private HTTP
interface accepts text and returns detected spans with UTF-8 byte offsets.
The Go service handles structured patterns, verifies the spans and stores the
token mappings in its encrypted vault.

## Run the default detector

From the repository root, start the full stack with `docker compose up -d --build`.
To start only the detector for a Go client on the same host, use the following
commands.

```sh
docker build -t llm-hasher-distilbert -f deploy/gliner/Dockerfile .
docker run --rm -p 127.0.0.1:8090:8090 llm-hasher-distilbert
```

Check `GET /readyz` on port 8090. The startup log reports
`distilbert-v5-int8 ready`. The hasher's own `GET /readyz` on port 8080 checks
its connection to the detector.

The build verifies each downloaded file against [model.json](model.json).
The final image includes the INT8 weights, tokenizer, configuration and
model card in `/opt/distilbert`. Inference works offline. The detector needs
no vault or persistent volume.

## Choose a backend

| Backend | Compose | Go option |
| --- | --- | --- |
| DistilBERT INT8 | `docker compose up -d --build` | `hasher.WithDistilBERT(url)` |
| GLiNER2 | `PII_DETECTOR=gliner docker compose up -d --build` | `hasher.WithGLiNER(url)` |
| Ollama | `docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d --build --remove-orphans` | `hasher.WithOllama(url, model)` |

The Compose service name remains `gliner-detector` so existing DNS references
work. Compose selects the Docker build target and passes the backend name
to the bundled Go config. Set `PII_DETECTOR` in `.env` to keep a selection.
When building the detector image directly, use `--target gliner` for the
previous [GLiNER2 checkpoint](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi).
The two images have separate dependencies and weights.

For a custom config, pair `detector: distilbert` with `distilbert_url`, or
`detector: gliner` with `gliner_url`. Point the URL at the corresponding
running service. Both use port 8090 by default.

## Service settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `DISTILBERT_BASE_URL` | `http://localhost:8090` | Go endpoint outside Compose |
| `DISTILBERT_API_TOKEN` | unset | Bearer token shared by the Go service and DistilBERT |
| `DETECTOR_CPU_THREADS` | 4 | Inference threads |
| `DETECTOR_BATCH_SIZE` | 8 | Windows processed together |
| `DETECTOR_MAX_PENDING` | 16 | Maximum concurrent detector requests including queued work |
| `PORT` | 8090 | Detector port |

Keep the detector private. Set a distinct `LLM_HASHER_API_TOKEN` on the
hasher for client authentication. GLiNER2 uses `GLINER_BASE_URL` and
`GLINER_API_TOKEN`. The legacy `GLINER_CPU_THREADS`, `GLINER_BATCH_SIZE`
and `GLINER_MAX_PENDING` settings still work. Prefer the new variables for
new installations. Set the matching endpoint and credential explicitly
when the two models run on separate hosts.

## Railway

Build both private services from the repository root. For the detector, set
`RAILWAY_DOCKERFILE_PATH=/deploy/gliner/Dockerfile` and `PORT=8090`.
The default image includes DistilBERT. On the hasher, set
`PII_DETECTOR=distilbert` and point `DISTILBERT_BASE_URL` at the detector's
private address, for example `http://${{gliner-detector.RAILWAY_PRIVATE_DOMAIN}}:8090`
if the service is named `gliner-detector`. Set the same `DISTILBERT_API_TOKEN`
on both services. Check `/readyz` on each service.

Keep the existing hasher volume at `/app/data` and preserve the vault key when
upgrading. New installations can generate a separate `VAULT_KEY` with
`openssl rand -hex 32`. Only the hasher needs the vault key.

## Detection and transcript handling

- Go replaces regex matches with spaces for the detector pass, preserving
  byte offsets. Whitespace-only input skips inference.
- DistilBERT processes up to 256 tokens per window with 64 tokens of overlap.
  The most central prediction wins when windows overlap. The detector checks
  for disconnected clients between model batches.
- The hasher groups up to 16 texts in one `/detect/batch` request. Each item
  retains its own entity list in input order. Older services that return
  HTTP 404 for this route receive individual `/detect` requests.
- [Compact transcripts](../../README.md#transcript-handling) receive additional
  speaker and repeat checks. The detector works on each document separately
  and preserves JSON syntax. Role labels such as Caller and Agent remain
  visible when they stand alone. Ambiguous names and speech transcription
  errors can still produce missed or extra masks.

The model card lists English, Spanish, French, German and Italian. Validate
your language, thresholds and domain with labeled examples. Compare detected
spans, false positives and strict restoration. Always keep the original
context ID for each restoration check.

## Diagnose latency

Match the `X-Request-ID` returned by the hasher to the detector's
`request_id`. The existing event names `gliner_request` and
`gliner_detection` are retained for compatibility. Check `model` on the
detector event to identify the running backend.

- `queue_wait_ms` measures the wait for the model lock.
- `inference_ms` measures the model batch.
- `total_ms` measures detector handling through the response write.
- The Go service records its detector round trip in `gliner_request` and
  end-to-end duration in `request`.
- `capacity_reached` corresponds to HTTP 503. Disconnections can be recorded
  before or during inference, or when writing the response.

Detector logs include counts, timings and status codes. They omit document
contents, detected values and vault tokens.
