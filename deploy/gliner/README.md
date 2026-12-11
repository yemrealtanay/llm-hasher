# Deploy the GLiNER2-PII detector

GLiNER2-PII is the default contextual detector for new installations. The
root Docker Compose file includes the detector and llm-hasher. Use separate
test instances and vaults when comparing GLiNER2 with Ollama.

Set `GLINER_API_TOKEN` on both services to authenticate requests to `/detect`.
Use a different token for the hasher's `LLM_HASHER_API_TOKEN`.
`GLINER_MAX_PENDING` bounds concurrent detection requests, including those
waiting for inference. It defaults to 16. When full, `/detect` responds with 503.

## Railway

In the same Railway environment, create two private services from this repository.
Use the repository root as the build context for both.

| Service | Variables | Health check |
| --- | --- | --- |
| `gliner-detector` | `RAILWAY_DOCKERFILE_PATH=/deploy/gliner/Dockerfile`, `PORT=8090`, `GLINER_CPU_THREADS=8`, `GLINER_BATCH_SIZE=8` | `/readyz` |
| `llm-hasher-gliner` | `PORT=8080`, `GLINER_BASE_URL=http://${{gliner-detector.RAILWAY_PRIVATE_DOMAIN}}:8090`, `VAULT_KEY` | `/healthz` |

Generate a separate vault key with `openssl rand -hex 32`. The detector needs no volume. Attach a persistent volume at `/app/data` on the
hasher if context mappings must survive replacement. The detector image contains
the pinned model and runs inference offline. The hasher's `/readyz` checks the
selected detector.

## Diagnose detector latency

Match the hasher's `request_id` (also returned as `X-Request-ID`) with
`gliner_detection` in the detector logs. One hasher request can produce multiple
detector records if it falls back to individual calls.

- `queue_wait_ms` measures the wait for the model lock.
- `inference_ms` measures the batch model call, including chunk processing.
- `total_ms` measures detector handling through the response write. The hasher
  records end-to-end `duration_ms` in `request` and the detector round trip in
  `gliner_request`. A `gliner_request` status of 0 means no HTTP response
  headers were received.
- `outcome=client_disconnected` means socket I/O failed after the client
  disconnected. `attempted_http_status` shows the response the detector tried to
  send, if any. `outcome=capacity_reached` identifies an admission rejection.
- `outcome=client_disconnected_before_inference` means a queued request had
  already lost its connection when it acquired the model lock. The detector
  skips inference and logs `queue_wait_ms` with a null `inference_ms`.

The detector records the document and character counts, timings and statuses.
It does not include transcript text, prompts, entities or tokens.

## Detection compatibility

The detector returns UTF-8 byte spans. The Go service validates those spans and
continues to run the existing regex rules and vault code. The confidence threshold
starts at the existing 0.7 for comparison. These are scores from different models
and must be calibrated independently if the PoC proceeds.

The hasher's `/v1/tokenize/batch` groups contextual detection for up to 16 texts
in one private `/detect/batch` call. GLiNER2 batches chunks across those texts
and returns one result list per text in input order. The public hasher response
and per-item vault transactions stay the same. With an older detector that
returns HTTP 404 for the batch route, the hasher still uses individual `/detect`
calls. Deploying the detector first allows both versions of the hasher to work.

Regex matches are replaced with spaces before contextual detection to preserve
byte offsets. Inputs with only whitespace left after this pass skip the detector.
Explicitly labeled passport numbers, national ID numbers and formatted SSNs can
be found by regex. The contextual detector still handles other forms of those types.

## Library and standalone server

The Go library exposes `hasher.WithGLiNER(baseURL)`. The standalone server accepts
`detector: gliner` and `gliner_url`. The bundled config reads the URL from
`GLINER_BASE_URL`. Use `detector: ollama` to select Ollama. An unavailable selected detector
fails tokenization without returning a partially masked response.

## Compare GLiNER batch sizes

Set `GLINER_BATCH_SIZE` on `gliner-detector` and redeploy it for each measurement.
The default is `4`. The startup log prints the effective batch size and CPU
thread count. To compare `2`, `4`, and `8`, hold `GLINER_CPU_THREADS` at `8` and
send the same transcripts to the same hasher. Record tokenization latency and
compare the original spans and PII types. Token strings vary between contexts.

## Compare with the Ollama baseline

Tunnel to each hasher on a separate localhost port. Send the same labeled
synthetic transcripts to each. Record the first request separately from repeated
requests, and compare exact labeled spans, unexpected masks, and strict
detokenization. Include repeated names, no-PII calls, Unicode names, UK addresses,
and mentions near chunk boundaries. Retain each response's own context ID when
testing detokenization.
