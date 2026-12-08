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

The detector returns UTF-8 byte spans. The Go service validates those spans and
continues to run the existing regex rules and vault code. The confidence threshold
starts at the existing 0.7 for comparison. These are scores from different models
and must be calibrated independently if the PoC proceeds.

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
