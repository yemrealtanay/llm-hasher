<div align="center">

# 🔏 llm-hasher

**Privacy-first PII tokenization middleware for LLM pipelines.**

Replace detected sensitive data with opaque tokens before calling an LLM.
Restore original values on the way back. Your vault, your keys.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go)](go.mod)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker)](docker-compose.yml)
[![DistilBERT](https://img.shields.io/badge/Detector-DistilBERT%20INT8-blue)](https://huggingface.co/ChadTollison/pii-distilbert-v5)

[Quick Start](#quick-start) · [Latest release](https://github.com/yemrealtanay/llm-hasher/releases/latest) · [Upgrade to v1.2](#upgrade-to-v12) · [Transcript handling](#transcript-handling) · [API Reference](#api-reference) · [Contributing](#contributing)

</div>

---

**New in v1.2.0** — [DistilBERT PII v5](https://huggingface.co/ChadTollison/pii-distilbert-v5)
runs locally on CPU with ONNX Runtime. The default image bundles about 66 MB
of INT8 model weights. GLiNER2 and Ollama remain available.

## The Problem

You send customer transcripts, support chats, or documents to LLMs for summarization, analysis, or classification. Those texts contain real credit card numbers, home addresses, names, and national IDs — sent in plaintext to a third-party API and potentially stored in your own database.

**llm-hasher tokenizes sensitive spans before your app calls an LLM.** It returns the masked text to your app and restores detected values when your app calls detokenize with the same context.

## How It Works

```
Your App ──► POST /v1/tokenize ──► llm-hasher ──► tokenized text
                                       │
                              detects PII locally
                              (regex + DistilBERT by default)
                              stores in encrypted vault

Your App ──► [your LLM call with tokenized text]

Your App ──► POST /v1/detokenize ──► llm-hasher ──► original text restored
```

**Example**

```
Input:   "Hi, my card is 4111-1111-1111-1111 and email is john@example.com"

Output:  "Hi, my card is CREDIT_CARD_john12_4f8a2b10 and email is EMAIL_john12_9c3d1a20"
```

The LLM receives the tokenized version and sees a `CREDIT_CARD` token in place of the detected number. Pass the response to `/v1/detokenize` with the same context ID to restore known values.

## Features

- **Local PII detection** with DistilBERT by default and optional [GLiNER2](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi) or [Ollama](https://ollama.com)
- **Hybrid detection** — fast regex for structured types (credit cards, emails, phone numbers, IBAN, IPs) and a local detector for contextual types (names, addresses, national IDs, passports)
- **Encrypted vault** — token↔value mappings stored in SQLite with AES-256-GCM encryption, keys never leave the process
- **Your own IDs** — use `context_id` from your domain (`"zoom_call_789"`, `"contact_123"`) instead of tracking foreign UUIDs
- **Deduplication** — the same PII within a context always maps to the same token, so LLMs can reason consistently
- **Long transcripts** are processed in overlapping windows. DistilBERT batches windows on CPU.
- **HTTP service and Go library** with a self-hosted contextual detector and SQLite vault

## Supported PII Types

| Type | Detection Method |
|---|---|
| `CREDIT_CARD` | Regex (Visa, Mastercard, Amex, Discover) |
| `EMAIL` | Regex |
| `PHONE_NUMBER` | Regex (international formats) |
| `IP_ADDRESS` | Regex (IPv4) |
| `BANK_ACCOUNT` | Regex (compact IBANs, GB IBANs with optional spaces and lowercase, and UK sort codes and account numbers with labels) |
| `PERSON_NAME` | DistilBERT, GLiNER2 or Ollama |
| `HOME_ADDRESS` | DistilBERT, GLiNER2 or Ollama |
| `NATIONAL_ID` | DistilBERT, GLiNER2 or Ollama |
| `PASSPORT` | DistilBERT, GLiNER2 or Ollama |
| `DATE_OF_BIRTH` | DistilBERT or GLiNER2 |

---

## Quick Start

### Docker Compose with DistilBERT

```bash
git clone --branch v1.2.0 https://github.com/yemrealtanay/llm-hasher.git
cd llm-hasher
docker compose up -d --build
curl --fail http://127.0.0.1:8080/readyz
```

The first build downloads and checks the [pinned model files](deploy/gliner/model.json)
against their SHA-256 digests. Inference runs offline inside the Compose network.
Check the startup log with `docker compose logs gliner-detector`. Look for
`distilbert-v5-int8 ready`.
The host API binds to `127.0.0.1:8080`. The local vault uses a named volume so
SQLite and the generated encryption key survive container replacement.

Copy `configs/config.example.yaml` to `configs/config.yaml` and set
`LLM_HASHER_CONFIG=./configs/config.yaml` in `.env` to use a custom config.

### Choose the previous GLiNER2 detector

```bash
PII_DETECTOR=gliner docker compose up -d --build
```

Set `PII_DETECTOR=gliner` in `.env` to keep that choice on subsequent builds.
The detector image and the hasher configuration must agree. If you mount a
custom YAML file, also set `detector: gliner` in it.

### Docker Compose with Ollama

Use Docker Compose 2.24.4 or later for the Ollama override.

```bash
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d --build --remove-orphans
curl --fail http://127.0.0.1:8080/readyz
```

This configuration starts Ollama, downloads `llama3.2:3b`, and uses the same
HTTP API and vault. Set `OLLAMA_MODEL` in `.env` to select another available model.

## Upgrade to v1.2

**v1.2.0 switches the default contextual detector from GLiNER2 to DistilBERT.**
The HTTP endpoints, context IDs, token format, SQLite schema and vault key
remain compatible. Keep your vault volume and key when rebuilding. Existing
tokens can be restored without running either model. A new detector can
choose different spans or entity types on the same input.

- **Compose** — Update both services with `docker compose up -d --build`.
  The private service keeps its existing DNS name, `gliner-detector`.
  To stay on GLiNER2, set `PII_DETECTOR=gliner` before rebuilding.
- **Custom YAML** — Set `detector: distilbert` and
  `distilbert_url: "http://gliner-detector:8090"` inside Compose.
  For a standalone installation, use the URL of your private detector.
- **Go library** — Use `hasher.WithDistilBERT(url)` and optionally
  `hasher.WithDistilBERTAPIToken(token)`. A Go application still needs a running
  detector service. Changing the Go option alone cannot replace a remote model.
  `WithGLiNER` and `WithOllama` remain available.

Start with representative text in each language you serve. Verify both
missed and extra masks before switching production traffic. The
[model card](https://huggingface.co/ChadTollison/pii-distilbert-v5) lists
English, Spanish, French, German and Italian and describes the limitations
of synthetic training data.

### Transcript handling

The new detector recognizes a compact JSON array with consecutive indices
starting at zero and the keys `i`, `speaker`, `text` in that order. Send the
array as a string in the usual `text` field.

```python
import json

turns = [
    {"i": 0, "speaker": "Alice Smith", "text": "Please call me tomorrow."},
    {"i": 1, "speaker": "Agent", "text": "Thanks, Alice."},
]
transcript = json.dumps(turns, ensure_ascii=False, separators=(",", ":"))
```

With name detection enabled, the detector masks named speakers consistently,
keeps generic role labels such as `Agent` and `Caller`, and looks for speaker
names in the conversation. It also checks repeated names, addresses and
identifiers within the same transcript. Each batch item gets its own matching
rules. Plain text continues to use standard detection.

## Upgrade to v1.0

Keep the same SQLite file, vault key, and volume mount. v1.0 reads existing
v0.3.0 mappings without converting the vault schema or changing token format.

- With `strict: true`, an unknown, deleted, or expired context returns HTTP 404
  with `code: "context_not_found"`. An active context still returns HTTP 200
  with warnings for unresolved token candidates.
- A context's expiry takes effect as soon as its TTL elapses. Reusing an active
  context keeps its original expiry.
- Use positive Go duration strings for explicit TTLs (for example `168h`).
  Blank TTL and `"0"` select the configured default. Review the 512 KiB JSON
  body and 16-item batch limits before sending long or batched requests.
- Service authentication is optional. Configure `LLM_HASHER_API_TOKEN` for
  clients and `GLINER_API_TOKEN` for the private detector connection.

Read the [v1.0.0 release notes](https://github.com/yemrealtanay/llm-hasher/releases/tag/v1.0.0)
before upgrading an existing client.

### Older v0.2.x and Compose installations

Existing standalone configurations with an `ollama:` section and no explicit
`detector` keep using Ollama. Set `detector: distilbert` and point
`distilbert_url` at your private detector service to switch. Go applications that call
`hasher.WithOllama(...)` also keep their current detector.

For an existing Compose installation using `./data`, set
`LLM_HASHER_VAULT_DATA=./data` in `.env` before starting the new stack. Keep the
same `VAULT_KEY` or key file and preserve the configured vault paths. To reuse
your previous YAML config, set `LLM_HASHER_CONFIG=./configs/config.yaml` as
well. Use the Ollama override with an Ollama config. To adopt the default
Compose stack with that YAML, set `detector: distilbert` and
`distilbert_url: "http://gliner-detector:8090"`. The container runs as UID 65532
and needs write access to the bound data directory.

### Run the Go binary

`make setup` copies the example config and builds the Go binary. Start a
detector first, then run `make run`. The default DistilBERT endpoint is
`http://localhost:8090`. Use [the detector Dockerfile](deploy/gliner/Dockerfile)
or point the config at a privately hosted detector.


---

## API Reference

### `POST /v1/tokenize`

Detect and replace PII in text with vault-backed tokens.

**Request**
```json
{
  "text": "My card is 4111-1111-1111-1111 and I live at 123 Main St, Boston",
  "context_id": "zoom_call_789",
  "ttl": "24h"
}
```

| Field | Required | Description |
|---|---|---|
| `text` | yes | The text to tokenize |
| `context_id` | no | Your own ID to scope the mappings. If omitted, a random one is generated and returned. Use a stable ID from your domain for later detokenization. |
| `ttl` | no | Context lifetime (e.g. `"24h"`, `"168h"`). Omit it or use `"0"` to use the server default. Invalid durations or durations above the configured maximum return HTTP 400 with `invalid_ttl`. |

**Response**
```json
{
  "tokenized_text": "My card is CREDIT_CARD_zoomca_4f8a2b10 and I live at HOME_ADDRESS_zoomca_9c3d1a20",
  "context_id": "zoom_call_789",
  "entities": [
    { "token": "CREDIT_CARD_zoomca_4f8a2b10", "pii_type": "CREDIT_CARD" },
    { "token": "HOME_ADDRESS_zoomca_9c3d1a20", "pii_type": "HOME_ADDRESS" }
  ]
}
```

---

A context's first successful tokenization sets its expiry. Reusing a live context
keeps that expiry. Once expired, its mappings cannot be restored or reused,
regardless of the cleanup schedule. Use a fresh context ID for a new operation.

### `POST /v1/detokenize`

Restore original values in a text that contains tokens. Set `"strict": true` to restore only whole tokens and report unresolved token-like input. For an active context, strict mode returns HTTP 200 with `original_text` and, when needed, `detokenization_warnings`. It retains unresolved tokens in the returned text.

- `token_not_in_vault` means a valid token is absent from the requested context.
- `malformed_token` means a recognizable token candidate has an invalid context prefix, separator, or suffix. A valid token uses a six-character alphanumeric context prefix and an eight-character hexadecimal suffix.

An unknown, deleted, or expired context returns HTTP 404 in strict mode, with
`{"error":"context not found","code":"context_not_found"}`. In non-strict mode,
an unavailable context passes through the input as `original_text`. Go callers
using `Hasher.DetokenizeStrict` can check `hasher.ErrContextNotFound` with
`errors.Is`.

**Request**
```json
{
  "text": "The user provided CREDIT_CARD_zoomca_4f8a2b10 as payment. Reference: BANK_ACCOUNT_zoomca_HALLUCINATED.",
  "context_id": "zoom_call_789",
  "strict": true
}
```

**Response**
```json
{
  "original_text": "The user provided 4111-1111-1111-1111 as payment. Reference: BANK_ACCOUNT_zoomca_HALLUCINATED.",
  "detokenization_warnings": [
    {"token": "BANK_ACCOUNT_zoomca_HALLUCINATED", "reason": "malformed_token"}
  ]
}
```

---

### `POST /v1/tokenize/batch`

Tokenize up to 16 texts in one request (with batched contextual inference). Input validation
runs before processing. Each item's vault write is atomic. If detection fails for
one item, mappings for other successful items may still be stored.

**Request**
```json
{
  "items": [
    { "text": "Call with John, card 4111-1111-1111-1111", "context_id": "call_1" },
    { "text": "Support ticket from jane@example.com",    "context_id": "ticket_42" }
  ]
}
```

---

JSON requests have a 512 KiB limit. Errors include a human-readable `error` and a
machine-readable `code`. For tokenization, expect HTTP 413 for size limits, 502
for detector failures, 503 for capacity limits and 504 for detector timeouts.

### `DELETE /v1/contexts/{context_id}`

Hard-delete all token mappings for a context. Use for compliance/right-to-erasure scenarios.

```bash
curl -X DELETE http://localhost:8080/v1/contexts/zoom_call_789
# 204 No Content
```

---

## Real-World Usage Patterns

### Pattern 1: LLM Proxy (transcript analysis)

```python
# 1. Tokenize before sending to LLM
resp = requests.post("http://localhost:8080/v1/tokenize", json={
    "text": transcript,
    "context_id": f"zoom_{call_id}"
})
tokenized = resp.json()

# 2. Send tokenized text to your LLM
llm_response = openai.chat.completions.create(
    messages=[
        {"role": "system", "content": "Summarize this call transcript."},
        {"role": "user",   "content": tokenized["tokenized_text"]}
    ]
)

# 3. Detokenize the LLM response
final = requests.post("http://localhost:8080/v1/detokenize", json={
    "text": llm_response.choices[0].message.content,
    "context_id": f"zoom_{call_id}"
})
print(final.json()["original_text"])
```

### Pattern 2: Database Storage

```python
# Configure the server default_ttl as "0" before storing tokens without expiry.
resp = requests.post("http://localhost:8080/v1/tokenize", json={
    "text": transcript,
    "context_id": f"contact_{contact_id}",
    "ttl": "0"   # use the configured server default
})
db.save(contact_id=contact_id, transcript=resp.json()["tokenized_text"])

# When displaying to user — detokenize on the fly
row = db.get(contact_id)
resp = requests.post("http://localhost:8080/v1/detokenize", json={
    "text": row.transcript,
    "context_id": f"contact_{contact_id}"
})
show_to_user(resp.json()["original_text"])
```

### Pattern 3: Go Library

```go
import "github.com/yemrealtanay/llm-hasher/pkg/hasher"

h, err := hasher.New(
    hasher.WithDistilBERT("http://localhost:8090"),
    hasher.WithVault("data/vault.db", ""),
)
if err != nil { return err }
defer h.Close()

result, err := h.Tokenize(ctx, transcript, "zoom_call_789", nil)
if err != nil { return err }
// result.Text contains the tokenized transcript

original, err := h.Detokenize(ctx, llmResponse, "zoom_call_789")
```

---

## Configuration

Copy `configs/config.example.yaml` to `configs/config.yaml` and adjust the detector,
vault, and listen address.

```yaml
detector: distilbert
distilbert_url: "http://localhost:8090"

vault:
  db_path: "data/vault.db"
  key_file: "data/vault.key"
  default_ttl: "24h"
```

For Ollama, set `detector: ollama` and configure `ollama.base_url` and
`ollama.model`. The existing `ollama.timeout`, `ollama.confidence_threshold`,
and `ollama.enabled_types` settings still apply to the selected backend.
`ollama.chunk_size` and `ollama.num_parallel` apply to Ollama only.
Both CPU detectors accept `DETECTOR_CPU_THREADS` and `DETECTOR_BATCH_SIZE`.
See the [detector guide](deploy/gliner/README.md) for tuning and legacy settings.

Set `VAULT_KEY` to 64 hex characters to supply a key explicitly. Without
it, the example configuration generates and saves a key at `data/vault.key`.
Keep the key with the vault across deploys. The existing SQLite schema and
stored token format are compatible with v0.3.0. Set `vault.max_ttl` to cap new
HTTP contexts. Existing contexts keep their stored expiry.

Keep both services on a private network. Set `LLM_HASHER_API_TOKEN` on the
hasher to require `Authorization: Bearer <token>` on `/v1` routes. For a
private detector connection, set a separate `DISTILBERT_API_TOKEN` on both
services. Use `GLINER_API_TOKEN` with GLiNER2. These credentials protect
`/detect` and `/detect/batch`. Health endpoints remain available to probes.

### Performance

With DistilBERT, `/v1/tokenize/batch` groups contextual detection across up to
16 texts. The detector uses 256-token windows with a 64-token overlap.
It checks whether the client has disconnected between batches.
Inputs fully handled by regex skip contextual inference.

Measure the first call and repeated calls separately on your own transcripts.
Detection latency depends on the backend, input length, batch size, and
available CPU. Check both missed PII and unexpected masks before changing
a detector or confidence threshold.

---

## Roadmap

- [x] Tokenize / Detokenize API with local DistilBERT, GLiNER2 and Ollama support
- [ ] **v2** — Built-in LLM proxy endpoints (OpenAI-compatible, Anthropic)
- [ ] **v2** — Streaming tokenization (SSE) for large documents
- [ ] **v2** — OpenTelemetry tracing
- [ ] **v3** — Web UI for vault inspection
- [ ] **v3** — Multi-tenant support

---

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

The most impactful area for contributors right now is **v2 LLM provider adapters** — if you use a provider not listed, adding an adapter is a well-defined, self-contained task.

---

## Support the Project

If llm-hasher saves you time or helps protect your users' data, consider sponsoring its development on GitHub:

[![GitHub Sponsors](https://img.shields.io/github/sponsors/yemrealtanay?style=social)](https://github.com/sponsors/yemrealtanay)

---

## License

The library code is [MIT licensed](LICENSE). The default detector uses
[ChadTollison/pii-distilbert-v5](https://huggingface.co/ChadTollison/pii-distilbert-v5)
under [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0). The image
includes the model card with training data credits. Other models have their own licenses.
