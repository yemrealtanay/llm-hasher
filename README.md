<div align="center">

# 🔏 llm-hasher

**Privacy-first PII tokenization middleware for LLM pipelines.**

Replace sensitive data with opaque tokens before sending to any LLM.
Restore original values on the way back. Your vault, your keys.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go)](go.mod)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker)](docker-compose.yml)
[![GLiNER2](https://img.shields.io/badge/Detector-GLiNER2-blue)](https://github.com/fastino-ai/GLiNER2)

[Quick Start](#quick-start) · [API Reference](#api-reference) · [How It Works](#how-it-works) · [Contributing](#contributing)

</div>

---

## The Problem

You send customer transcripts, support chats, or documents to LLMs for summarization, analysis, or classification. Those texts contain real credit card numbers, home addresses, names, and national IDs — sent in plaintext to a third-party API and potentially stored in your own database.

**llm-hasher tokenizes sensitive spans before your app calls an LLM.** It returns the masked text to your app and restores detected values when your app calls detokenize with the same context.

## How It Works

```
Your App ──► POST /v1/tokenize ──► llm-hasher ──► tokenized text
                                       │
                              detects PII locally
                              (regex + GLiNER2 by default)
                              stores in encrypted vault

Your App ──► [your LLM call with tokenized text]

Your App ──► POST /v1/detokenize ──► llm-hasher ──► original text restored
```

**Example:**

```
Input:   "Hi, my card is 4111-1111-1111-1111 and email is john@example.com"

Output:  "Hi, my card is CREDIT_CARD_john12_4f8a2b and email is EMAIL_john12_9c3d1a"
```

The LLM receives the tokenized version — it still understands the context ("the user provided a CREDIT_CARD") but never sees the real number. When the LLM's response comes back, you send it through `/v1/detokenize` and get real values back.

## Features

- **Local PII detection** with [GLiNER2-PII](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi) by default and [Ollama](https://ollama.com) as an option
- **Hybrid detection** — fast regex for structured types (credit cards, emails, phone numbers, IBAN, IPs) and a local detector for contextual types (names, addresses, national IDs, passports)
- **Encrypted vault** — token↔value mappings stored in SQLite with AES-256-GCM encryption, keys never leave the process
- **Your own IDs** — use `context_id` from your domain (`"zoom_call_789"`, `"contact_123"`) instead of tracking foreign UUIDs
- **Deduplication** — the same PII within a context always maps to the same token, so LLMs can reason consistently
- **Long transcripts** are processed in overlapping windows. GLiNER2 batches windows on CPU.
- **HTTP service and Go library** with a self-hosted contextual detector and SQLite vault

## Supported PII Types

| Type | Detection Method |
|---|---|
| `CREDIT_CARD` | Regex (Visa, Mastercard, Amex, Discover) |
| `EMAIL` | Regex |
| `PHONE_NUMBER` | Regex (international formats) |
| `IP_ADDRESS` | Regex (IPv4) |
| `BANK_ACCOUNT` | Regex (compact IBANs, GB IBANs with optional spaces and lowercase, and UK sort codes and account numbers with labels) |
| `PERSON_NAME` | GLiNER2 or Ollama |
| `HOME_ADDRESS` | GLiNER2 or Ollama |
| `NATIONAL_ID` | GLiNER2 or Ollama |
| `PASSPORT` | GLiNER2 or Ollama |
| `DATE_OF_BIRTH` | GLiNER2 |

---

## Quick Start

### Docker Compose with GLiNER2

```bash
git clone https://github.com/yemrealtanay/llm-hasher
cd llm-hasher
docker compose up -d --build
curl --fail http://127.0.0.1:8080/readyz
```

The first build downloads about 1.2 GB of model weights. The GLiNER2 detector
runs on CPU inside the Compose network and loads the bundled model at startup.
The host API binds to `127.0.0.1:8080`. The local vault uses a named volume so
SQLite and the generated encryption key survive container replacement.

Copy `configs/config.example.yaml` to `configs/config.yaml` and set
`LLM_HASHER_CONFIG=./configs/config.yaml` in `.env` to use a custom config.

### Docker Compose with Ollama

Use Docker Compose 2.24.4 or later for the Ollama override.

```bash
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d --build --remove-orphans
curl --fail http://127.0.0.1:8080/readyz
```

This configuration starts Ollama, downloads `llama3.2:3b`, and uses the same
HTTP API and vault. Set `OLLAMA_MODEL` in `.env` to select another available model.

### Upgrade from v0.2.x

Existing standalone configurations with an `ollama:` section and no explicit
`detector` keep using Ollama. Set `detector: gliner` and point `gliner_url` at
your private detector service to switch. Go applications that call
`hasher.WithOllama(...)` also keep their current detector.

For an existing Compose installation using `./data`, set
`LLM_HASHER_VAULT_DATA=./data` in `.env` before starting the new stack. Keep the
same `VAULT_KEY` or key file and preserve the configured vault paths. To reuse
your previous YAML config, set `LLM_HASHER_CONFIG=./configs/config.yaml` as
well. Use the Ollama override with an Ollama config. To adopt the default
Compose stack with that YAML, set `detector: gliner` and
`gliner_url: "http://gliner-detector:8090"`. The container runs as UID 65532
and needs write access to the bound data directory.

### Run the Go binary

`make setup` copies the example config and builds the Go binary. Start a
detector first, then run `make run`. The default GLiNER2 endpoint is
`http://localhost:8090`. Use [the detector Dockerfile](deploy/gliner/Dockerfile)
or point the config at a privately hosted detector.


---

## API Reference

### `POST /v1/tokenize`

Detect and replace PII in text with vault-backed tokens.

**Request:**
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
| `ttl` | no | Token expiry duration (e.g. `"24h"`, `"7d"`). Omit it or use `"0"` to use the server default. |

**Response:**
```json
{
  "tokenized_text": "My card is CREDIT_CARD_zoomc7_4f8a2b and I live at HOME_ADDRESS_zoomc7_9c3d1a",
  "context_id": "zoom_call_789",
  "entities": [
    { "token": "CREDIT_CARD_zoomc7_4f8a2b", "pii_type": "CREDIT_CARD" },
    { "token": "HOME_ADDRESS_zoomc7_9c3d1a", "pii_type": "HOME_ADDRESS" }
  ]
}
```

---

### `POST /v1/detokenize`

Restore original values in a text that contains tokens. Set `"strict": true` to restore only whole tokens and report unresolved token-like input. Strict mode returns HTTP 200 with `original_text` and, when needed, `detokenization_warnings`. It retains unresolved tokens in the returned text.

- `token_not_in_vault` means a valid token is absent from the requested context.
- `malformed_token` means a recognizable token candidate has an invalid context prefix, separator, or suffix. A valid token uses a six-character alphanumeric context prefix and an eight-character hexadecimal suffix.

Without `strict` or with `strict: false`, the response contains only `original_text`. Library clients can opt in with `Hasher.DetokenizeStrict`.

**Request:**
```json
{
  "text": "The user provided CREDIT_CARD_zoomca_4f8a2b10 as payment. Reference: BANK_ACCOUNT_zoomca_HALLUCINATED.",
  "context_id": "zoom_call_789",
  "strict": true
}
```

**Response:**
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

Tokenize multiple texts in a single request (processed in parallel).

**Request:**
```json
{
  "items": [
    { "text": "Call with John, card 4111-1111-1111-1111", "context_id": "call_1" },
    { "text": "Support ticket from jane@example.com",    "context_id": "ticket_42" }
  ]
}
```

---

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
    hasher.WithGLiNER("http://localhost:8090"),
    hasher.WithVault("data/vault.db", ""),
)
defer h.Close()

result, err := h.Tokenize(ctx, transcript, "zoom_call_789", nil)
// result.Text contains tokenized transcript

original, err := h.Detokenize(ctx, llmResponse, "zoom_call_789")
```

---

## Configuration

Copy `configs/config.example.yaml` to `configs/config.yaml` and adjust the detector,
vault, and listen address.

```yaml
detector: gliner
gliner_url: "http://localhost:8090"

vault:
  db_path: "data/vault.db"
  key_file: "data/vault.key"
  default_ttl: "24h"
```

For Ollama, set `detector: ollama` and configure `ollama.base_url` and
`ollama.model`. The existing `ollama.timeout`, `ollama.confidence_threshold`,
and `ollama.enabled_types` settings still apply to the selected backend.
`ollama.chunk_size` and `ollama.num_parallel` apply to Ollama only.
The GLiNER2 service accepts `GLINER_CPU_THREADS` and `GLINER_BATCH_SIZE`.

Set `VAULT_KEY` to 64 hex characters to supply a key explicitly. Without
it, the example configuration generates and saves a key at `data/vault.key`.
Keep the key with the vault across deploys. The HTTP API has no built-in
authentication. Keep it on a trusted network, or put authentication in
front of it when exposing it to clients.

### Performance

Measure the first call and repeated calls separately on your own transcripts.
Detection latency depends on the backend, input length, batch size, and
available CPU. Check both missed PII and unexpected masks before changing
a detector or confidence threshold.

---

## Roadmap

- [x] Tokenize / Detokenize API with local GLiNER2 and optional Ollama detection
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

[MIT](LICENSE) — free to use, modify, and distribute.
