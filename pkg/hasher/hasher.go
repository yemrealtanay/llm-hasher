// Package hasher provides a PII tokenization API that detects sensitive data
// in text, replaces it with opaque tokens, and restores original values on demand.
//
// Basic usage:
//
//	h, err := hasher.New(
//	    hasher.WithDistilBERT("http://localhost:8090"),
//	    hasher.WithVault("data/vault.db", ""),
//	)
//	if err != nil { ... }
//	defer h.Close()
//
//	result, err := h.Tokenize(ctx, "My card is 4111-1111-1111-1111", "conv_123", nil)
//	// result.Text == "My card is CREDIT_CARD_conv12_4f8a2b10"
//
//	original, err := h.Detokenize(ctx, result.Text, "conv_123")
//	// original == "My card is 4111-1111-1111-1111"
package hasher

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yemrealtanay/llm-hasher/internal/detector"
	"github.com/yemrealtanay/llm-hasher/internal/tokenizer"
	"github.com/yemrealtanay/llm-hasher/internal/vault"
)

// ErrContextNotFound indicates that the requested context is absent or expired.
var ErrContextNotFound = vault.ErrNotFound

// ErrDetection marks errors returned by the contextual detector.
var ErrDetection = errors.New("contextual detection failed")

// ErrDetectorBusy indicates a transient lack of detector capacity.
var ErrDetectorBusy = detector.ErrBusy

// Hasher is the main entry point for PII tokenization.
type Hasher struct {
	detector  *detector.Detector
	tokenizer *tokenizer.Tokenizer
	vault     *vault.Vault
	opts      options
}

// TokenizeResult is returned by Tokenize.
type TokenizeResult struct {
	// Text is the input with PII replaced by tokens.
	Text string
	// ContextID is the scope used for this tokenization (caller-provided or auto-generated).
	ContextID string
	// Entities describes each piece of PII that was found and tokenized.
	Entities []DetectedEntity
}

// BatchItem is one text and its vault context settings.
type BatchItem struct {
	Text      string
	ContextID string
	ExpiresAt *time.Time
}

// BatchResult holds one item's tokenization result or error.
type BatchResult struct {
	Result TokenizeResult
	Err    error
}

// DetectedEntity describes one tokenized PII entity.
type DetectedEntity struct {
	Token    string
	PIIType  string
	Original string
}

// New creates a Hasher. By default it uses the DistilBERT HTTP service on
// localhost:8090. Use WithGLiNER or WithOllama to select another backend.
func New(opts ...Option) (*Hasher, error) {
	o := defaultOptions()
	for _, opt := range opts {
		opt(&o)
	}

	if o.serviceName == "" {
		o.serviceName = "distilbert"
		// Before DistilBERT, callers could supply only a GLiNER token.
		if o.glinerAPIToken != "" && o.distilBERTAPIToken == "" {
			o.serviceName = "gliner"
		}
	}
	// A blank service URL would silently select the Ollama transport.
	if o.serviceName != "ollama" && strings.TrimRight(o.serviceURL, "/") == "" {
		return nil, fmt.Errorf("%s service URL is required", o.serviceName)
	}
	var token string
	switch o.serviceName {
	case "distilbert":
		token = o.distilBERTAPIToken
	case "gliner":
		token = o.glinerAPIToken
	}

	v, err := vault.Open(o.vaultDBPath, o.vaultKeyFile)
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}

	httpClient := o.httpClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: o.ollamaTimeout}
	}

	det := detector.New(detector.Config{
		OllamaBaseURL:       o.ollamaBaseURL,
		ServiceName:         o.serviceName,
		ServiceURL:          o.serviceURL,
		ServiceAPIToken:     token,
		Model:               o.ollamaModel,
		ConfidenceThreshold: o.confidenceThreshold,
		ChunkSize:           o.chunkSize,
		NumParallel:         o.numParallel,
		EnabledTypes:        o.enabledTypes,
		HTTPClient:          httpClient,
	})

	tok := tokenizer.New(v)

	return &Hasher{
		detector:  det,
		tokenizer: tok,
		vault:     v,
		opts:      o,
	}, nil
}

// Close releases resources held by the Hasher (vault DB connection).
func (h *Hasher) Close() error {
	return h.vault.Close()
}

// Tokenize detects PII in text and replaces it with vault-backed tokens.
//
// contextID scopes the token mappings — use a stable ID from your domain
// (e.g. a conversation ID, record ID). If empty, a random ID is generated
// and returned in the result.
//
// expiresAt sets a new context's expiry. nil uses the configured default.
func (h *Hasher) Tokenize(ctx context.Context, text, contextID string, expiresAt *time.Time) (TokenizeResult, error) {
	expiresAt = h.resolveExpiry(expiresAt)
	detection, err := h.detector.Detect(ctx, text)
	if err != nil {
		return TokenizeResult{}, fmt.Errorf("%w: %w", ErrDetection, err)
	}
	return h.writeDetection(ctx, detection, contextID, expiresAt)
}

// TokenizeBatch detects all texts in one model batch when supported, then writes
// each item in its own vault transaction. Results follow input order.
func (h *Hasher) TokenizeBatch(ctx context.Context, items []BatchItem) []BatchResult {
	texts := make([]string, len(items))
	expiries := make([]*time.Time, len(items))
	for i, item := range items {
		texts[i] = item.Text
		expiries[i] = h.resolveExpiry(item.ExpiresAt)
	}
	detections, supported := h.detector.DetectBatch(ctx, texts)
	results := make([]BatchResult, len(items))
	if !supported {
		var wg sync.WaitGroup
		for i, item := range items {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i].Result, results[i].Err = h.Tokenize(ctx, item.Text, item.ContextID, expiries[i])
			}()
		}
		wg.Wait()
		return results
	}
	for i, item := range items {
		if detections[i].Err != nil {
			results[i].Err = fmt.Errorf("%w: %w", ErrDetection, detections[i].Err)
			continue
		}
		// SQLite already serializes writes. Avoid making items contend for its writer.
		results[i].Result, results[i].Err = h.writeDetection(
			ctx, detections[i].Result, item.ContextID, expiries[i],
		)
	}
	return results
}

func (h *Hasher) resolveExpiry(expiresAt *time.Time) *time.Time {
	if expiresAt == nil && h.opts.defaultTTL > 0 {
		expiry := time.Now().Add(h.opts.defaultTTL)
		return &expiry
	}
	return expiresAt
}

func (h *Hasher) writeDetection(ctx context.Context, detection detector.DetectionResult, contextID string, expiresAt *time.Time) (TokenizeResult, error) {
	if contextID == "" {
		contextID = generateContextID()
	}
	result, err := h.tokenizer.Tokenize(ctx, detection, contextID, expiresAt)
	if err != nil {
		return TokenizeResult{}, fmt.Errorf("tokenize: %w", err)
	}

	entities := make([]DetectedEntity, len(result.Entities))
	for i, e := range result.Entities {
		entities[i] = DetectedEntity{
			Token:    e.Token,
			PIIType:  string(e.PIIType),
			Original: e.OriginalValue,
		}
	}

	return TokenizeResult{
		Text:      result.Text,
		ContextID: contextID,
		Entities:  entities,
	}, nil
}

// Detokenize replaces all tokens in text with their original values.
func (h *Hasher) Detokenize(ctx context.Context, text, contextID string) (string, error) {
	result, err := h.tokenizer.Detokenize(ctx, text, contextID)
	if err != nil {
		return "", fmt.Errorf("detokenize: %w", err)
	}
	return result, nil
}

// DetokenizationWarning describes a token left unresolved by strict detokenization.
type DetokenizationWarning = tokenizer.DetokenizationWarning

// DetokenizeStrict restores known whole tokens and reports unknown or malformed tokens.
// It returns ErrContextNotFound when the context is absent or expired.
func (h *Hasher) DetokenizeStrict(ctx context.Context, text, contextID string) (string, []DetokenizationWarning, error) {
	original, warnings, err := h.tokenizer.DetokenizeStrict(ctx, text, contextID)
	if err != nil {
		return "", nil, fmt.Errorf("detokenize: %w", err)
	}
	return original, warnings, nil
}

// DeleteContext removes all token mappings for a context (compliance/cleanup).
func (h *Hasher) DeleteContext(ctx context.Context, contextID string) error {
	return h.vault.DeleteContext(ctx, contextID)
}

// Ping checks that the selected contextual detector is reachable.
func (h *Hasher) Ping(ctx context.Context) error {
	return h.detector.Ping(ctx)
}

// ExpireOld removes contexts and tokens that have passed their TTL.
func (h *Hasher) ExpireOld(ctx context.Context) error {
	return h.vault.ExpireOld(ctx)
}

// PIITypes returns all supported PII type identifiers.
func PIITypes() []string {
	types := make([]string, len(detector.AllPIITypes))
	for i, t := range detector.AllPIITypes {
		types[i] = string(t)
	}
	return types
}

func generateContextID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
