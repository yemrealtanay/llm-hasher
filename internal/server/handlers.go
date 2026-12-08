package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/yemrealtanay/llm-hasher/pkg/hasher"
)

// ── Request / Response types ──────────────────────────────────────────────────

const (
	maxBodyBytes  = 512 * 1024
	maxBatchItems = 16
)

type tokenizeRequest struct {
	Text      string `json:"text"`
	ContextID string `json:"context_id,omitempty"`
	// TTL in duration string (e.g. "24h"). "0" or omitted = use server default.
	TTL string `json:"ttl,omitempty"`
}

type tokenizeResponse struct {
	TokenizedText string           `json:"tokenized_text"`
	ContextID     string           `json:"context_id"`
	Entities      []entityResponse `json:"entities,omitempty"`
}

type entityResponse struct {
	Token   string `json:"token"`
	PIIType string `json:"pii_type"`
}

type detokenizeRequest struct {
	Text      string `json:"text"`
	ContextID string `json:"context_id"`
	Strict    bool   `json:"strict,omitempty"`
}

type detokenizeResponse struct {
	OriginalText string                         `json:"original_text"`
	Warnings     []hasher.DetokenizationWarning `json:"detokenization_warnings,omitempty"`
}

type batchTokenizeRequest struct {
	Items []tokenizeRequest `json:"items"`
}

type batchTokenizeResponse struct {
	Items []tokenizeResponse `json:"items"`
}

type errResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// ── Handlers ─────────────────────────────────────────────────────────────────

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if err := s.hasher.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "not_ready", "detector not ready")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleTokenize(w http.ResponseWriter, r *http.Request) {
	var req tokenizeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Text == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "text is required")
		return
	}

	expiresAt, err := s.parseTTL(req.TTL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errResponse{Error: err.Error(), Code: "invalid_ttl"})
		return
	}
	if !s.acquireTokenize(w) {
		return
	}
	defer func() { <-s.tokenizeSlots }()
	result, err := s.hasher.Tokenize(r.Context(), req.Text, req.ContextID, expiresAt)
	if err != nil {
		writeOperationError(w, err)
		return
	}

	resp := tokenizeResponse{
		TokenizedText: result.Text,
		ContextID:     result.ContextID,
		Entities:      toEntityResponses(result.Entities),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTokenizeBatch(w http.ResponseWriter, r *http.Request) {
	var req batchTokenizeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Items) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "items must not be empty")
		return
	}

	if len(req.Items) > maxBatchItems {
		writeError(w, http.StatusRequestEntityTooLarge, "batch_too_large", "batch may contain at most 16 items")
		return
	}
	expiries := make([]*time.Time, len(req.Items))
	for i, item := range req.Items {
		if item.Text == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "text is required")
			return
		}
		expiry, err := s.parseTTL(item.TTL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errResponse{Error: err.Error(), Code: "invalid_ttl"})
			return
		}
		expiries[i] = expiry
	}
	if !s.acquireTokenize(w) {
		return
	}
	defer func() { <-s.tokenizeSlots }()

	results := make([]tokenizeResponse, len(req.Items))
	errs := make([]error, len(req.Items))

	var wg sync.WaitGroup
	for i, item := range req.Items {
		wg.Add(1)
		go func(i int, item tokenizeRequest) {
			defer wg.Done()
			result, err := s.hasher.Tokenize(r.Context(), item.Text, item.ContextID, expiries[i])
			if err != nil {
				errs[i] = err
				return
			}
			results[i] = tokenizeResponse{
				TokenizedText: result.Text,
				ContextID:     result.ContextID,
				Entities:      toEntityResponses(result.Entities),
			}
		}(i, item)
	}
	wg.Wait()

	// Collect first error
	for _, err := range errs {
		if err != nil {
			writeOperationError(w, err)
			return
		}
	}

	writeJSON(w, http.StatusOK, batchTokenizeResponse{Items: results})
}

func (s *Server) handleDetokenize(w http.ResponseWriter, r *http.Request) {
	var req detokenizeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Text == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "text is required")
		return
	}
	if req.ContextID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "context_id is required")
		return
	}

	var resp detokenizeResponse
	var err error
	if req.Strict {
		resp.OriginalText, resp.Warnings, err = s.hasher.DetokenizeStrict(r.Context(), req.Text, req.ContextID)
	} else {
		resp.OriginalText, err = s.hasher.Detokenize(r.Context(), req.Text, req.ContextID)
	}
	if err != nil {
		writeOperationError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteContext(w http.ResponseWriter, r *http.Request) {
	contextID := chi.URLParam(r, "contextID")
	if contextID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "context_id is required")
		return
	}

	if err := s.hasher.DeleteContext(r.Context(), contextID); err != nil {
		writeOperationError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func (s *Server) acquireTokenize(w http.ResponseWriter) bool {
	select {
	case s.tokenizeSlots <- struct{}{}:
		return true
	default:
		writeError(w, http.StatusServiceUnavailable, "service_busy", "tokenization capacity reached")
		return false
	}
}

func writeOperationError(w http.ResponseWriter, err error) {
	var timeout net.Error
	switch {
	case errors.Is(err, hasher.ErrContextNotFound):
		writeError(w, http.StatusNotFound, "context_not_found", "context not found")
	case errors.Is(err, hasher.ErrDetectorBusy):
		writeError(w, http.StatusServiceUnavailable, "detector_busy", "detector capacity reached")
	case errors.Is(err, hasher.ErrDetection):
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
			writeError(w, http.StatusGatewayTimeout, "detector_timeout", "detector timed out")
			return
		}
		writeError(w, http.StatusBadGateway, "detector_error", "detector failed")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errResponse{Error: message, Code: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	err := decoder.Decode(v)
	if err == nil {
		err = decoder.Decode(new(json.RawMessage))
		if err == io.EOF {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds 512 KiB")
	} else {
		writeError(w, http.StatusBadRequest, "invalid_json", "expected a single JSON request")
	}
	return false
}

func toEntityResponses(entities []hasher.DetectedEntity) []entityResponse {
	resp := make([]entityResponse, len(entities))
	for i, e := range entities {
		resp[i] = entityResponse{Token: e.Token, PIIType: e.PIIType}
	}
	return resp
}

// parseTTL converts a duration string to *time.Time (expiry).
// "0" or "" selects the configured default.
func (s *Server) parseTTL(ttl string) (*time.Time, error) {
	if ttl == "" || ttl == "0" {
		return nil, nil
	}
	d, err := time.ParseDuration(ttl)
	if err != nil || d < time.Millisecond {
		return nil, errors.New("ttl must be a duration of at least 1ms")
	}
	if s.maxTTL > 0 && d > s.maxTTL {
		return nil, errors.New("ttl exceeds the configured maximum")
	}
	t := time.Now().Add(d)
	return &t, nil
}
