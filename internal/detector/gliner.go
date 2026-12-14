package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yemrealtanay/llm-hasher/internal/requestid"
)

// DistilBERT and GLiNER use the same private detector protocol.
var errBatchUnsupported = errors.New("detector batch endpoint is unavailable")

type serviceRequest struct {
	Text      string    `json:"text"`
	Types     []PIIType `json:"types"`
	Threshold float64   `json:"threshold"`
}

type serviceEntity struct {
	Type       PIIType `json:"type"`
	Value      string  `json:"value"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Confidence float64 `json:"confidence"`
}

func (d *Detector) contextualTypes() []PIIType {
	var types []PIIType
	for _, piiType := range AllPIITypes {
		if d.enabled[piiType] && !regexDetectedTypes[piiType] {
			types = append(types, piiType)
		}
	}
	return types
}

func (d *Detector) detectWithService(ctx context.Context, text string) ([]PIIEntity, error) {
	types := d.contextualTypes()
	if len(types) == 0 {
		return nil, nil
	}
	payload := serviceRequest{Text: text, Types: types, Threshold: d.threshold}
	var result struct {
		Entities *[]serviceEntity `json:"entities"`
	}
	if err := d.postDetection(ctx, "/detect", payload, &result); err != nil {
		return nil, err
	}
	return d.validateEntities(text, result.Entities)
}

// BatchDetection is the detection result and error for one input in a batch.
type BatchDetection struct {
	Result DetectionResult
	Err    error
}

// DetectBatch preserves input order and document-relative offsets.
// It reports false when the caller should use individual detection instead.
func (d *Detector) DetectBatch(ctx context.Context, texts []string) ([]BatchDetection, bool) {
	types := d.contextualTypes()
	if len(texts) < 2 || len(texts) > 16 || d.serviceURL == "" || len(types) == 0 {
		return nil, false
	}

	results := make([]BatchDetection, len(texts))
	positions := make([]int, 0, len(texts))
	masked := make([]string, 0, len(texts))
	for i, text := range texts {
		entities := detectWithRegex(text, d.enabled)
		results[i].Result = DetectionResult{Text: text, Entities: entities}
		prepared := maskEntities(text, entities)
		if strings.TrimSpace(prepared) != "" {
			positions = append(positions, i)
			masked = append(masked, prepared)
		}
	}
	if len(masked) == 0 {
		return results, true
	}

	payload := struct {
		Texts     []string  `json:"texts"`
		Types     []PIIType `json:"types"`
		Threshold float64   `json:"threshold"`
	}{Texts: masked, Types: types, Threshold: d.threshold}
	var response struct {
		Entities []*[]serviceEntity `json:"entities"`
	}
	err := d.postDetection(ctx, "/detect/batch", payload, &response)
	if errors.Is(err, errBatchUnsupported) {
		// Keep the same public API usable with older detector deployments.
		return nil, false
	}
	if err == nil && len(response.Entities) != len(masked) {
		err = fmt.Errorf("detector returned %d result lists for %d texts", len(response.Entities), len(masked))
	}
	for j, i := range positions {
		if err != nil {
			results[i].Err = err
			continue
		}
		entities, validationErr := d.validateEntities(masked[j], response.Entities[j])
		if validationErr != nil {
			results[i].Err = validationErr
			continue
		}
		results[i].Result.Entities = deduplicateEntities(append(results[i].Result.Entities, entities...))
	}
	return results, true
}

func (d *Detector) postDetection(ctx context.Context, path string, payload, result any) (callErr error) {
	var status int
	id := requestid.FromContext(ctx)
	if id != "" {
		startedAt := time.Now()
		defer func() {
			outcome := "success"
			switch {
			case errors.Is(callErr, context.Canceled):
				outcome = "canceled"
			case errors.Is(callErr, context.DeadlineExceeded):
				outcome = "deadline_exceeded"
			case callErr != nil:
				outcome = "error"
			}
			// Preserve the original event name for existing log queries.
			slog.InfoContext(ctx, "gliner_request", "detector", d.serviceName,
				"request_id", id, "route", path, "status", status,
				"duration_ms", time.Since(startedAt).Milliseconds(), "outcome", outcome,
			)
		}()
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode detector request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.serviceURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build detector request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if id != "" {
		req.Header.Set(requestid.Header, id)
	}
	if d.serviceAPIToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.serviceAPIToken)
	}
	// Keep the transcript and service credentials on the configured detector endpoint.
	client := *d.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("detector request: %w", err)
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		return ErrBusy
	}
	if path == "/detect/batch" && resp.StatusCode == http.StatusNotFound {
		return errBatchUnsupported
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("detector returned HTTP %d", resp.StatusCode)
	}

	if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
		return fmt.Errorf("decode detector response: %w", err)
	}
	return nil
}

func (d *Detector) validateEntities(text string, result *[]serviceEntity) ([]PIIEntity, error) {
	if result == nil {
		return nil, fmt.Errorf("detector response did not include an entity list")
	}

	entities := make([]PIIEntity, 0, len(*result))
	for _, entity := range *result {
		if !d.enabled[entity.Type] || regexDetectedTypes[entity.Type] ||
			entity.Confidence < d.threshold || entity.Confidence > 1 ||
			entity.Start < 0 || entity.Start >= entity.End || entity.End > len(text) ||
			entity.Value != text[entity.Start:entity.End] {
			return nil, fmt.Errorf("detector returned an invalid entity")
		}
		entities = append(entities, PIIEntity(entity))
	}
	return entities, nil
}
