package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type glinerRequest struct {
	Text      string    `json:"text"`
	Types     []PIIType `json:"types"`
	Threshold float64   `json:"threshold"`
}

type glinerEntity struct {
	Type       PIIType `json:"type"`
	Value      string  `json:"value"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Confidence float64 `json:"confidence"`
}

func (d *Detector) detectWithGLiNER(ctx context.Context, text string) ([]PIIEntity, error) {
	payload := glinerRequest{Text: text, Threshold: d.threshold}
	for _, piiType := range AllPIITypes {
		if d.enabled[piiType] && !regexDetectedTypes[piiType] {
			payload.Types = append(payload.Types, piiType)
		}
	}
	if len(payload.Types) == 0 {
		return nil, nil
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode GLiNER request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.glinerURL+"/detect", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build GLiNER request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if d.glinerAPIToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.glinerAPIToken)
	}
	// Keep the transcript and service credentials on the configured detector endpoint.
	client := *d.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GLiNER request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		return nil, ErrBusy
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GLiNER returned HTTP %d", resp.StatusCode)
	}

	var result struct {
		Entities *[]glinerEntity `json:"entities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode GLiNER response: %w", err)
	}
	if result.Entities == nil {
		return nil, fmt.Errorf("GLiNER response did not include an entity list")
	}

	entities := make([]PIIEntity, 0, len(*result.Entities))
	for _, entity := range *result.Entities {
		if !d.enabled[entity.Type] || regexDetectedTypes[entity.Type] ||
			entity.Confidence < d.threshold || entity.Confidence > 1 ||
			entity.Start < 0 || entity.Start >= entity.End || entity.End > len(text) ||
			entity.Value != text[entity.Start:entity.End] {
			return nil, fmt.Errorf("GLiNER returned an invalid entity")
		}
		entities = append(entities, PIIEntity(entity))
	}
	return entities, nil
}
