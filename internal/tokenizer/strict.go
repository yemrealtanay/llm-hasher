package tokenizer

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/yemrealtanay/llm-hasher/internal/detector"
)

// DetokenizationWarning identifies an input token that strict detokenization left unresolved.
type DetokenizationWarning struct {
	Token  string `json:"token"`
	Reason string `json:"reason"`
}

var tokenCandidatePattern = func() *regexp.Regexp {
	types := make([]string, 0, len(detector.AllPIITypes))
	for _, piiType := range detector.AllPIITypes {
		types = append(types, regexp.QuoteMeta(string(piiType)))
	}
	return regexp.MustCompile(`(?i)(?:^|[^a-z0-9])((?:` + strings.Join(types, "|") + `)_([a-z0-9_]*(?:-[a-z0-9_]+)*))`)
}()

var tokenPayloadPattern = regexp.MustCompile(fmt.Sprintf(`^[a-z0-9]{%d}_[a-f0-9]{%d}$`, tokenContextLength, 2*tokenRandomBytes))

// DetokenizeStrict replaces known whole tokens and reports unresolved token-like input.
func (t *Tokenizer) DetokenizeStrict(ctx context.Context, text, contextID string) (string, []DetokenizationWarning, error) {
	records, err := t.vault.ListByContext(ctx, contextID)
	if err != nil {
		return "", nil, fmt.Errorf("list context tokens: %w", err)
	}

	values := make(map[string]string, len(records))
	for _, record := range records {
		values[strings.ToLower(record.Token)] = record.ValueOf()
	}

	// Scan the input, so a restored value that happens to look like a token is never scanned again.
	contextShort := sanitizeContextShort(contextID)
	var output strings.Builder
	var warnings []DetokenizationWarning
	seen := make(map[string]struct{})
	last := 0
	for _, match := range tokenCandidatePattern.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[2], match[3]
		token := text[start:end]
		payload := strings.ToLower(text[match[4]:match[5]])
		// Ordinary type-prefixed labels like email_address are not token candidates.
		if !strings.ContainsAny(payload, "_-") && payload != contextShort {
			continue
		}

		output.WriteString(text[last:start])
		last = end
		if tokenPayloadPattern.MatchString(payload) {
			if value, found := values[strings.ToLower(token)]; found {
				output.WriteString(value)
				continue
			}
			warnings = appendTokenWarning(warnings, seen, token, "token_not_in_vault")
		} else {
			warnings = appendTokenWarning(warnings, seen, token, "malformed_token")
		}
		output.WriteString(token)
	}

	output.WriteString(text[last:])
	return output.String(), warnings, nil
}

func appendTokenWarning(warnings []DetokenizationWarning, seen map[string]struct{}, token, reason string) []DetokenizationWarning {
	if _, exists := seen[token]; exists {
		return warnings
	}
	seen[token] = struct{}{}
	return append(warnings, DetokenizationWarning{Token: token, Reason: reason})
}
