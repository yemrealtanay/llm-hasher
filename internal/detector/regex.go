package detector

import (
	"regexp"
)

// regexRule maps a PIIType to a compiled regex. ValueGroup selects the sensitive span within a match.
type regexRule struct {
	Type       PIIType
	Pattern    *regexp.Regexp
	ValueGroup int
	Valid      func(string) bool
}

const bankSpace = `[ \t\x{00a0}\x{202f}]`
const labelSeparator = bankSpace + `*(?:is\b` + bankSpace + `*)?[:=#-]?` + bankSpace + `*`
const identifierEnd = `(?:$|[^\p{L}\p{N}_-])`

var regexRules = []regexRule{
	{
		Type: PIITypeCreditCard,
		// Visa, MC, Amex, Discover — with optional spaces or dashes
		Pattern: regexp.MustCompile(`\b(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{3,4}\b`),
	},
	{
		Type:    PIITypeEmail,
		Pattern: regexp.MustCompile(`\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`),
	},
	{
		Type:       PIITypePassport,
		Pattern:    regexp.MustCompile(`(?i)\bpassport[ \t]+(?:number|no)\b\.?` + labelSeparator + `([a-z0-9]{7,9})` + identifierEnd),
		ValueGroup: 1,
		Valid:      containsDigit,
	},
	{
		Type:       PIITypeNationalID,
		Pattern:    regexp.MustCompile(`(?i)\bnational[ \t]+(?:id|identification)[ \t]+(?:number|no)\b\.?` + labelSeparator + `([0-9]{7,14})` + identifierEnd),
		ValueGroup: 1,
	},
	{
		Type:       PIITypeNationalID,
		Pattern:    regexp.MustCompile(`(?i)\b(?:ssn|social[ \t]+security[ \t]+number)\b` + labelSeparator + `([0-9]{3}-[0-9]{2}-[0-9]{4})` + identifierEnd),
		ValueGroup: 1,
	},
	{
		Type: PIITypeBankAccount,
		// GB IBAN: country code, two check digits, four bank letters, and fourteen digits.
		Pattern: regexp.MustCompile(`(?i)\bGB(?:` + bankSpace + `*[0-9]){2}(?:` + bankSpace + `*[A-Z]){4}(?:` + bankSpace + `*[0-9]){14}\b`),
	},
	{
		Type: PIITypeBankAccount,
		// IBAN: up to 34 alphanumeric chars, country code + check digits
		Pattern: regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b`),
	},
	{
		Type: PIITypeBankAccount,
		// Match the label for context and replace only the sort code.
		Pattern:    regexp.MustCompile(`(?i)\bsort` + bankSpace + `+code\b` + labelSeparator + `([0-9]{2}(?:` + bankSpace + `*-?` + bankSpace + `*[0-9]{2}){2})\b`),
		ValueGroup: 1,
	},
	{
		Type:       PIITypeBankAccount,
		Pattern:    regexp.MustCompile(`(?i)\b(?:account` + bankSpace + `+(?:number\b|no\b\.?)|a/c\b)` + labelSeparator + `([0-9](?:` + bankSpace + `*[0-9]){7})\b`),
		ValueGroup: 1,
	},
	{
		Type: PIITypePhoneNumber,
		// International and local formats: +90 555 123 45 67, (212) 555-1234, etc.
		// Leave trailing separators intact so the vault token stays separate from the next word.
		Pattern: regexp.MustCompile(`(?:\+?[\d]{1,3}[\s\-.]?)?\(?\d{2,4}\)?[\s\-.]?\d{3,4}[\s\-.]?\d{2,4}(?:[\s\-.]?\d{1,4})?\b`),
	},
	{
		Type: PIITypeIPAddress,
		// IPv4
		Pattern: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`),
	},
}

// detectWithRegex runs all regex rules against text and returns found entities.
// Earlier rules take precedence when matches overlap.
func detectWithRegex(text string, enabledTypes map[PIIType]bool) []PIIEntity {
	var entities []PIIEntity

	for _, rule := range regexRules {
		if enabledTypes != nil && !enabledTypes[rule.Type] {
			continue
		}
		matchText := text
		if rule.Type == PIITypePhoneNumber {
			// Keep established spans out of the phone scan without changing source offsets.
			matchText = maskEntities(text, entities)
		}
		for _, match := range rule.Pattern.FindAllStringSubmatchIndex(matchText, -1) {
			start, end := match[2*rule.ValueGroup], match[2*rule.ValueGroup+1]
			value := text[start:end]
			if rule.Valid != nil && !rule.Valid(value) {
				continue
			}
			// Basic sanity: credit cards need at least 15 digits
			if rule.Type == PIITypeCreditCard && len(extractDigits(value)) < 15 {
				continue
			}
			// Phone numbers need at least 7 digits to avoid false positives
			if rule.Type == PIITypePhoneNumber && len(extractDigits(value)) < 7 {
				continue
			}
			entities = append(entities, PIIEntity{
				Type:       rule.Type,
				Value:      value,
				Start:      start,
				End:        end,
				Confidence: 1.0,
			})
		}
	}

	return deduplicateEntities(entities)
}

func containsDigit(value string) bool {
	for i := range len(value) {
		if value[i] >= '0' && value[i] <= '9' {
			return true
		}
	}
	return false
}

func extractDigits(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			out = append(out, s[i])
		}
	}
	return string(out)
}

// deduplicateEntities removes overlapping spans, keeping the first occurrence.
func deduplicateEntities(entities []PIIEntity) []PIIEntity {
	result := make([]PIIEntity, 0, len(entities))
	for _, e := range entities {
		overlaps := false
		for _, r := range result {
			if e.Start < r.End && e.End > r.Start {
				overlaps = true
				break
			}
		}
		if !overlaps {
			result = append(result, e)
		}
	}
	return result
}
