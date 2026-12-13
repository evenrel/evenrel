package enterprise

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"

	"github.com/evenrel/evenrel/internal/apierr"
)

// SCIMPhoneNumber is directory profile data, not a verified recovery factor.
type SCIMPhoneNumber struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type SCIMPhonePatch struct {
	Operation string
	Selector  string
	Numbers   []SCIMPhoneNumber
	Fields    *SCIMContactFields
}

// scimCaseFold builds a PostgreSQL translate mapping for Unicode simple case
// folding, matching the rules used when checking existing phone numbers.
func scimCaseFold(value string) (string, string, string) {
	var folded, from, to strings.Builder
	seen := make(map[rune]bool)
	for _, r := range value {
		canonical := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			canonical = min(canonical, next)
		}
		folded.WriteRune(canonical)
		if seen[r] {
			continue
		}
		for current := r; ; current = unicode.SimpleFold(current) {
			seen[current] = true
			from.WriteRune(current)
			to.WriteRune(canonical)
			if unicode.SimpleFold(current) == r {
				break
			}
		}
	}
	return folded.String(), from.String(), to.String()
}

func normalizeSCIMPhoneNumbers(input []SCIMPhoneNumber) ([]SCIMPhoneNumber, error) {
	if len(input) > 16 {
		return nil, apierr.New("invalid_request", "SCIM phoneNumbers accepts at most 16 numbers")
	}
	result := make([]SCIMPhoneNumber, 0, len(input))
	primary := false
	for _, number := range input {
		number.Value = strings.TrimSpace(number.Value)
		number.Type = strings.ToLower(strings.TrimSpace(number.Type))
		if !strings.ContainsFunc(number.Value, unicode.IsDigit) || !ValidSCIMProfileText(number.Value) ||
			!validSCIMProfileType(number.Type) || !ValidSCIMProfileText(number.Display) {
			return nil, apierr.New("invalid_request", "SCIM phone number fields are invalid")
		}
		duplicate := slices.ContainsFunc(result, func(existing SCIMPhoneNumber) bool {
			return existing.Type == number.Type && strings.EqualFold(existing.Value, number.Value)
		})
		if duplicate || primary && number.Primary {
			return nil, apierr.New("invalid_request", "SCIM phoneNumbers contain duplicate numbers or more than one primary number")
		}
		primary = primary || number.Primary
		result = append(result, number)
	}
	return result, nil
}

func encodeSCIMPhoneNumbers(input []SCIMPhoneNumber, patches []SCIMPhonePatch) ([]byte, error) {
	result, err := normalizeSCIMPhoneNumbers(input)
	if err != nil {
		return nil, err
	}
	for _, patch := range patches {
		numbers, err := normalizeSCIMPhoneNumbers(patch.Numbers)
		if err != nil {
			return nil, err
		}
		if patch.Selector != "" && patch.Fields != nil {
			result, err = replaceSCIMPhoneFields(result, strings.ToLower(patch.Selector), *patch.Fields, patch.Operation == "remove")
			if err != nil {
				return nil, err
			}
		} else if patch.Selector != "" {
			result, err = patchSCIMPhoneType(result, strings.ToLower(patch.Selector), patch.Operation, numbers)
			if err != nil {
				return nil, err
			}
		} else {
			switch patch.Operation {
			case "remove", "replace":
				result = numbers
			case "add":
				result = addSCIMPhoneNumbers(result, numbers)
			default:
				return nil, apierr.New("invalid_request", "SCIM phoneNumbers operation is unsupported")
			}
		}
		result, err = normalizeSCIMPhoneNumbers(result)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(result)
}

func replaceSCIMPhoneFields(result []SCIMPhoneNumber, kind string, fields SCIMContactFields, allowMissing bool) ([]SCIMPhoneNumber, error) {
	if !validSCIMProfileType(kind) {
		return nil, apierr.New("invalid_filter", "SCIM phone number type is invalid")
	}
	indices := make([]int, 0, len(result))
	for i, number := range result {
		if number.Type == kind {
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		if allowMissing {
			return result, nil
		}
		return nil, apierr.New("scim_no_target", "SCIM phone number type does not match a number")
	}
	if fields.Primary != nil && *fields.Primary {
		if len(indices) > 1 {
			return nil, apierr.New("invalid_request", "multiple phone numbers cannot all be primary")
		}
		for i := range result {
			result[i].Primary = false
		}
	}
	for _, i := range indices {
		if fields.Value != nil {
			result[i].Value = *fields.Value
		}
		if fields.Type != nil {
			result[i].Type = *fields.Type
		}
		if fields.Display != nil {
			result[i].Display = *fields.Display
		}
		if fields.Primary != nil {
			result[i].Primary = *fields.Primary
		}
	}
	return result, nil
}

func addSCIMPhoneNumbers(result, additions []SCIMPhoneNumber) []SCIMPhoneNumber {
	for _, number := range additions {
		if number.Primary {
			for i := range result {
				result[i].Primary = false
			}
		}
		index := slices.IndexFunc(result, func(existing SCIMPhoneNumber) bool {
			return existing.Type == number.Type && strings.EqualFold(existing.Value, number.Value)
		})
		if index < 0 {
			result = append(result, number)
		} else if number.Primary {
			result[index].Primary = true
		}
	}
	return result
}

func patchSCIMPhoneType(result []SCIMPhoneNumber, kind, operation string, numbers []SCIMPhoneNumber) ([]SCIMPhoneNumber, error) {
	if !validSCIMProfileType(kind) {
		return nil, apierr.New("invalid_filter", "SCIM phone number type is invalid")
	}
	if operation == "remove" {
		return slices.DeleteFunc(result, func(number SCIMPhoneNumber) bool { return number.Type == kind }), nil
	}
	if len(numbers) != 1 || operation != "add" && operation != "replace" {
		return nil, apierr.New("invalid_request", "SCIM phone number update requires one number")
	}
	index := -1
	for i, number := range result {
		if number.Type == kind {
			if index >= 0 {
				return nil, apierr.New("invalid_request", "SCIM phone number type matches multiple numbers")
			}
			index = i
		}
	}
	if index < 0 {
		if operation == "add" {
			return append(result, SCIMPhoneNumber{Value: numbers[0].Value, Type: kind}), nil
		}
		return nil, apierr.New("scim_no_target", "SCIM phone number type does not match a number")
	}
	result[index].Value = numbers[0].Value
	return result, nil
}
