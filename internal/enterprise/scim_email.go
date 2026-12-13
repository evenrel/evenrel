package enterprise

import (
	"encoding/json"
	"net/mail"
	"slices"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
)

// SCIMEmail is directory profile data. It cannot establish account identity.
type SCIMEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Display string `json:"display,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type SCIMEmailPatch struct {
	Operation string
	Selector  string // A nonempty value selects emails by type.
	Addresses []SCIMEmail
	Fields    *SCIMContactFields
}

type SCIMContactFields struct {
	Value   *string
	Type    *string
	Display *string
	Primary *bool
}

func validSCIMProfileType(value string) bool {
	return len(value) <= 64 && !strings.ContainsAny(value, " \t\r\n") && ValidSCIMProfileText(value)
}

func normalizeSCIMEmail(address SCIMEmail) (SCIMEmail, error) {
	address.Value = strings.ToLower(strings.TrimSpace(address.Value))
	address.Type = strings.ToLower(strings.TrimSpace(address.Type))
	parsed, err := mail.ParseAddress(address.Value)
	if err != nil || parsed.Address != address.Value || !ValidSCIMUserName(address.Value) ||
		!validSCIMProfileType(address.Type) || !ValidSCIMProfileText(address.Display) {
		return SCIMEmail{}, apierr.New("invalid_request", "SCIM email fields are invalid")
	}
	return address, nil
}

func normalizeSCIMEmails(input, previous []SCIMEmail) ([]SCIMEmail, error) {
	if len(input) > 16 {
		return nil, apierr.New("invalid_request", "SCIM emails accepts at most 16 addresses")
	}
	// Previously accepted values may remain, but their count cannot grow.
	legacy := make(map[string]int, len(previous))
	for _, address := range previous {
		if !validSCIMWritableUserName(address.Value) {
			legacy[address.Value]++
		}
	}
	result := make([]SCIMEmail, 0, len(input))
	seen := make(map[[2]string]bool, len(input))
	primary := false
	for _, item := range input {
		address, err := normalizeSCIMEmail(item)
		if err != nil {
			return nil, err
		}
		if !validSCIMWritableUserName(address.Value) {
			if legacy[address.Value] == 0 {
				return nil, apierr.New("invalid_request", "SCIM email fields are invalid")
			}
			legacy[address.Value]--
		}
		key := [2]string{address.Type, address.Value}
		if seen[key] || primary && address.Primary {
			return nil, apierr.New("invalid_request", "SCIM emails contain duplicate addresses or more than one primary address")
		}
		seen[key] = true
		primary = primary || address.Primary
		result = append(result, address)
	}
	return result, nil
}

func encodeSCIMEmails(input []SCIMEmail, patches []SCIMEmailPatch, previous []SCIMEmail) ([]byte, error) {
	result, err := normalizeSCIMEmails(input, previous)
	if err != nil {
		return nil, err
	}
	for _, patch := range patches {
		addresses, err := normalizeSCIMEmails(patch.Addresses, previous)
		if err != nil {
			return nil, err
		}
		if patch.Selector != "" && patch.Fields != nil {
			result, err = replaceSCIMEmailFields(result, strings.ToLower(patch.Selector), *patch.Fields, patch.Operation == "remove")
			if err != nil {
				return nil, err
			}
		} else if patch.Selector != "" {
			result, err = patchSCIMEmailType(result, strings.ToLower(patch.Selector), patch.Operation, addresses)
			if err != nil {
				return nil, err
			}
		} else {
			switch patch.Operation {
			case "remove", "replace":
				result = addresses
			case "add":
				result = addSCIMEmails(result, addresses)
			default:
				return nil, apierr.New("invalid_request", "SCIM emails operation is unsupported")
			}
		}
		result, err = normalizeSCIMEmails(result, previous)
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(result)
}

func replaceSCIMEmailFields(result []SCIMEmail, kind string, fields SCIMContactFields, allowMissing bool) ([]SCIMEmail, error) {
	if !validSCIMProfileType(kind) {
		return nil, apierr.New("invalid_filter", "SCIM email type is invalid")
	}
	indices := make([]int, 0, len(result))
	for i, address := range result {
		if address.Type == kind {
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		if allowMissing {
			return result, nil
		}
		return nil, apierr.New("scim_no_target", "SCIM email type does not match an address")
	}
	if fields.Primary != nil && *fields.Primary {
		if len(indices) > 1 {
			return nil, apierr.New("invalid_request", "multiple addresses cannot all be primary")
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

func addSCIMEmails(result, additions []SCIMEmail) []SCIMEmail {
	for _, address := range additions {
		if address.Primary {
			for i := range result {
				result[i].Primary = false
			}
		}
		index := slices.IndexFunc(result, func(existing SCIMEmail) bool {
			return existing.Type == address.Type && existing.Value == address.Value
		})
		if index < 0 {
			result = append(result, address)
		} else if address.Primary {
			result[index].Primary = true
		}
	}
	return result
}

func patchSCIMEmailType(result []SCIMEmail, kind, operation string, addresses []SCIMEmail) ([]SCIMEmail, error) {
	if !validSCIMProfileType(kind) {
		return nil, apierr.New("invalid_filter", "SCIM email type is invalid")
	}
	if operation == "remove" {
		return slices.DeleteFunc(result, func(address SCIMEmail) bool { return address.Type == kind }), nil
	}
	if len(addresses) != 1 || operation != "add" && operation != "replace" {
		return nil, apierr.New("invalid_request", "SCIM email update requires one address")
	}
	index := -1
	for i, address := range result {
		if address.Type == kind {
			if index >= 0 {
				return nil, apierr.New("invalid_request", "SCIM email type matches multiple addresses")
			}
			index = i
		}
	}
	if index < 0 {
		if operation == "add" {
			return append(result, SCIMEmail{Value: addresses[0].Value, Type: kind}), nil
		}
		return nil, apierr.New("scim_no_target", "SCIM email type does not match an address")
	}
	result[index].Value = addresses[0].Value
	return result, nil
}
