package protocol

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/enterprise"
)

func scimPhoneNumbersPatch(operation, path string, raw any, explicitPath bool) (enterprise.SCIMPhonePatch, error) {
	patch := enterprise.SCIMPhonePatch{Operation: operation}
	if strings.EqualFold(path, "phoneNumbers") {
		if operation == "remove" {
			return patch, nil
		}
		invalid := "SCIM phoneNumbers must be an array"
		if operation == "add" && explicitPath {
			invalid = "SCIM phoneNumbers must be an array or a phone number object"
		}
		switch value := raw.(type) {
		case []any:
		case map[string]any:
			if operation != "add" || !explicitPath {
				return patch, apierr.New("invalid_request", invalid)
			}
			raw = []any{value}
		default:
			return patch, apierr.New("invalid_request", invalid)
		}
		data, err := json.Marshal(raw)
		if err != nil {
			return patch, apierr.New("invalid_request", "SCIM phoneNumbers are invalid")
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&patch.Numbers); err != nil {
			return patch, apierr.New("invalid_request", "SCIM phone number fields are invalid")
		}
		return patch, nil
	}
	start, end := strings.IndexByte(path, '['), strings.LastIndexByte(path, ']')
	if start < 0 || end <= start || len(path) > 4096 {
		return patch, apierr.New("invalid_filter", "SCIM phone number filter requires equality on type")
	}
	attribute, comparison, literal := splitSCIMComparison(path[start+1 : end])
	selector, ok := decodeSCIMFilterValue(literal)
	if !ok || selector == "" || !strings.EqualFold(attribute, "type") || !strings.EqualFold(comparison, "eq") {
		return patch, apierr.New("invalid_filter", "SCIM phone number filter requires equality on type")
	}
	patch.Selector = selector
	suffix := path[end+1:]
	if operation == "remove" && suffix == "" {
		return patch, nil
	}
	if operation == "replace" && suffix == "" {
		fields, err := scimContactFields(raw)
		patch.Fields = fields
		return patch, err
	}
	if fields, handled, err := scimContactSubattribute(operation, suffix, raw); handled {
		patch.Fields = fields
		return patch, err
	}
	if !strings.EqualFold(suffix, ".value") {
		return patch, apierr.New("scim_invalid_path", "SCIM phone number PATCH path is invalid")
	}
	value, ok := raw.(string)
	if !ok || operation == "remove" {
		return patch, apierr.New("invalid_request", "SCIM phone number PATCH value is invalid")
	}
	patch.Numbers = []enterprise.SCIMPhoneNumber{{Value: value}}
	return patch, nil
}
