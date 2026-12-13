package protocol

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/enterprise"
)

func scimEmailsPatch(operation, path string, raw any, explicitPath bool) (enterprise.SCIMEmailPatch, error) {
	patch := enterprise.SCIMEmailPatch{Operation: operation}
	if strings.EqualFold(path, "emails") {
		if operation == "remove" {
			return patch, nil
		}
		invalid := "SCIM emails must be an array"
		if operation == "add" && explicitPath {
			invalid = "SCIM emails must be an array or an email object"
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
			return patch, apierr.New("invalid_request", "SCIM emails are invalid")
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&patch.Addresses); err != nil {
			return patch, apierr.New("invalid_request", "SCIM email fields are invalid")
		}
		return patch, nil
	}
	start, end := strings.IndexByte(path, '['), strings.LastIndexByte(path, ']')
	if start < 0 || end <= start || len(path) > 4096 {
		return patch, apierr.New("invalid_filter", "SCIM email filter requires equality on type")
	}
	attribute, comparison, literal := splitSCIMComparison(path[start+1 : end])
	selector, ok := decodeSCIMFilterValue(literal)
	if !ok || selector == "" || !strings.EqualFold(attribute, "type") || !strings.EqualFold(comparison, "eq") {
		return patch, apierr.New("invalid_filter", "SCIM email filter requires equality on type")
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
		return patch, apierr.New("scim_invalid_path", "SCIM email PATCH path is invalid")
	}
	value, ok := raw.(string)
	if !ok || operation == "remove" {
		return patch, apierr.New("invalid_request", "SCIM email PATCH value is invalid")
	}
	patch.Addresses = []enterprise.SCIMEmail{{Value: value}}
	return patch, nil
}

func scimContactSubattribute(operation, suffix string, raw any) (*enterprise.SCIMContactFields, bool, error) {
	name := strings.ToLower(suffix)
	if name != ".type" && name != ".display" && name != ".primary" {
		return nil, false, nil
	}
	if operation == "remove" {
		if name == ".primary" {
			raw = false
		} else {
			raw = ""
		}
	}
	fields, err := scimContactFields(map[string]any{name[1:]: raw})
	return fields, true, err
}

func scimContactFields(raw any) (*enterprise.SCIMContactFields, error) {
	object, ok := raw.(map[string]any)
	if !ok || len(object) == 0 {
		return nil, apierr.New("invalid_request", "SCIM contact replacement must be an object")
	}
	fields := &enterprise.SCIMContactFields{}
	seen := make(map[string]bool, len(object))
	for key, value := range object {
		name := strings.ToLower(key)
		if seen[name] {
			return nil, apierr.New("invalid_request", "SCIM contact field is duplicated")
		}
		seen[name] = true
		switch name {
		case "value", "type", "display":
			text, ok := value.(string)
			if !ok {
				return nil, apierr.New("invalid_request", "SCIM contact field must be a string")
			}
			switch name {
			case "value":
				fields.Value = &text
			case "type":
				fields.Type = &text
			case "display":
				fields.Display = &text
			}
		case "primary":
			primary, ok := value.(bool)
			if !ok {
				return nil, apierr.New("invalid_request", "SCIM contact primary must be a boolean")
			}
			fields.Primary = &primary
		default:
			return nil, apierr.New("invalid_request", "SCIM contact field is unsupported")
		}
	}
	return fields, nil
}
