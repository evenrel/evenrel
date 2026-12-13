package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/evenrel/evenrel/internal/apierr"
)

type Export struct {
	Content    []byte
	NextCursor string
}

// Older rows and caller-provided identifiers may predate current write checks.
var sensitiveExportValue = regexp.MustCompile(`(?i)ply_[a-z]+_|eyj[\w-]+\.[\w-]+\.[\w-]+|(?:bearer|basic)\s+|(?:authorization|cookie|password|passwd|secret|token|api[_-]?key)\s*[:=]|\S+@\S+\.\S+`)
var exportMetadata = map[string]*regexp.Regexp{
	"api_key_id":     regexp.MustCompile(`^key_[a-zA-Z0-9_-]{1,124}$`),
	"event_source":   regexp.MustCompile(`^application_reported$`),
	"subject_source": regexp.MustCompile(`^(token|application_assertion)$`),
	"priority":       regexp.MustCompile(`^(low|medium|high|critical)$`),
	"request_digest": regexp.MustCompile(`^[0-9a-f]{64}$`),
}

func exportEvent(in Event) (Event, error) {
	for _, field := range []*string{
		&in.ID, &in.Plane, &in.CredentialType, &in.ActorType, &in.ActorID, &in.Action,
		&in.ResourceType, &in.ResourceID, &in.Outcome, &in.RequestID, &in.SpaceID,
		&in.ResourceGroupID, &in.MemberID, &in.MemberType, &in.UserID, &in.ApplicationID,
		&in.DecisionID, &in.DenyCode, &in.PermissionKey,
	} {
		if sensitiveExportValue.MatchString(*field) {
			*field = "[redacted]"
		}
	}
	in.OwnerChain = slices.Clone(in.OwnerChain)
	for i := range in.OwnerChain {
		owner := &in.OwnerChain[i]
		for _, field := range []*string{&owner.MemberID, &owner.MemberType, &owner.SpaceID} {
			if sensitiveExportValue.MatchString(*field) {
				*field = "[redacted]"
			}
		}
	}

	// Never copy arbitrary provider attributes, credential hints, or nested
	// application metadata into a portable audit download.
	var metadata map[string]any
	if len(in.Metadata) != 0 {
		if err := json.Unmarshal(in.Metadata, &metadata); err != nil {
			return Event{}, err
		}
	}
	safe := make(map[string]any)
	if complete, ok := metadata["owner_chain_complete"].(bool); ok {
		safe["owner_chain_complete"] = complete
	}
	for key, allowed := range exportMetadata {
		if value, ok := metadata[key].(string); ok && allowed.MatchString(value) && !sensitiveExportValue.MatchString(value) {
			safe[key] = value
		}
	}
	data, err := json.Marshal(safe)
	if err != nil {
		return Event{}, err
	}
	in.Metadata = data
	return in, nil
}

func csvCell(value string) string {
	// Quoting alone does not stop spreadsheet software interpreting formulas.
	trimmed := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
	if strings.IndexAny(trimmed, "=+-@＝＋－＠") == 0 || strings.IndexAny(value, "\t\r\n") == 0 {
		return "'" + value
	}
	return value
}

func EncodeExport(events []Event, format string) ([]byte, error) {
	var buf bytes.Buffer
	var csvWriter *csv.Writer
	switch format {
	case "csv":
		csvWriter = csv.NewWriter(&buf)
		if err := csvWriter.Write([]string{
			"id", "occurred_at", "plane", "credential_type", "actor_type", "actor_id",
			"action", "resource_type", "resource_id", "outcome", "request_id", "space_id",
			"resource_group_id", "member_id", "member_type", "user_id", "application_id",
			"owner_chain", "decision_id", "deny_code", "permission_key", "policy_version", "metadata",
		}); err != nil {
			return nil, err
		}
	case "jsonl":
	default:
		return nil, apierr.New("VALIDATION_FAILED", "audit export format must be csv or jsonl")
	}
	encoder := json.NewEncoder(&buf)
	for _, event := range events {
		row, err := exportEvent(event)
		if err != nil {
			return nil, err
		}
		if csvWriter == nil {
			if err := encoder.Encode(row); err != nil {
				return nil, err
			}
			continue
		}
		owners, err := json.Marshal(row.OwnerChain)
		if err != nil {
			return nil, err
		}
		record := []string{
			row.ID, row.OccurredAt.UTC().Format(time.RFC3339Nano), row.Plane, row.CredentialType, row.ActorType, row.ActorID,
			row.Action, row.ResourceType, row.ResourceID, row.Outcome, row.RequestID, row.SpaceID,
			row.ResourceGroupID, row.MemberID, row.MemberType, row.UserID, row.ApplicationID,
			string(owners), row.DecisionID, row.DenyCode, row.PermissionKey, strconv.FormatInt(row.PolicyVersion, 10), string(row.Metadata),
		}
		for i, field := range record {
			record[i] = csvCell(field)
		}
		if err := csvWriter.Write(record); err != nil {
			return nil, err
		}
	}
	if csvWriter != nil {
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
