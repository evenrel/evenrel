package audit_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/evenrel/evenrel/internal/audit"
)

func TestAuditExportNeutralizesSpreadsheetFormulasWithoutChangingJSONL(t *testing.T) {
	dangerous := []string{
		"=1+2", "+2", "-3", "@SUM(1,2)", "\t1", "\r2", "\n3", " \t=4",
		"\ufeff+5", "\u200b@SUM(1,2)", "＝A1", "＋2", "－4", "＠A1",
	}
	values := append(slices.Clone(dangerous), "inv_123", "name,\"quoted\"\nsecond line", "客户审计")
	events := make([]audit.Event, len(values))
	for i, value := range values {
		events[i] = audit.Event{ID: "aud_export", ResourceID: value, OwnerChain: []audit.MemberSnapshot{}}
	}
	result, err := audit.EncodeExport(events, "csv")
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(result)).ReadAll()
	if err != nil || len(records) != len(events)+1 {
		t.Fatalf("CSV records=%d error=%v", len(records), err)
	}
	index := slices.Index(records[0], "resource_id")
	if index < 0 {
		t.Fatal("CSV resource ID column missing")
	}
	jsonl, err := audit.EncodeExport(events, "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(jsonl, []byte("\n"))
	if len(lines) != len(events)+1 || len(lines[len(events)]) != 0 {
		t.Fatal("JSONL contains a broken line or missing final newline")
	}
	for i, value := range values {
		expected := value
		if i < len(dangerous) {
			expected = "'" + value
		}
		if records[i+1][index] != expected {
			t.Fatalf("unexpected spreadsheet escaping for row %d", i)
		}
		var row audit.Event
		if err := json.Unmarshal(lines[i], &row); err != nil || row.ResourceID != value {
			t.Fatalf("JSONL changed row %d: %v", i, err)
		}
	}
}

func TestAuditExportRedactsSensitiveValuesAndRejectsPartialOutput(t *testing.T) {
	event := audit.Event{
		ID: "aud_export", ResourceID: "Bearer confidential-placeholder", ActorID: "hidden@example.test",
		RequestID: "ply_sk_credential-placeholder", UserID: "eyJtest.payload.signature",
		OwnerChain: []audit.MemberSnapshot{{MemberID: "mem_owner", SpaceID: "password=not-a-real-value"}},
		Metadata: json.RawMessage(`{"owner_chain_complete":true,"priority":"high","event_source":"application_reported",
			"api_key_id":"key_valid","token_prefix":"sensitive","request_digest":"untrusted-text",
			"nested":{"access_token":"hidden"},"subject_source":"Bearer hidden"}`),
	}
	for _, format := range []string{"csv", "jsonl"} {
		content, err := audit.EncodeExport([]audit.Event{event}, format)
		if err != nil {
			t.Fatal(err)
		}
		for _, hidden := range []string{"placeholder", "hidden", "signature", "not-a-real-value", "sensitive", "untrusted-text"} {
			if strings.Contains(string(content), hidden) {
				t.Fatalf("%s download included a sensitive value", format)
			}
		}
		for _, preserved := range []string{"mem_owner", "[redacted]", "key_valid", "high", "application_reported", "owner_chain_complete"} {
			if !strings.Contains(string(content), preserved) {
				t.Fatalf("%s download did not preserve %q", format, preserved)
			}
		}
		if event.OwnerChain[0].SpaceID != "password=not-a-real-value" {
			t.Fatal("export redaction changed the source snapshot")
		}
		invalid := audit.Event{Metadata: json.RawMessage(`{"invalid"`)}
		if output, err := audit.EncodeExport([]audit.Event{event, invalid}, format); err == nil || output != nil {
			t.Fatalf("%s returned partial data on encoding failure", format)
		}
	}
	if output, err := audit.EncodeExport(nil, "html"); err == nil || output != nil {
		t.Fatal("unexpected export format accepted")
	}
}
