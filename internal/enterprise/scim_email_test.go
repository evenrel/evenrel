package enterprise

import (
	"encoding/json"
	"testing"
)

func TestSCIMEmailLegacyValuesCannotBeExpanded(t *testing.T) {
	legacy := "bad\u0085@example.test"
	replacement := "bad\ufffd@example.test"
	previous := []SCIMEmail{{Value: legacy, Type: "work"}, {Value: legacy, Type: "home"}, {Value: replacement, Type: "other"}}
	for _, tc := range []struct {
		name     string
		input    []SCIMEmail
		previous []SCIMEmail
		wantOK   bool
	}{
		{"new international address", []SCIMEmail{{Value: "étudiant@example.test"}}, nil, true},
		{"preserve legacy occurrences", previous, previous, true},
		{"change legacy type", []SCIMEmail{{Value: legacy, Type: "changed"}}, previous, true},
		{"remove legacy occurrence", previous[:1], previous, true},
		{"add legacy occurrence", append(append([]SCIMEmail{}, previous...), SCIMEmail{Value: legacy, Type: "extra"}), previous, false},
		{"introduce different legacy value", []SCIMEmail{{Value: "other\u0085@example.test"}}, previous, false},
		{"reintroduce removed value", []SCIMEmail{{Value: legacy, Type: "work"}}, nil, false},
		{"new replacement character", []SCIMEmail{{Value: replacement}}, nil, false},
		{"invalid utf8", []SCIMEmail{{Value: "bad\xff@example.test"}}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := encodeSCIMEmails(tc.input, nil, tc.previous)
			if (err == nil) != tc.wantOK {
				t.Fatalf("email update error = %v, want success %t", err, tc.wantOK)
			}
		})
	}
}

func TestSCIMEmailLegacyPatchCanRepairAndRemove(t *testing.T) {
	previous := []SCIMEmail{{Value: "bad\u0085@example.test", Type: "work"}, {Value: "bad\ufffd@example.test", Type: "home"}}
	typeName := "office"
	repaired := "fixed@example.test"
	patches := []SCIMEmailPatch{
		{Operation: "replace", Selector: "work", Fields: &SCIMContactFields{Type: &typeName}},
		{Operation: "replace", Selector: "home", Addresses: []SCIMEmail{{Value: repaired}}},
		{Operation: "remove", Selector: "office"},
	}
	encoded, err := encodeSCIMEmails(previous, patches, previous)
	if err != nil {
		t.Fatal(err)
	}
	var got []SCIMEmail
	if err := json.Unmarshal(encoded, &got); err != nil || len(got) != 1 || got[0].Value != repaired || got[0].Type != "home" {
		t.Fatalf("repair and removal produced unexpected addresses: %s", encoded)
	}
}
