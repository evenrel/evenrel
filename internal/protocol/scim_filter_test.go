package protocol

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/enterprise"
	"github.com/google/go-cmp/cmp"
)

func TestSCIMConjunctiveCollectionFilters(t *testing.T) {
	enabled := true
	for _, tc := range []struct {
		name       string
		attribute  string
		expression string
		want       enterprise.SCIMCollectionFilter
	}{
		{"user profile", "userName", `EmAiLs.VaLuE EQ "ALICE@EXAMPLE.TEST" AnD active eq true`, enterprise.SCIMCollectionFilter{Email: "alice@example.test", Active: &enabled}},
		{"title profile", "userName", `TiTlE EQ "Research and Engineering" and active eq true`, enterprise.SCIMCollectionFilter{Title: "Research and Engineering", Active: &enabled}},
		{"phone profile", "userName", `PhOnEnUmBeRs.VaLuE EQ "TEL:+1-202-555-0100" and active eq true`, enterprise.SCIMCollectionFilter{Phone: "TEL:+1-202-555-0100", Active: &enabled}},
		{"contact types", "userName", `emails.type eq "WORK" and phoneNumbers.type eq "mobile"`, enterprise.SCIMCollectionFilter{EmailType: "WORK", PhoneType: "mobile"}},
		{"contact valuePath", "userName", `emails[type eq "work" and value eq "ALICE@EXAMPLE.TEST"] and active eq true`, enterprise.SCIMCollectionFilter{EmailPathType: "work", EmailPathValue: "alice@example.test", Active: &enabled}},
		{"quoted valuePath operator", "userName", `phoneNumbers[value eq "123 and 456" and type eq "work"]`, enterprise.SCIMCollectionFilter{PhonePathType: "work", PhonePathValue: "123 and 456"}},
		{"contact presence", "userName", `emails.value pr and phoneNumbers.value PR`, enterprise.SCIMCollectionFilter{Present: []string{"emails.value", "phonenumbers.value"}}},
		{"name presence", "userName", `name.GIVENNAME pr and active eq true`, enterprise.SCIMCollectionFilter{Present: []string{"name.givenName"}, Active: &enabled}},
		{"member presence", "displayName", `members pr and displayName sw "Ops"`, enterprise.SCIMCollectionFilter{Present: []string{"members"}, DisplayNameMatch: "sw", DisplayNameFragment: "Ops"}},
		{"qualified user", "userName", scimUser + `:id eq "user-1" and ` + scimUser + `:groups.value eq "group-1"`, enterprise.SCIMCollectionFilter{ID: "user-1", GroupResourceID: "group-1"}},
		{"quoted operator", "userName", `displayName eq "A \"and\" B" and externalId eq "one and two"`, enterprise.SCIMCollectionFilter{DisplayName: `A "and" B`, ExternalID: "one and two"}},
		{"quoted username", "userName", `userName eq "\"quoted\"@example.test" and active eq true`, enterprise.SCIMCollectionFilter{Name: `"quoted"@example.test`, Active: &enabled}},
		{"user display substring", "userName", `displayName co "and" and active eq true`, enterprise.SCIMCollectionFilter{DisplayNameFragment: "and", DisplayNameMatch: "co", Active: &enabled}},
		{"group display substring", "displayName", `displayName co "ops" and id eq "group-1"`, enterprise.SCIMCollectionFilter{DisplayNameFragment: "ops", DisplayNameMatch: "co", ID: "group-1"}},
		{"user display prefix", "userName", `displayName SW "and" and active eq true`, enterprise.SCIMCollectionFilter{DisplayNameFragment: "and", DisplayNameMatch: "sw", Active: &enabled}},
		{"group display suffix", "displayName", `id eq "group-1" and displayName Ew "ops"`, enterprise.SCIMCollectionFilter{DisplayNameFragment: "ops", DisplayNameMatch: "ew", ID: "group-1"}},
		{"group membership", "displayName", `members.value eq "user-1" AND displayName eq "Operators"`, enterprise.SCIMCollectionFilter{MemberUserID: "user-1", Name: "Operators"}},
		{"member valuePath", "displayName", `MeMbErS[VaLuE EQ "A] and B"] and id eq "group-1"`, enterprise.SCIMCollectionFilter{MemberUserID: "A] and B", ID: "group-1"}},
		{"group valuePath", "userName", `groups[value eq "Group-1"] and active eq true`, enterprise.SCIMCollectionFilter{GroupResourceID: "Group-1", Active: &enabled}},
		{"group qualified", "displayName", scimGroup + `:externalId eq "one" and id eq "group-1"`, enterprise.SCIMCollectionFilter{ExternalID: "one", ID: "group-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseSCIMCollectionFilter(tc.expression, tc.attribute)
			if err != nil || !cmp.Equal(got, tc.want) {
				t.Fatalf("conjunction did not preserve all predicates: %v", err)
			}
		})
	}
	for _, expression := range []string{
		`id eq "x" and id eq "y"`,
		`active eq true and active eq false`,
		`title eq "Officer" and TiTLE eq "Auditor"`,
		`title eq "Officer" and TiTLE pr`,
		`name.givenName pr and ` + scimUser + `:NAME.GIVENNAME PR`,
		`groups.value pr and groups[value eq "staff"]`,
		`members.value pr`,
		`name pr true`,
		`phonenumbers.another pr`,
		`emails.value pr and emails.value eq "a@example.test"`,
		`phoneNumbers.value pr and phoneNumbers.value pr`,
		`phoneNumbers.value pr and phoneNumbers.value eq "123"`,
		`phoneNumbers.value eq "123" and phoneNumbers.value pr`,
		`emails.type eq "work" and emails.type eq "home"`,
		`phoneNumbers.type eq "work" and phoneNumbers.type eq "mobile"`,
		`emails[type eq "work"] and emails[value eq "a@example.test"]`,
		`id eq "x" and`,
		`id eq "x" and  and active eq true`,
		`id eq "x" and userName sw "x"`,
		`displayName ew "a" and displayName sw "b"`,
		`displayName ew "a" and displayName co "b"`,
		`displayName eq "a" and displayName ew "b"`,
		`displayName sw ""`,
		`displayName eq "alpha" and displayName co "a"`,
		`displayName co "a" and displayName eq "alpha"`,
		`displayName co "a" and displayName co "b"`,
		`id eq "x" and ` + scimGroup + `:displayName eq "x"`,
		`id eq "x" or active eq true`,
		`(id eq "x" and active eq true)`,
		`id eq "x" and externalId eq "` + strings.Repeat("x", 500) + `"`,
	} {
		filter, err := parseSCIMCollectionFilter(expression, "userName")
		var public *apierr.Error
		if !cmp.Equal(filter, enterprise.SCIMCollectionFilter{}) || !errors.As(err, &public) || public.Code != "invalid_filter" {
			t.Fatalf("unsupported conjunction was not rejected: %q", expression)
		}
	}
}

func TestSCIMSchemaQualifiedCollectionFilters(t *testing.T) {
	for _, tc := range []struct {
		nameAttribute string
		schema        string
		otherSchema   string
		expression    string
	}{
		{"userName", scimUser, scimGroup, `userName eq "Alice@Example.Test"`},
		{"userName", scimUser, scimGroup, `displayName eq "Alice Example"`},
		{"userName", scimUser, scimGroup, `title eq "Staff Engineer"`},
		{"userName", scimUser, scimGroup, `name.familyName pr`},
		{"userName", scimUser, scimGroup, `groups pr`},
		{"displayName", scimGroup, scimUser, `members.value pr`},
		{"userName", scimUser, scimGroup, `active eq false`},
		{"userName", scimUser, scimGroup, `id eq "dusr_01ABC"`},
		{"userName", scimUser, scimGroup, `externalId eq "Case/Sensitive"`},
		{"userName", scimUser, scimGroup, `emails.value eq "Alice@Example.Test"`},
		{"userName", scimUser, scimGroup, `phoneNumbers.value eq "tel:+1-202-555-0100"`},
		{"userName", scimUser, scimGroup, `emails.type eq "work"`},
		{"userName", scimUser, scimGroup, `phoneNumbers.type eq "mobile"`},
		{"userName", scimUser, scimGroup, `groups.value eq "dgrp_01ABC"`},
		{"userName", scimUser, scimGroup, `groups[value eq "dgrp_01ABC"]`},
		{"displayName", scimGroup, scimUser, `displayName eq "Engineering"`},
		{"displayName", scimGroup, scimUser, `id eq "dgrp_01ABC"`},
		{"displayName", scimGroup, scimUser, `externalId eq "Case/Sensitive"`},
		{"displayName", scimGroup, scimUser, `members.value eq "dusr_01ABC"`},
		{"displayName", scimGroup, scimUser, `members[value eq "dusr_01ABC"]`},
	} {
		t.Run(tc.schema+":"+tc.expression, func(t *testing.T) {
			want, err := parseSCIMCollectionFilter(tc.expression, tc.nameAttribute)
			if err != nil {
				t.Fatal(err)
			}
			for _, prefix := range []string{tc.schema, strings.ToUpper(tc.schema)} {
				got, err := parseSCIMCollectionFilter(prefix+":"+tc.expression, tc.nameAttribute)
				if err != nil || !cmp.Equal(got, want) {
					t.Fatalf("qualified filter did not match the short attribute: %v", err)
				}
			}
			_, err = parseSCIMCollectionFilter(tc.otherSchema+":"+tc.expression, tc.nameAttribute)
			var public *apierr.Error
			if !errors.As(err, &public) || public.Code != "invalid_filter" {
				t.Fatal("a different resource schema was not rejected")
			}
		})
	}
}

func TestSCIMTitleFilterRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		attribute  string
		expression string
	}{
		{"displayName", `title eq "Engineer"`},
		{"userName", `title co "Engineer"`},
		{"userName", `title eq null`},
		{"userName", `title eq ""`},
		{"userName", `title eq "Control\u0000Title"`},
		{"userName", `title eq "` + strings.Repeat("x", 257) + `"`},
	} {
		filter, err := parseSCIMCollectionFilter(tc.expression, tc.attribute)
		var public *apierr.Error
		if !cmp.Equal(filter, enterprise.SCIMCollectionFilter{}) || !errors.As(err, &public) || public.Code != "invalid_filter" {
			t.Fatalf("expected invalid_filter for %s: %q", tc.attribute, tc.expression)
		}
	}
}

func fuzzSCIMConjunction(t *testing.T, expression, attribute string, filter enterprise.SCIMCollectionFilter) bool {
	t.Helper()
	var clauses []string
	appendValue := func(name, value string) {
		if value == "" {
			return
		}
		if !utf8.ValidString(value) {
			t.Fatal("conjunction accepted invalid UTF-8")
		}
		literal, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		clauses = append(clauses, name+" eq "+string(literal))
	}
	appendValue("id", filter.ID)
	appendValue(attribute, filter.Name)
	appendValue("displayName", filter.DisplayName)
	appendValue("title", filter.Title)
	if filter.DisplayNameFragment != "" {
		limit := 256
		if attribute == "displayName" {
			limit = 128
		}
		if len(filter.DisplayNameFragment) > limit || !utf8.ValidString(filter.DisplayNameFragment) {
			t.Fatal("display-name substring bypassed its value bound")
		}
		literal, err := json.Marshal(filter.DisplayNameFragment)
		if err != nil {
			t.Fatal(err)
		}
		switch filter.DisplayNameMatch {
		case "co", "sw", "ew":
			clauses = append(clauses, "displayName "+filter.DisplayNameMatch+" "+string(literal))
		default:
			t.Fatal("display-name substring accepted an unsupported operator")
		}
	}
	appendValue("emails.value", filter.Email)
	appendValue("emails.type", filter.EmailType)
	appendValue("phoneNumbers.value", filter.Phone)
	appendValue("phoneNumbers.type", filter.PhoneType)
	appendPath := func(attribute, contactType, value string) {
		var parts []string
		if contactType != "" {
			literal, err := json.Marshal(contactType)
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, "type eq "+string(literal))
		}
		if value != "" {
			literal, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, "value eq "+string(literal))
		}
		if len(parts) != 0 {
			clauses = append(clauses, attribute+"["+strings.Join(parts, " and ")+"]")
		}
	}
	appendPath("emails", filter.EmailPathType, filter.EmailPathValue)
	appendPath("phoneNumbers", filter.PhonePathType, filter.PhonePathValue)
	appendValue("externalId", filter.ExternalID)
	appendValue("members.value", filter.MemberUserID)
	appendValue("groups.value", filter.GroupResourceID)
	for _, path := range filter.Present {
		if attribute == "displayName" && scimPresencePath(path, scimGroup) == "" ||
			attribute == "userName" && scimPresencePath(path, scimUser) == "" {
			t.Fatal("presence attribute escaped its resource type")
		}
		clauses = append(clauses, path+" pr")
	}
	if filter.Active != nil {
		clauses = append(clauses, "active eq "+strconv.FormatBool(*filter.Active))
	}
	hasPath := filter.EmailPathType != "" || filter.EmailPathValue != "" || filter.PhonePathType != "" || filter.PhonePathValue != ""
	if len(clauses) == 0 || len(clauses) == 1 && !hasPath && filter.DisplayNameFragment == "" && len(filter.Present) == 0 {
		return false
	}
	if len(expression) > 512 || attribute == "userName" && filter.MemberUserID != "" ||
		attribute == "displayName" && (filter.Active != nil || filter.GroupResourceID != "" || filter.Email != "" || filter.EmailType != "" || filter.Phone != "" || filter.PhoneType != "" || filter.DisplayName != "" || filter.Title != "" || hasPath) {
		t.Fatal("conjunction bypassed its resource type or length bound")
	}
	canonical := strings.Join(clauses, " and ")
	if len(canonical) <= 512 {
		roundTrip, err := parseSCIMCollectionFilter(canonical, attribute)
		if err != nil || !cmp.Equal(roundTrip, filter) {
			t.Fatal("conjunction did not preserve all predicates")
		}
	}
	return true
}

func FuzzSCIMUserFilter(f *testing.F) {
	for _, seed := range []string{
		"",
		`userName eq "Alice@Example.Test"`,
		scimUser + `:userName eq "Alice@Example.Test"`,
		`emails.value eq "Alice@Example.Test"`,
		`phoneNumbers.value eq "tel:+1-202-555-0100"`,
		`emails.type eq "work" and phoneNumbers.type eq "mobile"`,
		`emails[type eq "work" and value eq "alice@example.test"] and active eq true`,
		`phoneNumbers[value eq "123 and 456" and type eq "work"]`,
		`emails.value pr`,
		`groups pr and title pr and name.givenName pr`,
		`displayName pr and phoneNumbers.display pr and active eq true`,
		`phoneNumbers.value pr and active eq true`,
		`emails.value pr and phoneNumbers.value pr`,
		scimUser + `:emails.value eq "Alice@Example.Test"`,
		`displayName eq "Alice Example"`,
		`displayName co "Example"`,
		`displayName sw "Alice"`,
		`displayName ew "Example" and active eq true`,
		scimUser + `:displayName co "and" and active eq true`,
		scimUser + `:displayName eq "Alice Example"`,
		`title eq "Research and Engineering" and active eq true`,
		scimUser + `:title eq "Staff Engineer"`,
		`userName eq "Alice\u0040Example.Test"`,
		`userName eq "\"quoted\"@example.test"`,
		`userName eq "` + strings.Repeat("<", 90) + `\"x\"@example.test"`,
		`userName eq "alice@@example.test"`,
		`userName eq "a\u0000@example.test"`,
		`userName eq "a\uD800@example.test"`,
		`userName eq "alice@example.test" or userName eq "bob@example.test"`,
		`ExTeRnAlId EQ "Case/Sensitive"`,
		`externalId eq "Employee\u002d7"`,
		`externalId eq ""`,
		`externalId eq "a\u0000b"`,
		`Id EQ "dusr_01ABC"`,
		`id eq "\u0064usr_01ABC"`,
		`id eq ""`,
		`members.value eq "dusr_01ABC"`,
		`MeMbErS.VaLuE EQ "\u0064usr_01ABC"`,
		`groups.value eq "dgrp_01ABC"`,
		`GrOuPs.VaLuE EQ "\u0064grp_01ABC"`,
		scimUser + `:groups[value eq "dgrp_01ABC"] and active eq true`,
		`groups.value eq ""`,
		`active eq false`,
		`active eq true and emails.value eq "alice@example.test"`,
		`displayName eq "A and B" and id eq "user-1"`,
		`AcTiVe EQ true`,
		`active eq "false"`,
		strings.Repeat(" ", 513),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, expression string) {
		filter, err := parseSCIMCollectionFilter(expression, "userName")
		if err != nil {
			var public *apierr.Error
			if !cmp.Equal(filter, enterprise.SCIMCollectionFilter{}) || !errors.As(err, &public) || public.Code != "invalid_filter" {
				t.Fatal("rejected filters must return only invalid_filter")
			}
			return
		}
		if len(expression) > 4096 || cmp.Equal(filter, enterprise.SCIMCollectionFilter{}) != (strings.TrimSpace(expression) == "") {
			t.Fatal("accepted filter bypassed the expression bound or became unfiltered")
		}
		if fuzzSCIMConjunction(t, expression, "userName", filter) {
			return
		}
		if filter.Active != nil {
			if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || filter.ExternalID != "" || filter.MemberUserID != "" || filter.GroupResourceID != "" || len(expression) > 512 {
				t.Fatal("accepted active filter exceeded its scope or bound")
			}
			return
		}
		if filter.ID != "" {
			if filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || filter.ExternalID != "" || len(expression) > 512 || !utf8.ValidString(filter.ID) {
				t.Fatal("accepted ID filter is invalid")
			}
			literal, err := json.Marshal(filter.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len("id eq ")+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter("id eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("ID filter did not preserve the exact lookup value")
			}
			return
		}
		if filter.ExternalID != "" {
			if filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || len(filter.ExternalID) > 512 || !utf8.ValidString(filter.ExternalID) {
				t.Fatal("accepted externalId filter is invalid")
			}
			literal, err := json.Marshal(filter.ExternalID)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip, err := parseSCIMCollectionFilter("externalId eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("externalId filter did not preserve the exact lookup value")
			}
			return
		}
		if filter.GroupResourceID != "" {
			if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || filter.ExternalID != "" || filter.MemberUserID != "" || len(expression) > 512 || !utf8.ValidString(filter.GroupResourceID) {
				t.Fatal("accepted group filter bypassed its scope or bound")
			}
			literal, err := json.Marshal(filter.GroupResourceID)
			if err != nil {
				t.Fatal(err)
			}
			if len("groups.value eq ")+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter("groups.value eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("group filter did not preserve the exact lookup value")
			}
			return
		}
		if filter.Email != "" {
			if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.ExternalID != "" || filter.MemberUserID != "" || filter.GroupResourceID != "" || len(expression) > 512 || !utf8.ValidString(filter.Email) || filter.Email != strings.ToLower(filter.Email) {
				t.Fatal("accepted email filter bypassed its scope or normalization")
			}
			literal, err := json.Marshal(filter.Email)
			if err != nil {
				t.Fatal(err)
			}
			if len("emails.value eq ")+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter("emails.value eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("email filter did not preserve the normalized lookup value")
			}
			return
		}
		if filter.EmailType != "" || filter.PhoneType != "" {
			attribute, value := "emails.type", filter.EmailType
			if filter.PhoneType != "" {
				attribute, value = "phoneNumbers.type", filter.PhoneType
			}
			if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || filter.Phone != "" || filter.ExternalID != "" || filter.MemberUserID != "" || filter.GroupResourceID != "" || len(expression) > 512 || len(value) > 64 || !utf8.ValidString(value) {
				t.Fatal("accepted contact type filter bypassed its scope or bound")
			}
			literal, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if len(attribute)+4+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter(attribute+" eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("contact type filter did not preserve the lookup value")
			}
			return
		}
		if filter.Phone != "" {
			if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.ExternalID != "" || filter.MemberUserID != "" || filter.GroupResourceID != "" || len(expression) > 512 || len(filter.Phone) > 256 || !utf8.ValidString(filter.Phone) {
				t.Fatal("accepted phone filter bypassed its scope or bound")
			}
			literal, err := json.Marshal(filter.Phone)
			if err != nil {
				t.Fatal(err)
			}
			if len("phoneNumbers.value eq ")+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter("phoneNumbers.value eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("phone filter did not preserve the lookup value")
			}
			return
		}
		if filter.Title != "" {
			if len(expression) > 512 || !enterprise.ValidSCIMProfileText(filter.Title) {
				t.Fatal("accepted title filter bypassed the value bound")
			}
			literal, err := json.Marshal(filter.Title)
			if err != nil {
				t.Fatal(err)
			}
			canonical := "title eq " + string(literal)
			if len(canonical) <= 512 {
				roundTrip, err := parseSCIMCollectionFilter(canonical, "userName")
				if err != nil || !cmp.Equal(roundTrip, filter) {
					t.Fatal("title filter did not preserve the lookup value")
				}
			}
			return
		}
		if filter.DisplayName != "" {
			if filter.ID != "" || filter.Name != "" || filter.Email != "" || filter.ExternalID != "" || filter.MemberUserID != "" || filter.GroupResourceID != "" || len(expression) > 512 || len(filter.DisplayName) > 256 || !utf8.ValidString(filter.DisplayName) {
				t.Fatal("accepted display-name filter bypassed its scope or bound")
			}
			literal, err := json.Marshal(filter.DisplayName)
			if err != nil {
				t.Fatal(err)
			}
			if len("displayName eq ")+len(literal) > 512 {
				return
			}
			roundTrip, err := parseSCIMCollectionFilter("displayName eq "+string(literal), "userName")
			if err != nil || !cmp.Equal(roundTrip, filter) {
				t.Fatal("display-name filter did not preserve the lookup value")
			}
			return
		}
		value := filter.Name
		if value == "" {
			return
		}
		if !utf8.ValidString(value) || len(value) > 320 || strings.Count(value, "@") != 1 || value != strings.ToLower(value) {
			t.Fatal("accepted filter did not produce a normalized email")
		}
		literal, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		canonical := "userName eq " + string(literal)
		if len(canonical) > 512 {
			_, err := parseSCIMCollectionFilter(canonical, "userName")
			var public *apierr.Error
			if !errors.As(err, &public) || public.Code != "invalid_filter" {
				t.Fatal("oversized canonical filter was not rejected")
			}
			return
		}
		roundTrip, err := parseSCIMCollectionFilter(canonical, "userName")
		if err != nil || !cmp.Equal(roundTrip, filter) {
			t.Fatal("canonical filter did not preserve the lookup value")
		}
	})
}

func FuzzSCIMGroupMemberFilter(f *testing.F) {
	for _, seed := range []string{
		`members.value eq "dusr_01ABC"`,
		`members.value pr`,
		`displayName pr and members pr`,
		scimGroup + `:members.value eq "dusr_01ABC"`,
		scimGroup + `:members[value eq "dusr_01ABC"]`,
		`members[value eq "x" and value eq "y"]`,
		`MeMbErS.VaLuE EQ "\u0064usr_01ABC"`,
		`members.value eq ""`,
		`members.value eq "\u0000"`,
		`members.value eq "x" or members.value eq "y"`,
		`members.value eq "x" and displayName eq "Operations"`,
		`displayName co "Operations"`,
		`members.value eq "x" and displayName co "ops"`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, expression string) {
		filter, err := parseSCIMCollectionFilter(expression, "displayName")
		if err != nil {
			var public *apierr.Error
			if !cmp.Equal(filter, enterprise.SCIMCollectionFilter{}) || !errors.As(err, &public) || public.Code != "invalid_filter" {
				t.Fatal("rejected filters must return only invalid_filter")
			}
			return
		}
		if fuzzSCIMConjunction(t, expression, "displayName", filter) {
			return
		}
		if filter.MemberUserID == "" {
			return
		}
		if filter.ID != "" || filter.Name != "" || filter.DisplayName != "" || filter.Email != "" || filter.ExternalID != "" || filter.GroupResourceID != "" || filter.Active != nil || len(expression) > 512 || !utf8.ValidString(filter.MemberUserID) {
			t.Fatal("accepted member filter bypassed its scope or bound")
		}
		literal, err := json.Marshal(filter.MemberUserID)
		if err != nil {
			t.Fatal(err)
		}
		if len("members.value eq ")+len(literal) > 512 {
			return
		}
		roundTrip, err := parseSCIMCollectionFilter("members.value eq "+string(literal), "displayName")
		if err != nil || !cmp.Equal(roundTrip, filter) {
			t.Fatal("member filter did not preserve the exact lookup value")
		}
	})
}
