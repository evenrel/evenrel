package enterprise

import "testing"

func TestSCIMUserNameUpdateKeepsPreviouslyAcceptedValuesManageable(t *testing.T) {
	legacy := "legacy\x01@example.test"
	for _, tc := range []struct {
		name, previous, requested string
		want                      bool
	}{
		{"keep legacy for deactivation", legacy, legacy, true},
		{"repair legacy", legacy, "repaired@example.test", true},
		{"reject different control", legacy, "other\x01@example.test", false},
		{"reject introduced control", "safe@example.test", legacy, false},
		{"reject replacement character", "safe@example.test", "bad\ufffd@example.test", false},
		{"reject invalid UTF-8", "safe@example.test", "bad\xff@example.test", false},
		{"reject invalid email form", "safe@example.test", "not-an-email", false},
		{"allow international username", "safe@example.test", "étudiant@example.test", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validSCIMUserNameUpdate(tc.previous, tc.requested); got != tc.want {
				t.Fatalf("validSCIMUserNameUpdate() = %v, want %v", got, tc.want)
			}
		})
	}
}
