package apierr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatusUsesStableHTTPSemantics(t *testing.T) {
	tests := map[string]int{
		"invalid_client":              http.StatusUnauthorized,
		"invalid_credentials":         http.StatusUnauthorized,
		"mfa_required":                http.StatusForbidden,
		"browser_origin_rejected":     http.StatusForbidden,
		"BROWSER_ORIGIN_REJECTED":     http.StatusForbidden,
		"unavailable":                 http.StatusServiceUnavailable,
		"temporarily_unavailable":     http.StatusServiceUnavailable,
		"not_implemented":             http.StatusNotImplemented,
		"invalid_grant":               http.StatusBadRequest,
		"invalid_scope":               http.StatusBadRequest,
		"inline_grants_not_allowed":   http.StatusBadRequest,
		"OWNER_ENVELOPE_EXCLUDED":     http.StatusForbidden,
		"PRINCIPAL_KIND_NOT_ALLOWED":  http.StatusForbidden,
		"PERMISSION_DISABLED":         http.StatusForbidden,
		"SCOPE_OUT_OF_BOUNDS":         http.StatusForbidden,
		"KEY_SCOPE_EXCLUDED":          http.StatusForbidden,
		"APPLICATION_NOT_INSTALLED":   http.StatusForbidden,
		"RESOURCE_GROUP_NOT_FOUND":    http.StatusForbidden,
		"AUTHORITY_DELTA_NOT_COVERED": http.StatusForbidden,
		"SUBJECT_NOT_FOUND":           http.StatusNotFound,
	}
	for code, want := range tests {
		if got := Status(code); got != want {
			t.Errorf("Status(%q) = %d, want %d", code, got, want)
		}
	}
}

func TestErrorJSONIsEnvelope(t *testing.T) {
	raw, err := json.Marshal(New("invalid_grant", "grant is invalid"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Error Error `json:"error"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Error.Code != "invalid_grant" || got.Error.Message != "grant is invalid" {
		t.Fatalf("unexpected envelope: %s", raw)
	}
}

func TestWriteUsesExplicitStatusOverride(t *testing.T) {
	response := httptest.NewRecorder()
	Write(response, WithStatus(New("IDEMPOTENCY_KEY_REUSED", "key was reused"), http.StatusConflict))
	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusConflict)
	}
}

func TestRateLimitDelayIsRoundedUpAndKeptOutOfJSON(t *testing.T) {
	for _, tc := range []struct {
		delay time.Duration
		want  string
	}{
		{-time.Second, "0"}, {0, "0"}, {time.Nanosecond, "1"},
		{2 * time.Second, "2"}, {2*time.Second + 1, "3"}, {time.Hour, "3600"},
	} {
		err := WithRetryAfter(New("RATE_LIMITED", "wait"), tc.delay)
		res := httptest.NewRecorder()
		Write(res, WithRequestID(err, "req_limit"))
		if res.Code != http.StatusTooManyRequests || res.Header().Get("Retry-After") != tc.want ||
			res.Body.String() != `{"error":{"code":"RATE_LIMITED","message":"wait","request_id":"req_limit"}}`+"\n" {
			t.Fatalf("delay %s: status %d, header %q, body %s", tc.delay, res.Code, res.Header().Get("Retry-After"), res.Body.String())
		}
		if WithStatus(err, http.StatusServiceUnavailable).GetHeaders().Get("Retry-After") != "" {
			t.Fatal("rate limit header leaked to an unrelated response")
		}
	}
}
