package evenrel_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	evenrel "github.com/evenrel/evenrel/sdk/go"
)

func clientFor(t *testing.T, server *httptest.Server) *evenrel.Client {
	t.Helper()
	c, err := evenrel.New(evenrel.Config{
		Issuer: server.URL, ClientID: "invoice", ServerURL: server.URL + "/",
		APIKey: "test-application-key", Transport: server.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func read() evenrel.CheckRequest {
	return evenrel.CheckRequest{
		Subject: evenrel.Subject{Token: "test-subject-token"}, Action: "invoice:read",
		Resource: evenrel.Resource{Type: "invoice", ID: "inv_1", SpaceID: "spc_1", GroupID: "grp_1", OwnerMemberID: "mem_1"},
	}
}

const (
	allow = `{"decision":"allow","decision_id":"dec_1","policy_version":"7.2"}`
	deny  = `{"decision":"deny","deny_code":"APPROVAL_REQUIRED","decision_id":"dec_2","policy_version":"7.3"}`
)

func TestCheckAndBatchUseCurrentAuthority(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "Bearer test-application-key" || r.Header.Values("Idempotency-Key") != nil {
			t.Error("unexpected request metadata")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/server/v1/authz/check":
			var got evenrel.CheckRequest
			if json.NewDecoder(r.Body).Decode(&got) != nil || got != read() {
				t.Error("incorrect resource or subject")
			}
			if calls.Add(1) == 1 {
				_, _ = fmt.Fprintf(w, `{"data":%s}`, allow)
			} else {
				_, _ = fmt.Fprintf(w, `{"data":%s}`, deny)
			}
		case "/server/v1/authz/batch-check":
			var got struct{ Requests []evenrel.CheckRequest }
			if json.NewDecoder(r.Body).Decode(&got) != nil || len(got.Requests) != 2 ||
				got.Requests[0] != read() || got.Requests[1].Subject.UserID != "usr_2" {
				t.Error("missing or reordered batch requests")
			}
			_, _ = fmt.Fprintf(w, `{"data":[%s,%s]}`, allow, deny)
		default:
			t.Error("unexpected authorization path")
		}
	}))
	t.Cleanup(s.Close)
	c := clientFor(t, s)
	first, err := c.Check(t.Context(), read())
	if err != nil || !first.Allowed() || first.PolicyVersion != "7.2" {
		t.Fatal("first decision should allow")
	}
	next, err := c.Check(t.Context(), read())
	if err != nil || next.Allowed() || next.DenyCode != "APPROVAL_REQUIRED" || next.PolicyVersion == first.PolicyVersion {
		t.Fatal("stale or malformed denial")
	}
	user := read()
	user.Subject = evenrel.Subject{UserID: "usr_2"}
	batch, err := c.BatchCheck(t.Context(), []evenrel.CheckRequest{read(), user})
	if err != nil || len(batch) != 2 || batch[0] != first || batch[1] != next {
		t.Fatal("batch decision order was not preserved")
	}
}

func TestAuthorizationRejectsAmbiguousSuccessAndPartialBatch(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		batch      bool
	}{
		{"malformed", "{", false},
		{"missing-version", `{"data":{"decision":"allow","decision_id":"dec_1"}}`, false},
		{"missing-id", `{"data":{"decision":"allow","policy_version":"1"}}`, false},
		{"deny-code-on-allow", `{"data":{"decision":"allow","decision_id":"d","policy_version":"1","deny_code":"X"}}`, false},
		{"no-deny-code", `{"data":{"decision":"deny","decision_id":"d","policy_version":"1"}}`, false},
		{"unknown", `{"data":{"decision":"maybe","decision_id":"d","policy_version":"1"}}`, false},
		{"trailing", `{"data":` + allow + `}{ }`, false},
		{"mixed", `{"data":` + allow + `,"error":{}}`, false},
		{"duplicate", `{"data":` + deny + `,"data":` + allow + `}`, false},
		{"duplicate-decision", `{"data":{"decision":"deny","decision":"allow","decision_id":"d","policy_version":"1"}}`, false},
		{"duplicate-case", `{"data":{"decision":"deny","Decision":"allow","decision_id":"d","policy_version":"1"}}`, false},
		{"duplicate-fold", `{"data":{"decision":"deny","deci\u017fion":"allow","decision_id":"d","policy_version":"1"}}`, false},
		{"short", `{"data":[` + allow + `]}`, true},
		{"bad-item", `{"data":[` + allow + `,{}]}`, true},
		{"oversized", `{"data":` + allow + `}` + strings.Repeat(" ", 1<<20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.data)
			}))
			t.Cleanup(s.Close)
			c := clientFor(t, s)
			if tc.batch {
				v, err := c.BatchCheck(t.Context(), []evenrel.CheckRequest{read(), read()})
				if v != nil || !errors.Is(err, evenrel.ErrUnavailable) {
					t.Fatal("returned a partial decision")
				}
			} else if d, err := c.Check(t.Context(), read()); d.Allowed() || !errors.Is(err, evenrel.ErrUnavailable) {
				t.Fatal("accepted ambiguous server response")
			}
		})
	}
}

func TestAuthorizationDoesNotReplayOrForwardSecrets(t *testing.T) {
	for _, status := range []int{307, 401, 403, 429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "/other")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "test-subject-token")
			}))
			t.Cleanup(s.Close)
			c := clientFor(t, s)
			d, err := c.Check(t.Context(), read())
			var response *evenrel.HTTPError
			if d.Allowed() || !errors.As(err, &response) || response.Status != status ||
				errors.Is(err, evenrel.ErrUnavailable) != (status == 429 || status == 503) || calls.Load() != 1 {
				t.Fatal("unexpected status, redirection or retry")
			}
			if text := fmt.Sprintf("%#v %+v %s", c, read(), err); strings.Contains(text, "test-") {
				t.Fatal("credential appeared in diagnostics")
			}
			var log strings.Builder
			slog.New(slog.NewJSONHandler(&log, nil)).Info("check", "request", read(), "subject", read().Subject)
			if strings.Contains(log.String(), "test-subject-token") {
				t.Fatal("structured log exposed a credential")
			}
		})
	}
}

func TestInvalidInputsNeverReachNetwork(t *testing.T) {
	for _, endpoint := range []string{"http://example.test", "http://localhost", "https://user@example.test",
		"https://example.test?q=1", "https://example.test#fragment", "https://:123"} {
		if _, err := evenrel.New(evenrel.Config{Issuer: endpoint, ClientID: "app", ServerURL: "https://server.test", APIKey: "test"}); err == nil {
			t.Error("unsafe issuer accepted")
		}
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected network request")
	}))
	t.Cleanup(s.Close)
	c := clientFor(t, s)
	bad := read()
	bad.Subject.MemberID = "mem_1"
	huge := read()
	huge.Action = strings.Repeat("x", 65536)
	for _, input := range []evenrel.CheckRequest{{}, bad, huge} {
		if d, err := c.Check(t.Context(), input); d.Allowed() || !errors.Is(err, evenrel.ErrInvalidRequest) {
			t.Error("invalid single check accepted")
		}
	}
	for _, batch := range [][]evenrel.CheckRequest{nil, {read(), bad}, make([]evenrel.CheckRequest, 101), {huge, huge, huge, huge}} {
		if d, err := c.BatchCheck(t.Context(), batch); d != nil || !errors.Is(err, evenrel.ErrInvalidRequest) {
			t.Error("invalid batch accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if d, err := c.Check(ctx, read()); d.Allowed() || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled check accepted")
	}
}
