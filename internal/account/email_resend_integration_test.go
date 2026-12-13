package account

import (
	"context"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/security"
	"github.com/evenrel/evenrel/internal/space"
	"github.com/evenrel/evenrel/internal/store"
)

func emailResendFixture(t *testing.T) (*store.Store, *Service, RegisterInput, string, string) {
	t.Helper()
	ctx := t.Context()
	st := newAccountStore(t)
	if _, err := st.Pool.Exec(ctx, `UPDATE instance_settings SET registration_mode = 'open', require_email_verification = true`); err != nil {
		t.Fatal(err)
	}
	accounts := &Service{Store: st, Passwords: security.DefaultPasswordHasher(), Settings: &space.Service{Store: st}, Mailer: newTestMailer(t, st)}
	input := RegisterInput{Email: "pending@example.test", Password: "a sufficiently long password", RequireEmailVerification: true}
	result, err := accounts.Register(ctx, input, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	oldLink, err := accounts.CreateEmailVerification(ctx, result.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	return st, accounts, input, result.User.ID, oldLink
}

func TestEmailVerificationResendReplacesTheLinkAfterPasswordProof(t *testing.T) {
	ctx := t.Context()
	st, accounts, input, userID, oldLink := emailResendFixture(t)
	countMails := func(want int) {
		t.Helper()
		var count int
		if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM river_job WHERE kind = 'email_delivery'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("queued email count = %d, want %d", count, want)
		}
	}
	if err := accounts.ResendEmailVerification(ctx, input.Email, "incorrect password", nil); err != nil {
		t.Fatal(err)
	}
	if err := accounts.ResendEmailVerification(ctx, "missing@example.test", input.Password, nil); err != nil {
		t.Fatal(err)
	}
	countMails(1)
	if err := accounts.ResendEmailVerification(ctx, " PENDING@example.test ", input.Password, nil); err != nil {
		t.Fatal(err)
	}
	countMails(2)
	assertAccountError(t, accounts.VerifyEmail(ctx, oldLink), "invalid_grant")
	assertAuditAction(t, st, "auth.email.resend", userID)
	var pending bool
	var links, sessions int
	if err := st.Pool.QueryRow(ctx, `SELECT status = 'pending' AND email_verified_at IS NULL,
		(SELECT count(*) FROM email_verification_tokens WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > now()),
		(SELECT count(*) FROM sessions WHERE user_id = $1) FROM users WHERE id = $1`, userID).Scan(&pending, &links, &sessions); err != nil {
		t.Fatal(err)
	}
	if !pending || links != 1 || sessions != 0 {
		t.Fatal("replacement did not preserve a single pending verification without a session")
	}
}

func TestEmailVerificationResendRollsBackReplacementWhenAuditFails(t *testing.T) {
	ctx := t.Context()
	st, accounts, input, _, oldLink := emailResendFixture(t)
	rejectAuditInserts(t, st, "replacement audit failure")
	if err := accounts.ResendEmailVerification(ctx, input.Email, input.Password, nil); err == nil {
		t.Fatal("replacement succeeded despite an audit failure")
	}
	var live bool
	var mails int
	if err := st.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM email_verification_tokens
		WHERE token_hash = $1 AND expires_at > now() AND consumed_at IS NULL),
		(SELECT count(*) FROM river_job WHERE kind = 'email_delivery')`, sha256Bytes(oldLink)).Scan(&live, &mails); err != nil {
		t.Fatal(err)
	}
	if !live || mails != 1 {
		t.Fatal("replacement failure changed the existing link or mail queue")
	}
}

func TestEmailVerificationResendRecoversExpiredLinksWithALimitedMailBudget(t *testing.T) {
	ctx := t.Context()
	st, accounts, input, userID, oldLink := emailResendFixture(t)
	if _, err := st.Pool.Exec(ctx, `UPDATE email_verification_tokens SET expires_at = clock_timestamp() - interval '1 second' WHERE user_id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	assertAccountError(t, accounts.VerifyEmail(ctx, oldLink), "invalid_grant")
	now := time.Now()
	accounts.Limiter = &store.RateLimiter{Store: st, Now: func() time.Time { return now }}
	for range 3 {
		if err := accounts.ResendEmailVerification(ctx, input.Email, input.Password, nil); err != nil {
			t.Fatal(err)
		}
	}
	assertAccountError(t, accounts.ResendEmailVerification(ctx, input.Email, input.Password, nil), "rate_limited")
	var links, mails int
	if err := st.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM email_verification_tokens WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > now()),
		(SELECT count(*) FROM river_job WHERE kind = 'email_delivery')`, userID).Scan(&links, &mails); err != nil {
		t.Fatal(err)
	}
	if links != 1 || mails != 4 {
		t.Fatal("resend did not recover the expired account with a bounded mail budget")
	}
}

func TestEmailVerificationAndResendSerializeOnThePendingAccount(t *testing.T) {
	st, accounts, input, userID, oldLink := emailResendFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	start := make(chan struct{})
	verified, resent := make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		verified <- accounts.VerifyEmail(ctx, oldLink)
	}()
	go func() {
		<-start
		resent <- accounts.ResendEmailVerification(ctx, input.Email, input.Password, nil)
	}()
	close(start)
	verifyErr, resendErr := <-verified, <-resent
	if resendErr != nil {
		t.Fatal(resendErr)
	}
	var status string
	var replacements int
	if err := st.Pool.QueryRow(ctx, `SELECT status,
		(SELECT count(*) FROM audit_logs WHERE actor_id = $1 AND action = 'auth.email.resend')
		FROM users WHERE id = $1`, userID).Scan(&status, &replacements); err != nil {
		t.Fatal(err)
	}
	if verifyErr == nil {
		if status != "active" || replacements != 0 {
			t.Fatal("resend committed after the account was verified")
		}
	} else if !hasAccountCode(verifyErr, "invalid_grant") || status != "pending" || replacements != 1 {
		t.Fatalf("verification and resend did not serialize: status=%q, replacements=%d, error=%v", status, replacements, verifyErr)
	}
}
