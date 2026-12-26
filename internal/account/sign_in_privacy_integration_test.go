package account

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/session"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/migrations"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
)

func assertNoAttemptNetworkDetails(t *testing.T, s *Service, id string) {
	t.Helper()
	var minimized bool
	err := s.Store.Pool.QueryRow(t.Context(), `SELECT ip IS NULL AND user_agent IS NULL
		FROM sign_in_attempts WHERE id = $1`, id).Scan(&minimized)
	if err != nil || !minimized {
		t.Fatalf("unexpected network details in sign-in attempt: %v", err)
	}
}

func TestSignInAttemptPrivacyPreservesActiveChallengesAndRejectsExpired(t *testing.T) {
	ctx := t.Context()
	st := newAccountStore(t)
	const email = "signin@example.test"
	if err := insertAccountUser(ctx, st, "usr_privacy", email, "active"); err != nil {
		t.Fatal(err)
	}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: "auth.example.test", RPDisplayName: "EvenRel", RPOrigins: []string{"https://auth.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Sessions: &session.Service{Factors: &factor.Service{WebAuthn: rp}}}
	in := LoginInput{Email: email, IP: net.ParseIP("192.0.2.21"), UserAgent: "test/browser", SpaceID: DefaultSpaceID}
	active, err := s.BeginSignIn(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	assertNoAttemptNetworkDetails(t, s, active.AttemptID)
	key, err := s.BeginPasskeySignIn(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	assertNoAttemptNetworkDetails(t, s, key.AttemptID)
	if n, err := st.Queries().ScrubExpiredSignInAttempts(ctx); err != nil || n != 0 {
		t.Fatalf("scrubbed active challenges: %d, %v", n, err)
	}
	// Reproduce an abandoned passkey challenge stored by a previous build.
	if _, err := st.Pool.Exec(ctx, `UPDATE sign_in_attempts SET ip='192.0.2.21', user_agent='test/browser',
		expires_at=now()-interval '1 second' WHERE id=$1`, key.AttemptID); err != nil {
		t.Fatal(err)
	}
	if n, err := st.Queries().ScrubExpiredSignInAttempts(ctx); err != nil || n != 1 {
		t.Fatalf("expired attempts changed: %d, %v", n, err)
	}
	assertNoAttemptNetworkDetails(t, s, key.AttemptID)
	var minimized, intact bool
	err = st.Pool.QueryRow(ctx, `SELECT user_id IS NULL AND target_space_id IS NULL
		AND email_normalized='' AND passkey_session='{}'::jsonb AND method='passkey'
		FROM sign_in_attempts WHERE id=$1`, key.AttemptID).Scan(&minimized)
	if err != nil || !minimized {
		t.Fatalf("passkey state retained: %v", err)
	}
	err = st.Pool.QueryRow(ctx, `SELECT user_id='usr_privacy' AND target_space_id=$2 AND email_normalized=$3
		FROM sign_in_attempts WHERE id=$1`, active.AttemptID, DefaultSpaceID, email).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("active challenge changed: %v", err)
	}
	_, err = s.CompletePasskeySignIn(ctx, key.AttemptID, nil, nil, "")
	assertAccountError(t, err, "invalid_grant")
	if n, err := st.Queries().ScrubExpiredSignInAttempts(ctx); err != nil || n != 0 {
		t.Fatalf("repeated scrub changed rows: %d, %v", n, err)
	}
}

func TestSignInAttemptPrivacyBatchesSkipLockedRowsAndResume(t *testing.T) {
	ctx := t.Context()
	st := newAccountStore(t)
	s := &Service{Store: st}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO sign_in_attempts
		(id,email_normalized,expires_at,consumed_at,locked_at,failed_attempts)
		SELECT 'sia_batch_'||i, 'unknown@example.test', now()-interval '1 minute',
		    CASE WHEN i%2=0 THEN now() END, CASE WHEN i%2=1 THEN now() END, i%2
		FROM generate_series(1,1002) i`); err != nil {
		t.Fatal(err)
	}
	err := st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.LockSignInAttempt(ctx, db.LockSignInAttemptParams{ID: "sia_batch_1"}); err != nil {
			return err
		}
		other, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, want := range []int64{1000, 1, 0} {
			if n, err := st.Queries().ScrubExpiredSignInAttempts(other); err != nil || n != want {
				t.Errorf("scrubbed %d attempts, want %d: %v", n, want, err)
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Jobs.RegisterSignInAttemptExpiry(s); err != nil {
		t.Fatal(err)
	}
	if err := st.Jobs.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := st.Jobs.Stop(stop); err != nil {
			t.Error(err)
		}
	}()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		var scrubbed int
		if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM sign_in_attempts WHERE email_normalized=''
			AND ((consumed_at IS NOT NULL AND failed_attempts=0) OR (locked_at IS NOT NULL AND failed_attempts=1))`).Scan(&scrubbed); err != nil {
			t.Fatal(err)
		}
		if scrubbed == 1002 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("River did not resume the skipped row while preserving attempt outcomes")
}

func TestSignInAttemptPrivacyMigrationPreservesBrowserHandoff(t *testing.T) {
	ctx := t.Context()
	database, err := accountDB.CloneEmpty(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	admin, err := sql.Open("pgx", database.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	if _, err := admin.ExecContext(ctx, "GRANT USAGE, CREATE ON SCHEMA public TO evenrel_owner"); err != nil {
		t.Fatal(err)
	}
	owner, err := sql.Open("pgx", database.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, owner, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 98); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ExecContext(ctx, `
		INSERT INTO sign_in_attempts (id,email_normalized,ip,user_agent,expires_at)
		VALUES ('sia_before','before@example.test','192.0.2.3','test/browser',now()-interval '1 minute');
		INSERT INTO oidc_login_requests (id,request_hash,application_id,application_generation,redirect_uri,scope,
			state,nonce,code_challenge,expires_at,browser_bound,browser_attempt_id)
		SELECT 'lrq_before',repeat('r',32)::bytea,id,human_oidc_generation,'https://app.example.test/callback',
			'openid','state','nonce',repeat('c',43),now()+interval '1 minute',true,'sia_before'
		FROM applications WHERE client_id='default'`); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	s := &Service{Store: st}
	if err := s.ScrubExpiredSignInAttempts(ctx); err == nil {
		t.Fatal("cleanup ran before the deployment reached the expected migration")
	}
	if err := st.ExpireTemporaryData(ctx); err == nil {
		t.Fatal("temporary data cleanup ran on the previous schema")
	}
	// A concurrent sign-in can prevent the index build. A timed-out migration
	// must leave the prior schema usable and permit a later retry.
	owner.SetMaxOpenConns(1)
	if _, err := owner.ExecContext(ctx, "SET lock_timeout='500ms'"); err != nil {
		t.Fatal(err)
	}
	err = st.InTx(ctx, func(q *db.Queries) error {
		if err := q.ConsumeSignInAttempt(ctx, db.ConsumeSignInAttemptParams{ID: "sia_before"}); err != nil {
			return err
		}
		_, err := provider.UpTo(ctx, 99)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			return errors.New("index build did not report the sign-in write lock")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var intact bool
	err = st.Pool.QueryRow(ctx, `SELECT to_regclass('sign_in_attempts_pending_scrub_idx') IS NULL
	    AND (SELECT version_id=98 FROM goose_db_version ORDER BY id DESC LIMIT 1)
	    AND (SELECT consumed_at IS NOT NULL FROM sign_in_attempts WHERE id='sia_before')`).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("failed index build left a partial migration: %v", err)
	}
	for range 2 {
		if err := store.Migrate(ctx, database.OwnerURL); err != nil {
			t.Fatal(err)
		}
	}
	err = st.Pool.QueryRow(ctx, `SELECT email_normalized='before@example.test' AND ip='192.0.2.3'
	    AND (SELECT count(*)=1 FROM goose_db_version WHERE version_id=99 AND is_applied)
	    AND (SELECT indisvalid FROM pg_index WHERE indexrelid='sign_in_attempts_pending_scrub_idx'::regclass)
	    FROM sign_in_attempts WHERE id='sia_before'`).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("migration changed stored data or failed to create the index: %v", err)
	}
	if err := s.ScrubExpiredSignInAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	err = st.Pool.QueryRow(ctx, `SELECT r.browser_attempt_id='sia_before' AND r.status='pending' AND
	    a.email_normalized='' AND a.ip IS NULL AND a.user_agent IS NULL
	    FROM oidc_login_requests r JOIN sign_in_attempts a ON a.id=r.browser_attempt_id
	    WHERE r.id='lrq_before'`).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("cleanup changed the browser binding or left legacy details: %v", err)
	}
}
