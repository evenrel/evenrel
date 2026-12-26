package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/idempotency"
	"github.com/evenrel/evenrel/internal/store"
)

func expiryStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := rateLimitDB.Clone(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	st, err := store.Open(t.Context(), database.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestRegistrationCountersProtectMailboxAndCarryForwardConcurrentCharges(t *testing.T) {
	ctx := t.Context()
	st := expiryStore(t)
	now := time.Now().UTC().Truncate(time.Hour)
	limiter := store.RateLimiter{Store: st, Now: func() time.Time { return now }}
	const key = "register:private@example.test"
	if _, err := st.Pool.Exec(ctx, "INSERT INTO rate_limit_buckets VALUES ($1,$2,9)", key, now); err != nil {
		t.Fatal(err)
	}
	results := make(chan bool, 3)
	for range 3 {
		go func() {
			allowed, wait, err := limiter.Allow(ctx, key, 10, time.Hour)
			if err != nil || !allowed && wait != time.Hour {
				t.Errorf("charge failed: %v, delay %v", err, wait)
			}
			results <- allowed
		}()
	}
	accepted := 0
	for range 3 {
		if <-results {
			accepted++
		}
	}
	var private bool
	err := st.Pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(count=12 AND bucket_key NOT LIKE '%@%')
		FROM rate_limit_buckets`).Scan(&private)
	if err != nil || accepted != 1 || !private {
		t.Fatalf("lost a charge or retained the email: accepted %d, error %v", accepted, err)
	}
}

func TestTemporaryDataExpiryPreservesCurrentStateAndHistory(t *testing.T) {
	ctx := t.Context()
	st := expiryStore(t)
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO users (id,email,email_normalized,password_hash,status)
		SELECT 'usr_'||i, i||'@example.test', i||'@example.test','test','active' FROM generate_series(1,3) i;
		INSERT INTO sessions (id,user_id,token_hash,expires_at,revoked_at)
		SELECT 'ses_'||i,'usr_'||i,i::text::bytea,now()+interval '1 hour',
			CASE WHEN i=3 THEN now() END FROM generate_series(1,3) i;
		INSERT INTO factors (id,user_id,kind,name,secret_ciphertext)
		VALUES ('fac_2','usr_2','totp','keep','confirmed');
		INSERT INTO audit_logs (id,actor_type,actor_id,action,outcome)
		VALUES ('aud_enroll','user','usr_2','factor.totp.setup','success');
		INSERT INTO totp_enrollments (user_id,id,session_id,name,secret_ciphertext,expires_at)
		SELECT 'usr_'||i,'fac_'||i,'ses_'||i,'setup',CASE WHEN i<>2 THEN 'temporary'::bytea END,
			now()+(i-2)*interval '5 minutes' FROM generate_series(1,3) i;
		INSERT INTO email_verification_tokens (id,user_id,token_hash,expires_at,consumed_at)
		SELECT 'evt_'||i,'usr_'||i,i::text::bytea,now()+(i-2)*interval '24 hours',
			CASE WHEN i=1 THEN now() END FROM generate_series(1,3) i;
		INSERT INTO password_reset_tokens (id,user_id,token_hash,expires_at,consumed_at)
		SELECT 'prt_'||i,'usr_'||i,i::text::bytea,now()+(i-2)*interval '1 hour',
			CASE WHEN i=1 THEN now() END FROM generate_series(1,3) i;
		INSERT INTO rate_limit_buckets VALUES ('old',now()-interval '48 hours',5),('recent',now()-interval '47 hours',10);
		INSERT INTO idempotency_keys (id,scope_hash,method,path,idempotency_key,request_hash,
			state,status_code,response_body,expires_at)
		SELECT 'idk_'||i,'scope','POST','/test',i::text,'request','completed',201,'response',
			now()+(i-2)*interval '1 hour' FROM generate_series(1,3) i;
	`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.ExpireTemporaryData(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var intact bool
	err := st.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*)=1 AND bool_and(id='fac_3' AND secret_ciphertext IS NOT NULL) FROM totp_enrollments)
		AND (SELECT count(*)=1 AND bool_and(id='evt_3') FROM email_verification_tokens)
		AND (SELECT count(*)=1 AND bool_and(id='prt_3') FROM password_reset_tokens)
		AND (SELECT count(*)=1 AND bool_and(count=10 AND bucket_key='recent') FROM rate_limit_buckets)
		AND (SELECT count(*)=1 AND bool_and(id='idk_3') FROM idempotency_keys)
		AND (SELECT count(*)=3 FROM users)
		AND (SELECT count(*)=3 AND count(revoked_at)=1 FROM sessions)
		AND EXISTS (SELECT 1 FROM factors WHERE id='fac_2' AND secret_ciphertext='confirmed')
		AND EXISTS (SELECT 1 FROM audit_logs WHERE id='aud_enroll')`).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("temporary data expiry failed to respect boundaries: %v", err)
	}
	tx, err := st.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	replay, err := tx.Reserve(ctx, idempotency.Request{ScopeHash: "scope", Method: "POST", Path: "/test", Key: "3", RequestHash: []byte("request")})
	if err != nil || !replay.Replay || replay.StatusCode != 201 || string(replay.Body) != "response" {
		t.Fatalf("live request no longer replays: %v", err)
	}
}

func TestTemporaryDataExpiryBoundsBatchesAndResumesSkippedChallenges(t *testing.T) {
	ctx := t.Context()
	st := expiryStore(t)
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO users (id,email,email_normalized,password_hash,status)
		VALUES ('usr_pending','pending@example.test','pending@example.test','test','active');
		INSERT INTO sessions (id,user_id,token_hash,expires_at)
		VALUES ('ses_pending','usr_pending','test',now()+interval '1 hour');
		INSERT INTO passkey_challenges (id,user_id,session_id,name,session_data,expires_at,consumed_at)
		SELECT 'pch_'||i,'usr_pending','ses_pending','key','{"pending":true}',
			CASE WHEN i=0 THEN now()+interval '5 minutes' ELSE now() END,
			CASE WHEN i%2=1 THEN now() END FROM generate_series(0,1002) i;
	`); err != nil {
		t.Fatal(err)
	}
	err := st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.LockPasskeyChallenge(ctx, db.LockPasskeyChallengeParams{ID: "pch_1"}); err != nil {
			return err
		}
		other, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, expected := range []int64{1000, 1, 0} {
			n, err := st.Queries().DeleteExpiredPasskeyChallenges(other)
			if err != nil {
				return err
			}
			if n != expected {
				return errors.New("unexpected expiry batch size")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Jobs.RegisterTemporaryDataExpiry(st); err != nil {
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
		var drained bool
		if err := st.Pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(id='pch_0' AND session_data='{"pending":true}'::jsonb)
			FROM passkey_challenges`).Scan(&drained); err != nil {
			t.Fatal(err)
		}
		if drained {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("River did not clear the previously locked challenge")
}
