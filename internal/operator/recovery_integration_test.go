package operator

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/evenrel/evenrel/internal/account"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/factor"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/pquerna/otp/totp"
)

func TestBootstrapNeverReopensWhenAllOperatorsAreDisabled(t *testing.T) {
	st := newOperatorStore(t)
	insertOperator(t, st, "usr_existing", "existing", `["*"]`)
	if _, err := st.Pool.Exec(t.Context(), "UPDATE operators SET active = false WHERE user_id = 'usr_existing'"); err != nil {
		t.Fatal(err)
	}
	svc := recoveryService(t, st)
	_, err := svc.BootstrapNewUser(t.Context(), "another@example.test", "another-long-password")
	assertOperatorError(t, err, "CONFLICT")
}

func recoveryService(t *testing.T, st *store.Store) *Service {
	t.Helper()
	svc, err := New(st, &factor.Service{Store: st, DataKey: secret.New(strings.Repeat("d", 32))}, [][]byte{[]byte(strings.Repeat("h", 32))})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestOperatorRecoveryRejectsUnavailableAccountsAndTheirCredentials(t *testing.T) {
	for _, action := range []string{"suspended", "disabled", "password_reset"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			st := newOperatorStore(t)
			svc := recoveryService(t, st)
			const user = "usr_recovery_account"
			insertOperator(t, st, user, "subject", `["*"]`)
			token := insertOperatorSession(t, st, user, svc.HMACKeys[0], nil)
			old, err := svc.Factors.BeginTOTP(ctx, user, "subject@example.test")
			if err != nil {
				t.Fatal(err)
			}
			if err := st.InTx(ctx, func(q *db.Queries) error {
				if action == "password_reset" {
					return account.RequirePasswordResetTx(ctx, q, "operator", "usr_owner", user)
				}
				return account.SetUserStatusTx(ctx, q, "operator", "usr_owner", user, action)
			}); err != nil {
				t.Fatal(err)
			}
			seed, err := svc.Recover(ctx, user)
			assertOperatorError(t, err, "CONFLICT")
			if seed != "" {
				t.Fatal("blocked recovery returned enrollment material")
			}
			code, err := totp.GenerateCode(old.Secret.Value(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.SignIn(ctx, "subject@example.test", "operator-password", code, nil, "")
			assertOperatorError(t, err, "UNAUTHENTICATED")
			assertOperatorError(t, svc.Validate(ctx, token), "UNAUTHENTICATED")
			_, err = svc.List(ctx, token)
			assertOperatorError(t, err, "UNAUTHENTICATED")
			var revoked bool
			if err := st.Pool.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM operator_sessions WHERE user_id=$1", user).Scan(&revoked); err != nil || !revoked {
				t.Fatalf("operator session was not permanently revoked: %v", err)
			}
		})
	}
}

func TestOperatorRecoveryRevokesEverySessionAndResetsOnlyTheTarget(t *testing.T) {
	ctx := t.Context()
	st := newOperatorStore(t)
	svc := recoveryService(t, st)
	const user = "usr_lost_access"
	insertOperator(t, st, user, "subject", `["ops:session"]`)
	insertOperator(t, st, "usr_unrelated", "other", `["*"]`)
	digest := sha256.Sum256([]byte("pending"))
	oldToken := insertOperatorSession(t, st, user, svc.HMACKeys[0], &digest)
	for _, name := range []string{"device", "spare"} {
		if _, err := svc.Factors.EnrollTOTPForUser(ctx, user, "subject@example.test", name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Factors.GenerateBackupCodesForUser(ctx, user, 5); err != nil {
		t.Fatal(err)
	}
	other, err := svc.Factors.BeginTOTP(ctx, "usr_unrelated", "other@example.test")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(other.Secret.Value(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := svc.SignIn(ctx, "other@example.test", "operator-password", code, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, "UPDATE operators SET active=false, last_step_up_at=now() WHERE user_id=$1", user); err != nil {
		t.Fatal(err)
	}
	seed, err := svc.Recover(ctx, user)
	if err != nil || seed == "" {
		t.Fatalf("recover disabled operator: %v", err)
	}
	assertOperatorError(t, svc.Validate(ctx, oldToken), "UNAUTHENTICATED")
	if err := svc.Validate(ctx, peer.Token.Value()); err != nil {
		t.Fatalf("unrelated operator lost access: %v", err)
	}
	var clean bool
	if err := st.Pool.QueryRow(ctx, `
        SELECT o.active AND o.capabilities='["*"]'::jsonb AND o.last_step_up_at IS NULL
          AND (SELECT count(*) FROM factors WHERE user_id=o.user_id AND kind='totp')=1
          AND (SELECT count(*) FROM factors WHERE user_id=o.user_id AND kind='backup_code')=5
          AND (SELECT count(*) FROM factors WHERE user_id='usr_unrelated' AND id=$2)=1
          AND NOT EXISTS (SELECT 1 FROM operator_sessions WHERE user_id=o.user_id AND (revoked_at IS NULL OR step_up_digest IS NOT NULL))
          AND NOT EXISTS (SELECT 1 FROM api_keys WHERE name='bootstrap')
          AND (SELECT count(*) FROM audit_logs WHERE action='ops.operator.recover' AND outcome='success' AND resource_id=o.user_id
                 AND actor_type='deployment_host' AND actor_id IS NULL AND plane='ops'
                 AND metadata->>'replaced_totp_factors'='2' AND metadata->>'revoked_sessions'='1')=1
        FROM operators o WHERE o.user_id=$1`, user, other.FactorID).Scan(&clean); err != nil || !clean {
		t.Fatalf("unexpected recovery scope, proof state or audit: %v", err)
	}
	code, err = totp.GenerateCode(seed.Value(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	current, err := svc.SignIn(ctx, "subject@example.test", "operator-password", code, nil, "")
	if err != nil || current.UserID != user {
		t.Fatalf("operator could not sign in with replacement MFA: %v", err)
	}
	if _, err := svc.List(ctx, current.Token.Value()); err != nil {
		t.Fatalf("recovered operator did not regain the missing capability: %v", err)
	}
}

func TestOperatorRecoveryRollsBackOnBusySessionOrAuditFailure(t *testing.T) {
	ctx := t.Context()
	st := newOperatorStore(t)
	svc := recoveryService(t, st)
	const user = "usr_busy"
	insertOperator(t, st, user, "busy", `["ops:session"]`)
	token := insertOperatorSession(t, st, user, svc.HMACKeys[0], nil)
	old, err := svc.Factors.BeginTOTP(ctx, user, "busy@example.test")
	if err != nil {
		t.Fatal(err)
	}
	gate, err := st.BeginIdempotency(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(context.Background()) }()
	if err := st.InTx(gate.Context(ctx), func(q *db.Queries) error {
		_, err := q.LockOperatorSession(ctx, db.LockOperatorSessionParams{TokenHash: hashWithKey(token, svc.HMACKeys[0])})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seed, err := svc.Recover(short, user)
	assertOperatorError(t, err, "CONFLICT")
	if seed != "" {
		t.Fatal("busy recovery leaked enrollment material")
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `
        CREATE FUNCTION reject_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN IF NEW.action='ops.operator.recover' THEN RAISE EXCEPTION 'reject recovery'; END IF; RETURN NEW; END;
        $$;
        CREATE TRIGGER reject_recovery BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_recovery();`); err != nil {
		t.Fatal(err)
	}
	seed, err = svc.Recover(ctx, user)
	assertOperatorError(t, err, "UNAVAILABLE")
	if seed != "" || svc.Validate(ctx, token) != nil {
		t.Fatal("failed recovery leaked enrollment material or invalidated the original session")
	}
	var intact bool
	if err := st.Pool.QueryRow(ctx, `
        SELECT o.capabilities='["ops:session"]'::jsonb
            AND (SELECT count(*) FROM factors WHERE user_id=$1)=1
            AND EXISTS (SELECT 1 FROM factors WHERE user_id=$1 AND id=$2)
            AND NOT EXISTS (SELECT 1 FROM audit_logs WHERE action='ops.operator.recover' AND outcome='success')
            AND EXISTS (SELECT 1 FROM audit_logs WHERE action='ops.operator.recover' AND outcome='failure' AND resource_id=$1)
        FROM operators o WHERE user_id=$1`, user, old.FactorID).Scan(&intact); err != nil || !intact {
		t.Fatalf("failed recovery changed capabilities, factors or audit: %v", err)
	}
}

func TestOperatorRecoveryCannotPromoteOrdinaryAccounts(t *testing.T) {
	ctx := t.Context()
	st := newOperatorStore(t)
	if err := insertAccountUserForOperator(ctx, st, "usr_ordinary", "ordinary@example.test", "active"); err != nil {
		t.Fatal(err)
	}
	svc := recoveryService(t, st)
	seed, err := svc.Recover(ctx, "usr_ordinary")
	assertOperatorError(t, err, "NOT_FOUND")
	if seed != "" {
		t.Fatal("ordinary account received operator MFA")
	}
	if _, err := svc.BootstrapNewUser(ctx, "first@example.test", "first-operator-password"); err != nil {
		t.Fatalf("unsuccessful recovery prevented first bootstrap: %v", err)
	}
}

func TestOperatorSessionsAreRevokedByAccountAndOperatorActions(t *testing.T) {
	for _, action := range []string{"password_reset", "disable_operator", "sign_out_all"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			st := newOperatorStore(t)
			svc := recoveryService(t, st)
			const subject = "usr_target"
			insertOperator(t, st, subject, "target", `["ops:session"]`)
			token := insertOperatorSession(t, st, subject, svc.HMACKeys[0], nil)
			var err error
			var actor Session
			if action != "password_reset" {
				insertOperator(t, st, "usr_owner", "owner", `["*"]`)
				enrollment, err := svc.Factors.BeginTOTP(ctx, "usr_owner", "owner@example.test")
				if err != nil {
					t.Fatal(err)
				}
				code, err := totp.GenerateCode(enrollment.Secret.Value(), time.Now())
				if err != nil {
					t.Fatal(err)
				}
				actor, err = svc.SignIn(ctx, "owner@example.test", "operator-password", code, nil, "")
				if err != nil {
					t.Fatal(err)
				}
			}
			switch action {
			case "password_reset":
				accounts := &account.Service{Store: st, Passwords: svc.Passwords}
				raw, requestErr := accounts.RequestPasswordReset(ctx, "target@example.test")
				if requestErr != nil || raw == "" {
					t.Fatalf("request reset: %v", requestErr)
				}
				err = accounts.ResetPassword(ctx, raw, "a-new-operator-password")
			case "disable_operator":
				err = svc.Disable(ctx, actor.Token.Value(), subject, nil)
			case "sign_out_all":
				err = svc.SignOutAllUserSessions(ctx, actor.Token.Value(), subject, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			assertOperatorError(t, svc.Validate(ctx, token), "UNAUTHENTICATED")
			if actor.Token != "" {
				if err := svc.Validate(ctx, actor.Token.Value()); err != nil {
					t.Fatalf("actor lost unrelated session: %v", err)
				}
			}
			var revoked bool
			if err := st.Pool.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM operator_sessions WHERE user_id=$1", subject).Scan(&revoked); err != nil || !revoked {
				t.Fatalf("operator action did not revoke the old session: %v", err)
			}
		})
	}
}
