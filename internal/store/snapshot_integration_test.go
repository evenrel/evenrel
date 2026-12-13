package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestReadOnlySnapshotRejectsWritesAndKeepsOnePolicyVersion(t *testing.T) {
	ctx := t.Context()
	database, err := rateLimitDB.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	st, err := store.Open(ctx, database.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	space, err := st.Queries().CreateSpace(ctx, db.CreateSpaceParams{ID: "spc_snapshot", Name: "Before", Slug: "snapshot"})
	if err != nil {
		t.Fatal(err)
	}
	read := store.WithReadOnlySnapshot(ctx)
	err = st.InTx(read, func(q *db.Queries) error {
		args := db.GetSpaceParams{ID: space.ID}
		initial, err := q.GetSpace(read, args)
		if err != nil {
			return err
		}
		if _, err := st.Pool.Exec(ctx, `UPDATE spaces SET policy_version = policy_version + 1 WHERE id = $1`, space.ID); err != nil {
			return err
		}
		if err := st.InTx(read, func(nested *db.Queries) error {
			repeated, err := nested.GetSpace(read, args)
			if err != nil {
				return err
			}
			if repeated.PolicyVersion != initial.PolicyVersion {
				return errors.New("preview observed a concurrent policy commit")
			}
			return nil
		}); err != nil {
			return err
		}
		_, err = q.CreateSpace(read, db.CreateSpaceParams{ID: "spc_forbidden", Name: "Forbidden", Slug: "forbidden"})
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25006" {
		t.Fatalf("expected read-only transaction error, got %v", err)
	}
	live, err := st.Queries().GetSpace(ctx, db.GetSpaceParams{ID: space.ID})
	if err != nil || live.PolicyVersion == space.PolicyVersion {
		t.Fatal("live reads missed concurrent policy change")
	}
}
