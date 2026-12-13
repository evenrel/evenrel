package authorization

import (
	"errors"
	"testing"

	"github.com/evenrel/evenrel/internal/apierr"
)

func TestSpaceEnvelopeLineageUsesCurrentAncestorPolicy(t *testing.T) {
	ctx := t.Context()
	st, _, _, root := newBindingFixture(t)
	const permission = "auth.members:manage"
	const child = "spc_envelope_child"
	execute := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func(spaceID string, want bool) {
		t.Helper()
		got, err := newEnvelopeFacts(st.Queries()).space(ctx, spaceID, permission)
		if err != nil || got != want {
			t.Fatalf("Space envelope for %s = %t, %v, want %t", spaceID, got, err, want)
		}
	}
	execute("INSERT INTO spaces (id, name, slug, parent_id) VALUES ($1, 'Child', 'envelope-child', $2)", child, root)
	check("spc_missing_envelope_space", false)
	check(child, true)
	execute("INSERT INTO space_envelopes (space_id) VALUES ($1)", root)
	check(child, false)
	execute(`
		INSERT INTO space_envelope_entries (space_id, permission_id, mode)
		SELECT $1, id, 'use' FROM permissions WHERE key = $2
	`, root, permission)
	check(child, true)
	execute("UPDATE spaces SET status = 'suspended' WHERE id = $1", root)
	check(child, false)
	execute("UPDATE spaces SET status = 'active' WHERE id = $1", root)
	check(child, true)
	execute("INSERT INTO space_envelopes (space_id) VALUES ($1)", child)
	check(child, false)
}

func TestSpaceEnvelopeLineageRejectsExcessiveDepthAndCycles(t *testing.T) {
	ctx := t.Context()
	st, _, _, root := newBindingFixture(t)
	const permission = "auth.members:manage"
	// The authorization read must fail closed even for invalid persisted
	// topology that the normal administration interfaces cannot create.
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO spaces (id, name, slug, parent_id)
		SELECT 'spc_envelope_depth_' || depth, 'Depth ' || depth, 'envelope-depth-' || depth,
		       CASE WHEN depth = 1 THEN $1::text ELSE 'spc_envelope_depth_' || (depth - 1) END
		FROM generate_series(1, 64) AS chain(depth)
	`, root); err != nil {
		t.Fatal(err)
	}
	const maxDepth = "spc_envelope_depth_63"
	if ok, err := newEnvelopeFacts(st.Queries()).space(ctx, maxDepth, permission); err != nil || !ok {
		t.Fatalf("64-level Space hierarchy = %t, %v, want allow", ok, err)
	}
	checkError := func(spaceID, message string) {
		t.Helper()
		ok, err := newEnvelopeFacts(st.Queries()).space(ctx, spaceID, permission)
		var fault *apierr.Error
		if ok || !errors.As(err, &fault) || fault.Code != "INVALID_RESOURCE" || fault.Message != message {
			t.Fatalf("Space envelope = %t, %v, want INVALID_RESOURCE %q", ok, err, message)
		}
	}
	checkError("spc_envelope_depth_64", "Space hierarchy is too deep")
	if _, err := st.Pool.Exec(ctx, "UPDATE spaces SET parent_id = $2 WHERE id = $1", root, maxDepth); err != nil {
		t.Fatal(err)
	}
	checkError(maxDepth, "Space hierarchy contains a cycle")
}
