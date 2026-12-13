package protocol

import (
	"context"
	"database/sql"
	"testing"

	"github.com/evenrel/evenrel/internal/store"
	"github.com/evenrel/evenrel/migrations"
	"github.com/pressly/goose/v3"
)

func TestSCIMPhoneMigrationPreservesExistingDirectoryUsers(t *testing.T) {
	ctx := t.Context()
	database, err := protocolDB.CloneEmpty(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(context.Background()) })
	admin, err := sql.Open("pgx", database.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	if _, err := admin.ExecContext(ctx, `GRANT USAGE, CREATE ON SCHEMA public TO evenrel_owner`); err != nil {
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
	if _, err := provider.UpTo(ctx, 88); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ExecContext(ctx, `
		INSERT INTO users (id,email,email_normalized,password_hash,status)
		VALUES ('usr_phone_legacy','legacy-phone@example.test','legacy-phone@example.test','unused','active');
		INSERT INTO members (id,space_id,name,type,binding_policy,status)
		SELECT 'mem_phone_legacy',id,'Existing member','human','single','active' FROM spaces WHERE slug='default';
		INSERT INTO user_members (user_id,member_id) VALUES ('usr_phone_legacy','mem_phone_legacy');
		INSERT INTO directories (id,space_id,name,token_prefix,token_hash)
		SELECT 'dir_phone_legacy',id,'Existing directory','phone-legacy',convert_to('phone-legacy','UTF8') FROM spaces WHERE slug='default';
		INSERT INTO directory_users (id,directory_id,external_id,user_id,member_id,user_name,display_name,scim_name,scim_emails,version)
		VALUES ('dusr_phone_legacy','dir_phone_legacy','employee','usr_phone_legacy','mem_phone_legacy','legacy-phone@example.test',
			'Existing employee','{"givenName":"Ana"}','[{"value":"work@example.test","type":"work"}]',7)`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.Migrate(ctx, database.OwnerURL); err != nil {
			t.Fatal(err)
		}
	}
	var retained, applied bool
	if err := owner.QueryRowContext(ctx, `SELECT
		active AND version=7 AND scim_name='{"givenName":"Ana"}'::jsonb
		AND scim_emails='[{"value":"work@example.test","type":"work"}]'::jsonb AND scim_phone_numbers='[]'::jsonb,
		(SELECT count(*)=1 FROM goose_db_version WHERE version_id=89 AND is_applied)
		FROM directory_users WHERE id='dusr_phone_legacy'`).Scan(&retained, &applied); err != nil {
		t.Fatal(err)
	}
	if !retained || !applied {
		t.Fatal("migration changed the existing profile or was applied more than once")
	}
}
