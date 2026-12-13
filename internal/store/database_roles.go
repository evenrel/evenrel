package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/evenrel/evenrel/internal/config"
	"github.com/jackc/pgx/v5"
)

func checkApplicationDatabaseRole(ctx context.Context, conn *pgx.Conn) error {
	var login, role string
	var privileged, hasOtherRoles, safeMembership, ownsDatabase, sharedRoleCanConnect bool
	err := conn.QueryRow(ctx, `
		SELECT session_user, current_user,
			EXISTS (
				SELECT 1 FROM pg_catalog.pg_roles AS elevated
				WHERE (elevated.rolname = $1 OR elevated.rolsuper OR elevated.rolcreaterole
					OR elevated.rolcreatedb OR elevated.rolreplication OR elevated.rolbypassrls)
					AND (elevated.rolname IN (session_user, current_user)
						OR pg_catalog.pg_has_role(login_role.oid, elevated.oid, 'MEMBER')
						OR pg_catalog.pg_has_role(application_role.oid, elevated.oid, 'MEMBER'))
			),
			session_user <> current_user AND
				EXISTS (
					SELECT 1 FROM pg_catalog.pg_auth_members AS membership
					WHERE (membership.member = login_role.oid AND membership.roleid <> application_role.oid)
						OR membership.member = application_role.oid
				),
			session_user = current_user OR
				EXISTS (
					SELECT 1 FROM pg_catalog.pg_auth_members AS membership
					WHERE membership.member = login_role.oid AND membership.roleid = application_role.oid
					GROUP BY membership.member
					HAVING pg_catalog.bool_or(membership.set_option)
						AND NOT pg_catalog.bool_or(membership.admin_option OR membership.inherit_option)
				),
			session_user <> current_user AND
				EXISTS (
					SELECT 1 FROM pg_catalog.pg_database AS database
					WHERE database.datdba IN (login_role.oid, application_role.oid)
				),
			session_user <> current_user AND
				pg_catalog.has_database_privilege(current_user, pg_catalog.current_database(), 'CONNECT')
		FROM pg_catalog.pg_roles AS login_role, pg_catalog.pg_roles AS application_role
		WHERE login_role.rolname = session_user AND application_role.rolname = current_user
	`, config.MigrationDatabaseRole).Scan(&login, &role, &privileged, &hasOtherRoles, &safeMembership, &ownsDatabase, &sharedRoleCanConnect)
	if err != nil {
		return fmt.Errorf("verify production database role: %w", err)
	}
	switch {
	case login != conn.Config().User || role != config.ApplicationDatabaseRole:
		return fmt.Errorf("production database connection must use the configured login and effective role %s", config.ApplicationDatabaseRole)
	case privileged:
		return errors.New("production database connection has a privileged login or application role")
	case hasOtherRoles:
		return errors.New("production database connection has additional database role memberships")
	case !safeMembership:
		return errors.New("production database login requires application role membership with SET TRUE, INHERIT FALSE and ADMIN FALSE")
	case ownsDatabase:
		return errors.New("production database connection uses a dedicated login or shared application role that owns a database")
	case sharedRoleCanConnect:
		return errors.New("production database connection requires revoking CONNECT from the shared application role and PUBLIC")
	default:
		return nil
	}
}
