-- name: CreatePermission :one
INSERT INTO permissions (id, key, description) VALUES (sqlc.arg(id), sqlc.arg(key), sqlc.arg(description)) ON CONFLICT (key) DO UPDATE SET description=EXCLUDED.description RETURNING id, key, description, status, created_at;

-- name: CreateRole :one
INSERT INTO roles (id, space_id, name, description, managed) VALUES (sqlc.arg(id), sqlc.arg(space_id), sqlc.arg(name), sqlc.arg(description), sqlc.arg(managed)) RETURNING id, space_id, name, description, managed, created_at;

-- name: GrantRolePermission :exec
INSERT INTO role_permissions (role_id, permission_id) VALUES (sqlc.arg(role_id), sqlc.arg(permission_id)) ON CONFLICT DO NOTHING;

-- name: AssignRole :exec
INSERT INTO member_roles (member_id, role_id, granted_by) VALUES (sqlc.arg(member_id), sqlc.arg(role_id), sqlc.narg(granted_by)) ON CONFLICT DO NOTHING;

-- name: CreateGrant :one
INSERT INTO authorization_grants (id, space_id, role_id, permission_keys, grantee_member_id, scope, anchor_space_id, anchor_group_id, granted_by)
VALUES (sqlc.arg(id), sqlc.arg(space_id), sqlc.narg(role_id), sqlc.narg(permission_keys), sqlc.narg(grantee_member_id), sqlc.arg(scope), sqlc.narg(anchor_space_id), sqlc.narg(anchor_group_id), sqlc.arg(granted_by))
RETURNING id, space_id, role_id, permission_keys, grantee_member_id, grantee_group_id, scope, anchor_space_id, anchor_group_id, granted_by, created_at, revoked_at;

-- name: RevokeGrant :exec
UPDATE authorization_grants SET revoked_at = now()
WHERE id = sqlc.arg(id) AND revoked_at IS NULL;

-- name: CreateGroupGrant :one
INSERT INTO authorization_grants (id, space_id, role_id, permission_keys, grantee_group_id, scope, anchor_space_id, anchor_group_id, granted_by)
VALUES (sqlc.arg(id), sqlc.arg(space_id), sqlc.narg(role_id), sqlc.narg(permission_keys), sqlc.arg(grantee_group_id), sqlc.arg(scope), sqlc.narg(anchor_space_id), sqlc.narg(anchor_group_id), sqlc.arg(granted_by))
RETURNING id, space_id, role_id, permission_keys, grantee_member_id, grantee_group_id, scope, anchor_space_id, anchor_group_id, granted_by, created_at, revoked_at;

-- name: RevokeInlineGrantsForMember :exec
UPDATE authorization_grants SET revoked_at = now()
WHERE grantee_member_id = sqlc.arg(grantee_member_id)
  AND role_id IS NULL
  AND revoked_at IS NULL;

-- name: GetRoleInSpace :one
SELECT id, space_id, name, description, managed, created_at FROM roles
WHERE id = sqlc.arg(id) AND space_id = sqlc.arg(space_id);

-- name: LockRoleInSpace :one
SELECT id, space_id, name, description, managed, created_at FROM roles
WHERE id = sqlc.arg(id) AND space_id = sqlc.arg(space_id)
FOR UPDATE;

-- name: LockSSOMappingRoles :many
SELECT id, name FROM roles
WHERE space_id = sqlc.arg(space_id)
    AND (id = ANY(sqlc.arg(mapped_role_ids)::text[]) OR name = 'member')
ORDER BY id
FOR UPDATE;

-- name: RoleIsApplicationInstallation :one
SELECT EXISTS (SELECT 1 FROM application_installations WHERE role_id = sqlc.arg(role_id));

-- name: ListActiveRoleGranteeMembers :many
WITH RECURSIVE role_grantee_groups AS (
    SELECT ag.grantee_group_id AS root_group_id, ag.grantee_group_id AS group_id
    FROM authorization_grants ag
    WHERE ag.role_id = sqlc.arg(role_id)
      AND ag.revoked_at IS NULL
      AND ag.grantee_group_id IS NOT NULL
    UNION ALL
    SELECT rgg.root_group_id, g.id
    FROM role_grantee_groups rgg
    JOIN groups g ON g.parent_id = rgg.group_id
), affected_members AS (
    SELECT ag.grantee_member_id AS member_id
    FROM authorization_grants ag
    WHERE ag.role_id = sqlc.arg(role_id)
      AND ag.revoked_at IS NULL
      AND ag.grantee_member_id IS NOT NULL
    UNION
    SELECT gm.member_id
    FROM authorization_grants ag
    JOIN role_grantee_groups rgg ON rgg.root_group_id = ag.grantee_group_id
    JOIN group_members gm ON gm.group_id = rgg.group_id
    WHERE ag.role_id = sqlc.arg(role_id)
      AND ag.revoked_at IS NULL
)
SELECT DISTINCT m.id AS member_id
FROM affected_members am
JOIN members m ON m.id = am.member_id
ORDER BY m.id;

-- name: ClearRolePermissions :exec
DELETE FROM role_permissions WHERE role_id = sqlc.arg(role_id);

-- name: ListActiveDirectoryRoleGrantGroups :many
SELECT DISTINCT g.id
FROM authorization_grants ag
JOIN groups g ON g.id = ag.grantee_group_id AND g.space_id = ag.space_id AND g.status = 'active'
JOIN directory_groups dg ON dg.group_id = g.id AND dg.deleted_at IS NULL
JOIN directories d ON d.id = dg.directory_id AND d.space_id = ag.space_id AND d.status = 'active'
WHERE ag.role_id = sqlc.arg(role_id)::text AND ag.space_id = sqlc.arg(space_id)
  AND ag.revoked_at IS NULL
ORDER BY g.id;

-- name: UpdateRole :one
UPDATE roles
SET name = sqlc.arg(name), description = sqlc.arg(description)
WHERE id = sqlc.arg(id) AND space_id = sqlc.arg(space_id)
RETURNING id, space_id, name, description, managed, created_at;

-- name: ListRolesInSpace :many
SELECT id, space_id, name, description, managed, created_at FROM roles
WHERE space_id = sqlc.arg(space_id) ORDER BY name, id;

-- name: ListRolePermissions :many
SELECT p.key, p.status, p.delegable, p.principal_kinds
FROM role_permissions rp
JOIN permissions p ON p.id = rp.permission_id
WHERE rp.role_id = sqlc.arg(role_id)
ORDER BY p.key;

-- name: ListMemberAssignments :many
WITH RECURSIVE member_groups AS (
    SELECT gm.group_id
    FROM group_members gm
    JOIN groups g ON g.id = gm.group_id AND g.status = 'active'
    WHERE gm.member_id = sqlc.arg(member_id)
    UNION
    SELECT cohort.id FROM groups cohort WHERE cohort.id = sqlc.narg(cohort_group_id) AND cohort.status = 'active'
    UNION
    SELECT g.parent_id
    FROM groups g
    JOIN member_groups mg ON mg.group_id = g.id
    WHERE g.parent_id IS NOT NULL AND g.status = 'active'
)
SELECT ag.id AS grant_id, ag.space_id, ag.role_id, COALESCE(r.name, 'inline') AS role_name,
       ag.scope, ag.anchor_space_id, ag.anchor_group_id, ag.grantee_member_id, ag.grantee_group_id,
       p.key AS permission_key, p.status, p.delegable, p.principal_kinds, p.agent_approval, s.policy_version
FROM authorization_grants ag
LEFT JOIN roles r ON r.id = ag.role_id
JOIN permissions p ON p.status <> 'disabled' AND (
    (ag.role_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM role_permissions rp
        WHERE rp.role_id = ag.role_id AND rp.permission_id = p.id
    ))
    OR (ag.permission_keys IS NOT NULL AND ag.permission_keys ? p.key)
)
JOIN spaces s ON s.id = ag.space_id
LEFT JOIN member_groups mg ON mg.group_id = ag.grantee_group_id
LEFT JOIN groups grant_group ON grant_group.id = ag.grantee_group_id
WHERE (ag.grantee_member_id = sqlc.arg(member_id) OR mg.group_id IS NOT NULL)
  AND (ag.grantee_group_id IS NULL OR grant_group.status = 'active')
  AND ag.revoked_at IS NULL
  AND (sqlc.narg(permission_key)::text IS NULL OR p.key = sqlc.narg(permission_key))
ORDER BY ag.id, p.key;

-- name: GetGrantInSpace :one
SELECT id, space_id, role_id, permission_keys, grantee_member_id, grantee_group_id, scope, anchor_space_id, anchor_group_id, granted_by, created_at, revoked_at
FROM authorization_grants
WHERE id = sqlc.arg(id) AND space_id = sqlc.arg(space_id);

-- name: GetGroupInSpace :one
SELECT id, space_id, name, parent_id, kind, owner_member_id, status, created_at
FROM groups
WHERE id = sqlc.arg(id) AND space_id = sqlc.arg(space_id);

-- name: ListGrantResourceGroups :many
SELECT DISTINCT COALESCE(ag.grantee_group_id, position.group_id, '')::text AS resource_group_id
FROM authorization_grants ag
LEFT JOIN LATERAL (
    SELECT CASE WHEN count(*) = 1 THEN min(gm.group_id) END AS group_id
    FROM group_members gm
    JOIN groups g ON g.id = gm.group_id AND g.status = 'active'
    WHERE gm.member_id = ag.grantee_member_id AND gm.space_id = ag.space_id
) position ON true
WHERE ag.space_id = sqlc.arg(space_id) AND ag.revoked_at IS NULL
ORDER BY resource_group_id;

-- name: ListGrantsInSpace :many
SELECT ag.*, COALESCE(ag.grantee_group_id, position.group_id, '')::text AS resource_group_id
FROM authorization_grants ag
LEFT JOIN LATERAL (
    SELECT CASE WHEN count(*) = 1 THEN min(gm.group_id) END AS group_id
    FROM group_members gm
    JOIN groups g ON g.id = gm.group_id AND g.status = 'active'
    WHERE gm.member_id = ag.grantee_member_id AND gm.space_id = ag.space_id
) position ON true
WHERE ag.space_id = sqlc.arg(space_id) AND ag.revoked_at IS NULL
  AND ((COALESCE(ag.grantee_group_id, position.group_id) IS NULL AND sqlc.arg(include_space_grants)::boolean)
       OR COALESCE(ag.grantee_group_id, position.group_id) = ANY(sqlc.arg(visible_group_ids)::text[]))
  AND (sqlc.narg(cursor_at)::timestamptz IS NULL
       OR (ag.created_at, ag.id) < (sqlc.narg(cursor_at)::timestamptz, sqlc.narg(cursor_id)::text))
ORDER BY ag.created_at DESC, ag.id DESC
LIMIT sqlc.arg(limit_count);

-- name: GetGroupSpaceForAuthorization :one
SELECT space_id FROM groups WHERE id = sqlc.arg(id);

-- name: GetPermissionByKey :one
SELECT id, key, description, status, delegable, principal_kinds, agent_approval, created_at FROM permissions WHERE key=sqlc.arg(key);

-- name: GetSpaceEnvelopePermission :one
SELECT e.mode
FROM space_envelopes p
LEFT JOIN space_envelope_entries e
  ON e.space_id = p.space_id
 AND e.permission_id = (SELECT id FROM permissions WHERE key = sqlc.arg(permission_key))
WHERE p.space_id = sqlc.arg(space_id);

-- name: CheckSpaceEnvelopeLineage :one
WITH RECURSIVE lineage AS (
    SELECT s.id, s.parent_id, s.status, ARRAY[s.id] AS visited, 1 AS depth
    FROM spaces s
    WHERE s.id = sqlc.arg(space_id)
    UNION ALL
    SELECT parent.id, parent.parent_id, parent.status, array_append(child.visited, parent.id), child.depth + 1
    FROM lineage child
    JOIN spaces parent ON parent.id = child.parent_id
    WHERE child.status = 'active' AND child.depth < 64 AND parent.id <> ALL(child.visited)
)
SELECT CASE
           WHEN tail.status <> 'active' THEN 'inactive'
           WHEN tail.parent_id IS NULL OR tail.parent_id = '' THEN 'active'
           WHEN tail.parent_id = ANY(tail.visited) THEN 'cycle'
           WHEN tail.depth = 64 THEN 'too_deep'
           ELSE 'inactive'
       END::text AS lineage_status,
       NOT EXISTS (
           SELECT 1
           FROM lineage node
           JOIN space_envelopes envelope ON envelope.space_id = node.id
           LEFT JOIN space_envelope_entries entry
               ON entry.space_id = envelope.space_id
              AND entry.permission_id = (SELECT id FROM permissions WHERE key = sqlc.arg(permission_key))
           WHERE entry.permission_id IS NULL
       ) AS permitted
FROM (SELECT status, parent_id, visited, depth FROM lineage ORDER BY depth DESC LIMIT 1) tail;

-- name: GetGroupEnvelopePermission :one
SELECT e.mode
FROM group_envelopes p
LEFT JOIN group_envelope_entries e
  ON e.group_id = p.group_id
 AND e.permission_id = (SELECT id FROM permissions WHERE key = sqlc.arg(permission_key))
WHERE p.group_id = sqlc.arg(group_id);
