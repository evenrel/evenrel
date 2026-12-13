package enterprise

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/jackc/pgx/v5"
)

type ssoMappingAuthority struct {
	MemberID string `json:"member_id"`
	UserID   string `json:"user_id,omitempty"`
}

func validateSSORoleMappings(mappings map[string]string) error {
	if len(mappings) > maxRoleMappings {
		return apierr.New("validation_failed", "too many SSO role mappings")
	}
	for group, roleID := range mappings {
		if strings.TrimSpace(group) == "" || len(group) > 256 || strings.TrimSpace(roleID) == "" || len(roleID) > 128 {
			return apierr.New("validation_failed", "SSO role mappings are invalid")
		}
	}
	return nil
}

func normalizedSSOGroupsClaim(claim string) string {
	if trimmed := strings.TrimSpace(claim); trimmed != "" {
		return trimmed
	}
	return defaultGroupsClaim
}

func SSORoleMappingUpdateRequest(spaceID, connectionID, ifMatch string, mappings map[string]string, groupsClaim *string) map[string]string {
	request := map[string]string{
		"operation": SSOConnectionUpdateOperation, "space_id": spaceID, "connection_id": connectionID,
		"if_match": ifMatch,
	}
	if mappings != nil {
		encoded, _ := json.Marshal(mappings)
		request["role_mappings_digest"] = sha256Hex(string(encoded))
	}
	if groupsClaim != nil {
		request["groups_claim_digest"] = sha256Hex(normalizedSSOGroupsClaim(*groupsClaim))
	}
	return request
}

func (s *Service) ReplaceSSORoleMappings(ctx context.Context, actorMemberID, spaceID, connectionID, ifMatch string, mappings map[string]string, groupsClaim *string) (Connection, error) {
	if err := validateSSORoleMappings(mappings); err != nil {
		return Connection{}, err
	}
	if mappings == nil && groupsClaim == nil {
		return Connection{}, apierr.New("validation_failed", "provide groups_claim or role_mappings")
	}
	var claim string
	if groupsClaim != nil {
		claim = normalizedSSOGroupsClaim(*groupsClaim)
		if len(claim) > 128 || strings.ContainsRune(claim, '\x00') {
			return Connection{}, apierr.New("validation_failed", "groups_claim must be a valid field name of at most 128 bytes")
		}
	}
	request := SSORoleMappingUpdateRequest(spaceID, connectionID, ifMatch, mappings, groupsClaim)
	var out Connection
	err := s.Store.InTx(ctx, func(q *db.Queries) error {
		effective := mappings
		if effective == nil {
			// Read only a hint for the role locks. The connection lock and ETag
			// check below establish which mappings may actually be retained.
			hint, err := q.GetSSOConnectionInSpace(ctx, db.GetSSOConnectionInSpaceParams{ID: connectionID, SpaceID: spaceID})
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				if err := json.Unmarshal(hint.RoleMappings, &effective); err != nil {
					return err
				}
			}
		}
		roles, err := authorization.LockSSOMappingUpdateRolesTx(ctx, q, actorMemberID, spaceID, effective)
		if err != nil {
			return err
		}
		current, err := s.lockConnectionUpdateTx(ctx, q, actorMemberID, request)
		if err != nil {
			return err
		}
		var previous map[string]string
		if err := json.Unmarshal(current.RoleMappings, &previous); err != nil {
			return err
		}
		if mappings == nil && !maps.Equal(effective, previous) {
			return apierr.New("precondition_failed", "the SSO connection changed; read its current configuration")
		}
		nextClaim := current.GroupsClaim
		if groupsClaim != nil {
			nextClaim = claim
		}
		sourceChanged := nextClaim != current.GroupsClaim
		var sources map[string]ssoMappingAuthority
		if err := json.Unmarshal(current.RoleMappingAuthority, &sources); err != nil {
			return err
		}
		changed := make(map[string]string)
		updated := make(map[string]ssoMappingAuthority)
		actor := ssoMappingAuthority{MemberID: actorMemberID, UserID: authorization.HumanActorUserID(ctx, actorMemberID)}
		for group, role := range effective {
			if sourceChanged || role != previous[group] {
				changed[group], updated[group] = role, actor
			} else if source, ok := sources[group]; ok {
				updated[group] = source
			}
		}
		if err := s.Authorization.CheckSSOMappingUpdateDeltaTx(ctx, q, actorMemberID, spaceID, connectionID, changed, roles); err != nil {
			return err
		}
		encoded, err := json.Marshal(effective)
		if err != nil {
			return err
		}
		encodedSources, err := json.Marshal(updated)
		if err != nil {
			return err
		}
		row, err := q.ReplaceSSORoleMappings(ctx, db.ReplaceSSORoleMappingsParams{
			ID: connectionID, SpaceID: spaceID, GroupsClaim: nextClaim, RoleMappings: encoded, RoleMappingAuthority: encodedSources,
		})
		if err != nil {
			return err
		}
		out, err = connectionFromPublicRow(db.ListSSOConnectionsRow(row))
		if err != nil {
			return err
		}
		removed := 0
		for group := range previous {
			if _, retained := effective[group]; !retained {
				removed++
			}
		}
		return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
			ActorType: "member", ActorID: actorMemberID, MemberID: actorMemberID,
			Action: "sso.connection.role_mappings.update", Outcome: "success", Permission: "auth.connections:manage",
			Resource: audit.Resource{Type: "sso_connection", ID: connectionID, SpaceID: spaceID},
			Metadata: map[string]string{"changed": strconv.Itoa(len(changed)), "removed": strconv.Itoa(removed), "groups_claim_changed": strconv.FormatBool(sourceChanged)},
		})
	})
	if err != nil {
		return Connection{}, normalizeConnectionError(err)
	}
	return out, nil
}
