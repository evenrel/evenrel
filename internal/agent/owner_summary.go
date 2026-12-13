package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/evenrel/evenrel/internal/db"
)

type OwnedAgent struct {
	Agent
	OwnerSummary *OwnerSummary `json:"owner_summary,omitempty" doc:"Private metadata for the direct human owner using an unrestricted session."`
}

type OwnerSummary struct {
	CredentialKind          string         `json:"credential_kind" enum:"key,oauth_refresh,none"`
	CredentialStatus        string         `json:"credential_status" enum:"active,expired,revoked,none" doc:"Stored credential state only. Does not establish effective authority."`
	CredentialExpiresAt     *time.Time     `json:"credential_expires_at,omitempty"`
	AccessTokenTTLSeconds   int32          `json:"access_token_ttl_seconds" doc:"Current maximum lifetime for a newly issued access token."`
	OnlineRevocation        string         `json:"online_revocation" enum:"next_request" doc:"Online checks revalidate on the next request after a committed stop or removal."`
	LatestAccessTokenExpiry *time.Time     `json:"latest_access_token_expiry,omitempty" doc:"Maximum recorded exp across successful access token issues and exchanges. Does not imply online validity."`
	DirectGrants            *[]DirectGrant `json:"direct_grants,omitempty" doc:"Visible direct grants, including expanded roles. Excludes group inheritance and does not represent effective permissions."`
}

type DirectGrant struct {
	Permission    string `json:"permission"`
	RoleID        string `json:"role_id,omitempty"`
	Scope         string `json:"scope"`
	AnchorSpaceID string `json:"anchor_space_id,omitempty"`
	AnchorGroupID string `json:"anchor_group_id,omitempty"`
}

type ListAuthorizer interface {
	AgentListAccessTx(context.Context, *db.Queries, string) (db.ListAgentsForGroupParams, error)
}

func (s *Service) ListOwnedTx(ctx context.Context, q *db.Queries, ownerID string, authority ListAuthorizer) ([]OwnedAgent, error) {
	access, err := authority.AgentListAccessTx(ctx, q, ownerID)
	if err != nil {
		return nil, err
	}
	if access.GroupID == "" {
		return []OwnedAgent{}, nil
	}
	rows, err := q.ListAgentsForGroup(ctx, access)
	if err != nil {
		return nil, err
	}
	items := make([]OwnedAgent, 0, len(rows))
	for _, row := range rows {
		item := OwnedAgent{Agent: agentFromList(row, ownerID)}
		if access.IncludeSummary {
			summary := &OwnerSummary{
				CredentialKind: row.CredentialKind, CredentialStatus: row.CredentialStatus,
				AccessTokenTTLSeconds: row.AccessTokenTtlSeconds, OnlineRevocation: "next_request",
			}
			if row.CredentialExpiresAt.Valid {
				expiry := row.CredentialExpiresAt.Time.UTC()
				summary.CredentialExpiresAt = &expiry
			}
			if access.IncludeExpiry && row.LatestAccessTokenExpiry != "" {
				if expiry, err := time.Parse(time.RFC3339, row.LatestAccessTokenExpiry); err == nil {
					summary.LatestAccessTokenExpiry = &expiry
				}
			}
			if access.IncludeGrants {
				var grants []DirectGrant
				if err := json.Unmarshal(row.DirectGrants, &grants); err != nil {
					return nil, err
				}
				summary.DirectGrants = &grants
			}
			item.OwnerSummary = summary
		}
		items = append(items, item)
	}
	return items, nil
}
