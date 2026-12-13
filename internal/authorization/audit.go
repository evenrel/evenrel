package authorization

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authz/engine"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type AuditQuery struct {
	SpaceID        string
	GroupID        string
	MemberID       string
	DecisionID     string
	RequestID      string
	Action         string
	Cursor         string
	Limit          int
	RecheckSession func(context.Context, *db.Queries) error
}

type AuditPage struct {
	Events     []audit.Event
	NextCursor string
}

func (s *Service) ListAuditLogs(ctx context.Context, actorID string, in AuditQuery) (AuditPage, error) {
	var out AuditPage
	err := s.readAuditLogs(ctx, actorID, in, func(_ *db.Queries, page AuditPage) error {
		out = page
		return nil
	})
	if err != nil {
		return AuditPage{}, err
	}
	return out, nil
}

func (s *Service) ExportAuditLogs(ctx context.Context, actorID string, in AuditQuery, format string) (audit.Export, error) {
	var out audit.Export
	err := s.readAuditLogs(ctx, actorID, in, func(q *db.Queries, page AuditPage) error {
		content, err := audit.EncodeExport(page.Events, format)
		if err != nil {
			return err
		}
		if err := audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{
			ActorType: "member", ActorID: actorID, MemberID: actorID, Action: "audit.export",
			Outcome: "success", Permission: "auth.audit:read",
			Resource: audit.Resource{Type: "audit_export", ID: in.SpaceID, SpaceID: in.SpaceID, GroupID: in.GroupID},
			Metadata: map[string]string{"format": format, "count": strconv.Itoa(len(page.Events))},
		}); err != nil {
			return err
		}
		out = audit.Export{Content: content, NextCursor: page.NextCursor}
		return nil
	})
	if err != nil {
		return audit.Export{}, err
	}
	return out, nil
}

func (s *Service) readAuditLogs(ctx context.Context, actorID string, in AuditQuery, prepare func(*db.Queries, AuditPage) error) error {
	if s == nil || s.Store == nil {
		return apierr.New("UNAVAILABLE", "audit queries are unavailable")
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	if in.Limit < 1 || in.Limit > 100 || len(in.Cursor) > 512 {
		return apierr.New("VALIDATION_FAILED", "limit must be between 1 and 100 and cursor must be valid")
	}
	for _, filter := range []string{in.Action, in.MemberID, in.DecisionID, in.RequestID, in.GroupID} {
		if !utf8.ValidString(filter) || utf8.RuneCountInString(filter) > 128 || strings.ContainsRune(filter, '\x00') {
			return apierr.New("VALIDATION_FAILED", "audit filters are invalid")
		}
	}
	return s.Store.InTx(ctx, func(q *db.Queries) error {
		var out AuditPage
		if in.GroupID != "" {
			if _, err := q.GetGroupInSpace(ctx, db.GetGroupInSpaceParams{ID: in.GroupID, SpaceID: in.SpaceID}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return apierr.New("NOT_FOUND", "audit group was not found in this Space")
				}
				return err
			}
		}
		base := CheckRequest{MemberID: actorID, Permission: "auth.audit:read", ResourceSpace: in.SpaceID, ResourceGroup: in.GroupID}
		decision, err := s.CheckNodeTx(ctx, q, base)
		if err != nil {
			return err
		}
		if in.GroupID != "" && decision.Effect != engine.Allow {
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied access to these audit records."}
		}
		groups, err := q.ListAuditGroups(ctx, db.ListAuditGroupsParams{SpaceID: in.SpaceID, GroupID: auditNullableText(in.GroupID)})
		if err != nil {
			return err
		}
		visibleGroups := make([]string, 0, len(groups))
		for _, id := range groups {
			groupRequest := base
			groupRequest.ResourceGroup = id
			groupDecision, err := s.CheckTx(ctx, q, groupRequest)
			if err != nil {
				return err
			}
			if groupDecision.Effect == engine.Allow {
				visibleGroups = append(visibleGroups, id)
			}
		}
		includeSpace := in.GroupID == "" && decision.Effect == engine.Allow
		if !includeSpace && len(visibleGroups) == 0 {
			if decision.Effect == engine.Allow {
				return apierr.New("UNAVAILABLE", "Audit scope changed; restart the query with current authority.")
			}
			return &apierr.Error{Code: decision.Code, Message: "The authorization engine denied access to these audit records."}
		}
		params := db.ListSpaceAuditParams{
			SpaceID: auditNullableText(in.SpaceID), IncludeSpaceEvents: includeSpace, VisibleGroupIds: visibleGroups,
			Action: auditNullableText(in.Action), MemberID: auditNullableText(in.MemberID),
			DecisionID: auditNullableText(in.DecisionID), RequestID: auditNullableText(in.RequestID),
			LimitCount: int32(in.Limit + 1),
		}
		if in.Cursor != "" {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(in.Cursor)
			if err != nil || !utf8.Valid(raw) || !ids.AuditID(raw).Valid() || strings.ContainsAny(string(raw), "\x00\r\n") {
				return apierr.New("VALIDATION_FAILED", "audit cursor is invalid for this query")
			}
			cursorAt, err := q.GetSpaceAuditCursor(ctx, db.GetSpaceAuditCursorParams{
				ID: string(raw), SpaceID: auditNullableText(in.SpaceID), IncludeSpaceEvents: includeSpace, VisibleGroupIds: visibleGroups,
				Action: params.Action, MemberID: params.MemberID, DecisionID: params.DecisionID, RequestID: params.RequestID,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				return apierr.New("VALIDATION_FAILED", "audit cursor is invalid for this query")
			}
			if err != nil {
				return err
			}
			params.CursorAt, params.CursorID = cursorAt, auditNullableText(string(raw))
		}
		rows, err := q.ListSpaceAudit(ctx, params)
		if err != nil {
			return err
		}
		if len(rows) > in.Limit {
			rows = rows[:in.Limit]
			out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(rows[len(rows)-1].ID))
		}
		out.Events = make([]audit.Event, 0, len(rows))
		nodes := make(map[string]struct{})
		for _, row := range rows {
			event, err := audit.EventFromRow(row)
			if err != nil {
				return err
			}
			out.Events = append(out.Events, event)
			nodes[row.ResourceGroupID.String] = struct{}{}
		}
		if err := prepare(q, out); err != nil {
			return err
		}
		// Encoding or the audit insert can block after the initial decision.
		// Check every returned node once before releasing the page, including
		// a witness for the original authority when there are no matching rows.
		if len(nodes) == 0 {
			if includeSpace {
				nodes[""] = struct{}{}
			} else {
				nodes[visibleGroups[0]] = struct{}{}
			}
		}
		for groupID := range nodes {
			rowRequest := base
			rowRequest.ResourceGroup = groupID
			current, err := s.CheckTx(ctx, q, rowRequest)
			if err != nil {
				return err
			}
			if current.Effect != engine.Allow {
				return &apierr.Error{Code: current.Code, Message: "Audit access changed; restart the query with current authority."}
			}
		}
		if err := validateHumanActorTx(ctx, q, actorID); err != nil {
			return err
		}
		if in.RecheckSession != nil {
			return in.RecheckSession(ctx, q)
		}
		return nil
	})
}

func auditNullableText(value string) pgtype.Text {
	return pgtype.Text{String: value, Valid: value != ""}
}
