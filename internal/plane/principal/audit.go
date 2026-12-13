package principal

import (
	"context"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/authorization"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/security"
)

type AuditLogsInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id"`
	GroupID       string `query:"group_id" maxLength:"128"`
	MemberID      string `query:"member_id" maxLength:"128"`
	DecisionID    string `query:"decision_id" maxLength:"128"`
	RequestID     string `query:"request_id" maxLength:"128"`
	Action        string `query:"action" maxLength:"128"`
	Cursor        string `query:"cursor" maxLength:"512"`
	Limit         int    `query:"limit" default:"50" minimum:"1" maximum:"100"`
}

func (a *API) auditQuery(in *AuditLogsInput) authorization.AuditQuery {
	// resolvePrincipalMember has already authenticated this bearer.
	token := strings.Fields(in.Authorization)[1]
	return authorization.AuditQuery{
		SpaceID: in.ID, GroupID: in.GroupID, MemberID: in.MemberID,
		DecisionID: in.DecisionID, RequestID: in.RequestID, Action: in.Action,
		Cursor: in.Cursor, Limit: in.Limit,
		RecheckSession: func(ctx context.Context, q *db.Queries) error {
			_, active, err := a.Sessions.IntrospectForSpaceTx(ctx, q, token, security.DefaultApplicationAudience, in.ID)
			if err != nil {
				return err
			}
			if !active {
				return apierr.New("UNAUTHENTICATED", "The access token is no longer active.")
			}
			return nil
		},
	}
}

type auditExportInput struct {
	AuditLogsInput
	Format string `query:"format" required:"true" enum:"csv,jsonl" doc:"UTF-8 attachment format. Each CSV page includes its header."`
}

type auditLogsOutput struct {
	Body struct {
		Data       []audit.Event `json:"data"`
		NextCursor string        `json:"next_cursor,omitempty"`
	}
}

func (a *API) listAuditLogs(ctx context.Context, in *AuditLogsInput) (*auditLogsOutput, error) {
	actor, ctx, err := a.resolvePrincipalMember(ctx, in.Authorization, in.ID)
	if err != nil {
		return nil, err
	}
	page, err := a.Authorization.ListAuditLogs(ctx, actor.ID, a.auditQuery(in))
	if err != nil {
		return nil, err
	}
	out := &auditLogsOutput{}
	out.Body.Data, out.Body.NextCursor = page.Events, page.NextCursor
	return out, nil
}

func (a *API) exportAuditLogs(ctx context.Context, in *auditExportInput) (*route.AuditExportOutput, error) {
	actor, ctx, err := a.resolvePrincipalMember(ctx, in.Authorization, in.ID)
	if err != nil {
		return nil, err
	}
	page, err := a.Authorization.ExportAuditLogs(ctx, actor.ID, a.auditQuery(&in.AuditLogsInput), in.Format)
	if err != nil {
		return nil, err
	}
	return route.NewAuditExportOutput(in.Format, page.NextCursor, page.Content), nil
}
