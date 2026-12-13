package ops

import (
	"context"

	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/operator"
	"github.com/evenrel/evenrel/internal/route"
)

type AuditLogsInput struct {
	Authorization string `header:"Authorization"`
	Action        string `query:"action" maxLength:"128"`
	RequestID     string `query:"request_id" maxLength:"128"`
	UserID        string `query:"user_id" maxLength:"128"`
	Cursor        string `query:"cursor" maxLength:"512"`
	Limit         int    `query:"limit" default:"50" minimum:"1" maximum:"100"`
}

func (in *AuditLogsInput) query() operator.AuditQuery {
	return operator.AuditQuery{
		Action: in.Action, RequestID: in.RequestID, UserID: in.UserID, Cursor: in.Cursor, Limit: in.Limit,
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
	token, err := bearer(in.Authorization)
	if err != nil {
		return nil, err
	}
	page, err := a.Operators.ListAuditLogs(ctx, token, in.query())
	if err != nil {
		return nil, err
	}
	out := &auditLogsOutput{}
	out.Body.Data, out.Body.NextCursor = page.Events, page.NextCursor
	return out, nil
}

func (a *API) exportAuditLogs(ctx context.Context, in *auditExportInput) (*route.AuditExportOutput, error) {
	token, err := bearer(in.Authorization)
	if err != nil {
		return nil, err
	}
	page, err := a.Operators.ExportAuditLogs(ctx, token, in.query(), in.Format)
	if err != nil {
		return nil, err
	}
	return route.NewAuditExportOutput(in.Format, page.NextCursor, page.Content), nil
}
