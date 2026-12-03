package ops

import (
	"context"

	"github.com/plystra/auth/internal/audit"
	"github.com/plystra/auth/internal/operator"
)

type auditLogsInput struct {
	Authorization string `header:"Authorization"`
	Action        string `query:"action" maxLength:"128"`
	RequestID     string `query:"request_id" maxLength:"128"`
	UserID        string `query:"user_id" maxLength:"128"`
	Cursor        string `query:"cursor" maxLength:"512"`
	Limit         int    `query:"limit" default:"50" minimum:"1" maximum:"100"`
}

type auditLogsOutput struct {
	Body struct {
		Data       []audit.Event `json:"data"`
		NextCursor string        `json:"next_cursor,omitempty"`
	}
}

func (a *API) listAuditLogs(ctx context.Context, in *auditLogsInput) (*auditLogsOutput, error) {
	token, err := bearer(in.Authorization)
	if err != nil {
		return nil, err
	}
	page, err := a.Operators.ListAuditLogs(ctx, token, operator.AuditQuery{
		Action: in.Action, RequestID: in.RequestID, UserID: in.UserID, Cursor: in.Cursor, Limit: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	out := &auditLogsOutput{}
	out.Body.Data, out.Body.NextCursor = page.Events, page.NextCursor
	return out, nil
}
