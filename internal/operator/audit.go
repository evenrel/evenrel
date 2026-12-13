package operator

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/jackc/pgx/v5"
)

type AuditQuery struct {
	Action    string
	RequestID string
	UserID    string
	Cursor    string
	Limit     int
}

type AuditPage struct {
	Events     []audit.Event
	NextCursor string
}

func (s *Service) ListAuditLogs(ctx context.Context, raw string, in AuditQuery) (AuditPage, error) {
	var out AuditPage
	err := s.readAuditLogs(ctx, raw, in, "ops.audit.list", func(page AuditPage) error {
		out = page
		return nil
	})
	if err != nil {
		return AuditPage{}, err
	}
	return out, nil
}

func (s *Service) ExportAuditLogs(ctx context.Context, raw string, in AuditQuery, format string) (audit.Export, error) {
	var out audit.Export
	err := s.readAuditLogs(ctx, raw, in, "ops.audit.export", func(page AuditPage) error {
		content, err := audit.EncodeExport(page.Events, format)
		if err != nil {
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

// Prepare the complete page before the success audit and final session check.
// Neither a failed encoding nor a rolled-back read can release an attachment.
func (s *Service) readAuditLogs(ctx context.Context, raw string, in AuditQuery, operation string, prepare func(AuditPage) error) error {
	if s == nil || s.Store == nil {
		return apierr.New("UNAVAILABLE", "audit queries are unavailable")
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	if in.Limit < 1 || in.Limit > 100 || len(in.Cursor) > 512 ||
		len(in.Action) > 128 || len(in.RequestID) > 128 || len(in.UserID) > 128 ||
		!utf8.ValidString(in.Action) || !utf8.ValidString(in.RequestID) || !utf8.ValidString(in.UserID) ||
		strings.ContainsRune(in.Action+in.RequestID+in.UserID, '\x00') {
		return apierr.New("VALIDATION_FAILED", "audit filters or pagination are invalid")
	}
	return s.run(ctx, raw, operation, "ops:audit:read", nil, true, func(q *db.Queries, _ Session) error {
		var out AuditPage
		params := db.ListGlobalAuditParams{
			Action: nullable(in.Action), RequestID: nullable(in.RequestID), UserID: nullable(in.UserID), LimitCount: int32(in.Limit + 1),
		}
		if in.Cursor != "" {
			cursor, err := base64.RawURLEncoding.Strict().DecodeString(in.Cursor)
			if err != nil || !utf8.Valid(cursor) || !ids.AuditID(cursor).Valid() || strings.ContainsAny(string(cursor), "\x00\r\n") {
				return apierr.New("VALIDATION_FAILED", "audit cursor is invalid for this query")
			}
			at, err := q.GetGlobalAuditCursor(ctx, db.GetGlobalAuditCursorParams{
				ID: string(cursor), Action: params.Action, RequestID: params.RequestID, UserID: params.UserID,
			})
			if errors.Is(err, pgx.ErrNoRows) {
				return apierr.New("VALIDATION_FAILED", "audit cursor is invalid for this query")
			}
			if err != nil {
				return err
			}
			params.CursorAt, params.CursorID = at, nullable(string(cursor))
		}
		rows, err := q.ListGlobalAudit(ctx, params)
		if err != nil {
			return err
		}
		if len(rows) > in.Limit {
			rows = rows[:in.Limit]
			out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(rows[len(rows)-1].ID))
		}
		out.Events = make([]audit.Event, 0, len(rows))
		for _, row := range rows {
			event, err := audit.EventFromRow(row)
			if err != nil {
				return err
			}
			out.Events = append(out.Events, event)
		}
		return prepare(out)
	})
}
