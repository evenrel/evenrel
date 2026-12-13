package principal

import (
	"context"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/approval"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/evenrel/evenrel/internal/security"
)

type listApprovalsInput struct {
	Authorization string `header:"Authorization"`
	View          string `query:"view" enum:"history" doc:"Omit for the account inbox. History lists up to 50 requests for the selected human member."`
}

type getApprovalInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id" pattern:"^apr_[0-7][0-9A-HJKMNP-TV-Z]{25}$" maxLength:"30"`
}

type decideApprovalInput struct {
	Authorization string `header:"Authorization"`
	ID            string `path:"id"`
}

type approvalListOutput struct {
	Body struct {
		Data []approval.InboxRequest `json:"data"`
	}
}

type approvalDecisionOutput struct {
	Body struct {
		Data approval.Request `json:"data"`
	}
}

type approvalDetailOutput struct {
	Body struct {
		Data approval.InboxRequest `json:"data"`
	}
}

func (a *API) registerApprovalRoutes(api huma.API) {
	route.Register(api, route.NewSpec("approvals.list", "GET", "/v1/approvals", route.Principal, "", []route.Subject{route.User}), a.listApprovals)
	route.Register(api, route.NewSpec("approvals.get", "GET", "/v1/approvals/{id}", route.Principal, "", []route.Subject{route.User}), a.getApproval)
	route.Register(api, route.NewSpec("approvals.approve", "POST", "/v1/approvals/{id}/approve", route.Principal, "", []route.Subject{route.User}, route.WithStepUp()), a.approveApproval)
	route.Register(api, route.NewSpec("approvals.reject", "POST", "/v1/approvals/{id}/reject", route.Principal, "", []route.Subject{route.User}, route.WithStepUp()), a.rejectApproval)
}

func (a *API) listApprovals(ctx context.Context, in *listApprovalsInput) (*approvalListOutput, error) {
	rows, err := a.readApprovals(ctx, in.Authorization, in.View == "history", "")
	if err != nil {
		return nil, err
	}
	out := &approvalListOutput{}
	out.Body.Data = rows
	return out, nil
}

func (a *API) getApproval(ctx context.Context, in *getApprovalInput) (*approvalDetailOutput, error) {
	rows, err := a.readApprovals(ctx, in.Authorization, true, in.ID)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, apierr.New("NOT_FOUND", "approval request was not found")
	}
	out := &approvalDetailOutput{}
	out.Body.Data = rows[0]
	return out, nil
}

func (a *API) readApprovals(ctx context.Context, header string, history bool, approvalID string) ([]approval.InboxRequest, error) {
	if a.Approvals == nil {
		return nil, apierr.New("UNAVAILABLE", "approvals are unavailable")
	}
	claims, err := a.authenticatePrincipal(ctx, header)
	if err != nil {
		return nil, err
	}
	if claims.Type != "user" {
		return nil, apierr.New("USER_ACCOUNT_REQUIRED", "approval requires a user account")
	}
	ctx = approval.WithUserSpaceAdmission(ctx, a.approvalAdmission(header, claims.Subject))
	if history {
		return a.Approvals.HistoryForUser(ctx, claims.Subject, claims.MemberID, approvalID)
	}
	return a.Approvals.ListForUser(ctx, claims.Subject)
}

func (a *API) approveApproval(ctx context.Context, in *decideApprovalInput) (*approvalDecisionOutput, error) {
	return a.decideApproval(ctx, in, true)
}

func (a *API) rejectApproval(ctx context.Context, in *decideApprovalInput) (*approvalDecisionOutput, error) {
	return a.decideApproval(ctx, in, false)
}

func (a *API) decideApproval(ctx context.Context, in *decideApprovalInput, approve bool) (*approvalDecisionOutput, error) {
	if a.Approvals == nil {
		return nil, apierr.New("UNAVAILABLE", "approvals are unavailable")
	}
	claims, err := a.authenticatePrincipal(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	if claims.Type != "user" {
		return nil, apierr.New("USER_ACCOUNT_REQUIRED", "approval requires a user account")
	}
	operation := "approvals.reject"
	if approve {
		operation = "approvals.approve"
	}
	ctx, err = a.principalStepUpContext(principalAuditContext(ctx, claims), in.Authorization, operation, map[string]any{"approval_id": in.ID})
	if err != nil {
		return nil, err
	}
	ctx = approval.WithUserSpaceAdmission(ctx, a.approvalAdmission(in.Authorization, claims.Subject))
	decided, err := a.Approvals.Decide(ctx, claims.Subject, in.ID, approve)
	if err != nil {
		return nil, err
	}
	out := &approvalDecisionOutput{}
	out.Body.Data = decided
	return out, nil
}

func (a *API) approvalAdmission(authorizationHeader, userID string) approval.UserSpaceAdmission {
	token := strings.Fields(authorizationHeader)[1]
	return func(ctx context.Context, q *db.Queries, spaces ...string) (bool, error) {
		claims, active, err := a.Sessions.IntrospectForSpaceTx(ctx, q, token, security.DefaultApplicationAudience, spaces...)
		return active && claims.Type == "user" && claims.Subject == userID, err
	}
}
