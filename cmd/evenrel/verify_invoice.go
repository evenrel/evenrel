package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/spf13/cobra"
)

type invoiceReadOptions struct {
	business, principal, space, allowed, denied string
}

type invoiceReadCredentials struct {
	Access secret.String `json:"access_token"`
	Audit  secret.String `json:"audit_token"`
}

func verifyInvoiceReadCommand() *cobra.Command {
	var options invoiceReadOptions
	var asJSON bool
	cmd := &cobra.Command{
		Use:           "invoice-read",
		Short:         "check Invoice SaaS reads and audits using two access tokens on standard input",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			failure := options.verify(cmd.Context(), cmd.InOrStdin())
			if failure != nil {
				if asJSON {
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(failure); err != nil {
						return err
					}
				}
				return failure
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"scope": "invoice_read",
					"checks": map[string]string{
						"anonymous_rejected": "passed", "authorized_read": "passed",
						"out_of_scope_rejected": "passed", "denial_audit": "passed", "read_audit": "passed",
					},
				})
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Invoice read passed: anonymous rejection, authorized read, group restriction, denial and read audits.")
			return err
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&options.business, "invoice-origin", "", "trusted Invoice SaaS origin")
	flags.StringVar(&options.principal, "principal-origin", "", "trusted EvenRel principal origin")
	flags.StringVar(&options.space, "space-id", "", "customer Space containing both invoices")
	flags.StringVar(&options.allowed, "invoice-id", "", "invoice readable by the application access token")
	flags.StringVar(&options.denied, "denied-invoice-id", "", "invoice outside the same token's group scope")
	flags.BoolVar(&asJSON, "json", false, "write the verification report as JSON")
	return cmd
}

var verifyInvoiceID = regexp.MustCompile(`^inv_[a-zA-Z0-9_-]{1,124}$`)

func invoiceVerificationError(code, check, advice string) *apierr.Error {
	return verificationFailure("invoice_read", "Invoice", code, check, advice)
}

func (o invoiceReadOptions) verify(ctx context.Context, input io.Reader) *apierr.Error {
	if !verifyOrigin(o.business) || !verifyOrigin(o.principal) || !verifySpaceID.MatchString(o.space) ||
		!verifyInvoiceID.MatchString(o.allowed) || !verifyInvoiceID.MatchString(o.denied) || o.allowed == o.denied {
		return invoiceVerificationError("VALIDATION_FAILED", "input", "Use HTTPS or literal loopback HTTP origins, a Space ID and two distinct invoice IDs.")
	}
	var credentials invoiceReadCredentials
	if !readVerificationInput(input, &credentials) ||
		credentials.Access == credentials.Audit || len(credentials.Access) > 16384 || len(credentials.Audit) > 16384 ||
		!verifyJWT.MatchString(credentials.Access.Value()) || !verifyJWT.MatchString(credentials.Audit.Value()) {
		return invoiceVerificationError("VALIDATION_FAILED", "credentials", "Provide one JSON object with distinct access_token and audit_token JWTs on standard input.")
	}
	client := verificationHTTPClient()
	var allowedGroup, allowRequest, allowDecision, denyDecision, denyRequest, denyCode string
	for _, probe := range []struct {
		check, invoice string
		token          secret.String
		status         int
	}{
		{"anonymous_rejected", o.allowed, "", http.StatusUnauthorized},
		{"authorized_read", o.allowed, credentials.Access, http.StatusOK},
		{"out_of_scope_rejected", o.denied, credentials.Access, http.StatusForbidden},
	} {
		var response struct {
			Data *struct {
				ID      string `json:"id"`
				SpaceID string `json:"space_id"`
				GroupID string `json:"group_id"`
			} `json:"data"`
			Error *struct {
				Code      string `json:"code"`
				RequestID string `json:"request_id"`
				Details   struct {
					DecisionID string `json:"decision_id"`
				} `json:"details"`
			} `json:"error"`
		}
		endpoint := strings.TrimSuffix(o.business, "/") + "/invoices/" + probe.invoice
		requestID := string(ids.New[ids.ID]("req"))
		header, failure := verificationGET(ctx, client, endpoint, requestID, probe.token, probe.status, probe.check, &response, invoiceVerificationError)
		if failure != nil {
			return failure
		}
		switch probe.status {
		case http.StatusUnauthorized:
			if response.Data != nil || response.Error == nil || response.Error.Code != "INVALID_TOKEN" || response.Error.RequestID != requestID {
				return invoiceVerificationError("VALIDATION_FAILED", probe.check, "Reject anonymous requests before looking up the invoice.")
			}
		case http.StatusOK:
			allowDecision = header.Get("X-Auth-Decision-Id")
			if response.Error != nil || response.Data == nil || response.Data.ID != o.allowed || response.Data.SpaceID != o.space ||
				!ids.GroupID(response.Data.GroupID).Valid() || !verifyDecision.MatchString(allowDecision) {
				return invoiceVerificationError("VALIDATION_FAILED", probe.check, "Check the invoice location and return the online decision ID.")
			}
			allowedGroup, allowRequest = response.Data.GroupID, requestID
		case http.StatusForbidden:
			if response.Data != nil || response.Error == nil || response.Error.Code != "SCOPE_OUT_OF_BOUNDS" ||
				response.Error.RequestID != requestID || !verifyDecision.MatchString(response.Error.Details.DecisionID) ||
				response.Error.Details.DecisionID == allowDecision {
				return invoiceVerificationError("VALIDATION_FAILED", probe.check, "Use an existing invoice outside the delegated group and return its denied decision without data.")
			}
			denyDecision, denyRequest, denyCode = response.Error.Details.DecisionID, requestID, response.Error.Code
		}
	}
	lookup := func(ctx context.Context, check string, query url.Values) (*audit.Event, *apierr.Error) {
		return lookupAudit(ctx, client, o.principal, o.space, credentials.Audit, check, query, invoiceVerificationError)
	}
	event, failure := lookup(ctx, "denial_audit", url.Values{"action": {"authz.check"}, "request_id": {denyRequest}, "decision_id": {denyDecision}})
	if failure != nil {
		return failure
	}
	if event == nil {
		return invoiceVerificationError("VALIDATION_FAILED", "denial_audit", "Check Space audit visibility and propagate the request ID to authz.check.")
	}
	if event.Action != "authz.check" || event.Outcome != "deny" || event.DecisionID != denyDecision || event.RequestID != denyRequest ||
		event.DenyCode != denyCode || event.ResourceType != "invoice" || event.ResourceID != o.denied || event.SpaceID != o.space ||
		!ids.ApplicationID(event.ApplicationID).Valid() || !ids.MemberID(event.MemberID).Valid() ||
		!ids.GroupID(event.ResourceGroupID).Valid() || event.ResourceGroupID == allowedGroup || event.PermissionKey != "invoice:read" {
		return invoiceVerificationError("VALIDATION_FAILED", "denial_audit", "Check the denied invoice's persisted group, Space, permission and decision in the audit log.")
	}
	// The SaaS delivers business receipts asynchronously. Poll only the audit
	// endpoint so a delayed receipt cannot generate another business event.
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		read, failure := lookup(wait, "read_audit", url.Values{"action": {"invoice.read"}, "request_id": {allowRequest}})
		if failure != nil {
			return failure
		}
		if read != nil {
			if read.Action != "invoice.read" || read.Outcome != "success" || read.RequestID != allowRequest ||
				read.SpaceID != o.space || read.ResourceType != "invoice" || read.ResourceID != o.allowed ||
				read.ResourceGroupID != allowedGroup || read.MemberID != event.MemberID || read.ApplicationID != event.ApplicationID {
				return invoiceVerificationError("VALIDATION_FAILED", "read_audit", "Correlate the read receipt with the same application, member, invoice and authorized group.")
			}
			return nil
		}
		select {
		case <-wait.Done():
			return invoiceVerificationError("UNAVAILABLE", "read_audit", "Check the Invoice SaaS audit worker, delivery status and audit visibility.")
		case <-time.After(500 * time.Millisecond):
		}
	}
}
