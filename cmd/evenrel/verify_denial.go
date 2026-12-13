package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/spf13/cobra"
)

type denialEvidence struct {
	Audit         secret.String        `json:"audit_token"`
	ApplicationID string               `json:"application_id"`
	MemberID      string               `json:"member_id"`
	Action        string               `json:"action"`
	Resource      server.CheckResource `json:"resource"`
	Decision      server.CheckDecision `json:"decision"`
	RequestID     string               `json:"request_id,omitempty"`
}

func verifyDenialCommand() *cobra.Command {
	var principal, space string
	var asJSON bool
	cmd := &cobra.Command{
		Use:           "authz-denial",
		Short:         "match an existing authz.check denial to its Space audit using JSON on standard input",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if failure := verifyDenial(cmd.Context(), principal, space, cmd.InOrStdin()); failure != nil {
				if asJSON {
					if err := json.NewEncoder(cmd.OutOrStdout()).Encode(failure); err != nil {
						return err
					}
				}
				return failure
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"scope": "authz_denial", "decision": "deny", "transport": "not_recorded",
					"checks": map[string]string{
						"denial_audit": "passed", "decision_match": "passed", "owner_chain": "passed",
					},
				})
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "Matched authz.check denial and owner chain. The audit does not record the client transport.")
			return err
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&principal, "principal-origin", "", "trusted EvenRel principal origin")
	flags.StringVar(&space, "space-id", "", "Space whose audit contains the decision")
	flags.BoolVar(&asJSON, "json", false, "write the verification report as JSON")
	return cmd
}

func denialVerificationError(code, check, advice string) *apierr.Error {
	return verificationFailure("authz_denial", "Authorization denial", code, check, advice)
}

func verifyDenial(ctx context.Context, principal, space string, input io.Reader) *apierr.Error {
	if !verifyOrigin(principal) || !verifySpaceID.MatchString(space) {
		return denialVerificationError("VALIDATION_FAILED", "input", "Use a trusted HTTPS or literal loopback HTTP origin and a Space ID.")
	}
	var in denialEvidence
	if !readVerificationInput(input, &in) || len(in.Audit) > 16384 || !verifyJWT.MatchString(in.Audit.Value()) {
		return denialVerificationError("VALIDATION_FAILED", "input", "Provide one JSON object with the audit_token JWT and the original decision and authorization context on standard input.")
	}
	d, r := in.Decision, in.Resource
	version, err := strconv.ParseInt(d.PolicyVersion, 10, 64)
	if d.Decision != "deny" || strings.TrimSpace(d.DenyCode) == "" || !verifyDecision.MatchString(d.DecisionID) ||
		err != nil || version <= 0 || strconv.FormatInt(version, 10) != d.PolicyVersion {
		return denialVerificationError("VALIDATION_FAILED", "decision", "Use the original deny decision with its deny_code, decision_id and policy_version. Allow decisions have no denial audit.")
	}
	if !ids.ApplicationID(in.ApplicationID).Valid() || !ids.MemberID(in.MemberID).Valid() || strings.TrimSpace(in.Action) == "" ||
		strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Type) == "" || r.SpaceID != "" && r.SpaceID != space ||
		r.GroupID != "" && !ids.GroupID(r.GroupID).Valid() || r.OwnerMemberID != "" {
		return denialVerificationError("VALIDATION_FAILED", "context", "Provide a resolved application, member, action and resource in this Space. Resource owner IDs are not recorded.")
	}
	// Never repeat the check: it may consume an approval. Filter by the
	// decision, then compare the remaining evidence with the returned event.
	query := url.Values{"action": {"authz.check"}, "decision_id": {d.DecisionID}}
	event, failure := lookupAudit(ctx, verificationHTTPClient(), principal, space, in.Audit, "denial_audit", query, denialVerificationError)
	if failure != nil {
		return failure
	}
	if event == nil || !ids.AuditID(event.ID).Valid() || event.OccurredAt.IsZero() || event.Plane != "server" ||
		event.CredentialType != "application" || event.ActorType != "application" || !ids.APIKeyID(event.ActorID).Valid() ||
		event.Action != "authz.check" || event.Outcome != "deny" || event.RequestID == "" {
		return denialVerificationError("VALIDATION_FAILED", "denial_audit", "Check Space audit visibility and supply a server-side authz.check denial for a resolved member.")
	}
	if event.DecisionID != d.DecisionID || event.DenyCode != d.DenyCode || event.PolicyVersion != version ||
		in.RequestID != "" && event.RequestID != in.RequestID || event.SpaceID != space || event.MemberID != in.MemberID ||
		event.ApplicationID != in.ApplicationID || event.PermissionKey != in.Action || event.ResourceGroupID != r.GroupID ||
		event.ResourceType != r.Type || event.ResourceID != r.ID {
		return denialVerificationError("VALIDATION_FAILED", "decision_match", "Compare the original decision and request with the trusted application, member and resource location.")
	}
	if !completeDenialChain(event) {
		return denialVerificationError("VALIDATION_FAILED", "owner_chain", "Check the member and its complete chain of owners at the time of the decision.")
	}
	return nil
}

func completeDenialChain(event *audit.Event) bool {
	var metadata struct {
		Complete bool `json:"owner_chain_complete"`
	}
	if event.OwnerChain == nil || len(event.OwnerChain) > 64 || json.Unmarshal(event.Metadata, &metadata) != nil || !metadata.Complete {
		return false
	}
	seen := map[string]bool{event.MemberID: true}
	kind := event.MemberType
	for _, owner := range event.OwnerChain {
		if kind != "agent" || owner.SpaceID != event.SpaceID || !ids.MemberID(owner.MemberID).Valid() || seen[owner.MemberID] {
			return false
		}
		seen[owner.MemberID] = true
		kind = owner.MemberType
	}
	return kind == "human" || kind == "application"
}
