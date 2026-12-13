// The server integration test runs this consumer from the independent SDK
// module. Credentials cross the process boundary only on the input pipe.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"

	evenrel "github.com/evenrel/evenrel/sdk/go"
)

func main() {
	var input struct {
		Issuer, Endpoint, ClientID, MemberID, SpaceID string
		APIKey, Token                                 evenrel.Credential
	}
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		fail("invalid fixture")
	}
	client, err := evenrel.New(evenrel.Config{
		Issuer: input.Issuer, ClientID: input.ClientID, APIKey: input.APIKey,
		ServerURL: input.Endpoint, JWKSURL: input.Endpoint + "/.well-known/jwks.json",
	})
	if err != nil {
		fail("invalid deployment")
	}
	ctx := context.Background()
	identity, err := client.VerifyAccessToken(ctx, input.Token)
	if err != nil || identity.Type != "user" || identity.MemberID != input.MemberID {
		fail("access token verification failed")
	}
	read := evenrel.CheckRequest{
		Subject: evenrel.Subject{Token: input.Token}, Action: "self:read",
		Resource: evenrel.Resource{Type: "member", ID: input.MemberID, SpaceID: input.SpaceID},
	}
	d, err := client.Check(ctx, read)
	if err != nil || !d.Allowed() {
		fail("expected a permitted read")
	}
	unknown := read
	unknown.Action = "missing:read"
	results, err := client.BatchCheck(ctx, []evenrel.CheckRequest{read, unknown})
	if err != nil || len(results) != 2 || !results[0].Allowed() || results[1].Allowed() ||
		results[1].DenyCode != "UNKNOWN_PERMISSION" || d.DecisionID == results[0].DecisionID {
		fail("incorrect batch decisions")
	}
	for _, want := range []int{http.StatusServiceUnavailable, http.StatusUnauthorized} {
		decision, err := client.Check(ctx, read)
		var status *evenrel.HTTPError
		if decision.Allowed() || !errors.As(err, &status) || status.Status != want {
			fail(fmt.Sprintf("expected a failed check with status %d", want))
		}
	}
	fmt.Print(results[1].DecisionID)
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
