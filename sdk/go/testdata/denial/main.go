// This independent consumer returns only the decision to the CLI process test.
package main

import (
	"context"
	"encoding/json"
	"os"

	evenrel "github.com/evenrel/evenrel/sdk/go"
)

func main() {
	var input struct {
		Issuer, Endpoint, ClientID string
		APIKey                     evenrel.Credential
		Check                      evenrel.CheckRequest
	}
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		os.Exit(1)
	}
	client, err := evenrel.New(evenrel.Config{
		Issuer: input.Issuer, ClientID: input.ClientID, APIKey: input.APIKey, ServerURL: input.Endpoint,
	})
	if err != nil {
		os.Exit(1)
	}
	decision, err := client.Check(context.Background(), input.Check)
	if err != nil || decision.Decision != "deny" || json.NewEncoder(os.Stdout).Encode(decision) != nil {
		os.Exit(1)
	}
}
