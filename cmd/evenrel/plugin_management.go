package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/pluginhost"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/plugin"
	"github.com/spf13/cobra"
)

type pluginCredentials struct {
	Token        secret.String `json:"access_token"`
	Code         secret.String `json:"mfa_code"`
	ClientSecret secret.String `json:"client_secret"`
}

func addPluginManagement(parent *cobra.Command) {
	for _, action := range []string{"list", "install", "enable", "disable", "upgrade", "rollback", "rotate-secret", "uninstall", "revoke-key"} {
		var change pluginhost.Change
		var origin, manifest, pub, sig string
		cmd := &cobra.Command{Use: action, Args: cobra.NoArgs, Short: action + " authentication plugins via the operations API",
			Long:         "Read a JSON object from stdin with access_token, mfa_code (changes only), and client_secret (installation or rotation only). Use an operations session with ops:plugins:authentication.",
			SilenceUsage: true, SilenceErrors: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				change.Action = action
				var err error
				if pub != "" {
					change.PublicKey, err = readPluginBinary(pub, ed25519.PublicKeySize)
					if err != nil {
						return err
					}
					if fingerprint := fmt.Sprintf("%x", sha256.Sum256(change.PublicKey)); fingerprint != change.PublisherFingerprint {
						return errors.New("publisher fingerprint does not match")
					}
				}
				if action == "install" || action == "upgrade" {
					change.Manifest, err = readPluginFile(manifest, plugin.MaxManifestSize)
					if err != nil {
						return err
					}
					change.Signature, err = readPluginBinary(sig, ed25519.SignatureSize)
					if err != nil {
						return err
					}
					if action == "install" {
						m, err := plugin.Verify(change.Manifest, change.PublicKey, change.Signature)
						if err != nil || m.TrustDigest() != change.TrustDigest {
							return errors.New("verify signature and approve the exact trust digest before installation")
						}
					}
				}
				var auth pluginCredentials
				input := json.NewDecoder(io.LimitReader(cmd.InOrStdin(), 32<<10))
				input.DisallowUnknownFields()
				if input.Decode(&auth) != nil || auth.Token == "" || action != "list" && len(auth.Code) != 6 {
					return errors.New("provide operations credentials via JSON on stdin")
				}
				change.ClientSecret = auth.ClientSecret
				return managePlugin(cmd.Context(), origin, change, auth, cmd.OutOrStdout())
			}}
		flags := cmd.Flags()
		flags.StringVar(&origin, "ops-url", "", "operations origin (HTTPS or HTTP loopback)")
		_ = cmd.MarkFlagRequired("ops-url")
		if action == "install" || action == "upgrade" {
			flags.StringVar(&manifest, "manifest", "plugin.json", "signed manifest")
			flags.StringVar(&sig, "signature", "", "detached signature file")
			_ = cmd.MarkFlagRequired("signature")
		}
		if action == "install" || action == "revoke-key" {
			flags.StringVar(&pub, "public-key", "", "publisher public key file")
			flags.StringVar(&change.PublisherFingerprint, "publisher-fingerprint", "", "independently verified SHA-256 fingerprint")
			_ = cmd.MarkFlagRequired("public-key")
			_ = cmd.MarkFlagRequired("publisher-fingerprint")
		} else if action != "list" {
			flags.StringVar(&change.ID, "id", "", "installation ID")
			flags.Int64Var(&change.Revision, "revision", 0, "current installation revision")
			_ = cmd.MarkFlagRequired("id")
			_ = cmd.MarkFlagRequired("revision")
		}
		if action == "install" {
			flags.StringVar(&change.ClientID, "client-id", "", "approved OAuth client ID")
			flags.StringVar(&change.TrustDigest, "trust-digest", "", "reviewed authentication manifest digest")
			flags.StringVar(&change.CallbackBase, "callback-base", "", "callback base URL without trailing slash")
			flags.BoolVar(&change.TrustEmail, "trust-email", false, "allow verified email assertions for new users and invitations")
			for _, f := range []string{"client-id", "trust-digest", "callback-base"} {
				_ = cmd.MarkFlagRequired(f)
			}
		}
		if action == "rollback" {
			flags.StringVar(&change.Version, "version", "", "previously approved version")
			_ = cmd.MarkFlagRequired("version")
		}
		parent.AddCommand(cmd)
	}
}

func managePlugin(ctx context.Context, origin string, change pluginhost.Change, auth pluginCredentials, out io.Writer) error {
	u, err := url.Parse(strings.TrimSuffix(origin, "/"))
	if err != nil || u.Hostname() == "" || u.Scheme+"://"+u.Host != strings.TrimSuffix(origin, "/") {
		return errors.New("invalid operations origin")
	}
	loopback := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" || u.Hostname() == "localhost"
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return errors.New("invalid operations origin")
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(path string, body, result any) error {
		method := http.MethodGet
		var raw []byte
		if body != nil {
			method = http.MethodPost
			raw, err = json.Marshal(body)
			if err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String()+"/ops/v1/"+path, bytes.NewReader(raw))
		if err != nil {
			return errors.New("invalid operations request")
		}
		req.Header.Set("Authorization", "Bearer "+auth.Token.Value())
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return errors.New("cannot reach operations API")
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode/100 != 2 {
			if path == "plugins" && res.StatusCode == http.StatusConflict && (change.Action == "disable" || change.Action == "uninstall") {
				return errors.New("provider change blocked (HTTP 409), run plugin list and check removal_impact before retrying")
			}
			return fmt.Errorf("%s failed (HTTP %d), check access, request and current revision", path, res.StatusCode)
		}
		if result != nil && json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(result) != nil {
			return errors.New("invalid operations response")
		}
		return nil
	}
	if change.Action == "list" {
		var result struct {
			Data []pluginhost.Installation `json:"data"`
		}
		if err := call("plugins", nil, &result); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result.Data)
	}
	var proof struct {
		Data struct {
			Accepted bool `json:"accepted"`
		} `json:"data"`
	}
	if err := call("auth/step-up", map[string]any{"mfa_code": auth.Code, "operation": "ops.plugins.change", "request": change}, &proof); err != nil {
		return err
	}
	if !proof.Data.Accepted {
		return errors.New("operations step-up was not accepted")
	}
	var result struct {
		Data pluginhost.Installation `json:"data"`
	}
	if err := call("plugins", change, &result); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result.Data)
}
