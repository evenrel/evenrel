package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/evenrel/evenrel/plugin"
)

// A seed and a public key are both 32 bytes. The private file deliberately
// cannot be parsed as a public key and forwarded to an instance.
const seedPrefix = "ed25519-seed:"

func pluginCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "plugin", Short: "build, verify and manage EvenRel plugins"}
	cmd.AddCommand(pluginKeygenCommand(), pluginArtifactCommand("init", "write a starter manifest"),
		pluginArtifactCommand("validate", "check a manifest offline"),
		pluginArtifactCommand("sign", "sign the exact manifest bytes with Ed25519"),
		pluginArtifactCommand("verify", "verify a detached signature using a trusted publisher key"))
	addPluginManagement(cmd)
	return cmd
}

type pluginReport struct {
	Action               string `json:"action"`
	ID                   string `json:"id,omitempty"`
	Version              string `json:"version,omitempty"`
	TrustDigest          string `json:"trust_digest,omitempty"`
	PublisherFingerprint string `json:"publisher_fingerprint,omitempty"`
}

func reportPlugin(cmd *cobra.Command, asJSON bool, m plugin.Manifest, pub []byte) error {
	report := pluginReport{Action: cmd.Name(), ID: m.ID, Version: m.Version}
	if m.ID != "" {
		report.TrustDigest = m.TrustDigest()
	}
	if len(pub) != 0 {
		digest := sha256.Sum256(pub)
		report.PublisherFingerprint = hex.EncodeToString(digest[:])
	}
	if asJSON {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
	}
	out := cmd.OutOrStdout()
	if report.ID != "" {
		if _, err := fmt.Fprintf(out, "%s OK  %s %s\ntrust digest: %s\n", report.Action, report.ID, report.Version, report.TrustDigest); err != nil {
			return err
		}
	}
	if report.PublisherFingerprint != "" {
		_, err := fmt.Fprintf(out, "publisher fingerprint: %s\n", report.PublisherFingerprint)
		return err
	}
	return nil
}

func pluginArtifactCommand(action, short string) *cobra.Command {
	var keyPath, signaturePath string
	var asJSON bool
	cmd := &cobra.Command{
		Use: action + " [manifest]", Short: short + " (default plugin.json)", Args: cobra.MaximumNArgs(1),
		SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "plugin.json"
			if len(args) == 1 {
				path = args[0]
			}
			if action == "init" {
				if err := writePluginFile(path, plugin.Example()); err != nil {
					return err
				}
			}
			raw, err := readPluginFile(path, plugin.MaxManifestSize)
			if err != nil {
				return err
			}
			m, err := plugin.Parse(raw)
			if err != nil {
				return err
			}
			var pub []byte
			switch action {
			case "sign":
				key, err := readPluginKey(keyPath)
				if err != nil {
					return err
				}
				defer clear(key)
				signature, err := plugin.Sign(raw, key)
				if err != nil {
					return err
				}
				if err := writePluginFile(signaturePath, pluginEncoding("", signature)); err != nil {
					return err
				}
				pub = key.Public().(ed25519.PublicKey)
			case "verify":
				pub, err = readPluginBinary(keyPath, ed25519.PublicKeySize)
				if err != nil {
					return err
				}
				signature, err := readPluginBinary(signaturePath, ed25519.SignatureSize)
				if err != nil {
					return err
				}
				m, err = plugin.Verify(raw, pub, signature)
				if err != nil {
					return err
				}
			}
			return reportPlugin(cmd, asJSON, m, pub)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the result as JSON")
	if action == "sign" {
		cmd.Flags().StringVar(&keyPath, "private-key", "", "publisher seed file from plugin keygen")
		_ = cmd.MarkFlagRequired("private-key")
	}
	if action == "verify" {
		cmd.Flags().StringVar(&keyPath, "public-key", "", "trusted publisher public key file")
		_ = cmd.MarkFlagRequired("public-key")
	}
	if action == "sign" || action == "verify" {
		cmd.Flags().StringVar(&signaturePath, "signature", "", "detached signature file")
		_ = cmd.MarkFlagRequired("signature")
	}
	return cmd
}

func pluginKeygenCommand() *cobra.Command {
	var privatePath, publicPath string
	var asJSON bool
	cmd := &cobra.Command{
		Use: "keygen", Short: "generate an Ed25519 publisher key pair in new files", Args: cobra.NoArgs,
		SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				return err
			}
			defer clear(key)
			seed := key.Seed()
			defer clear(seed)
			encoded := pluginEncoding(seedPrefix, seed)
			defer clear(encoded)
			if err := writePluginFile(privatePath, encoded); err != nil {
				return err
			}
			if err := writePluginFile(publicPath, pluginEncoding("", pub)); err != nil {
				_ = os.Remove(privatePath)
				return err
			}
			return reportPlugin(cmd, asJSON, plugin.Manifest{}, pub)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the public fingerprint as JSON")
	cmd.Flags().StringVar(&privatePath, "private-key", "", "new seed file in a private directory outside the repository")
	cmd.Flags().StringVar(&publicPath, "public-key", "", "new publisher public key file")
	_ = cmd.MarkFlagRequired("private-key")
	_ = cmd.MarkFlagRequired("public-key")
	return cmd
}

func pluginEncoding(prefix string, data []byte) []byte {
	out := make([]byte, len(prefix), len(prefix)+base64.StdEncoding.EncodedLen(len(data))+1)
	copy(out, prefix)
	out = base64.StdEncoding.AppendEncode(out, data)
	return append(out, '\n')
}

func writePluginFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("use a new output file in a writable directory")
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.New("could not save plugin file")
	}
	return nil
}

var errPluginFile = errors.New("select a readable regular plugin file within the size limit")

func readPluginFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errPluginFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errPluginFile
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errPluginFile
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit || int64(len(raw)) != opened.Size() {
		clear(raw)
		return nil, errPluginFile
	}
	return raw, nil
}

func readPluginKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("choose a private publisher seed file readable only by its owner")
	}
	raw, err := readPluginFile(path, 128)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	encoded, ok := bytes.CutPrefix(raw, []byte(seedPrefix))
	if !ok {
		return nil, errors.New("expected a publisher seed file from plugin keygen")
	}
	seed, err := decodePluginBinary(encoded, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func readPluginBinary(path string, size int) ([]byte, error) {
	data, err := readPluginFile(path, int64(base64.StdEncoding.EncodedLen(size)+2))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return decodePluginBinary(data, size)
}

func decodePluginBinary(data []byte, size int) ([]byte, error) {
	data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(data) == base64.StdEncoding.EncodedLen(size) {
		decoded, err := base64.StdEncoding.Strict().AppendDecode(nil, data)
		if err == nil && len(decoded) == size {
			return decoded, nil
		}
		clear(decoded)
	}
	return nil, errors.New("invalid plugin key or detached signature")
}
