package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/plystra/auth/internal/security"
)

func TestSigningKeyGenerate(t *testing.T) {
	const env = "PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY"
	run := func() ([]byte, error) {
		var out bytes.Buffer
		cmd := signingKeyCommand()
		cmd.SetArgs([]string{"generate"})
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SilenceUsage = true
		err := cmd.Execute()
		return out.Bytes(), err
	}
	t.Setenv(env, "")
	if out, err := run(); err == nil || !strings.Contains(err.Error(), env) || len(out) != 0 {
		t.Fatal("missing signing key wrapping secret did not fail without output")
	}
	var wrappingKey [32]byte
	rand.Read(wrappingKey[:])
	t.Setenv(env, base64.StdEncoding.EncodeToString(wrappingKey[:]))
	out, err := run()
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(out)
	if block == nil || block.Type != "PLYSTRA AUTH ENCRYPTED SIGNING KEY" || len(rest) != 0 {
		t.Fatal("expected only an encrypted signing seed on stdout")
	}
	file := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(file, out, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := security.NewSigner(file, "https://auth.example.test", wrappingKey[:]); err != nil {
		t.Fatalf("load CLI-generated seed with normal runtime path: %v", err)
	}
	wrappingKey[0] ^= 0xff
	if _, err := security.NewSigner(file, "https://auth.example.test", wrappingKey[:]); err == nil {
		t.Fatal("a different wrapping key decrypted the signing seed")
	}
}
