package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"

	"github.com/spf13/cobra"

	"github.com/plystra/auth/internal/security"
)

func signingKeyCommand() *cobra.Command {
	root := &cobra.Command{Use: "signing-key", Short: "provision a signing key for a new deployment"}
	root.AddCommand(&cobra.Command{
		Use:   "generate",
		Short: "write a new encrypted P-256 signing seed to standard output",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := decodeDataKey(os.Getenv("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY"))
			if err != nil {
				return errors.New("PLYSTRA_AUTH_SIGNING_KEY_ENCRYPTION_KEY must be base64 encoded 32 bytes")
			}
			wrappingKey := []byte(raw)
			defer clear(wrappingKey)

			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return err
			}
			encrypted, err := security.EncryptSigningKeyPEM(privateKey, wrappingKey)
			if err != nil {
				return err
			}
			defer clear(encrypted)
			_, err = cmd.OutOrStdout().Write(encrypted)
			return err
		},
	})
	return root
}
