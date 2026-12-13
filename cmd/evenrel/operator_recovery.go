package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/evenrel/evenrel/internal/ids"
	"github.com/spf13/cobra"
)

func recoverOperatorCommand() *cobra.Command {
	var userID string
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "restore an existing operator and rotate TOTP on the deployment host",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			userID = strings.TrimSpace(userID)
			if !ids.UserID(userID).Valid() {
				return errors.New("provide --user-id for an existing operator")
			}
			svc, err := openOperatorService(cmd.Context())
			if err != nil {
				return err
			}
			defer svc.Store.Close()

			// Reserve a private destination before revoking access. Never send
			// a recovery secret to terminal history, stdout or process logs.
			enrollment, err := os.CreateTemp("", "evenrel-operator-*.totp")
			if err != nil {
				return errors.New("cannot create a private TOTP enrollment file; check the host temporary directory")
			}
			keep := false
			defer func() {
				if !keep {
					_ = enrollment.Close()
					_ = os.Remove(enrollment.Name())
				}
			}()
			seed, err := svc.Recover(cmd.Context(), userID)
			if err != nil {
				return err
			}
			_, writeErr := enrollment.WriteString(seed.Value())
			closeErr := enrollment.Close()
			if writeErr != nil || closeErr != nil {
				return errors.New("operator recovery committed but enrollment could not be saved; check the host temporary directory and repeat recovery")
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "operator recovered: %s\nprivate TOTP enrollment file: %s\n", userID, enrollment.Name())
			if err != nil {
				return errors.New("operator recovery committed but enrollment could not be delivered; repeat recovery in a private terminal")
			}
			keep = true
			return nil
		},
	}
	cmd.Flags().StringVar(&userID, "user-id", "", "existing operator account to restore with all capabilities")
	return cmd
}
