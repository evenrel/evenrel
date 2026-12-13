package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/evenrel/evenrel/internal/application"
	"github.com/evenrel/evenrel/internal/store"
)

func grantWorkspaceOwnerCommand() *cobra.Command {
	var owner application.WorkspaceBootstrapResult
	var permissions []string
	cmd := &cobra.Command{
		Use:   "grant-workspace-owner",
		Short: "grant configured permissions to the original owner of an existing workspace",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			st, err := store.OpenApplication(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			policy := application.WorkspaceBootstrapPolicy{
				ApplicationID: cfg.WorkspaceBootstrapApp, OwnerPermissions: cfg.WorkspaceBootstrapGrants,
			}
			grantID, err := application.GrantBootstrapOwnerPermissions(cmd.Context(), st, policy, owner, permissions)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), grantID)
			return err
		},
	}
	cmd.Flags().StringVar(&owner.UserID, "user-id", "", "verified owner User ID from the bootstrap receipt")
	cmd.Flags().StringVar(&owner.SpaceID, "space-id", "", "Space ID from the bootstrap receipt")
	cmd.Flags().StringVar(&owner.MemberID, "member-id", "", "owner Member ID from the bootstrap receipt")
	cmd.Flags().StringVar(&owner.WorkspaceKey, "workspace-key", "", "workspace key for an additional workspace receipt")
	cmd.Flags().StringSliceVar(&permissions, "permission", nil, "configured business permission to grant")
	return cmd
}
