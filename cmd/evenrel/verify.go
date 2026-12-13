package main

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/plane/ops"
	"github.com/evenrel/evenrel/internal/plane/principal"
	"github.com/evenrel/evenrel/internal/plane/server"
	"github.com/evenrel/evenrel/internal/protocol"
	"github.com/evenrel/evenrel/internal/route"
	"github.com/spf13/cobra"
)

type routeReport struct {
	Scope       string              `json:"scope"`
	Integration string              `json:"integration"`
	Routes      int                 `json:"routes"`
	Planes      map[route.Plane]int `json:"planes"`
}

func verifyCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:           "verify",
		Short:         "check built-in route declarations offline or run an explicit application check",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := verifyRouteDeclarations(func() (*route.Mux, *route.Mux, *route.Mux) {
				return registerPlaneRoutes(&principal.API{}, &server.API{}, &ops.API{}, protocol.HTTP{})
			})
			if err != nil {
				failure := apierr.New("VALIDATION_FAILED", err.Error())
				failure.Details = map[string]string{
					"scope":     "route_declarations",
					"next_step": "Check the operation name, listener, method and path in route.NewSpec and register each handler once.",
					"docs":      "https://github.com/evenrel/evenrel#verify-a-checkout",
				}
				if asJSON {
					if writeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(failure); writeErr != nil {
						return writeErr
					}
				}
				return failure
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "routes: %d\napplication integration: not checked\n", report.Routes)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the route report as JSON")
	cmd.AddCommand(verifyInvoiceReadCommand(), verifyDenialCommand(), verifyAppKeysCommand())
	return cmd
}

func verifyRouteDeclarations(register func() (*route.Mux, *route.Mux, *route.Mux)) (report routeReport, err error) {
	// Register and net/http reject invalid declarations with a panic. Do not
	// expose registration internals or return partially checked route counts.
	defer func() {
		if recover() != nil {
			report, err = routeReport{}, errors.New("route registration failed")
		}
	}()
	start := len(route.Specs())
	principalMux, serverMux, opsMux := register()
	specs := route.Specs()[start:]
	for _, listener := range []struct {
		plane route.Plane
		mux   *route.Mux
	}{{route.Principal, principalMux}, {route.Server, serverMux}, {route.Ops, opsMux}} {
		if err := route.ValidatePlane(listener.mux, listener.plane, specs); err != nil {
			return routeReport{}, fmt.Errorf("validate %s routes: %w", listener.plane, err)
		}
	}
	counts := make(map[route.Plane]int)
	for _, spec := range specs {
		counts[spec.Plane]++
	}
	if len(counts) != 3 {
		return routeReport{}, errors.New("unknown route plane")
	}
	return routeReport{Scope: "route_declarations", Integration: "not_checked", Routes: len(specs), Planes: counts}, nil
}
