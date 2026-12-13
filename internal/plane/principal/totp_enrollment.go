package principal

import (
	"context"
	"strings"
	"time"

	"github.com/evenrel/evenrel/internal/apierr"
)

type TOTPEnrollmentInput struct {
	Authorization string `header:"Authorization"`
	Body          struct {
		Name string `json:"name" minLength:"1" maxLength:"100"`
	}
}

type TOTPEnrollmentOutput struct {
	Body struct {
		Data struct {
			SetupID   string    `json:"setup_id"`
			Secret    string    `json:"secret"`
			URI       string    `json:"otpauth_uri"`
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"data"`
	}
}

type TOTPConfirmationInput struct {
	Authorization string `header:"Authorization"`
	Body          struct {
		SetupID string `json:"setup_id" maxLength:"64"`
		Code    string `json:"code" pattern:"^[0-9]{6}$"`
	}
}

func (a *API) prepareTOTPEnrollment(ctx context.Context, in *TOTPEnrollmentInput) (*TOTPEnrollmentOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	if a.Factors == nil || a.Accounts == nil {
		return nil, apierr.New("UNAVAILABLE", "factor service is unavailable")
	}
	name := strings.TrimSpace(in.Body.Name)
	ctx, err = a.principalStepUpContext(ctx, in.Authorization, "me.factors.create", map[string]string{"kind": "totp", "name": name})
	if err != nil {
		return nil, err
	}
	user, err := a.Accounts.Me(ctx, claims)
	if err != nil {
		return nil, err
	}
	enrollment, err := a.Factors.PrepareTOTPEnrollment(ctx, claims.Subject, claims.SessionID, user.Email, name)
	if err != nil {
		return nil, err
	}
	out := &TOTPEnrollmentOutput{}
	out.Body.Data.SetupID = enrollment.ID
	out.Body.Data.Secret = enrollment.Secret.Value()
	out.Body.Data.URI = enrollment.URI
	out.Body.Data.ExpiresAt = enrollment.ExpiresAt
	return out, nil
}

func (a *API) confirmTOTPEnrollment(ctx context.Context, in *TOTPConfirmationInput) (*FactorCreateOutput, error) {
	claims, err := a.userClaims(ctx, in.Authorization)
	if err != nil {
		return nil, err
	}
	if a.Factors == nil {
		return nil, apierr.New("UNAVAILABLE", "factor service is unavailable")
	}
	if err := a.Factors.ConfirmTOTPEnrollment(ctx, claims.Subject, claims.SessionID, in.Body.SetupID, in.Body.Code); err != nil {
		return nil, err
	}
	out := &FactorCreateOutput{}
	out.Body.Data.FactorID = in.Body.SetupID
	return out, nil
}
