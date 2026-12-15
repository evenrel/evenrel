package pluginhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/plugin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Change is digest-bound to one operator step-up. Install is an explicit trust
// decision. The publisher fingerprint must be checked out of band.
type Change struct {
	Action               string        `json:"action" enum:"install,enable,disable,upgrade,rollback,rotate-secret,uninstall,revoke-key"`
	ID                   string        `json:"id,omitempty" maxLength:"36"`
	Revision             int64         `json:"revision,omitempty"`
	Manifest             []byte        `json:"manifest,omitempty"`
	Signature            []byte        `json:"signature,omitempty"`
	PublicKey            []byte        `json:"public_key,omitempty"`
	PublisherFingerprint string        `json:"publisher_fingerprint,omitempty" maxLength:"64"`
	TrustDigest          string        `json:"trust_digest,omitempty" maxLength:"64"`
	ClientID             string        `json:"client_id,omitempty" maxLength:"512"`
	ClientSecret         secret.String `json:"client_secret,omitempty" maxLength:"4096"`
	CallbackBase         string        `json:"callback_base,omitempty" maxLength:"1900"`
	TrustEmail           bool          `json:"trust_email,omitempty"`
	Version              string        `json:"version,omitempty" maxLength:"48"`
}
type Installation struct {
	ID                   string         `json:"id"`
	PluginID             string         `json:"plugin_id"`
	Name                 string         `json:"name"`
	Version              string         `json:"version"`
	PublisherFingerprint string         `json:"publisher_fingerprint"`
	TrustDigest          string         `json:"trust_digest"`
	TrustEmail           bool           `json:"trust_email"`
	RedirectURI          string         `json:"redirect_uri"`
	Status               string         `json:"status"`
	Revision             int64          `json:"revision"`
	RemovalImpact        *RemovalImpact `json:"removal_impact,omitempty"`
}

type RemovalImpact struct {
	LinkedUsers             int64 `json:"linked_users"`
	UsersWithoutAlternative int64 `json:"users_without_alternative"`
	ActiveSessions          int64 `json:"active_sessions"`
}

func fingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}
func describe(r db.PluginSource) Installation {
	return Installation{
		ID: r.ID.String(), PluginID: r.PluginID, Name: r.DisplayName, Version: r.Version,
		PublisherFingerprint: fingerprint(r.Publisher), TrustDigest: r.TrustDigest, TrustEmail: r.TrustEmail,
		RedirectURI: callback(r), Status: r.Status, Revision: r.Revision,
	}
}
func List(ctx context.Context, q *db.Queries) ([]Installation, error) {
	rows, err := q.ListPluginSources(ctx, db.ListPluginSourcesParams{})
	if err != nil {
		return nil, err
	}
	out := make([]Installation, 0, len(rows))
	for _, r := range rows {
		item := describe(r.PluginSource)
		item.RemovalImpact = &RemovalImpact{
			LinkedUsers: r.LinkedUsers, UsersWithoutAlternative: r.UsersWithoutAlternative,
			ActiveSessions: r.ActiveSessions,
		}
		out = append(out, item)
	}
	return out, nil
}
func reject(message string) error { return apierr.New("VALIDATION_FAILED", message) }
func approveKey(ctx context.Context, q *db.Queries, c Change) error {
	if len(c.PublicKey) != ed25519.PublicKeySize || c.PublisherFingerprint != fingerprint(c.PublicKey) {
		return reject("verify the publisher fingerprint independently")
	}
	key, err := q.LockPluginPublisher(ctx, db.LockPluginPublisherParams{PublicKey: c.PublicKey})
	if err != nil {
		return err
	}
	if key.RevokedAt.Valid {
		return reject("this publisher key is permanently revoked")
	}
	return nil
}
func saveRelease(ctx context.Context, q *db.Queries, m plugin.Manifest, key []byte, c Change) error {
	_, err := q.SavePluginRelease(ctx, db.SavePluginReleaseParams{Publisher: key, PluginID: m.ID, Version: m.Version, Manifest: c.Manifest, Signature: c.Signature})
	if errors.Is(err, pgx.ErrNoRows) {
		return reject("a published version cannot be replaced")
	}
	return err
}
func validSecret(s secret.String) bool {
	return s != "" && len(s) <= 4096 && strings.TrimSpace(s.Value()) == s.Value() && !strings.ContainsAny(s.Value(), "\r\n\x00")
}

// Both arguments are validated manifest versions with three numeric components.
func newerVersion(candidate, current string) bool {
	next, previous := strings.Split(candidate, "."), strings.Split(current, ".")
	if len(next) != 3 || len(previous) != 3 {
		return false
	}
	for i := range next {
		a, errA := strconv.Atoi(next[i])
		b, errB := strconv.Atoi(previous[i])
		if errA != nil || errB != nil {
			return false
		}
		if a != b {
			return a > b
		}
	}
	return false
}

func (s *Service) install(ctx context.Context, q *db.Queries, c Change) (db.PluginSource, error) {
	var empty db.PluginSource
	if err := approveKey(ctx, q, c); err != nil {
		return empty, err
	}
	m, err := plugin.Verify(c.Manifest, c.PublicKey, c.Signature)
	if err != nil || m.TrustDigest() != c.TrustDigest {
		return empty, reject("approve the verified authentication manifest and trust digest")
	}
	var key pgtype.UUID
	rand.Read(key.Bytes[:])
	key.Bytes[6] = key.Bytes[6]&15 | 64
	key.Bytes[8] = key.Bytes[8]&63 | 128
	key.Valid = true
	if !validSecret(c.ClientSecret) || strings.HasSuffix(c.CallbackBase, "/") || len(c.CallbackBase) > 1900 {
		return empty, reject("a client credential and a callback base without a trailing slash are required")
	}
	if _, err := m.AuthorizationURL(c.ClientID, c.CallbackBase+"/"+key.String()+"/callback", random(), random(), random()); err != nil {
		return empty, reject("invalid client or callback configuration")
	}
	encrypted, err := s.seal("client:"+key.String(), []byte(c.ClientSecret.Value()))
	if err != nil {
		return empty, err
	}
	if err := saveRelease(ctx, q, m, c.PublicKey, c); err != nil {
		return empty, err
	}
	return q.InstallPluginSource(ctx, db.InstallPluginSourceParams{ID: key, Publisher: c.PublicKey, PluginID: m.ID, Version: m.Version, DisplayName: m.Name, TrustDigest: c.TrustDigest, ClientID: c.ClientID, CallbackBase: c.CallbackBase, TrustEmail: c.TrustEmail, EncryptedSecret: encrypted})
}
func revokeKey(ctx context.Context, q *db.Queries, c Change) error {
	if err := approveKey(ctx, q, c); err != nil {
		return err
	}
	if err := q.RevokePluginPublisher(ctx, db.RevokePluginPublisherParams{PublicKey: c.PublicKey}); err != nil {
		return err
	}
	ids, err := q.RevokePublisherSources(ctx, db.RevokePublisherSourcesParams{Publisher: c.PublicKey})
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := q.RevokePluginSessions(ctx, db.RevokePluginSessionsParams{SourceID: id}); err != nil {
			return err
		}
	}
	return nil
}
func (s *Service) update(ctx context.Context, q *db.Queries, c Change) (db.PluginSource, error) {
	var empty db.PluginSource
	key, err := sourceID(c.ID)
	if err != nil {
		return empty, reject("invalid installation ID")
	}
	row, err := q.LockPluginSource(ctx, db.LockPluginSourceParams{ID: key})
	if err != nil || row.Revision != c.Revision || row.Status == "uninstalled" || row.Status == "revoked" {
		return empty, reject("installation unavailable or changed, refresh the installation list")
	}
	switch c.Action {
	case "enable":
		if row.Status != "disabled" {
			return empty, reject("installation is not disabled")
		}
		if _, err := release(ctx, q, row); err != nil {
			return empty, err
		}
		row.Status = "enabled"
	case "disable", "uninstall":
		// Check again after locking this source. Sign-ins and links hold a
		// shared source lock, so this includes any that just committed.
		impact, err := q.ListPluginSources(ctx, db.ListPluginSourcesParams{SourceID: key})
		if err != nil {
			return empty, err
		}
		if len(impact) != 1 || impact[0].UsersWithoutAlternative != 0 {
			return empty, apierr.New("CONFLICT", "link an alternative sign-in method for every affected user before removing this provider")
		}
		row.Status = "disabled"
		if c.Action == "uninstall" {
			row.Status = "uninstalled"
			row.EncryptedSecret = []byte{}
		}
		if err := q.RevokePluginSessions(ctx, db.RevokePluginSessionsParams{SourceID: key}); err != nil {
			return empty, err
		}
	case "rotate-secret":
		if !validSecret(c.ClientSecret) {
			return empty, reject("a new client secret is required")
		}
		row.EncryptedSecret, err = s.seal("client:"+c.ID, []byte(c.ClientSecret.Value()))
		if err != nil {
			return empty, err
		}
	case "upgrade":
		m, err := plugin.Verify(c.Manifest, row.Publisher, c.Signature)
		if err != nil || m.ID != row.PluginID || m.TrustDigest() != row.TrustDigest {
			return empty, reject("trust or publisher changed, approve a separate identity source")
		}
		if !newerVersion(m.Version, row.Version) {
			return empty, reject("upgrade requires a newer signed version")
		}
		if err := saveRelease(ctx, q, m, row.Publisher, c); err != nil {
			return empty, err
		}
		row.Version = m.Version
	case "rollback":
		if !newerVersion(row.Version, c.Version) {
			return empty, reject("rollback requires an older approved version")
		}
		row.Version = c.Version
		if _, err := release(ctx, q, row); err != nil {
			return empty, reject("version has no matching approved release")
		}
	default:
		return empty, reject("unknown plugin action")
	}
	updated, err := q.UpdatePluginSource(ctx, db.UpdatePluginSourceParams{ID: key, Status: row.Status, Version: row.Version, EncryptedSecret: row.EncryptedSecret})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "plugin_sources_enabled_label" {
		return empty, reject("another enabled provider uses this name at this callback base")
	}
	return updated, err
}
func (s *Service) Apply(ctx context.Context, q *db.Queries, actor string, c Change) (Installation, error) {
	var row db.PluginSource
	var err error
	if s == nil {
		return Installation{}, apierr.New("UNAVAILABLE", "plugin service unavailable")
	}
	if c.Action != "install" && (c.ClientID != "" || c.TrustDigest != "" || c.CallbackBase != "" || c.TrustEmail) {
		return Installation{}, reject("configuration changes require approval of a new source")
	}
	if c.Action != "install" && c.Action != "rotate-secret" && c.ClientSecret != "" {
		return Installation{}, reject("unexpected client credential")
	}
	if c.Action != "install" && c.Action != "revoke-key" && (len(c.PublicKey) > 0 || c.PublisherFingerprint != "") {
		return Installation{}, reject("publisher identity is fixed for this source")
	}
	if c.Action != "install" && c.Action != "upgrade" && (len(c.Manifest) > 0 || len(c.Signature) > 0) {
		return Installation{}, reject("unexpected plugin artifact")
	}
	if c.Action != "rollback" && c.Version != "" || (c.Action == "install" || c.Action == "revoke-key") && (c.ID != "" || c.Revision != 0) {
		return Installation{}, reject("unexpected installation target or version")
	}
	if c.Action == "disable" || c.Action == "uninstall" || c.Action == "revoke-key" {
		if err := q.LockPluginWithdrawal(ctx); err != nil {
			return Installation{}, err
		}
	}
	switch c.Action {
	case "install":
		row, err = s.install(ctx, q, c)
	case "revoke-key":
		if err := revokeKey(ctx, q, c); err != nil {
			return Installation{}, err
		}
		return Installation{Status: "revoked", PublisherFingerprint: c.PublisherFingerprint}, audit.Write(ctx, q, "operator_session", actor, "plugin.revoke-key", c.PublisherFingerprint, "success")
	default:
		row, err = s.update(ctx, q, c)
	}
	if err != nil {
		return Installation{}, err
	}
	return describe(row), audit.WriteWithMetadata(ctx, q, "operator_session", actor, "plugin."+c.Action, row.ID.String(), "success", map[string]string{"plugin_id": row.PluginID, "version": row.Version, "publisher": fingerprint(row.Publisher), "trust_digest": row.TrustDigest})
}
