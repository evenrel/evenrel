package enterprise

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/evenrel/evenrel/internal/apierr"
	"github.com/evenrel/evenrel/internal/audit"
	"github.com/evenrel/evenrel/internal/db"
	"github.com/evenrel/evenrel/internal/ids"
	"github.com/evenrel/evenrel/internal/member"
	"github.com/evenrel/evenrel/internal/secret"
	"github.com/evenrel/evenrel/internal/security"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const MaxSCIMPageSize = 100

type SCIMUserInput struct {
	ExternalID     string
	UserName       string
	DisplayName    string
	Title          string
	TitleSet       bool
	Active         bool
	ActiveSet      bool
	DisplayNameSet bool
	Name           SCIMName
	NamePatches    []SCIMName // A nil patch clears the entire name.
	Emails         []SCIMEmail
	EmailPatches   []SCIMEmailPatch
	PhoneNumbers   []SCIMPhoneNumber
	PhonePatches   []SCIMPhonePatch
}

type SCIMUser struct {
	ID           string
	ExternalID   string
	UserName     string
	DisplayName  string
	Title        string
	Name         SCIMName
	Emails       []SCIMEmail
	PhoneNumbers []SCIMPhoneNumber
	GroupIDs     []string
	Active       bool
	Version      int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type SCIMGroupInput struct {
	ExternalID  string
	DisplayName string
	MemberIDs   []string
}

type SCIMGroup struct {
	ID          string
	ExternalID  string
	DisplayName string
	MemberIDs   []string
	Version     int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type SCIMCollectionFilter struct {
	ID                  string
	Name                string
	DisplayName         string
	DisplayNameFragment string
	DisplayNameMatch    string
	Title               string
	Email               string
	EmailType           string
	EmailPathType       string
	EmailPathValue      string
	Phone               string
	PhoneType           string
	PhonePathType       string
	PhonePathValue      string
	Present             []string
	ExternalID          string
	MemberUserID        string
	GroupResourceID     string
	Active              *bool
}

func (s *Service) CreateSCIMUser(ctx context.Context, directoryID string, token secret.String, in SCIMUserInput) (SCIMUser, error) {
	directory, err := s.authenticateDirectory(ctx, directoryID, token)
	if err != nil {
		return SCIMUser{}, err
	}
	in.ExternalID = strings.TrimSpace(in.ExternalID)
	in.UserName = strings.TrimSpace(strings.ToLower(in.UserName))
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if !validSCIMExternalID(in.ExternalID) {
		return SCIMUser{}, apierr.New("invalid_request", "SCIM externalId is invalid")
	}
	if !validSCIMWritableUserName(in.UserName) || len(in.DisplayName) > 256 {
		return SCIMUser{}, apierr.New("invalid_request", "SCIM user fields are invalid")
	}
	if !ValidSCIMProfileText(in.Title) {
		return SCIMUser{}, apierr.New("invalid_request", "SCIM title is invalid")
	}
	name, err := encodeSCIMName(in.Name, nil)
	if err != nil {
		return SCIMUser{}, apierr.New("invalid_request", "SCIM name is invalid")
	}
	emails, err := encodeSCIMEmails(in.Emails, nil, nil)
	if err != nil {
		return SCIMUser{}, err
	}
	phones, err := encodeSCIMPhoneNumbers(in.PhoneNumbers, nil)
	if err != nil {
		return SCIMUser{}, err
	}
	var out SCIMUser
	err = s.withDirectoryTx(ctx, directory, token, true, func(ctx context.Context, q *db.Queries, directory db.Directory) error {
		if _, err := q.GetDirectoryUserByExternalID(ctx, db.GetDirectoryUserByExternalIDParams{DirectoryID: directory.ID, ExternalID: in.ExternalID}); err == nil {
			return apierr.New("scim_uniqueness", "externalId already exists in this directory")
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := q.GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: in.UserName}); err == nil {
			return apierr.New("scim_uniqueness", "userName is already owned by an existing account")
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		password, err := randomOpaque("scim_pw_")
		if err != nil {
			return err
		}
		hasher := s.Passwords
		if hasher.Memory == 0 {
			hasher = security.DefaultPasswordHasher()
		}
		passwordHash, err := hasher.Hash(password)
		if err != nil {
			return err
		}
		user, err := q.CreateDirectoryProvisionedUser(ctx, db.CreateDirectoryProvisionedUserParams{
			ID: string(ids.New[ids.UserID]("usr")), Email: in.UserName, EmailNormalized: in.UserName, PasswordHash: passwordHash, DisplayName: in.DisplayName,
		})
		if err != nil {
			return err
		}
		memberRow, err := q.CreateMemberWithPolicy(ctx, db.CreateMemberWithPolicyParams{
			ID: string(ids.New[ids.MemberID]("mem")), SpaceID: directory.SpaceID, Name: in.DisplayNameOrUserName(), Type: "human", BindingPolicy: "single",
		})
		if err != nil {
			return err
		}
		if err := q.BindUserMember(ctx, db.BindUserMemberParams{UserID: user.ID, MemberID: memberRow.ID}); err != nil {
			return err
		}
		policyVersion, err := q.BumpPolicyVersion(ctx, db.BumpPolicyVersionParams{ID: directory.SpaceID})
		if err != nil {
			return err
		}
		created, err := q.CreateDirectoryUser(ctx, db.CreateDirectoryUserParams{
			ID: string(ids.New[ids.ID]("dusr")), DirectoryID: directory.ID, ExternalID: in.ExternalID,
			UserID: user.ID, MemberID: memberRow.ID, UserName: in.UserName, DisplayName: in.DisplayName, Active: in.Active, ScimName: name, ScimEmails: emails, ScimPhoneNumbers: phones, ScimTitle: in.Title,
		})
		if err != nil {
			return err
		}
		if !in.Active {
			if err := q.RevokeUserMember(ctx, db.RevokeUserMemberParams{UserID: user.ID, MemberID: memberRow.ID}); err != nil {
				return err
			}
		}
		out, err = scimUserFromRow(created)
		if err != nil {
			return err
		}
		return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{ActorType: "directory", ActorID: directory.ID, MemberID: memberRow.ID, Action: "scim.user.create", Outcome: "success", PolicyVersion: policyVersion, Resource: audit.Resource{Type: "directory_user", ID: created.ID, SpaceID: directory.SpaceID}, Metadata: map[string]string{"external_id": in.ExternalID, "active": boolString(in.Active), "space_id": directory.SpaceID}})
	})
	if err != nil {
		return SCIMUser{}, normalizeSCIMError(err)
	}
	return out, nil
}

func (s *Service) ListSCIMUsers(ctx context.Context, directoryID string, token secret.String, filter SCIMCollectionFilter, startIndex, count int32, includeGroups bool) ([]SCIMUser, int64, error) {
	directory, err := s.authenticateDirectory(ctx, directoryID, token)
	if err != nil {
		return nil, 0, err
	}
	if startIndex < 1 || count < 0 || count > MaxSCIMPageSize {
		return nil, 0, apierr.New("invalid_request", "SCIM pagination is invalid")
	}
	users := []SCIMUser{}
	var total int64
	var active pgtype.Bool
	if filter.Active != nil {
		active = pgtype.Bool{Bool: *filter.Active, Valid: true}
	}
	displayName, displayNameFoldFrom, displayNameFoldTo := scimCaseFold(filter.DisplayName)
	displayNameFragment, displayNameFragmentFoldFrom, displayNameFragmentFoldTo := scimCaseFold(filter.DisplayNameFragment)
	title, titleFoldFrom, titleFoldTo := scimCaseFold(filter.Title)
	phone, phoneFoldFrom, phoneFoldTo := scimCaseFold(filter.Phone)
	emailType, emailTypeFoldFrom, emailTypeFoldTo := scimCaseFold(filter.EmailType)
	phoneType, phoneTypeFoldFrom, phoneTypeFoldTo := scimCaseFold(filter.PhoneType)
	emailPathType, emailPathTypeFoldFrom, emailPathTypeFoldTo := scimCaseFold(filter.EmailPathType)
	phonePathType, phonePathTypeFoldFrom, phonePathTypeFoldTo := scimCaseFold(filter.PhonePathType)
	phonePathValue, phonePathValueFoldFrom, phonePathValueFoldTo := scimCaseFold(filter.PhonePathValue)
	err = s.withDirectoryTx(ctx, directory, token, false, func(ctx context.Context, q *db.Queries, _ db.Directory) error {
		rows, e := q.ListDirectoryUsers(ctx, db.ListDirectoryUsersParams{
			DirectoryID: directory.ID, FilterID: filter.ID, FilterUserName: filter.Name,
			FilterUserDisplayName: displayName, FilterUserDisplayNameFoldFrom: displayNameFoldFrom, FilterUserDisplayNameFoldTo: displayNameFoldTo,
			FilterDisplayNameMatch: filter.DisplayNameMatch, FilterDisplayNameFragment: displayNameFragment, FilterDisplayNameFragmentFoldFrom: displayNameFragmentFoldFrom, FilterDisplayNameFragmentFoldTo: displayNameFragmentFoldTo,
			FilterTitle: title, FilterTitleFoldFrom: titleFoldFrom, FilterTitleFoldTo: titleFoldTo,
			FilterEmail: filter.Email, FilterEmailType: emailType, FilterEmailTypeFoldFrom: emailTypeFoldFrom, FilterEmailTypeFoldTo: emailTypeFoldTo,
			FilterEmailPathType: emailPathType, FilterEmailPathTypeFoldFrom: emailPathTypeFoldFrom, FilterEmailPathTypeFoldTo: emailPathTypeFoldTo, FilterEmailPathValue: filter.EmailPathValue,
			FilterPhone: phone, FilterPhoneFoldFrom: phoneFoldFrom, FilterPhoneFoldTo: phoneFoldTo,
			FilterPhoneType: phoneType, FilterPhoneTypeFoldFrom: phoneTypeFoldFrom, FilterPhoneTypeFoldTo: phoneTypeFoldTo,
			FilterPhonePathType: phonePathType, FilterPhonePathTypeFoldFrom: phonePathTypeFoldFrom, FilterPhonePathTypeFoldTo: phonePathTypeFoldTo,
			FilterPhonePathValue: phonePathValue, FilterPhonePathValueFoldFrom: phonePathValueFoldFrom, FilterPhonePathValueFoldTo: phonePathValueFoldTo,
			FilterPresence: filter.Present, FilterExternalID: filter.ExternalID, FilterGroupResourceID: filter.GroupResourceID, FilterActive: active,
			OffsetCount: startIndex - 1, LimitCount: count,
		})
		if e != nil {
			return e
		}
		total, e = q.CountDirectoryUsers(ctx, db.CountDirectoryUsersParams{
			DirectoryID: directory.ID, FilterID: filter.ID, FilterUserName: filter.Name,
			FilterUserDisplayName: displayName, FilterUserDisplayNameFoldFrom: displayNameFoldFrom, FilterUserDisplayNameFoldTo: displayNameFoldTo,
			FilterDisplayNameMatch: filter.DisplayNameMatch, FilterDisplayNameFragment: displayNameFragment, FilterDisplayNameFragmentFoldFrom: displayNameFragmentFoldFrom, FilterDisplayNameFragmentFoldTo: displayNameFragmentFoldTo,
			FilterTitle: title, FilterTitleFoldFrom: titleFoldFrom, FilterTitleFoldTo: titleFoldTo,
			FilterEmail: filter.Email, FilterEmailType: emailType, FilterEmailTypeFoldFrom: emailTypeFoldFrom, FilterEmailTypeFoldTo: emailTypeFoldTo,
			FilterEmailPathType: emailPathType, FilterEmailPathTypeFoldFrom: emailPathTypeFoldFrom, FilterEmailPathTypeFoldTo: emailPathTypeFoldTo, FilterEmailPathValue: filter.EmailPathValue,
			FilterPhone: phone, FilterPhoneFoldFrom: phoneFoldFrom, FilterPhoneFoldTo: phoneFoldTo,
			FilterPhoneType: phoneType, FilterPhoneTypeFoldFrom: phoneTypeFoldFrom, FilterPhoneTypeFoldTo: phoneTypeFoldTo,
			FilterPhonePathType: phonePathType, FilterPhonePathTypeFoldFrom: phonePathTypeFoldFrom, FilterPhonePathTypeFoldTo: phonePathTypeFoldTo,
			FilterPhonePathValue: phonePathValue, FilterPhonePathValueFoldFrom: phonePathValueFoldFrom, FilterPhonePathValueFoldTo: phonePathValueFoldTo,
			FilterPresence: filter.Present, FilterExternalID: filter.ExternalID, FilterGroupResourceID: filter.GroupResourceID, FilterActive: active,
		})
		if e != nil {
			return e
		}
		for _, row := range rows {
			user, err := scimUserFromRow(row)
			if err != nil {
				return err
			}
			users = append(users, user)
		}
		if includeGroups && len(users) != 0 {
			ids := make([]string, 0, len(users))
			for _, user := range users {
				ids = append(ids, user.ID)
			}
			groups, err := scimUserGroupsTx(ctx, q, directory.ID, ids)
			if err != nil {
				return err
			}
			for i := range users {
				users[i].GroupIDs = groups[users[i].ID]
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return users, total, nil
}

func (s *Service) GetSCIMUser(ctx context.Context, directoryID string, token secret.String, userID string, includeGroups bool) (SCIMUser, error) {
	directory, err := s.authenticateDirectory(ctx, directoryID, token)
	if err != nil {
		return SCIMUser{}, err
	}
	var out SCIMUser
	err = s.withDirectoryTx(ctx, directory, token, false, func(ctx context.Context, q *db.Queries, _ db.Directory) error {
		row, err := q.GetDirectoryUserByID(ctx, db.GetDirectoryUserByIDParams{DirectoryID: directory.ID, ID: strings.TrimSpace(userID)})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("not_found", "SCIM user was not found")
		}
		if err != nil {
			return err
		}
		if includeGroups {
			out, err = scimUserWithGroupsTx(ctx, q, row)
		} else {
			out, err = scimUserFromRow(row)
		}
		return err
	})
	if err != nil {
		return SCIMUser{}, err
	}
	return out, nil
}

func (s *Service) ReplaceSCIMUser(ctx context.Context, directoryID string, token secret.String, userID string, in SCIMUserInput, version int64) (SCIMUser, error) {
	return s.mutateSCIMUser(ctx, directoryID, token, userID, in, version, false)
}

func (s *Service) PatchSCIMUser(ctx context.Context, directoryID string, token secret.String, userID string, in SCIMUserInput, version int64) (SCIMUser, error) {
	return s.mutateSCIMUser(ctx, directoryID, token, userID, in, version, true)
}

func (s *Service) DeleteSCIMUser(ctx context.Context, directoryID string, token secret.String, userID string, version int64) (SCIMUser, error) {
	directory, err := s.authenticateDirectory(ctx, directoryID, token)
	if err != nil {
		return SCIMUser{}, err
	}
	var out SCIMUser
	err = s.withDirectoryTx(ctx, directory, token, true, func(ctx context.Context, q *db.Queries, directory db.Directory) error {
		row, err := q.LockDirectoryUser(ctx, db.LockDirectoryUserParams{DirectoryID: directory.ID, ID: strings.TrimSpace(userID)})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("not_found", "SCIM user was not found")
		}
		if err != nil {
			return err
		}
		if row.Version != version {
			return apierr.New("precondition_failed", "SCIM resource version does not match")
		}
		revokeBinding := row.Active
		if !revokeBinding {
			revokeBinding, err = hasRestoredDirectoryBindingTx(ctx, q, row)
			if err != nil {
				return err
			}
		}
		if revokeBinding {
			if err := revokeDirectoryBindingTx(ctx, q, directory, row); err != nil {
				return err
			}
		}
		deleted, err := q.TombstoneDirectoryUser(ctx, db.TombstoneDirectoryUserParams{DirectoryID: directory.ID, ID: row.ID, Version: row.Version})
		if err != nil {
			return err
		}
		if err := q.RemoveTombstonedUserDirectoryMemberships(ctx, db.RemoveTombstonedUserDirectoryMembershipsParams{
			DirectoryID: directory.ID, MemberID: row.MemberID, SpaceID: directory.SpaceID,
		}); err != nil {
			return err
		}
		policyVersion, err := q.BumpPolicyVersion(ctx, db.BumpPolicyVersionParams{ID: directory.SpaceID})
		if err != nil {
			return err
		}
		out, err = scimUserFromRow(deleted)
		if err != nil {
			return err
		}
		return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{ActorType: "directory", ActorID: directory.ID, MemberID: row.MemberID, Action: "scim.user.delete", Outcome: "success", PolicyVersion: policyVersion, Resource: audit.Resource{Type: "directory_user", ID: row.ID, SpaceID: directory.SpaceID}, Metadata: map[string]string{"space_id": directory.SpaceID}})
	})
	if err != nil {
		return SCIMUser{}, normalizeSCIMError(err)
	}
	return out, nil
}

func (s *Service) mutateSCIMUser(ctx context.Context, directoryID string, token secret.String, userID string, in SCIMUserInput, version int64, patch bool) (SCIMUser, error) {
	directory, err := s.authenticateDirectory(ctx, directoryID, token)
	if err != nil {
		return SCIMUser{}, err
	}
	in.ExternalID = strings.TrimSpace(in.ExternalID)
	in.UserName = strings.TrimSpace(strings.ToLower(in.UserName))
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if !patch && (in.ExternalID == "" || !ValidSCIMUserName(in.UserName)) || len(in.UserName) > 320 || len(in.DisplayName) > 256 {
		return SCIMUser{}, apierr.New("invalid_request", "SCIM user fields are invalid")
	}
	var out SCIMUser
	err = s.withDirectoryTx(ctx, directory, token, true, func(ctx context.Context, q *db.Queries, directory db.Directory) error {
		row, err := q.LockDirectoryUser(ctx, db.LockDirectoryUserParams{DirectoryID: directory.ID, ID: strings.TrimSpace(userID)})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.New("not_found", "SCIM user was not found")
		}
		if err != nil {
			return err
		}
		if row.Version != version {
			return apierr.New("precondition_failed", "SCIM resource version does not match")
		}
		var previousEmails []SCIMEmail
		if err := json.Unmarshal(row.ScimEmails, &previousEmails); err != nil {
			return err
		}
		initialName := in.Name
		initialEmails := in.Emails
		initialPhones := in.PhoneNumbers
		if patch {
			if err := json.Unmarshal(row.ScimName, &initialName); err != nil {
				return err
			}
			initialEmails = previousEmails
			if err := json.Unmarshal(row.ScimPhoneNumbers, &initialPhones); err != nil {
				return err
			}
		}
		name, err := encodeSCIMName(initialName, in.NamePatches)
		if err != nil {
			return apierr.New("invalid_request", "SCIM name is invalid")
		}
		emails, err := encodeSCIMEmails(initialEmails, in.EmailPatches, previousEmails)
		if err != nil {
			return err
		}
		phones, err := encodeSCIMPhoneNumbers(initialPhones, in.PhonePatches)
		if err != nil {
			return err
		}
		if in.ExternalID == "" {
			in.ExternalID = row.ExternalID
		}
		if in.UserName == "" {
			in.UserName = row.UserName
		}
		if !in.DisplayNameSet && patch {
			in.DisplayName = row.DisplayName
		}
		if patch && !in.TitleSet {
			in.Title = row.ScimTitle
		}
		if !ValidSCIMProfileText(in.Title) {
			return apierr.New("invalid_request", "SCIM title is invalid")
		}
		if patch && !in.ActiveSet {
			in.Active = row.Active
		}
		if in.ExternalID != row.ExternalID {
			return apierr.New("scim_mutability", "externalId cannot be changed")
		}
		if !validSCIMUserNameUpdate(row.UserName, in.UserName) || len(in.DisplayName) > 256 {
			return apierr.New("invalid_request", "SCIM user fields are invalid")
		}
		revokeRestoredBinding := false
		if !row.Active && in.ActiveSet && !in.Active {
			revokeRestoredBinding, err = hasRestoredDirectoryBindingTx(ctx, q, row)
			if err != nil {
				return err
			}
		}
		if patch && in.UserName == row.UserName && in.DisplayName == row.DisplayName && in.Title == row.ScimTitle && in.Active == row.Active {
			var updatedName SCIMName
			var updatedEmails []SCIMEmail
			var updatedPhones []SCIMPhoneNumber
			if err := json.Unmarshal(name, &updatedName); err != nil {
				return err
			}
			if err := json.Unmarshal(emails, &updatedEmails); err != nil {
				return err
			}
			if err := json.Unmarshal(phones, &updatedPhones); err != nil {
				return err
			}
			if maps.Equal(initialName, updatedName) && slices.Equal(initialEmails, updatedEmails) && slices.Equal(initialPhones, updatedPhones) {
				if revokeRestoredBinding {
					if err := revokeDirectoryBindingTx(ctx, q, directory, row); err != nil {
						return err
					}
					policyVersion, err := q.BumpPolicyVersion(ctx, db.BumpPolicyVersionParams{ID: directory.SpaceID})
					if err != nil {
						return err
					}
					if err := audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{ActorType: "directory", ActorID: directory.ID, MemberID: row.MemberID, Action: "scim.user.update", Outcome: "success", PolicyVersion: policyVersion, Resource: audit.Resource{Type: "directory_user", ID: row.ID, SpaceID: directory.SpaceID}, Metadata: map[string]string{"active": "false", "space_id": directory.SpaceID}}); err != nil {
						return err
					}
				}
				out, err = scimUserWithGroupsTx(ctx, q, row)
				return err
			}
		}
		if in.UserName != row.UserName {
			if existing, err := q.GetUserByEmail(ctx, db.GetUserByEmailParams{EmailNormalized: in.UserName}); err == nil && existing.ID != row.UserID {
				return apierr.New("scim_uniqueness", "userName is already owned by an existing account")
			} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err := q.UpdateDirectoryUserEmail(ctx, db.UpdateDirectoryUserEmailParams{DirectoryID: directory.ID, ID: row.ID, Email: in.UserName, EmailNormalized: in.UserName}); err != nil {
				return err
			}
		}
		if err := q.UpdateDirectoryUserProfile(ctx, db.UpdateDirectoryUserProfileParams{DirectoryID: directory.ID, ID: row.ID, DisplayName: in.DisplayName}); err != nil {
			return err
		}
		if (row.Active || revokeRestoredBinding) && !in.Active {
			if err := revokeDirectoryBindingTx(ctx, q, directory, row); err != nil {
				return err
			}
		} else if !row.Active && in.Active {
			if s.Authorization == nil {
				return apierr.New("temporarily_unavailable", "directory authorization service is unavailable")
			}
			if err := s.Authorization.RestoreDirectoryBindingTx(ctx, q, directory.ConfiguredByMemberID.String, directory.SpaceID, row.MemberID, row.UserID); err != nil {
				return err
			}
		}
		updated, err := q.UpdateDirectoryUser(ctx, db.UpdateDirectoryUserParams{DirectoryID: directory.ID, ID: row.ID, UserName: in.UserName, DisplayName: in.DisplayName, Active: in.Active, Version: row.Version, ScimName: name, ScimEmails: emails, ScimPhoneNumbers: phones, ScimTitle: in.Title})
		if err != nil {
			return err
		}
		policyVersion, err := q.BumpPolicyVersion(ctx, db.BumpPolicyVersionParams{ID: directory.SpaceID})
		if err != nil {
			return err
		}
		out, err = scimUserWithGroupsTx(ctx, q, updated)
		if err != nil {
			return err
		}
		return audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{ActorType: "directory", ActorID: directory.ID, MemberID: row.MemberID, Action: "scim.user.update", Outcome: "success", PolicyVersion: policyVersion, Resource: audit.Resource{Type: "directory_user", ID: row.ID, SpaceID: directory.SpaceID}, Metadata: map[string]string{"active": boolString(in.Active), "space_id": directory.SpaceID}})
	})
	if err != nil {
		return SCIMUser{}, normalizeSCIMError(err)
	}
	return out, nil
}

func hasRestoredDirectoryBindingTx(ctx context.Context, q *db.Queries, row db.DirectoryUser) (bool, error) {
	binding, err := q.GetUserMemberBinding(ctx, db.GetUserMemberBindingParams{UserID: row.UserID, MemberID: row.MemberID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	return err == nil && binding.Status == "active" && !binding.RevokedAt.Valid, nil
}

func revokeDirectoryBindingTx(ctx context.Context, q *db.Queries, directory db.Directory, row db.DirectoryUser) error {
	if err := q.RevokeUserMember(ctx, db.RevokeUserMemberParams{UserID: row.UserID, MemberID: row.MemberID}); err != nil {
		return err
	}
	boundMember := pgtype.Text{String: row.MemberID, Valid: true}
	if err := q.RevokeBindingSessions(ctx, db.RevokeBindingSessionsParams{UserID: row.UserID, MemberID: boundMember}); err != nil {
		return err
	}
	if err := q.RevokeBindingRefreshTokens(ctx, db.RevokeBindingRefreshTokensParams{UserID: row.UserID, MemberID: boundMember}); err != nil {
		return err
	}
	agents, err := q.ListAgentsCreatedByBinding(ctx, db.ListAgentsCreatedByBindingParams{UserID: pgtype.Text{String: row.UserID, Valid: true}, MemberID: boundMember})
	if err != nil {
		return err
	}
	space, err := q.GetSpace(ctx, db.GetSpaceParams{ID: directory.SpaceID})
	if err != nil {
		return err
	}
	for _, agentID := range agents {
		if err := member.SetAgentSubtreeStatusTx(ctx, q, agentID, "suspended"); err != nil {
			return err
		}
		if err := audit.WriteSecurityEvent(ctx, q, audit.SecurityEvent{ActorType: "directory", ActorID: directory.ID, MemberID: agentID, Action: "agent.binding.suspend", Outcome: "success", PolicyVersion: space.PolicyVersion + 1, Metadata: map[string]string{"binding_user_id": row.UserID, "binding_member_id": row.MemberID}}); err != nil {
			return err
		}
	}
	return nil
}

func syncDirectoryGroupMembersTx(ctx context.Context, q *db.Queries, spaceID, directoryGroupID, groupID string, memberIDs []string) error {
	if err := q.DeleteDirectoryGroupMembers(ctx, db.DeleteDirectoryGroupMembersParams{DirectoryGroupID: directoryGroupID}); err != nil {
		return err
	}
	if err := q.DeleteDirectoryManagedGroupMembers(ctx, db.DeleteDirectoryManagedGroupMembersParams{GroupID: groupID, SpaceID: spaceID}); err != nil {
		return err
	}
	for _, memberID := range memberIDs {
		if err := q.AddDirectoryGroupMember(ctx, db.AddDirectoryGroupMemberParams{DirectoryGroupID: directoryGroupID, MemberID: memberID}); err != nil {
			return err
		}
		if err := q.AddDirectoryManagedGroupMember(ctx, db.AddDirectoryManagedGroupMemberParams{GroupID: groupID, MemberID: memberID, SpaceID: spaceID}); err != nil {
			return err
		}
	}
	return nil
}

func (in SCIMUserInput) DisplayNameOrUserName() string {
	if in.DisplayName != "" {
		return in.DisplayName
	}
	return in.UserName
}

func scimUserFromRow(row db.DirectoryUser) (SCIMUser, error) {
	var name SCIMName
	if err := json.Unmarshal(row.ScimName, &name); err != nil {
		return SCIMUser{}, err
	}
	var emails []SCIMEmail
	if err := json.Unmarshal(row.ScimEmails, &emails); err != nil {
		return SCIMUser{}, err
	}
	var phones []SCIMPhoneNumber
	if err := json.Unmarshal(row.ScimPhoneNumbers, &phones); err != nil {
		return SCIMUser{}, err
	}
	return SCIMUser{ID: row.ID, ExternalID: row.ExternalID, UserName: row.UserName, DisplayName: row.DisplayName, Title: row.ScimTitle, Name: name, Emails: emails, PhoneNumbers: phones, Active: row.Active, Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time}, nil
}

func scimUserWithGroupsTx(ctx context.Context, q *db.Queries, row db.DirectoryUser) (SCIMUser, error) {
	user, err := scimUserFromRow(row)
	if err != nil {
		return SCIMUser{}, err
	}
	groups, err := scimUserGroupsTx(ctx, q, row.DirectoryID, []string{row.ID})
	if err != nil {
		return SCIMUser{}, err
	}
	user.GroupIDs = groups[row.ID]
	return user, nil
}

func scimUserGroupsTx(ctx context.Context, q *db.Queries, directoryID string, ids []string) (map[string][]string, error) {
	memberships, err := q.ListSCIMUserGroups(ctx, db.ListSCIMUserGroupsParams{DirectoryID: directoryID, UserIds: ids})
	if err != nil {
		return nil, err
	}
	groups := make(map[string][]string)
	for _, membership := range memberships {
		groups[membership.UserID] = append(groups[membership.UserID], membership.DirectoryGroupID)
	}
	return groups, nil
}

func scimGroupFromRow(row db.DirectoryGroup, members []string) SCIMGroup {
	return SCIMGroup{ID: row.ID, ExternalID: row.ExternalID, DisplayName: row.DisplayName, MemberIDs: members, Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time}
}

// ValidSCIMUserName checks the email form used by directory users and their lookup filters.
func ValidSCIMUserName(value string) bool {
	if len(value) == 0 || len(value) > 320 || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	at := strings.LastIndexByte(value, '@')
	return at > 0 && at < len(value)-1 && strings.Count(value, "@") == 1
}

func validSCIMExternalID(value string) bool {
	return value != "" && len(value) <= 512 && validSCIMText(value)
}

func validSCIMWritableUserName(value string) bool {
	return ValidSCIMUserName(value) && validSCIMText(value)
}

func validSCIMText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

// Preserve previously accepted usernames so a directory can deactivate or repair them.
func validSCIMUserNameUpdate(previous, requested string) bool {
	return ValidSCIMUserName(requested) && (previous == requested || validSCIMWritableUserName(requested))
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func normalizeSCIMError(err error) error {
	if err == nil {
		return nil
	}
	var public *apierr.Error
	if errors.As(err, &public) {
		return public
	}
	var constraint *pgconn.PgError
	if errors.As(err, &constraint) && constraint.Code == "23505" {
		switch constraint.ConstraintName {
		case "users_email_normalized_key", "directory_users_directory_id_external_id_key", "directory_groups_directory_id_external_id_key":
			return apierr.New("scim_uniqueness", "the SCIM resource conflicts with an existing identity")
		}
	}
	return err
}
