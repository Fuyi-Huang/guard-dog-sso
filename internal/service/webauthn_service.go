package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"guard-dog-sso/internal/config"
	"guard-dog-sso/internal/crypto"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/store"
)

const webAuthnChallengeTTL = 3 * time.Minute

var (
	ErrPasskeyCloned      = errors.New("检测到安全密钥签名计数异常（疑似被克隆），已拒绝本次登录")
	ErrCannotDeleteLast   = errors.New("无法删除最后一个 Passkey：请先设置密码或绑定手机号/邮箱作为备用登录方式")
	ErrPasskeyNotFound    = errors.New("Passkey 凭证不存在")
	ErrWebAuthnChallenge  = errors.New("Passkey 验证会话已过期或无效，请重试")
)

type WebAuthnService struct {
	wa       *webauthn.WebAuthn
	userRepo *store.UserRepo
	credRepo *store.WebAuthnRepo
	redis    *store.RedisStore
	audits   *store.AuditRepo
}

func NewWebAuthnService(
	cfg *config.Config,
	userRepo *store.UserRepo,
	credRepo *store.WebAuthnRepo,
	redisStore *store.RedisStore,
	audits *store.AuditRepo,
) (*WebAuthnService, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.WebAuthnRPName,
		RPID:          cfg.WebAuthnRPID,
		RPOrigins:     cfg.WebAuthnRPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}
	return &WebAuthnService{
		wa:       wa,
		userRepo: userRepo,
		credRepo: credRepo,
		redis:    redisStore,
		audits:   audits,
	}, nil
}

// webAuthnUser adapts model.User + its credentials to webauthn.User.
type webAuthnUser struct {
	user  *model.User
	creds []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte {
	return model.WebAuthnUserHandle(u.user.ID)
}

func (u *webAuthnUser) WebAuthnName() string {
	if u.user.Username != nil && *u.user.Username != "" {
		return *u.user.Username
	}
	if u.user.Email != nil && *u.user.Email != "" {
		return *u.user.Email
	}
	if u.user.Phone != nil && *u.user.Phone != "" {
		return *u.user.Phone
	}
	return fmt.Sprintf("user-%d", u.user.ID)
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	return u.user.DisplayName()
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

func toWebAuthnCreds(list []*model.WebAuthnCredential) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(list))
	for _, c := range list {
		transports := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
		for _, t := range c.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		var aaguid []byte
		if c.AAGUID != nil {
			aaguid = parseUUIDBytes(*c.AAGUID)
		}
		out = append(out, webauthn.Credential{
			ID:              c.CredentialID,
			PublicKey:       c.PublicKey,
			AttestationType: c.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				UserPresent:    true,
				UserVerified:   true,
				BackupEligible: c.BackupEligible,
				BackupState:    c.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    aaguid,
				SignCount: uint32(c.SignCount),
			},
		})
	}
	return out
}

func (s *WebAuthnService) BeginRegistration(ctx context.Context, user *model.User) (string, *protocol.CredentialCreation, error) {
	existing, err := s.credRepo.ListByUserID(ctx, user.ID)
	if err != nil {
		return "", nil, err
	}
	waUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}

	excludes := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, c := range existing {
		excludes = append(excludes, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: c.CredentialID,
		})
	}

	options, sessionData, err := s.wa.BeginRegistration(
		waUser,
		webauthn.WithExclusions(excludes),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
	)
	if err != nil {
		return "", nil, err
	}

	challengeID, err := crypto.RandomToken(24)
	if err != nil {
		return "", nil, err
	}
	key := fmt.Sprintf("%d:%s", user.ID, challengeID)
	if err := s.redis.SaveWebAuthnSession(ctx, "reg", key, sessionData, webAuthnChallengeTTL); err != nil {
		return "", nil, err
	}
	return challengeID, options, nil
}

func (s *WebAuthnService) FinishRegistration(ctx context.Context, user *model.User, challengeID, deviceName string, rawCredential []byte, ip, ua string) (*model.WebAuthnCredential, error) {
	var sessionData webauthn.SessionData
	key := fmt.Sprintf("%d:%s", user.ID, challengeID)
	if err := s.redis.ConsumeWebAuthnSession(ctx, "reg", key, &sessionData); err != nil {
		if errors.Is(err, store.ErrChallengeGone) {
			return nil, ErrWebAuthnChallenge
		}
		return nil, err
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(rawCredential)
	if err != nil {
		return nil, fmt.Errorf("parse credential creation response: %w", err)
	}

	existing, err := s.credRepo.ListByUserID(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	waUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}

	cred, err := s.wa.CreateCredential(waUser, sessionData, parsed)
	if err != nil {
		return nil, fmt.Errorf("verify registration credential: %w", err)
	}

	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	var aaguid *string
	if formatted := formatUUIDBytes(cred.Authenticator.AAGUID); formatted != "" {
		aaguid = &formatted
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = "Passkey"
	}

	record := &model.WebAuthnCredential{
		UserID:          user.ID,
		CredentialID:    cred.ID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          aaguid,
		SignCount:       uint64(cred.Authenticator.SignCount),
		Transports:      transports,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		DeviceName:      deviceName,
	}
	if err := s.credRepo.Create(ctx, record); err != nil {
		return nil, err
	}

	uid := user.ID
	s.audits.Record(ctx, &uid, "passkey_add", model.AuthMethodPasskey, ip, ua, map[string]any{
		"credential_row_id": record.ID,
		"device_name":       record.DeviceName,
	})
	return record, nil
}

func (s *WebAuthnService) BeginLogin(ctx context.Context) (string, *protocol.CredentialAssertion, error) {
	options, sessionData, err := s.wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		return "", nil, err
	}
	challengeID, err := crypto.RandomToken(24)
	if err != nil {
		return "", nil, err
	}
	if err := s.redis.SaveWebAuthnSession(ctx, "auth", challengeID, sessionData, webAuthnChallengeTTL); err != nil {
		return "", nil, err
	}
	return challengeID, options, nil
}

func (s *WebAuthnService) FinishLogin(ctx context.Context, challengeID string, rawAssertion []byte, ip, ua string) (*model.User, error) {
	var sessionData webauthn.SessionData
	if err := s.redis.ConsumeWebAuthnSession(ctx, "auth", challengeID, &sessionData); err != nil {
		if errors.Is(err, store.ErrChallengeGone) {
			return nil, ErrWebAuthnChallenge
		}
		return nil, err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(rawAssertion)
	if err != nil {
		return nil, fmt.Errorf("parse assertion response: %w", err)
	}

	var matchedUser *model.User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		credRecord, err := s.credRepo.FindByCredentialID(ctx, rawID)
		if err != nil {
			return nil, ErrPasskeyNotFound
		}
		if len(userHandle) > 0 {
			if handleUID, ok := model.ParseWebAuthnUserHandle(userHandle); ok && handleUID != credRecord.UserID {
				return nil, ErrPasskeyNotFound
			}
		}
		u, err := s.userRepo.FindByID(ctx, credRecord.UserID)
		if err != nil {
			return nil, ErrPasskeyNotFound
		}
		if u.Status != model.UserStatusActive {
			return nil, ErrAccountDisabled
		}
		creds, err := s.credRepo.ListByUserID(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		matchedUser = u
		return &webAuthnUser{user: u, creds: toWebAuthnCreds(creds)}, nil
	}

	_, cred, err := s.wa.ValidatePasskeyLogin(handler, sessionData, parsed)
	if err != nil {
		if matchedUser != nil {
			uid := matchedUser.ID
			s.audits.Record(ctx, &uid, "login_failed", model.AuthMethodPasskey, ip, ua, map[string]any{"reason": err.Error()})
		}
		return nil, err
	}

	// Clone detection: reject login and raise high-severity audit record if sign_count regressed.
	if cred.Authenticator.CloneWarning {
		uid := matchedUser.ID
		s.audits.Record(ctx, &uid, "passkey_clone_warning", model.AuthMethodPasskey, ip, ua, map[string]any{
			"sign_count": cred.Authenticator.SignCount,
		})
		return nil, ErrPasskeyCloned
	}

	if err := s.credRepo.UpdateUsage(ctx, cred.ID, uint64(cred.Authenticator.SignCount), cred.Flags.BackupState); err != nil {
		return nil, err
	}

	uid := matchedUser.ID
	s.audits.Record(ctx, &uid, "login_success", model.AuthMethodPasskey, ip, ua, nil)
	return matchedUser, nil
}

func (s *WebAuthnService) ListPasskeys(ctx context.Context, userID uint64) ([]*model.WebAuthnCredential, error) {
	return s.credRepo.ListByUserID(ctx, userID)
}

func (s *WebAuthnService) RenamePasskey(ctx context.Context, id, userID uint64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return errors.New("设备名称长度需在 1-100 字符之间")
	}
	return s.credRepo.Rename(ctx, id, userID, name)
}

// DeletePasskey ensures the user keeps at least one other login method before removing their last passkey.
func (s *WebAuthnService) DeletePasskey(ctx context.Context, id uint64, user *model.User, ip, ua string) error {
	count, err := s.credRepo.CountByUserID(ctx, user.ID)
	if err != nil {
		return err
	}
	if count <= 1 {
		hasPwd, err := s.userRepo.HasPassword(ctx, user.ID)
		if err != nil {
			return err
		}
		hasVerifiedPhone := user.Phone != nil && *user.Phone != "" && user.PhoneVerified
		hasVerifiedEmail := user.Email != nil && *user.Email != "" && user.EmailVerified
		if !hasPwd && !hasVerifiedPhone && !hasVerifiedEmail {
			return ErrCannotDeleteLast
		}
	}

	if err := s.credRepo.Delete(ctx, id, user.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrPasskeyNotFound
		}
		return err
	}
	uid := user.ID
	s.audits.Record(ctx, &uid, "passkey_delete", model.AuthMethodPasskey, ip, ua, map[string]any{"credential_row_id": id})
	return nil
}

func formatUUIDBytes(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func parseUUIDBytes(s string) []byte {
	clean := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return nil
	}
	return b
}
