package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"guard-dog-sso/internal/config"
	"guard-dog-sso/internal/crypto"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/notifier"
	"guard-dog-sso/internal/store"
)

const (
	MaxPasswordFailures = 10
	PasswordLockTTL     = 15 * time.Minute
	OTPMaxAttempts      = 5
	SMSOTPTTL           = 5 * time.Minute
	EmailOTPTTL         = 10 * time.Minute
	OTPDailyLimit       = 10
	OTPIPPerMinuteLimit = 5
)

var (
	ErrInvalidCredentials  = errors.New("账号或密码错误")
	ErrAccountDisabled     = errors.New("账号已被禁用或锁定")
	ErrAccountNotAllowed   = errors.New("账号未开通，请联系管理员")
	ErrWeakPassword        = errors.New("密码长度至少为 8 位")
	ErrInvalidPhone        = errors.New("手机号格式无效（请使用标准格式，如 +8613800138000 或 11 位大陆手机号）")
	ErrInvalidEmail        = errors.New("邮箱格式无效")
	ErrInvalidUsername     = errors.New("用户名仅支持 3-32 位字母、数字、下划线或短横线")
	ErrEmailNotVerified    = errors.New("该邮箱尚未完成验证，无法直接用于登录")
	ErrPhoneNotVerified    = errors.New("该手机号尚未完成验证，无法直接用于登录")
	ErrConflictIdentifier  = errors.New("该账号/手机号/邮箱已被其他用户使用")
	ErrOldPasswordMismatch = errors.New("原密码错误")
)

var (
	reE164     = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
	reCNMobile = regexp.MustCompile(`^1[3-9]\d{9}$`)
	reEmail    = regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)
	reUsername = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)
)

type AuthService struct {
	cfg      *config.Config
	userRepo *store.UserRepo
	redis    *store.RedisStore
	audits   *store.AuditRepo
	sms      notifier.SMSSender
	email    notifier.EmailSender
}

func NewAuthService(
	cfg *config.Config,
	userRepo *store.UserRepo,
	redisStore *store.RedisStore,
	audits *store.AuditRepo,
	sms notifier.SMSSender,
	email notifier.EmailSender,
) *AuthService {
	return &AuthService{
		cfg:      cfg,
		userRepo: userRepo,
		redis:    redisStore,
		audits:   audits,
		sms:      sms,
		email:    email,
	}
}

// BootstrapAdmin ensures the configured initial admin account exists on first boot.
func (s *AuthService) BootstrapAdmin(ctx context.Context) error {
	if s.cfg.BootstrapAdminUsername == "" || s.cfg.BootstrapAdminPassword == "" {
		return nil
	}
	if _, err := s.userRepo.FindByUsername(ctx, s.cfg.BootstrapAdminUsername); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	hash, err := crypto.HashPassword(s.cfg.BootstrapAdminPassword)
	if err != nil {
		return err
	}
	username := s.cfg.BootstrapAdminUsername
	u := &model.User{
		Username: &username,
		Nickname: "Administrator",
		Roles:    []string{"admin", "user"},
		Status:   model.UserStatusActive,
	}
	if s.cfg.BootstrapAdminEmail != "" {
		email := NormalizeEmail(s.cfg.BootstrapAdminEmail)
		u.Email = &email
		u.EmailVerified = true
	}
	if err := s.userRepo.Create(ctx, u, hash); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	log.Printf("[BOOTSTRAP] created initial admin user: username=%s id=%d", username, u.ID)
	return nil
}

// RegisterWithPassword creates a new account with username and password (Argon2id 19MB).
func (s *AuthService) RegisterWithPassword(ctx context.Context, username, password, nickname, ip, ua string) (*model.User, error) {
	if !s.cfg.AllowAutoRegister {
		return nil, ErrAccountNotAllowed
	}
	username = strings.TrimSpace(username)
	if !reUsername.MatchString(username) {
		return nil, ErrInvalidUsername
	}
	if len(password) < 8 {
		return nil, ErrWeakPassword
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(nickname) == "" {
		nickname = username
	}
	u := &model.User{
		Username: &username,
		Nickname: strings.TrimSpace(nickname),
		Roles:    []string{"user"},
		Status:   model.UserStatusActive,
	}
	if err := s.userRepo.Create(ctx, u, hash); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrConflictIdentifier
		}
		return nil, err
	}
	uid := u.ID
	s.audits.Record(ctx, &uid, "register_success", model.AuthMethodPassword, ip, ua, nil)
	return u, nil
}

// LoginWithPassword authenticates via username, verified email, or verified phone + password.
func (s *AuthService) LoginWithPassword(ctx context.Context, identifier, password, ip, ua string) (*model.User, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || password == "" {
		return nil, ErrInvalidCredentials
	}
	normID := normalizeLoginIdentifier(identifier)

	if err := s.redis.CheckLoginLock(ctx, normID, MaxPasswordFailures); err != nil {
		s.audits.Record(ctx, nil, "login_blocked", model.AuthMethodPassword, ip, ua, map[string]any{"reason": "locked"})
		return nil, store.ErrAccountLocked
	}

	user, err := s.userRepo.FindByLoginIdentifier(ctx, normID)
	if err != nil {
		crypto.VerifyDummyPassword(password)
		_, _ = s.redis.RecordLoginFailure(ctx, normID, PasswordLockTTL)
		s.audits.Record(ctx, nil, "login_failed", model.AuthMethodPassword, ip, ua, map[string]any{"reason": "not_found"})
		return nil, ErrInvalidCredentials
	}

	if user.Status != model.UserStatusActive {
		uid := user.ID
		s.audits.Record(ctx, &uid, "login_failed", model.AuthMethodPassword, ip, ua, map[string]any{"reason": user.Status})
		return nil, ErrAccountDisabled
	}

	hash, err := s.userRepo.GetPasswordHash(ctx, user.ID)
	if err != nil {
		crypto.VerifyDummyPassword(password)
		_, _ = s.redis.RecordLoginFailure(ctx, normID, PasswordLockTTL)
		uid := user.ID
		s.audits.Record(ctx, &uid, "login_failed", model.AuthMethodPassword, ip, ua, map[string]any{"reason": "no_password"})
		return nil, ErrInvalidCredentials
	}

	ok, err := crypto.VerifyPassword(password, hash)
	if err != nil || !ok {
		fails, _ := s.redis.RecordLoginFailure(ctx, normID, PasswordLockTTL)
		uid := user.ID
		s.audits.Record(ctx, &uid, "login_failed", model.AuthMethodPassword, ip, ua, map[string]any{"fails": fails})
		return nil, ErrInvalidCredentials
	}

	s.redis.ClearLoginFailures(ctx, normID)
	uid := user.ID
	s.audits.Record(ctx, &uid, "login_success", model.AuthMethodPassword, ip, ua, nil)
	return user, nil
}

// --- SMS OTP ---

func (s *AuthService) SendSMSOTP(ctx context.Context, rawPhone, scene, ip string) error {
	phone, err := NormalizePhone(rawPhone)
	if err != nil {
		return err
	}
	scene = normalizeOTPScene(scene)

	if err := s.redis.CheckAndMarkOTPRateLimit(ctx, "sms", phone, ip, OTPDailyLimit, OTPIPPerMinuteLimit); err != nil {
		return err
	}
	code, err := crypto.GenerateNumericOTP()
	if err != nil {
		return err
	}
	if err := s.redis.SaveOTP(ctx, "sms", scene, phone, code, SMSOTPTTL); err != nil {
		return err
	}
	return s.sms.SendOTP(ctx, phone, code, scene)
}

func (s *AuthService) LoginWithSMS(ctx context.Context, rawPhone, code, ip, ua string) (*model.User, error) {
	phone, err := NormalizePhone(rawPhone)
	if err != nil {
		return nil, err
	}
	if err := s.redis.VerifyOTP(ctx, "sms", "login", phone, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
		s.audits.Record(ctx, nil, "login_failed", model.AuthMethodSMS, ip, ua, map[string]any{"reason": err.Error()})
		return nil, err
	}

	user, err := s.userRepo.FindByPhone(ctx, phone)
	if errors.Is(err, store.ErrNotFound) {
		if !s.cfg.AllowAutoRegister {
			return nil, ErrAccountNotAllowed
		}
		p := phone
		user = &model.User{
			Phone:         &p,
			PhoneVerified: true,
			Nickname:      maskPhone(phone),
			Roles:         []string{"user"},
			Status:        model.UserStatusActive,
		}
		if err := s.userRepo.Create(ctx, user, ""); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		if user.Status != model.UserStatusActive {
			return nil, ErrAccountDisabled
		}
		if !user.PhoneVerified {
			return nil, ErrPhoneNotVerified
		}
	}

	uid := user.ID
	s.audits.Record(ctx, &uid, "login_success", model.AuthMethodSMS, ip, ua, nil)
	return user, nil
}

// --- Email OTP ---

func (s *AuthService) SendEmailOTP(ctx context.Context, rawEmail, scene, ip string) error {
	email := NormalizeEmail(rawEmail)
	if !reEmail.MatchString(email) {
		return ErrInvalidEmail
	}
	scene = normalizeOTPScene(scene)

	if err := s.redis.CheckAndMarkOTPRateLimit(ctx, "email", email, ip, OTPDailyLimit, OTPIPPerMinuteLimit); err != nil {
		return err
	}
	code, err := crypto.GenerateNumericOTP()
	if err != nil {
		return err
	}
	if err := s.redis.SaveOTP(ctx, "email", scene, email, code, EmailOTPTTL); err != nil {
		return err
	}
	return s.email.SendOTP(ctx, email, code, scene)
}

func (s *AuthService) LoginWithEmail(ctx context.Context, rawEmail, code, ip, ua string) (*model.User, error) {
	email := NormalizeEmail(rawEmail)
	if !reEmail.MatchString(email) {
		return nil, ErrInvalidEmail
	}
	if err := s.redis.VerifyOTP(ctx, "email", "login", email, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
		s.audits.Record(ctx, nil, "login_failed", model.AuthMethodEmail, ip, ua, map[string]any{"reason": err.Error()})
		return nil, err
	}

	user, err := s.userRepo.FindByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		if !s.cfg.AllowAutoRegister {
			return nil, ErrAccountNotAllowed
		}
		e := email
		nickname := strings.Split(email, "@")[0]
		user = &model.User{
			Email:         &e,
			EmailVerified: true,
			Nickname:      nickname,
			Roles:         []string{"user"},
			Status:        model.UserStatusActive,
		}
		if err := s.userRepo.Create(ctx, user, ""); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		if user.Status != model.UserStatusActive {
			return nil, ErrAccountDisabled
		}
		// Prevent account takeover if an unverified email exists on another record.
		if !user.EmailVerified {
			return nil, ErrEmailNotVerified
		}
	}

	uid := user.ID
	s.audits.Record(ctx, &uid, "login_success", model.AuthMethodEmail, ip, ua, nil)
	return user, nil
}

// --- Account Security Operations ---

func (s *AuthService) ChangePassword(ctx context.Context, userID uint64, oldPassword, newPassword string, kickAll bool, ip, ua string) error {
	if len(newPassword) < 8 {
		return ErrWeakPassword
	}
	existingHash, err := s.userRepo.GetPasswordHash(ctx, userID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if existingHash != "" {
		ok, verifyErr := crypto.VerifyPassword(oldPassword, existingHash)
		if verifyErr != nil || !ok {
			return ErrOldPasswordMismatch
		}
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.userRepo.UpsertPassword(ctx, userID, newHash, kickAll); err != nil {
		return err
	}
	if kickAll {
		_ = s.redis.DeleteAllUserSessions(ctx, userID)
	}
	uid := userID
	s.audits.Record(ctx, &uid, "pwd_change", model.AuthMethodPassword, ip, ua, map[string]any{"kick_all": kickAll})
	return nil
}

func (s *AuthService) ResetPassword(ctx context.Context, channel, target, code, newPassword, ip, ua string) error {
	if len(newPassword) < 8 {
		return ErrWeakPassword
	}
	var user *model.User
	switch channel {
	case "sms":
		phone, err := NormalizePhone(target)
		if err != nil {
			return err
		}
		if err := s.redis.VerifyOTP(ctx, "sms", "reset", phone, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
			return err
		}
		user, err = s.userRepo.FindByPhone(ctx, phone)
		if err != nil {
			return ErrAccountNotAllowed
		}
		if !user.PhoneVerified {
			return ErrPhoneNotVerified
		}
	case "email":
		email := NormalizeEmail(target)
		if !reEmail.MatchString(email) {
			return ErrInvalidEmail
		}
		if err := s.redis.VerifyOTP(ctx, "email", "reset", email, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
			return err
		}
		var err error
		user, err = s.userRepo.FindByEmail(ctx, email)
		if err != nil {
			return ErrAccountNotAllowed
		}
		if !user.EmailVerified {
			return ErrEmailNotVerified
		}
	default:
		return fmt.Errorf("unsupported channel: %s", channel)
	}

	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.userRepo.UpsertPassword(ctx, user.ID, newHash, true); err != nil {
		return err
	}
	_ = s.redis.DeleteAllUserSessions(ctx, user.ID)
	uid := user.ID
	s.audits.Record(ctx, &uid, "pwd_reset", channel, ip, ua, nil)
	return nil
}

func (s *AuthService) BindPhone(ctx context.Context, userID uint64, rawPhone, code, ip, ua string) error {
	phone, err := NormalizePhone(rawPhone)
	if err != nil {
		return err
	}
	if err := s.redis.VerifyOTP(ctx, "sms", "bind", phone, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
		return err
	}
	if err := s.userRepo.BindPhone(ctx, userID, phone); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ErrConflictIdentifier
		}
		return err
	}
	uid := userID
	s.audits.Record(ctx, &uid, "bind_phone", model.AuthMethodSMS, ip, ua, map[string]any{"phone": maskPhone(phone)})
	return nil
}

func (s *AuthService) BindEmail(ctx context.Context, userID uint64, rawEmail, code, ip, ua string) error {
	email := NormalizeEmail(rawEmail)
	if !reEmail.MatchString(email) {
		return ErrInvalidEmail
	}
	if err := s.redis.VerifyOTP(ctx, "email", "bind", email, strings.TrimSpace(code), OTPMaxAttempts); err != nil {
		return err
	}
	if err := s.userRepo.BindEmail(ctx, userID, email); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return ErrConflictIdentifier
		}
		return err
	}
	uid := userID
	s.audits.Record(ctx, &uid, "bind_email", model.AuthMethodEmail, ip, ua, map[string]any{"email": email})
	return nil
}

// --- Helpers ---

func NormalizePhone(raw string) (string, error) {
	cleaned := strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(strings.TrimSpace(raw))
	if reCNMobile.MatchString(cleaned) {
		return "+86" + cleaned, nil
	}
	if reE164.MatchString(cleaned) {
		return cleaned, nil
	}
	return "", ErrInvalidPhone
}

func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func normalizeLoginIdentifier(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "@") {
		return NormalizeEmail(s)
	}
	if p, err := NormalizePhone(s); err == nil {
		return p
	}
	return s
}

func normalizeOTPScene(scene string) string {
	switch strings.ToLower(strings.TrimSpace(scene)) {
	case "bind", "reset":
		return strings.ToLower(strings.TrimSpace(scene))
	default:
		return "login"
	}
}

func maskPhone(phone string) string {
	if len(phone) < 7 {
		return "用户"
	}
	return phone[:len(phone)-8] + "****" + phone[len(phone)-4:]
}
