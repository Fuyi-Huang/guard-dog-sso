package service

import (
	"context"
	"errors"
	"net/http"
	"time"

	"guard-dog-sso/internal/config"
	"guard-dog-sso/internal/crypto"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/store"
)

var ErrUnauthorized = errors.New("unauthorized")

type SessionService struct {
	cfg      *config.Config
	redis    *store.RedisStore
	userRepo *store.UserRepo
	audits   *store.AuditRepo
}

func NewSessionService(cfg *config.Config, redisStore *store.RedisStore, userRepo *store.UserRepo, audits *store.AuditRepo) *SessionService {
	return &SessionService{
		cfg:      cfg,
		redis:    redisStore,
		userRepo: userRepo,
		audits:   audits,
	}
}

// IssueSession creates a fresh opaque session token (rotating any previous session to prevent fixation)
// and sets the shared root-domain HttpOnly cookie.
func (s *SessionService) IssueSession(ctx context.Context, w http.ResponseWriter, r *http.Request, user *model.User, authMethod, ip, ua string) (*model.SessionData, error) {
	// Prevent session fixation: destroy any existing session before issuing a new one.
	if prevRaw := s.ReadCookie(r); prevRaw != "" {
		prevHash := crypto.SHA256Hex(prevRaw)
		if prevSess, err := s.redis.GetSession(ctx, prevHash); err == nil {
			_ = s.redis.DeleteSession(ctx, prevSess.UserID, prevHash)
		}
	}

	rawToken, err := crypto.RandomToken(32)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	username := ""
	if user.Username != nil {
		username = *user.Username
	}
	sess := &model.SessionData{
		SessionHash:    crypto.SHA256Hex(rawToken),
		UserID:         user.ID,
		Username:       username,
		Roles:          user.Roles,
		SessionVersion: user.SessionVersion,
		AuthMethod:     authMethod,
		IP:             ip,
		UserAgent:      ua,
		CreatedAt:      now,
		LastActiveAt:   now,
	}
	if err := s.redis.SaveSession(ctx, sess); err != nil {
		return nil, err
	}

	s.SetSessionCookie(w, rawToken, int(s.cfg.SessionIdleTTL.Seconds()))
	return sess, nil
}

// ValidateRequest resolves and validates the session from cookie, verifies user status & session_version,
// and performs throttled sliding expiration refresh.
func (s *SessionService) ValidateRequest(ctx context.Context, r *http.Request) (*model.SessionData, *model.User, error) {
	rawToken := s.ReadCookie(r)
	if rawToken == "" {
		return nil, nil, ErrUnauthorized
	}
	hash := crypto.SHA256Hex(rawToken)
	sess, err := s.redis.GetSession(ctx, hash)
	if err != nil {
		return nil, nil, ErrUnauthorized
	}

	user, err := s.userRepo.FindByID(ctx, sess.UserID)
	if err != nil || user.Status != model.UserStatusActive || user.SessionVersion != sess.SessionVersion {
		_ = s.redis.DeleteSession(ctx, sess.UserID, hash)
		return nil, nil, ErrUnauthorized
	}

	// Keep roles/username synchronized and refresh sliding TTL at most once per refresh interval.
	if time.Since(sess.LastActiveAt) >= s.cfg.SessionRefreshInterval {
		sess.Roles = user.Roles
		if user.Username != nil {
			sess.Username = *user.Username
		}
		_ = s.redis.TouchSession(ctx, sess)
	}
	return sess, user, nil
}

func (s *SessionService) LogoutCurrent(ctx context.Context, w http.ResponseWriter, r *http.Request, ip, ua string) error {
	if rawToken := s.ReadCookie(r); rawToken != "" {
		hash := crypto.SHA256Hex(rawToken)
		if sess, err := s.redis.GetSession(ctx, hash); err == nil {
			_ = s.redis.DeleteSession(ctx, sess.UserID, hash)
			uid := sess.UserID
			s.audits.Record(ctx, &uid, "logout", sess.AuthMethod, ip, ua, nil)
		} else {
			_ = s.redis.DeleteSession(ctx, 0, hash)
		}
	}
	s.ClearSessionCookie(w)
	return nil
}

func (s *SessionService) ListSessions(ctx context.Context, userID uint64, currentHash string) ([]model.SessionView, error) {
	return s.redis.ListUserSessions(ctx, userID, currentHash)
}

func (s *SessionService) RevokeSession(ctx context.Context, userID uint64, targetHash string) error {
	return s.redis.DeleteSession(ctx, userID, targetHash)
}

func (s *SessionService) RevokeAllSessions(ctx context.Context, userID uint64) error {
	if _, err := s.userRepo.IncrementSessionVersion(ctx, userID); err != nil {
		return err
	}
	return s.redis.DeleteAllUserSessions(ctx, userID)
}

func (s *SessionService) ReadCookie(r *http.Request) string {
	c, err := r.Cookie(s.cfg.CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *SessionService) SetSessionCookie(w http.ResponseWriter, rawToken string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    rawToken,
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *SessionService) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}
