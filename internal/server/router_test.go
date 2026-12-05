package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"guard-dog-sso/internal/config"
	"guard-dog-sso/internal/handler"
	"guard-dog-sso/internal/service"
	"guard-dog-sso/internal/store"
)

type stubSMSSender struct {
	lastPhone string
	lastCode  string
	lastScene string
}

func (s *stubSMSSender) SendOTP(_ context.Context, phone, code, scene string) error {
	s.lastPhone = phone
	s.lastCode = code
	s.lastScene = scene
	return nil
}

type stubEmailSender struct {
	lastEmail string
	lastCode  string
	lastScene string
}

func (e *stubEmailSender) SendOTP(_ context.Context, email, code, scene string) error {
	e.lastEmail = email
	e.lastCode = code
	e.lastScene = scene
	return nil
}

func TestRouterSPAAndPasskeyLoginOptions(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	cfg := &config.Config{
		AppEnv:             "test",
		BaseURL:            "https://sso.local.test",
		RootDomain:         "local.test",
		DefaultRedirectURL: "/security",
		CookieName:         "gd_sid",
		CookieDomain:       ".local.test",
		CookieSecure:       true,
		OTPSecret:          "unit-test-secret",
		SessionIdleTTL:     time.Hour,
		SessionAbsoluteTTL: 24 * time.Hour,
		WebAuthnRPID:       "local.test",
		WebAuthnRPName:     "Guard Dog SSO",
		WebAuthnRPOrigins:  []string{"https://sso.local.test"},
	}

	smsStub := &stubSMSSender{}
	emailStub := &stubEmailSender{}

	rs := store.NewRedisStoreWithClient(rdb, cfg.OTPSecret, cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	redirectV := service.NewRedirectValidator(cfg)
	sessionSvc := service.NewSessionService(cfg, rs, nil, nil)
	authSvc := service.NewAuthService(cfg, nil, rs, nil, smsStub, emailStub)
	waSvc, err := service.NewWebAuthnService(cfg, nil, nil, rs, nil)
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}

	r, err := NewRouter(Dependencies{
		Config:   cfg,
		Sessions: sessionSvc,
		Redirect: redirectV,
		AuthH:    handler.NewAuthHandler(authSvc, sessionSvc, redirectV, nil, nil),
		PasskeyH: handler.NewPasskeyHandler(waSvc, sessionSvc, redirectV),
		AccountH: handler.NewAccountHandler(authSvc, sessionSvc, nil),
		AdminH:   handler.NewAdminHandler(nil, nil, sessionSvc),
		VerifyH:  handler.NewVerifyHandler(sessionSvc),
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// 1. Health check & unauthenticated /api/auth/check
	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hw := httptest.NewRecorder()
	r.ServeHTTP(hw, hReq)
	if hw.Code != http.StatusOK {
		t.Fatalf("GET /healthz expected 200, got %d", hw.Code)
	}

	cReq := httptest.NewRequest(http.MethodGet, "/api/auth/check?redirect=https://app1.local.test/", nil)
	cw := httptest.NewRecorder()
	r.ServeHTTP(cw, cReq)
	if cw.Code != http.StatusOK || !strings.Contains(cw.Body.String(), `"authenticated":false`) {
		t.Fatalf("GET /api/auth/check unexpected response: code=%d body=%s", cw.Code, cw.Body.String())
	}

	// 2. Passkey login options generates challenge & stores in Redis
	req := httptest.NewRequest(http.MethodPost, "/api/auth/passkey/login/options", nil)
	req.Header.Set("Origin", "https://sso.local.test")
	req.Header.Set("X-Requested-With", "fetch")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("passkey login options expected 200, got %d body=%s", w.Code, w.Body.String())
	}

	var resp struct {
		Code string `json:"code"`
		Data struct {
			ChallengeID string `json:"challenge_id"`
			Options     struct {
				PublicKey struct {
					RPID      string `json:"rpId"`
					Challenge string `json:"challenge"`
				} `json:"publicKey"`
			} `json:"options"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Data.ChallengeID == "" || resp.Data.Options.PublicKey.Challenge == "" {
		t.Fatalf("expected non-empty challenge_id and publicKey.challenge: %+v", resp)
	}
	if resp.Data.Options.PublicKey.RPID != "local.test" {
		t.Fatalf("expected rpId=local.test, got %q", resp.Data.Options.PublicKey.RPID)
	}

	// 3. Unauthenticated /internal/auth/verify from loopback -> 401
	vReq := httptest.NewRequest(http.MethodGet, "/internal/auth/verify", nil)
	vReq.RemoteAddr = "127.0.0.1:54321"
	vw := httptest.NewRecorder()
	r.ServeHTTP(vw, vReq)
	if vw.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated verify, got %d", vw.Code)
	}

	// 4. Send SMS OTP invokes SMSSender and stores hashed OTP in Redis
	smsReq := httptest.NewRequest(http.MethodPost, "/api/auth/sms/send", strings.NewReader(`{"phone":"13800138000","scene":"login"}`))
	smsReq.Header.Set("Content-Type", "application/json")
	smsReq.Header.Set("Origin", "https://sso.local.test")
	smsReq.Header.Set("X-Requested-With", "fetch")
	sw := httptest.NewRecorder()
	r.ServeHTTP(sw, smsReq)
	if sw.Code != http.StatusOK {
		t.Fatalf("expected 200 for send sms, got %d body=%s", sw.Code, sw.Body.String())
	}
	if smsStub.lastPhone != "+8613800138000" || len(smsStub.lastCode) != 6 || smsStub.lastScene != "login" {
		t.Fatalf("unexpected sms dispatch: %+v", smsStub)
	}
}
