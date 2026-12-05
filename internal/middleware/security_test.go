package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/config"
)

func TestCORSAndCSRFProtection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{
		RootDomain:        "example.com",
		BaseURL:           "https://sso.example.com",
		AllowedOrigins:    []string{"https://app1.example.com"},
		AllowHTTPRedirect: false,
	}

	r := gin.New()
	r.Use(CORSAndCSRF(cfg))
	r.POST("/api/auth/logout", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	// 1. Missing Origin -> 403
	req1 := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req1.Header.Set("X-Requested-With", "fetch")
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing origin, got %d", w1.Code)
	}

	// 2. Evil Origin -> 403 & no ACAO reflection
	req2 := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req2.Header.Set("Origin", "https://evil.com")
	req2.Header.Set("X-Requested-With", "fetch")
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil origin, got %d", w2.Code)
	}
	if w2.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil origin must not be reflected in ACAO")
	}

	// 3. Trusted Origin without X-Requested-With -> 403
	req3 := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req3.Header.Set("Origin", "https://app1.example.com")
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF header missing, got %d", w3.Code)
	}

	// 4. Trusted Origin + X-Requested-With -> 200
	req4 := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req4.Header.Set("Origin", "https://app2.example.com")
	req4.Header.Set("X-Requested-With", "fetch")
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, req4)
	if w4.Code != http.StatusOK {
		t.Fatalf("expected 200 for trusted subdomain with CSRF header, got %d", w4.Code)
	}
	if w4.Header().Get("Access-Control-Allow-Origin") != "https://app2.example.com" {
		t.Fatalf("expected ACAO to echo trusted subdomain, got %q", w4.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestInternalOnlyGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/internal/auth/verify", InternalOnly("secret-token"), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	reqBad := httptest.NewRequest(http.MethodGet, "/internal/auth/verify", nil)
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without internal token, got %d", wBad.Code)
	}

	reqGood := httptest.NewRequest(http.MethodGet, "/internal/auth/verify", nil)
	reqGood.Header.Set("X-Internal-Token", "secret-token")
	wGood := httptest.NewRecorder()
	r.ServeHTTP(wGood, reqGood)
	if wGood.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid internal token, got %d", wGood.Code)
	}
}
