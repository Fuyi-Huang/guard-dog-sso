package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLoadExampleYAML(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", path, err)
	}
	if cfg.RootDomain != "local.test" {
		t.Fatalf("unexpected RootDomain: %q", cfg.RootDomain)
	}
	if cfg.CookieDomain != ".local.test" || !cfg.CookieSecure {
		t.Fatalf("unexpected cookie settings: domain=%q secure=%v", cfg.CookieDomain, cfg.CookieSecure)
	}
	if cfg.SessionIdleTTL != 168*time.Hour || cfg.SessionAbsoluteTTL != 720*time.Hour {
		t.Fatalf("unexpected session TTLs: idle=%v abs=%v", cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	}
	if cfg.WebAuthnRPID != "local.test" || len(cfg.WebAuthnRPOrigins) != 1 {
		t.Fatalf("unexpected webauthn settings: rpid=%q origins=%v", cfg.WebAuthnRPID, cfg.WebAuthnRPOrigins)
	}
	if cfg.TencentSMS.SecretID != "your-tencent-cloud-secret-id" || cfg.TencentSMS.SDKAppID != "1400000000" {
		t.Fatalf("unexpected tencent sms config: %+v", cfg.TencentSMS)
	}
	if cfg.TencentEmail.SecretID != "your-tencent-cloud-secret-id" || cfg.TencentEmail.TemplateID != 12345 {
		t.Fatalf("unexpected tencent email config: %+v", cfg.TencentEmail)
	}
}

func TestParseDefaultsAndProductionCheck(t *testing.T) {
	cfg, err := Parse([]byte("app:\n  env: development\n"))
	if err != nil {
		t.Fatalf("Parse minimal yaml failed: %v", err)
	}
	if cfg.ListenAddr != ":8080" || cfg.CookieName != "gd_sid" || cfg.TencentSMS.Region != "ap-guangzhou" || cfg.TencentEmail.Region != "ap-hongkong" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if !cfg.AllowAutoRegister || !cfg.AutoMigrate {
		t.Fatalf("expected AllowAutoRegister and AutoMigrate defaults to be true")
	}

	// Production without explicit otp_secret must fail.
	if _, err := Parse([]byte("app:\n  env: production\n")); err == nil {
		t.Fatal("expected production config without otp_secret to fail")
	}
}
