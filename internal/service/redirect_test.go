package service

import (
	"testing"

	"guard-dog-sso/internal/config"
)

func TestSafeRedirect(t *testing.T) {
	v := NewRedirectValidator(&config.Config{
		RootDomain:           "example.com",
		AllowedRedirectHosts: []string{"extra.internal"},
		AllowHTTPRedirect:    false,
		DefaultRedirectURL:   "https://sso.example.com/security",
	})

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty fallback", "", "https://sso.example.com/security"},
		{"same subdomain", "https://app1.example.com/dashboard?a=1", "https://app1.example.com/dashboard?a=1"},
		{"root domain", "https://example.com/", "https://example.com/"},
		{"extra allowlisted host", "https://extra.internal/home", "https://extra.internal/home"},
		{"relative path", "/security", "/security"},
		{"protocol relative blocked", "//evil.com/phish", "https://sso.example.com/security"},
		{"evil domain blocked", "https://evil.com/steal", "https://sso.example.com/security"},
		{"suffix trick blocked", "https://notexample.com/", "https://sso.example.com/security"},
		{"userinfo trick blocked", "https://example.com@evil.com/", "https://sso.example.com/security"},
		{"http downgraded blocked", "http://app1.example.com/", "https://sso.example.com/security"},
		{"backslash blocked", `https://app1.example.com\@evil.com`, "https://sso.example.com/security"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := v.SafeRedirect(tc.in); got != tc.want {
				t.Fatalf("SafeRedirect(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizePhone(t *testing.T) {
	p, err := NormalizePhone("138 0013-8000")
	if err != nil || p != "+8613800138000" {
		t.Fatalf("unexpected phone normalization: %q err=%v", p, err)
	}
	p2, err := NormalizePhone("+14155552671")
	if err != nil || p2 != "+14155552671" {
		t.Fatalf("unexpected e164 normalization: %q err=%v", p2, err)
	}
	if _, err := NormalizePhone("12345"); err == nil {
		t.Fatal("expected invalid phone to error")
	}
}
