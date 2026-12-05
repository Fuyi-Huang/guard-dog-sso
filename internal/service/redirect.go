package service

import (
	"net/url"
	"strings"

	"guard-dog-sso/internal/config"
)

type RedirectValidator struct {
	rootDomain   string
	allowedHosts map[string]struct{}
	allowHTTP    bool
	defaultURL   string
}

func NewRedirectValidator(cfg *config.Config) *RedirectValidator {
	hosts := make(map[string]struct{}, len(cfg.AllowedRedirectHosts))
	for _, h := range cfg.AllowedRedirectHosts {
		hosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	return &RedirectValidator{
		rootDomain:   strings.ToLower(strings.TrimPrefix(cfg.RootDomain, ".")),
		allowedHosts: hosts,
		allowHTTP:    cfg.AllowHTTPRedirect,
		defaultURL:   cfg.DefaultRedirectURL,
	}
}

// SafeRedirect validates rawURL against root domain and allowlist; falls back to DefaultRedirectURL on failure.
func (v *RedirectValidator) SafeRedirect(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return v.defaultURL
	}
	// Reject backslashes that browsers may normalize as slashes.
	if strings.Contains(rawURL, "\\") {
		return v.defaultURL
	}
	// Allow safe relative paths like "/security", but block protocol-relative "//evil.com".
	if strings.HasPrefix(rawURL, "/") && !strings.HasPrefix(rawURL, "//") {
		return rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return v.defaultURL
	}
	// Block userinfo tricks such as https://example.com@evil.com
	if u.User != nil {
		return v.defaultURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(v.allowHTTP && scheme == "http") {
		return v.defaultURL
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return v.defaultURL
	}
	if v.IsAllowedHost(host) {
		return u.String()
	}
	return v.defaultURL
}

func (v *RedirectValidator) IsAllowedHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if _, ok := v.allowedHosts[host]; ok {
		return true
	}
	if v.rootDomain != "" {
		if host == v.rootDomain || strings.HasSuffix(host, "."+v.rootDomain) {
			return true
		}
	}
	return false
}
