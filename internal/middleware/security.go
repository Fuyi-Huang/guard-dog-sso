package middleware

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/config"
)

// SecurityHeaders adds standard defensive HTTP headers to all responses.
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Next()
	}
}

// CORSAndCSRF enforces strict Origin allowlist for cross-subdomain credentials and CSRF protection
// on state-changing API requests (POST/PUT/PATCH/DELETE).
func CORSAndCSRF(cfg *config.Config) gin.HandlerFunc {
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins)+1)
	for _, o := range cfg.AllowedOrigins {
		allowedOrigins[strings.ToLower(strings.TrimRight(o, "/"))] = struct{}{}
	}
	if cfg.BaseURL != "" {
		allowedOrigins[strings.ToLower(strings.TrimRight(cfg.BaseURL, "/"))] = struct{}{}
	}
	rootDomain := strings.ToLower(strings.TrimPrefix(cfg.RootDomain, "."))

	isAllowedOrigin := func(origin string) bool {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(origin), "/"))
		if norm == "" {
			return false
		}
		if _, ok := allowedOrigins[norm]; ok {
			return true
		}
		u, err := url.Parse(norm)
		if err != nil {
			return false
		}
		if u.Scheme != "https" && !(cfg.AllowHTTPRedirect && u.Scheme == "http") {
			return false
		}
		h := strings.ToLower(u.Hostname())
		return rootDomain != "" && (h == rootDomain || strings.HasSuffix(h, "."+rootDomain))
	}

	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && isAllowedOrigin(origin) {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Vary", "Origin")
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Content-Type, X-Requested-With, X-CSRF-Token")
			c.Header("Access-Control-Max-Age", "600")
		}

		if c.Request.Method == http.MethodOptions {
			if origin != "" && !isAllowedOrigin(origin) {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		// Protect state-changing /api/* requests against cross-site / cross-subdomain CSRF.
		if strings.HasPrefix(c.Request.URL.Path, "/api/") && isMutatingMethod(c.Request.Method) {
			source := origin
			if source == "" {
				if ref := c.GetHeader("Referer"); ref != "" {
					if u, err := url.Parse(ref); err == nil {
						source = u.Scheme + "://" + u.Host
					}
				}
			}
			if source == "" || !isAllowedOrigin(source) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": "FORBIDDEN_ORIGIN", "message": "非法的请求来源"})
				return
			}
			// Require a non-simple custom header so browsers enforce CORS preflight.
			if c.GetHeader("X-Requested-With") == "" && c.GetHeader("X-CSRF-Token") == "" {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"code": "MISSING_CSRF_HEADER", "message": "缺少防跨站校验请求头"})
				return
			}
		}

		c.Next()
	}
}

func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
