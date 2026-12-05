package middleware

import (
	"crypto/subtle"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"
)

// InternalOnly restricts /internal/* endpoints either by a shared X-Internal-Token
// (when configured) or by private/loopback source IP addresses.
func InternalOnly(sharedToken string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if sharedToken != "" {
			got := c.GetHeader("X-Internal-Token")
			if subtle.ConstantTimeCompare([]byte(got), []byte(sharedToken)) != 1 {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			c.Next()
			return
		}

		host, _, err := net.SplitHostPort(c.Request.RemoteAddr)
		if err != nil {
			host = c.Request.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Next()
	}
}
