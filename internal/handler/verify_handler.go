package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/service"
)

type VerifyHandler struct {
	sessions *service.SessionService
}

func NewVerifyHandler(sessions *service.SessionService) *VerifyHandler {
	return &VerifyHandler{sessions: sessions}
}

// Verify serves GET /internal/auth/verify for Nginx auth_request / API gateways / internal services.
func (h *VerifyHandler) Verify(c *gin.Context) {
	sess, user, err := h.sessions.ValidateRequest(c.Request.Context(), c.Request)
	if err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}

	username := ""
	if user.Username != nil {
		username = *user.Username
	}
	userIDStr := strconv.FormatUint(user.ID, 10)
	rolesStr := strings.Join(user.Roles, ",")

	c.Header("X-User-Id", userIDStr)
	c.Header("X-Username", username)
	c.Header("X-User-Roles", rolesStr)
	c.Header("X-Session-Id", sess.SessionHash)
	c.Header("X-Auth-Method", sess.AuthMethod)

	c.JSON(http.StatusOK, gin.H{
		"user_id":     user.ID,
		"username":    username,
		"nickname":    user.Nickname,
		"roles":       user.Roles,
		"session_id":  sess.SessionHash,
		"auth_method": sess.AuthMethod,
	})
}
