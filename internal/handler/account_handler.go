package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/middleware"
	"guard-dog-sso/internal/service"
	"guard-dog-sso/internal/store"
)

type AccountHandler struct {
	auth     *service.AuthService
	sessions *service.SessionService
	audits   *store.AuditRepo
}

func NewAccountHandler(auth *service.AuthService, sessions *service.SessionService, audits *store.AuditRepo) *AccountHandler {
	return &AccountHandler{
		auth:     auth,
		sessions: sessions,
		audits:   audits,
	}
}

type changePasswordReq struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password" binding:"required"`
	KickAll     *bool  `json:"kick_all"`
}

func (h *AccountHandler) ChangePassword(c *gin.Context) {
	user := middleware.MustUser(c)
	var req changePasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入新密码")
		return
	}
	kickAll := true
	if req.KickAll != nil {
		kickAll = *req.KickAll
	}
	if err := h.auth.ChangePassword(c.Request.Context(), user.ID, req.OldPassword, req.NewPassword, kickAll, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	if kickAll {
		h.sessions.ClearSessionCookie(c.Writer)
	}
	okJSON(c, gin.H{"changed": true, "relogin_required": kickAll})
}

type resetPasswordReq struct {
	Channel     string `json:"channel" binding:"required"` // sms | email
	Target      string `json:"target" binding:"required"`
	Code        string `json:"code" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
}

func (h *AccountHandler) ResetPassword(c *gin.Context) {
	var req resetPasswordReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "参数不完整")
		return
	}
	if err := h.auth.ResetPassword(c.Request.Context(), req.Channel, req.Target, req.Code, req.NewPassword, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"reset": true})
}

type bindPhoneReq struct {
	Phone string `json:"phone" binding:"required"`
	Code  string `json:"code" binding:"required"`
}

func (h *AccountHandler) BindPhone(c *gin.Context) {
	user := middleware.MustUser(c)
	var req bindPhoneReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入手机号和验证码")
		return
	}
	if err := h.auth.BindPhone(c.Request.Context(), user.ID, req.Phone, req.Code, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"bound": true})
}

type bindEmailReq struct {
	Email string `json:"email" binding:"required"`
	Code  string `json:"code" binding:"required"`
}

func (h *AccountHandler) BindEmail(c *gin.Context) {
	user := middleware.MustUser(c)
	var req bindEmailReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入邮箱和验证码")
		return
	}
	if err := h.auth.BindEmail(c.Request.Context(), user.ID, req.Email, req.Code, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"bound": true})
}

func (h *AccountHandler) ListAuditLogs(c *gin.Context) {
	user := middleware.MustUser(c)
	logs, err := h.audits.ListByUser(c.Request.Context(), user.ID, 30)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"logs": logs})
}
