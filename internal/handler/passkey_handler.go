package handler

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/middleware"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/service"
)

type PasskeyHandler struct {
	wa       *service.WebAuthnService
	sessions *service.SessionService
	redirect *service.RedirectValidator
}

func NewPasskeyHandler(wa *service.WebAuthnService, sessions *service.SessionService, redirect *service.RedirectValidator) *PasskeyHandler {
	return &PasskeyHandler{
		wa:       wa,
		sessions: sessions,
		redirect: redirect,
	}
}

func (h *PasskeyHandler) LoginOptions(c *gin.Context) {
	challengeID, options, err := h.wa.BeginLogin(c.Request.Context())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"challenge_id": challengeID,
		"options":      options,
	})
}

type passkeyLoginVerifyReq struct {
	ChallengeID string          `json:"challenge_id" binding:"required"`
	Credential  json.RawMessage `json:"credential" binding:"required"`
	Redirect    string          `json:"redirect"`
}

func (h *PasskeyHandler) LoginVerify(c *gin.Context) {
	var req passkeyLoginVerifyReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "Passkey 登录请求格式无效")
		return
	}
	user, err := h.wa.FinishLogin(c.Request.Context(), req.ChallengeID, req.Credential, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	if _, err := h.sessions.IssueSession(c.Request.Context(), c.Writer, c.Request, user, model.AuthMethodPasskey, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"user":     user,
		"redirect": h.redirect.SafeRedirect(req.Redirect),
	})
}

func (h *PasskeyHandler) RegisterOptions(c *gin.Context) {
	user := middleware.MustUser(c)
	challengeID, options, err := h.wa.BeginRegistration(c.Request.Context(), user)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"challenge_id": challengeID,
		"options":      options,
	})
}

type passkeyRegisterVerifyReq struct {
	ChallengeID string          `json:"challenge_id" binding:"required"`
	DeviceName  string          `json:"device_name"`
	Credential  json.RawMessage `json:"credential" binding:"required"`
}

func (h *PasskeyHandler) RegisterVerify(c *gin.Context) {
	user := middleware.MustUser(c)
	var req passkeyRegisterVerifyReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "Passkey 注册请求格式无效")
		return
	}
	cred, err := h.wa.FinishRegistration(c.Request.Context(), user, req.ChallengeID, req.DeviceName, req.Credential, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"passkey": cred})
}

func (h *PasskeyHandler) List(c *gin.Context) {
	user := middleware.MustUser(c)
	list, err := h.wa.ListPasskeys(c.Request.Context(), user.ID)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"passkeys": list})
}

type renamePasskeyReq struct {
	DeviceName string `json:"device_name" binding:"required"`
}

func (h *PasskeyHandler) Rename(c *gin.Context) {
	user := middleware.MustUser(c)
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "无效的 Passkey ID")
		return
	}
	var req renamePasskeyReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入设备名称")
		return
	}
	if err := h.wa.RenamePasskey(c.Request.Context(), id, user.ID, req.DeviceName); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"renamed": true})
}

func (h *PasskeyHandler) Delete(c *gin.Context) {
	user := middleware.MustUser(c)
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "无效的 Passkey ID")
		return
	}
	if err := h.wa.DeletePasskey(c.Request.Context(), id, user, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"deleted": true})
}
