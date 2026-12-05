package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/middleware"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/service"
	"guard-dog-sso/internal/store"
)

type AuthHandler struct {
	auth     *service.AuthService
	sessions *service.SessionService
	redirect *service.RedirectValidator
	userRepo *store.UserRepo
	credRepo *store.WebAuthnRepo
}

func NewAuthHandler(
	auth *service.AuthService,
	sessions *service.SessionService,
	redirect *service.RedirectValidator,
	userRepo *store.UserRepo,
	credRepo *store.WebAuthnRepo,
) *AuthHandler {
	return &AuthHandler{
		auth:     auth,
		sessions: sessions,
		redirect: redirect,
		userRepo: userRepo,
		credRepo: credRepo,
	}
}

type registerReq struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
	Nickname string `json:"nickname"`
	Redirect string `json:"redirect"`
}

func (h *AuthHandler) Register(c *gin.Context) {
	var req registerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "参数不完整")
		return
	}
	user, err := h.auth.RegisterWithPassword(c.Request.Context(), req.Username, req.Password, req.Nickname, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	if _, err := h.sessions.IssueSession(c.Request.Context(), c.Writer, c.Request, user, model.AuthMethodPassword, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"user":     user,
		"redirect": h.redirect.SafeRedirect(req.Redirect),
	})
}

type passwordLoginReq struct {
	Identifier string `json:"identifier" binding:"required"`
	Password   string `json:"password" binding:"required"`
	Redirect   string `json:"redirect"`
}

func (h *AuthHandler) LoginPassword(c *gin.Context) {
	var req passwordLoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入账号和密码")
		return
	}
	user, err := h.auth.LoginWithPassword(c.Request.Context(), req.Identifier, req.Password, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	if _, err := h.sessions.IssueSession(c.Request.Context(), c.Writer, c.Request, user, model.AuthMethodPassword, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"user":     user,
		"redirect": h.redirect.SafeRedirect(req.Redirect),
	})
}

type sendSMSReq struct {
	Phone string `json:"phone" binding:"required"`
	Scene string `json:"scene"`
}

func (h *AuthHandler) SendSMS(c *gin.Context) {
	var req sendSMSReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入手机号")
		return
	}
	if err := h.auth.SendSMSOTP(c.Request.Context(), req.Phone, req.Scene, c.ClientIP()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"sent": true, "cooldown_seconds": 60})
}

type smsLoginReq struct {
	Phone    string `json:"phone" binding:"required"`
	Code     string `json:"code" binding:"required"`
	Redirect string `json:"redirect"`
}

func (h *AuthHandler) LoginSMS(c *gin.Context) {
	var req smsLoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入手机号和验证码")
		return
	}
	user, err := h.auth.LoginWithSMS(c.Request.Context(), req.Phone, req.Code, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	if _, err := h.sessions.IssueSession(c.Request.Context(), c.Writer, c.Request, user, model.AuthMethodSMS, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"user":     user,
		"redirect": h.redirect.SafeRedirect(req.Redirect),
	})
}

type sendEmailReq struct {
	Email string `json:"email" binding:"required"`
	Scene string `json:"scene"`
}

func (h *AuthHandler) SendEmail(c *gin.Context) {
	var req sendEmailReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入邮箱")
		return
	}
	if err := h.auth.SendEmailOTP(c.Request.Context(), req.Email, req.Scene, c.ClientIP()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"sent": true, "cooldown_seconds": 60})
}

type emailLoginReq struct {
	Email    string `json:"email" binding:"required"`
	Code     string `json:"code" binding:"required"`
	Redirect string `json:"redirect"`
}

func (h *AuthHandler) LoginEmail(c *gin.Context) {
	var req emailLoginReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请输入邮箱和验证码")
		return
	}
	user, err := h.auth.LoginWithEmail(c.Request.Context(), req.Email, req.Code, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		writeServiceError(c, err)
		return
	}
	if _, err := h.sessions.IssueSession(c.Request.Context(), c.Writer, c.Request, user, model.AuthMethodEmail, c.ClientIP(), c.Request.UserAgent()); err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"user":     user,
		"redirect": h.redirect.SafeRedirect(req.Redirect),
	})
}

func (h *AuthHandler) CheckSession(c *gin.Context) {
	if _, _, err := h.sessions.ValidateRequest(c.Request.Context(), c.Request); err != nil {
		okJSON(c, gin.H{"authenticated": false})
		return
	}
	okJSON(c, gin.H{
		"authenticated": true,
		"redirect":      h.redirect.SafeRedirect(c.Query("redirect")),
	})
}

func (h *AuthHandler) Me(c *gin.Context) {
	user := middleware.MustUser(c)
	sess := middleware.MustSession(c)
	hasPwd, _ := h.userRepo.HasPassword(c.Request.Context(), user.ID)
	passkeyCount, _ := h.credRepo.CountByUserID(c.Request.Context(), user.ID)

	okJSON(c, gin.H{
		"user":          user,
		"has_password":  hasPwd,
		"passkey_count": passkeyCount,
		"session": gin.H{
			"session_id":     sess.SessionHash,
			"auth_method":    sess.AuthMethod,
			"created_at":     sess.CreatedAt,
			"last_active_at": sess.LastActiveAt,
		},
	})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	_ = h.sessions.LogoutCurrent(c.Request.Context(), c.Writer, c.Request, c.ClientIP(), c.Request.UserAgent())
	okJSON(c, gin.H{"logged_out": true})
}

func (h *AuthHandler) ListSessions(c *gin.Context) {
	user := middleware.MustUser(c)
	sess := middleware.MustSession(c)
	list, err := h.sessions.ListSessions(c.Request.Context(), user.ID, sess.SessionHash)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"sessions": list})
}

func (h *AuthHandler) DeleteSession(c *gin.Context) {
	user := middleware.MustUser(c)
	sess := middleware.MustSession(c)
	targetSID := c.Param("sid")
	if targetSID == "" {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "缺少会话 ID")
		return
	}
	if err := h.sessions.RevokeSession(c.Request.Context(), user.ID, targetSID); err != nil {
		writeServiceError(c, err)
		return
	}
	if targetSID == sess.SessionHash {
		h.sessions.ClearSessionCookie(c.Writer)
	}
	okJSON(c, gin.H{"revoked": true})
}

func (h *AuthHandler) LogoutAll(c *gin.Context) {
	user := middleware.MustUser(c)
	if err := h.sessions.RevokeAllSessions(c.Request.Context(), user.ID); err != nil {
		writeServiceError(c, err)
		return
	}
	h.sessions.ClearSessionCookie(c.Writer)
	okJSON(c, gin.H{"revoked_all": true})
}
