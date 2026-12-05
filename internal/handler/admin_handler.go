package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/crypto"
	"guard-dog-sso/internal/middleware"
	"guard-dog-sso/internal/model"
	"guard-dog-sso/internal/service"
	"guard-dog-sso/internal/store"
)

type AdminHandler struct {
	userRepo *store.UserRepo
	audits   *store.AuditRepo
	sessions *service.SessionService
}

func NewAdminHandler(userRepo *store.UserRepo, audits *store.AuditRepo, sessions *service.SessionService) *AdminHandler {
	return &AdminHandler{
		userRepo: userRepo,
		audits:   audits,
		sessions: sessions,
	}
}

func (h *AdminHandler) ListUsers(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	users, total, err := h.userRepo.List(c.Request.Context(), limit, offset)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{
		"users": users,
		"total": total,
	})
}

type adminCreateUserReq struct {
	Username string   `json:"username" binding:"required"`
	Password string   `json:"password" binding:"required"`
	Email    string   `json:"email"`
	Phone    string   `json:"phone"`
	Nickname string   `json:"nickname"`
	Roles    []string `json:"roles"`
}

func (h *AdminHandler) CreateUser(c *gin.Context) {
	var req adminCreateUserReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "请提供用户名和密码")
		return
	}
	if len(req.Password) < 8 {
		writeServiceError(c, service.ErrWeakPassword)
		return
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	username := strings.TrimSpace(req.Username)
	u := &model.User{
		Username: &username,
		Nickname: strings.TrimSpace(req.Nickname),
		Roles:    req.Roles,
		Status:   model.UserStatusActive,
	}
	if u.Nickname == "" {
		u.Nickname = username
	}
	if strings.TrimSpace(req.Email) != "" {
		email := service.NormalizeEmail(req.Email)
		u.Email = &email
		u.EmailVerified = true
	}
	if strings.TrimSpace(req.Phone) != "" {
		phone, err := service.NormalizePhone(req.Phone)
		if err != nil {
			writeServiceError(c, err)
			return
		}
		u.Phone = &phone
		u.PhoneVerified = true
	}
	if err := h.userRepo.Create(c.Request.Context(), u, hash); err != nil {
		writeServiceError(c, err)
		return
	}
	admin := middleware.MustUser(c)
	uid := admin.ID
	h.audits.Record(c.Request.Context(), &uid, "admin_create_user", "admin", c.ClientIP(), c.Request.UserAgent(), map[string]any{
		"target_user_id": u.ID,
	})
	okJSON(c, gin.H{"user": u})
}

type updateStatusReq struct {
	Status string `json:"status" binding:"required"`
}

func (h *AdminHandler) UpdateUserStatus(c *gin.Context) {
	targetID, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "无效的用户 ID")
		return
	}
	var req updateStatusReq
	if err := c.ShouldBindJSON(&req); err != nil {
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "缺少 status 字段")
		return
	}
	switch req.Status {
	case model.UserStatusActive, model.UserStatusDisabled, model.UserStatusLocked:
	default:
		errJSON(c, http.StatusBadRequest, "INVALID_PARAMS", "status 必须为 active / disabled / locked")
		return
	}

	kick := req.Status != model.UserStatusActive
	if err := h.userRepo.UpdateStatus(c.Request.Context(), targetID, req.Status, kick); err != nil {
		writeServiceError(c, err)
		return
	}
	if kick {
		_ = h.sessions.RevokeAllSessions(c.Request.Context(), targetID)
	}
	admin := middleware.MustUser(c)
	uid := admin.ID
	h.audits.Record(c.Request.Context(), &uid, "admin_update_status", "admin", c.ClientIP(), c.Request.UserAgent(), map[string]any{
		"target_user_id": targetID,
		"status":         req.Status,
	})
	okJSON(c, gin.H{"updated": true})
}

func (h *AdminHandler) ListAuditLogs(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	logs, err := h.audits.ListRecent(c.Request.Context(), limit)
	if err != nil {
		writeServiceError(c, err)
		return
	}
	okJSON(c, gin.H{"logs": logs})
}
