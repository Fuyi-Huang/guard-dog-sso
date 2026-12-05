package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/service"
	"guard-dog-sso/internal/store"
)

func okJSON(c *gin.Context, data any) {
	c.JSON(http.StatusOK, gin.H{
		"code": "OK",
		"data": data,
	})
}

func errJSON(c *gin.Context, status int, code, msg string) {
	c.JSON(status, gin.H{
		"code":    code,
		"message": msg,
	})
}

func writeServiceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrInvalidCredentials):
		errJSON(c, http.StatusUnauthorized, "INVALID_CREDENTIALS", err.Error())
	case errors.Is(err, service.ErrAccountDisabled):
		errJSON(c, http.StatusForbidden, "ACCOUNT_DISABLED", err.Error())
	case errors.Is(err, service.ErrAccountNotAllowed):
		errJSON(c, http.StatusForbidden, "ACCOUNT_NOT_ALLOWED", err.Error())
	case errors.Is(err, store.ErrAccountLocked):
		errJSON(c, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "密码错误次数过多，账号已临时锁定 15 分钟")
	case errors.Is(err, store.ErrRateLimited):
		errJSON(c, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后再试")
	case errors.Is(err, store.ErrOTPNotFound):
		errJSON(c, http.StatusBadRequest, "OTP_EXPIRED", "验证码不存在或已过期，请重新获取")
	case errors.Is(err, store.ErrOTPInvalid):
		errJSON(c, http.StatusBadRequest, "OTP_INVALID", "验证码错误")
	case errors.Is(err, store.ErrOTPTooMany):
		errJSON(c, http.StatusTooManyRequests, "OTP_TOO_MANY_ATTEMPTS", "验证码错误次数过多，请重新获取")
	case errors.Is(err, service.ErrInvalidPhone),
		errors.Is(err, service.ErrInvalidEmail),
		errors.Is(err, service.ErrInvalidUsername),
		errors.Is(err, service.ErrWeakPassword),
		errors.Is(err, service.ErrOldPasswordMismatch),
		errors.Is(err, service.ErrCannotDeleteLast),
		errors.Is(err, service.ErrWebAuthnChallenge):
		errJSON(c, http.StatusBadRequest, "BAD_REQUEST", err.Error())
	case errors.Is(err, service.ErrEmailNotVerified),
		errors.Is(err, service.ErrPhoneNotVerified),
		errors.Is(err, service.ErrPasskeyCloned):
		errJSON(c, http.StatusForbidden, "FORBIDDEN", err.Error())
	case errors.Is(err, service.ErrConflictIdentifier), errors.Is(err, store.ErrConflict):
		errJSON(c, http.StatusConflict, "CONFLICT", err.Error())
	case errors.Is(err, service.ErrPasskeyNotFound), errors.Is(err, store.ErrNotFound):
		errJSON(c, http.StatusNotFound, "NOT_FOUND", err.Error())
	default:
		errJSON(c, http.StatusInternalServerError, "INTERNAL_ERROR", "服务内部错误")
	}
}
