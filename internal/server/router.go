package server

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"guard-dog-sso/internal/config"
	"guard-dog-sso/internal/handler"
	"guard-dog-sso/internal/middleware"
	"guard-dog-sso/internal/service"
)

type Dependencies struct {
	Config   *config.Config
	Sessions *service.SessionService
	Redirect *service.RedirectValidator
	AuthH    *handler.AuthHandler
	PasskeyH *handler.PasskeyHandler
	AccountH *handler.AccountHandler
	AdminH   *handler.AdminHandler
	VerifyH  *handler.VerifyHandler
}

func NewRouter(deps Dependencies) (*gin.Engine, error) {
	if deps.Config.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())
	r.Use(middleware.SecurityHeaders())
	r.Use(middleware.CORSAndCSRF(deps.Config))

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// Internal auth verification endpoint (Nginx auth_request / API gateway / internal microservices)
	internal := r.Group("/internal", middleware.InternalOnly(deps.Config.InternalAuthToken))
	{
		internal.GET("/auth/verify", deps.VerifyH.Verify)
	}

	// Public auth endpoints
	api := r.Group("/api")
	{
		auth := api.Group("/auth")
		{
			auth.GET("/check", deps.AuthH.CheckSession)
			auth.POST("/register", deps.AuthH.Register)
			auth.POST("/login/password", deps.AuthH.LoginPassword)
			auth.POST("/sms/send", deps.AuthH.SendSMS)
			auth.POST("/login/sms", deps.AuthH.LoginSMS)
			auth.POST("/email/send", deps.AuthH.SendEmail)
			auth.POST("/login/email", deps.AuthH.LoginEmail)
			auth.POST("/logout", deps.AuthH.Logout)

			auth.POST("/passkey/login/options", deps.PasskeyH.LoginOptions)
			auth.POST("/passkey/login/verify", deps.PasskeyH.LoginVerify)
		}

		api.POST("/account/password/reset", deps.AccountH.ResetPassword)

		// Authenticated user endpoints
		authed := api.Group("", middleware.RequireAuth(deps.Sessions))
		{
			authed.GET("/auth/me", deps.AuthH.Me)
			authed.GET("/auth/sessions", deps.AuthH.ListSessions)
			authed.DELETE("/auth/sessions/:sid", deps.AuthH.DeleteSession)
			authed.POST("/auth/logout-all", deps.AuthH.LogoutAll)

			authed.POST("/auth/passkey/register/options", deps.PasskeyH.RegisterOptions)
			authed.POST("/auth/passkey/register/verify", deps.PasskeyH.RegisterVerify)
			authed.GET("/auth/passkeys", deps.PasskeyH.List)
			authed.PATCH("/auth/passkeys/:id", deps.PasskeyH.Rename)
			authed.DELETE("/auth/passkeys/:id", deps.PasskeyH.Delete)

			authed.POST("/account/password/change", deps.AccountH.ChangePassword)
			authed.POST("/account/bind/phone", deps.AccountH.BindPhone)
			authed.POST("/account/bind/email", deps.AccountH.BindEmail)
			authed.GET("/account/audit-logs", deps.AccountH.ListAuditLogs)

			// Admin endpoints
			admin := authed.Group("/admin", middleware.RequireAdmin())
			{
				admin.GET("/users", deps.AdminH.ListUsers)
				admin.POST("/users", deps.AdminH.CreateUser)
				admin.PATCH("/users/:id/status", deps.AdminH.UpdateUserStatus)
				admin.GET("/audit-logs", deps.AdminH.ListAuditLogs)
			}
		}
	}

	r.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"code": "NOT_FOUND", "message": "接口不存在"})
	})

	return r, nil
}
