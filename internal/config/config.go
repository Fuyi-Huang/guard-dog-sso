package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	AppEnv               string
	ListenAddr           string
	BaseURL              string
	RootDomain           string
	DefaultRedirectURL   string
	AllowedOrigins       []string
	AllowedRedirectHosts []string
	AllowHTTPRedirect    bool

	CookieName             string
	CookieDomain           string
	CookieSecure           bool
	OTPSecret              string
	SessionIdleTTL         time.Duration
	SessionAbsoluteTTL     time.Duration
	SessionRefreshInterval time.Duration

	AllowAutoRegister      bool
	BootstrapAdminUsername string
	BootstrapAdminPassword string
	BootstrapAdminEmail    string

	InternalAuthToken string

	MySQLDSN    string
	AutoMigrate bool

	RedisAddr     string
	RedisPassword string
	RedisDB       int

	WebAuthnRPID      string
	WebAuthnRPName    string
	WebAuthnRPOrigins []string

	TencentSMS   TencentSMSConfig
	TencentEmail TencentEmailConfig
}

type TencentSMSConfig struct {
	SecretID           string
	SecretKey          string
	Region             string
	Endpoint           string
	SDKAppID           string
	SignName           string
	TemplateID         string
	SceneTemplateIDs   map[string]string
	IncludeExpireParam bool
}

type TencentEmailConfig struct {
	SecretID         string
	SecretKey        string
	Region           string
	Endpoint         string
	FromAddress      string
	Subject          string
	TemplateID       uint64
	SceneTemplateIDs map[string]uint64
}

type yamlConfig struct {
	App struct {
		Env                  string   `yaml:"env"`
		ListenAddr           string   `yaml:"listen_addr"`
		BaseURL              string   `yaml:"base_url"`
		RootDomain           string   `yaml:"root_domain"`
		DefaultRedirectURL   string   `yaml:"default_redirect_url"`
		AllowedOrigins       []string `yaml:"allowed_origins"`
		AllowedRedirectHosts []string `yaml:"allowed_redirect_hosts"`
		AllowHTTPRedirect    *bool    `yaml:"allow_http_redirect"`
		InternalAuthToken    string   `yaml:"internal_auth_token"`
	} `yaml:"app"`

	Session struct {
		CookieName      string `yaml:"cookie_name"`
		CookieDomain    string `yaml:"cookie_domain"`
		CookieSecure    *bool  `yaml:"cookie_secure"`
		OTPSecret       string `yaml:"otp_secret"`
		IdleTTL         string `yaml:"idle_ttl"`
		AbsoluteTTL     string `yaml:"absolute_ttl"`
		RefreshInterval string `yaml:"refresh_interval"`
	} `yaml:"session"`

	Auth struct {
		AllowAutoRegister *bool `yaml:"allow_auto_register"`
	} `yaml:"auth"`

	BootstrapAdmin struct {
		Username string `yaml:"username"`
		Password string `yaml:"password"`
		Email    string `yaml:"email"`
	} `yaml:"bootstrap_admin"`

	MySQL struct {
		DSN         string `yaml:"dsn"`
		AutoMigrate *bool  `yaml:"auto_migrate"`
	} `yaml:"mysql"`

	Redis struct {
		Addr     string `yaml:"addr"`
		Password string `yaml:"password"`
		DB       int    `yaml:"db"`
	} `yaml:"redis"`

	WebAuthn struct {
		RPID      string   `yaml:"rp_id"`
		RPName    string   `yaml:"rp_name"`
		RPOrigins []string `yaml:"rp_origins"`
	} `yaml:"webauthn"`

	TencentCloud struct {
		SecretID  string `yaml:"secret_id"`
		SecretKey string `yaml:"secret_key"`
	} `yaml:"tencent_cloud"`

	SMS struct {
		SecretID           string            `yaml:"secret_id"`
		SecretKey          string            `yaml:"secret_key"`
		Region             string            `yaml:"region"`
		Endpoint           string            `yaml:"endpoint"`
		SDKAppID           string            `yaml:"sdk_app_id"`
		SignName           string            `yaml:"sign_name"`
		TemplateID         string            `yaml:"template_id"`
		SceneTemplateIDs   map[string]string `yaml:"scene_template_ids"`
		IncludeExpireParam *bool             `yaml:"include_expire_param"`
	} `yaml:"sms"`

	Email struct {
		SecretID         string            `yaml:"secret_id"`
		SecretKey        string            `yaml:"secret_key"`
		Region           string            `yaml:"region"`
		Endpoint         string            `yaml:"endpoint"`
		FromAddress      string            `yaml:"from_address"`
		Subject          string            `yaml:"subject"`
		TemplateID       uint64            `yaml:"template_id"`
		SceneTemplateIDs map[string]uint64 `yaml:"scene_template_ids"`
	} `yaml:"email"`
}

// Load reads and validates configuration from a YAML file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes YAML bytes into a validated Config with sensible defaults.
func Parse(data []byte) (*Config, error) {
	var yc yamlConfig
	if err := yaml.Unmarshal(data, &yc); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}

	appEnv := defaultString(yc.App.Env, "development")
	isProd := appEnv == "production"

	idleTTL, err := parseDurationOrDefault(yc.Session.IdleTTL, 7*24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("invalid session.idle_ttl: %w", err)
	}
	absTTL, err := parseDurationOrDefault(yc.Session.AbsoluteTTL, 30*24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("invalid session.absolute_ttl: %w", err)
	}
	refreshInterval, err := parseDurationOrDefault(yc.Session.RefreshInterval, 15*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("invalid session.refresh_interval: %w", err)
	}

	globalSecretID := strings.TrimSpace(yc.TencentCloud.SecretID)
	globalSecretKey := strings.TrimSpace(yc.TencentCloud.SecretKey)

	cfg := &Config{
		AppEnv:               appEnv,
		ListenAddr:           defaultString(yc.App.ListenAddr, ":8080"),
		BaseURL:              strings.TrimRight(defaultString(yc.App.BaseURL, "http://localhost:8080"), "/"),
		RootDomain:           strings.TrimPrefix(strings.ToLower(defaultString(yc.App.RootDomain, "localhost")), "."),
		DefaultRedirectURL:   defaultString(yc.App.DefaultRedirectURL, "/security"),
		AllowedOrigins:       cleanStringSlice(yc.App.AllowedOrigins, false),
		AllowedRedirectHosts: cleanStringSlice(yc.App.AllowedRedirectHosts, true),
		AllowHTTPRedirect:    defaultBool(yc.App.AllowHTTPRedirect, !isProd),
		InternalAuthToken:    strings.TrimSpace(yc.App.InternalAuthToken),

		CookieName:             defaultString(yc.Session.CookieName, "gd_sid"),
		CookieDomain:           strings.TrimSpace(yc.Session.CookieDomain),
		CookieSecure:           defaultBool(yc.Session.CookieSecure, isProd),
		OTPSecret:              defaultString(yc.Session.OTPSecret, "dev-insecure-otp-secret-change-in-production"),
		SessionIdleTTL:         idleTTL,
		SessionAbsoluteTTL:     absTTL,
		SessionRefreshInterval: refreshInterval,

		AllowAutoRegister:      defaultBool(yc.Auth.AllowAutoRegister, true),
		BootstrapAdminUsername: strings.TrimSpace(yc.BootstrapAdmin.Username),
		BootstrapAdminPassword: strings.TrimSpace(yc.BootstrapAdmin.Password),
		BootstrapAdminEmail:    strings.TrimSpace(yc.BootstrapAdmin.Email),

		MySQLDSN:    defaultString(yc.MySQL.DSN, "root:root@tcp(127.0.0.1:3306)/guard_dog_sso?charset=utf8mb4&parseTime=true&loc=UTC&multiStatements=true"),
		AutoMigrate: defaultBool(yc.MySQL.AutoMigrate, true),

		RedisAddr:     defaultString(yc.Redis.Addr, "127.0.0.1:6379"),
		RedisPassword: yc.Redis.Password,
		RedisDB:       yc.Redis.DB,

		WebAuthnRPID:      strings.TrimSpace(yc.WebAuthn.RPID),
		WebAuthnRPName:    defaultString(yc.WebAuthn.RPName, "Guard Dog SSO"),
		WebAuthnRPOrigins: cleanStringSlice(yc.WebAuthn.RPOrigins, false),

		TencentSMS: TencentSMSConfig{
			SecretID:           defaultString(yc.SMS.SecretID, globalSecretID),
			SecretKey:          defaultString(yc.SMS.SecretKey, globalSecretKey),
			Region:             defaultString(yc.SMS.Region, "ap-guangzhou"),
			Endpoint:           defaultString(yc.SMS.Endpoint, "sms.tencentcloudapi.com"),
			SDKAppID:           strings.TrimSpace(yc.SMS.SDKAppID),
			SignName:           strings.TrimSpace(yc.SMS.SignName),
			TemplateID:         strings.TrimSpace(yc.SMS.TemplateID),
			SceneTemplateIDs:   yc.SMS.SceneTemplateIDs,
			IncludeExpireParam: defaultBool(yc.SMS.IncludeExpireParam, true),
		},

		TencentEmail: TencentEmailConfig{
			SecretID:         defaultString(yc.Email.SecretID, globalSecretID),
			SecretKey:        defaultString(yc.Email.SecretKey, globalSecretKey),
			Region:           defaultString(yc.Email.Region, "ap-hongkong"),
			Endpoint:         defaultString(yc.Email.Endpoint, "ses.tencentcloudapi.com"),
			FromAddress:      strings.TrimSpace(yc.Email.FromAddress),
			Subject:          defaultString(yc.Email.Subject, "Guard Dog SSO 验证码"),
			TemplateID:       yc.Email.TemplateID,
			SceneTemplateIDs: yc.Email.SceneTemplateIDs,
		},
	}

	if cfg.WebAuthnRPID == "" {
		cfg.WebAuthnRPID = cfg.RootDomain
	}
	if len(cfg.WebAuthnRPOrigins) == 0 {
		cfg.WebAuthnRPOrigins = []string{cfg.BaseURL}
	}
	if isProd && cfg.OTPSecret == "dev-insecure-otp-secret-change-in-production" {
		return nil, fmt.Errorf("session.otp_secret must be configured in production")
	}
	return cfg, nil
}

func defaultString(val, fallback string) string {
	if s := strings.TrimSpace(val); s != "" {
		return s
	}
	return fallback
}

func defaultBool(val *bool, fallback bool) bool {
	if val != nil {
		return *val
	}
	return fallback
}

func parseDurationOrDefault(raw string, fallback time.Duration) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback, nil
	}
	return time.ParseDuration(s)
}

func cleanStringSlice(in []string, lower bool) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if lower {
			item = strings.ToLower(item)
		}
		out = append(out, item)
	}
	return out
}
