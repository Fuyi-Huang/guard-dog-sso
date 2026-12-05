package notifier

import (
	"testing"

	"guard-dog-sso/internal/config"
)

func TestNewTencentSendersValidationAndInit(t *testing.T) {
	// Missing credentials must fail
	if _, err := NewTencentSMSSender(config.TencentSMSConfig{}); err == nil {
		t.Fatal("expected error when sms credentials are missing")
	}
	if _, err := NewTencentEmailSender(config.TencentEmailConfig{}); err == nil {
		t.Fatal("expected error when ses credentials are missing")
	}

	cfg := &config.Config{
		TencentSMS: config.TencentSMSConfig{
			SecretID:           "sid",
			SecretKey:          "skey",
			Region:             "ap-guangzhou",
			Endpoint:           "sms.tencentcloudapi.com",
			SDKAppID:           "1400000000",
			SignName:           "GuardDog",
			TemplateID:         "100001",
			SceneTemplateIDs:   map[string]string{"reset": "100002"},
			IncludeExpireParam: true,
		},
		TencentEmail: config.TencentEmailConfig{
			SecretID:         "sid",
			SecretKey:        "skey",
			Region:           "ap-hongkong",
			Endpoint:         "ses.tencentcloudapi.com",
			FromAddress:      "Guard Dog <no-reply@mail.example.com>",
			Subject:          "验证码",
			TemplateID:       20001,
			SceneTemplateIDs: map[string]uint64{"bind": 20002},
		},
	}

	smsSender, emailSender, err := NewSenders(cfg)
	if err != nil {
		t.Fatalf("NewSenders failed: %v", err)
	}

	ts := smsSender.(*TencentSMSSender)
	if got := ts.resolveTemplateID("login"); got != "100001" {
		t.Fatalf("expected default sms template 100001, got %q", got)
	}
	if got := ts.resolveTemplateID("reset"); got != "100002" {
		t.Fatalf("expected reset sms template 100002, got %q", got)
	}

	te := emailSender.(*TencentEmailSender)
	if got := te.resolveTemplateID("login"); got != 20001 {
		t.Fatalf("expected default email template 20001, got %d", got)
	}
	if got := te.resolveTemplateID("bind"); got != 20002 {
		t.Fatalf("expected bind email template 20002, got %d", got)
	}
}
