package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	ses "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/ses/v20201002"
	sms "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/sms/v20210111"

	"guard-dog-sso/internal/config"
)

type SMSSender interface {
	SendOTP(ctx context.Context, phone, code, scene string) error
}

type EmailSender interface {
	SendOTP(ctx context.Context, email, code, scene string) error
}

// --- Tencent Cloud SMS (v20210111) ---

type TencentSMSSender struct {
	client             *sms.Client
	sdkAppID           string
	signName           string
	defaultTemplateID  string
	sceneTemplateIDs   map[string]string
	includeExpireParam bool
}

func NewTencentSMSSender(cfg config.TencentSMSConfig) (*TencentSMSSender, error) {
	if cfg.SecretID == "" || cfg.SecretKey == "" {
		return nil, fmt.Errorf("tencent cloud sms requires secret_id and secret_key")
	}
	if cfg.SDKAppID == "" {
		return nil, fmt.Errorf("tencent cloud sms requires sms.sdk_app_id")
	}
	if cfg.SignName == "" {
		return nil, fmt.Errorf("tencent cloud sms requires sms.sign_name")
	}
	if cfg.TemplateID == "" && len(cfg.SceneTemplateIDs) == 0 {
		return nil, fmt.Errorf("tencent cloud sms requires sms.template_id")
	}

	cred := common.NewCredential(cfg.SecretID, cfg.SecretKey)
	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = cfg.Endpoint
	cpf.HttpProfile.ReqTimeout = 10

	client, err := sms.NewClient(cred, cfg.Region, cpf)
	if err != nil {
		return nil, fmt.Errorf("init tencent sms client: %w", err)
	}

	return &TencentSMSSender{
		client:             client,
		sdkAppID:           cfg.SDKAppID,
		signName:           cfg.SignName,
		defaultTemplateID:  cfg.TemplateID,
		sceneTemplateIDs:   cfg.SceneTemplateIDs,
		includeExpireParam: cfg.IncludeExpireParam,
	}, nil
}

func (s *TencentSMSSender) SendOTP(ctx context.Context, phone, code, scene string) error {
	templateID := s.resolveTemplateID(scene)
	if templateID == "" {
		return fmt.Errorf("tencent sms template_id not configured for scene %q", scene)
	}

	req := sms.NewSendSmsRequest()
	req.SmsSdkAppId = common.StringPtr(s.sdkAppID)
	req.SignName = common.StringPtr(s.signName)
	req.TemplateId = common.StringPtr(templateID)
	req.PhoneNumberSet = []*string{common.StringPtr(phone)}

	if s.includeExpireParam {
		req.TemplateParamSet = []*string{
			common.StringPtr(code),
			common.StringPtr("5"),
		}
	} else {
		req.TemplateParamSet = []*string{
			common.StringPtr(code),
		}
	}

	resp, err := s.client.SendSmsWithContext(ctx, req)
	if err != nil {
		return fmt.Errorf("tencent sms send failed: %w", err)
	}
	if resp == nil || resp.Response == nil || len(resp.Response.SendStatusSet) == 0 {
		return fmt.Errorf("tencent sms empty response")
	}
	status := resp.Response.SendStatusSet[0]
	if status.Code != nil && !strings.EqualFold(*status.Code, "Ok") {
		msg := ""
		if status.Message != nil {
			msg = *status.Message
		}
		return fmt.Errorf("tencent sms rejected (%s): %s", *status.Code, msg)
	}
	return nil
}

func (s *TencentSMSSender) resolveTemplateID(scene string) string {
	if s.sceneTemplateIDs != nil {
		if tid := strings.TrimSpace(s.sceneTemplateIDs[scene]); tid != "" {
			return tid
		}
	}
	return s.defaultTemplateID
}

// --- Tencent Cloud SES (v20201002) ---

type TencentEmailSender struct {
	client            *ses.Client
	fromAddress       string
	subject           string
	defaultTemplateID uint64
	sceneTemplateIDs  map[string]uint64
}

func NewTencentEmailSender(cfg config.TencentEmailConfig) (*TencentEmailSender, error) {
	if cfg.SecretID == "" || cfg.SecretKey == "" {
		return nil, fmt.Errorf("tencent cloud ses requires secret_id and secret_key")
	}
	if cfg.FromAddress == "" {
		return nil, fmt.Errorf("tencent cloud ses requires email.from_address")
	}
	if cfg.TemplateID == 0 && len(cfg.SceneTemplateIDs) == 0 {
		return nil, fmt.Errorf("tencent cloud ses requires email.template_id")
	}

	cred := common.NewCredential(cfg.SecretID, cfg.SecretKey)
	cpf := profile.NewClientProfile()
	cpf.HttpProfile.Endpoint = cfg.Endpoint
	cpf.HttpProfile.ReqTimeout = 10

	client, err := ses.NewClient(cred, cfg.Region, cpf)
	if err != nil {
		return nil, fmt.Errorf("init tencent ses client: %w", err)
	}

	return &TencentEmailSender{
		client:            client,
		fromAddress:       cfg.FromAddress,
		subject:           cfg.Subject,
		defaultTemplateID: cfg.TemplateID,
		sceneTemplateIDs:  cfg.SceneTemplateIDs,
	}, nil
}

func (e *TencentEmailSender) SendOTP(ctx context.Context, toEmail, code, scene string) error {
	templateID := e.resolveTemplateID(scene)
	if templateID == 0 {
		return fmt.Errorf("tencent ses template_id not configured for scene %q", scene)
	}

	tplDataBytes, err := json.Marshal(map[string]string{
		"code":           code,
		"scene":          scene,
		"expire_minutes": "10",
	})
	if err != nil {
		return fmt.Errorf("marshal ses template data: %w", err)
	}

	req := ses.NewSendEmailRequest()
	req.FromEmailAddress = common.StringPtr(e.fromAddress)
	req.Destination = []*string{common.StringPtr(toEmail)}
	req.Subject = common.StringPtr(e.subject)
	req.TriggerType = common.Uint64Ptr(1) // 1 = transactional / OTP
	req.Template = &ses.Template{
		TemplateID:   common.Uint64Ptr(templateID),
		TemplateData: common.StringPtr(string(tplDataBytes)),
	}

	if _, err := e.client.SendEmailWithContext(ctx, req); err != nil {
		return fmt.Errorf("tencent ses send failed: %w", err)
	}
	return nil
}

func (e *TencentEmailSender) resolveTemplateID(scene string) uint64 {
	if e.sceneTemplateIDs != nil {
		if tid := e.sceneTemplateIDs[scene]; tid != 0 {
			return tid
		}
	}
	return e.defaultTemplateID
}

func NewSenders(cfg *config.Config) (SMSSender, EmailSender, error) {
	smsSender, err := NewTencentSMSSender(cfg.TencentSMS)
	if err != nil {
		return nil, nil, err
	}
	emailSender, err := NewTencentEmailSender(cfg.TencentEmail)
	if err != nil {
		return nil, nil, err
	}
	return smsSender, emailSender, nil
}
