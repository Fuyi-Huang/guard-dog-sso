package model

import (
	"encoding/binary"
	"encoding/json"
	"time"
)

const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
	UserStatusLocked   = "locked"
)

const (
	AuthMethodPassword = "password"
	AuthMethodSMS      = "sms"
	AuthMethodEmail    = "email"
	AuthMethodPasskey  = "passkey"
)

type User struct {
	ID             uint64    `json:"id"`
	Username       *string   `json:"username,omitempty"`
	Email          *string   `json:"email,omitempty"`
	EmailVerified  bool      `json:"email_verified"`
	Phone          *string   `json:"phone,omitempty"`
	PhoneVerified  bool      `json:"phone_verified"`
	Nickname       string    `json:"nickname"`
	AvatarURL      string    `json:"avatar_url"`
	Roles          []string  `json:"roles"`
	Status         string    `json:"status"`
	SessionVersion uint32    `json:"session_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (u *User) HasRole(role string) bool {
	for _, r := range u.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// WebAuthnUserHandle encodes uint64 user ID into a stable 8-byte big-endian handle.
func WebAuthnUserHandle(userID uint64) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, userID)
	return buf
}

// ParseWebAuthnUserHandle decodes the 8-byte big-endian user handle back to uint64.
func ParseWebAuthnUserHandle(handle []byte) (uint64, bool) {
	if len(handle) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(handle), true
}

func (u *User) DisplayName() string {
	if u.Nickname != "" {
		return u.Nickname
	}
	if u.Username != nil && *u.Username != "" {
		return *u.Username
	}
	if u.Email != nil && *u.Email != "" {
		return *u.Email
	}
	if u.Phone != nil && *u.Phone != "" {
		return *u.Phone
	}
	return "User"
}

type UserPassword struct {
	UserID       uint64    `json:"user_id"`
	PasswordHash string    `json:"-"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type WebAuthnCredential struct {
	ID              uint64     `json:"id"`
	UserID          uint64     `json:"user_id"`
	CredentialID    []byte     `json:"-"`
	PublicKey       []byte     `json:"-"`
	AttestationType string     `json:"attestation_type"`
	AAGUID          *string    `json:"aaguid,omitempty"`
	SignCount       uint64     `json:"sign_count"`
	Transports      []string   `json:"transports"`
	BackupEligible  bool       `json:"backup_eligible"`
	BackupState     bool       `json:"backup_state"`
	DeviceName      string     `json:"device_name"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}

type LoginAuditLog struct {
	ID         uint64          `json:"id"`
	UserID     *uint64         `json:"user_id,omitempty"`
	EventType  string          `json:"event_type"`
	AuthMethod string          `json:"auth_method"`
	IP         string          `json:"ip"`
	UserAgent  string          `json:"user_agent"`
	Detail     json.RawMessage `json:"detail"`
	CreatedAt  time.Time       `json:"created_at"`
}

type SessionData struct {
	SessionHash    string    `json:"session_hash"`
	UserID         uint64    `json:"user_id"`
	Username       string    `json:"username"`
	Roles          []string  `json:"roles"`
	SessionVersion uint32    `json:"session_version"`
	AuthMethod     string    `json:"auth_method"`
	IP             string    `json:"ip"`
	UserAgent      string    `json:"user_agent"`
	CreatedAt      time.Time `json:"created_at"`
	LastActiveAt   time.Time `json:"last_active_at"`
}

type SessionView struct {
	SessionHash  string    `json:"session_id"`
	AuthMethod   string    `json:"auth_method"`
	IP           string    `json:"ip"`
	UserAgent    string    `json:"user_agent"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	Current      bool      `json:"current"`
}
