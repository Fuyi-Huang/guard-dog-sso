package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"guard-dog-sso/internal/model"
)

func newTestRedisStore(t *testing.T) (*miniredis.Miniredis, *RedisStore) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, NewRedisStoreWithClient(rdb, "test-secret", 2*time.Hour, 24*time.Hour)
}

func TestRedisSessionsLifecycle(t *testing.T) {
	ctx := context.Background()
	_, rs := newTestRedisStore(t)

	now := time.Now().UTC()
	s1 := &model.SessionData{
		SessionHash:    "hash1",
		UserID:         10001,
		Username:       "alice",
		Roles:          []string{"user"},
		SessionVersion: 1,
		AuthMethod:     model.AuthMethodPassword,
		IP:             "127.0.0.1",
		CreatedAt:      now,
		LastActiveAt:   now,
	}
	s2 := &model.SessionData{
		SessionHash:    "hash2",
		UserID:         10001,
		Username:       "alice",
		Roles:          []string{"user"},
		SessionVersion: 1,
		AuthMethod:     model.AuthMethodPasskey,
		IP:             "127.0.0.2",
		CreatedAt:      now,
		LastActiveAt:   now,
	}

	if err := rs.SaveSession(ctx, s1); err != nil {
		t.Fatalf("SaveSession s1: %v", err)
	}
	if err := rs.SaveSession(ctx, s2); err != nil {
		t.Fatalf("SaveSession s2: %v", err)
	}

	got, err := rs.GetSession(ctx, "hash1")
	if err != nil || got.UserID != 10001 {
		t.Fatalf("GetSession failed: got=%+v err=%v", got, err)
	}

	views, err := rs.ListUserSessions(ctx, 10001, "hash1")
	if err != nil || len(views) != 2 {
		t.Fatalf("expected 2 sessions, got %d err=%v", len(views), err)
	}

	if err := rs.DeleteAllUserSessions(ctx, 10001); err != nil {
		t.Fatalf("DeleteAllUserSessions: %v", err)
	}
	if _, err := rs.GetSession(ctx, "hash1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after revoke all, got %v", err)
	}
	if _, err := rs.GetSession(ctx, "hash2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for s2 after revoke all, got %v", err)
	}
}

func TestRedisOTPOneTimeAndAttempts(t *testing.T) {
	ctx := context.Background()
	_, rs := newTestRedisStore(t)

	if err := rs.CheckAndMarkOTPRateLimit(ctx, "sms", "+8613800138000", "1.2.3.4", 10, 5); err != nil {
		t.Fatalf("first rate limit check should pass: %v", err)
	}
	if err := rs.CheckAndMarkOTPRateLimit(ctx, "sms", "+8613800138000", "1.2.3.4", 10, 5); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second immediate check should be cooldown rate-limited, got %v", err)
	}

	if err := rs.SaveOTP(ctx, "sms", "login", "+8613800138000", "654321", 5*time.Minute); err != nil {
		t.Fatalf("SaveOTP: %v", err)
	}
	if err := rs.VerifyOTP(ctx, "sms", "login", "+8613800138000", "000000", 3); !errors.Is(err, ErrOTPInvalid) {
		t.Fatalf("expected ErrOTPInvalid, got %v", err)
	}
	if err := rs.VerifyOTP(ctx, "sms", "login", "+8613800138000", "654321", 3); err != nil {
		t.Fatalf("expected valid OTP to succeed, got %v", err)
	}
	// Replay must fail because OTP is consumed on first valid use.
	if err := rs.VerifyOTP(ctx, "sms", "login", "+8613800138000", "654321", 3); !errors.Is(err, ErrOTPNotFound) {
		t.Fatalf("expected ErrOTPNotFound on replay, got %v", err)
	}
}

func TestWebAuthnChallengeOneTime(t *testing.T) {
	ctx := context.Background()
	_, rs := newTestRedisStore(t)

	in := map[string]string{"challenge": "abc123"}
	if err := rs.SaveWebAuthnSession(ctx, "auth", "cid1", in, time.Minute); err != nil {
		t.Fatalf("SaveWebAuthnSession: %v", err)
	}

	var out map[string]string
	if err := rs.ConsumeWebAuthnSession(ctx, "auth", "cid1", &out); err != nil {
		t.Fatalf("ConsumeWebAuthnSession: %v", err)
	}
	if out["challenge"] != "abc123" {
		t.Fatalf("unexpected payload: %+v", out)
	}
	if err := rs.ConsumeWebAuthnSession(ctx, "auth", "cid1", &out); !errors.Is(err, ErrChallengeGone) {
		t.Fatalf("expected ErrChallengeGone on second consume, got %v", err)
	}
}
