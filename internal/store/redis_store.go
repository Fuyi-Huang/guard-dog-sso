package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"guard-dog-sso/internal/crypto"
	"guard-dog-sso/internal/model"
)

var (
	ErrOTPNotFound    = errors.New("otp not found or expired")
	ErrOTPInvalid     = errors.New("invalid otp")
	ErrOTPTooMany     = errors.New("otp max attempts exceeded")
	ErrRateLimited    = errors.New("rate limited")
	ErrAccountLocked  = errors.New("account temporarily locked")
	ErrChallengeGone  = errors.New("webauthn challenge expired or consumed")
)

type RedisStore struct {
	rdb                *redis.Client
	otpSecret          string
	sessionIdleTTL     time.Duration
	sessionAbsoluteTTL time.Duration
}

func NewRedisStore(ctx context.Context, addr, password string, db int, otpSecret string, idleTTL, absoluteTTL time.Duration) (*RedisStore, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		DB:       db,
	})
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return NewRedisStoreWithClient(rdb, otpSecret, idleTTL, absoluteTTL), nil
}

func NewRedisStoreWithClient(rdb *redis.Client, otpSecret string, idleTTL, absoluteTTL time.Duration) *RedisStore {
	return &RedisStore{
		rdb:                rdb,
		otpSecret:          otpSecret,
		sessionIdleTTL:     idleTTL,
		sessionAbsoluteTTL: absoluteTTL,
	}
}

func (s *RedisStore) Close() error {
	return s.rdb.Close()
}

// --- Session management ---

func sessionKey(hash string) string {
	return "sso:sess:" + hash
}

func userSessionsKey(userID uint64) string {
	return fmt.Sprintf("sso:user_sess:%d", userID)
}

func (s *RedisStore) SaveSession(ctx context.Context, sess *model.SessionData) error {
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	ttl := s.remainingTTL(sess.CreatedAt)
	if ttl <= 0 {
		return errors.New("session absolute ttl already exceeded")
	}

	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, sessionKey(sess.SessionHash), raw, ttl)
	pipe.SAdd(ctx, userSessionsKey(sess.UserID), sess.SessionHash)
	pipe.Expire(ctx, userSessionsKey(sess.UserID), s.sessionAbsoluteTTL)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) GetSession(ctx context.Context, sessionHash string) (*model.SessionData, error) {
	raw, err := s.rdb.Get(ctx, sessionKey(sessionHash)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var sess model.SessionData
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, err
	}
	if time.Since(sess.CreatedAt) > s.sessionAbsoluteTTL {
		_ = s.DeleteSession(ctx, sess.UserID, sessionHash)
		return nil, ErrNotFound
	}
	return &sess, nil
}

func (s *RedisStore) TouchSession(ctx context.Context, sess *model.SessionData) error {
	sess.LastActiveAt = time.Now().UTC()
	return s.SaveSession(ctx, sess)
}

func (s *RedisStore) DeleteSession(ctx context.Context, userID uint64, sessionHash string) error {
	pipe := s.rdb.Pipeline()
	pipe.Del(ctx, sessionKey(sessionHash))
	if userID > 0 {
		pipe.SRem(ctx, userSessionsKey(userID), sessionHash)
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisStore) DeleteAllUserSessions(ctx context.Context, userID uint64) error {
	uKey := userSessionsKey(userID)
	members, err := s.rdb.SMembers(ctx, uKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	pipe := s.rdb.Pipeline()
	for _, h := range members {
		pipe.Del(ctx, sessionKey(h))
	}
	pipe.Del(ctx, uKey)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) ListUserSessions(ctx context.Context, userID uint64, currentHash string) ([]model.SessionView, error) {
	uKey := userSessionsKey(userID)
	members, err := s.rdb.SMembers(ctx, uKey).Result()
	if errors.Is(err, redis.Nil) {
		return []model.SessionView{}, nil
	}
	if err != nil {
		return nil, err
	}
	views := make([]model.SessionView, 0, len(members))
	var stale []any
	for _, h := range members {
		sess, err := s.GetSession(ctx, h)
		if err != nil {
			stale = append(stale, h)
			continue
		}
		views = append(views, model.SessionView{
			SessionHash:  sess.SessionHash,
			AuthMethod:   sess.AuthMethod,
			IP:           sess.IP,
			UserAgent:    sess.UserAgent,
			CreatedAt:    sess.CreatedAt,
			LastActiveAt: sess.LastActiveAt,
			Current:      sess.SessionHash == currentHash,
		})
	}
	if len(stale) > 0 {
		_ = s.rdb.SRem(ctx, uKey, stale...).Err()
	}
	return views, nil
}

func (s *RedisStore) remainingTTL(createdAt time.Time) time.Duration {
	absLeft := time.Until(createdAt.Add(s.sessionAbsoluteTTL))
	if absLeft <= 0 {
		return 0
	}
	if absLeft < s.sessionIdleTTL {
		return absLeft
	}
	return s.sessionIdleTTL
}

// --- OTP management (SMS / Email) ---

func otpKey(channel, scene, target string) string {
	return fmt.Sprintf("sso:otp:%s:%s:%s", channel, scene, target)
}

func otpCooldownKey(channel, target string) string {
	return fmt.Sprintf("sso:otp_cd:%s:%s", channel, target)
}

func otpDailyTargetKey(channel, target string) string {
	return fmt.Sprintf("sso:otp_day:%s:%s:%s", channel, time.Now().UTC().Format("20060102"), target)
}

func otpIPMinuteKey(channel, ip string) string {
	return fmt.Sprintf("sso:otp_ip_m:%s:%s", channel, ip)
}

func (s *RedisStore) CheckAndMarkOTPRateLimit(ctx context.Context, channel, target, ip string, dailyLimit, ipPerMinLimit int) error {
	cdKey := otpCooldownKey(channel, target)
	ok, err := s.rdb.SetNX(ctx, cdKey, "1", 60*time.Second).Result()
	if err != nil {
		return err
	}
	if !ok {
		return ErrRateLimited
	}

	dayKey := otpDailyTargetKey(channel, target)
	dayCount, err := s.rdb.Incr(ctx, dayKey).Result()
	if err != nil {
		return err
	}
	if dayCount == 1 {
		_ = s.rdb.Expire(ctx, dayKey, 24*time.Hour).Err()
	}
	if dayCount > int64(dailyLimit) {
		return ErrRateLimited
	}

	if ip != "" && ipPerMinLimit > 0 {
		ipKey := otpIPMinuteKey(channel, ip)
		ipCount, err := s.rdb.Incr(ctx, ipKey).Result()
		if err != nil {
			return err
		}
		if ipCount == 1 {
			_ = s.rdb.Expire(ctx, ipKey, time.Minute).Err()
		}
		if ipCount > int64(ipPerMinLimit) {
			return ErrRateLimited
		}
	}
	return nil
}

func (s *RedisStore) SaveOTP(ctx context.Context, channel, scene, target, code string, ttl time.Duration) error {
	key := otpKey(channel, scene, target)
	codeMAC := crypto.HMACSHA256Hex(s.otpSecret, fmt.Sprintf("%s:%s:%s:%s", channel, scene, target, code))
	pipe := s.rdb.Pipeline()
	pipe.HSet(ctx, key, "hash", codeMAC, "attempts", 0)
	pipe.Expire(ctx, key, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisStore) VerifyOTP(ctx context.Context, channel, scene, target, code string, maxAttempts int) error {
	key := otpKey(channel, scene, target)
	vals, err := s.rdb.HGetAll(ctx, key).Result()
	if err != nil {
		return err
	}
	expectedHash, exists := vals["hash"]
	if !exists || expectedHash == "" {
		return ErrOTPNotFound
	}
	attempts, _ := strconv.Atoi(vals["attempts"])
	if attempts >= maxAttempts {
		_ = s.rdb.Del(ctx, key).Err()
		return ErrOTPTooMany
	}

	actualHash := crypto.HMACSHA256Hex(s.otpSecret, fmt.Sprintf("%s:%s:%s:%s", channel, scene, target, code))
	if !crypto.EqualMAC(expectedHash, actualHash) {
		newAttempts, _ := s.rdb.HIncrBy(ctx, key, "attempts", 1).Result()
		if int(newAttempts) >= maxAttempts {
			_ = s.rdb.Del(ctx, key).Err()
			return ErrOTPTooMany
		}
		return ErrOTPInvalid
	}

	// Consume atomically so the OTP cannot be replayed.
	deleted, err := s.rdb.Del(ctx, key).Result()
	if err != nil {
		return err
	}
	if deleted == 0 {
		return ErrOTPNotFound
	}
	return nil
}

// --- Password login failure / brute-force protection ---

func loginFailKey(account string) string {
	return "sso:rl:login_fail:" + crypto.SHA256Hex(account)
}

func (s *RedisStore) CheckLoginLock(ctx context.Context, account string, maxFailures int) error {
	val, err := s.rdb.Get(ctx, loginFailKey(account)).Int()
	if errors.Is(err, redis.Nil) {
		return nil
	}
	if err != nil {
		return err
	}
	if val >= maxFailures {
		return ErrAccountLocked
	}
	return nil
}

func (s *RedisStore) RecordLoginFailure(ctx context.Context, account string, lockTTL time.Duration) (int64, error) {
	key := loginFailKey(account)
	n, err := s.rdb.Incr(ctx, key).Result()
	if err != nil {
		return 0, err
	}
	_ = s.rdb.Expire(ctx, key, lockTTL).Err()
	return n, nil
}

func (s *RedisStore) ClearLoginFailures(ctx context.Context, account string) {
	_ = s.rdb.Del(ctx, loginFailKey(account)).Err()
}

// --- WebAuthn challenge (one-time atomic consumption via GETDEL) ---

func (s *RedisStore) SaveWebAuthnSession(ctx context.Context, prefix, challengeID string, payload any, ttl time.Duration) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, fmt.Sprintf("sso:webauthn:%s:%s", prefix, challengeID), raw, ttl).Err()
}

func (s *RedisStore) ConsumeWebAuthnSession(ctx context.Context, prefix, challengeID string, dest any) error {
	key := fmt.Sprintf("sso:webauthn:%s:%s", prefix, challengeID)
	raw, err := s.rdb.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return ErrChallengeGone
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dest)
}
