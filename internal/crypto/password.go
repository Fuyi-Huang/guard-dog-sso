package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// OWASP minimum Argon2id recommendation: 19 MiB memory, 2 iterations, 1 thread.
const (
	Argon2Memory      uint32 = 19 * 1024 // 19456 KiB = 19 MiB
	Argon2Iterations  uint32 = 2
	Argon2Parallelism uint8  = 1
	Argon2SaltLength  uint32 = 16
	Argon2KeyLength   uint32 = 32
)

var (
	ErrInvalidHashFormat = errors.New("invalid argon2id hash format")
	ErrUnsupportedArgon2 = errors.New("unsupported argon2 variant or version")
	// dummyHash is verified when a user does not exist to mitigate timing enumeration attacks.
	dummyHash string
)

func init() {
	h, err := HashPassword("guard-dog-sso-dummy-timing-password")
	if err == nil {
		dummyHash = h
	}
}

// HashPassword hashes a plaintext password using Argon2id (19 MiB, t=2, p=1) in PHC format.
func HashPassword(password string) (string, error) {
	salt := make([]byte, Argon2SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, Argon2Iterations, Argon2Memory, Argon2Parallelism, Argon2KeyLength)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, Argon2Memory, Argon2Iterations, Argon2Parallelism, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a plaintext password against a PHC-encoded Argon2id hash.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidHashFormat
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, ErrUnsupportedArgon2
	}

	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, ErrInvalidHashFormat
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidHashFormat
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidHashFormat
	}

	actualHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1, nil
}

// VerifyDummyPassword consumes equivalent CPU time when an account does not exist.
func VerifyDummyPassword(password string) {
	if dummyHash != "" {
		_, _ = VerifyPassword(password, dummyHash)
	}
}
