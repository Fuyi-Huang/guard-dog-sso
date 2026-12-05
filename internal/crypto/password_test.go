package crypto

import (
	"strings"
	"testing"
)

func TestArgon2id19MBHashAndVerify(t *testing.T) {
	hash1, err := HashPassword("StrongPass!123")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash1, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected argon2id PHC format: %s", hash1)
	}

	hash2, err := HashPassword("StrongPass!123")
	if err != nil {
		t.Fatalf("HashPassword second call failed: %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("expected different salts to produce different hashes")
	}

	ok, err := VerifyPassword("StrongPass!123", hash1)
	if err != nil || !ok {
		t.Fatalf("expected password to verify, ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("WrongPass!123", hash1)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}
}

func TestTokenAndOTPGeneration(t *testing.T) {
	tok, err := RandomToken(32)
	if err != nil || len(tok) < 40 {
		t.Fatalf("unexpected token: len=%d err=%v", len(tok), err)
	}
	otp, err := GenerateNumericOTP()
	if err != nil || len(otp) != 6 {
		t.Fatalf("unexpected otp: %q err=%v", otp, err)
	}
	for _, ch := range otp {
		if ch < '0' || ch > '9' {
			t.Fatalf("otp contains non-digit: %q", otp)
		}
	}
}
