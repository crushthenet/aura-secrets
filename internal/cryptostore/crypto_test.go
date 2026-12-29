package cryptostore

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestEnvelopeSealOpenAndAADTamper(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	defer ZeroBytes(dek)

	aad := RecordAAD(CipherVersion, "rec_1", "prj_1", "env_prod", "DATABASE_URL")
	plain := []byte("postgres://user:pass@host:5432/db")

	ct, nonce, err := Seal(dek, plain, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(dek, ct, nonce, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open mismatch: got=%q err=%v", got, err)
	}

	// Tampered AAD (transplanted to another project/key) must fail authentication
	wrongAAD := RecordAAD(CipherVersion, "rec_1", "prj_2", "env_prod", "DATABASE_URL")
	if _, err := Open(dek, ct, nonce, wrongAAD); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong AAD, got %v", err)
	}

	// Tampered ciphertext must fail authentication
	badCT := append([]byte(nil), ct...)
	badCT[0] ^= 0xff
	if _, err := Open(dek, badCT, nonce, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}
}

func TestArgon2idBoundsAndRecoveryKey(t *testing.T) {
	// Reject excessive memory DoS parameters
	bad := KDFParams{Time: 3, Memory: MaxArgonMemory + 1024, Threads: 4}
	if err := bad.Validate(); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for huge memory, got %v", err)
	}

	// Password KEK round-trip (fast params for unit test)
	salt, _ := RandomBytes(SaltBytes)
	params := KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}
	kek, err := DerivePasswordKEK("correct-horse-battery", salt, params)
	if err != nil || len(kek) != DEKBytes {
		t.Fatalf("DerivePasswordKEK: err=%v len=%d", err, len(kek))
	}
	if _, err := DerivePasswordKEK("", salt, params); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected empty password rejected, got %v", err)
	}

	// Recovery key format & parse
	recStr, raw, err := GenerateRecoveryKey()
	if err != nil || !strings.HasPrefix(recStr, RecoveryKeyPrefix) {
		t.Fatalf("GenerateRecoveryKey: %q err=%v", recStr, err)
	}
	parsed, err := ParseRecoveryKey(recStr)
	if err != nil || !bytes.Equal(parsed, raw) {
		t.Fatalf("ParseRecoveryKey mismatch: err=%v", err)
	}
}

func TestGenerators(t *testing.T) {
	tok, err := GenerateToken(32)
	if err != nil || len(tok) < 40 {
		t.Fatalf("GenerateToken: %q err=%v", tok, err)
	}
	pw, err := GeneratePassword(24)
	if err != nil || len(pw) != 24 {
		t.Fatalf("GeneratePassword: len=%d err=%v", len(pw), err)
	}
	kp, err := GenerateEd25519SSHKeyPair("test@aura")
	if err != nil {
		t.Fatalf("GenerateEd25519SSHKeyPair: %v", err)
	}
	if !strings.Contains(kp.PrivateKeyPEM, "OPENSSH PRIVATE KEY") || !strings.HasPrefix(kp.PublicKey, "ssh-ed25519 ") || !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected SSH key pair: pub=%q fp=%q", kp.PublicKey, kp.Fingerprint)
	}
}
