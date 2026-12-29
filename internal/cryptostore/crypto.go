package cryptostore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

const (
	DEKBytes      = 32
	NonceBytes    = 12
	SaltBytes     = 16
	CipherVersion = 1

	// OWASP-aligned Argon2id defaults & strict upper bounds when parsing untrusted slots.
	DefaultArgonTime    uint32 = 3
	DefaultArgonMemory  uint32 = 64 * 1024 // 64 MiB
	DefaultArgonThreads uint8  = 4

	MaxArgonTime    uint32 = 10
	MaxArgonMemory  uint32 = 512 * 1024 // 512 MiB cap against DoS from untrusted archives
	MaxArgonThreads uint8  = 16

	RecoveryKeyPrefix = "AURASEC-REC-"
)

var (
	ErrDecryptFailed = errors.New("cryptostore: authentication or decryption failed")
	ErrInvalidParams = errors.New("cryptostore: KDF parameters out of safe bounds")
	ErrInvalidKey    = errors.New("cryptostore: invalid key material")
)

// KDFParams stores Argon2id cost parameters alongside each password key slot.
type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    DefaultArgonTime,
		Memory:  DefaultArgonMemory,
		Threads: DefaultArgonThreads,
	}
}

// Validate enforces OWASP minimum floors and DoS upper bounds on KDF parameters.
func (p KDFParams) Validate() error {
	if p.Time < 1 || p.Time > MaxArgonTime {
		return fmt.Errorf("%w: time=%d", ErrInvalidParams, p.Time)
	}
	if p.Memory < 8*1024 || p.Memory > MaxArgonMemory {
		return fmt.Errorf("%w: memory_kib=%d", ErrInvalidParams, p.Memory)
	}
	if p.Threads < 1 || p.Threads > MaxArgonThreads {
		return fmt.Errorf("%w: threads=%d", ErrInvalidParams, p.Threads)
	}
	return nil
}

// GenerateDEK creates a fresh 256-bit vault data encryption key via crypto/rand.
func GenerateDEK() ([]byte, error) {
	return RandomBytes(DEKBytes)
}

// RandomBytes returns n cryptographically random bytes from the OS CSPRNG.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, ErrInvalidKey
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// ZeroBytes performs best-effort clearing of sensitive byte slices.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// DerivePasswordKEK derives a 32-byte key-encryption key using Argon2id.
func DerivePasswordKEK(password string, salt []byte, params KDFParams) ([]byte, error) {
	if password == "" {
		return nil, ErrInvalidKey
	}
	if len(salt) < SaltBytes {
		return nil, fmt.Errorf("%w: salt too short", ErrInvalidParams)
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(password), salt, params.Time, params.Memory, params.Threads, DEKBytes), nil
}

// GenerateRecoveryKey creates a random 256-bit offline recovery key formatted as AURASEC-REC-<hex>.
func GenerateRecoveryKey() (string, []byte, error) {
	raw, err := RandomBytes(DEKBytes)
	if err != nil {
		return "", nil, err
	}
	formatted := RecoveryKeyPrefix + strings.ToUpper(hex.EncodeToString(raw))
	return formatted, raw, nil
}

// ParseRecoveryKey decodes a formatted AURASEC-REC-<hex> recovery key.
func ParseRecoveryKey(formatted string) ([]byte, error) {
	s := strings.TrimSpace(formatted)
	if !strings.HasPrefix(s, RecoveryKeyPrefix) {
		return nil, fmt.Errorf("%w: missing recovery key prefix", ErrInvalidKey)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(s, RecoveryKeyPrefix))
	if err != nil || len(raw) != DEKBytes {
		return nil, fmt.Errorf("%w: malformed recovery key", ErrInvalidKey)
	}
	return raw, nil
}

// DeriveDomainKEK derives a 32-byte KEK from raw high-entropy key material (recovery key or keyfile)
// with HKDF-SHA256 domain separation.
func DeriveDomainKEK(ikm, salt []byte, domain string) ([]byte, error) {
	if len(ikm) < DEKBytes {
		return nil, fmt.Errorf("%w: key material must be at least 32 bytes", ErrInvalidKey)
	}
	return hkdf.Key(sha256.New, ikm, salt, "aura-secrets:v1:"+domain, DEKBytes)
}

// Seal encrypts plaintext using AES-256-GCM with a fresh 12-byte random nonce and AAD binding.
func Seal(key, plaintext, aad []byte) (ciphertext []byte, nonce []byte, err error) {
	if len(key) != DEKBytes {
		return nil, nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = RandomBytes(gcm.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return ct, nonce, nil
}

// Open authenticates and decrypts AES-256-GCM ciphertext with AAD binding.
func Open(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(key) != DEKBytes {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrDecryptFailed
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// RecordAAD builds canonical authenticated associated data binding ciphertext to its exact slot/record context.
func RecordAAD(version int, recordID, projectID, envID, name string) []byte {
	return []byte(fmt.Sprintf("aura-secrets:record:v%d|%s|%s|%s|%s", version, recordID, projectID, envID, name))
}

// SlotAAD builds canonical AAD binding a wrapped DEK to its key slot identity and kind.
func SlotAAD(slotID, kind string) []byte {
	return []byte(fmt.Sprintf("aura-secrets:slot:v1|%s|%s", slotID, kind))
}

// GenerateToken returns a URL-safe base64 token with numBytes of entropy.
func GenerateToken(numBytes int) (string, error) {
	if numBytes < 16 {
		numBytes = 32
	}
	b, err := RandomBytes(numBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

const passwordAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*-_=+"

// GeneratePassword creates a high-entropy random password of length n (min 16).
func GeneratePassword(length int) (string, error) {
	if length < 16 {
		length = 24
	}
	max := big.NewInt(int64(len(passwordAlphabet)))
	var b strings.Builder
	b.Grow(length)
	for i := 0; i < length; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(passwordAlphabet[idx.Int64()])
	}
	return b.String(), nil
}

// SSHKeyPair holds a locally generated Ed25519 SSH key pair.
type SSHKeyPair struct {
	PrivateKeyPEM string `json:"private_key_pem"`
	PublicKey     string `json:"public_key"`
	Fingerprint   string `json:"fingerprint"`
}

// GenerateEd25519SSHKeyPair generates an Ed25519 key pair in OpenSSH format using OS randomness.
func GenerateEd25519SSHKeyPair(comment string) (SSHKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SSHKeyPair{}, err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return SSHKeyPair{}, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return SSHKeyPair{}, err
	}
	pubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if strings.TrimSpace(comment) != "" {
		pubStr += " " + strings.TrimSpace(comment)
	}
	return SSHKeyPair{
		PrivateKeyPEM: string(pem.EncodeToMemory(pemBlock)),
		PublicKey:     pubStr,
		Fingerprint:   ssh.FingerprintSHA256(sshPub),
	}, nil
}
