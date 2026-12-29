package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	"github.com/crushthenet/aura-secrets/internal/vault"
)

const (
	magicHeader = "AURASEC1"
	saltLen     = 16
	nonceLen    = 12
)

var (
	ErrCorruptBackup = errors.New("backup: corrupt or tampered encrypted vault archive")
	ErrTargetExists  = errors.New("backup: target vault path already exists (refusing to overwrite live vault)")
)

type SnapshotMeta struct {
	SchemaVersion int    `json:"schema_version"`
	SnapshotID    string `json:"snapshot_id"`
	DBSHA256      string `json:"db_sha256"`
	DBSizeBytes   int64  `json:"db_size_bytes"`
	BundleBytes   int64  `json:"bundle_bytes"`
	CreatedAt     string `json:"created_at"`
}

type archivePayload struct {
	Meta    SnapshotMeta `json:"meta"`
	DBBytes []byte       `json:"db_bytes"`
}

// CreateVaultBackup takes a transactional SQLite VACUUM INTO snapshot of v and writes an
// authenticated AES-256-GCM encrypted backup archive keyed from the offline recovery key.
// Never leaves plaintext staging files behind.
func CreateVaultBackup(ctx context.Context, v *vault.Vault, recoveryKeyFormatted, outputPath string) (SnapshotMeta, error) {
	recRaw, err := cryptostore.ParseRecoveryKey(recoveryKeyFormatted)
	if err != nil {
		return SnapshotMeta{}, err
	}
	defer cryptostore.ZeroBytes(recRaw)

	tmpDir, err := os.MkdirTemp("", "aura-sec-snap-*")
	if err != nil {
		return SnapshotMeta{}, err
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, "vault.db")
	if err := v.VacuumInto(ctx, snapPath); err != nil {
		return SnapshotMeta{}, fmt.Errorf("backup: sqlite snapshot failed: %w", err)
	}
	dbBytes, err := os.ReadFile(snapPath)
	if err != nil {
		return SnapshotMeta{}, err
	}
	dbSum := sha256.Sum256(dbBytes)

	idBytes, _ := cryptostore.RandomBytes(6)
	meta := SnapshotMeta{
		SchemaVersion: 1,
		SnapshotID:    "vsnap_" + hex.EncodeToString(idBytes),
		DBSHA256:      hex.EncodeToString(dbSum[:]),
		DBSizeBytes:   int64(len(dbBytes)),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}

	rawJSON, err := json.Marshal(archivePayload{Meta: meta, DBBytes: dbBytes})
	if err != nil {
		return SnapshotMeta{}, err
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawJSON); err != nil {
		return SnapshotMeta{}, err
	}
	if err := gz.Close(); err != nil {
		return SnapshotMeta{}, err
	}

	salt, err := cryptostore.RandomBytes(saltLen)
	if err != nil {
		return SnapshotMeta{}, err
	}
	encKey, err := cryptostore.DeriveDomainKEK(recRaw, salt, "vault-backup-v1")
	if err != nil {
		return SnapshotMeta{}, err
	}
	defer cryptostore.ZeroBytes(encKey)

	aad := append([]byte(magicHeader), salt...)
	ct, nonce, err := cryptostore.Seal(encKey, gzBuf.Bytes(), aad)
	if err != nil {
		return SnapshotMeta{}, err
	}

	// Wire layout: magic(8) || salt(16) || nonce(12) || ciphertext
	bundle := make([]byte, 0, len(magicHeader)+len(salt)+len(nonce)+len(ct))
	bundle = append(bundle, []byte(magicHeader)...)
	bundle = append(bundle, salt...)
	bundle = append(bundle, nonce...)
	bundle = append(bundle, ct...)

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return SnapshotMeta{}, err
	}
	if err := os.WriteFile(outputPath, bundle, 0o600); err != nil {
		return SnapshotMeta{}, err
	}
	meta.BundleBytes = int64(len(bundle))
	return meta, nil
}

// VerifyVaultBackup authenticates and decrypts bundlePath and verifies the embedded DB SHA-256.
func VerifyVaultBackup(bundlePath, recoveryKeyFormatted string) (SnapshotMeta, error) {
	payload, err := openArchive(bundlePath, recoveryKeyFormatted)
	if err != nil {
		return SnapshotMeta{}, err
	}
	return payload.Meta, nil
}

// RestoreVaultBackup verifies bundlePath and restores the SQLite vault into a fresh targetVaultPath
// (refusing to overwrite an existing file), then validates that SQLite can open it cleanly.
func RestoreVaultBackup(ctx context.Context, bundlePath, recoveryKeyFormatted, targetVaultPath string) (SnapshotMeta, error) {
	if _, err := os.Stat(targetVaultPath); err == nil {
		return SnapshotMeta{}, fmt.Errorf("%w: %s", ErrTargetExists, targetVaultPath)
	}
	payload, err := openArchive(bundlePath, recoveryKeyFormatted)
	if err != nil {
		return SnapshotMeta{}, err
	}
	if err := os.MkdirAll(filepath.Dir(targetVaultPath), 0o700); err != nil {
		return SnapshotMeta{}, err
	}
	if err := os.WriteFile(targetVaultPath, payload.DBBytes, 0o600); err != nil {
		return SnapshotMeta{}, err
	}
	restored, err := vault.Open(ctx, targetVaultPath)
	if err != nil {
		_ = os.Remove(targetVaultPath)
		return SnapshotMeta{}, fmt.Errorf("backup: restored vault failed integrity open: %w", err)
	}
	_ = restored.Close()
	return payload.Meta, nil
}

func openArchive(bundlePath, recoveryKeyFormatted string) (archivePayload, error) {
	recRaw, err := cryptostore.ParseRecoveryKey(recoveryKeyFormatted)
	if err != nil {
		return archivePayload{}, err
	}
	defer cryptostore.ZeroBytes(recRaw)

	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return archivePayload{}, err
	}
	minLen := len(magicHeader) + saltLen + nonceLen + 16
	if len(raw) < minLen || string(raw[:len(magicHeader)]) != magicHeader {
		return archivePayload{}, ErrCorruptBackup
	}

	salt := raw[len(magicHeader) : len(magicHeader)+saltLen]
	nonce := raw[len(magicHeader)+saltLen : len(magicHeader)+saltLen+nonceLen]
	ct := raw[len(magicHeader)+saltLen+nonceLen:]

	encKey, err := cryptostore.DeriveDomainKEK(recRaw, salt, "vault-backup-v1")
	if err != nil {
		return archivePayload{}, err
	}
	defer cryptostore.ZeroBytes(encKey)

	aad := append([]byte(magicHeader), salt...)
	gzBytes, err := cryptostore.Open(encKey, ct, nonce, aad)
	if err != nil {
		return archivePayload{}, ErrCorruptBackup
	}

	gz, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return archivePayload{}, ErrCorruptBackup
	}
	defer gz.Close()

	plainJSON, err := io.ReadAll(io.LimitReader(gz, 64*1024*1024))
	if err != nil {
		return archivePayload{}, ErrCorruptBackup
	}
	var payload archivePayload
	if err := json.Unmarshal(plainJSON, &payload); err != nil {
		return archivePayload{}, ErrCorruptBackup
	}
	sum := sha256.Sum256(payload.DBBytes)
	if hex.EncodeToString(sum[:]) != payload.Meta.DBSHA256 {
		return archivePayload{}, ErrCorruptBackup
	}
	payload.Meta.BundleBytes = int64(len(raw))
	return payload, nil
}
