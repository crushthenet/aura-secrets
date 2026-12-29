package vault

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crushthenet/aura-secrets/internal/cryptostore"
)

func fastTestKDF() cryptostore.KDFParams {
	return cryptostore.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}
}

func TestVaultInitUnlockLockRecoveryAndCRUD(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	v, err := Open(ctx, dbPath, WithKDFParams(fastTestKDF()))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Init returns offline recovery key
	recKey, err := v.Init(ctx, "super-secret-passphrase")
	if err != nil || !strings.HasPrefix(recKey, cryptostore.RecoveryKeyPrefix) {
		t.Fatalf("Init: recKey=%q err=%v", recKey, err)
	}

	// Store text, multiline, and binary secrets across environments
	if _, err := v.SetSecret(ctx, "aura-records", "dev", "db", "DATABASE_URL", KindText, []byte("postgres://dev")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "aura-records", "prod", "db", "DATABASE_URL", KindText, []byte("postgres://prod")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "aura-records", "prod", "tls", "CERT_PEM", KindMultiline, []byte("line1\nline2")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "aura-records", "prod", "bin", "KEY_BIN", KindBinary, []byte{0xde, 0xad, 0xbe, 0xef}); err != nil {
		t.Fatal(err)
	}

	// Lock must refuse access
	v.Lock()
	if _, err := v.GetSecret(ctx, "aura-records", "dev", "DATABASE_URL"); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("expected ErrVaultLocked, got %v", err)
	}

	// Wrong password must fail
	if err := v.UnlockWithPassword(ctx, "wrong-password"); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("expected ErrUnlockFailed, got %v", err)
	}

	// Recovery key unlocks independently
	if err := v.UnlockWithRecoveryKey(ctx, recKey); err != nil {
		t.Fatalf("UnlockWithRecoveryKey: %v", err)
	}

	// Environment isolation check
	devVal, err := v.GetSecret(ctx, "aura-records", "dev", "DATABASE_URL")
	if err != nil || string(devVal.Value) != "postgres://dev" {
		t.Fatalf("dev secret mismatch: %q err=%v", devVal.Value, err)
	}
	prodVal, err := v.GetSecret(ctx, "aura-records", "prod", "DATABASE_URL")
	if err != nil || string(prodVal.Value) != "postgres://prod" {
		t.Fatalf("prod secret mismatch: %q err=%v", prodVal.Value, err)
	}
	binVal, err := v.GetSecret(ctx, "aura-records", "prod", "KEY_BIN")
	if err != nil || !bytes.Equal(binVal.Value, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("binary secret mismatch: %x err=%v", binVal.Value, err)
	}

	// Password change rewraps DEK atomically
	if err := v.ChangePassword(ctx, "new-passphrase-2026"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	v.Lock()
	if err := v.UnlockWithPassword(ctx, "super-secret-passphrase"); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("old password should fail after change, got %v", err)
	}
	if err := v.UnlockWithPassword(ctx, "new-passphrase-2026"); err != nil {
		t.Fatalf("new password failed: %v", err)
	}

	// DotEnv import preview vs apply
	prev, err := v.ImportDotEnv(ctx, "aura-records", "dev", "DATABASE_URL=postgres://dev2\nAPI_KEY=\"sk_123\"\n", false)
	if err != nil || prev.Applied || len(prev.Added) != 1 || len(prev.Updated) != 1 {
		t.Fatalf("unexpected preview: %+v err=%v", prev, err)
	}
	applied, err := v.ImportDotEnv(ctx, "aura-records", "dev", "DATABASE_URL=postgres://dev2\nAPI_KEY=\"sk_123\"\n", true)
	if err != nil || !applied.Applied {
		t.Fatalf("unexpected apply: %+v err=%v", applied, err)
	}

	// Audit log must never contain secret values
	events, err := v.ListAudit(ctx, 50)
	if err != nil || len(events) == 0 {
		t.Fatalf("ListAudit: len=%d err=%v", len(events), err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Detail, "postgres://") || strings.Contains(ev.Detail, "sk_123") {
			t.Fatalf("audit event leaked secret value: %+v", ev)
		}
	}
}
