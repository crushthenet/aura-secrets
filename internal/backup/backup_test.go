package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	"github.com/crushthenet/aura-secrets/internal/vault"
)

func TestVaultBackupVerifyTamperAndRestore(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vault.db")
	kdf := cryptostore.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}

	v, err := vault.Open(ctx, dbPath, vault.WithKDFParams(kdf))
	if err != nil {
		t.Fatal(err)
	}
	recKey, err := v.Init(ctx, "pass-1234")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "my-app", "prod", "", "STRIPE_KEY", vault.KindText, []byte("sk_live_abc")); err != nil {
		t.Fatal(err)
	}

	bkpPath := filepath.Join(tmp, "backups", "vault.aura-sec.enc")
	meta, err := CreateVaultBackup(ctx, v, recKey, bkpPath)
	if err != nil || meta.DBSizeBytes == 0 {
		t.Fatalf("CreateVaultBackup: meta=%+v err=%v", meta, err)
	}
	_ = v.Close()

	// Verify succeeds with recovery key
	vMeta, err := VerifyVaultBackup(bkpPath, recKey)
	if err != nil || vMeta.DBSHA256 != meta.DBSHA256 {
		t.Fatalf("VerifyVaultBackup: %+v err=%v", vMeta, err)
	}

	// Wrong recovery key fails
	wrongKey, _, _ := cryptostore.GenerateRecoveryKey()
	if _, err := VerifyVaultBackup(bkpPath, wrongKey); !errors.Is(err, ErrCorruptBackup) {
		t.Fatalf("expected ErrCorruptBackup with wrong key, got %v", err)
	}

	// Tampered bundle fails
	tampered := filepath.Join(tmp, "tampered.enc")
	raw, _ := os.ReadFile(bkpPath)
	raw[len(raw)-3] ^= 0xff
	_ = os.WriteFile(tampered, raw, 0o600)
	if _, err := VerifyVaultBackup(tampered, recKey); !errors.Is(err, ErrCorruptBackup) {
		t.Fatalf("expected ErrCorruptBackup on tampered archive, got %v", err)
	}

	// Refuses to overwrite live vault
	if _, err := RestoreVaultBackup(ctx, bkpPath, recKey, dbPath); !errors.Is(err, ErrTargetExists) {
		t.Fatalf("expected ErrTargetExists, got %v", err)
	}

	// Clean restore to fresh path preserves encrypted secrets & unlock works
	restoredPath := filepath.Join(tmp, "restored", "vault.db")
	if _, err := RestoreVaultBackup(ctx, bkpPath, recKey, restoredPath); err != nil {
		t.Fatalf("RestoreVaultBackup: %v", err)
	}
	rv, err := vault.Open(ctx, restoredPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rv.Close()
	if err := rv.UnlockWithPassword(ctx, "pass-1234"); err != nil {
		t.Fatalf("UnlockWithPassword on restored vault: %v", err)
	}
	sec, err := rv.GetSecret(ctx, "my-app", "prod", "STRIPE_KEY")
	if err != nil || string(sec.Value) != "sk_live_abc" {
		t.Fatalf("restored secret mismatch: %q err=%v", sec.Value, err)
	}
}
