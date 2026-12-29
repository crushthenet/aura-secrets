package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecretRefAndResolvers(t *testing.T) {
	ref, err := ParseSecretRef("backup/prod/spaces-read")
	if err != nil || ref.Project != "backup" || ref.Env != "prod" || ref.Name != "spaces-read" {
		t.Fatalf("ParseSecretRef: %+v err=%v", ref, err)
	}
	if _, err := ParseSecretRef("../etc/passwd"); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("expected ErrInvalidRef on traversal, got %v", err)
	}

	// FileResolver
	root := t.TempDir()
	secPath := filepath.Join(root, "backup", "prod", "spaces-read")
	_ = os.MkdirAll(filepath.Dir(secPath), 0o700)
	_ = os.WriteFile(secPath, []byte("DO_KEY_123\n"), 0o600)

	fr := &FileResolver{RootDir: root}
	got, err := fr.Resolve(context.Background(), ref)
	if err != nil || string(got) != "DO_KEY_123" {
		t.Fatalf("FileResolver: got=%q err=%v", got, err)
	}

	// EnvResolver
	t.Setenv("AURA_SECRET_BACKUP_PROD_SPACES_READ", "ENV_KEY_456")
	got, err = (EnvResolver{}).Resolve(context.Background(), ref)
	if err != nil || string(got) != "ENV_KEY_456" {
		t.Fatalf("EnvResolver: got=%q err=%v", got, err)
	}
}
