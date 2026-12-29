package delivery

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	"github.com/crushthenet/aura-secrets/internal/vault"
)

func TestDeployToAuraServerStreamsOverStdinOnly(t *testing.T) {
	ctx := context.Background()
	kdf := cryptostore.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}
	v, err := vault.Open(ctx, filepath.Join(t.TempDir(), "vault.db"), vault.WithKDFParams(kdf))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := v.Init(ctx, "pass-deploy"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "shop", "prod", "", "STRIPE_KEY", vault.KindText, []byte("sk_live_999")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "shop", "dev", "", "DEV_ONLY", vault.KindText, []byte("dev_val")); err != nil {
		t.Fatal(err)
	}

	var gotTarget, gotCmd, gotStdin string
	fakeRunner := func(_ context.Context, sshTarget, remoteCmd string, stdin []byte) (string, error) {
		gotTarget = sshTarget
		gotCmd = remoteCmd
		gotStdin = string(stdin)
		return "Updated config to revision 2 (1 keys)", nil
	}

	prev, out, err := DeployToAuraServer(ctx, v, "aura-server-438", "shop", "shop", "prod", "", fakeRunner)
	if err != nil {
		t.Fatalf("DeployToAuraServer: %v", err)
	}
	if gotTarget != "aura-server-438" || !strings.Contains(gotCmd, "aura config set 'shop'") {
		t.Fatalf("unexpected ssh target/cmd: target=%q cmd=%q", gotTarget, gotCmd)
	}
	// Secret value MUST NOT appear in command argv
	if strings.Contains(gotCmd, "sk_live_999") {
		t.Fatal("secret leaked into remote command argv")
	}
	// Only prod secret streamed over stdin (dev secret excluded)
	if !strings.Contains(gotStdin, "STRIPE_KEY=sk_live_999") || strings.Contains(gotStdin, "DEV_ONLY") {
		t.Fatalf("unexpected stdin payload: %q", gotStdin)
	}
	if len(prev.Keys) != 1 || prev.Keys[0] != "STRIPE_KEY" || !strings.Contains(out, "revision 2") {
		t.Fatalf("unexpected preview/out: prev=%+v out=%q", prev, out)
	}
}
