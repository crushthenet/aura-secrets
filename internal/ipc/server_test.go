package ipc

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	"github.com/crushthenet/aura-secrets/internal/vault"
	"github.com/crushthenet/aura-secrets/pkg/client"
)

func TestUnixSocketResolveAndLockEnforcement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	kdf := cryptostore.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1}
	v, err := vault.Open(ctx, filepath.Join(tmp, "vault.db"), vault.WithKDFParams(kdf))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := v.Init(ctx, "pass-ipc-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.SetSecret(ctx, "demo", "dev", "", "API_KEY", vault.KindText, []byte("secret-xyz")); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(tmp, "agent.sock")
	srv := NewServer(v, sockPath, 5*time.Minute)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Wait briefly for socket to appear
	cli := client.NewSocketClient(sockPath)
	var unlocked bool
	for i := 0; i < 20; i++ {
		if u, err := cli.Status(ctx); err == nil {
			unlocked = u
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !unlocked {
		t.Fatal("expected daemon socket to report unlocked=true")
	}

	// Resolve secret over Unix socket
	val, err := cli.Resolve(ctx, client.SecretRef{Project: "demo", Env: "dev", Name: "API_KEY"})
	if err != nil || string(val) != "secret-xyz" {
		t.Fatalf("Resolve failed: val=%q err=%v", val, err)
	}

	// Lock via socket -> subsequent resolve MUST fail with ErrLocked
	if err := cli.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if _, err := cli.Resolve(ctx, client.SecretRef{Project: "demo", Env: "dev", Name: "API_KEY"}); !errors.Is(err, client.ErrLocked) {
		t.Fatalf("expected ErrLocked after lock, got %v", err)
	}

	cancel()
	<-done
}
