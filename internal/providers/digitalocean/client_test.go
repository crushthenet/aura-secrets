package digitalocean

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDigitalOceanSpacesAndSSHAdapter(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer do_pat_test" {
			http.Error(w, `{"id":"unauthorized","message":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/spaces/keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key": map[string]any{
					"name":       "backup-reader",
					"access_key": "DO00ACCESS123",
					"secret_key": "DO00SECRET456",
					"grants":     []any{map[string]any{"bucket": "my-bucket", "permission": "read"}},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v2/spaces/keys/DO00ACCESS123":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/account/keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ssh_key": map[string]any{
					"id":          42,
					"name":        "laptop-ed25519",
					"fingerprint": "SHA256:abc",
					"public_key":  "ssh-ed25519 AAAA test",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli, err := New("do_pat_test", WithBaseURL(ts.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Reject wildcard / empty grants
	if _, err := cli.CreateSpacesKey(ctx, "bad", nil); err == nil {
		t.Fatal("expected error when grants is empty")
	}

	// Create scoped read-only Spaces key
	k, err := cli.CreateSpacesKey(ctx, "backup-reader", []SpacesGrant{{Bucket: "my-bucket", Permission: "read"}})
	if err != nil || k.AccessKey != "DO00ACCESS123" || k.SecretKey != "DO00SECRET456" {
		t.Fatalf("CreateSpacesKey: %+v err=%v", k, err)
	}
	if err := cli.RevokeSpacesKey(ctx, k.AccessKey); err != nil {
		t.Fatalf("RevokeSpacesKey: %v", err)
	}

	// Refuse transmitting a private key
	if _, err := cli.RegisterSSHPublicKey(ctx, "oops", "-----BEGIN OPENSSH PRIVATE KEY-----"); err == nil {
		t.Fatal("expected private key upload to be rejected")
	}

	// Register public key
	sk, err := cli.RegisterSSHPublicKey(ctx, "laptop-ed25519", "ssh-ed25519 AAAA test")
	if err != nil || sk.ID != 42 || !strings.HasPrefix(sk.PublicKey, "ssh-ed25519") {
		t.Fatalf("RegisterSSHPublicKey: %+v err=%v", sk, err)
	}
}
