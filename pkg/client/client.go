package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrInvalidRef = errors.New("secrets: invalid SecretRef (expected project/env/name)")
	ErrNotFound   = errors.New("secrets: secret not found")
	ErrLocked     = errors.New("secrets: vault is locked")
)

// SecretRef is an opaque typed locator for a secret (project/env/name) — never a raw value.
// Shared integration contract consumed by Aura Backup and downstream Aura apps.
type SecretRef struct {
	Project string `json:"project"`
	Env     string `json:"env"`
	Name    string `json:"name"`
}

func (r SecretRef) String() string {
	return r.Project + "/" + r.Env + "/" + r.Name
}

// ParseSecretRef parses a "project/env/name" locator, rejecting empty segments or path traversal.
func ParseSecretRef(raw string) (SecretRef, error) {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) != 3 {
		return SecretRef{}, ErrInvalidRef
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "\\\x00") {
			return SecretRef{}, ErrInvalidRef
		}
	}
	return SecretRef{Project: parts[0], Env: parts[1], Name: parts[2]}, nil
}

// Resolver fetches raw secret bytes for a SecretRef for an authorized caller.
// Consumers (like aura-backup) depend only on this tiny interface, enabling host-local
// credential files on VPSes and local socket delivery on desktop without dependency cycles.
type Resolver interface {
	Resolve(ctx context.Context, ref SecretRef) ([]byte, error)
}

// FileResolver reads host-local owner-only secret files at <RootDir>/<project>/<env>/<name>.
// Designed for unattended VPS workers (e.g. aura-backup) when the desktop vault is offline.
type FileResolver struct {
	RootDir string
}

func (f *FileResolver) Resolve(_ context.Context, ref SecretRef) ([]byte, error) {
	if _, err := ParseSecretRef(ref.String()); err != nil {
		return nil, err
	}
	p := filepath.Join(f.RootDir, ref.Project, ref.Env, ref.Name)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(raw, "\r\n"), nil
}

// EnvResolver resolves secrets from process environment variables:
// checks AURA_SECRET_<PROJECT>_<ENV>_<NAME> first, then falls back to <NAME>.
type EnvResolver struct{}

func (EnvResolver) Resolve(_ context.Context, ref SecretRef) ([]byte, error) {
	if _, err := ParseSecretRef(ref.String()); err != nil {
		return nil, err
	}
	scoped := "AURA_SECRET_" + envIdent(ref.Project) + "_" + envIdent(ref.Env) + "_" + envIdent(ref.Name)
	if v, ok := os.LookupEnv(scoped); ok {
		return []byte(v), nil
	}
	if v, ok := os.LookupEnv(ref.Name); ok {
		return []byte(v), nil
	}
	return nil, ErrNotFound
}

func envIdent(s string) string {
	s = strings.ToUpper(s)
	return strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, s)
}

// SocketClient talks to the local owner-only aura-secrets Unix socket daemon.
type SocketClient struct {
	httpClient *http.Client
}

func NewSocketClient(socketPath string) *SocketClient {
	return &SocketClient{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

func (c *SocketClient) Resolve(ctx context.Context, ref SecretRef) ([]byte, error) {
	var out struct {
		Value []byte `json:"value"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/resolve", ref, &out); err != nil {
		return nil, err
	}
	return out.Value, nil
}

func (c *SocketClient) ExportEnv(ctx context.Context, project, env string) (map[string]string, error) {
	var out struct {
		Env map[string]string `json:"env"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/export-env", map[string]string{
		"project": project,
		"env":     env,
	}, &out)
	return out.Env, err
}

func (c *SocketClient) Status(ctx context.Context) (bool, error) {
	var out struct {
		Unlocked bool `json:"unlocked"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/status", nil, &out)
	return out.Unlocked, err
}

func (c *SocketClient) Lock(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/lock", map[string]any{}, nil)
}

func (c *SocketClient) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusLocked {
		return ErrLocked
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errEnv)
		if errEnv.Error != "" {
			return fmt.Errorf("secrets daemon (%d): %s", resp.StatusCode, errEnv.Error)
		}
		return fmt.Errorf("secrets daemon returned HTTP %d", resp.StatusCode)
	}
	if dst != nil {
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	return nil
}
