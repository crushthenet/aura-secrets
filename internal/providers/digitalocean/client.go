package digitalocean

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.digitalocean.com"

var (
	ErrMissingToken = errors.New("digitalocean: API token is required")
	ErrAPI          = errors.New("digitalocean: API error")
)

// Client is a narrowly scoped DigitalOcean API v2 adapter for Spaces access keys
// and SSH public key registration. It never retries non-idempotent POST creates.
type Client struct {
	token      string
	baseURL    string
	httpClient *http.Client
}

func New(token string, opts ...Option) (*Client, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrMissingToken
	}
	c := &Client{
		token:      token,
		baseURL:    DefaultBaseURL,
		httpClient: &http.Client{Timeout: 20 * time.Second},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

type Option func(*Client)

func WithBaseURL(u string) Option {
	return func(c *Client) { c.baseURL = strings.TrimRight(u, "/") }
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// SpacesGrant scopes a Spaces key to a specific bucket and permission ("read" or "readwrite").
type SpacesGrant struct {
	Bucket     string `json:"bucket"`
	Permission string `json:"permission"` // "read" | "readwrite"
}

// SpacesKey represents a DigitalOcean Spaces access key (SecretKey is returned ONCE on creation).
type SpacesKey struct {
	Name      string        `json:"name"`
	AccessKey string        `json:"access_key"`
	SecretKey string        `json:"secret_key,omitempty"`
	Grants    []SpacesGrant `json:"grants"`
	CreatedAt string        `json:"created_at,omitempty"`
}

// SSHKey represents a registered SSH public key on DigitalOcean.
type SSHKey struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

// CreateSpacesKey provisions a bucket-scoped Spaces key via POST /v2/spaces/keys.
// Grants must be explicitly specified (no full-account wildcard default).
func (c *Client) CreateSpacesKey(ctx context.Context, name string, grants []SpacesGrant) (SpacesKey, error) {
	if strings.TrimSpace(name) == "" {
		return SpacesKey{}, errors.New("digitalocean: key name is required")
	}
	if len(grants) == 0 {
		return SpacesKey{}, errors.New("digitalocean: at least one explicit bucket grant is required (no full-account default)")
	}
	for _, g := range grants {
		if strings.TrimSpace(g.Bucket) == "" || (g.Permission != "read" && g.Permission != "readwrite") {
			return SpacesKey{}, fmt.Errorf("digitalocean: invalid grant %+v (permission must be read or readwrite)", g)
		}
	}

	var resp struct {
		Key SpacesKey `json:"key"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v2/spaces/keys", map[string]any{
		"name":   name,
		"grants": grants,
	}, &resp)
	if err != nil {
		return SpacesKey{}, err
	}
	if resp.Key.AccessKey == "" || resp.Key.SecretKey == "" {
		return SpacesKey{}, fmt.Errorf("%w: empty credentials returned from spaces/keys", ErrAPI)
	}
	return resp.Key, nil
}

func (c *Client) ListSpacesKeys(ctx context.Context) ([]SpacesKey, error) {
	var resp struct {
		Keys []SpacesKey `json:"keys"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v2/spaces/keys", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Keys, nil
}

func (c *Client) RevokeSpacesKey(ctx context.Context, accessKey string) error {
	if strings.TrimSpace(accessKey) == "" {
		return errors.New("digitalocean: access_key is required")
	}
	return c.doJSON(ctx, http.MethodDelete, "/v2/spaces/keys/"+url.PathEscape(accessKey), nil, nil)
}

// RegisterSSHPublicKey uploads ONLY the public key to DigitalOcean via POST /v2/account/keys.
func (c *Client) RegisterSSHPublicKey(ctx context.Context, name, publicKey string) (SSHKey, error) {
	publicKey = strings.TrimSpace(publicKey)
	if strings.TrimSpace(name) == "" || publicKey == "" {
		return SSHKey{}, errors.New("digitalocean: ssh key name and public_key are required")
	}
	if strings.Contains(publicKey, "PRIVATE KEY") {
		return SSHKey{}, errors.New("digitalocean: refusing to transmit private key material")
	}
	var resp struct {
		SSHKey SSHKey `json:"ssh_key"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/v2/account/keys", map[string]any{
		"name":       name,
		"public_key": publicKey,
	}, &resp)
	return resp.SSHKey, err
}

func (c *Client) ListSSHKeys(ctx context.Context) ([]SSHKey, error) {
	var resp struct {
		SSHKeys []SSHKey `json:"ssh_keys"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v2/account/keys", nil, &resp); err != nil {
		return nil, err
	}
	return resp.SSHKeys, nil
}

func (c *Client) DeleteSSHKey(ctx context.Context, id int64) error {
	if id <= 0 {
		return errors.New("digitalocean: valid ssh key id is required")
	}
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v2/account/keys/%d", id), nil, nil)
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: request %s %s failed: %v", ErrAPI, method, path, err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &errBody)
		msg := errBody.Message
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("%w (%d %s): %s", ErrAPI, resp.StatusCode, errBody.ID, msg)
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}
