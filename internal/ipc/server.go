package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-secrets/internal/vault"
	"github.com/crushthenet/aura-secrets/pkg/client"
)

// Server exposes a local owner-only (0600) Unix domain socket for an unlocked Vault
// with automatic idle lock.
type Server struct {
	vault       *vault.Vault
	socketPath  string
	idleTimeout time.Duration

	mu       sync.Mutex
	lastUsed time.Time
}

func NewServer(v *vault.Vault, socketPath string, idleTimeout time.Duration) *Server {
	if idleTimeout <= 0 {
		idleTimeout = 15 * time.Minute
	}
	return &Server{
		vault:       v,
		socketPath:  socketPath,
		idleTimeout: idleTimeout,
		lastUsed:    time.Now(),
	}
}

func (s *Server) touch() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// Serve listens on the owner-only Unix socket until ctx is canceled.
func (s *Server) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.handleStatus)
	mux.HandleFunc("POST /v1/lock", s.handleLock)
	mux.HandleFunc("POST /v1/resolve", s.handleResolve)
	mux.HandleFunc("POST /v1/export-env", s.handleExportEnv)

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Idle auto-lock watcher
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !s.vault.IsUnlocked() {
					continue
				}
				s.mu.Lock()
				idle := time.Since(s.lastUsed)
				s.mu.Unlock()
				if idle >= s.idleTimeout {
					s.vault.Lock()
				}
			}
		}
	}()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	err = httpSrv.Serve(ln)
	<-idleDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"unlocked": s.vault.IsUnlocked(),
	})
}

func (s *Server) handleLock(w http.ResponseWriter, _ *http.Request) {
	s.vault.Lock()
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"locked": true})
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	var ref client.SecretRef
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&ref); err != nil {
		webkit.WriteError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if _, err := client.ParseSecretRef(ref.String()); err != nil {
		webkit.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	sec, err := s.vault.GetSecret(r.Context(), ref.Project, ref.Env, ref.Name)
	if errors.Is(err, vault.ErrVaultLocked) {
		webkit.WriteError(w, http.StatusLocked, "vault is locked")
		return
	}
	if errors.Is(err, vault.ErrNotFound) {
		webkit.WriteError(w, http.StatusNotFound, "secret not found")
		return
	}
	if err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.touch()
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"value": sec.Value})
}

func (s *Server) handleExportEnv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Project string `json:"project"`
		Env     string `json:"env"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil || req.Project == "" || req.Env == "" {
		webkit.WriteError(w, http.StatusBadRequest, "project and env are required")
		return
	}
	envMap, err := s.vault.ExportEnvMap(r.Context(), req.Project, req.Env)
	if errors.Is(err, vault.ErrVaultLocked) {
		webkit.WriteError(w, http.StatusLocked, "vault is locked")
		return
	}
	if err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.touch()
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"env": envMap})
}
