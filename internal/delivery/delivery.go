package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"

	"github.com/crushthenet/aura-secrets/internal/vault"
)

// PreviewResult lists only the key names that will be pushed to a target server (never values).
type PreviewResult struct {
	Server  string   `json:"server"`
	App     string   `json:"app"`
	Project string   `json:"project"`
	Env     string   `json:"env"`
	Keys    []string `json:"keys"`
}

// CommandRunner abstracts SSH execution for offline unit tests.
type CommandRunner func(ctx context.Context, sshTarget, remoteCmd string, stdin []byte) (string, error)

// DefaultSSHRunner runs a non-interactive OpenSSH command with strict host key checking
// and streams secret payloads exclusively over stdin (never in argv).
func DefaultSSHRunner(ctx context.Context, sshTarget, remoteCmd string, stdin []byte) (string, error) {
	cmd := exec.CommandContext(ctx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "StrictHostKeyChecking=yes",
		"--", sshTarget, remoteCmd,
	)
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("delivery ssh %s failed: %w: %s", sshTarget, err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// PreviewAuraServer returns the deterministic list of secret key names for (project, env).
func PreviewAuraServer(ctx context.Context, v *vault.Vault, serverTarget, appName, project, env string) (PreviewResult, error) {
	envMap, err := v.ExportEnvMap(ctx, project, env)
	if err != nil {
		return PreviewResult{}, err
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return PreviewResult{
		Server:  serverTarget,
		App:     appName,
		Project: project,
		Env:     env,
		Keys:    keys,
	}, nil
}

// DeployToAuraServer streams scoped (project, env) secrets over SSH stdin into
// `AURA_DATA_DIR=<dataDir> aura config set <app>` so aurad stores them in an atomic,
// AES-256-GCM encrypted config revision on the VPS.
func DeployToAuraServer(ctx context.Context, v *vault.Vault, sshTarget, appName, project, env, dataDir string, runner CommandRunner) (PreviewResult, string, error) {
	if strings.TrimSpace(sshTarget) == "" || strings.TrimSpace(appName) == "" {
		return PreviewResult{}, "", errors.New("delivery: server target and app name are required")
	}
	if dataDir == "" {
		dataDir = "/var/lib/aura-server"
	}
	if runner == nil {
		runner = DefaultSSHRunner
	}

	envMap, err := v.ExportEnvMap(ctx, project, env)
	if err != nil {
		return PreviewResult{}, "", err
	}
	if len(envMap) == 0 {
		return PreviewResult{}, "", fmt.Errorf("delivery: no secrets found for %s/%s", project, env)
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var stdinBuf bytes.Buffer
	for _, k := range keys {
		// Reject newline injection in single-line dotenv stream
		if strings.ContainsAny(envMap[k], "\r\n") {
			return PreviewResult{}, "", fmt.Errorf("delivery: secret %q contains newlines (unsupported by single-line config set)", k)
		}
		fmt.Fprintf(&stdinBuf, "%s=%s\n", k, envMap[k])
	}

	remoteCmd := fmt.Sprintf("AURA_DATA_DIR=%s aura config set %s", shellQuote(dataDir), shellQuote(appName))
	out, err := runner(ctx, sshTarget, remoteCmd, stdinBuf.Bytes())
	if err != nil {
		return PreviewResult{}, "", err
	}
	return PreviewResult{
		Server:  sshTarget,
		App:     appName,
		Project: project,
		Env:     env,
		Keys:    keys,
	}, strings.TrimSpace(out), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
