package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/crushthenet/aura-secrets/internal/backup"
	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	"github.com/crushthenet/aura-secrets/internal/delivery"
	"github.com/crushthenet/aura-secrets/internal/ipc"
	"github.com/crushthenet/aura-secrets/internal/providers/digitalocean"
	"github.com/crushthenet/aura-secrets/internal/vault"
	"github.com/crushthenet/aura-secrets/pkg/client"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "init":
		cmdInit(ctx, os.Args[2:])
	case "unlock", "agent":
		cmdUnlockAgent(ctx, os.Args[2:])
	case "lock":
		cmdLock(ctx)
	case "status":
		cmdStatus(ctx)
	case "set":
		cmdSet(ctx, os.Args[2:])
	case "get":
		cmdGet(ctx, os.Args[2:])
	case "list":
		cmdList(ctx, os.Args[2:])
	case "delete":
		cmdDelete(ctx, os.Args[2:])
	case "import":
		cmdImport(ctx, os.Args[2:])
	case "run":
		cmdRun(ctx, os.Args[2:])
	case "gen":
		cmdGen(os.Args[2:])
	case "backup":
		cmdBackup(ctx, os.Args[2:])
	case "deploy":
		cmdDeploy(ctx, os.Args[2:])
	case "provider":
		cmdProvider(ctx, os.Args[2:])
	case "audit":
		cmdAudit(ctx, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func defaultDataDir() string {
	if d := os.Getenv("AURA_SECRETS_DIR"); d != "" {
		return d
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "AuraSecrets")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "AuraSecrets")
}

func vaultPath() string  { return filepath.Join(defaultDataDir(), "vault.db") }
func socketPath() string { return filepath.Join(defaultDataDir(), "agent.sock") }

func readSecretPrompt(label string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, label)
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

func openAndUnlock(ctx context.Context) *vault.Vault {
	v, err := vault.Open(ctx, vaultPath())
	dieIf(err)
	pw, err := readSecretPrompt("Vault password: ")
	dieIf(err)
	if strings.HasPrefix(strings.TrimSpace(pw), cryptostore.RecoveryKeyPrefix) {
		dieIf(v.UnlockWithRecoveryKey(ctx, pw))
	} else {
		dieIf(v.UnlockWithPassword(ctx, pw))
	}
	return v
}

func cmdInit(ctx context.Context, _ []string) {
	v, err := vault.Open(ctx, vaultPath())
	dieIf(err)
	defer v.Close()

	pw1, err := readSecretPrompt("New vault password: ")
	dieIf(err)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		pw2, err := readSecretPrompt("Confirm vault password: ")
		dieIf(err)
		if pw1 != pw2 {
			dieIf(errors.New("passwords do not match"))
		}
	}
	recKey, err := v.Init(ctx, pw1)
	dieIf(err)
	fmt.Printf("Initialized encrypted vault at %s\n\n", vaultPath())
	fmt.Println("IMPORTANT — Save this offline recovery key in two safe places (shown once):")
	fmt.Printf("  %s\n", recKey)
}

func cmdUnlockAgent(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	idle := fs.Duration("idle-lock", 15*time.Minute, "Auto-lock vault after idle duration")
	_ = fs.Parse(args)

	v := openAndUnlock(ctx)
	defer v.Close()

	srv := ipc.NewServer(v, socketPath(), *idle)
	fmt.Fprintf(os.Stderr, "Vault unlocked. Local owner-only socket listening at %s (idle-lock=%s). Press Ctrl-C to lock.\n", socketPath(), *idle)
	dieIf(srv.Serve(ctx))
}

func cmdLock(ctx context.Context) {
	cli := client.NewSocketClient(socketPath())
	dieIf(cli.Lock(ctx))
	fmt.Println("Vault locked.")
}

func cmdStatus(ctx context.Context) {
	cli := client.NewSocketClient(socketPath())
	unlocked, err := cli.Status(ctx)
	if err != nil {
		fmt.Printf("Vault: %s (daemon not running / locked)\n", vaultPath())
		return
	}
	state := "locked"
	if unlocked {
		state = "unlocked"
	}
	fmt.Printf("Vault: %s (%s via %s)\n", vaultPath(), state, socketPath())
}

func cmdSet(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("set", flag.ExitOnError)
	proj := fs.String("project", "", "Project name")
	env := fs.String("env", "dev", "Environment (dev/staging/prod)")
	folder := fs.String("folder", "", "Optional folder")
	name := fs.String("name", "", "Secret key name")
	_ = fs.Parse(args)
	if *proj == "" || *name == "" {
		dieIf(errors.New("usage: aura-secrets set --project <p> --env <e> --name <KEY> (reads value from prompt/stdin)"))
	}
	v := openAndUnlock(ctx)
	defer v.Close()

	val, err := readSecretPrompt(fmt.Sprintf("Value for %s/%s/%s: ", *proj, *env, *name))
	dieIf(err)
	meta, err := v.SetSecret(ctx, *proj, *env, *folder, *name, "", []byte(val))
	dieIf(err)
	fmt.Printf("Saved %s/%s/%s (v%d)\n", meta.Project, meta.Env, meta.Name, meta.Version)
}

func cmdGet(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	proj := fs.String("project", "", "Project name")
	env := fs.String("env", "dev", "Environment")
	name := fs.String("name", "", "Secret key name")
	reveal := fs.Bool("reveal", false, "Print plaintext value (masked by default)")
	_ = fs.Parse(args)
	if *proj == "" || *name == "" {
		dieIf(errors.New("usage: aura-secrets get --project <p> --env <e> --name <KEY> [--reveal]"))
	}
	v := openAndUnlock(ctx)
	defer v.Close()

	sec, err := v.GetSecret(ctx, *proj, *env, *name)
	dieIf(err)
	if *reveal {
		fmt.Println(string(sec.Value))
		return
	}
	fmt.Printf("%s/%s/%s = •••••••• (v%d, %d bytes; pass --reveal to show)\n", sec.Project, sec.Env, sec.Name, sec.Version, len(sec.Value))
}

func cmdList(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	proj := fs.String("project", "", "Filter by project")
	env := fs.String("env", "", "Filter by environment")
	search := fs.String("search", "", "Search substring")
	_ = fs.Parse(args)

	v := openAndUnlock(ctx)
	defer v.Close()

	list, err := v.ListSecrets(ctx, *proj, *env, *search)
	dieIf(err)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROJECT\tENV\tFOLDER\tNAME\tKIND\tVER\tUPDATED")
	for _, m := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\tv%d\t%s\n", m.Project, m.Env, m.Folder, m.Name, m.Kind, m.Version, m.UpdatedAt)
	}
	_ = tw.Flush()
}

func cmdDelete(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	proj := fs.String("project", "", "Project name")
	env := fs.String("env", "dev", "Environment")
	name := fs.String("name", "", "Secret key name")
	_ = fs.Parse(args)
	if *proj == "" || *name == "" {
		dieIf(errors.New("usage: aura-secrets delete --project <p> --env <e> --name <KEY>"))
	}
	v := openAndUnlock(ctx)
	defer v.Close()
	dieIf(v.DeleteSecret(ctx, *proj, *env, *name))
	fmt.Printf("Deleted %s/%s/%s\n", *proj, *env, *name)
}

func cmdImport(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	proj := fs.String("project", "", "Project name")
	env := fs.String("env", "dev", "Environment")
	file := fs.String("file", ".env", "Path to dotenv file")
	apply := fs.Bool("apply", false, "Apply changes (default is dry-run conflict preview)")
	_ = fs.Parse(args)
	if *proj == "" {
		dieIf(errors.New("usage: aura-secrets import --project <p> --env <e> --file .env [--apply]"))
	}
	raw, err := os.ReadFile(*file)
	dieIf(err)

	v := openAndUnlock(ctx)
	defer v.Close()

	prev, err := v.ImportDotEnv(ctx, *proj, *env, string(raw), *apply)
	dieIf(err)
	mode := "DRY-RUN PREVIEW (pass --apply to write)"
	if prev.Applied {
		mode = "IMPORTED"
	}
	fmt.Printf("%s for %s/%s:\n", mode, *proj, *env)
	fmt.Printf("  Added (%d):     %s\n", len(prev.Added), strings.Join(prev.Added, ", "))
	fmt.Printf("  Updated (%d):   %s\n", len(prev.Updated), strings.Join(prev.Updated, ", "))
	fmt.Printf("  Unchanged (%d): %s\n", len(prev.Unchanged), strings.Join(prev.Unchanged, ", "))
}

func cmdRun(ctx context.Context, args []string) {
	var flagArgs, childArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			childArgs = args[i+1:]
			break
		}
	}
	if len(childArgs) == 0 {
		dieIf(errors.New("usage: aura-secrets run --project <p> --env <e> -- <cmd> [args...]"))
	}
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	proj := fs.String("project", "", "Project name")
	env := fs.String("env", "dev", "Environment")
	_ = fs.Parse(flagArgs)
	if *proj == "" {
		dieIf(errors.New("--project is required"))
	}

	// Prefer the unlocked local Unix socket daemon; fall back to direct prompt unlock if not running.
	var envMap map[string]string
	cli := client.NewSocketClient(socketPath())
	if m, err := cli.ExportEnv(ctx, *proj, *env); err == nil {
		envMap = m
	} else if errors.Is(err, client.ErrLocked) {
		dieIf(errors.New("vault daemon is locked; run `aura-secrets unlock` first"))
	} else {
		v := openAndUnlock(ctx)
		m, mErr := v.ExportEnvMap(ctx, *proj, *env)
		_ = v.Close()
		dieIf(mErr)
		envMap = m
	}

	// Launch child directly (never via a shell), overlaying only approved project/env keys.
	merged := mergeEnv(os.Environ(), envMap)
	cmd := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
	cmd.Env = merged
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		dieIf(err)
	}
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			if _, replaced := overrides[kv[:eq]]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func cmdGen(args []string) {
	if len(args) < 1 {
		dieIf(errors.New("usage: aura-secrets gen token|password|ssh-key"))
	}
	switch args[0] {
	case "token":
		t, err := cryptostore.GenerateToken(32)
		dieIf(err)
		fmt.Println(t)
	case "password":
		p, err := cryptostore.GeneratePassword(24)
		dieIf(err)
		fmt.Println(p)
	case "ssh-key":
		kp, err := cryptostore.GenerateEd25519SSHKeyPair("aura-secrets")
		dieIf(err)
		fmt.Printf("Fingerprint: %s\nPublic Key:\n%s\n\nPrivate Key:\n%s", kp.Fingerprint, kp.PublicKey, kp.PrivateKeyPEM)
	default:
		dieIf(fmt.Errorf("unknown gen target %q", args[0]))
	}
}

func cmdBackup(ctx context.Context, args []string) {
	if len(args) < 1 {
		dieIf(errors.New("usage: aura-secrets backup run|verify|restore ..."))
	}
	switch args[0] {
	case "run":
		fs := flag.NewFlagSet("backup run", flag.ExitOnError)
		out := fs.String("out", filepath.Join(defaultDataDir(), "backups", fmt.Sprintf("vault-%s.aura-sec.enc", time.Now().UTC().Format("20060102T150405Z"))), "Output encrypted archive path")
		_ = fs.Parse(args[1:])
		v, err := vault.Open(ctx, vaultPath())
		dieIf(err)
		defer v.Close()
		recKey, err := readSecretPrompt("Offline recovery key (AURASEC-REC-...): ")
		dieIf(err)
		meta, err := backup.CreateVaultBackup(ctx, v, recKey, *out)
		dieIf(err)
		fmt.Printf("Backup created: %s (%d bytes, snapshot=%s)\n", *out, meta.BundleBytes, meta.SnapshotID)

	case "verify":
		fs := flag.NewFlagSet("backup verify", flag.ExitOnError)
		file := fs.String("file", "", "Encrypted backup file path")
		_ = fs.Parse(args[1:])
		if *file == "" {
			dieIf(errors.New("--file is required"))
		}
		recKey, err := readSecretPrompt("Offline recovery key (AURASEC-REC-...): ")
		dieIf(err)
		meta, err := backup.VerifyVaultBackup(*file, recKey)
		dieIf(err)
		fmt.Printf("VERIFIED snapshot=%s sha256=%s db_bytes=%d\n", meta.SnapshotID, meta.DBSHA256, meta.DBSizeBytes)

	case "restore":
		fs := flag.NewFlagSet("backup restore", flag.ExitOnError)
		file := fs.String("file", "", "Encrypted backup file path")
		target := fs.String("target", "", "New target vault.db path (must not exist)")
		_ = fs.Parse(args[1:])
		if *file == "" || *target == "" {
			dieIf(errors.New("--file and --target are required"))
		}
		recKey, err := readSecretPrompt("Offline recovery key (AURASEC-REC-...): ")
		dieIf(err)
		meta, err := backup.RestoreVaultBackup(ctx, *file, recKey, *target)
		dieIf(err)
		fmt.Printf("Restored snapshot=%s to %s (%d bytes)\n", meta.SnapshotID, *target, meta.DBSizeBytes)

	default:
		dieIf(fmt.Errorf("unknown backup subcommand %q", args[0]))
	}
}

func cmdDeploy(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	server := fs.String("server", "", "SSH host or ~/.ssh/config alias (e.g. aura-server-438)")
	app := fs.String("app", "", "Target app name on aura-server (defaults to --project)")
	proj := fs.String("project", "", "Vault project name")
	env := fs.String("env", "prod", "Vault environment")
	dataDir := fs.String("data-dir", "/var/lib/aura-server", "Remote aurad data directory")
	apply := fs.Bool("apply", false, "Push secrets over SSH stdin (default is key-only preview)")
	_ = fs.Parse(args)
	if *server == "" || *proj == "" {
		dieIf(errors.New("usage: aura-secrets deploy --server <ssh-alias> --project <p> --env <e> [--app <app>] [--apply]"))
	}
	targetApp := *app
	if targetApp == "" {
		targetApp = *proj
	}

	v := openAndUnlock(ctx)
	defer v.Close()

	if !*apply {
		prev, err := delivery.PreviewAuraServer(ctx, v, *server, targetApp, *proj, *env)
		dieIf(err)
		fmt.Printf("DRY-RUN PREVIEW (pass --apply to push over SSH stdin to %s):\n", prev.Server)
		fmt.Printf("  App: %s | Source: %s/%s | Keys (%d): %s\n", prev.App, prev.Project, prev.Env, len(prev.Keys), strings.Join(prev.Keys, ", "))
		return
	}

	prev, out, err := delivery.DeployToAuraServer(ctx, v, *server, targetApp, *proj, *env, *dataDir, nil)
	dieIf(err)
	fmt.Printf("Deployed %d scoped keys (%s/%s) to %s/%s\n", len(prev.Keys), prev.Project, prev.Env, prev.Server, prev.App)
	if out != "" {
		fmt.Println(out)
	}
}

func cmdProvider(ctx context.Context, args []string) {
	if len(args) < 2 || args[0] != "digitalocean" {
		dieIf(errors.New("usage: aura-secrets provider digitalocean spaces-create|ssh-register ..."))
	}
	switch args[1] {
	case "spaces-create":
		fs := flag.NewFlagSet("provider digitalocean spaces-create", flag.ExitOnError)
		proj := fs.String("project", "", "Vault project to save the created key into")
		env := fs.String("env", "prod", "Vault environment")
		name := fs.String("name", "", "Spaces key name")
		bucket := fs.String("bucket", "", "Target DigitalOcean Spaces bucket")
		perm := fs.String("permission", "read", "Bucket grant permission (read or readwrite)")
		tokenRef := fs.String("do-token-project", "digitalocean", "Vault project storing DO_API_TOKEN (or prompts)")
		_ = fs.Parse(args[2:])
		if *proj == "" || *name == "" || *bucket == "" {
			dieIf(errors.New("usage: aura-secrets provider digitalocean spaces-create --project <p> --env <e> --name <n> --bucket <b> [--permission read|readwrite]"))
		}
		v := openAndUnlock(ctx)
		defer v.Close()

		var pat string
		if sec, err := v.GetSecret(ctx, *tokenRef, "admin", "DO_API_TOKEN"); err == nil {
			pat = string(sec.Value)
		} else {
			pat, err = readSecretPrompt("DigitalOcean API Token: ")
			dieIf(err)
		}
		doCli, err := digitalocean.New(pat)
		dieIf(err)
		key, err := doCli.CreateSpacesKey(ctx, *name, []digitalocean.SpacesGrant{{Bucket: *bucket, Permission: *perm}})
		dieIf(err)

		if _, err := v.SetSecret(ctx, *proj, *env, "digitalocean", "SPACES_ACCESS_KEY", vault.KindText, []byte(key.AccessKey)); err != nil {
			dieIf(fmt.Errorf("created DO Spaces key %s but failed saving access key to vault (manual cleanup required): %w", key.AccessKey, err))
		}
		if _, err := v.SetSecret(ctx, *proj, *env, "digitalocean", "SPACES_SECRET_KEY", vault.KindText, []byte(key.SecretKey)); err != nil {
			dieIf(fmt.Errorf("created DO Spaces key %s but failed saving secret key to vault (manual cleanup required): %w", key.AccessKey, err))
		}
		fmt.Printf("Provisioned & saved Spaces key %q (access_key=%s, bucket=%s, permission=%s) into %s/%s\n", key.Name, key.AccessKey, *bucket, *perm, *proj, *env)

	case "ssh-register":
		fs := flag.NewFlagSet("provider digitalocean ssh-register", flag.ExitOnError)
		proj := fs.String("project", "infra", "Vault project to store the generated private/public SSH key")
		env := fs.String("env", "prod", "Vault environment")
		name := fs.String("name", "", "SSH key name in DigitalOcean")
		_ = fs.Parse(args[2:])
		if *name == "" {
			dieIf(errors.New("usage: aura-secrets provider digitalocean ssh-register --name <key-name> [--project infra] [--env prod]"))
		}
		v := openAndUnlock(ctx)
		defer v.Close()

		kp, err := cryptostore.GenerateEd25519SSHKeyPair(*name)
		dieIf(err)
		pat, err := readSecretPrompt("DigitalOcean API Token: ")
		dieIf(err)
		doCli, err := digitalocean.New(pat)
		dieIf(err)
		reg, err := doCli.RegisterSSHPublicKey(ctx, *name, kp.PublicKey)
		dieIf(err)

		_, err = v.SetSecret(ctx, *proj, *env, "ssh", *name+"_PRIVATE_KEY", vault.KindMultiline, []byte(kp.PrivateKeyPEM))
		dieIf(err)
		_, err = v.SetSecret(ctx, *proj, *env, "ssh", *name+"_PUBLIC_KEY", vault.KindText, []byte(kp.PublicKey))
		dieIf(err)
		fmt.Printf("Generated Ed25519 pair and registered public key on DigitalOcean (id=%d, fingerprint=%s)\n", reg.ID, reg.Fingerprint)

	default:
		dieIf(fmt.Errorf("unknown digitalocean subcommand %q", args[1]))
	}
}

func cmdAudit(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	limit := fs.Int("limit", 30, "Max events")
	_ = fs.Parse(args)
	v, err := vault.Open(ctx, vaultPath())
	dieIf(err)
	defer v.Close()
	events, err := v.ListAudit(ctx, *limit)
	dieIf(err)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tACTION\tPROJECT/ENV\tTARGET\tOUTCOME\tDETAIL")
	for _, e := range events {
		scope := strings.Trim(e.Project+"/"+e.Env, "/")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.CreatedAt, e.Action, scope, e.Target, e.Outcome, e.Detail)
	}
	_ = tw.Flush()
	_ = bufio.NewReader(nil)
}

func dieIf(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `aura-secrets — Local-first encrypted secrets vault & CLI

Usage:
  aura-secrets init
  aura-secrets unlock [--idle-lock 15m]
  aura-secrets lock | status
  aura-secrets set --project <p> --env <e> --name <KEY>
  aura-secrets get --project <p> --env <e> --name <KEY> [--reveal]
  aura-secrets list [--project <p>] [--env <e>] [--search <q>]
  aura-secrets delete --project <p> --env <e> --name <KEY>
  aura-secrets import --project <p> --env <e> --file .env [--apply]
  aura-secrets run --project <p> --env <e> -- <command> [args...]
  aura-secrets gen token|password|ssh-key
  aura-secrets deploy --server <ssh-alias> --project <p> --env <e> [--app <app>] [--apply]
  aura-secrets provider digitalocean spaces-create|ssh-register ...
  aura-secrets backup run|verify|restore ...
  aura-secrets audit [--limit 30]`)
}
