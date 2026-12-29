# `aura-secrets` — Local-First Encrypted Secrets Vault & CLI

Lightweight, local-first secrets manager for the Aura Stack.

## Phase 1 Capabilities

- **Envelope-Encrypted SQLite Vault (`internal/vault`, `internal/cryptostore`):**
  - Random 256-bit vault DEK (`crypto/rand`), AES-256-GCM per-record encryption with random 12-byte nonces and canonical AAD binding (`version|record_id|project_id|env_id|name`).
  - Argon2id password key slot (OWASP baseline, bounded KDF parameters) + independent offline recovery key (`AURASEC-REC-...`, HKDF-SHA256 domain-separated).
  - Bounded encrypted secret version history (`secret_versions`) and redacted local audit trail (`audit_events` — never logs secret values).
- **Local Dev Workflow (`cmd/aura-secrets`, `internal/ipc`):**
  - `init`, `unlock` (owner-only `0600` Unix socket with idle auto-lock), `lock`, `status`.
  - `set` (reads from hidden prompt/stdin — never `argv`), `get` (masked unless `--reveal`), `list`, `delete`.
  - `import --file .env` (dry-run conflict preview by default; `--apply` to write).
  - `run --project <p> --env <e> -- <cmd...>` (direct `exec.Command`, no shell, zero `.env` files on disk).
  - `gen token|password|ssh-key` (local OS-random tokens, passwords, and Ed25519 SSH key pairs).
- **Standalone Encrypted Backups (`internal/backup`):**
  - Consistent SQLite `VACUUM INTO` snapshot encrypted with AES-256-GCM (`AURASEC1`) using the offline recovery key; `verify` and non-destructive `restore` (refuses to overwrite live `vault.db`).
- **Scoped Server Delivery (`internal/delivery`):**
  - `deploy --server <ssh-alias> --project <p> --env <e> [--apply]` — dry-run key-only preview by default; streams only scoped app secrets over SSH stdin into `aura config set <app>` on `aura-server` (never puts secrets in `argv`, never pushes master keys or admin PATs).
- **DigitalOcean Provider Adapter (`internal/providers/digitalocean`):**
  - `provider digitalocean spaces-create` (bucket-scoped `read`/`readwrite` Spaces keys with one-time capture into the vault) and `provider digitalocean ssh-register` (generates Ed25519 pair locally, registers public key only).
- **Shared Contract (`pkg/client`):**
  - `SecretRef` (`project/env/name`) + `Resolver` interface with `FileResolver` (unattended VPS workers), `EnvResolver`, and `SocketClient` (local unlocked desktop daemon).

See [docs/recovery.md](docs/recovery.md) for offline recovery procedures.
