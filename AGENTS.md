# AGENTS.md — `github.com/crushthenet/aura-secrets`

Local-first encrypted secrets vault, CLI, and shared `pkg/client` `SecretRef`/`Resolver` contract.

## Core Security Rules

1. **Zero Secret Leakage:** Never accept passwords or secret values in CLI `argv`, never log secret values in `audit_events` or stderr, and never store unwrapped DEKs or KEKs in SQLite or JSON.
2. **Envelope Encryption + AAD:** Every secret record is encrypted with the 256-bit DEK using AES-256-GCM with a unique 12-byte nonce and canonical AAD binding `(version, record_id, project_id, env_id, name)`.
3. **KDF Resource Bounds:** Always enforce `KDFParams.Validate()` before running Argon2id on any slot or untrusted archive.
4. **Standalone Recovery:** Vault backups (`internal/backup`) use transactional `VACUUM INTO` snapshots encrypted with the offline recovery key and must never depend on `aura-backup`.
5. **Verification Gate:** Run `go vet ./...`, `go build ./...`, and `go test -race -count=1 ./...` after changes.
