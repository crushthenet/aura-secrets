# Aura Secrets — Product & Engineering Specification

Status: Proposed v1.0 | Audience: Cal and coding agents | Package: `aura-secrets`

## 1. Mission

A lightweight, local-first secrets manager for a solo developer operating multiple Go apps and VPSs. Centralize API credentials, SSH keys, database credentials and environment variables; provision supported credentials through provider APIs; deliver only necessary secrets to applications; and recover the entire vault after a desktop or server loss.

Aura Server replaces Aura Deploy and has its own Dokku-like deployment system with Caddy. Integrate with Aura Server, not the retired deploy package. Do not rebuild an enterprise secrets platform.

### Design decisions

- Go core + CLI; Wails desktop application on Linux; encrypted local SQLite storage.
- Local vault is authoritative initially. No public-facing service, shared database, or Redis required.
- Production deployments must continue running and restart when the desktop vault is locked/offline.
- Optional remote retrieval service is a separate later milestone, not a prerequisite.
- Use maintained crypto libraries/protocols, not a new encryption algorithm.
- No dependency on Aura Backup for vault recovery. Aura Backup may consume scoped secrets from this package.
- Reuse appropriate Aura Core facilities (configuration, logging, HTTP, errors) only after inspecting current package APIs. Keep core independently usable.

## 2. MVP features

1. Initialize, unlock, lock, and recover a local vault.
2. Organize secrets by project, environment (dev/staging/prod), and optional folder.
3. Create, edit, list, search, mask, reveal explicitly, and copy secrets; support multiline and binary attachments.
4. Import dotenv files with conflict preview; export encrypted bundles by default. Explicit plaintext export only with warning and restrictive permissions.
5. Run commands with a project/environment's approved environment variables without writing plaintext dotenv files.
6. Generate high-entropy tokens/passwords, Ed25519 SSH key pairs and random keyfiles locally using OS randomness.
7. Provision DigitalOcean Spaces credentials and register SSH public keys; test and revoke with confirmations.
8. Encrypt and back up vault snapshots locally and to an independent S3-compatible destination such as B2; support multiple destinations, retention, integrity checks and restore.
9. Deploy a scoped secret bundle to an authenticated Aura Server node over an established secure transport.
10. Record redacted local audit events; never record secret values.

Not MVP: multi-tenant SaaS, enterprise RBAC, SSO, Kubernetes, universal auto-rotation, distributed vault synchronization, arbitrary scripts/plugins with vault access, cloud KMS integration, password manager browser extension.

## 3. User workflows

### Everyday local development

- Unlock desktop vault with password or supported keyfile mode.
- Choose project and environment; import existing dotenv files or add individual values.
- Run `aura-secrets run --project aura-records --env dev -- go run .`.
- CLI contacts a local vault process through an owner-only Unix socket; no master password or unlocked key in command arguments.
- Launch the child directly (no shell by default), inject only allowlisted variables, avoid inherited conflicting values according to an explicit policy. Document that subprocesses can inspect their own secrets and that same-user/root processes or crash dumps may expose them.
- A locked vault rejects new requests; previously launched processes retain their supplied environment until stopped.

### Provision a cloud credential

1. Choose DigitalOcean connection, project/environment, bucket and least-privilege permission.
2. Preview requested operation and scope; confirm.
3. Provider creates access key and secret; capture once and persist in a single logical transaction.
4. Store provider resource ID, creation date, owner, scope, expiry if supplied, and last test status.
5. Test without destructive operations; present only masked identifiers.
6. On partial failure (remote key created, local save failed), attempt safe cleanup if available and report orphan resource ID for reconciliation. Never silently retry key creation.

### Server delivery

- Desktop user explicitly pushes a project/environment bundle to a particular server and app, or approves a deployment-time update.
- Use authenticated SSH (verify host key, dedicated restricted principal) and an Aura Server receiver. Do not send master key or provider admin credentials.
- Server stores only app-scoped values using host-local protected storage; use app-specific Linux permissions and a separately protected machine key/credential facility where possible. Never claim protection from compromised root.
- Deployments consume local approved configuration; offline desktop must not prevent container restart.
- Apply updates atomically; preserve previous bundle until health check passes and rollback if required. Keep only bounded encrypted versions. Avoid dumping container env, compose config, build args or command lines into logs; no build-time secret embedding.
- Delivery is an authenticated operation, not a public HTTP endpoint. Production data encryption keys and recovery credentials must not be gated solely on this desktop.

## 4. Security design

### Threat model

Protect against stolen database files, stolen backup objects, accidental leaks, unauthorized local users, unauthorized project requests and ordinary credential sprawl. An unlocked compromised desktop, root on a production host, malicious authorized subprocess or compromised provider is not fully protected by vault encryption. Minimize blast radius; document these limits. Treat secret names/metadata as potentially sensitive too.

### Encryption and unlocking

- Generate a random 256-bit vault data encryption key (DEK) using Go's crypto/rand. Separate it from unlock material. Use authenticated encryption (e.g. maintained Go AES-GCM or XChaCha20-Poly1305 implementation) with correctly generated unique nonces and versioned format; bind record ID, schema version, project/environment context as authenticated associated data.
- Use a supported, reviewed envelope-encryption pattern: encrypt records with DEK; wrap DEK with a key-encryption key (KEK). Never store unwrapped DEK or KEK with the DB.
- Password unlock: use Argon2id with unique random salt, calibrated memory/time costs on supported devices, minimum OWASP baseline, stored parameters and strict resource limits when parsing untrusted archives. Do not use fast unsalted hashes or direct passwords as keys.
- Keyfile unlock: generated random 32+ bytes, owner-only file, byte-exact. Use reviewed library key-wrap/KDF construction with domain separation. A user-selected file (audio/image/document) may be an optional compatibility mode, but warn that public/guessable or modified files are unsafe; recommend a random keyfile.
- Password + keyfile: require both in the same unlock slot using a reviewed, domain-separated combination/KDF; do not implement as two independent alternative slots and call it two-factor. Do not improvise concatenation/crypto protocols. If review is not ready, ship password unlock and separately reviewed recovery first, defer combined/custom file mode.
- Support a separately generated offline recovery key/recipient as an explicitly independent unlock path. Explain that recovery can bypass normal unlock requirements. Require confirmation and a recovery test at setup; recommend two secure recovery copies.
- Version all ciphertext/envelopes; reject corruption, incorrect unlock factors and unsupported versions safely. Password/keyfile changes rewrap DEK atomically. If a DEK is exposed, new DEK plus migration and credential rotation are needed; historical stolen backups cannot be un-stolen.
- Keep secrets in memory only as needed, lock on idle/explicit action, minimize copies, do best-effort clearing without promising Go GC zeroization. Avoid secrets in panic dumps, telemetry, tracing, temp files, clipboard history and debug logs. Mask by default, timed clipboard clear best-effort. Never auto-upload diagnostics containing vault data.
- Encrypt sensitive metadata or expose only minimal opaque IDs and structural fields. Use SQLite transactions, restrictive directory/file permissions (0700/0600), and consistent SQLite backup API or equivalent; no copying active DB without WAL handling.

### Authentication and authorization

- Local IPC socket restricted to owner; verify peer identity where supported. A socket connection alone does not bypass vault lock.
- For future remote service: TLS, scoped high-entropy per-machine tokens with expiration/revocation; store token verifiers (hash or keyed digest) not plaintext; constant-time verifier check, rate limiting and least privilege. Scope by project, environment, allowed keys and action. No wildcard admin token for app runtime. Admin UI never exposed anonymously; prefer private network.
- Separate credential provisioning/admin tokens from runtime credentials. Provider admin tokens normally stay desktop-only; never deliver them to app containers or AI agents. Audit actor, target, action and outcome without values. Agents receive approved operations or opaque references, not raw secrets.

## 5. Standalone vault backups

- Use transactional snapshot of the vault, including ciphertext, wrapped DEK slots, KDF parameters, schema version and necessary metadata. Export an authenticated encrypted archive using a maintained format/library (e.g. age with a separately managed recovery recipient; select and review before implementation). Encrypt before leaving computer. No plaintext staging on persistent disk.
- Archive includes enough information to recover on a fresh machine with documented recovery factors. Clearly distinguish vault unlock requirements and additional archive decryption requirements; test every required factor. Never include the corresponding plaintext recovery identities in archive.
- Trigger coalesced backup after committed changes and periodic daily backup when unlocked, plus manual backup. When locked, support copying already-authenticated ciphertext snapshots only if design can safely do so; show pending/stale state otherwise. Desktop asleep/offline means missed schedules; catch up on launch.
- Multiple sinks: local folder/USB and S3-compatible independent bucket (B2/R2/Spaces). Unique immutable snapshot IDs, upload temp/commit marker or equivalent, verify checksum and authenticated restore before marking verified. Remote backups use client-side encryption even over TLS.
- Defaults: keep daily 30, weekly 8, monthly 12 snapshots; adjustable, no deletion of last known-good snapshot, dry-run pruning and separate cleanup permission. Recommend immutable retention where supported.
- Independently store recovery key(s), storage access credentials and provider account recovery/MFA codes in an offline recovery kit or independent password manager. A key inside its own encrypted vault cannot unlock it.
- Restore to a new vault path by default; validate metadata/version, verify authenticated decryption, test unlock and record count; never overwrite current vault until explicit review and preservation of old state. Run restore drills periodically.

## 6. Provider architecture

Provider adapters implement capability discovery, list, create, test, revoke; rotation optional. All operations receive typed scope/config and context; sanitize error output; use fixed trusted API hosts, timeout, retry reads safely, avoid retrying non-idempotent creates blindly. Store credentials as secret references.

Initial DigitalOcean:
- Spaces keys: POST /v2/spaces/keys with explicitly selected bucket grant and minimal PAT scope; verify current response/schema and permission details. Read-only for backup source where possible; read/write can include delete; no full-account default.
- SSH: generate Ed25519 pair locally; register only public key via POST /v2/account/keys. Private key never transmitted to DigitalOcean. Registering a key at account level does not automatically install it on every existing droplet.
- Personal API token is manually created in provider control panel initially and imported securely; do not assume all providers support programmatic token issuance.
- Confirm destructive revocation, show dependencies, create/test/deploy replacement before revoking old credential. Do not auto-rotate initially.

Next adapters after verifying official APIs: Backblaze B2 application keys, Cloudflare R2, Neon database roles, GitHub deploy keys, Bunny provider credentials where authorized/supported. Unsupported operations must be visibly unavailable, not simulated.

## 7. Suggested data model and layout

Tables (logical schema): vault_meta, key_slots, projects, environments, secret_records (ciphertext, nonce, version), secret_versions (bounded encrypted history), provider_connections (secret refs), provider_credentials, machine_bindings, backup_destinations (secret refs), backup_runs, audit_events. Use opaque UUIDs; maintain referential integrity and migrations. Decide which metadata needs encryption during threat modeling.

```text
aura-secrets/
  cmd/aura-secrets/
  internal/vault/          # storage, unlock, lifecycle
  internal/cryptostore/    # narrowly scoped library adapters
  internal/ipc/
  internal/delivery/
  internal/backup/         # independent self-backup
  internal/providers/digitalocean/
  internal/audit/
  pkg/client/             # stable client / secret reference interface
  desktop/                # Wails UI, no persistent webview secrets
  docs/recovery.md
  tests/
```

Shared integration contract (agree with Aura Backup): SecretRef is an opaque typed project/env/name locator, never a value. Resolver(ctx, ref) returns secret bytes only to an authorized consumer; scope is enforced externally by local/host authorization, not caller-supplied labels. Also support environment or OS credential-file resolution so Backup can run independently. Avoid dependency cycle; put adapters in consumers or a tiny shared interface. Do not log refs if sensitive; delivery is separate from provisioning.

Illustrative CLI (not existing commands):
```sh
aura-secrets init
aura-secrets unlock
aura-secrets import --project aura-records --env dev --file .env
aura-secrets run --project aura-records --env dev -- go run .
aura-secrets provider create --provider digitalocean --project aura-records --env prod
aura-secrets deploy --server production --project aura-records --env prod
aura-secrets backup run
aura-secrets backup restore --snapshot ID --target /safe/new-vault
aura-secrets lock
```

Never accept passwords/secret values in argv; use protected input or file descriptors. CLI shows masked results by default.

## 8. Desktop UI

Lightweight Wails desktop app, light mode first. Sidebar: Projects, Providers, Servers, Backups, Settings. Locked screen: password/keyfile, explicit recovery flow. Project page: environment switcher, searchable secret name table, masked values, add/import, per-entry reveal/copy. Providers: connection authorization, supported operations, create credential with scope preview, test/revoke. Server delivery: choose target and show key names only + status. Backups: destination health, last successful/verified backup, retention, recovery drill and export. Avoid dashboard clutter, no secret values in notifications or UI persistence.

## 9. Implementation order & acceptance

Phase 0: inspect Aura Core/Server APIs, pin supported Go/Wails/SQLite versions, document threat model and crypto format, obtain independent security review before storing real production credentials.
Phase 1: encrypted vault, password unlock, recovery, CLI, import, local execution, local encrypted backups.
Phase 2: Wails UI, remote backup sink, recovery drill; reviewed random keyfile and combined unlock support.
Phase 3: DigitalOcean adapter and server-scoped secure delivery; integrate Aura Backup.
Phase 4: other providers, optional headless remote service only if needed (private access, independently recoverable, separate identities).

Required tests:
- Empty/wrong password, wrong/modified keyfile, combined-mode can't unlock with one factor, recovery path, corrupted/truncated/malicious archive, KDF resource bounds.
- Tampered ciphertext/AAD, nonce strategy, migrations, concurrent SQLite writes, interrupted rewrap/snapshot, locked vault refuses access.
- Search, import duplicate preview, multiline/binary values, environment isolation, redacted logs/argv, permissions.
- Unauthorized IPC user/remote machine, project scope violation, expired/revoked token (if remote mode), host key mismatch, replay/rollback handling.
- Fake provider API: create/test/revoke, one-time secret capture, orphan reconciliation, no admin creds in delivery.
- Fresh-machine B2/local restore using independent recovery kit; locked desktop VPS restart; failed deploy rolls back; corrupted backup does not overwrite vault.

Definition of done: a fresh Linux machine can restore the encrypted vault without original desktop, use a scoped development secret, deploy app-scoped configuration to Aura Server, and provision a test Spaces credential without secret leakage. Security review and successful restore drill are production gates.

## 10. References

- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- OWASP crypto: https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- OWASP password KDF: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- age: https://github.com/FiloSottile/age
- DigitalOcean Spaces keys: https://docs.digitalocean.com/reference/api/reference/spaces-keys/
- DigitalOcean SSH keys: https://docs.digitalocean.com/reference/api/reference/ssh-keys/
- Keyfile precedent: https://veracrypt.io/en/Keyfiles.html
