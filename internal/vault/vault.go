package vault

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crushthenet/aura-core/platform/db"
	"github.com/crushthenet/aura-secrets/internal/cryptostore"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	SlotKindPassword = "password"
	SlotKindRecovery = "recovery"

	KindText      = "text"
	KindMultiline = "multiline"
	KindBinary    = "binary"

	maxRetainedVersions = 10
)

var (
	ErrVaultLocked       = errors.New("vault: locked (unlock required)")
	ErrAlreadyInit       = errors.New("vault: already initialized")
	ErrNotInitialized    = errors.New("vault: not initialized (run init first)")
	ErrUnlockFailed      = errors.New("vault: invalid unlock credentials")
	ErrNotFound          = errors.New("vault: record not found")
	ErrInvalidIdentifier = errors.New("vault: invalid project, environment, or secret name")
)

// SecretMeta is the masked, non-sensitive summary returned by ListSecrets.
type SecretMeta struct {
	ID        string `json:"id"`
	Project   string `json:"project"`
	Env       string `json:"env"`
	Folder    string `json:"folder,omitempty"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

// SecretValue includes the decrypted payload (only returned on explicit reveal / run).
type SecretValue struct {
	SecretMeta
	Value []byte `json:"-"`
}

// AuditEvent records redacted local operations without ever storing secret values.
type AuditEvent struct {
	ID        int64  `json:"id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Project   string `json:"project,omitempty"`
	Env       string `json:"env,omitempty"`
	Target    string `json:"target,omitempty"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail,omitempty"`
	CreatedAt string `json:"created_at"`
}

// Vault manages the encrypted local SQLite secrets store and in-memory DEK lifecycle.
type Vault struct {
	path      string
	db        *sql.DB
	kdfParams cryptostore.KDFParams

	mu  sync.RWMutex
	dek []byte
}

type OpenOption func(*Vault)

// WithKDFParams overrides the default Argon2id parameters (primarily for fast unit tests).
func WithKDFParams(p cryptostore.KDFParams) OpenOption {
	return func(v *Vault) { v.kdfParams = p }
}

// Open opens (or creates) the SQLite vault database at dbPath with 0700/0600 permissions,
// WAL mode, foreign keys, and embedded migrations.
func Open(ctx context.Context, dbPath string, opts ...OpenOption) (*Vault, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("vault: mkdir: %w", err)
		}
	}

	conn, err := db.Open(ctx, db.Config{
		Driver:       "sqlite",
		DSN:          dbPath,
		MaxOpenConns: 1,
		MaxIdleConns: 1,
	})
	if err != nil {
		return nil, err
	}

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=FULL;",
	} {
		if _, err := conn.ExecContext(ctx, pragma); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("vault: %s: %w", pragma, err)
		}
	}

	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := db.Migrate(ctx, conn, sub, db.MigrateOptions{Dialect: db.DialectQuestion}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vault: migrate: %w", err)
	}

	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		_ = os.Chmod(dbPath, 0o600)
	}

	v := &Vault{
		path:      dbPath,
		db:        conn,
		kdfParams: cryptostore.DefaultKDFParams(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v, nil
}

func (v *Vault) Path() string { return v.path }

func (v *Vault) Close() error {
	v.Lock()
	return v.db.Close()
}

func (v *Vault) IsUnlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.dek) == cryptostore.DEKBytes
}

// IsInitialized reports whether the vault has been initialized with key slots.
func (v *Vault) IsInitialized(ctx context.Context) (bool, error) {
	var count int
	err := v.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vault_meta`).Scan(&count)
	return count > 0, err
}

// Lock wipes the in-memory DEK and refuses all secret reads/writes until unlocked again.
func (v *Vault) Lock() {
	v.mu.Lock()
	if len(v.dek) > 0 {
		cryptostore.ZeroBytes(v.dek)
		v.dek = nil
	}
	v.mu.Unlock()
	_ = v.addAudit(context.Background(), "operator", "vault.lock", "", "", "", "ok", "")
}

// Init initializes a brand-new vault with a password slot and an independent offline recovery key slot.
// The formatted recovery key is returned ONCE and never stored in plaintext.
func (v *Vault) Init(ctx context.Context, password string) (recoveryKey string, err error) {
	if strings.TrimSpace(password) == "" {
		return "", cryptostore.ErrInvalidKey
	}
	initd, err := v.IsInitialized(ctx)
	if err != nil {
		return "", err
	}
	if initd {
		return "", ErrAlreadyInit
	}

	dek, err := cryptostore.GenerateDEK()
	if err != nil {
		return "", err
	}

	// 1. Password slot (Argon2id)
	pwSalt, err := cryptostore.RandomBytes(cryptostore.SaltBytes)
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	pwKEK, err := cryptostore.DerivePasswordKEK(password, pwSalt, v.kdfParams)
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	defer cryptostore.ZeroBytes(pwKEK)

	pwSlotID := newID("slot")
	pwWrapped, pwNonce, err := cryptostore.Seal(pwKEK, dek, cryptostore.SlotAAD(pwSlotID, SlotKindPassword))
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	kdfJSON, _ := json.Marshal(v.kdfParams)

	// 2. Offline recovery key slot (HKDF-SHA256)
	recFormatted, recRaw, err := cryptostore.GenerateRecoveryKey()
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	defer cryptostore.ZeroBytes(recRaw)

	recSalt, err := cryptostore.RandomBytes(cryptostore.SaltBytes)
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	recKEK, err := cryptostore.DeriveDomainKEK(recRaw, recSalt, "recovery-slot")
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	defer cryptostore.ZeroBytes(recKEK)

	recSlotID := newID("slot")
	recWrapped, recNonce, err := cryptostore.Seal(recKEK, dek, cryptostore.SlotAAD(recSlotID, SlotKindRecovery))
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}

	now := nowUTC()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_meta (id, schema_version, created_at, updated_at) VALUES (1, 1, ?, ?)`,
		now, now,
	); err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO key_slots (id, kind, label, kdf_params_json, salt, wrapped_dek, nonce, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		pwSlotID, SlotKindPassword, "primary", string(kdfJSON), pwSalt, pwWrapped, pwNonce, now,
	); err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO key_slots (id, kind, label, kdf_params_json, salt, wrapped_dek, nonce, created_at)
		 VALUES (?, ?, ?, '', ?, ?, ?, ?)`,
		recSlotID, SlotKindRecovery, "offline-recovery", recSalt, recWrapped, recNonce, now,
	); err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}
	if err := tx.Commit(); err != nil {
		cryptostore.ZeroBytes(dek)
		return "", err
	}

	v.mu.Lock()
	v.dek = dek
	v.mu.Unlock()
	_ = v.addAudit(ctx, "operator", "vault.init", "", "", "", "ok", "password + recovery slots created")
	return recFormatted, nil
}

// UnlockWithPassword unwraps the DEK from the password key slot using Argon2id.
func (v *Vault) UnlockWithPassword(ctx context.Context, password string) error {
	if strings.TrimSpace(password) == "" {
		_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindPassword, "denied", "empty password")
		return ErrUnlockFailed
	}
	var slotID, kdfJSON string
	var salt, wrapped, nonce []byte
	err := v.db.QueryRowContext(ctx,
		`SELECT id, kdf_params_json, salt, wrapped_dek, nonce FROM key_slots WHERE kind = ? LIMIT 1`,
		SlotKindPassword,
	).Scan(&slotID, &kdfJSON, &salt, &wrapped, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotInitialized
	}
	if err != nil {
		return err
	}

	var params cryptostore.KDFParams
	if err := json.Unmarshal([]byte(kdfJSON), &params); err != nil {
		return fmt.Errorf("vault: corrupt kdf params: %w", err)
	}
	kek, err := cryptostore.DerivePasswordKEK(password, salt, params)
	if err != nil {
		return err
	}
	defer cryptostore.ZeroBytes(kek)

	dek, err := cryptostore.Open(kek, wrapped, nonce, cryptostore.SlotAAD(slotID, SlotKindPassword))
	if err != nil {
		_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindPassword, "denied", "invalid password")
		return ErrUnlockFailed
	}

	v.mu.Lock()
	if len(v.dek) > 0 {
		cryptostore.ZeroBytes(v.dek)
	}
	v.dek = dek
	v.mu.Unlock()
	_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindPassword, "ok", "")
	return nil
}

// UnlockWithRecoveryKey unwraps the DEK from the offline recovery slot.
func (v *Vault) UnlockWithRecoveryKey(ctx context.Context, formattedKey string) error {
	recRaw, err := cryptostore.ParseRecoveryKey(formattedKey)
	if err != nil {
		_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindRecovery, "denied", "invalid format")
		return ErrUnlockFailed
	}
	defer cryptostore.ZeroBytes(recRaw)

	var slotID string
	var salt, wrapped, nonce []byte
	err = v.db.QueryRowContext(ctx,
		`SELECT id, salt, wrapped_dek, nonce FROM key_slots WHERE kind = ? LIMIT 1`,
		SlotKindRecovery,
	).Scan(&slotID, &salt, &wrapped, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotInitialized
	}
	if err != nil {
		return err
	}

	kek, err := cryptostore.DeriveDomainKEK(recRaw, salt, "recovery-slot")
	if err != nil {
		return err
	}
	defer cryptostore.ZeroBytes(kek)

	dek, err := cryptostore.Open(kek, wrapped, nonce, cryptostore.SlotAAD(slotID, SlotKindRecovery))
	if err != nil {
		_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindRecovery, "denied", "invalid recovery key")
		return ErrUnlockFailed
	}

	v.mu.Lock()
	if len(v.dek) > 0 {
		cryptostore.ZeroBytes(v.dek)
	}
	v.dek = dek
	v.mu.Unlock()
	_ = v.addAudit(ctx, "operator", "vault.unlock", "", "", SlotKindRecovery, "ok", "")
	return nil
}

// ChangePassword atomically rewraps the unlocked DEK under a new Argon2id password slot.
func (v *Vault) ChangePassword(ctx context.Context, newPassword string) error {
	if strings.TrimSpace(newPassword) == "" {
		return cryptostore.ErrInvalidKey
	}
	dek, err := v.requireDEK()
	if err != nil {
		return err
	}

	salt, err := cryptostore.RandomBytes(cryptostore.SaltBytes)
	if err != nil {
		return err
	}
	kek, err := cryptostore.DerivePasswordKEK(newPassword, salt, v.kdfParams)
	if err != nil {
		return err
	}
	defer cryptostore.ZeroBytes(kek)

	slotID := newID("slot")
	wrapped, nonce, err := cryptostore.Seal(kek, dek, cryptostore.SlotAAD(slotID, SlotKindPassword))
	if err != nil {
		return err
	}
	kdfJSON, _ := json.Marshal(v.kdfParams)
	now := nowUTC()

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM key_slots WHERE kind = ?`, SlotKindPassword); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO key_slots (id, kind, label, kdf_params_json, salt, wrapped_dek, nonce, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		slotID, SlotKindPassword, "primary", string(kdfJSON), salt, wrapped, nonce, now,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vault_meta SET updated_at = ? WHERE id = 1`, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_ = v.addAudit(ctx, "operator", "vault.password_change", "", "", "", "ok", "DEK rewrapped")
	return nil
}

// SetSecret creates or updates an encrypted secret record, preserving bounded version history.
func (v *Vault) SetSecret(ctx context.Context, project, env, folder, name, kind string, value []byte) (SecretMeta, error) {
	dek, err := v.requireDEK()
	if err != nil {
		return SecretMeta{}, err
	}
	project, env, name = strings.TrimSpace(project), strings.TrimSpace(env), strings.TrimSpace(name)
	if project == "" || env == "" || name == "" {
		return SecretMeta{}, ErrInvalidIdentifier
	}
	if kind == "" {
		if strings.Contains(string(value), "\n") {
			kind = KindMultiline
		} else {
			kind = KindText
		}
	}

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return SecretMeta{}, err
	}
	defer tx.Rollback()

	projID, err := ensureProjectTx(ctx, tx, project)
	if err != nil {
		return SecretMeta{}, err
	}
	envID, err := ensureEnvTx(ctx, tx, projID, env)
	if err != nil {
		return SecretMeta{}, err
	}

	now := nowUTC()
	var existingID string
	var existingVer int
	err = tx.QueryRowContext(ctx,
		`SELECT id, version FROM secret_records WHERE project_id = ? AND env_id = ? AND name = ?`,
		projID, envID, name,
	).Scan(&existingID, &existingVer)

	recID := existingID
	nextVer := existingVer + 1
	isNew := errors.Is(err, sql.ErrNoRows)
	if isNew {
		recID = newID("sec")
		nextVer = 1
	} else if err != nil {
		return SecretMeta{}, err
	}

	aad := cryptostore.RecordAAD(cryptostore.CipherVersion, recID, projID, envID, name)
	ct, nonce, err := cryptostore.Seal(dek, value, aad)
	if err != nil {
		return SecretMeta{}, err
	}

	if isNew {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO secret_records (id, project_id, env_id, folder, name, kind, ciphertext, nonce, version, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			recID, projID, envID, strings.TrimSpace(folder), name, kind, ct, nonce, nextVer, now, now,
		)
	} else {
		_, err = tx.ExecContext(ctx,
			`UPDATE secret_records SET folder = ?, kind = ?, ciphertext = ?, nonce = ?, version = ?, updated_at = ? WHERE id = ?`,
			strings.TrimSpace(folder), kind, ct, nonce, nextVer, now, recID,
		)
	}
	if err != nil {
		return SecretMeta{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO secret_versions (id, record_id, version, ciphertext, nonce, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		newID("sver"), recID, nextVer, ct, nonce, now,
	); err != nil {
		return SecretMeta{}, err
	}
	_, _ = tx.ExecContext(ctx,
		`DELETE FROM secret_versions WHERE record_id = ? AND id NOT IN (
			SELECT id FROM secret_versions WHERE record_id = ? ORDER BY version DESC LIMIT ?
		)`,
		recID, recID, maxRetainedVersions,
	)

	if err := tx.Commit(); err != nil {
		return SecretMeta{}, err
	}

	_ = v.addAudit(ctx, "operator", "secret.set", project, env, name, "ok", fmt.Sprintf("v%d (%s)", nextVer, kind))
	return SecretMeta{
		ID: recID, Project: project, Env: env, Folder: strings.TrimSpace(folder),
		Name: name, Kind: kind, Version: nextVer, UpdatedAt: now,
	}, nil
}

// GetSecret decrypts and returns a single secret value.
func (v *Vault) GetSecret(ctx context.Context, project, env, name string) (SecretValue, error) {
	dek, err := v.requireDEK()
	if err != nil {
		return SecretValue{}, err
	}

	var recID, projID, envID, folder, kind, updatedAt string
	var ver int
	var ct, nonce []byte
	err = v.db.QueryRowContext(ctx,
		`SELECT r.id, r.project_id, r.env_id, r.folder, r.kind, r.ciphertext, r.nonce, r.version, r.updated_at
		 FROM secret_records r
		 JOIN projects p ON p.id = r.project_id
		 JOIN environments e ON e.id = r.env_id
		 WHERE p.name = ? AND e.name = ? AND r.name = ?`,
		project, env, name,
	).Scan(&recID, &projID, &envID, &folder, &kind, &ct, &nonce, &ver, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SecretValue{}, ErrNotFound
	}
	if err != nil {
		return SecretValue{}, err
	}

	aad := cryptostore.RecordAAD(cryptostore.CipherVersion, recID, projID, envID, name)
	plain, err := cryptostore.Open(dek, ct, nonce, aad)
	if err != nil {
		return SecretValue{}, err
	}
	_ = v.addAudit(ctx, "operator", "secret.get", project, env, name, "ok", "")
	return SecretValue{
		SecretMeta: SecretMeta{
			ID: recID, Project: project, Env: env, Folder: folder,
			Name: name, Kind: kind, Version: ver, UpdatedAt: updatedAt,
		},
		Value: plain,
	}, nil
}

// ListSecrets returns masked secret metadata filtered by optional project, env, and search substring.
func (v *Vault) ListSecrets(ctx context.Context, project, env, search string) ([]SecretMeta, error) {
	if _, err := v.requireDEK(); err != nil {
		return nil, err
	}
	query := `SELECT r.id, p.name, e.name, r.folder, r.name, r.kind, r.version, r.updated_at
		FROM secret_records r
		JOIN projects p ON p.id = r.project_id
		JOIN environments e ON e.id = r.env_id
		WHERE 1=1`
	var args []any
	if project != "" {
		query += ` AND p.name = ?`
		args = append(args, project)
	}
	if env != "" {
		query += ` AND e.name = ?`
		args = append(args, env)
	}
	if search != "" {
		query += ` AND (LOWER(r.name) LIKE ? OR LOWER(r.folder) LIKE ?)`
		like := "%" + strings.ToLower(search) + "%"
		args = append(args, like, like)
	}
	query += ` ORDER BY p.name ASC, e.name ASC, r.name ASC`

	rows, err := v.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretMeta
	for rows.Next() {
		var m SecretMeta
		if err := rows.Scan(&m.ID, &m.Project, &m.Env, &m.Folder, &m.Name, &m.Kind, &m.Version, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteSecret removes a secret record and its version history.
func (v *Vault) DeleteSecret(ctx context.Context, project, env, name string) error {
	if _, err := v.requireDEK(); err != nil {
		return err
	}
	res, err := v.db.ExecContext(ctx,
		`DELETE FROM secret_records WHERE id IN (
			SELECT r.id FROM secret_records r
			JOIN projects p ON p.id = r.project_id
			JOIN environments e ON e.id = r.env_id
			WHERE p.name = ? AND e.name = ? AND r.name = ?
		)`,
		project, env, name,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	_ = v.addAudit(ctx, "operator", "secret.delete", project, env, name, "ok", "")
	return nil
}

// ExportEnvMap returns decrypted KEY=VALUE pairs for a single project/environment (used by `run`).
func (v *Vault) ExportEnvMap(ctx context.Context, project, env string) (map[string]string, error) {
	dek, err := v.requireDEK()
	if err != nil {
		return nil, err
	}
	rows, err := v.db.QueryContext(ctx,
		`SELECT r.id, r.project_id, r.env_id, r.name, r.kind, r.ciphertext, r.nonce
		 FROM secret_records r
		 JOIN projects p ON p.id = r.project_id
		 JOIN environments e ON e.id = r.env_id
		 WHERE p.name = ? AND e.name = ?
		 ORDER BY r.name ASC`,
		project, env,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]string{}
	for rows.Next() {
		var recID, projID, envID, name, kind string
		var ct, nonce []byte
		if err := rows.Scan(&recID, &projID, &envID, &name, &kind, &ct, &nonce); err != nil {
			return nil, err
		}
		if kind == KindBinary {
			continue
		}
		plain, err := cryptostore.Open(dek, ct, nonce, cryptostore.RecordAAD(cryptostore.CipherVersion, recID, projID, envID, name))
		if err != nil {
			return nil, err
		}
		out[name] = string(plain)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = v.addAudit(ctx, "operator", "secret.export_env", project, env, "", "ok", fmt.Sprintf("%d keys", len(out)))
	return out, nil
}

// ListAudit returns the most recent redacted local audit events.
func (v *Vault) ListAudit(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := v.db.QueryContext(ctx,
		`SELECT id, actor, action, project, env, target, outcome, detail, created_at
		 FROM audit_events ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Project, &e.Env, &e.Target, &e.Outcome, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VacuumInto writes a consistent transactional SQLite snapshot to destPath (safe under WAL).
func (v *Vault) VacuumInto(ctx context.Context, destPath string) error {
	escaped := strings.ReplaceAll(destPath, "'", "''")
	_, err := v.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s';", escaped))
	return err
}

func (v *Vault) requireDEK() ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.dek) != cryptostore.DEKBytes {
		return nil, ErrVaultLocked
	}
	return v.dek, nil
}

func (v *Vault) addAudit(ctx context.Context, actor, action, project, env, target, outcome, detail string) error {
	if v.db == nil {
		return nil
	}
	_, err := v.db.ExecContext(ctx,
		`INSERT INTO audit_events (actor, action, project, env, target, outcome, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		actor, action, project, env, target, outcome, detail, nowUTC(),
	)
	return err
}

func ensureProjectTx(ctx context.Context, tx *sql.Tx, name string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM projects WHERE name = ?`, name).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	id = newID("prj")
	_, err = tx.ExecContext(ctx, `INSERT INTO projects (id, name, created_at) VALUES (?, ?, ?)`, id, name, nowUTC())
	return id, err
}

func ensureEnvTx(ctx context.Context, tx *sql.Tx, projectID, name string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM environments WHERE project_id = ? AND name = ?`, projectID, name).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	id = newID("env")
	_, err = tx.ExecContext(ctx, `INSERT INTO environments (id, project_id, name, created_at) VALUES (?, ?, ?, ?)`, id, projectID, name, nowUTC())
	return id, err
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}
