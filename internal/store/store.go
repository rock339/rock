// Package store persists accounts, sessions, audit records, settings and API
// tokens in SQLite. It uses the pure-Go modernc.org/sqlite driver so rock
// keeps building with CGO_ENABLED=0 on Debian and OpenWrt.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ErrAlreadyInitialized is returned when the single-owner administrator slot
// is already taken.
var ErrAlreadyInitialized = errors.New("administrator already exists")

type Store struct {
	db   *sql.DB
	path string
}

// Open opens (and creates) the database at path. Use ":memory:" in tests.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("store: empty path")
	}
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("store: create state dir: %w", err)
		}
	}
	var dsn string
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	} else {
		dsn = "file::memory:?_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// The pure-Go driver serialises writes; one connection avoids SQLITE_BUSY
	// noise between the API goroutines.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Path returns the database path.
func (s *Store) Path() string { return s.path }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			recovery_hash TEXT NOT NULL DEFAULT '',
			must_change INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			csrf TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_seen INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			ip TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			revoked INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)`,
		`CREATE TABLE IF NOT EXISTS audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS audit_action ON audit(action)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			scope TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL,
			last_used INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS login_failures (
			username TEXT NOT NULL,
			ip TEXT NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			first_at INTEGER NOT NULL,
			last_at INTEGER NOT NULL,
			locked_until INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (username, ip)
		)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
	}
	return nil
}

// User is an account row.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string
	RecoveryHash string
	MustChange   bool
	CreatedAt    int64
	UpdatedAt    int64
}

func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash, recoveryHash string) (*User, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, recovery_hash, role, created_at, updated_at)
		 VALUES (?, ?, ?, 'admin', ?, ?)`, username, passwordHash, recoveryHash, now, now)
	if err != nil {
		return nil, fmt.Errorf("store: create user: %w", err)
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

// CreateFirstUser atomically creates the sole administrator. Concurrent setup
// requests race at the SQL layer instead of through a check-then-insert gap.
func (s *Store) CreateFirstUser(ctx context.Context, username, passwordHash, recoveryHash string) (*User, error) {
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, recovery_hash, role, created_at, updated_at)
		 SELECT ?, ?, ?, 'admin', ?, ?
		 WHERE NOT EXISTS (SELECT 1 FROM users)`, username, passwordHash, recoveryHash, now, now)
	if err != nil {
		return nil, fmt.Errorf("store: create user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrAlreadyInitialized
	}
	id, _ := res.LastInsertId()
	return s.UserByID(ctx, id)
}

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, recovery_hash, must_change, created_at, updated_at
		 FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func (s *Store) UserByName(ctx context.Context, name string) (*User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, recovery_hash, must_change, created_at, updated_at
		 FROM users WHERE username = ?`, name)
	return scanUser(row)
}

type rowScanner interface{ Scan(dest ...any) error }

func scanUser(row rowScanner) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.RecoveryHash,
		&u.MustChange, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) UpdatePassword(ctx context.Context, id int64, hash string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, hash, time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateRecovery(ctx context.Context, id int64, hash string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET recovery_hash = ?, updated_at = ? WHERE id = ?`, hash, time.Now().Unix(), id)
	return err
}

// Session is a persisted login session. TokenHash is sha256(token).
type Session struct {
	ID        string
	UserID    int64
	Username  string
	TokenHash string
	CSRF      string
	CreatedAt int64
	LastSeen  int64
	ExpiresAt int64
	IP        string
	UserAgent string
	Revoked   bool
}

func (s *Store) CreateSession(ctx context.Context, id string, userID int64, tokenHash, csrf, ip, ua string, created, expires int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, token_hash, csrf, created_at, last_seen, expires_at, ip, user_agent)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, userID, tokenHash, csrf, created, created, expires, ip, ua)
	return err
}

func (s *Store) SessionByHash(ctx context.Context, tokenHash string) (*Session, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT s.id, s.user_id, u.username, s.token_hash, s.csrf, s.created_at, s.last_seen,
		        s.expires_at, s.ip, s.user_agent, s.revoked
		 FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ?`, tokenHash)
	return scanSession(row)
}

func scanSession(row rowScanner) (*Session, error) {
	var v Session
	err := row.Scan(&v.ID, &v.UserID, &v.Username, &v.TokenHash, &v.CSRF, &v.CreatedAt,
		&v.LastSeen, &v.ExpiresAt, &v.IP, &v.UserAgent, &v.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// TouchSession records activity and slides the expiry window.
func (s *Store) TouchSession(ctx context.Context, id string, now, expires int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ?, expires_at = ? WHERE id = ?`, now, expires, id)
	return err
}

func (s *Store) RevokeSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked = 1 WHERE id = ?`, id)
	return err
}

// RevokeUserSessions revokes every session of userID except keepID.
func (s *Store) RevokeUserSessions(ctx context.Context, userID int64, keepID string) error {
	if keepID == "" {
		_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked = 1 WHERE user_id = ?`, userID)
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id <> ?`, userID, keepID)
	return err
}

func (s *Store) ListSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.user_id, u.username, s.token_hash, s.csrf, s.created_at, s.last_seen,
		        s.expires_at, s.ip, s.user_agent, s.revoked
		 FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.user_id = ? ORDER BY s.created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Session
	for rows.Next() {
		v, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

// PurgeExpired removes sessions that expired before cutoff.
func (s *Store) PurgeExpired(ctx context.Context, cutoff int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ? OR revoked = 1`, cutoff)
	return err
}

// AuditRecord is one audit entry.
type AuditRecord struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	IP     string `json:"ip"`
}

func (s *Store) AppendAudit(ctx context.Context, actor, action, target, detail, ip string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().Unix(), actor, action, target, detail, ip)
	return err
}

// ListAudit returns records newest first, id < before when before > 0.
func (s *Store) ListAudit(ctx context.Context, limit int, before int64, action string) ([]AuditRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, ts, actor, action, target, detail, ip FROM audit WHERE 1 = 1`
	var args []any
	if before > 0 {
		q += ` AND id < ?`
		args = append(args, before)
	}
	if action != "" {
		q += ` AND action = ?`
		args = append(args, action)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AuditRecord
	for rows.Next() {
		var v AuditRecord
		if err := rows.Scan(&v.ID, &v.TS, &v.Actor, &v.Action, &v.Target, &v.Detail, &v.IP); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) Setting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, time.Now().Unix())
	return err
}

// APIToken is a long-lived token row. Plain tokens are never stored.
type APIToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Scope      string `json:"scope"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

func (s *Store) CreateToken(ctx context.Context, id string, userID int64, name, scope, hash string, created int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (id, user_id, name, scope, token_hash, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`, id, userID, name, scope, hash, created)
	return err
}

func (s *Store) TokenByHash(ctx context.Context, hash string) (*APIToken, int64, error) {
	var t APIToken
	var userID int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, name, scope, created_at, last_used FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&t.ID, &userID, &t.Name, &t.Scope, &t.CreatedAt, &t.LastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	return &t, userID, nil
}

func (s *Store) TouchToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used = ? WHERE id = ?`, time.Now().Unix(), id)
	return err
}

func (s *Store) ListTokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, scope, created_at, last_used FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.Scope, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteToken(ctx context.Context, userID int64, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// FailureState is the login throttle state for one (username, ip) pair.
type FailureState struct {
	Count       int
	LockedUntil int64
}

func (s *Store) Failures(ctx context.Context, username, ip string) (FailureState, error) {
	var f FailureState
	err := s.db.QueryRowContext(ctx,
		`SELECT count, locked_until FROM login_failures WHERE username = ? AND ip = ?`, username, ip).
		Scan(&f.Count, &f.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return FailureState{}, nil
	}
	return f, err
}

// RecordFailure increments the counter and locks the pair when it reaches max.
func (s *Store) RecordFailure(ctx context.Context, username, ip string, max int, lock time.Duration) (FailureState, error) {
	now := time.Now().Unix()
	f, err := s.Failures(ctx, username, ip)
	if err != nil {
		return FailureState{}, err
	}
	f.Count++
	if max > 0 && f.Count >= max {
		f.LockedUntil = now + int64(lock/time.Second)
		f.Count = 0
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO login_failures (username, ip, count, first_at, last_at, locked_until)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(username, ip) DO UPDATE SET
		   count = excluded.count, last_at = excluded.last_at, locked_until = excluded.locked_until`,
		username, ip, f.Count, now, now, f.LockedUntil)
	return f, err
}

func (s *Store) ClearFailures(ctx context.Context, username, ip string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_failures WHERE username = ? AND ip = ?`, username, ip)
	return err
}

// NormalizeUsername lower-cases and trims an account name.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
