// Package store keeps the server's data in one SQLite file (WAL). Every query is
// parameterised.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, registered as "sqlite"
)

// Errors returned by the store.
var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("conflict")
	ErrExists       = errors.New("already exists")
	ErrTooLarge     = errors.New("account storage limit reached")
	ErrBadInvite    = errors.New("invalid or expired invite")
	ErrSpaceDeleted = errors.New("space was deleted")
	ErrTooMany      = errors.New("limit reached")
	ErrStaleBundle  = errors.New("written with an older key bundle")
	ErrSignedOut    = errors.New("the device was signed out")
	ErrLocked       = errors.New("the account is locked")
	ErrStaleAuth    = errors.New("the password or passphrase has changed")
)

// Store is the database.
type Store struct {
	db   *sql.DB
	path string
	now  func() time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
	id             INTEGER PRIMARY KEY,
	username       TEXT NOT NULL UNIQUE COLLATE NOCASE,
	auth_hash      TEXT NOT NULL,
	version        INTEGER NOT NULL DEFAULT 1,
	kdf_salt       BLOB NOT NULL,
	kdf_memory     INTEGER NOT NULL,
	kdf_iterations INTEGER NOT NULL,
	bundle_nonce   BLOB NOT NULL,
	bundle_ct      BLOB NOT NULL,
	bundle_rev     INTEGER NOT NULL,
	cursor         INTEGER NOT NULL DEFAULT 0,
	oldest         INTEGER NOT NULL DEFAULT 0,
	bytes          INTEGER NOT NULL DEFAULT 0,
	locked         INTEGER NOT NULL DEFAULT 0,
	created        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
	id         TEXT PRIMARY KEY,
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	platform   TEXT NOT NULL,
	created    INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS devices_account ON devices(account_id);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash BLOB PRIMARY KEY,
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	created    INTEGER NOT NULL,
	last_used  INTEGER NOT NULL,
	expires    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_device ON sessions(device_id);
CREATE INDEX IF NOT EXISTS sessions_account ON sessions(account_id);
CREATE TABLE IF NOT EXISTS records (
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	space      TEXT NOT NULL,
	collection TEXT NOT NULL,
	id         TEXT NOT NULL,
	nonce      BLOB,
	ciphertext BLOB,
	deleted    INTEGER NOT NULL,
	cursor     INTEGER NOT NULL,
	device     TEXT NOT NULL,
	size       INTEGER NOT NULL,
	updated    INTEGER NOT NULL,
	PRIMARY KEY (account_id, space, collection, id)
);
CREATE INDEX IF NOT EXISTS records_cursor ON records(account_id, cursor);
CREATE INDEX IF NOT EXISTS records_space ON records(account_id, space, cursor);
CREATE INDEX IF NOT EXISTS records_tombstones ON records(updated) WHERE deleted = 1;
CREATE TABLE IF NOT EXISTS deleted_spaces (
	account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
	space      TEXT NOT NULL,
	deleted_at INTEGER NOT NULL,
	PRIMARY KEY (account_id, space)
);
CREATE TABLE IF NOT EXISTS invites (
	id        INTEGER PRIMARY KEY,
	code_hash BLOB NOT NULL UNIQUE,
	note      TEXT NOT NULL,
	created   INTEGER NOT NULL,
	expires   INTEGER NOT NULL,
	used_at   INTEGER,
	used_by   TEXT,
	fails     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	username   TEXT NOT NULL,
	pw_hash    TEXT NOT NULL,
	totp_enc   BLOB NOT NULL,
	totp_last  INTEGER NOT NULL DEFAULT 0,
	created    INTEGER NOT NULL,
	pw_changed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
	code_hash BLOB PRIMARY KEY,
	used_at   INTEGER
);
CREATE TABLE IF NOT EXISTS admin_sessions (
	id_hash   BLOB PRIMARY KEY,
	csrf      BLOB NOT NULL,
	created   INTEGER NOT NULL,
	last_auth INTEGER NOT NULL,
	expires   INTEGER NOT NULL,
	ip        TEXT NOT NULL,
	agent     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signin_log (
	id       INTEGER PRIMARY KEY,
	time     INTEGER NOT NULL,
	kind     TEXT NOT NULL,
	ip       TEXT NOT NULL,
	username TEXT NOT NULL,
	result   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS signin_log_time ON signin_log(time);
`

// uriPath escapes the characters that end or change a path in SQLite's file: URIs.
var uriPath = strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23")

// Open opens (creating if needed) the database at path.
func Open(path string) (*Store, error) {
	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "busy_timeout(10000)", "foreign_keys(1)", "synchronous(NORMAL)",
		"journal_size_limit(67108864)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	// The file is created 0600 so other local users can't read it.
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600); err == nil {
		f.Close()
	} else {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+uriPath.Replace(path)+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	s := &Store{db: db, path: path, now: time.Now}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("creating schema: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("upgrading the database: %w", err)
	}
	return s, nil
}

// ErrOlder means the database has an older version's layout.
var ErrOlder = errors.New("the data is from an older version of Saker Sync Server")

// OpenCurrent opens a database without upgrading it: ErrOlder if it would need it.
func OpenCurrent(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+uriPath.Replace(path)+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	var v string
	err = db.QueryRow(`SELECT value FROM meta WHERE key = 'schema'`).Scan(&v)
	db.Close()
	if err != nil {
		return nil, fmt.Errorf("reading the database: %w", err)
	}
	if n, err := strconv.Atoi(v); err == nil && n < SchemaVersion {
		return nil, ErrOlder
	}
	return Open(path)
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// SetClock replaces the clock, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) ms() int64 { return s.now().UnixMilli() }

// FromMS converts stored milliseconds to time.
func FromMS(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func (s *Store) tx(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) setMetaIfMissing(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)`, k, v)
	return err
}

// Meta returns a meta value, or "" if unset.
func (s *Store) Meta(ctx context.Context, k string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta sets a meta value.
func (s *Store) SetMeta(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v)
	return err
}

// Snapshot writes a consistent copy of the database to path (VACUUM INTO).
func (s *Store) Snapshot(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// Ping checks the database.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Checkpoint folds the WAL back into the main file.
func (s *Store) Checkpoint(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// maxWAL is the write-ahead log size above which MaintainWAL empties it.
const maxWAL = 64 << 20

// MaintainWAL empties the write-ahead log when it has grown large, which
// overlapping reads can cause by keeping SQLite's own checkpoints from finishing.
func (s *Store) MaintainWAL(ctx context.Context) error {
	if st, err := os.Stat(s.path + "-wal"); err != nil || st.Size() <= maxWAL {
		return nil
	}
	return s.Checkpoint(ctx)
}

// IntegrityCheck runs SQLite's quick check.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	var r string
	if err := s.db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&r); err != nil {
		return err
	}
	if r != "ok" {
		return fmt.Errorf("integrity check: %s", r)
	}
	return nil
}

// SchemaVersion is the database layout this program writes.
const SchemaVersion = 3

// migrate upgrades older databases in place.
func (s *Store) migrate(ctx context.Context) error {
	v, err := s.Meta(ctx, "schema")
	if err != nil {
		return err
	}
	if v == "" {
		// A new database already has the current layout.
		return s.SetMeta(ctx, "schema", fmt.Sprint(SchemaVersion))
	}
	if v == "1" {
		// 2: invites count failed attempts; records are charged a per-row overhead.
		err := s.tx(ctx, func(tx *sql.Tx) error {
			var has int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('invites') WHERE name = 'fails'`).Scan(&has); err != nil {
				return err
			}
			if has == 0 {
				if _, err := tx.ExecContext(ctx, `ALTER TABLE invites ADD COLUMN fails INTEGER NOT NULL DEFAULT 0`); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE records SET size = ? + length(space) + length(collection) + length(id) +
				COALESCE(length(nonce), 0) + COALESCE(length(ciphertext), 0)`, RowOverhead); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE accounts SET bytes = (SELECT COALESCE(SUM(size), 0) FROM records WHERE account_id = accounts.id)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE meta SET value = '2' WHERE key = 'schema'`)
			return err
		})
		if err != nil {
			return err
		}
		v = "2"
	}
	if v == "2" {
		// 3: accounts have a protocol version. For version 2, auth_hash holds the public key.
		err := s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE accounts ADD COLUMN version INTEGER NOT NULL DEFAULT 1`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE meta SET value = '3' WHERE key = 'schema'`)
			return err
		})
		if err != nil {
			return err
		}
		v = "3"
	}
	if v != fmt.Sprint(SchemaVersion) {
		return fmt.Errorf("the database is from a newer version (schema %s)", v)
	}
	return nil
}
