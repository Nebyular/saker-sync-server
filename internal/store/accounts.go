package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
)

// KDF is a client's key-derivation parameters (spec 3.1).
type KDF struct {
	Salt       []byte
	Memory     int
	Iterations int
}

// Bundle is the wrapped key bundle (spec 3.2).
type Bundle struct {
	Nonce      []byte
	Ciphertext []byte
	Revision   int64
}

// Account is a user. Its key bundle is read separately (GetBundle): it can be
// large, and sign-ins, which need no bundle, may wait in numbers.
type Account struct {
	ID       int64
	Username string
	Version  int    // protocol version, 1 or 2
	AuthHash string // version 1: the authKey's Argon2id hash; version 2: PublicKeyCredential
	KDF      KDF
	Cursor   int64
	Oldest   int64
	Bytes    int64
	Locked   bool
	Created  time.Time
}

// NewDevice describes a device signing in.
type NewDevice struct {
	Name      string
	Platform  string
	TokenHash []byte
	Expires   time.Time
}

// Session is a device's sign-in.
type Session struct {
	AccountID int64
	DeviceID  string
	Username  string
	LastUsed  time.Time
	Expires   time.Time
	Locked    bool
	Version   int // the account's protocol version
}

// Device is a signed-in installation.
type Device struct {
	ID        string
	AccountID int64
	Username  string
	Name      string
	Platform  string
	Created   time.Time
	LastSeen  time.Time
}

const publicKeyPrefix = "p256$"

// PublicKeyCredential is what a version 2 account stores in AuthHash.
func PublicKeyCredential(key []byte) string {
	return publicKeyPrefix + base64.StdEncoding.EncodeToString(key)
}

// PublicKey returns a version 2 account's public key, or nil.
func (a *Account) PublicKey() []byte {
	s, ok := strings.CutPrefix(a.AuthHash, publicKeyPrefix)
	if a.Version != 2 || !ok {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

const accountCols = `id, username, version, auth_hash, kdf_salt, kdf_memory, kdf_iterations,
	cursor, oldest, bytes, locked, created`

func scanAccount(row interface{ Scan(...any) error }) (*Account, error) {
	var a Account
	var created int64
	var locked int
	err := row.Scan(&a.ID, &a.Username, &a.Version, &a.AuthHash, &a.KDF.Salt, &a.KDF.Memory, &a.KDF.Iterations,
		&a.Cursor, &a.Oldest, &a.Bytes, &locked, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.Locked = locked != 0
	a.Created = FromMS(created)
	return &a, nil
}

func newDeviceID() string {
	b := cryptoutil.RandomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	const hx = "0123456789abcdef"
	var sb strings.Builder
	for i, c := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			sb.WriteByte('-')
		}
		sb.WriteByte(hx[c>>4])
		sb.WriteByte(hx[c&15])
	}
	return sb.String()
}

// MaxDevices caps the devices (signed-in sessions) per account.
const MaxDevices = 50

func (s *Store) insertDevice(ctx context.Context, tx *sql.Tx, accountID int64, d NewDevice) (string, error) {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE account_id = ?`, accountID).Scan(&n); err != nil {
		return "", err
	}
	if n >= MaxDevices {
		return "", ErrTooMany
	}
	id := newDeviceID()
	now := s.ms()
	if _, err := tx.ExecContext(ctx, `INSERT INTO devices(id, account_id, name, platform, created, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
		id, accountID, d.Name, d.Platform, now, now); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(token_hash, account_id, device_id, created, last_used, expires) VALUES (?, ?, ?, ?, ?, ?)`,
		d.TokenHash, accountID, id, now, now, d.Expires.UnixMilli()); err != nil {
		return "", err
	}
	return id, nil
}

// CreateAccount creates an account of a protocol version and its first device session. If inviteHash
// is not nil, the invite is consumed in the same transaction.
func (s *Store) CreateAccount(ctx context.Context, version int, username, authHash string, kdf KDF, b Bundle, inviteHash []byte, d NewDevice) (accountID int64, deviceID string, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		now := s.ms()
		if inviteHash != nil {
			res, err := tx.ExecContext(ctx, `UPDATE invites SET used_at = ?, used_by = ? WHERE code_hash = ? AND used_at IS NULL AND expires > ?`,
				now, username, inviteHash, now)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrBadInvite
			}
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts WHERE username = ?`, username).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			return ErrExists
		}
		id, err := nextAccountID(ctx, tx)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO accounts(id, username, version, auth_hash, kdf_salt, kdf_memory, kdf_iterations, bundle_nonce, bundle_ct, bundle_rev, created)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`, id, username, version, authHash, kdf.Salt, kdf.Memory, kdf.Iterations, b.Nonce, b.Ciphertext, now)
		if err != nil {
			return err
		}
		accountID, _ = res.LastInsertId()
		deviceID, err = s.insertDevice(ctx, tx, accountID, d)
		return err
	})
	return
}

// AccountByUsername finds an account.
func (s *Store) AccountByUsername(ctx context.Context, username string) (*Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE username = ?`, username))
}

// AccountByID finds an account.
func (s *Store) AccountByID(ctx context.Context, id int64) (*Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE id = ?`, id))
}

// nextAccountID returns an id no account has had, so that a request still in
// progress for a deleted account can't act on a new one.
func nextAccountID(ctx context.Context, tx *sql.Tx) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT 1 + MAX(COALESCE((SELECT MAX(id) FROM accounts), 0),
		COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'accounts.lastID'), 0))`).Scan(&id)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES ('accounts.lastID', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, strconv.FormatInt(id, 10))
	return id, err
}

// checkAuth returns ErrStaleAuth if the account's authKey hash is no longer the
// one a request was verified against.
func checkAuth(ctx context.Context, tx *sql.Tx, accountID int64, verified string) error {
	var cur string
	err := tx.QueryRowContext(ctx, `SELECT auth_hash FROM accounts WHERE id = ?`, accountID).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && cur != verified) {
		return ErrStaleAuth
	}
	return err
}

// checkDevice returns ErrSignedOut or ErrLocked if a device may no longer write.
// Writes check this in their own transaction: a request can be under way for a
// minute after it was authenticated.
func checkDevice(ctx context.Context, tx *sql.Tx, accountID int64, deviceID string) error {
	var locked int
	err := tx.QueryRowContext(ctx, `SELECT a.locked FROM devices d JOIN accounts a ON a.id = d.account_id WHERE d.id = ? AND d.account_id = ?`,
		deviceID, accountID).Scan(&locked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrSignedOut
	case err != nil:
		return err
	case locked != 0:
		return ErrLocked
	}
	return nil
}

// CreateSession adds a device and its session. verified is the authKey hash the
// sign-in was checked against: if the passphrase has changed since, it returns ErrStaleAuth.
func (s *Store) CreateSession(ctx context.Context, accountID int64, verified string, d NewDevice) (string, error) {
	var id string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := checkAuth(ctx, tx, accountID, verified)
		if err != nil {
			return err
		}
		id, err = s.insertDevice(ctx, tx, accountID, d)
		return err
	})
	return id, err
}

// SessionByToken looks a session up by the SHA-256 of its token. Expired sessions aren't returned.
func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte) (*Session, error) {
	var se Session
	var stored []byte
	var lastUsed, expires int64
	var locked int
	err := s.db.QueryRowContext(ctx, `SELECT s.token_hash, s.account_id, s.device_id, a.username, s.last_used, s.expires, a.locked, a.version
		FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?`, tokenHash).
		Scan(&stored, &se.AccountID, &se.DeviceID, &se.Username, &lastUsed, &expires, &locked, &se.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !cryptoutil.Equal(stored, tokenHash) || expires <= s.ms() {
		return nil, ErrNotFound
	}
	se.LastUsed, se.Expires, se.Locked = FromMS(lastUsed), FromMS(expires), locked != 0
	return &se, nil
}

// TouchSession renews a session and marks its device seen.
func (s *Store) TouchSession(ctx context.Context, tokenHash []byte, deviceID string, expires time.Time) error {
	now := s.ms()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET last_used = ?, expires = ? WHERE token_hash = ?`, now, expires.UnixMilli(), tokenHash); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE devices SET last_seen = ? WHERE id = ?`, now, deviceID)
		return err
	})
}

// DeleteDevice removes a device of an account, with its sessions.
func (s *Store) DeleteDevice(ctx context.Context, accountID int64, deviceID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ? AND account_id = ?`, deviceID, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AdminDeleteDevice removes any device.
func (s *Store) AdminDeleteDevice(ctx context.Context, deviceID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Devices lists devices; accountID 0 lists every account's.
func (s *Store) Devices(ctx context.Context, accountID int64) ([]Device, error) {
	q := `SELECT d.id, d.account_id, a.username, d.name, d.platform, d.created, d.last_seen FROM devices d JOIN accounts a ON a.id = d.account_id`
	var args []any
	if accountID != 0 {
		q += ` WHERE d.account_id = ?`
		args = append(args, accountID)
	}
	q += ` ORDER BY a.username, d.created`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var c, l int64
		if err := rows.Scan(&d.ID, &d.AccountID, &d.Username, &d.Name, &d.Platform, &c, &l); err != nil {
			return nil, err
		}
		d.Created, d.LastSeen = FromMS(c), FromMS(l)
		out = append(out, d)
	}
	return out, rows.Err()
}

// ChangePassphrase stores a new authKey hash, KDF parameters and bundle, and ends
// every session but keepDevice's. The bundle revision becomes current+1. verified
// is the authKey hash the request was checked against, as for CreateSession.
// version is the account's protocol version from now on.
func (s *Store) ChangePassphrase(ctx context.Context, version int, accountID int64, keepDevice, verified, authHash string, kdf KDF, b Bundle) (int64, error) {
	var rev int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkDevice(ctx, tx, accountID, keepDevice); err != nil {
			return err
		}
		if err := checkAuth(ctx, tx, accountID, verified); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT bundle_rev FROM accounts WHERE id = ?`, accountID).Scan(&rev); err != nil {
			return err
		}
		if b.Revision != 0 && b.Revision != rev+1 {
			return ErrConflict
		}
		rev++
		if _, err := tx.ExecContext(ctx, `UPDATE accounts SET version = ?, auth_hash = ?, kdf_salt = ?, kdf_memory = ?, kdf_iterations = ?,
			bundle_nonce = ?, bundle_ct = ?, bundle_rev = ? WHERE id = ?`, version, authHash, kdf.Salt, kdf.Memory, kdf.Iterations,
			b.Nonce, b.Ciphertext, rev, accountID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE account_id = ? AND id <> ?`, accountID, keepDevice)
		return err
	})
	return rev, err
}

// DeleteAccount removes an account with all its devices and records. verified,
// if not empty, is the authKey hash the request was checked against, as for
// CreateSession. The account is locked first and its records go in batches, so
// others can write in between; a caller that goes away doesn't stop it.
func (s *Store) DeleteAccount(ctx context.Context, accountID int64, verified string) error {
	ctx = context.WithoutCancel(ctx)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if verified != "" {
			if err := checkAuth(ctx, tx, accountID, verified); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE accounts SET locked = 1 WHERE id = ?`, accountID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		// Purge finishes a deletion that this marker shows was interrupted.
		_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO meta(key, value) VALUES (?, '')`, deletingPrefix+strconv.FormatInt(accountID, 10))
		return err
	})
	if err != nil {
		return err
	}
	return s.finishDeletion(ctx, accountID)
}

const deletingPrefix = "accounts.deleting."

func (s *Store) finishDeletion(ctx context.Context, accountID int64) error {
	if _, err := s.deleteRecords(ctx, accountID, nil); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, accountID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, deletingPrefix+strconv.FormatInt(accountID, 10))
		return err
	})
}

// finishDeletions completes account deletions that a restart or an error interrupted.
func (s *Store) finishDeletions(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT key FROM meta WHERE key LIKE ? || '%'`, deletingPrefix)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return err
		}
		if id, err := strconv.ParseInt(strings.TrimPrefix(k, deletingPrefix), 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, id := range ids {
		if err := s.finishDeletion(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// SetLocked locks or unlocks an account. A locked account can't sign in or use its sessions.
func (s *Store) SetLocked(ctx context.Context, accountID int64, locked bool) error {
	v := 0
	if locked {
		v = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE accounts SET locked = ? WHERE id = ?`, v, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AccountSummary is a row of the admin's user list.
type AccountSummary struct {
	ID       int64
	Username string
	Bytes    int64
	Records  int64
	Devices  int
	Locked   bool
	Version  int
	Created  time.Time
	LastSeen time.Time // zero if never
}

// Accounts lists every account.
func (s *Store) Accounts(ctx context.Context) ([]AccountSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.username, a.bytes, a.locked, a.version, a.created,
		(SELECT COUNT(*) FROM devices d WHERE d.account_id = a.id),
		(SELECT COALESCE(MAX(d.last_seen), 0) FROM devices d WHERE d.account_id = a.id),
		(SELECT COUNT(*) FROM records r WHERE r.account_id = a.id)
		FROM accounts a ORDER BY a.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountSummary
	for rows.Next() {
		var a AccountSummary
		var locked int
		var created, last int64
		if err := rows.Scan(&a.ID, &a.Username, &a.Bytes, &locked, &a.Version, &created, &a.Devices, &last, &a.Records); err != nil {
			return nil, err
		}
		a.Locked, a.Created = locked != 0, FromMS(created)
		if last > 0 {
			a.LastSeen = FromMS(last)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// HasVersion1 reports whether any account is still on protocol version 1.
func (s *Store) HasVersion1(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM accounts WHERE version = 1)`).Scan(&n)
	return n != 0, err
}

// Totals are server-wide counts.
type Totals struct {
	Accounts, Devices, Records int64
	Bytes                      int64
}

// Totals counts accounts, devices, records and stored ciphertext bytes.
func (s *Store) Totals(ctx context.Context) (Totals, error) {
	var t Totals
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM accounts), (SELECT COUNT(*) FROM devices),
		(SELECT COUNT(*) FROM records), (SELECT COALESCE(SUM(bytes), 0) FROM accounts)`).Scan(&t.Accounts, &t.Devices, &t.Records, &t.Bytes)
	return t, err
}
