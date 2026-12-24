package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
)

// Admin is the server's administrator.
type Admin struct {
	Username  string
	PwHash    string
	TOTPEnc   []byte
	TOTPLast  uint64
	Created   time.Time
	PwChanged time.Time
}

// GetAdmin returns the admin, or ErrNotFound before setup.
func (s *Store) GetAdmin(ctx context.Context) (*Admin, error) {
	var a Admin
	var c, p int64
	var last int64
	err := s.db.QueryRowContext(ctx, `SELECT username, pw_hash, totp_enc, totp_last, created, pw_changed FROM admin WHERE id = 1`).
		Scan(&a.Username, &a.PwHash, &a.TOTPEnc, &last, &c, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.TOTPLast, a.Created, a.PwChanged = uint64(last), FromMS(c), FromMS(p)
	return &a, nil
}

// SetupDone reports whether an admin exists.
func (s *Store) SetupDone(ctx context.Context) (bool, error) {
	_, err := s.GetAdmin(ctx)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// CreateAdmin creates the admin with recovery codes; it fails if one exists.
func (s *Store) CreateAdmin(ctx context.Context, username, pwHash string, totpEnc []byte, totpLast uint64, recoveryHashes [][]byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.ms()
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO admin(id, username, pw_hash, totp_enc, totp_last, created, pw_changed) VALUES (1, ?, ?, ?, ?, ?, ?)`,
			username, pwHash, totpEnc, int64(totpLast), now, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExists
		}
		return replaceRecovery(ctx, tx, recoveryHashes)
	})
}

func replaceRecovery(ctx context.Context, tx *sql.Tx, hashes [][]byte) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes(code_hash) VALUES (?)`, h); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceRecoveryCodes replaces every recovery code.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, hashes [][]byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return replaceRecovery(ctx, tx, hashes) })
}

// UseRecoveryCode marks a recovery code used; false if it doesn't exist or was used.
func (s *Store) UseRecoveryCode(ctx context.Context, hash []byte) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`, s.ms(), hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// RecoveryCodesLeft counts unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL`).Scan(&n)
	return n, err
}

// SetTOTPLast records the last accepted TOTP step; false if step isn't newer (a replay).
func (s *Store) SetTOTPLast(ctx context.Context, step uint64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE admin SET totp_last = ? WHERE id = 1 AND totp_last < ?`, int64(step), int64(step))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetAdminPassword changes the admin password hash and signs out every admin
// session but keep. verified is the hash the current password was checked
// against; if that has changed since, it returns ErrStaleAuth.
func (s *Store) SetAdminPassword(ctx context.Context, verified, pwHash string, keep []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE admin SET pw_hash = ?, pw_changed = ? WHERE id = 1 AND pw_hash = ?`, pwHash, s.ms(), verified)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrStaleAuth
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id_hash <> ?`, keep)
		return err
	})
}

// SetAdminTOTP replaces the TOTP secret and signs out every admin session but keep.
func (s *Store) SetAdminTOTP(ctx context.Context, enc []byte, last uint64, keep []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE admin SET totp_enc = ?, totp_last = ? WHERE id = 1`, enc, int64(last)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id_hash <> ?`, keep)
		return err
	})
}

// ResetAdmin removes the admin, its sessions and recovery codes, and the key for
// automatic backups (the old admin knows its passphrase), so setup runs again.
func (s *Store) ResetAdmin(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM admin`, `DELETE FROM admin_sessions`, `DELETE FROM recovery_codes`,
			`DELETE FROM meta WHERE key = 'backup.autoKey'`} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

// AdminSession is a signed-in browser.
type AdminSession struct {
	IDHash   []byte
	CSRF     []byte
	Created  time.Time
	LastAuth time.Time
	Expires  time.Time
	IP       string
	Agent    string
}

// CreateAdminSession stores a new admin session. verified is the password hash
// the sign-in was checked against; if the password (or the admin) has changed
// since, it returns ErrStaleAuth.
func (s *Store) CreateAdminSession(ctx context.Context, a AdminSession, verified string) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions(id_hash, csrf, created, last_auth, expires, ip, agent)
		SELECT ?, ?, ?, ?, ?, ?, ? FROM admin WHERE id = 1 AND pw_hash = ?`,
		a.IDHash, a.CSRF, a.Created.UnixMilli(), a.LastAuth.UnixMilli(), a.Expires.UnixMilli(), a.IP, a.Agent, verified)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrStaleAuth
	}
	return nil
}

// AdminSessionByID finds an unexpired admin session.
func (s *Store) AdminSessionByID(ctx context.Context, idHash []byte) (*AdminSession, error) {
	var a AdminSession
	var c, l, e int64
	err := s.db.QueryRowContext(ctx, `SELECT id_hash, csrf, created, last_auth, expires, ip, agent FROM admin_sessions WHERE id_hash = ?`, idHash).
		Scan(&a.IDHash, &a.CSRF, &c, &l, &e, &a.IP, &a.Agent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !cryptoutil.Equal(a.IDHash, idHash) || e <= s.ms() {
		return nil, ErrNotFound
	}
	a.Created, a.LastAuth, a.Expires = FromMS(c), FromMS(l), FromMS(e)
	return &a, nil
}

// AdminSessions lists unexpired admin sessions.
func (s *Store) AdminSessions(ctx context.Context) ([]AdminSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id_hash, created, last_auth, expires, ip, agent FROM admin_sessions WHERE expires > ? ORDER BY created DESC`, s.ms())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminSession
	for rows.Next() {
		var a AdminSession
		var c, l, e int64
		if err := rows.Scan(&a.IDHash, &c, &l, &e, &a.IP, &a.Agent); err != nil {
			return nil, err
		}
		a.Created, a.LastAuth, a.Expires = FromMS(c), FromMS(l), FromMS(e)
		out = append(out, a)
	}
	return out, rows.Err()
}

// RenewAdminSession records a fresh password and code entry for a session and
// gives it a new id and CSRF token, so a copy of the old cookie doesn't gain the
// new rights. verified is as for CreateAdminSession.
func (s *Store) RenewAdminSession(ctx context.Context, oldHash, newHash, csrf []byte, at time.Time, verified string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE admin_sessions SET id_hash = ?, csrf = ?, last_auth = ? WHERE id_hash = ?
		AND EXISTS (SELECT 1 FROM admin WHERE id = 1 AND pw_hash = ?)`, newHash, csrf, at.UnixMilli(), oldHash, verified)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrStaleAuth
	}
	return nil
}

// DeleteAdminSession signs one session out.
func (s *Store) DeleteAdminSession(ctx context.Context, idHash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteAdminSessionsExcept signs every other session out.
func (s *Store) DeleteAdminSessionsExcept(ctx context.Context, keep []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id_hash <> ?`, keep)
	return err
}

// SignIn is a sign-in log entry.
type SignIn struct {
	Time     time.Time
	Kind     string
	IP       string
	Username string
	Result   string
}

// Caps on the sign-in log: anyone can cause API entries, so those are kept
// only while among the newest MaxAPISignIns; admin entries get more room.
const (
	MaxAPISignIns = 20000
	MaxSignIns    = 100000
)

// LogSignIn records a sign-in attempt. kind starts with "api " or "admin ".
func (s *Store) LogSignIn(ctx context.Context, kind, ip, username, result string) error {
	if len(username) > 64 {
		username = username[:64]
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO signin_log(time, kind, ip, username, result) VALUES (?, ?, ?, ?, ?)`, s.ms(), kind, ip, username, result)
	if err != nil {
		return err
	}
	// Trimmed every 100 entries, so most attempts cost one insert.
	if id, _ := res.LastInsertId(); id%100 == 0 {
		_, err = s.db.ExecContext(ctx, `DELETE FROM signin_log WHERE id <= ? AND (id <= ? OR kind LIKE 'api %')`, id-MaxAPISignIns, id-MaxSignIns)
	}
	return err
}

// SignIns returns the latest sign-in log entries: up to limit of the admin's
// and limit of the API's, so failures at the API can't push the admin's out.
func (s *Store) SignIns(ctx context.Context, limit int) ([]SignIn, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT time, kind, ip, username, result FROM (
		SELECT * FROM (SELECT * FROM signin_log WHERE kind LIKE 'admin%' ORDER BY id DESC LIMIT ?)
		UNION ALL SELECT * FROM (SELECT * FROM signin_log WHERE kind NOT LIKE 'admin%' ORDER BY id DESC LIMIT ?)) ORDER BY id DESC`, limit, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SignIn
	for rows.Next() {
		var e SignIn
		var t int64
		if err := rows.Scan(&t, &e.Kind, &e.IP, &e.Username, &e.Result); err != nil {
			return nil, err
		}
		e.Time = FromMS(t)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Invite is an invitation to register.
type Invite struct {
	ID      int64
	Note    string
	Created time.Time
	Expires time.Time
	UsedAt  time.Time
	UsedBy  string
}

// CreateInvite stores an invite.
func (s *Store) CreateInvite(ctx context.Context, codeHash []byte, note string, expires time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO invites(code_hash, note, created, expires) VALUES (?, ?, ?, ?)`, codeHash, note, s.ms(), expires.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Invites lists invites, newest first.
func (s *Store) Invites(ctx context.Context) ([]Invite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, note, created, expires, COALESCE(used_at, 0), COALESCE(used_by, '') FROM invites ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invite
	for rows.Next() {
		var i Invite
		var c, e, u int64
		if err := rows.Scan(&i.ID, &i.Note, &c, &e, &u, &i.UsedBy); err != nil {
			return nil, err
		}
		i.Created, i.Expires = FromMS(c), FromMS(e)
		if u > 0 {
			i.UsedAt = FromMS(u)
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// RevokeInvite deletes an unused invite.
func (s *Store) RevokeInvite(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM invites WHERE id = ? AND used_at IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// InviteValid reports whether an unused, unexpired invite has this hash. It is a
// fast check before expensive work; CreateAccount consumes the invite atomically.
func (s *Store) InviteValid(ctx context.Context, codeHash []byte) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE code_hash = ? AND used_at IS NULL AND expires > ?`, codeHash, s.ms()).Scan(&n)
	return n == 1, err
}

// MaxInviteFailures is how many refused attempts (such as a taken username) an
// invite survives; then it is used up, so it can't probe for usernames.
const MaxInviteFailures = 5

// InviteFailed counts a refused attempt against an invite and reports whether
// that used it up.
func (s *Store) InviteFailed(ctx context.Context, codeHash []byte) (bool, error) {
	var burned bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET fails = fails + 1 WHERE code_hash = ? AND used_at IS NULL`, codeHash); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE invites SET used_at = ?, used_by = '(too many failed attempts)'
			WHERE code_hash = ? AND used_at IS NULL AND fails >= ?`, s.ms(), codeHash, MaxInviteFailures)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		burned = n == 1
		return nil
	})
	return burned, err
}

// ClearAdminSessions signs every admin browser out.
func (s *Store) ClearAdminSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions`)
	return err
}

// SignOutAllDevices ends every device's session (devices sign in again).
func (s *Store) SignOutAllDevices(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM devices`)
	return err
}
