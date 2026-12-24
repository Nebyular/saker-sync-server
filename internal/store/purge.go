package store

import (
	"context"
	"database/sql"
	"time"
)

// Retention periods (spec 6.2 and 10.4).
const (
	TombstoneAge    = 180 * 24 * time.Hour
	SessionIdle     = 365 * 24 * time.Hour
	DeletedSpaceAge = 180 * 24 * time.Hour
	UsedInviteAge   = 180 * 24 * time.Hour
	SignInLogAge    = 90 * 24 * time.Hour
)

// PurgeResult counts what a purge removed.
type PurgeResult struct {
	Tombstones, SpaceRecords, Sessions, Devices, Invites, AdminSessions, LogEntries int64
}

func affected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// Purge removes old tombstones (raising each account's oldest cursor to match),
// records of deleted spaces, sessions unused for a year, devices without a
// session, expired or long-used invites, expired admin sessions and old log entries.
func (s *Store) Purge(ctx context.Context) (PurgeResult, error) {
	var r PurgeResult
	now := s.now()
	if err := s.finishDeletions(ctx); err != nil {
		return r, err
	}
	// Records of deleted spaces, in batches (left by an interrupted DeleteSpace).
	type spaceKey struct {
		account int64
		space   string
	}
	var left []spaceKey
	rows, err := s.db.QueryContext(ctx, `SELECT account_id, space FROM deleted_spaces d WHERE EXISTS
		(SELECT 1 FROM records r WHERE r.account_id = d.account_id AND r.space = d.space)`)
	if err != nil {
		return r, err
	}
	for rows.Next() {
		var k spaceKey
		if err := rows.Scan(&k.account, &k.space); err != nil {
			rows.Close()
			return r, err
		}
		left = append(left, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return r, err
	}
	for _, k := range left {
		n, err := s.deleteRecords(ctx, k.account, &k.space)
		r.SpaceRecords += n
		if err != nil {
			return r, err
		}
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		cut := now.Add(-TombstoneAge).UnixMilli()
		// Per account with old tombstones (found through their own index): raise
		// oldest to the highest one's cursor, and lower the stored total.
		type old struct{ account, cursor, size int64 }
		var olds []old
		rows, err := tx.QueryContext(ctx, `SELECT account_id, MAX(cursor), SUM(size) FROM records INDEXED BY records_tombstones
			WHERE deleted = 1 AND updated < ? GROUP BY account_id`, cut)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o old
			if err := rows.Scan(&o.account, &o.cursor, &o.size); err != nil {
				return err
			}
			olds = append(olds, o)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, o := range olds {
			if _, err := tx.ExecContext(ctx, `UPDATE accounts SET oldest = MAX(oldest, ?), bytes = MAX(0, bytes - ?) WHERE id = ?`,
				o.cursor, o.size, o.account); err != nil {
				return err
			}
		}
		if r.Tombstones, err = affected(tx.ExecContext(ctx, `DELETE FROM records WHERE deleted = 1 AND updated < ?`, cut)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM deleted_spaces WHERE deleted_at < ?`, now.Add(-DeletedSpaceAge).UnixMilli()); err != nil {
			return err
		}
		if r.Sessions, err = affected(tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires < ? OR last_used < ?`,
			now.UnixMilli(), now.Add(-SessionIdle).UnixMilli())); err != nil {
			return err
		}
		if r.Devices, err = affected(tx.ExecContext(ctx, `DELETE FROM devices WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.id)`)); err != nil {
			return err
		}
		if r.Invites, err = affected(tx.ExecContext(ctx, `DELETE FROM invites WHERE (used_at IS NULL AND expires < ?) OR used_at < ?`,
			now.UnixMilli(), now.Add(-UsedInviteAge).UnixMilli())); err != nil {
			return err
		}
		if r.AdminSessions, err = affected(tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires < ?`, now.UnixMilli())); err != nil {
			return err
		}
		r.LogEntries, err = affected(tx.ExecContext(ctx, `DELETE FROM signin_log WHERE time < ?`, now.Add(-SignInLogAge).UnixMilli()))
		return err
	})
	return r, err
}
