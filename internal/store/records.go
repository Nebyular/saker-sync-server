package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Record is an envelope (spec 5.1).
type Record struct {
	Space      string
	Collection string
	ID         string
	Nonce      []byte
	Ciphertext []byte
	Deleted    bool
	Cursor     int64
	Device     string
	// IfCursor, when set on a write, stores the record only if the server's
	// copy still has this cursor (spec 7.7); otherwise the record is skipped.
	IfCursor int64
	// IfAbsent, on a write, stores the record only if there is none with its id.
	IfAbsent bool
}

// GetBundle returns an account's wrapped key bundle.
func (s *Store) GetBundle(ctx context.Context, accountID int64) (Bundle, error) {
	var b Bundle
	err := s.db.QueryRowContext(ctx, `SELECT bundle_nonce, bundle_ct, bundle_rev FROM accounts WHERE id = ?`, accountID).
		Scan(&b.Nonce, &b.Ciphertext, &b.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
}

// PutBundle replaces the bundle if b.Revision is the current revision plus 1.
// Otherwise it returns ErrConflict and the current bundle. The device must still
// be signed in (ErrSignedOut) and the account not locked (ErrLocked).
func (s *Store) PutBundle(ctx context.Context, accountID int64, device string, b Bundle) (Bundle, error) {
	var cur Bundle
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkDevice(ctx, tx, accountID, device); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT bundle_nonce, bundle_ct, bundle_rev FROM accounts WHERE id = ?`, accountID).
			Scan(&cur.Nonce, &cur.Ciphertext, &cur.Revision); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if b.Revision != cur.Revision+1 {
			return ErrConflict
		}
		_, err := tx.ExecContext(ctx, `UPDATE accounts SET bundle_nonce = ?, bundle_ct = ?, bundle_rev = ? WHERE id = ?`,
			b.Nonce, b.Ciphertext, b.Revision, accountID)
		return err
	})
	if err == nil {
		return b, nil
	}
	return cur, err
}

// RowOverhead is charged for every stored record, tombstones included, on top
// of its names, nonce and ciphertext: SQLite's row and index storage is about
// that much, so an account can't fill the disk with tiny records or deletions.
const RowOverhead = 256

// RowCost is what a record counts against its account's storage.
func RowCost(r Record) int64 {
	return int64(RowOverhead + len(r.Space) + len(r.Collection) + len(r.ID) + len(r.Nonce) + len(r.Ciphertext))
}

// MaxDeletedSpaces caps the deleted-space markers an account may hold.
const MaxDeletedSpaces = 1000

// PutRecords stores a batch atomically. Each record gets the next cursor; the
// returned cursor is the account's cursor afterwards. accountLimit caps the sum
// of stored ciphertext. A bundleRev other than 0 must be the account's current
// bundle revision (the batch was encrypted with its keys), or ErrStaleBundle.
// Records whose IfCursor or IfAbsent doesn't hold are skipped. The device must
// still be signed in (ErrSignedOut) and the account not locked (ErrLocked).
func (s *Store) PutRecords(ctx context.Context, accountID int64, device string, recs []Record, accountLimit, bundleRev int64) (int64, error) {
	var cursor int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkDevice(ctx, tx, accountID, device); err != nil {
			return err
		}
		var bytes, rev int64
		if err := tx.QueryRowContext(ctx, `SELECT cursor, bytes, bundle_rev FROM accounts WHERE id = ?`, accountID).Scan(&cursor, &bytes, &rev); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if bundleRev != 0 && bundleRev != rev {
			return ErrStaleBundle
		}
		deletedSpaces := map[string]bool{}
		now := s.ms()
		for _, r := range recs {
			gone, seen := deletedSpaces[r.Space]
			if !seen {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM deleted_spaces WHERE account_id = ? AND space = ?`, accountID, r.Space).Scan(&n); err != nil {
					return err
				}
				gone = n > 0
				deletedSpaces[r.Space] = gone
			}
			if gone {
				return ErrSpaceDeleted
			}
			var old, oldCursor int64
			err := tx.QueryRowContext(ctx, `SELECT size, cursor FROM records WHERE account_id = ? AND space = ? AND collection = ? AND id = ?`,
				accountID, r.Space, r.Collection, r.ID).Scan(&old, &oldCursor)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			exists := err == nil
			if r.IfAbsent && exists {
				continue
			}
			if r.IfCursor != 0 && (!exists || oldCursor != r.IfCursor) {
				// Changed (or purged) since the writer read it: the newer copy stays.
				continue
			}
			size := RowCost(r)
			bytes += size - old
			cursor++
			deleted := 0
			if r.Deleted {
				deleted = 1
			}
			nonce, ct := r.Nonce, r.Ciphertext
			if _, err := tx.ExecContext(ctx, `INSERT INTO records(account_id, space, collection, id, nonce, ciphertext, deleted, cursor, device, size, updated)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(account_id, space, collection, id) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext,
				deleted = excluded.deleted, cursor = excluded.cursor, device = excluded.device, size = excluded.size, updated = excluded.updated`,
				accountID, r.Space, r.Collection, r.ID, nonce, ct, deleted, cursor, device, size, now); err != nil {
				return err
			}
		}
		if bytes > accountLimit {
			return ErrTooLarge
		}
		_, err := tx.ExecContext(ctx, `UPDATE accounts SET cursor = ?, bytes = ? WHERE id = ?`, cursor, bytes, accountID)
		return err
	})
	return cursor, err
}

// Page is a GET /v1/records result.
type Page struct {
	Records        []Record
	Cursor         int64
	More           bool
	BundleRevision int64
	Oldest         int64
}

// GetRecords returns records with cursor > since, in cursor order, at most limit
// records and about maxBytes of ciphertext (always at least one record). It reads
// in one transaction so the cursor matches the records.
func (s *Store) GetRecords(ctx context.Context, accountID, since int64, limit int, space string, maxBytes int64) (*Page, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	p := &Page{Records: []Record{}}
	var accCursor int64
	if err := tx.QueryRowContext(ctx, `SELECT cursor, oldest, bundle_rev FROM accounts WHERE id = ?`, accountID).
		Scan(&accCursor, &p.Oldest, &p.BundleRevision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	q := `SELECT space, collection, id, nonce, ciphertext, deleted, cursor, device FROM records WHERE account_id = ? AND cursor > ?`
	args := []any{accountID, since}
	if space != "" {
		q += ` AND space = ?`
		args = append(args, space)
	}
	q += ` ORDER BY cursor LIMIT ?`
	args = append(args, limit+1)
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var total int64
	for rows.Next() {
		var r Record
		var deleted int
		if err := rows.Scan(&r.Space, &r.Collection, &r.ID, &r.Nonce, &r.Ciphertext, &deleted, &r.Cursor, &r.Device); err != nil {
			return nil, err
		}
		r.Deleted = deleted != 0
		if len(p.Records) == limit || (len(p.Records) > 0 && total+int64(len(r.Ciphertext)) > maxBytes) {
			p.More = true
			break
		}
		total += int64(len(r.Ciphertext))
		p.Records = append(p.Records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if p.More {
		p.Cursor = p.Records[len(p.Records)-1].Cursor
	} else {
		// Everything up to the account's cursor has been returned. (A cursor
		// from the future, for example after a restore, gets the real one back.)
		p.Cursor = accCursor
	}
	return p, nil
}

// DeleteSpace refuses later writes to a space and removes its records. The
// marker comes first, in its own transaction; the records go in batches, and
// if that is interrupted the next purge finishes it.
func (s *Store) DeleteSpace(ctx context.Context, accountID int64, device, space string) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := checkDevice(ctx, tx, accountID, device); err != nil {
			return err
		}
		var n, already int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(space = ?), 0) FROM deleted_spaces WHERE account_id = ?`,
			space, accountID).Scan(&n, &already); err != nil {
			return err
		}
		if already > 0 {
			return nil
		}
		if n >= MaxDeletedSpaces {
			return ErrTooMany
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO deleted_spaces(account_id, space, deleted_at) VALUES (?, ?, ?)`, accountID, space, s.ms())
		return err
	})
	if err != nil {
		return err
	}
	_, err = s.deleteRecords(ctx, accountID, &space)
	return err
}

// deleteBatch is how many records one transaction of deleteRecords removes, so
// that a large deletion never holds the only write lock for long.
const deleteBatch = 500

// deleteRecords removes an account's records, or those of one space, in
// batches, and lowers the account's stored total to match.
func (s *Store) deleteRecords(ctx context.Context, accountID int64, space *string) (int64, error) {
	q, args := `account_id = ?`, []any{accountID}
	if space != nil {
		q += ` AND space = ?`
		args = append(args, *space)
	}
	args = append(args, deleteBatch)
	var total int64
	for {
		var n, size int64
		err := s.tx(ctx, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `DELETE FROM records WHERE rowid IN (SELECT rowid FROM records WHERE `+q+` LIMIT ?) RETURNING size`, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var x int64
				if err := rows.Scan(&x); err != nil {
					return err
				}
				n++
				size += x
			}
			if err := rows.Err(); err != nil {
				return err
			}
			rows.Close()
			if n == 0 {
				return nil
			}
			_, err = tx.ExecContext(ctx, `UPDATE accounts SET bytes = MAX(0, bytes - ?) WHERE id = ?`, size, accountID)
			return err
		})
		total += n
		if err != nil || n < deleteBatch {
			return total, err
		}
		select {
		case <-time.After(2 * time.Millisecond): // let waiting writers in
		case <-ctx.Done():
			return total, ctx.Err()
		}
	}
}

// CurrentCursor returns an account's cursor.
func (s *Store) CurrentCursor(ctx context.Context, accountID int64) (int64, error) {
	var c int64
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM accounts WHERE id = ?`, accountID).Scan(&c)
	return c, err
}

// RestoreGap is added to every account's cursor after a restore.
const RestoreGap = 1 << 32

// AfterRestore moves every account's cursor well past any value a device could
// have seen before the restore, and raises oldest to match. Devices then find
// their cursor below oldest and do a full resync (spec 7.7), so none misses
// changes written after the restore under reused cursor numbers.
func (s *Store) AfterRestore(ctx context.Context) error {
	// The automatic backups listed may be another server's: this one never prunes them.
	if err := s.SetMeta(ctx, "backup.files", ""); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE accounts SET cursor = cursor + ?, oldest = cursor + ?`, RestoreGap, RestoreGap)
	return err
}
