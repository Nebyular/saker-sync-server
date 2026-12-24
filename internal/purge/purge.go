// Package purge runs the periodic clean-up of spec 10.4: tombstones older than
// 180 days (raising each account's oldest cursor), records of deleted spaces,
// sessions unused for 365 days and expired invites.
package purge

import (
	"context"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/app"
)

// Interval between purges; the first runs a minute after start.
const Interval = 6 * time.Hour

// Once runs one purge and logs what it removed.
func Once(ctx context.Context, a *app.App) error {
	res, err := a.Store.Purge(ctx)
	if err != nil {
		a.Log.Error("purge failed", "err", err)
		return err
	}
	a.Log.Info("purged", "tombstones", res.Tombstones, "spaceRecords", res.SpaceRecords, "sessions", res.Sessions,
		"devices", res.Devices, "invites", res.Invites, "adminSessions", res.AdminSessions, "logEntries", res.LogEntries)
	a.Store.Checkpoint(ctx)
	return nil
}

// Loop purges every Interval until ctx ends.
func Loop(ctx context.Context, a *app.App) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		Once(ctx, a)
		t.Reset(Interval)
	}
}
