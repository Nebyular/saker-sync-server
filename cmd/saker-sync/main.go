// Command saker-sync is the Saker Sync Server: a self-hosted, end-to-end
// encrypted sync server for Saker (spec: docs/sync/saker-sync-v1.md).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/app"
	"github.com/Nebyular/saker-sync-server/internal/backup"
	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/datadir"
	"github.com/Nebyular/saker-sync-server/internal/flock"
	"github.com/Nebyular/saker-sync-server/internal/server"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// version is set at build time with -ldflags "-X main.version=1.2.3".
var version = "0.1.1-dev"

const usage = `Saker Sync Server %s

Usage: saker-sync [command] [options]

Commands:
  serve                     run the server (the default)
  version                   print the version
  invite create [--note N] [--days D]
  invite list
  invite revoke ID
  users list
  users lock NAME | users unlock NAME
  users delete NAME --confirm NAME
  devices list
  devices remove ID
  backup FILE               write an encrypted backup (the server may be running)
  restore FILE              restore a backup (stop the server first)
  reset-admin               remove the admin so setup runs again (restart the server after)
  healthcheck               exit 0 if the local server answers (for Docker)
  install [--port P]        Windows: install and start the Windows service
  uninstall [--remove-data] Windows: remove the service and firewall rule

Every command takes --data DIR (default: $SAKER_SYNC_DATA or %s).
Backup passphrases are read from the terminal, or from $SAKER_SYNC_BACKUP_PASSPHRASE.
`

func defaultDataDir() string {
	if d := os.Getenv("SAKER_SYNC_DATA"); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "SakerSync")
	case "darwin":
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, "Library", "Application Support", "Saker Sync Server")
		}
	default:
		if x := os.Getenv("XDG_DATA_HOME"); x != "" {
			return filepath.Join(x, "saker-sync")
		}
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, ".local", "share", "saker-sync")
		}
	}
	return "saker-sync-data"
}

func main() {
	if handled, err := runAsService(); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "saker-sync:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Printf(usage, version, defaultDataDir())
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		data := fs.String("data", defaultDataDir(), "data folder")
		fs.Parse(args)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := checkRunAs(*data); err != nil {
			return err
		}
		return server.Run(ctx, server.Options{DataDir: *data, Version: version})
	case "invite":
		return inviteCmd(args)
	case "users":
		return usersCmd(args)
	case "devices":
		return devicesCmd(args)
	case "backup":
		return backupCmd(args)
	case "restore":
		return restoreCmd(args)
	case "reset-admin":
		return resetAdminCmd(args)
	case "healthcheck":
		return healthcheck(args)
	case "install":
		return install(args)
	case "uninstall":
		return uninstall(args)
	default:
		fmt.Fprintf(os.Stderr, usage, version, defaultDataDir())
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// parse parses flags that may come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// openStore opens the database for an admin command. The server may be running;
// SQLite's WAL lets both work.
func openStore(dataDir string) (*store.Store, error) {
	p := filepath.Join(dataDir, server.DBFile)
	st, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("no Saker Sync database in %s (use --data)", dataDir)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is a link or not a file; it was not opened", p)
	}
	if err := checkRunAs(dataDir); err != nil {
		return nil, err
	}
	// Only starting the server upgrades the data, so that a backup made before
	// that can still be used by the older version.
	db, err := store.OpenCurrent(p)
	if errors.Is(err, store.ErrOlder) {
		return nil, fmt.Errorf("%w: use the older program for this, or start the server with this one first, which upgrades the data", err)
	}
	return db, err
}

func inviteCmd(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	note := fs.String("note", "", "note, such as whose device it's for")
	days := fs.Int("days", 7, "days the invite stays valid (1 to 30)")
	pos := parse(fs, args)
	if len(pos) == 0 {
		return errors.New("invite: say create, list or revoke")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch pos[0] {
	case "create":
		if *days < 1 || *days > 30 {
			return errors.New("--days must be 1 to 30")
		}
		code := cryptoutil.NewCode(4)
		exp := time.Now().Add(time.Duration(*days) * 24 * time.Hour)
		n := strings.TrimSpace(*note)
		if len([]rune(n)) > 80 {
			n = string([]rune(n)[:80])
		}
		if _, err := st.CreateInvite(ctx, cryptoutil.SHA256(cryptoutil.NormaliseCode(code)), n, exp); err != nil {
			return err
		}
		fmt.Printf("Invite code: %s\nValid until: %s\nIt works once. In Saker: Settings › Sync, then the server address and this code.\n",
			code, exp.UTC().Format(time.RFC1123))
		return nil
	case "list":
		list, err := st.Invites(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNOTE\tEXPIRES\tSTATUS")
		for _, i := range list {
			status := "waiting"
			if !i.UsedAt.IsZero() {
				status = "used by " + i.UsedBy
			} else if time.Now().After(i.Expires) {
				status = "expired"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", i.ID, i.Note, i.Expires.Format(time.DateOnly), status)
		}
		return tw.Flush()
	case "revoke":
		if len(pos) != 2 {
			return errors.New("invite revoke ID")
		}
		var id int64
		if _, err := fmt.Sscan(pos[1], &id); err != nil {
			return errors.New("the invite ID is a number (see invite list)")
		}
		if err := st.RevokeInvite(ctx, id); err != nil {
			return err
		}
		fmt.Println("Revoked.")
		return nil
	}
	return fmt.Errorf("invite: unknown action %q", pos[0])
}

func usersCmd(args []string) error {
	fs := flag.NewFlagSet("users", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	confirm := fs.String("confirm", "", "the username again, to confirm a deletion")
	pos := parse(fs, args)
	if len(pos) == 0 {
		return errors.New("users: say list, lock, unlock or delete")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if pos[0] == "list" {
		list, err := st.Accounts(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USER\tSTORAGE\tRECORDS\tDEVICES\tLAST SEEN\tSTATUS")
		for _, a := range list {
			status := "active"
			if a.Locked {
				status = "locked"
			}
			seen := "never"
			if !a.LastSeen.IsZero() {
				seen = a.LastSeen.Format(time.DateTime)
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\t%s\n", a.Username, a.Bytes, a.Records, a.Devices, seen, status)
		}
		return tw.Flush()
	}
	if len(pos) != 2 {
		return errors.New("users " + pos[0] + " NAME")
	}
	acc, err := st.AccountByUsername(ctx, pos[1])
	if err != nil {
		return fmt.Errorf("no user %q", pos[1])
	}
	switch pos[0] {
	case "lock", "unlock":
		if err := st.SetLocked(ctx, acc.ID, pos[0] == "lock"); err != nil {
			return err
		}
		fmt.Printf("%s is %sed.\n", acc.Username, pos[0])
		return nil
	case "delete":
		if *confirm != acc.Username {
			return fmt.Errorf("to delete %s and all their data, add --confirm %s", acc.Username, acc.Username)
		}
		if err := st.DeleteAccount(ctx, acc.ID, ""); err != nil {
			return err
		}
		fmt.Printf("%s and their data are deleted.\n", acc.Username)
		return nil
	}
	return fmt.Errorf("users: unknown action %q", pos[0])
}

func devicesCmd(args []string) error {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	pos := parse(fs, args)
	if len(pos) == 0 {
		return errors.New("devices: say list or remove")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	switch pos[0] {
	case "list":
		list, err := st.Devices(ctx, 0)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tUSER\tNAME\tPLATFORM\tLAST SEEN")
		for _, d := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.ID, d.Username, d.Name, d.Platform, d.LastSeen.Format(time.DateTime))
		}
		return tw.Flush()
	case "remove":
		if len(pos) != 2 {
			return errors.New("devices remove ID")
		}
		if err := st.AdminDeleteDevice(ctx, pos[1]); err != nil {
			return err
		}
		fmt.Println("Removed and signed out.")
		return nil
	}
	return fmt.Errorf("devices: unknown action %q", pos[0])
}

func passphrase(confirm bool) (string, error) {
	if p := os.Getenv("SAKER_SYNC_BACKUP_PASSPHRASE"); p != "" {
		return p, nil
	}
	p, err := readSecret("Backup passphrase: ")
	if err != nil {
		return "", err
	}
	if confirm {
		q, err := readSecret("Passphrase again: ")
		if err != nil {
			return "", err
		}
		if p != q {
			return "", errors.New("the passphrases don't match")
		}
	}
	return p, nil
}

func backupCmd(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("backup FILE")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	pass, err := passphrase(true)
	if err != nil {
		return err
	}
	key, err := backup.NewKey(pass)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(pos[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = backup.Write(context.Background(), f, backup.Source{Snapshot: st.Snapshot, DataDir: *data, TempDir: *data, Version: version}, key)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(pos[0])
		return err
	}
	st.SetMeta(context.Background(), "backup.last", time.Now().UTC().Format(time.RFC3339))
	st.SetMeta(context.Background(), "backup.lastFile", pos[0])
	fmt.Println("Backup written to", pos[0])
	return nil
}

func restoreCmd(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	keepDevices := fs.Bool("keep-devices", false, "keep devices signed in as they were, including any removed since the backup")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("restore FILE")
	}
	if err := checkRunAs(*data); err != nil {
		return err
	}
	if err := datadir.Ensure(*data); err != nil {
		return err
	}
	lock, err := flock.Acquire(filepath.Join(*data, ".lock"))
	if err != nil {
		if errors.Is(err, flock.ErrLocked) {
			return errors.New("stop the server before restoring")
		}
		return err
	}
	defer lock.Release()
	pass, err := passphrase(false)
	if err != nil {
		return err
	}
	old, created, err := backup.Restore(pos[0], pass, *data, !*keepDevices)
	if err != nil {
		return err
	}
	fmt.Printf("Restored the backup from %s into %s.\n", created.Local().Format(time.DateTime), *data)
	if old != "" {
		fmt.Println("The files it replaced are in", old)
	}
	fmt.Println()
	fmt.Println("Everything is as it was when the backup was made. That brings back:")
	fmt.Println("  - the admin password, authenticator and recovery codes of that time;")
	fmt.Println("  - invites that were still open, and users or devices removed since;")
	if !*keepDevices {
		fmt.Println("Every device was signed out and signs in again with its passphrase.")
	} else {
		fmt.Println("  - device sign-ins of that time, including ones removed since.")
		fmt.Println("    If a device was lost or removed after the backup, restore again without --keep-devices.")
	}
	fmt.Println("Admin browser sessions were signed out. Check Users, Devices and Invites after starting the server.")
	return nil
}

func resetAdminCmd(args []string) error {
	fs := flag.NewFlagSet("reset-admin", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	parse(fs, args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.ResetAdmin(context.Background()); err != nil {
		return err
	}
	fmt.Println("The admin is removed. Restart the server: it prints a new setup code. Users and their data are unchanged.")
	fmt.Println("Automatic backups stop until the new admin sets a passphrase for them.")
	return nil
}

// healthcheck asks the local server for /v1/info. It connects only to the
// loopback address and checks the answer, not the certificate (which may be
// self-signed); nothing secret is sent.
func healthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	parse(fs, args)
	cs, err := config.Load(*data, os.Getenv)
	if err != nil {
		return err
	}
	c := cs.Get()
	_, port, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return err
	}
	scheme := "https"
	if c.TLS == config.TLSProxy {
		scheme = "http"
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // loopback liveness probe only
	}}
	req, err := http.NewRequest("GET", scheme+"://127.0.0.1:"+port+"/v1/info", nil)
	if err != nil {
		return err
	}
	// In any mode, when loopback is a trusted proxy, requests must name a
	// client (or get 400); this probe is its own client. From a peer that isn't
	// a trusted proxy the header is ignored.
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: the server answered %d", resp.StatusCode)
	}
	return nil
}

// Make sure the app package's secret file name and the backup's agree.
var _ = map[bool]int{app.SecretFile == backup.SecretName: 0}
