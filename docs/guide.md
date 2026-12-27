# Saker Sync Server: the full guide

The reference server for [Saker Sync](sync/saker-sync-v1.md) ([version 2 changes](sync/saker-sync-v2.md)): keeps your Saker
favourites, Reading List, history, open tabs, settings and extension list the same on your
Macs and PCs. You host it yourself. It stores only ciphertext: everything is encrypted on
your devices with a key from your passphrase, which the server never sees.

It's one program with one SQLite file. Usually one person runs it for their own devices and
invites family members.

- [Run it with Docker](#docker)
- [Run it on Windows](#windows)
- [Run the program directly](#program) (Linux, macOS, Windows)
- [Set it up](#setup)
- [Reach it from the internet safely](#internet)
- [Backups and restoring](#backups)
- [Upgrades](#upgrades)
- [Configuration](#configuration)
- [Command line](#cli)
- [Security](#security)
- [Development](#development)

<a id="docker"></a>
## Docker

```sh
docker build -f docker/Dockerfile -t saker-sync .
docker run -d --name saker-sync --restart unless-stopped \
  -p 0.0.0.0:8443:8443 -v saker-sync-data:/data \
  -e SAKER_SYNC_ADMIN_NETWORKS=192.168.1.0/24 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --log-opt max-size=10m --log-opt max-file=3 \
  saker-sync
docker logs saker-sync        # shows the setup address and the one-time setup code
```

Or `docker compose up -d` in the `docker` folder (see [`compose.yaml`](../docker/compose.yaml)).

The image is distroless, runs as user 65532, needs no capabilities and works with a read-only
root filesystem: it writes only to the `/data` volume. It has a health check
(`saker-sync healthcheck`).

**Set `SAKER_SYNC_ADMIN_NETWORKS`** to the network you manage the server from (your home
LAN, for example `192.168.1.0/24`). In a container the admin pages answer only loopback
until it is set, because container networking can rewrite client addresses: rootless Docker
and Podman, Docker Desktop and some Kubernetes setups make every client, internet included,
look like a private address.

Publish the port for IPv4 (`0.0.0.0:8443:8443`). With an IPv6 mapping Docker's userland
proxy makes internet clients look like they come from the bridge network. On Docker Desktop
(Mac, Windows) every client looks like it comes from the VM's gateway, so there
`SAKER_SYNC_ADMIN_NETWORKS` can't tell the internet from your LAN: don't publish the port
beyond your network, or use `127.0.0.1` with `docker exec` or an SSH tunnel. Where every client
shares one address, they also share its connection and sign-in limits, so one of them can keep
the others out. That is another reason not to put such a setup on the internet.

<a id="windows"></a>
## Windows

From an administrator prompt: `saker-sync.exe install`. It installs a Windows service
running as its own virtual account, opens the firewall port, and opens the setup page.
Details, upgrades and uninstalling: [`windows/README.md`](../windows/README.md).

<a id="program"></a>
## The program directly

Download (or build) the file for your system, rename it to `saker-sync`, make it executable with
`chmod +x saker-sync`, then:

```sh
./saker-sync serve --data /var/lib/saker-sync
```

The data folder defaults to `$SAKER_SYNC_DATA`, or `~/.local/share/saker-sync` (Linux),
`~/Library/Application Support/Saker Sync Server` (macOS), `C:\ProgramData\SakerSync`
(Windows). The server listens on port 8443 on every address; use `SAKER_SYNC_ADDR` to change
that.

A systemd unit for Linux:

```ini
[Unit]
Description=Saker Sync Server
After=network-online.target
Wants=network-online.target

[Service]
User=saker-sync
ExecStart=/usr/local/bin/saker-sync serve --data /var/lib/saker-sync
StateDirectory=saker-sync
StateDirectoryMode=0700
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
# For ports below 1024 (443 with Let's Encrypt), instead of running as root:
# AmbientCapabilities=CAP_NET_BIND_SERVICE
# CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

`journalctl -u saker-sync` shows the setup code. Run the other commands as the same user, for
example `sudo -u saker-sync saker-sync users list --data /var/lib/saker-sync`: as root they
refuse a data folder that belongs to another user.

On Windows, `serve` and `restore` make the data folder for your account, SYSTEM and
Administrators only, and refuse an existing folder that others can use.

<a id="setup"></a>
## Setting it up

With pictures: [Setting up Saker Sync, step by step](setup.md).

On first start the server creates its data folder, a server secret and a self-signed
certificate, and prints **a setup address and a one-time setup code**:

```
  │ Saker Sync needs setting up. Open one of these in a browser:
  │   https://192.168.1.20:8443/admin/setup
  │ … check that its SHA-256 fingerprint is:
  │   3A:91:…:C4
  │ Setup code: K7QX-M2PA-ZR9D-4HWT
```

Until setup is done, the admin pages accept nothing but that code (a new one is made each
time the server starts), so nobody can take over a server that's reachable before you get
there. Open the address from your own network. The browser warns about the self-signed
certificate the first time: view the certificate, check that its SHA-256 fingerprint is the one
the server printed, and continue. If it isn't, stop: something is between you and the server.
Then:

1. **Admin:** a username, a password of at least 14 characters, and an authenticator app
   (scan the QR code; it is required).
2. **Recovery codes:** ten single-use codes, shown once. Keep them in your password manager;
   they let you sign in without the authenticator.
3. **Connection:** on this network only (self-signed), from the internet with your domain
   (Let's Encrypt), behind your own reverse proxy, or your own certificate files.
4. **First invite:** a code and a QR code. In Saker: Settings › Sync, then the
   server address and the code. With a self-signed certificate Saker shows its fingerprint
   once; check that it matches the one on the invite page and the overview.

Afterwards the admin app at `/admin` has the overview (version and updates, certificate,
storage, backups, warnings), users (lock, unlock, delete), invites, devices, security (password,
authenticator, recovery codes, sessions, allowed networks, sign-in log), backups and settings.
The admin can't read or reset anyone's data: it is encrypted with each user's passphrase.

Lost the admin password, authenticator and recovery codes? Run `saker-sync reset-admin` on
the server and restart it: it prints a new setup code. Users and their data are unchanged.
Automatic backups stop until the new admin sets a passphrase for them.

<a id="internet"></a>
## Reaching it from the internet safely

The server is built to face the internet directly, but expose only what you need:

- **Only from home?** Keep “on this network only”, and use a VPN (WireGuard, Tailscale) when
  away. Nothing is exposed.
- **With a domain:** point a DNS name at your public address, forward TCP **443** to the
  server's port (8443), and choose “from the internet, with my domain”. Saker Sync gets and
  renews a Let's Encrypt certificate itself (TLS-ALPN on port 443; for http-01 also forward
  port 80 and set `SAKER_SYNC_HTTP_ADDR=:80` or `:8080`). Plain HTTP is used only for that
  challenge; everything else on it is redirected.
- **Behind a reverse proxy** (Caddy, nginx, Traefik): choose “behind my own reverse proxy”
  and enter every address your devices use (`https://sync.example.com`): sign-ins count only
  for those, and new versions of Saker can't sign in until there is one.
  Saker Sync then serves plain HTTP for the proxy.
  - **Trusted proxies:** list the proxy's address as a trusted proxy (`127.0.0.1` if it runs on
    the same machine). Setup and Settings refuse proxy mode without one, and the server won't
    start without one. In proxy mode Saker Sync **answers only the trusted proxies**: connections
    from any other address are closed before anything is read (loopback may still read
    `GET /v1/info`, for `saker-sync healthcheck`).
  - **What to trust:** trusted proxies must be private addresses no wider than /16 (IPv6 /48),
    unless you set `SAKER_SYNC_TRUSTED_PROXIES_UNCHECKED=1`. **Every host in a listed network can
    choose the client address it reports**, for the admin check and the rate limits, so list the
    proxy's own address rather than a subnet wherever you can. Trusting `127.0.0.1` trusts every
    program on the server's machine.
  - **The client's address:** the proxy must **set** `X-Forwarded-For` to the address it saw, not
    append to one the client sent (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`; Caddy
    does this itself). In any mode, requests from a trusted proxy without a usable
    `X-Forwarded-For` get **400** (`Forwarded` isn't read), and the admin pages refuse requests
    with forwarded headers from anyone else.
  - **Listening address:** in proxy mode Saker Sync listens on `127.0.0.1:8443` unless
    `SAKER_SYNC_ADDR` says otherwise. In Docker, use a private container network with a fixed
    address for the proxy, trust only that address, and don't publish the port.
  - **Events:** make sure the proxy passes `/v1/events` and `/v2/events` unbuffered.
  - **Example (Caddy):** `sync.example.com { reverse_proxy 127.0.0.1:8443 }` with
    `SAKER_SYNC_TLS=proxy`, `SAKER_SYNC_TRUSTED_PROXIES=127.0.0.1` and
    `SAKER_SYNC_ADDRESSES=https://sync.example.com`.

Whatever you choose:

- `/admin` answers only this machine and its own private subnets by default (“local”:
  loopback plus the private subnets of its network interfaces, not container or VM bridges),
  plus the networks you add. From a VPS, reach it through an SSH tunnel (`ssh -L 8443:127.0.0.1:8443 vps`, then
  `https://localhost:8443/admin`) or add your own address in Security › Networks.
- The overview warns when the admin pages are reachable from the internet, the certificate is
  about to expire, or there's no recent backup.
- Give the server a host name of its own. Browsers send a host's cookies to every port on it, so
  another service on the same name could read the admin's.
- New accounts need an invite, and registration can be closed in Settings.

<a id="backups"></a>
## Backups and restoring

A backup is one file holding a consistent snapshot of the database, the server secret, the
configuration and the self-signed certificate's key (so devices' certificate pins still match
after a restore), encrypted with a passphrase you choose (Argon2id, then AES-256-GCM in
authenticated chunks). Users' data inside stays encrypted with their own passphrases.

- **Admin app › Backups › Download Backup**, or `saker-sync backup FILE` on the server (it may
  be running).
- **Automatic backups:** Backups › Automatic backups: every N hours into a folder (ideally
  another disk), keeping the newest K. Only backups the server wrote itself are ever removed, and
  none is begun if it wouldn't fit on the disk. After a restore, older backups are left for you to
  delete.
- Store the passphrase in your password manager: without it the backup can't be read.

**Restoring** (also onto a new machine):

```sh
# stop the server first
saker-sync restore saker-sync-20261213-031500.sksbak --data /var/lib/saker-sync [--keep-devices]
# Docker: the container's user (65532) must be able to read the backup file first
#   sudo chown 65532 FILE
#   docker run --rm -it -v saker-sync-data:/data -v "$PWD":/in saker-sync restore /in/FILE
```

The files it replaces are moved to `pre-restore-<time>/` in the data folder, not deleted.
A restore brings back everything as it was: the admin password, authenticator and recovery
codes of that time, open invites, and users and devices removed since. Admin browser sessions
are always signed out, and so is every device, which signs in again with its passphrase. With
`--keep-devices`, devices signed in when the backup was made keep working: that includes any
lost or removed since. A restore moves every account's
change cursor (and `oldest`) far ahead, so each device does a full resync on its next sync and
uploads what it changed after the backup.

<a id="upgrades"></a>
## Upgrades

The overview reports a newer release (it never installs one). To upgrade:

- **Docker:** rebuild or pull the new image, then `docker compose up -d` (or remove and run
  the container again with the same volume).
- **Windows:** stop the service, replace `C:\Program Files\Saker Sync\saker-sync.exe`, start it.
- **Program:** stop it, replace the file, start it.

Make a backup before you replace the program, because the older version can't restore a backup made by
a newer one. The database schema is upgraded in place when the server starts.

**From 0.1.0 to 0.1.1:** a 0.1.0 server can't open the database afterwards, so going back means
restoring the backup. New accounts use version 2 of the sync protocol. Existing ones go on
working with the apps they have until their owner moves them in Saker for macOS (Settings ›
Sync); from then on every device needs a version of Saker that speaks version 2. The Users page
marks the accounts still on version 1 with "Needs update". Behind a reverse proxy, also enter your devices'
addresses in Settings › Connection.

<a id="configuration"></a>
## Configuration

The web app writes `config.json` in the data folder. These environment variables override it
(and the web app then shows the setting as fixed):

| Variable | Meaning |
|---|---|
| `SAKER_SYNC_DATA` | data folder |
| `SAKER_SYNC_ADDR` | listen address, default `:8443` |
| `SAKER_SYNC_TLS` | `self-signed`, `acme`, `files` or `proxy` |
| `SAKER_SYNC_DOMAIN` | domain for Let's Encrypt (or the proxy's public name) |
| `SAKER_SYNC_ADMIN_NETWORKS` | comma-separated addresses or networks allowed to reach `/admin` |
| `SAKER_SYNC_TRUSTED_PROXIES` | comma-separated proxy addresses whose `X-Forwarded-For` is believed; required with `SAKER_SYNC_TLS=proxy`, and then the only addresses answered |
| `SAKER_SYNC_ADDRESSES` | comma-separated addresses devices use, for example `https://sync.example.com`; needed behind a reverse proxy |
| `SAKER_SYNC_HTTP_ADDR` | plain-HTTP address for Let's Encrypt http-01, for example `:80` |
| `SAKER_SYNC_CERT_FILE`, `SAKER_SYNC_KEY_FILE` | PEM files for `files` mode (reloaded when they change) |
| `SAKER_SYNC_LOG_LEVEL` | `error`, `warn`, `info` or `debug` |
| `SAKER_SYNC_TRUSTED_PROXIES_UNCHECKED` | `1` allows public or wide trusted-proxy networks |
| `SAKER_SYNC_MIN_FREE_MIB` | writes are refused (507) when the data disk has less free space than this, or 5% of the disk if that's less; default 1024, `0` turns it off |
| `SAKER_SYNC_MAX_CONNECTIONS` | open connections at once, default 1024 |
| `SAKER_SYNC_CONTAINER` | `1` (set by the image): the admin pages answer only loopback until `SAKER_SYNC_ADMIN_NETWORKS` is set |

Data folder contents: `sync.db` (SQLite, WAL), `secret.key`, `config.json`, `tls/`,
`acme/`, `backups/`, `logs/` (Windows service). All are readable by the server's user only.

<a id="cli"></a>
## Command line

```
saker-sync serve | version | healthcheck
saker-sync invite create [--note N] [--days D] | invite list | invite revoke ID
saker-sync users list | users lock NAME | users unlock NAME | users delete NAME --confirm NAME
saker-sync devices list | devices remove ID
saker-sync backup FILE | restore FILE | reset-admin
saker-sync install [--port P] | uninstall [--remove-data]     (Windows)
```

Every command takes `--data DIR`. Backup passphrases are read from the terminal without echo,
or from `SAKER_SYNC_BACKUP_PASSPHRASE`.

<a id="security"></a>
## Security

What the server holds: account names, device names, collection names, record counts, sizes and
times, and ciphertext. A stolen server or backup reveals no browsing data. See section 11 of the
spec for the threat model. Hardening (spec section 10.5):

- **TLS** 1.2 or later (1.3 preferred), ECDHE with AES-GCM or ChaCha20-Poly1305 only; HSTS on
  every response; plain HTTP only for ACME challenges. The self-signed certificate doesn't name
  the machine or its addresses, and it keeps its key across renewals, so devices' pins stay valid.
- **Timeouts and sizes:** read-header 10 s, read 60 s, write 60 s (event streams set a deadline
  per write), idle 30 s; headers 16 KiB; request bodies capped before they're read. At most 4
  writes and 4 record reads per account at once; bodies are reserved as they arrive (32 MiB in
  all, 4 MiB for account creation) and record pages at three times their size (72 MiB in all),
  of which one account (or, for account creation, one network) may hold a quarter or a third,
  with `429` or `503` and `Retry-After` after a 5-second wait. Bodies and pages must move at
  64 KiB/s after 10 seconds, or the request is cut off. At most 32 requests at once on one HTTP/2
  connection. Large deletions go in batches, so they don't hold up other accounts.
- **Rate limits:** per address on sign-in, prelogin, account creation, invite codes, setup
  codes, unknown tokens and admin sign-in, with lockouts that double each time. IPv6 clients are
  also limited per /48.
  - Users: sign-in failures lock a username only from the address they came from (10 in 10
    minutes: 15 minutes, then 30, 60…). Failures from many addresses only slow that username down,
    so nobody can lock its owner out.
  - Admin: failures lock the address (5 in 15 minutes), and failures for the admin's username from
    many addresses only slow it down. A browser the admin has signed in with before has a limit of
    its own, so others at its address can't lock it out. Wrong authenticator codes with the right
    password (10 in a day, from anywhere) lock authenticator codes for a while; recovery codes
    still work.
  - Accounts: 5 passphrase changes and account deletions an hour per account, counted once the
    passphrase is right; wrong ones count per device. Each invite allows 5 refused attempts (such
    as a taken username).
  - Tokens: unknown tokens lock out only requests without a valid token, per address and per IPv6
    /48.
  - A full limit table forgets its least recently active entry that isn't locked, so a flood
    neither locks out new addresses nor frees anyone from a lock.
- **Connections:** at most 8 event connections per account and 256 in all, and 1024 connections at
  once. One address or IPv6 /64 may have 64, and one IPv6 /48 or IPv4 /24 may have 256; past that,
  a new connection closes the one idle longest. Trusted proxies, and loopback in proxy mode, aren't
  capped; behind a proxy the same numbers cap each client's requests in progress. When all 1024 are
  open, a new client closes the connection idle longest, or one whose request has moved nothing for
  45 seconds.
- **Quotas:** every record, deletions included, counts its ciphertext plus 256 bytes and its
  names against the account's storage until it's purged; at most 50 devices and 1000 deleted
  spaces per account; writes are refused when the disk is nearly full. New accounts and
  passphrase changes use the default key parameters, so prelogin's made-up answers for unknown
  usernames look like everyone's.
- **Secrets at rest:** session tokens, invite codes and recovery codes only as SHA-256, compared
  in constant time; `authKey` and the admin password only as Argon2id; the TOTP secret encrypted
  with a key from the server secret. Prelogin answers unknown usernames with stable made-up
  parameters, so it doesn't reveal who has an account.
- **Admin app:** only this machine and its own private subnets by default (loopback only in a container until `SAKER_SYNC_ADMIN_NETWORKS` is set); `__Host-` cookies that are
  `Secure`, `HttpOnly` and `SameSite=Strict`; 12-hour sessions; password and code again every
  15 minutes for changes, and each time for a new authenticator or new recovery codes; CSRF tokens and `Origin` checks on every form; a strict Content Security
  Policy with no inline script or style; no third-party assets; `frame-ancestors 'none'`,
  `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`.
- **API:** bearer tokens only; it reads no cookies, sends no CORS headers and refuses requests sent
  by web pages. Writes check again, as they are stored, that the device is still signed in.
- **Logs:** method, route, status, account id and time; never bodies, tokens, codes, passwords or
  keys. (The setup code is printed on purpose, until setup is done.) Lines that anyone can cause are
  limited to a few a second after the first 200. The sign-in log keeps at most 100,000 entries,
  and doesn't record usernames that don't exist.
- **Process:** non-root, read-only root filesystem and no capabilities in Docker; a virtual
  service account with access to its data folder only on Windows; one server per data folder
  (a lock file).
- **Supply chain:** dependencies pinned in `go.sum`; `govulncheck` clean; reproducible builds with
  `-trimpath`.

<a id="development"></a>
## Development

```sh
scripts/check.sh            # gofmt, vet (also Windows), test -race, fuzzers, govulncheck
go vet ./... && go test ./...
go test ./internal/api -run '^$' -fuzz '^FuzzDecodeRecords$' -fuzztime 20s   # one per decoder
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run ./cmd/vectors        # regenerates docs/sync/test-vectors.json (a test checks it)

# Release builds (static, reproducible):
for t in linux/amd64 linux/arm64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -buildid= -X main.version=0.1.1" -o dist/ ./cmd/saker-sync
done
(cd dist && shasum -a 256 * > SHA256SUMS)

# End-to-end against a fresh local server:
SAKER_SYNC_ADDR=127.0.0.1:18443 go run ./cmd/saker-sync serve --data /tmp/ss   # note the setup code
go run ./cmd/smoketest -url https://127.0.0.1:18443 -data /tmp/ss -code XXXX-XXXX-XXXX-XXXX
```

Layout: `cmd/saker-sync` (the program, Windows service), `cmd/vectors`, `cmd/smoketest`,
`internal/api` (HTTP API and events), `internal/admin` (setup and admin web app; templates and
static files are embedded), `internal/store` (SQLite), `internal/tlsconf`, `internal/ratelimit`,
`internal/totp` (RFC 6238), `internal/backup`, `internal/purge`, `internal/config`,
`internal/netutil`, `internal/cryptoutil`, `docker/`, `windows/`.

Dependencies: the Go standard library, `golang.org/x/crypto` (Argon2id, ACME), `golang.org/x/sys`
(Windows service, file locks, terminal), `golang.org/x/time` (rate limits), `modernc.org/sqlite`
(pure-Go SQLite) and `rsc.io/qr` (QR codes), plus what those need.
