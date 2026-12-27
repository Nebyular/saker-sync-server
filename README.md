# Saker Sync Server

Keep your [Saker](https://github.com/Nebyular/saker-browser) browser in sync across your devices: favourites,
Reading List, history, tabs and tab groups, saved addresses, settings and your list of extensions.

Saker Sync runs on a server you own, such as a home server, a NAS, an old PC or a small cloud machine. Everything is
encrypted on your devices with your passphrase before it's sent, so not even the person running the server can see your
browsing.

It's one small program with no database to install. One person usually runs it for their own devices and invites
family or friends.

## Get started

Pick the way that suits you. For Windows, Linux and macOS, first download the program for your system from
[Releases](https://github.com/Nebyular/saker-sync-server/releases).

**Docker**

```sh
git clone https://github.com/Nebyular/saker-sync-server
cd saker-sync-server/docker
# Edit compose.yaml: set SAKER_SYNC_ADMIN_NETWORKS to your home network, such as 192.168.1.0/24
docker compose up -d
docker compose logs saker-sync
```

**Windows**

Rename the download to `saker-sync.exe`. Open Command Prompt as an administrator, go to the folder with the program,
and run:

```
saker-sync.exe install
```

It installs Saker Sync as a Windows service and opens the setup page. See the [Windows guide](windows/README.md).

**Linux or macOS**

Rename the download to `saker-sync`, then in its folder run:

```sh
chmod +x saker-sync
./saker-sync serve
```

The program isn't notarised by Apple, so macOS may refuse to open it. Check that `shasum -a 256 saker-sync` matches
`SHA256SUMS` on the release page, then run `xattr -d com.apple.quarantine saker-sync` and try again.

To keep it running in the background on Linux, see the [systemd example](docs/guide.md#program).

## Set it up

When the server starts, it shows an address and a one-time setup code. Open the address in a browser and follow the
steps: create your admin account, choose how your devices connect, and create an invite.

<img src="docs/images/setup-1-code.webp" width="600" alt="The first setup page, asking for the setup code">

Then, in Saker, open **Settings › Sync**, enter the server's address and use the invite to create your account.

<img src="docs/images/saker-2-account.webp" width="600" alt="Creating an account in Saker with an invite code and a suggested passphrase">

**[Follow the step-by-step guide with pictures](docs/setup.md)**

Save your passphrase in your password manager. **Nobody can recover a lost passphrase**, not even the server's admin,
because your data is encrypted with it.

## Using it away from home

The simplest and safest way is to keep the server on your home network and connect through a VPN, like Tailscale or
WireGuard, when you're out. If you'd rather reach it directly from the internet, Saker Sync can get its own certificate from
Let's Encrypt, or sit behind a reverse proxy you already use. The [guide](docs/guide.md#internet) explains both.

## Backups

Download a backup from the admin page, or turn on automatic backups. A backup is protected with a passphrase you
choose, so keep that passphrase somewhere safe.

## More

- [Setting it up, step by step](docs/setup.md)
- [The full guide](docs/guide.md): configuration, backups and restoring, upgrades, the command line, and security
  details.
- How Saker Sync works: [version 1](docs/sync/saker-sync-v1.md) of the protocol and its encryption, and
  [what version 2 changes](docs/sync/saker-sync-v2.md).
- Found a problem? [Open an issue](https://github.com/Nebyular/saker-sync-server/issues). To report a security
  problem privately, use [GitHub's private reporting](https://github.com/Nebyular/saker-sync-server/security/advisories/new).

## Licence

GPL-3.0. See [LICENSE](LICENSE).
