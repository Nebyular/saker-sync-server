# Setting up Saker Sync, step by step

This takes about ten minutes. You need the server [installed and running](../README.md#get-started), an
authenticator app, and [Saker](https://github.com/Nebyular/saker-browser) on the device you want to sync.

The codes, keys and addresses in the pictures are from a demo server that no longer exists. Yours will be different.

## On the server

### 1. Find the address and the setup code

When the server starts for the first time, it prints an address and a one-time setup code:

```
Saker Sync needs setting up. Open one of these in a browser:
  https://192.168.1.20:8443/admin/setup
Setup code: K7QX-M2PA-ZR9D-4HWT
```

Where to look:

- **Docker:** run `docker logs saker-sync`
- **Windows:** the window where you ran `saker-sync.exe install`
- **Linux and macOS:** the terminal where you started it

### 2. Enter the code

Open the address on a device on the same network. Your browser will warn that the connection isn't private. That's
expected: the server made its own certificate, which your browser hasn't seen before.

Before you continue, view the certificate in the browser's warning and compare its SHA-256 fingerprint with the one
printed above the setup code. If they match, continue to the page and enter the code. If they don't, stop: something is
between you and the server.

<img src="images/setup-1-code.webp" width="640" alt="The first setup page, asking for the setup code">

### 3. Create the admin

This account manages the server. It can't read anyone's synced data.

Choose a username and a password of at least 14 characters. Then scan the QR code with your authenticator app and
type the six-digit code it shows.

<img src="images/setup-2-admin.webp" width="640" alt="The admin page, with a username, a password and a QR code for an authenticator app">

### 4. Save your recovery codes

If you lose your authenticator, one of these codes lets you in. They're shown only once, so save them in your password
manager before you continue.

<img src="images/setup-2b-recovery-codes.webp" width="640" alt="Ten recovery codes with a Copy Codes button">

### 5. Choose how your devices connect

For a home network or a VPN, keep **On this network only** and click Continue. You can leave the other fields empty.

<img src="images/setup-3-connection.webp" width="640" alt="The connection choices, with On this network only selected">

To use your own domain or a reverse proxy, see
[Reaching it from the internet safely](guide.md#internet). You can change this later in Settings.

### 6. Create an invite

Click **Create Invite**. Keep this page open: you need the address, the invite code and the fingerprint in a moment.
Each invite makes one account.

<img src="images/setup-4-invite.webp" width="640" alt="The invite page, with the server address, the invite code and the certificate fingerprint">

## In Saker

### 7. Connect to the server

Open **Settings › Sync**, enter the server address and click **Check**.

Saker shows the server's fingerprint. Compare it with the one on the invite page. If they match, click **Trust This
Certificate**. If they don't, stop: you may be talking to a different server.

<img src="images/saker-1-fingerprint.webp" width="640" alt="Saker's Sync settings showing the server's certificate fingerprint">

### 8. Create your account

Choose a username, enter the invite code, and set a passphrase. **Suggest a Passphrase** makes a strong one for you.

**Save the passphrase in your password manager.** It encrypts your data, and nobody can recover it, not even the
server's admin.

<img src="images/saker-2-account.webp" width="640" alt="Creating an account in Saker with an invite code and a suggested passphrase">

Click **Create Account**. Saker tells you what will be synced, and nothing is sent until you click **Sync**.

### 9. Add your other devices

On each one, open **Settings › Sync**, connect to the same address, and choose **Sign in to my account**. Use the same
username and passphrase. You don't need another invite.

To let someone else use your server, create an invite for them on the admin page.

## The admin page

Go to `/admin` on your server's address to see its status, create invites, remove devices and make backups.

<img src="images/admin-overview.webp" width="720" alt="The admin overview, with the server address, version, certificate, storage and backups">

It's a good idea to turn on automatic backups now, under **Backups**.

## If something doesn't work

- **The page doesn't open.** Check that you're on the same network as the server and that port 8443 isn't blocked by a
  firewall. The address starts with `https://`.
- **"The Saker Sync admin pages aren't available from this network."** In Docker, set `SAKER_SYNC_ADMIN_NETWORKS` to
  your home network, such as `192.168.1.0/24`, and start the container again.
- **The setup code is refused.** A new code is made each time the server starts. Use the newest one.
- **You're locked out of the admin page.** Use a recovery code. If you've lost those too, run
  `saker-sync reset-admin` on the server and restart it. Nobody's synced data is affected.
- **Windows warns about the program.** See the [Windows guide](../windows/README.md).

Still stuck? [Open an issue](https://github.com/Nebyular/saker-sync-server/issues).
