# Saker Sync, version 1: protocol and encryption

Status: draft, 2026-12-13. Private until the user authorises publishing. It lives in the `saker-sync-server`
repository with the reference server; Saker for Windows and Saker for macOS both implement it.

Saker Sync keeps a profile's favourites, Reading List, history, open tabs, settings and extension list the same across
the user's devices, on Windows and macOS. It runs through a **Saker Sync Server that the user hosts themselves**. There
is no Saker-run service.

The server stores and relays only ciphertext. Every record is encrypted on the device with a key derived from a
passphrase the server never sees.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Goals and limits

**Goals**

- One protocol and one record format for Windows and macOS. The two apps share no code, only this document.
- End-to-end encryption. A full copy of the server's database reveals:
  - account names;
  - device names (chosen by the user);
  - record counts, sizes and times;
  - collection names.

  It reveals no browsing data.
- Self-hosted on modest hardware: a NAS, a Raspberry Pi, a small VPS. One program, one SQLite file.
- No conflicting writes. Each record is merged on the device by rules every client applies the same way (section 6).
- Forward compatible. Unknown fields, collections and record versions are kept, not dropped (section 9).

**Not synced, by design**

- Passwords: left to the user's password manager.
- Cookies, sign-ins and website data.
- Extensions' own data (`storage.sync`): the system WebKit on macOS and Saker's engine on Windows give no way to
  carry it.
- Downloads and files.

**Not offered**

- Account recovery. A forgotten passphrase means starting again from one device's data (section 3.6).
- Sharing between accounts.

## 2. Terms

| Term | Meaning |
|---|---|
| Server | A Saker Sync Server, at a base URL such as `https://nas.local:8443/` |
| Account | A user on that server: a username, an authentication hash, a key bundle and records |
| Space | One synced profile inside an account (Personal, Work…). A local Saker profile links to at most one space |
| Device | One installation of Saker signed in to the account, with its own token |
| Collection | A kind of record: `favourites`, `readingList`, `history`, `tabs`, `settings`, `profile`, `addresses`, `extensions` |
| Record | One encrypted item: an envelope (section 5.1) around an encrypted payload (section 5.2) |
| Cursor | The server's change counter for an account, a 64-bit integer that only increases |

## 3. Keys and encryption

### 3.1 Passphrase to keys

When the account is created, the client picks a random 16-byte `kdfSalt` and the parameters below. The server keeps
both and returns them before sign-in (section 7.3).

```
stretched = Argon2id(password = UTF-8(NFC(passphrase)), salt = kdfSalt,
                     memory = 65536 KiB, iterations = 3, parallelism = 1, length = 32)
masterKey = HKDF-SHA256(ikm = stretched, salt = empty, info = "saker-sync v1 master", length = 32)
authKey   = HKDF-SHA256(ikm = stretched, salt = empty, info = "saker-sync v1 auth",   length = 32)
```

- The passphrase MUST be at least 12 characters. Clients SHOULD show a strength estimate.
- The parameters are stored with the account and come from the server, which may be hostile: weaker parameters would
  make guessing the passphrase cheaper, and one salt for every account would let one guess test them all. Clients MUST
  accept only `memory` from 65536 to 1048576 KiB, `iterations` from 3 to 10 and a `kdfSalt` of exactly 16 bytes, and
  refuse anything else before deriving a key.
- Clients create accounts and change passphrases with the defaults above (65536 KiB, 3 iterations) and a new random
  salt. The reference server refuses other parameters there (`400`), so the made-up parameters `POST /v1/prelogin`
  returns for an unknown username (section 7.3) look like everyone's.
- `masterKey` never leaves the device.
- `authKey` is sent to sign in (section 7.3). The server stores only
  `Argon2id(authKey, serverSalt, 19456 KiB, 2, 1, 32)` with its own random `serverSalt`. A server leak therefore gives
  neither the passphrase nor `masterKey`.

### 3.2 Account key bundle

The account's data is encrypted with random keys, wrapped by `masterKey`. Changing the passphrase rewraps the bundle
and re-encrypts no records.

```
bundle = {
  "v": 1,
  "revision": <the revision it is stored as>,
  "spaces": {
    "<spaceId>": { "dataKey": base64(32 random bytes), "idKey": base64(32 random bytes) }
  }
}
wrappedBundle = AES-256-GCM(key = masterKey, nonce = 12 random bytes, aad = "saker-sync v1 bundle",
                            plaintext = UTF-8(JSON(bundle)))
```

- Each space has its own `dataKey`, which encrypts payloads, and its own `idKey`, which derives record ids
  (section 3.4).
- The wrapped bundle is stored on the server (section 7.6) as `{ "nonce", "ciphertext", "revision" }`.
- `revision` increases with each change. A client MUST re-read the bundle when the server reports a newer revision.
- `revision` is also inside the encrypted bundle, so a server can't give an old bundle a new number. A client MUST
  refuse a bundle whose inner `revision` differs from the one stored beside it, and one older than the newest it has
  seen. (A device signing in for the first time has seen none, so it trusts the server's newest.)
- During a key rotation (section 3.5) a space also has `dataKeyNext`, and `rotation`:
  `{ "device": "<device id>", "started": <milliseconds since 1970> }`. A rotation that replaced an unfinished one
  also has `dataKeysOld`, a list of at most 16 base64 keys. Clients keep fields they don't know.

### 3.3 Record encryption

```
ciphertext = AES-256-GCM(key = dataKeyNext of the record's space if it has one, otherwise its dataKey,
                         nonce = 12 random bytes,
                         aad = "saker-sync v1|" + spaceId + "|" + collection + "|" + recordId,
                         plaintext = UTF-8(JSON(payload)))
```

- Each record carries `nonce` and `ciphertext` (which includes the 16-byte tag) in its envelope.
- To decrypt, clients try `dataKeyNext` (when there is one), then `dataKey`, then the keys in `dataKeysOld`.
- The AAD binds a payload to its space, collection and id. A server that moves ciphertext between records causes a
  decryption failure, which clients MUST treat as a damaged record. They log it, skip it, and never apply it.
- Nonces MUST come from a cryptographically secure generator. With fewer than 2^32 encryptions per key, random nonces
  are safe. A client SHOULD rotate a space's `dataKey` (section 3.5) when it has written 2^30 records.

### 3.4 Record ids

- Records without a natural key (history visits, addresses) use a random UUID, written in lower case.
- Records with a natural key use a keyed hash, so two devices saving the same item produce the same id without
  revealing it:

  ```
  recordId = base32-lowercase-nopad(HMAC-SHA256(idKey, collection + "\n" + naturalKey))[0..26]
  ```

  Base32 is the RFC 4648 alphabet, in lower case, without padding; the id is its first 26 characters.

  | Collection | Natural key |
  |---|---|
  | `favourites` | none: favourites use UUIDs; the same address may be saved twice in different folders |
  | `readingList` | the normalised URL (section 5.4) |
  | `settings` | the setting's name |
  | `extensions` | `firefox:<id>` or `safari:<bundle id>` |
  | `profile` | the fixed key `profile` |
  | `tabs` | the device id |

### 3.5 Key rotation

Rotation replaces every space's `dataKey`, so that a removed device, or anyone holding the old passphrase's keys,
can't read what is written afterwards. `idKey` stays, so record ids don't change. Clients rotate after the user
removes a device and with every passphrase change, and SHOULD rotate a space after writing 2^30 records with its key.

1. **Start.** Write the bundle with a **new** random `dataKeyNext` and `rotation` (this device, now) for each space.
   A rotation always uses a key nobody has seen. A space that already has a `dataKeyNext` (a rotation still under
   way) MUST NOT keep it as the next key: the device just removed, or anyone with the old passphrase's `masterKey`,
   may have unwrapped the bundle that carried it. That key moves to `dataKeysOld` instead (the oldest dropped past 16),
   because records may already be sealed with it, by step 2 or by devices writing meanwhile; they stay readable until
   step 2 seals them again. A passphrase change starts the rotation in the bundle it sends (section 7.4), so it too
   gives up any rotation under way.
2. **Re-encrypt.** For each such space, read every record (`since=0`), deletions included. Each that doesn't open
   with `dataKeyNext` but does with `dataKey` or a key in `dataKeysOld` is sealed again, unchanged, with
   `dataKeyNext` and the same AAD, and sent with `ifCursor` set to the cursor it was read at (section 7.7), so a
   newer write by another device is never overwritten. Records sent again come back later in the same read and are
   then found done. Records that open with no key are damaged and left as they are. A record that, sealed again,
   would be larger than the server's `recordBytes` (lowered since it was stored) can't be sent: it is left, logged,
   and unreadable once step 3 is done, rather than stopping the rotation.
3. **Finish.** Write the bundle with `dataKey` = `dataKeyNext`, without `dataKeyNext`, `dataKeysOld` and `rotation`,
   for the spaces re-encrypted with that same `dataKeyNext`. On `409`, read the bundle again and go on from it.

Every batch of records says which bundle revision encrypted it (section 7.7), and the server refuses one encrypted
with an older bundle. So once step 1 is stored, nothing new is written with the old key; and once step 3 is stored,
nothing with the key step 3 replaced.

- **Interrupted rotations.** The bundle shows a rotation that was started and not finished. The device that started
  it finishes it when it next syncs; any other device finishes it once `rotation.started` is 15 minutes old. Steps 2
  and 3 are safe to repeat, and two devices doing them at once do no harm. A device that removes another device or
  changes the passphrase doesn't wait: it starts a new rotation (step 1) and finishes that itself.
- **Failures don't block syncing.** A rotation that can't go on (offline, a refused write) is reported and tried
  again at the next sync; the device's own changes are still sent, sealed with the keys of the bundle it has.
- **One at a time.** A client runs syncs, first syncs, passphrase changes and device removals one after another,
  since each may change the bundle, and never writes back keys read before another of them changed them.
- **Other devices** see the new revision (section 7.7), re-read the bundle, encrypt with `dataKeyNext` while there is
  one, and decrypt with both keys. Records re-encrypted in step 2 come back to them with the same payload and stamp,
  so nothing changes.
- **Limits.** A removed device still has `masterKey`. It can't sign in, but with a copy of the server's database it
  could still unwrap the new bundle, so only a passphrase change (which changes `masterKey`) together with rotation
  keeps a lost device out for good. Rotation never takes back what a device already read.

### 3.6 Passphrase change and loss

- **Change.** The client signs in with the old `authKey` and derives new keys with a new `kdfSalt`. It rewraps the
  bundle, with a key rotation started in it (section 3.5), and sends the new `authKey`, salt, parameters and wrapped
  bundle in one request (section 7.4), then finishes the rotation. Other devices are signed out and sign in again with
  the new passphrase.
- **Loss.** The server can't help. The user deletes the account (or the space) from the server's admin tool and sets
  up sync again from a device that still has the data.

## 4. Spaces and profiles

- One account holds any number of spaces. A space id is a random UUID, sent to the server as an opaque value.
- Each local profile links to one space, or none. The link is chosen by the user:
  - when turning sync on in a profile, the client lists the account's spaces by name (decrypted from their `profile`
    record) and offers "Use this space" or "New space".
- Two local profiles MUST NOT link to the same space on one device.
- A client MAY sign each linked profile in as its own device (Saker for macOS does: each profile has its own token
  and keys, and the device name adds the profile's name when there is more than one).
- A space's `profile` record holds its name and colour (section 5.5).

## 5. Records

### 5.1 Envelope

This is what the server stores and returns. The only plaintext is what the server needs to order and filter records.

```json
{
  "space": "8b0e…",
  "collection": "favourites",
  "id": "4b5f…",
  "nonce": "base64…",
  "ciphertext": "base64…",
  "deleted": false,
  "cursor": 1042,
  "device": "d3c1…"
}
```

- `cursor` is set by the server when the record is stored.
- `device` is the id of the device that wrote it, set by the server from the token. Clients use it for nothing that
  matters to security: the server can set it to anything.
- A deletion is a record with `deleted: true` whose `nonce` and `ciphertext` seal a **tombstone** payload,
  `{ "v": 1, "changed": "<stamp>", "deleted": true }`, with the record's key and AAD (section 3.3). So a server can't
  delete anything by itself: a deletion that doesn't decrypt, or whose payload says otherwise than the envelope's
  `deleted`, is logged and ignored, never applied. (The vectors file has a tombstone.)
- Collection names are plaintext so the server can list and count them. They describe kinds of data, never content.

### 5.2 Payload, common fields

Every payload is a JSON object with:

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | The collection's payload version (1 here) |
| `changed` | string | A hybrid logical clock stamp (section 6.1) |
| `extra` | object, optional | Fields this client doesn't know, kept as they are (section 9) |

### 5.3 `favourites`

```json
{ "v": 1, "changed": "…", "title": "WebKit", "url": "https://webkit.org/", "folder": "Development/Web",
  "position": "a0V" }
```

- `folder` is a path with `/` between levels. An empty string is the top level.
- `position` is a fractional index, a base-62 string compared as bytes. It lets a device move an item without
  rewriting its neighbours.
- `url` MUST be `http` or `https`, with no user information, and at most 8192 characters.

### 5.4 `readingList`

```json
{ "v": 1, "changed": "…", "title": "…", "url": "https://…", "added": "2026-12-13T03:15:00Z", "read": false }
```

URLs are normalised before hashing: scheme and host in lower case, default port removed, fragment removed. An empty
path becomes `/`. The path and query are otherwise kept byte for byte (no change to percent-encoding or case).

### 5.5 `profile`

```json
{ "v": 1, "changed": "…", "name": "Work", "colour": "purple" }
```

`colour` is one of `blue`, `purple`, `pink`, `red`, `orange`, `yellow`, `green` and `graphite`. Windows maps them to
its nearest accent colours.

### 5.6 `history`

Each record is one visit:

```json
{ "v": 1, "changed": "…", "url": "https://…", "title": "…", "visited": "2026-12-13T03:15:00Z" }
```

- The record id is the visit's own random UUID, in lower case (section 3.4).
- Visits are never edited, only added or deleted. A device that already has a visit ignores another copy of it.
- Deleting a page from history deletes all its visits.
- "Clear history from <time>" writes a `history-clear` command record in the `settings` collection: the id is the
  natural key `history-clear`, and the payload is `{ "v": 1, "changed": "…", "after": "<time>", "before": "<time>" }`.
  The range is inclusive, in whole seconds; clearing all history uses `"after": "1970-01-01T00:00:00Z"`. Each device
  applies it to its local visits and prunes synced visits in that range:
  - The device that clears deletes the synced visits it knows in the range, and sends those deletions before the
    command, so other devices mostly have nothing left to delete.
  - A device that receives the command removes its local visits in the range (synced or not: a local visit with no
    stamp counts as older, section 6.3) and deletes any synced visits it still knows there.
  - Devices remember the ranges. A visit received later that falls in a range and has an older `changed` than the
    command is dropped and deleted from sync.
- Clients upload all history (the user's decision, 2026-12-13). The synced setting `privacy.historyRetentionDays`
  applies on every device: a device that prunes old visits locally also deletes them from sync, so all devices keep the
  same window. `0` keeps everything. Devices prune sync only with a value the space has (received and accepted, or set
  on the device), as it stands after a sync has applied every record: never with a default from before the first
  sync, or their own value when the space's was refused. A device joining a space with a shorter retention says how
  many of its visits that removes before the first sync. A device's own cap on the number of visits it keeps locally is not
  pruning in this sense and deletes nothing from sync.
- History visits can be numerous. Clients upload them in batches within the server's limits and keep the work of
  decrypting and encrypting them off their user interface's thread.

### 5.7 `tabs`

One record per device, replaced as a whole when the device's tabs change. Writes are debounced by at least 10 seconds.

```json
{ "v": 1, "changed": "…", "deviceName": "Alex's MacBook Pro", "platform": "macos",
  "windows": [ { "tabs": [ { "title": "…", "url": "https://…", "pinned": false, "lastUsed": "…" } ] } ] }
```

- The id is the record id of the device id (section 3.4). A received `tabs` record whose id isn't derived from the
  device id in its own `changed` stamp (section 6.1), which is encrypted, is refused. (The envelope's `device` isn't
  used for this: the server sets it, and a key rotation, section 3.5, re-encrypts other devices' records.)
- `lastUsed` is an ISO 8601 time. A tab's `url` follows the rules for favourites (section 5.3); clients drop tabs from the
  end to keep the record well under the server's record size, and show at most 1000 tabs per device.
- `deviceName` follows the rules of section 7.3; `platform` is `[a-z0-9-]{1,32}`.
- Private windows are never included.
- A device that turns sync off deletes its own record. Removing a device (section 7.5) deletes that device's record.
- Other devices' tabs are shown for the user to open; a client never opens them by itself.

### 5.8 `settings`

One record per setting. The `id` comes from the setting's name. The payload is `{ "v": 1, "changed": "…", "value": … }`.

Only these settings sync, because they mean the same on both platforms:

| Name | Value |
|---|---|
| `search.provider` | `DuckDuckGo`, `Google`, `Bing`, `Brave` (Saker for Windows' names), `custom:<template>` for a custom engine in `search.customEngines`, or `null` |
| `search.customEngines` | a list of `{ "name", "template" }`; templates MUST pass the same rules as local ones |
| `startup.homePage` | an address or `""` |
| `startup.newTabs` | `startPage`, `homePage` or `blankPage` |
| `startup.newWindows` | the same |
| `privacy.httpsOnly` | boolean |
| `privacy.gpc` | boolean |
| `privacy.blockAutoplayWithSound` | boolean |
| `privacy.historyRetentionDays` | integer, 0 to 3650 |
| `appearance.showHomeButton` | boolean |
| `appearance.showFavouritesBar` | boolean |
| `appearance.showFullAddress` | boolean |

Values are checked when received exactly as if the user had entered them. An invalid value is ignored: the device
keeps its own value and doesn't send it back until the user changes it. `search.customEngines` is applied before
`search.provider`, so a `custom:` choice that arrives with its engine is found.

### 5.9 `addresses`

Saved addresses, with the same fields as Saker's address cards. Each is a UUID record:

```json
{ "v": 1, "changed": "…", "givenName": "…", "familyName": "…", "organisation": "…", "email": "…", "phone": "…",
  "addressLine1": "…", "addressLine2": "…", "city": "…", "region": "…", "postcode": "…", "country": "…" }
```

- Every field is a string; a missing field is `""`. Each is at most 1024 characters, with no control characters (Unicode
  `Cc`), line or paragraph separators (U+2028, U+2029) or bidirectional marks, embeddings, overrides and isolates
  (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069). Other format characters, such as the zero-width
  joiners names and emoji need, are allowed. A record whose fields are all empty, or that breaks these rules, is
  refused. A local address a client can't send under these rules stays as it is and is never deleted for that.
- Clients keep addresses encrypted at rest as they keep their own, including in their sync state.

### 5.10 `extensions`

```json
{ "v": 1, "changed": "…", "kind": "firefox", "id": "{d634138d-c276-4fc8-924b-40a0ea21d284}",
  "name": "1Password – Password Manager", "enabled": true }
```

| `kind` | Meaning | What another device does |
|---|---|---|
| `firefox` | An add-on installed from addons.mozilla.org | It offers to install it from addons.mozilla.org, with the usual permission review. It MUST NOT install silently |
| `safari` | A Safari web extension (macOS) | Another Mac shows "Get in the App Store" if it isn't installed, and "Turn on" if it is. Windows ignores it |
| `windows` | An extension only Saker for Windows has | macOS ignores it |

- The id is the record id of `firefox:<id>` or `safari:<bundle id>` (section 3.4).
- `id` for `firefox` is the add-on's Firefox id: `{<UUID>}` or `<name>@<domain>`, at most 255 characters. For `safari` it
  is the extension's bundle identifier (`[A-Za-z0-9-]` parts joined by dots, at most 255 characters).
- `name` is at most 200 characters with no control characters.
- `appStore`, optional and only for `safari`, is the containing app's App Store page:
  `https://apps.apple.com/[<country>/]app/[<name>/]id<digits>`, nothing else. Clients refuse any other link.
- Removing an extension on a device deletes its record, which removes the suggestion elsewhere; it never removes the
  extension from devices that have it. Such a device keeps it and doesn't send it back unless the user changes it there.
- Nothing is installed, turned on or opened without the user's click.

Extensions added from a local file are never synced: their identity can't be verified (security review H3).

## 6. Merging

### 6.1 Clock

`changed` is a hybrid logical clock stamp: `"<milliseconds since 1970, 13 digits>-<counter, 4 digits>-<device id>"`.
Stamps compare as strings.

A client keeps `last`. On a local change at time `now`:

- if `now` is later than `last`'s millisecond, the new stamp is (`now`, counter 0);
- otherwise it is (`last`'s millisecond, counter + 1); a counter past 9999 moves to the next millisecond with
  counter 0.

On receiving a record it first sets `last = max(last, received)`. This keeps the order right when device clocks
disagree by a few minutes.

**Test vectors.** `docs/sync/test-vectors.json` holds vectors for sections 3.1 to 3.4, 5.1 (a tombstone), 5.4 and 6.1, generated by the
reference server (`go run ./cmd/vectors` in `saker-sync-server`). Every client checks itself against them. Unless a field says
otherwise, bytes are written as base64 in the standard alphabet with padding (RFC 4648 section 4), here and throughout
the API.

### 6.2 Rules

- **One record:** the larger `changed` wins, for whole records. A deletion is a record with its own stamp, in its
  tombstone (section 5.1), and wins or loses the same way:
  - A device applies a received deletion only if it decrypts and its stamp is larger than the device's version of
    that record, sent or not. A newer change made here wins over an older deletion, and is sent again.
  - A deletion never removes a local item that was never synced (it counts as new, and is sent).
  - History visits are never changed (section 5.6), so a visit's authentic deletion always applies.
- A received record with a smaller stamp than this device's version means the server has an older copy (after a
  restore, for example): the device sends its version again.
- A record a device refuses (it fails validation) is kept but not shown, and never deleted for being absent locally.
- **Tombstones:** kept for 180 days. A device that has been away longer than that MUST do a full resync (section 7.7)
  before uploading.
- **Favourites positions:** two items with the same `position` in a folder are ordered by `id`.
- **Settings:** each setting is its own record, so changing the search engine on one device and the home page on
  another both survive.

### 6.3 First sync of a device that already has data

1. Download everything.
2. Merge local and remote. For each natural-key record, the larger `changed` wins; a local item with no stamp counts
   as older than every remote one.
3. Upload local items that aren't remote, matching favourites by URL and folder so they aren't duplicated. A matched
   local favourite takes the remote record's id and title.
4. Before step 3, show the result in numbers ("Adds 12 favourites, 3 Reading List items to this server") and let the
   user cancel.

## 7. HTTP API

### 7.1 General

- **HTTPS only.** Clients MUST refuse `http://` server addresses.
- **Self-signed certificates:**
  - When adding a server whose certificate the system doesn't trust, the client shows the certificate's SHA-256
    fingerprint and asks the user to confirm it.
  - It then accepts that certificate only, pinned by its SubjectPublicKeyInfo SHA-256, for that server.
  - A changed certificate is refused until the user confirms the new one.
- Requests and responses are JSON (`application/json; charset=utf-8`), except section 7.8.
- **Authentication:** `Authorization: Bearer <token>`, from section 7.3.
- **Errors:** `{ "error": "<code>", "message": "<text for people>" }`.

  | HTTP status | Error code |
  |---|---|
  | 400 | `invalid` |
  | 401 | `unauthorised` |
  | 403 | `forbidden` |
  | 404 | `not-found` |
  | 409 | `conflict` |
  | 413 | `too-large` |
  | 429 | `rate-limited`, with a `Retry-After` header |
  | 503 | `unavailable` |
  | 507 | `insufficient-storage`: the server's disk is nearly full, so writes are refused |
- **Limits:** the server announces these in `GET /v1/info`. Defaults:
  - a record's ciphertext: 256 KiB;
  - a batch: 500 records or 4 MiB;
  - an account: 1 GiB.
- **Storage counted against an account:** each record's nonce and ciphertext, plus 256 bytes and the length of its
  space, collection and id for every record, deletions included, until it is purged.
- **Other limits** (not announced):
  - 50 devices per account; signing in a 51st is refused with `403`;
  - 1000 deleted spaces per account at a time (section 7.4), then `403`;
  - writes (account creation, bundle, records, passphrase change) are refused with `507` while the server's disk has
    less free space than 1 GiB or 5% of the disk, whichever is less (configurable).
- Clients send `User-Agent: Saker/<version> (<platform>)` and no other identifying headers.

### 7.2 `GET /v1/info` (no authentication)

```json
{ "server": "saker-sync", "version": "0.1.0", "protocol": [1], "registration": "invite",
  "limits": { "recordBytes": 262144, "batchRecords": 500, "batchBytes": 4194304, "accountBytes": 1073741824 } }
```

`registration` is `invite` (an invite code is needed), `open` or `closed`.

### 7.3 Accounts and sign-in

| Request | Body | Response |
|---|---|---|
| `POST /v1/accounts` | `{ "username", "invite"?, "authKey", "kdf": { "salt", "memory", "iterations" }, "bundle": { "nonce", "ciphertext" }, "deviceName"?, "platform"? }` | `201` and a session (below), for this device |
| `POST /v1/prelogin` | `{ "username" }` | `{ "kdf": { … } }` |
| `POST /v1/sessions` | `{ "username", "authKey", "deviceName", "platform" }` | `200` and `{ "device", "token", "expires" }` |
| `DELETE /v1/sessions/current` | none | `204`. Signs this device out and removes it from the device list |

- `authKey` is base64 of the 32 bytes from section 3.1.
- A username is 1 to 64 characters: letters, digits and `. _ @ + -`, starting with a letter or digit
  (`[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}`). Usernames are unique regardless of case.
- `deviceName` is at most 64 characters with no control characters; `platform` is `[a-z0-9-]{1,32}` (`macos`,
  `windows`). Both are optional when creating an account.
- An invite works once. A refused attempt with a valid invite (such as a taken username, `409`) counts against it,
  and after 5 the invite is used up, so it can't be used to probe for usernames. Attempts are also rate limited per
  invite.
- An account the admin has locked gets `403` on sign-in (after a correct `authKey`) and on every request with its
  tokens.
- `POST /v1/prelogin` returns made-up parameters for an unknown username, derived from the server's secret and the
  username, so the response doesn't reveal whether the account exists. (They never change, so someone who asks before
  and after a real account's passphrase change can tell that it exists.)
- Tokens are 32 random bytes, valid for 365 days. Using a token renews it.
- **Lockouts.** Failed sign-ins count per username *and* client address: after 10 in 10 minutes, that username is
  locked for that address for 15 minutes, then 30, 60 and so on. Failures from many addresses only slow sign-ins for
  the username down; they never lock its owner out. Unknown usernames are treated the same way, so lockouts reveal
  nothing. Requests that carry a token and an `authKey` (section 7.4) count against the device instead. Each
  attempt is reserved against these lockouts before its `authKey` is checked, so parallel attempts can't pass them.
- Requests without a valid token count per client address (and, for IPv6, also per /48); too many lock that
  address or /48 out for a while (`429`). Only requests without a valid token are refused: a valid token is never
  refused by this lockout, so others behind the same address can't lock its owner out.

### 7.4 Account changes

| Request | Body | Notes |
|---|---|---|
| `POST /v1/account/passphrase` | `{ "authKey" (current), "newAuthKey", "kdf", "bundle": { "nonce", "ciphertext", "revision"? } }` | `200` and `{ "revision" }`. Ends every other session. The bundle starts a key rotation (section 3.5) |
| `DELETE /v1/account` | `{ "authKey" }` | `204`. Deletes the account and all its records |
| `DELETE /v1/spaces/{space}` | none | `204`. Deletes one space's records. The client removes it from the bundle |

- A passphrase change stores the new bundle as the next revision. If `bundle.revision` is given, it MUST be the
  current revision plus 1, or the response is `409` as in section 7.6.
- Passphrase changes and account deletions with the right `authKey` are limited to 5 an hour per account; wrong ones
  lock out the device that sent them.
- Deleting a space removes its records at once (they don't become deletions, and `oldest` doesn't change). For 180
  days, writes to that space are refused with `409`, so a device that hasn't seen the new bundle notices. Space ids
  follow the record-id rule, `[a-z0-9-]{1,64}`.

### 7.5 Devices

| Request | Response |
|---|---|
| `GET /v1/devices` | `[ { "id", "name", "platform", "created", "lastSeen", "current" } ]` |
| `DELETE /v1/devices/{id}` | `204`. Ends that device's sessions |

### 7.6 Key bundle

| Request | Body or response |
|---|---|
| `GET /v1/bundle` | `{ "nonce", "ciphertext", "revision" }` |
| `PUT /v1/bundle` | `{ "nonce", "ciphertext", "revision" }`. `revision` MUST be the current one plus 1, or the response is `409` with the current bundle. `200` returns the stored bundle |

The `409` body is the error object with the current bundle's fields beside it:
`{ "error": "conflict", "message", "nonce", "ciphertext", "revision" }`.

### 7.7 Records

`GET /v1/records?since=<cursor>&limit=<n>&space=<space>`

```json
{ "records": [ …envelopes… ], "cursor": 1099, "more": false, "bundleRevision": 3, "oldest": 12 }
```

- Records are returned in cursor order, each record only in its latest state.
- `limit` defaults to 500 and is at most 1000. A page also ends once it holds about the batch byte limit of
  ciphertext (at least one record). `more` says whether another page follows; `cursor` is the last record's cursor
  when `more` is true, and the account's cursor otherwise.
- `space`, if given, returns only that space's records.
- `oldest` is the lowest cursor the server still holds history for. If `since` is lower than `oldest` (tombstones were
  purged), the client MUST do a full resync:
  1. read everything with `since=0`;
  2. merge as in section 6.3;
  3. send again what the server no longer has: it keeps its stamp and payload. Local data is **never** dropped because
     the server lacks it, since a server could otherwise delete anything by leaving it out (section 11). Items go only
     with an authentic deletion (section 5.1). Other devices' `tabs` records the server lacks are forgotten, not sent.
- After the server is restored from a backup, every account's cursor and `oldest` jump far ahead (by 2^32), so each
  device finds its cursor below `oldest`, does a full resync, and sends again what it has that the server lost.
- The cost: a device away for longer than tombstones are kept (180 days) can bring back items deleted elsewhere
  meanwhile, since their deletions are gone.

`POST /v1/records`

```json
{ "records": [ { "space", "collection", "id", "nonce", "ciphertext", "deleted", "ifCursor"? } ], "bundleRevision": 3 }
```

- Every record, deletions included, has a `nonce` and `ciphertext` (section 5.1).
- `bundleRevision` is the revision of the bundle whose keys encrypted the batch. It is required (`400` without it). If it isn't the
  account's current revision, nothing is stored and the response is `409` with the current revision:
  `{ "error": "conflict", "message", "bundleRevision": 4 }`. The client re-reads the bundle and encrypts again.
- `ifCursor`, optional, makes a write conditional: the record is stored only if the server's copy still has that
  cursor; otherwise (changed since, or not there) it is skipped and the rest of the batch is stored. Key rotation uses
  it (section 3.5).
- The batch is stored atomically. The response is `{ "cursor": 1104 }`.
- The server checks sizes, the collection name (`[a-z][a-zA-Z]{0,31}`) and the id (`[a-z0-9-]{1,64}`), the bundle
  revision and `ifCursor`, and nothing else.
- As with every write, the server checks in the same transaction that the device is still signed in (`401` if not) and
  the account isn't locked (`403`), since a request can be under way for a while.

### 7.8 Change notifications: `GET /v1/events` (Server-Sent Events)

- The server sends `event: changed` with `data: {"cursor": 1104}` after another device writes.
- It sends a comment line every 30 seconds to keep the connection open, and closes streams after an hour (clients
  reconnect).
- An account may hold 8 streams at once (more get `429`), and the server 256 (more get `503`).
- Clients reconnect with backoff, starting at 1 s and doubling to at most 5 min.
- Clients without a connection poll `GET /v1/records` every 5 minutes while Saker is open.

## 8. Client behaviour

- **Timing:** sync on launch, on a notification, after local changes (debounced 5 s), and on the user's Sync Now.
- **State per space, on the device:** the last cursor, the bundle revision, and the stamp clock (`last`). Encrypted
  local storage is not required beyond the platform's own.
- **Where keys are kept:**
  - macOS: `masterKey` and the decrypted bundle are kept in the login Keychain, as a generic password, this device only.
  - Windows: they are kept in a file in the profile folder, encrypted with DPAPI for the current user.
  - The passphrase is never stored.
- **Private windows:** their browsing (history, open tabs) never syncs, and nothing synced is read for them. Something
  the user explicitly saves to the profile from a private window (a favourite, a Reading List page) belongs to the
  profile and syncs like anything else saved there, as in other browsers.
- **Turning sync off:** in a profile, this leaves local data as it is and forgets the link, token and keys.
- **Settings › Sync** shows:
  - the server, account and space;
  - devices, each with Remove;
  - the last sync time and errors;
  - Sync Now, Change Passphrase and Turn Off Sync.

## 9. Compatibility

- `protocol` in `/v1/info` lists the versions the server speaks. Clients MUST refuse a server without `1`.
- **Payload version:**
  - A record with a payload `v` higher than the client knows is kept as received and never rewritten by that client.
  - Its known fields MAY be shown read-only.
  - The record is uploaded again only if the user changes something that client controls. The client then writes
    `v` = the higher version and preserves `extra` and any unknown top-level fields.
- **Unknown collections** are downloaded, kept and never deleted, so a newer device's data survives an older device.

## 10. Server (reference implementation)

The server and this spec live in their own repository, `saker-sync-server` (GPL-3.0, like Saker):

```text
saker-sync-server/
  cmd/saker-sync/      the program
  internal/            API, storage, admin web app, purging
  docker/              Dockerfile and compose example
  windows/             runs as a Windows service, with install scripts
  docs/sync/           this spec and its test vectors
  README.md            what it is and how to start
  docs/guide.md        setup, backups, upgrades, exposing it to the internet
```

A server is usually **one person's**: their own devices, plus accounts they invite for family members.

### 10.1 Easy setup

- **First start:**
  - The server creates its data folder, a server secret and, unless told otherwise, a self-signed certificate.
  - It prints one **setup address with a one-time setup code** to its log (Docker logs, the Windows service window, or
    the terminal).
  - Until setup is done, the admin web app accepts nothing but that code, so a server reachable from the internet
    can't be taken over before its owner gets there.
- **The setup web app** walks through:
  1. creating the admin: a username, a password of at least 14 characters, and a TOTP authenticator, which is required;
  2. showing ten single-use recovery codes, once;
  3. choosing how the server is reached:
     - on this network only, with a self-signed certificate;
     - from the internet with a domain, with a Let's Encrypt certificate obtained automatically;
     - behind the user's own reverse proxy;
  4. creating the first invite, shown with a QR code and a "server address + code" to type into Saker.
- **Invite QR codes** hold `saker-sync://join?server=<base URL>&invite=<code>`, plus `&pin=sha256/<hex>` (the SPKI
  SHA-256 of section 7.1) when the server uses a self-signed certificate, so the device can check the certificate
  without asking. Clients MUST still refuse a certificate that doesn't match the pin.
- **Docker:** one `docker run` (or the compose file) with a volume for data and one port.
- **Windows:**
  - `saker-sync.exe install` registers a Windows service (amd64 and arm64 builds), opens the firewall port the user
    chose, and opens the setup page in the browser.
  - `saker-sync.exe uninstall` removes the service and firewall rule, and keeps the data unless asked.

### 10.2 Admin web app

The admin web app is served by the same program, at `/admin`:

- **Overview:**
  - version and updates (the server only reports a newer GitHub release, never installs one);
  - the certificate and when it expires;
  - storage used;
  - the last backup;
  - warnings, such as admin reachable from the internet, an expiring certificate, or no recent backup.
- **Users:**
  - per user: storage, devices and last seen;
  - Lock, Unlock and Delete, with typed confirmation;
  - the admin can't read or reset a user's data, because it's encrypted with the user's passphrase.
- **Invites:** create (with an optional note such as "Mum's iPad", an expiry of 1 to 30 days, and a QR code), list
  and revoke.
- **Devices:** across users, with Remove.
- **Security:**
  - the admin password and TOTP;
  - recovery codes;
  - active admin sessions (with Sign Out Everywhere);
  - the networks allowed to reach `/admin`;
  - the sign-in log (time, IP, result).
- **Backups:**
  - Download Backup: a consistent SQLite snapshot plus the server secret, in one archive encrypted with a passphrase
    the admin types;
  - optional automatic backups to a folder, with how many to keep.
- **Settings:** registration (invite or closed), limits, the trusted proxy, and log level.

### 10.3 Configuration

The web app writes a `config.json` in the data folder. Environment variables override it for Docker:
`SAKER_SYNC_ADDR`, `SAKER_SYNC_DATA`, `SAKER_SYNC_DOMAIN`, `SAKER_SYNC_TLS` (`self-signed`, `acme`, `files`, `proxy`),
`SAKER_SYNC_ADMIN_NETWORKS`. The reference server adds a few more (trusted proxies, the free-disk minimum, the
connection cap); its guide (docs/guide.md) lists them.

### 10.4 Running

- **Build:** Go, one program. Its only dependencies outside the standard library are `golang.org/x/crypto` (Argon2id,
  ACME) and a pure-Go SQLite driver, so it cross-compiles for Linux, macOS and Windows on amd64 and arm64 without C.
- **Storage:** one SQLite file with WAL.
- **Logging:** method, path template, status, account id and timing. Never bodies, tokens, codes, passwords or
  `authKey`. The one exception is the setup code of section 10.1, which is printed once per start, in a banner for
  people, until setup is done.
- **Backups and restoring:** a restore brings back the admin's credentials, invites, users and device sign-ins of
  the backup's time. Admin sessions are always signed out; device sessions too, unless the
  person restoring keeps them. Cursors jump as in section 7.7.
- **Purging:**
  - tombstones older than 180 days, with `oldest` raised to match (and their storage released);
  - records of deleted spaces;
  - sessions unused for 365 days;
  - expired invites.

### 10.5 Hardening for a server on the internet

- **TLS:**
  - Version 1.2 or later, 1.3 preferred.
  - Modern AEAD cipher suites only.
  - HSTS on every response.
  - Plain HTTP is answered only by a redirect, and only for ACME challenges.
  - The self-signed certificate names only `localhost` and the domain, not the machine or its addresses. With an ACME
    certificate, it is served only to clients on loopback or private networks.
  - The setup banner shows the self-signed certificate's SHA-256 fingerprint, for the owner to compare in the browser
    before typing the setup code.
- **Timeouts and sizes:**
  - Read-header timeout 10 s, read 60 s, write 60 s (events are exempt and limited per account), idle 30 s.
  - Header size 16 KiB.
  - Request bodies capped at the batch limit before they're read.
  - Memory for requests is reserved:
    - Writes (records, bundle, passphrase change): at most 4 per account at once. Their bodies are reserved as they
      arrive, 32 MiB in all; account creation (no token) has its own 4 MiB. So a client that declares a large body
      and sends it slowly holds only what it has sent.
    - Record reads: at most 4 per account at once, and pages being sent are reserved at three times their size,
      72 MiB in all.
    - One account may hold a third of the page budget and a quarter of the write budget, and one network (IPv6 /48,
      IPv4 /24) a quarter of the account-creation budget.
    - A request that can't reserve within 5 seconds gets `429` (its account's slots) or `503` (the server's
      budget), with `Retry-After`.
    - Bodies must arrive, and record pages be taken, at 64 KiB/s after 10 seconds (within the read and write
      timeouts), or the request is cut off and its memory released.
- **Rate limits:**
  - Per IP and per account, on sign-in, prelogin, account creation, invite use, unknown tokens and the admin sign-in.
  - Admin sign-in and password change: failures lock out the address they came from (5 in 15 minutes); failures for
    the admin's username from many addresses only slow its sign-ins down, so knowing the username can't lock the
    admin out. Each attempt counts before the password is checked, so parallel attempts can't pass the lockout.
  - A browser the admin has signed in with before (a signed cookie) is counted on its own, not with its address.
  - Wrong authenticator codes with the right password (10 in a day, whatever the address) lock authenticator codes, not
    recovery codes.
  - Exponential lockouts, keyed as in section 7.3 so one address can't lock anyone else out.
  - Each limit's table is bounded. A full table forgets its least recently active entry that isn't locked, so
    flooding it neither locks out addresses it never saw nor frees anyone from a lock. Only a table full of active
    locks refuses new addresses, until its first lock ends.
  - At most 8 event connections per account, 256 in all, and 1024 connections at once, of which one address (IPv6:
    one /64) may hold a sixteenth (64) and one network (IPv6 /48, IPv4 /24) a quarter (256); further connections
    from them close their longest-idle one, or are closed at once if none is idle. Trusted proxies, and loopback in proxy mode, aren't capped this way. When all 1024
    are open, a new client closes the connection idle longest (a keep-alive connection, or a new one that sent no
    request for 2 seconds), or one whose request has moved no bytes for 45 seconds, rather than waiting.
  - Behind a proxy, the same shares cap each client's requests in progress. One HTTP/2 connection carries at most 32
    requests at once.
  - IPv6 clients are also limited per /48 on sign-in, account creation and invite codes.
- **Quotas:** the storage, device, deleted-space and free-disk limits of section 7.1.
- **Secrets at rest:**
  - Session tokens, invite codes and recovery codes are stored only as SHA-256 hashes, and compared in constant time.
  - `authKey` is stored only as Argon2id.
  - The admin password is stored as Argon2id.
  - The TOTP secret is encrypted with the server secret.
- **The admin web app:**
  - **Network:** by default reachable only from loopback and the private subnets of the machine's own network
    interfaces (not container or VM bridges); the admin may add others. In a container, only loopback until
    `SAKER_SYNC_ADMIN_NETWORKS` is set, since container networking can rewrite client addresses. The API and the
    admin app share a port, but `/admin` checks the client address.
  - **Proxies:** forwarded addresses are believed only from configured trusted proxies, which must be private and no
    wider than a /16 (IPv6 /48); every host in a listed network can choose the client address it reports, so the
    proxy's own address is preferred. A request from a trusted proxy without a usable `X-Forwarded-For` is refused
    (400), never counted against the proxy's address. Behind a proxy:
    - at least one trusted proxy is required: setup and settings refuse proxy mode without one, and the server
      doesn't start;
    - the server answers only the trusted proxies, closing other connections before reading them (the reference
      server lets loopback read `GET /v1/info`, for its health check);
    - it listens on loopback unless told otherwise.
  - **Sessions:** cookies are `__Host-` prefixed, `Secure`, `HttpOnly` and `SameSite=Strict`. A session lasts 12
    hours, and sensitive actions need re-entry within 15 minutes. Re-entry gives the session a new id. Replacing the
    authenticator or the recovery codes needs the password and a code in the same form.
  - **Forms:** every form carries a CSRF token, and the `Origin` header is checked.
  - **Headers:** a Content Security Policy of `default-src 'self'` with no inline script, plus
    `frame-ancestors 'none'`, `Referrer-Policy: same-origin` (not `no-referrer`, which makes browsers send `Origin: null` with forms) and `X-Content-Type-Options: nosniff`.
  - **No third-party assets.** Everything is embedded in the program.
- **The API:** it takes no cookies, so cross-site requests can't act for a user. CORS isn't enabled, and
  requests that change something are refused if they carry `Origin` or a `Sec-Fetch-Site` other than `none`.
- **Process:**
  - In Docker it runs as a non-root user, on a read-only root filesystem, with no added capabilities.
  - On Windows it runs as a virtual service account with access to its data folder only. The installer creates the
    folder with its access list in one step, and refuses a folder someone else prepared, one with anything in it that
    belongs to someone else, and one inside a folder other users can change. The port is taken exclusively.
  - Commands refuse to run as root in a data folder that belongs to another user.
- **Supply chain:** dependencies are pinned in `go.sum`, container base images by digest, `govulncheck` runs in
  tests, builds are reproducible (`-trimpath`), and release files carry checksums.
- **Tests:**
  - fuzz tests for every request decoder;
  - tests for each limit, lockout and header;
  - a check that the admin app refuses public addresses by default.

## 11. Security notes

| Threat | Result |
|---|---|
| The server, or its backup, is stolen | The attacker sees account names, device names, collection names, record counts, sizes and times. Without the passphrase they learn nothing else; guessing is slowed by Argon2id (64 MiB, 3 passes) per guess |
| A malicious server | It can withhold, delay or replay records, but can't read, forge or delete them: deletions are encrypted tombstones (section 5.1), and a record missing from a full resync is sent again, never dropped (section 7.7). Replaying an old record or deletion is limited by the `changed` stamp, since an older stamp loses. It can't make clients use weaker key parameters or a shared salt (section 3.1), or an older key bundle than they have seen (section 3.2). A server can still make a device miss changes; the device list and last sync time help users notice |
| A lost device | Remove it from the device list, which rotates the data keys (section 3.5), and change the passphrase, which rotates them again under a new `masterKey`. Neither takes back what it already read |
| A weak passphrase | The minimum length and the strength meter; nothing else protects it |
| Self-signed certificates | Pinned after the user confirms the fingerprint; never "accept any certificate" |
| A record that fails to decrypt or validate | Skipped and logged, never applied; the user is told how many were skipped |
| A synced setting or address used as an attack | Values are validated as if typed; extensions are never installed without the review; local-file extensions never sync |
