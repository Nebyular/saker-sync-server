# Saker Sync, version 2: what changes

Status: 2026-12-27. Implemented by Saker Sync Server 0.1.1.

This document lists only what version 2 changes. Every section of [version 1](saker-sync-v1.md) that isn't named here
applies as it is. Section numbers are version 1's. MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

**Test vectors:** `test-vectors-v2.json` for this document, and `test-vectors.json` for what version 1 still defines
(record encryption, record ids, stamps, URL normalisation). Both come from `go run ./cmd/vectors`.

## Why

| Problem in version 1 | Change | Sections |
|---|---|---|
| The key a client sends to sign in works on any server that has the same salt, so a hostile server can pass it on | Nothing reusable is sent. The client signs a challenge that names the server it is connected to | 3.1, 7.3 |
| A hostile server can give every account one salt and prepare guesses once for all of them | The username goes into the salt | 3.1 |
| Key rotation keeps `idKey`, so a removed device can still test which pages have records | Rotation replaces `idKey` too | 3.4, 3.5 |
| Key rotation seals again whatever the server returns, so records forged with the old key become trusted | A device seals again only records it already knew | 3.5 |
| Pinned tabs are only listed on other devices, and tab groups not at all | Both are shared: they appear, change and close on every device as it happens | 5.7, 5.11, 5.12 |
| Changes take 5 to 10 seconds to leave a device | A second or two, applied on the others as they arrive | 8 |
| Extensions are only offered on other devices | Add-ons from addons.mozilla.org install by themselves, within the permissions already approved | 5.10 |

## 3.1 Passphrase to keys (replaces version 1's)

```
salt       = HKDF-SHA256(ikm = kdfSalt, salt = empty, info = "saker-sync v2 salt|" + username, length = 16)
stretched  = Argon2id(password = UTF-8(NFC(passphrase)), salt = salt,
                      memory = 65536 KiB, iterations = 3, parallelism = 1, length = 32)
masterKey  = HKDF-SHA256(ikm = stretched, salt = empty, info = "saker-sync v2 master", length = 32)
signingKey = the first valid HKDF-SHA256(ikm = stretched, salt = empty, info = "saker-sync v2 sign|" + n, length = 32),
             for n = "0", "1", "2" and so on
publicKey  = the P-256 public key of signingKey, as 65 bytes (0x04, x, y)
```

- `username` is in lower case. Usernames are ASCII (section 7.3).
- `signingKey` is a P-256 private key, big-endian. It is valid from 1 to the group's order minus 1. (The first is
  nearly always valid: another is needed about once in 4 billion.)
- Version 1's rules for the passphrase, and for the parameters and `kdfSalt` a server gives, still apply.
- `masterKey`, `stretched` and `signingKey` never leave the device. A client doesn't store `signingKey`: it is needed
  only when the user types the passphrase.
- The server stores `publicKey`. There is no `authKey`. A stolen database lets someone test passphrase guesses at the
  cost of one Argon2id each, as version 1's did through the wrapped bundle.

## 3.2 Account key bundle

As in version 1, except:

- The bundle's `v` is 2 and its AAD is `"saker-sync v2 bundle"`.
- During a rotation, a space has `idKeyNext` as well as `dataKeyNext`. It never has one without the other.

## 3.3 Record encryption

The record format, AAD included (`"saker-sync v1|"…`), doesn't change, so records needn't be sealed again only because
the account moved to version 2. Two rules do change:

- **While a space has `dataKeyNext`,** clients apply only records that open with `dataKeyNext`. Records that open only
  with `dataKey` or a key in `dataKeysOld` are not applied, shown or counted as damaged. They wait for step 2 of the
  rotation (section 3.5).
- **Otherwise** clients use `dataKey` and nothing else.

## 3.4 Record ids

- Ids are derived with `idKeyNext` while the space has one, otherwise with `idKey`.
- **`key`:** the payload of every record whose id comes from a natural key MUST carry that natural key in a field
  `key`, deletions included: `"key": "search.provider"`, `"key": "https://webkit.org/blog/"`. This lets a device move
  any such record to a new id, in collections it doesn't know too.
- Clients MUST refuse a record that has a `key` its id isn't derived from, and one in `readingList`, `settings`,
  `extensions`, `profile` or `tabs` without a `key`, except a void record, and a version 1 deletion (section 3.5, step 2).
  Records in
  `favourites`, `history`, `addresses`, `tabGroups` and `sharedTabs` have no `key`.
- In records that aren't deletions, `key` MUST agree with the payload's other fields: `url` in `readingList`, `kind` and
  `id` in `extensions`, the device in the stamp in `tabs`.

## 3.5 Key rotation (replaces version 1's)

Rotation gives a space a new `dataKey` and a new `idKey`. Clients rotate after the user removes a device, with every
passphrase change, when an account moves to version 2 (section 9), and SHOULD rotate a space after writing 2^30 records.

**Known records.** For each record it has opened, sent or applied in a space, a device keeps the id, the stamp, whether
it is a deletion, and the SHA-256 of the payload's exact bytes, of which it MAY keep only the first 16 bytes. This
includes records it refused or doesn't understand. For a deleted history visit the id is enough. A record is *known*
when all of these match the latest version the device has of that id; earlier versions aren't known. A device adds to
this list only from records it could open under the rules of section 3.3, so from the moment it reads a bundle with
`dataKeyNext`, nothing sealed with an older key is added.

1. **Start.** The device writes the bundle with a new random `dataKeyNext`, a new random `idKeyNext` and `rotation`
   (this device, now) for **every** space in it.
   - A space that already has them gets new ones. The replaced `dataKeyNext` moves to `dataKeysOld` (at most 16, the
     oldest dropped). The replaced `idKeyNext` is forgotten.
   - In spaces it isn't linked to, the device leaves `device` out of `rotation`. That tells the others to go on at once.
   - After removing a device, the client starts the rotation at once, without reading records first.
2. **Seal again.** For **the space it is linked to**, the device reads every record (`since=0`), deletions included.
   For each that doesn't open with `dataKeyNext`:
   - **Known, no natural key:** it is sealed with `dataKeyNext`, payload unchanged, and sent under the same id with
     `ifCursor` set to the cursor it was read at.
   - **Known, with a natural key:** it is sealed with `dataKeyNext`, payload unchanged, and sent under its new id with
     `ifCursor: 0`, which stores it only if the server has no record there. The old id then gets a void record.
   - **Known, in a collection with natural keys, but without `key`** (from version 1): the device adds `key`, and `v` 2,
     and keeps the stamp. It takes the key from the payload (`url`; `kind` and `id`; `profile`; the device in the
     stamp), or for `settings` finds the name whose id, derived with the old `idKey`, is the record's. A setting whose
     name isn't found gets a void record. A **deletion** doesn't say what it deleted. If the device can't tell from its
     own state either, it seals the deletion again under its old id, unchanged, and leaves it there.
   - **Opens, but isn't known:** the id gets a void record. If the item is real, a device that has it sends it again
     (step 5).
   - **Doesn't open with any key:** it gets a void record too.

   Void records are sent with `ifCursor`, so a newer write by another device is never replaced. A record moved to a new
   id and the void record for its old one go in the same batch.

   A record that, sealed again, would be larger than the server's `recordBytes` (lowered since it was stored) gets a
   void record. A device that has the item keeps it, and says it can't be sent. If the account is full, the client says
   so and goes on when there is room.
3. **Finish.** The device writes the bundle with `dataKey` = `dataKeyNext` and `idKey` = `idKeyNext` for that space,
   without `dataKeyNext`, `idKeyNext`, `dataKeysOld` and `rotation`. On `409` it reads the bundle again and goes on
   from it: if the space's `dataKeyNext` is no longer the one it sealed with, it starts again at step 2.
4. **Move what is saved.** Before a device uses a new `idKey`, it moves everything it has saved by record id to the new
   ids, with the stamps unchanged: records, deletions, known records and dismissed add-ons. It keeps the old `idKey`
   until that is saved.
   - A device therefore stores the natural key with each such entry, deletions included. For state from version 1 it
     derives the key from the item, or from the names of the settings.
   - An item keeps its stamp. It MUST NOT count as new or changed because its id changed.
   - Before it sends anything, a device derives its items' **old** ids once more, and applies any deletion left under
     one (step 2) whose stamp is larger than the item's.
   - Nothing else a device stores may depend on `idKey`, such as the key it encrypts saved addresses with.
5. **Send what is missing.** Every device linked to the space, the one that finished included, does a full resync
   (section 7.7) once the rotation has finished. It sends what it has and the server doesn't, deletions included, with
   its stamp and payload, under the current ids.
   - **This must survive a restart.** A device saves a digest of the `dataKey` its last completed full resync used.
     While that differs from the space's `dataKey`, and no rotation is under way, it still owes a full resync, also
     after a restart or a new sign-in.

**Void records.** A void record is a deletion (`deleted: true`) whose payload is
`{ "v": 2, "changed": "<stamp>", "deleted": true, "void": true }`. It says only that this id holds nothing: it is
**never** applied as a deletion of an item, and counts as absent when a device looks for what the server lacks. Its
stamp is not compared with others. It has no `key`. The server purges it like any tombstone.

**Who does it**

- The device named in `rotation` finishes it when it next syncs.
- Any other device linked to the space does so once `rotation.started` is 15 minutes old, or 24 hours if that device's
  last completed sync was more than a day before `rotation.started`. It may have missed much, so others go first.
- If `rotation` names no device, any device linked to the space goes on without waiting, except that the 24 hours apply
  in the same way.
- Two devices doing it at once do no harm. All steps are safe to repeat.
- A device MUST NOT do steps 2 and 3 for a space unless it completed its first sync there (section 6.3) before the
  rotation started. Otherwise it knows no records and would empty the space.
- **A device joining a space** whose rotation is unfinished waits, and says that another device must sync first. If the
  user says no other device is left, and confirms, it MAY treat every record that opens as known. The confirmation says
  that a device removed earlier could have changed them, if it also had access to the server.
- To list spaces by name (section 4), a client MAY open a `profile` record with an older key, for display only.

Version 1's rules under "Failures don't block syncing" and "One at a time" still apply. While a rotation is unfinished,
devices send their own changes with `dataKeyNext` and ids from `idKeyNext`.

**Limits**

- A removed device still has `masterKey`. With a copy of the server's database, or the server's help, it could open or
  replace the new bundle. Only a passphrase change stops that, so clients MUST offer it when a device is removed, and
  SHOULD make it the default choice.
- Records forged after a device was stolen and before it was removed can't be told from real ones.
- A server can hide the new bundle from a device. That device goes on with the old keys until it sees the new bundle.
  Meanwhile a removed device that works together with the server can give it forged records. The device takes them for
  real, and sends them on to the others when it does step 5. So a removal, or a passphrase change, protects a space fully
  only once every device has synced. The devices list shows when each one last did.
- A change that no remaining device had received, made by a device that never syncs again, is lost.
- Old ids stay in the server's database as void records until they are purged (180 days), and in its backups.

## 5.2 Payload, common fields

- `v` is 2 in every record a version 2 client writes. Records with `v` 1 are read as before, but the rules for `key`
  (section 3.4) apply to them too once the space's first rotation under version 2 has finished.
- `key` is added (section 3.4), and `void` for void records (section 3.5).
- A deletion of a record with a natural key also carries `key`.

## 5.6 `history`: late removals (added)

Joining a space shows what the first sync will remove. A `history-clear` command, or a shorter
`privacy.historyRetentionDays`, that was made before the device joined but arrives only after that summary could remove
visits the user was never told about.

- The client MUST stop syncing that space and ask before removing any of the device's visits because of it.
- **Remove** applies it.
- **Keep** leaves the visits. The device gives those visits new random ids and sends them as new ones, since another
  device may already have deleted the old ids, or do so before it hears of the answer. It then sends its own history
  setting with a new stamp, so the space's value is one the user chose. It remembers the answer and doesn't ask again
  for that record.

## 5.7 `tabs`: pinned and grouped tabs (added)

A tab that syncs by itself (sections 5.11 and 5.12) is left out of the `tabs` record. Everything else in it, and the rule
that other devices only show it, stays as in version 1.

## 5.10 `extensions` (replaces version 1's)

```json
{ "v": 2, "changed": "…", "key": "firefox:{d634138d-c276-4fc8-924b-40a0ea21d284}", "kind": "firefox",
  "id": "{d634138d-c276-4fc8-924b-40a0ea21d284}", "name": "1Password – Password Manager", "enabled": true,
  "permissions": ["<all_urls>", "storage", "tabs"] }
```

| `kind` | Meaning | What another device does |
|---|---|---|
| `firefox` | An add-on installed from addons.mozilla.org | Installs it from addons.mozilla.org by itself, under the rules below |
| `safari` | A Safari web extension (macOS) | Can't be installed by Saker. Another Mac MAY list it with its App Store link. Windows ignores it |
| `windows` | An extension only Saker for Windows has | macOS ignores it |

`permissions` is the sorted list of everything the user approved, as condition 6 below lists it, in the manifest's own
text and not as the browser's engine rewrites it. It is at most 500 entries of at most 1024 characters, and at most 65536
characters in all; with more, the device leaves `permissions` out. It is only for `firefox`.

**Installing by itself.** A device installs a `firefox` add-on without asking when all of these hold:

1. The record opened with the space's current key, `enabled` is true and `permissions` is present.
2. The user turned on sync for this space on this device. Add-ons already in the space at that time were named in the
   summary before the first sync (section 6.3). A profile linked before version 2 is shown that list once, before its
   first automatic install. Add-ons added later need no summary.
3. "Install extensions from my other devices" is on in Settings › Sync. It is on by default and isn't synced itself.
4. The user hasn't removed this add-on, or dismissed it, on this device.
5. The package comes from addons.mozilla.org over HTTPS, passes every check a normal install does (the signature
   included, on platforms that check it), and has the Firefox id in the record.
6. Everything the package's manifest requires is, character for character, in `permissions`: each entry of
   `permissions` and `host_permissions`, and each `matches` pattern of its `content_scripts`. The manifest is read as
   published, before the app changes anything in it. These count as entries too:
   - `omnibox:<keyword>` for an `omnibox` keyword;
   - `devtools_page`, `chrome_settings_overrides` and `chrome_url_overrides`, when the manifest has that key;
   - `data:<name>` for each required entry of Firefox's `data_collection_permissions`, except `none`.

If only 6 fails, the device offers the add-on with the usual permission review instead. If anything else fails, it
isn't installed, and the list in Settings says why.

- **Told afterwards.** The device shows a notice that names each add-on it installed, with Remove.
- **Never carried over:** access to private windows, optional permissions, and access to local files. The user grants
  those on each device.
- **Never from the record:** no download address, version or package is taken from it. The device looks the add-on up on
  addons.mozilla.org by its id and installs the current version.
- A failed download is tried again at most once a day. A refused package isn't tried again until there is a new version.
- A record without `permissions` (written by version 1) is offered, not installed. The device that has the add-on adds
  them when it moves to version 2.
- A device adds to `permissions` only what its own user approved there, or what an automatic install was allowed by
  this rule.
- **Removing** an extension on a device deletes the record. It never removes it from devices that have it. Such a device
  keeps it and doesn't send it back unless the user changes it there.
- **Turning off** an extension on one device doesn't turn it off on others. With `enabled` false, others don't install
  it.
- **Extensions' own settings and data don't sync.** The user sets each add-on up, and signs in to it, on each device.
- Extensions added from a local file are never synced.
- The rules for `id`, `name` and `appStore` are version 1's.

## 5.11 `tabGroups` (new)

One record per tab group. Its id is a random UUID, so it has no `key`.

```json
{ "v": 2, "changed": "…", "name": "Holiday", "colour": "#1a73e8", "position": "a0V" }
```

- `name` is at most 64 characters, as display text, and may be empty.
- `colour` is `#` and six lower-case hex digits. An invalid colour is shown as the client's first preset.
- `position` orders groups among each other, as in `favourites`. Where groups stand among a window's other tabs is each
  device's own business.
- Whether a group is collapsed isn't synced: it depends on the screen in front of you.

## 5.12 `sharedTabs` (new)

One record per pinned tab, and per tab in a group. Its id is a random UUID, so it has no `key`.

```json
{ "v": 2, "changed": "…", "title": "…", "url": "https://…", "pinned": true, "colour": "#d93025", "position": "V" }
{ "v": 2, "changed": "…", "title": "…", "url": "https://…", "pinned": false, "group": "<tab group id>", "position": "V" }
```

- A tab is either pinned or has a `group`. If a record has both, the tab is pinned.
- `colour` is the user's colour for a pinned tab, left out for the default look. An invalid one is ignored, and so is
  one on a tab in a group.
- `position` orders pinned tabs, and the tabs of one group, as in `favourites`.
- `url` follows the rules of `favourites`, and `title` too. A device never syncs a tab without such an address. While a
  shared tab shows something else (a file, a settings page), its record keeps the last address that could be synced.
- A record whose `group` isn't there is kept but not shown.
- **A tab whose group was deleted** (one device closed the group's last tab while another added one) becomes an ordinary
  tab where it is open. A device that has it open deletes its record with `"kept": true`.
- A device shows at most 500 shared tabs and 100 groups. It keeps the others, not shown, and never deletes them for it.

**These tabs are the same tabs on every device.** As soon as a device receives a record it adds, changes, moves or closes
the tab in its open window, without a restart:

- **A new tab** is added to one ordinary window, without selecting it, and **not loaded until the user selects it**. So
  another device can't make this one visit a page. With no window open, it appears in the next one.
- **A new address** replaces the tab's only where its page isn't loaded, or can be put to sleep without losing anything (it
  isn't selected, plays nothing, has no unsaved input). Otherwise the page stays until the user leaves it. That isn't a
  local change and sends nothing.
- **A deletion** closes the tab where it can be put to sleep without losing anything. Otherwise the tab stays, as an
  ordinary one.
- **A deletion with `"kept": true`** means the user unpinned the tab or took it out of its group, and didn't close it. The
  tab stays on every device, as an ordinary one.
- Deleting a group doesn't close its tabs: each has its own record.

What a device sends:

- Closing a tab deletes its record. **Closing a window, quitting, or turning sync off doesn't:** the tabs come back in
  the next window. If another window is open, they move there.
- The device that closes or takes out a group's last tab deletes the group.
- A new address is sent when the page has loaded, not at every redirect. Tabs in private windows are never shared, and
  shared tabs never open in one.
- **First sync:** a pinned tab with the same address as one in the space becomes that one, and a group with the same name
  and colour as one in the space becomes that one.

## 6.1 Clock (added)

- A client MUST refuse a record stamped more than 24 hours ahead of its own clock, and MUST NOT move `last` to such a
  stamp. One stamp from the far future would otherwise win every merge from then on.
- The device's own clock may be the wrong one. A device that refused records for this reason does a full resync
  (section 7.7) once its clock has moved forward by more than an hour beyond the time that passed, and otherwise once a
  day while it still refuses any.
- A `last` that is more than 24 hours ahead (kept from an earlier mistake) isn't carried on: the next stamp starts from
  the present.
- Void records are not stamps to learn from: they don't move `last`.
- An item a device already has with such a stamp (version 1 took any) would beat every later edit. The device gives it a
  new stamp from the present, as if the user had just changed it, and sends it.

## 6.3 First sync

The summary also names the add-ons that will be installed (section 5.10).

## 7.1 General (added)

| HTTP status | Error code | Meaning |
|---|---|---|
| 409 | `challenge` | The challenge has expired or was used. Get a new one and try again, once |
| 403 | `wrong-version` | The account uses the other version of the protocol |
| 421 | `wrong-address` | The proof names another server (section 7.3) |

- Version 2 requests are under `/v2/`. Except where this document says otherwise, each is version 1's request with the
  same name. `GET /v1/info` is the exception: it stays where it is, for every version.
- An account is version 1 or version 2. Its tokens work only under that version's paths; elsewhere they get `403`
  `wrong-version`. The one exception is `POST /v2/account/upgrade`.

## 7.2 `GET /v1/info`

- `protocol` is `[1, 2]` while the server has version 1 accounts, and `[2]` when it has none.
- A server behind a reverse proxy that doesn't know its own address (section 7.3) leaves 2 out, and warns its admin.

## 7.3 Accounts and sign-in (replaces version 1's requests)

| Request | Body | Response |
|---|---|---|
| `POST /v2/prelogin` | `{ "username" }` | `{ "kdf": { … }, "challenge" }` |
| `POST /v2/accounts` | `{ "username", "invite"?, "publicKey", "kdf", "bundle": { "nonce", "ciphertext" }, "proof", "deviceName"?, "platform"? }` | `201` and a session |
| `POST /v2/sessions` | `{ "username", "proof", "deviceName", "platform" }` | `200` and `{ "device", "token", "expires" }` |
| `DELETE /v2/sessions/current` | none | `204` |

`proof` is `{ "challenge", "host", "spki", "signature" }`, with bytes in base64.

**The proof.** The client signs this message with `signingKey`, using ECDSA over P-256 with SHA-256:

```
message = f("saker-sync v2 proof") f(purpose) f(username) f(host) f(spki) f(challenge) f(detail)
f(x)    = the length of x in bytes, as 4 bytes, big-endian, followed by x
```

| Field | Value |
|---|---|
| `purpose` | `create`, `session`, `passphrase`, `delete` or `upgrade` |
| `username` | In lower case |
| `host` | The host and port of the server address the user gave: lower case, the port always written, IPv6 in brackets in its shortest form, such as `nas.local:8443` or `sync.example.com:443`. Names are in their ASCII (`xn--`) form |
| `spki` | The SHA-256 of the SubjectPublicKeyInfo of the certificate the server presented |
| `challenge` | The bytes from `prelogin` |
| `detail` | The new `publicKey` for `create`, `passphrase` and `upgrade`; empty for the others |

`signature` is `r` then `s`, 32 bytes each.

**The client**

- `host` and `spki` MUST come from the address the user gave and the connection itself, never from anything the server
  says. The request with the proof MUST go to a server presenting the same key as the one that gave the challenge;
  otherwise the client starts again.
- It checks the certificate first, as in section 7.1, and follows no redirects.
- On `421`, it says that this connection doesn't lead directly to the server, and that a proxy, security software or
  someone else may be in between. It MUST NOT offer a way around it.

**The server** checks in this order:

1. **The address,** before looking up the username. `421` if it fails.
   - When the server handles TLS itself: `spki` MUST be a key it presents now, or presented in the last 8 days. (Its
     certificate may have been renewed, and a client can resume a TLS session, old certificate included, for 7 days.)
   - Behind a reverse proxy, where it can't see that key: `host` MUST be one of the addresses its admin configured. It
     MUST NOT take them from the request, `Host` included.
2. **The challenge.** `409` if it is expired, used, or for another username. This doesn't count as a failed sign-in.
3. **The signature,** against the account's stored key, or for `create` and `upgrade` the one in the request. `401` if it fails, and
   it counts against the lockouts. (For `upgrade`, `400`: the `authKey` is what is guessed there, and that does count.)

**Why passing a proof on fails.** A hostile server B that relays a proof to server A can't present A's certificate, so
the client signs B's key and address, and A refuses them at step 1. Behind a reverse proxy only the address protects
this: someone who answers at A's own address, with a certificate the user accepted by hand, could still pass a proof on.

**Challenges** are 56 bytes: the expiry time (8 bytes, big-endian, seconds since 1970), 16 random bytes, and
HMAC-SHA256 over a fixed label, those 24 bytes and the lower-case username, with a key derived from the server's secret.
The server stores nothing when it gives one out, so asking for many costs it no memory. A challenge lasts 2 minutes. The
server remembers those used successfully until they expire. Clients treat a challenge as opaque, and refuse one that
isn't 16 to 256 bytes.

**What an answer reveals.** `prelogin` for an unknown username gives made-up parameters, as in version 1, and a real
challenge. They are derived with another label than version 1's, so asking both versions gives different salts for an
unknown username, as it does for a real one. The server does the same signature check for an unknown username, against a
fixed key. A version 1 account looks the same as an unknown one here, and a version 2 account does in version 1's
requests. So a client whose sign-in gets `401` says that the username or passphrase is wrong **or** that the account
hasn't been moved to the new version yet.

**Creating accounts.** A server that speaks version 2 refuses new version 1 accounts with `403`. A `421` or a
`409` `challenge` doesn't count against an invite. A taken username (`409` `conflict`) does, as in version 1.

Version 1's rules for usernames, device names, invites, locked accounts, tokens and lockouts still apply.

## 7.4 Account changes

| Request | Body | Notes |
|---|---|---|
| `POST /v2/account/passphrase` | `{ "proof", "publicKey", "kdf", "bundle": { "nonce", "ciphertext", "revision" } }` | `publicKey` and `kdf` are the new ones. The proof is signed with the **current** key. `bundle.revision` is required |
| `DELETE /v2/account` | `{ "proof" }` | `204` |
| `POST /v2/account/upgrade` | `{ "authKey", "proof", "publicKey", "kdf", "bundle": { "nonce", "ciphertext", "revision" } }` | Only for a version 1 account, with its token. `authKey` is version 1's. The proof is signed with the **new** key. `200` and `{ "revision" }` (section 9) |

All three get their challenge from `POST /v2/prelogin`.

## 7.7 Records

- `ifCursor: 0` stores the record only if the server has none with that space, collection and id. (In version 1, 0 means
  the same as leaving it out.)
- **Deletions after a full resync.** A device remembers the ids of items it knows were deleted, also after a full resync
  in which the server no longer has the tombstone, and MUST NOT take an older copy of such an item back. It keeps at
  least the latest 90,000.
- A server's full answer without a record is never a deletion (version 1). Neither is a void record (section 3.5).

## 8. Client behaviour

**Timing (replaces version 1's).** A change on one device shows on the others within a few seconds while both are online:

- A device sends a change after 1 second without another one, and at the latest 5 seconds after the first. The `tabs`
  record waits 3 seconds, and is sent at most every 10 seconds.
- It syncs at once on a notification (section 7.8), and applies what it gets to the running browser: open windows, lists,
  settings and add-ons. Nothing waits for a restart or a new window.
- It keeps the notification stream open while it runs. When the stream ends it connects again after 1 second, waiting
  longer each time up to 1 minute, and at once when the network comes back or the computer wakes. It syncs after each
  connection.

A device's link also stores the account's version. A client MUST NOT use version 1 with an account it knows to be
version 2, whatever the server says.

## 9. Compatibility and moving to version 2

- **New clients speak version 2 only.** Saker for Windows never speaks version 1.
- Saker for macOS speaks version 1 only for a profile that was linked before, until its account has moved. It MUST NOT
  create an account with version 1, or sign in with it for any other reason than to move the account (below). Otherwise
  a hostile server could ask for version 1 and pass the `authKey` on.

**Moving an account**

1. The server must list version 2. The client syncs, then explains what changes and asks for the passphrase. It suggests
   a backup of the server first.
2. It derives version 1's `masterKey` with the parameters it stored, or else those from `POST /v1/prelogin`, and
   compares the result with the `masterKey` it has. It MUST NOT send `authKey` unless they are equal. This also keeps a
   server from passing off another server's salt. The same check applies before any other request with an `authKey`.
3. It derives the version 2 keys with a new `kdfSalt`, writes the bundle with `v` 2 and a rotation started for every
   space (section 3.5), and sends `POST /v2/account/upgrade` with a proof signed with the new key.
4. The server checks the proof, then `authKey` as version 1 does, and replaces the account's credentials and bundle in one transaction.
   It forgets the version 1 credentials and ends every other session. This device's token goes on working. Without the
   proof, an account could move over a connection, such as an address the admin hasn't entered, on which no device could
   sign in afterwards.
5. The client finishes the rotation for its space, which also gives version 1's records their `key` (section 3.5,
   step 2). The names to try for settings are version 1's (section 5.8) and `history-clear`.
6. Other devices are signed out. They sign in again once they have an app that speaks version 2, and finish the
   rotation for the spaces the first device isn't linked to.

If the answer to step 4 is lost, the next version 1 request gets `403` `wrong-version`: the client then treats the account
as version 2 and the profile as signed out, and the user signs in again.

**A profile that is signed out** (an expired token, for example) MAY sign in with version 1, only to move
the account at once. The server's address and certificate MUST be the ones it was linked with, and either the derived
`masterKey` equals the one it still has, or the salt equals the one it stored. Otherwise nothing is sent, and the client
explains that a device that is still signed in, or an older app, has to go first. That is also the case after a
passphrase change made elsewhere, since it changes the salt.

**A new device can't use an account that is still on version 1.** That includes every PC with Saker for Windows: the
account has to be moved from a Mac first.

**Going back** to version 1 means restoring the server's backup, turning sync off on every device, and signing in again
with an app that speaks version 1. Devices rightly refuse a server whose key bundle is older than the one they have seen
(section 3.2). For the same reason, after restoring any backup from before a key rotation, each device has to turn sync
off and on again. Data on the devices isn't lost.

**A backup from before the move, with only current apps:** no current app will sign in to the version 1 account it brings
back. The admin deletes that account and makes an invite. The user turns sync off on every device, creates the account
again on the device with the most complete data, and signs in on the others.

**Known records after version 1.** Version 1 clients kept no digests. A device that was linked before the move builds
its list from its own saved state, not from what the server returns during the move: a record is known when its stamp
and payload match what the device saved. For a history visit, whose payload isn't in that state, the id and time must
match, and where the device still has the visit it seals its own copy.

**Older apps** (Saker for macOS up to 0.1.2) go on working until the account moves. After that they are signed out.
While other version 1 accounts remain on the server, they say that the passphrase is wrong, since the server doesn't
reveal more. When none remain, they say that the server doesn't speak version 1.

## 10. Server

- **Address:** in proxy mode, the admin must enter every address devices use (setup and Settings ask for it;
  `SAKER_SYNC_ADDRESSES` for Docker). A server that handles TLS itself needs nothing.
- **Admin web app:** shows which accounts are still on version 1, and in proxy mode warns while no address is set.
- **Upgrading from 0.1.0:** the database gains the new columns, and a higher schema number, in one transaction. Accounts
  stay on version 1 until their owner moves them. A 0.1.0 server MUST refuse a database that 0.1.1 has changed, rather
  than misread it.
- **Logging:** never proofs, challenges or public keys.
- **Lockouts and limits** cover the version 2 requests as they do version 1's, in the same counts, so using both
  versions doesn't give more attempts.

## 11. Security notes (changes to version 1's table)

| Threat | Result |
|---|---|
| A hostile server you sign in to | It can't use what you send on another server. It still gets your public key, so it can test passphrase guesses at one Argon2id each: a strong passphrase matters as before |
| A removed device together with the server | After a passphrase change, and once every other device has synced, it can't read, forge or recognise what is written from then on. Before that, see section 3.5's limits |
| Someone gets into one of your devices, or the passphrase | They could put tabs in your other devices' windows, which load only when you select them, and make add-ons from addons.mozilla.org install there, with any permissions. Each device tells you and offers Remove; the setting turns it off. Nothing from outside addons.mozilla.org can be installed this way |
| TLS inspection between you and the server | Sign-in is refused (`421`) when the server handles TLS itself |
