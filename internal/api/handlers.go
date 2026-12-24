package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// Protocol versions this server speaks (spec 9).
var Protocols = []int{1}

func (h *API) info(w http.ResponseWriter, r *http.Request) {
	c := h.app.Config.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"server":       "saker-sync",
		"version":      h.app.Version,
		"protocol":     Protocols,
		"registration": c.Registration,
		"limits":       c.Limits,
	})
}

// readSmall reads the small body of a request that anyone may send; it must
// arrive within TransferGrace.
func readSmall(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(TransferGrace))
	return readBody(w, r, smallBody)
}

type sessionResponse struct {
	Device  string `json:"device"`
	Token   string `json:"token"`
	Expires string `json:"expires"`
}

func (h *API) createAccount(w http.ResponseWriter, r *http.Request) {
	ipKey := h.app.IPKey(r)
	if ok, wait := h.app.Limits.AccountsIP.Allow(ipKey); !ok {
		writeLimited(w, wait)
		return
	}
	// For IPv6 the /48 counts too, so one site can't fill the per-address tables.
	netKey := h.app.NetKey(r)
	if netKey != "" {
		if ok, wait := h.app.Limits.AccountsNet.Allow(netKey); !ok {
			writeLimited(w, wait)
			return
		}
		if locked, wait := h.app.Limits.InviteNetFail.Locked(netKey); locked {
			writeLimited(w, wait)
			return
		}
	}
	if locked, wait := h.app.Limits.InviteFail.Locked(ipKey); locked {
		writeLimited(w, wait)
		return
	}
	c := h.app.Config.Get()
	if c.Registration != config.RegInvite {
		writeError(w, http.StatusForbidden, "forbidden", "This server isn't taking new accounts.")
		return
	}
	body, ok := readBody(w, r, bundleBody)
	if !ok {
		return
	}
	req, err := decodeCreateAccount(body, int(c.Limits.RecordBytes))
	if err != nil {
		badRequest(w, err)
		return
	}
	if !h.diskOK(w) {
		return
	}
	if !defaultKDF(req.KDF) {
		writeError(w, http.StatusBadRequest, "invalid", "New accounts use the default key parameters (memory 65536 KiB, 3 iterations).")
		return
	}
	inviteFail := func() {
		h.app.Limits.InviteFail.Fail(ipKey)
		if netKey != "" {
			h.app.Limits.InviteNetFail.Fail(netKey)
		}
		writeError(w, http.StatusForbidden, "forbidden", "The invite code is wrong, used or expired.")
	}
	if req.Invite == "" {
		writeError(w, http.StatusForbidden, "forbidden", "An invite code is needed to create an account.")
		return
	}
	inviteHash := cryptoutil.SHA256(cryptoutil.NormaliseCode(req.Invite))
	if ok, wait := h.app.Limits.InviteUse.Allow(string(inviteHash)); !ok {
		writeLimited(w, wait)
		return
	}
	if valid, err := h.app.Store.InviteValid(r.Context(), inviteHash); err != nil {
		h.internalError(w, r, err)
		return
	} else if !valid {
		inviteFail()
		return
	}
	authHash, err := cryptoutil.HashPassword(r.Context(), cryptoutil.APIPool, req.AuthKey, cryptoutil.AuthKeyParams)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	tok := cryptoutil.NewToken()
	expires := h.app.Now().Add(tokenLifetime)
	accID, devID, err := h.app.Store.CreateAccount(r.Context(), req.Username, authHash,
		store.KDF{Salt: req.KDF.Salt, Memory: req.KDF.Memory, Iterations: req.KDF.Iterations},
		store.Bundle{Nonce: req.Bundle.Nonce, Ciphertext: req.Bundle.Ciphertext},
		inviteHash, store.NewDevice{Name: req.DeviceName, Platform: req.Platform, TokenHash: cryptoutil.SHA256(tok), Expires: expires})
	switch {
	case errors.Is(err, store.ErrBadInvite):
		inviteFail()
		return
	case errors.Is(err, store.ErrTooMany):
		writeError(w, http.StatusForbidden, "forbidden", "Too many devices.")
		return
	case errors.Is(err, store.ErrExists):
		// Each refusal uses up some of the invite, so it can't probe for usernames.
		if _, err := h.app.Store.InviteFailed(r.Context(), inviteHash); err != nil {
			h.internalError(w, r, err)
			return
		}
		writeError(w, http.StatusConflict, "conflict", "That username is taken.")
		return
	case err != nil:
		h.internalError(w, r, err)
		return
	}
	h.app.Limits.InviteFail.Succeed(ipKey)
	h.app.Log.Info("account created", "account", accID)
	writeJSON(w, http.StatusCreated, sessionResponse{devID, tok, timeJSON(expires)})
}

// accountChange limits passphrase changes and deletions per account, since each
// costs an Argon2id computation and a large write. It counts only requests whose
// authKey was right: wrong ones count against their device (verifyAuthKey), so a
// stolen token can't use up the owner's allowance. It answers when it returns false.
func (h *API) accountChange(w http.ResponseWriter, se *session) bool {
	if ok, wait := h.app.Limits.AccountChanges.Allow(accountLockKey(se.AccountID)); !ok {
		writeLimited(w, wait)
		return false
	}
	return true
}

// diskOK refuses a write with 507 when the data disk is nearly full.
func (h *API) diskOK(w http.ResponseWriter) bool {
	if h.app.LowDisk() {
		writeError(w, http.StatusInsufficientStorage, "insufficient-storage", "The server's disk is nearly full. Ask its administrator.")
		return false
	}
	return true
}

// defaultKDF reports whether parameters are the spec's defaults. The server
// accepts only these for new accounts and passphrase changes, so the made-up
// parameters prelogin gives for unknown usernames look like everyone's.
func defaultKDF(k kdfParams) bool { return k.Memory == 65536 && k.Iterations == 3 }

func (h *API) prelogin(w http.ResponseWriter, r *http.Request) {
	if ok, wait := h.app.Limits.PreloginIP.Allow(h.app.IPKey(r)); !ok {
		writeLimited(w, wait)
		return
	}
	body, ok := readSmall(w, r)
	if !ok {
		return
	}
	username, err := decodePrelogin(body)
	if err != nil {
		badRequest(w, err)
		return
	}
	acc, err := h.app.Store.AccountByUsername(r.Context(), username)
	var k kdfJSON
	switch {
	case err == nil:
		k = kdfJSON{Salt: base64.StdEncoding.EncodeToString(acc.KDF.Salt), Memory: acc.KDF.Memory, Iterations: acc.KDF.Iterations}
	case errors.Is(err, store.ErrNotFound):
		k = h.fakeKDF(username)
	default:
		h.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kdf": k})
}

// fakeKDF returns made-up but stable parameters for an unknown username, derived
// from the server secret, so prelogin doesn't reveal which accounts exist.
// They use the spec's defaults, which is what real accounts almost always have.
func (h *API) fakeKDF(username string) kdfJSON {
	salt := cryptoutil.MAC(h.app.Key("prelogin"), strings.ToLower(username))[:kdfSaltBytes]
	return kdfJSON{Salt: base64.StdEncoding.EncodeToString(salt), Memory: 65536, Iterations: 3}
}

func (h *API) createSession(w http.ResponseWriter, r *http.Request) {
	if ok, wait := h.app.Limits.SignInIP.Allow(h.app.IPKey(r)); !ok {
		writeLimited(w, wait)
		return
	}
	if netKey := h.app.NetKey(r); netKey != "" {
		if ok, wait := h.app.Limits.SignInNet.Allow(netKey); !ok {
			writeLimited(w, wait)
			return
		}
	}
	body, ok := readSmall(w, r)
	if !ok {
		return
	}
	req, err := decodeSession(body)
	if err != nil {
		badRequest(w, err)
		return
	}
	acc, err := h.app.Store.AccountByUsername(r.Context(), req.Username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.internalError(w, r, err)
		return
	}
	if !h.verifyAuthKey(w, r, acc, req.Username, req.AuthKey, "sign-in", nil) {
		return
	}
	tok := cryptoutil.NewToken()
	expires := h.app.Now().Add(tokenLifetime)
	devID, err := h.app.Store.CreateSession(r.Context(), acc.ID, acc.AuthHash, store.NewDevice{Name: req.DeviceName, Platform: req.Platform,
		TokenHash: cryptoutil.SHA256(tok), Expires: expires})
	if errors.Is(err, store.ErrTooMany) {
		writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("This account already has %d devices. Remove one in Settings › Sync on another device.", store.MaxDevices))
		return
	}
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{devID, tok, timeJSON(expires)})
}

func (h *API) deleteSession(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	if err := h.app.Store.DeleteDevice(r.Context(), se.AccountID, se.DeviceID); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *API) changePassphrase(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	body, ok := readBody(w, r, bundleBody)
	if !ok {
		return
	}
	req, err := decodePassphrase(body, int(h.app.Config.Get().Limits.RecordBytes))
	if err != nil {
		badRequest(w, err)
		return
	}
	if !defaultKDF(req.KDF) {
		writeError(w, http.StatusBadRequest, "invalid", "Use the default key parameters (memory 65536 KiB, 3 iterations).")
		return
	}
	if !h.diskOK(w) {
		return
	}
	acc, err := h.app.Store.AccountByID(r.Context(), se.AccountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	if !h.verifyAuthKey(w, r, acc, acc.Username, req.AuthKey, "passphrase change", se) || !h.accountChange(w, se) {
		return
	}
	newHash, err := cryptoutil.HashPassword(r.Context(), cryptoutil.SessionPool, req.NewAuthKey, cryptoutil.AuthKeyParams)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	rev, err := h.app.Store.ChangePassphrase(r.Context(), acc.ID, se.DeviceID, acc.AuthHash, newHash,
		store.KDF{Salt: req.KDF.Salt, Memory: req.KDF.Memory, Iterations: req.KDF.Iterations},
		store.Bundle{Nonce: req.Bundle.Nonce, Ciphertext: req.Bundle.Ciphertext, Revision: req.Bundle.Revision})
	if errors.Is(err, store.ErrConflict) {
		h.bundleConflict(w, r, acc.ID)
		return
	}
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev})
}

func (h *API) deleteAccount(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	body, ok := readSmall(w, r)
	if !ok {
		return
	}
	key, err := decodeAuthKey(body)
	if err != nil {
		badRequest(w, err)
		return
	}
	acc, err := h.app.Store.AccountByID(r.Context(), se.AccountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	if !h.verifyAuthKey(w, r, acc, acc.Username, key, "account deletion", se) || !h.accountChange(w, se) {
		return
	}
	if err := h.app.Store.DeleteAccount(r.Context(), acc.ID, acc.AuthHash); err != nil {
		h.internalError(w, r, err)
		return
	}
	h.app.Log.Info("account deleted by its owner", "account", acc.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (h *API) deleteSpace(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	space := r.PathValue("space")
	if !idRE.MatchString(space) {
		writeError(w, http.StatusBadRequest, "invalid", "The space id must match [a-z0-9-]{1,64}.")
		return
	}
	if ok, wait := h.app.Limits.SpaceDeletes.Allow(accountLockKey(se.AccountID)); !ok {
		writeLimited(w, wait)
		return
	}
	if err := h.app.Store.DeleteSpace(r.Context(), se.AccountID, se.DeviceID, space); errors.Is(err, store.ErrTooMany) {
		writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("This account has deleted %d spaces recently; that's the most it can.", store.MaxDeletedSpaces))
		return
	} else if err != nil {
		h.internalError(w, r, err)
		return
	}
	if c, err := h.app.Store.CurrentCursor(r.Context(), se.AccountID); err == nil {
		h.hub.Notify(se.AccountID, se.DeviceID, c)
	}
	w.WriteHeader(http.StatusNoContent)
}

type deviceJSON struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Created  string `json:"created"`
	LastSeen string `json:"lastSeen"`
	Current  bool   `json:"current"`
}

func (h *API) listDevices(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	ds, err := h.app.Store.Devices(r.Context(), se.AccountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	out := make([]deviceJSON, 0, len(ds))
	for _, d := range ds {
		out = append(out, deviceJSON{d.ID, d.Name, d.Platform, timeJSON(d.Created), timeJSON(d.LastSeen), d.ID == se.DeviceID})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *API) deleteDevice(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	id := r.PathValue("id")
	if !deviceIDRE.MatchString(id) {
		writeError(w, http.StatusNotFound, "not-found", "There is no such device.")
		return
	}
	err := h.app.Store.DeleteDevice(r.Context(), se.AccountID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not-found", "There is no such device.")
		return
	}
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func bundleOut(b store.Bundle) bundleJSON {
	return bundleJSON{base64.StdEncoding.EncodeToString(b.Nonce), base64.StdEncoding.EncodeToString(b.Ciphertext), b.Revision}
}

func (h *API) getBundle(w http.ResponseWriter, r *http.Request) {
	b, err := h.app.Store.GetBundle(r.Context(), current(r).AccountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	release := h.reservePage(w, r, int64(len(b.Nonce)+len(b.Ciphertext)))
	if release == nil {
		return
	}
	defer release()
	writeJSON(w, http.StatusOK, bundleOut(b))
}

// bundleConflict answers 409 with the error and the current bundle's fields.
func (h *API) bundleConflict(w http.ResponseWriter, r *http.Request, accountID int64) {
	b, err := h.app.Store.GetBundle(r.Context(), accountID)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	cur := bundleOut(b)
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": "conflict", "message": "The bundle has changed. Read it again and retry with the next revision.",
		"nonce": cur.Nonce, "ciphertext": cur.Ciphertext, "revision": cur.Revision,
	})
}

func (h *API) putBundle(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	body, ok := readBody(w, r, bundleBody)
	if !ok {
		return
	}
	b, err := decodeBundle(body, int(h.app.Config.Get().Limits.RecordBytes))
	if err != nil {
		badRequest(w, err)
		return
	}
	if !h.diskOK(w) {
		return
	}
	stored, err := h.app.Store.PutBundle(r.Context(), se.AccountID, se.DeviceID, store.Bundle{Nonce: b.Nonce, Ciphertext: b.Ciphertext, Revision: b.Revision})
	if errors.Is(err, store.ErrConflict) {
		h.bundleConflict(w, r, se.AccountID)
		return
	}
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	// Other devices learn the new revision from GET /v1/records.
	if c, err := h.app.Store.CurrentCursor(r.Context(), se.AccountID); err == nil {
		h.hub.Notify(se.AccountID, se.DeviceID, c)
	}
	writeJSON(w, http.StatusOK, bundleOut(stored))
}

type recordOut struct {
	Space      string `json:"space"`
	Collection string `json:"collection"`
	ID         string `json:"id"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Deleted    bool   `json:"deleted"`
	Cursor     int64  `json:"cursor"`
	Device     string `json:"device"`
}

// Page size for GET /v1/records.
const (
	defaultPage = 500
	maxPage     = 1000
)

func (h *API) getRecords(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	q := r.URL.Query()
	since, limit := int64(0), defaultPage
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid", "since must be a cursor (0 or more).")
			return
		}
		since = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxPage {
			writeError(w, http.StatusBadRequest, "invalid", fmt.Sprintf("limit must be 1 to %d.", maxPage))
			return
		}
		limit = n
	}
	space := q.Get("space")
	if space != "" && !idRE.MatchString(space) {
		writeError(w, http.StatusBadRequest, "invalid", "space must match [a-z0-9-]{1,64}.")
		return
	}
	p, err := h.app.Store.GetRecords(r.Context(), se.AccountID, since, limit, space, h.app.Config.Get().Limits.BatchBytes)
	if err != nil {
		h.internalError(w, r, err)
		return
	}
	var size int64
	for _, x := range p.Records {
		size += int64(len(x.Nonce) + len(x.Ciphertext) + len(x.Space) + len(x.Collection) + len(x.ID) + 128)
	}
	release := h.reservePage(w, r, size)
	if release == nil {
		return
	}
	defer release()
	recs := make([]recordOut, 0, len(p.Records))
	for _, x := range p.Records {
		recs = append(recs, recordOut{Space: x.Space, Collection: x.Collection, ID: x.ID, Deleted: x.Deleted, Cursor: x.Cursor, Device: x.Device,
			Nonce: base64.StdEncoding.EncodeToString(x.Nonce), Ciphertext: base64.StdEncoding.EncodeToString(x.Ciphertext)})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"records": recs, "cursor": p.Cursor, "more": p.More, "bundleRevision": p.BundleRevision, "oldest": p.Oldest,
	})
}

func (h *API) postRecords(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	lim := h.app.Config.Get().Limits
	body, ok := readBody(w, r, lim.BatchBytes)
	if !ok {
		return
	}
	in, bundleRev, err := decodeRecords(body, lim.BatchRecords, int(lim.RecordBytes))
	if err != nil {
		badRequest(w, err)
		return
	}
	if !h.diskOK(w) {
		return
	}
	recs := make([]store.Record, len(in))
	for i, x := range in {
		recs[i] = store.Record{Space: x.Space, Collection: x.Collection, ID: x.ID, Nonce: x.Nonce, Ciphertext: x.Ciphertext,
			Deleted: x.Deleted, IfCursor: x.IfCursor}
	}
	cursor, err := h.app.Store.PutRecords(r.Context(), se.AccountID, se.DeviceID, recs, lim.AccountBytes, bundleRev)
	switch {
	case errors.Is(err, store.ErrStaleBundle):
		b, err := h.app.Store.GetBundle(r.Context(), se.AccountID)
		if err != nil {
			h.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "conflict", "message": "The key bundle has changed. Read it again and encrypt with its keys.",
			"bundleRevision": b.Revision,
		})
		return
	case errors.Is(err, store.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "too-large", "This account has used all its storage on the server.")
		return
	case errors.Is(err, store.ErrSpaceDeleted):
		writeError(w, http.StatusConflict, "conflict", "A space in this batch was deleted. Read the key bundle again.")
		return
	case err != nil:
		h.internalError(w, r, err)
		return
	}
	h.hub.Notify(se.AccountID, se.DeviceID, cursor)
	writeJSON(w, http.StatusOK, map[string]any{"cursor": cursor})
}

func (h *API) events(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	if r.ContentLength != 0 {
		// An unread body would hide that the client has gone.
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusBadRequest, "invalid", "This request takes no body.")
		return
	}
	sub, err := h.hub.subscribe(se.AccountID, se.DeviceID)
	switch {
	case errors.Is(err, errAccountStreams):
		writeLimited(w, 30*time.Second)
		return
	case errors.Is(err, errServerStreams):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, "unavailable", "The server has too many open event connections.")
		return
	}
	defer h.hub.unsubscribe(se.AccountID, sub)

	rc := http.NewResponseController(w)
	// Event streams are exempt from the server's read and write timeouts; each
	// write gets its own deadline instead.
	rc.SetReadDeadline(time.Time{})
	write := func(s string) bool {
		rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := fmt.Fprint(w, s); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/event-stream; charset=utf-8")
	hd.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if !write(": connected\n\n") {
		return
	}
	// valid reports whether the device is still signed in and the account not locked.
	valid := func() bool {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		s, err := h.app.Store.SessionByToken(ctx, se.tokenHash)
		return err == nil && !s.Locked
	}
	tick := time.NewTicker(KeepAlive)
	defer tick.Stop()
	end := time.NewTimer(StreamLifetime)
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.hub.closed:
			return
		case <-end.C:
			return // the client reconnects, and its token is checked again
		case c := <-sub.ch:
			if !valid() || !write(fmt.Sprintf("event: changed\ndata: {\"cursor\": %d}\n\n", c)) {
				return
			}
		case <-tick.C:
			// Stop if the device was removed, signed out or the account locked.
			if !valid() || !write(": keep-alive\n\n") {
				return
			}
		}
	}
}
