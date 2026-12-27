package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Nebyular/saker-sync-server/internal/cryptoutil"
	"github.com/Nebyular/saker-sync-server/internal/proof"
	"github.com/Nebyular/saker-sync-server/internal/store"
)

// Protocol version 2 (docs/sync/saker-sync-v2.md): accounts have a public key,
// and clients prove they hold the private one by signing a challenge that names
// this server.

type proofJSON struct {
	Challenge string `json:"challenge"`
	Host      string `json:"host"`
	SPKI      string `json:"spki"`
	Signature string `json:"signature"`
}

type proofParams struct {
	Host                       string
	Challenge, SPKI, Signature []byte
}

func (p proofJSON) parse() (out proofParams, err error) {
	if out.Challenge, err = decodeB64("proof.challenge", p.Challenge, 16, 256); err != nil {
		return
	}
	if out.SPKI, err = decodeB64("proof.spki", p.SPKI, proof.SPKIBytes, proof.SPKIBytes); err != nil {
		return
	}
	if out.Signature, err = decodeB64("proof.signature", p.Signature, proof.SignatureBytes, proof.SignatureBytes); err != nil {
		return
	}
	if p.Host == "" || len(p.Host) > 270 {
		return out, invalid("proof.host must be the server's host and port.")
	}
	out.Host = p.Host
	return
}

func decodePublicKey(s string) ([]byte, error) {
	b, err := decodeB64("publicKey", s, proof.PublicKeyBytes, proof.PublicKeyBytes)
	if err != nil {
		return nil, err
	}
	if _, err := proof.ParsePublicKey(b); err != nil {
		return nil, invalid("publicKey must be an uncompressed P-256 point.")
	}
	return b, nil
}

type createAccountV2Request struct {
	Username   string     `json:"username"`
	Invite     string     `json:"invite"`
	PublicKey  string     `json:"publicKey"`
	KDF        kdfJSON    `json:"kdf"`
	Bundle     bundleJSON `json:"bundle"`
	Proof      proofJSON  `json:"proof"`
	DeviceName string     `json:"deviceName"`
	Platform   string     `json:"platform"`
}

type createAccountV2 struct {
	Username, Invite     string
	PublicKey            []byte
	KDF                  kdfParams
	Bundle               bundleParams
	Proof                proofParams
	DeviceName, Platform string
}

func decodeCreateAccountV2(data []byte, maxBundle int) (out createAccountV2, err error) {
	var r createAccountV2Request
	if err = decodeJSON(data, &r); err != nil {
		return
	}
	if err = checkUsername(r.Username); err != nil {
		return
	}
	if len(r.Invite) > 64 {
		return out, invalid("invite is too long.")
	}
	if out.PublicKey, err = decodePublicKey(r.PublicKey); err != nil {
		return
	}
	if out.KDF, err = r.KDF.parse(); err != nil {
		return
	}
	if out.Bundle, err = r.Bundle.parse(maxBundle); err != nil {
		return
	}
	if out.Proof, err = r.Proof.parse(); err != nil {
		return
	}
	if out.DeviceName, out.Platform, err = checkDevice(r.DeviceName, r.Platform); err != nil {
		return
	}
	out.Username, out.Invite = r.Username, r.Invite
	return
}

type signInV2 struct {
	Username             string
	Proof                proofParams
	DeviceName, Platform string
}

func decodeSessionV2(data []byte) (out signInV2, err error) {
	var r struct {
		Username   string    `json:"username"`
		Proof      proofJSON `json:"proof"`
		DeviceName string    `json:"deviceName"`
		Platform   string    `json:"platform"`
	}
	if err = decodeJSON(data, &r); err != nil {
		return
	}
	if err = checkUsername(r.Username); err != nil {
		return
	}
	if out.Proof, err = r.Proof.parse(); err != nil {
		return
	}
	if out.DeviceName, out.Platform, err = checkDevice(r.DeviceName, r.Platform); err != nil {
		return
	}
	out.Username = r.Username
	return
}

// credentialsChange is a passphrase change (with a proof by the current key) or
// an upgrade from version 1 (with version 1's authKey, and a proof by the new key).
type credentialsChange struct {
	Proof     proofParams
	AuthKey   []byte
	PublicKey []byte
	KDF       kdfParams
	Bundle    bundleParams
}

func decodeCredentials(data []byte, maxBundle int, upgrade bool) (out credentialsChange, err error) {
	var r struct {
		Proof     proofJSON  `json:"proof"`
		AuthKey   string     `json:"authKey"`
		PublicKey string     `json:"publicKey"`
		KDF       kdfJSON    `json:"kdf"`
		Bundle    bundleJSON `json:"bundle"`
	}
	if err = decodeJSON(data, &r); err != nil {
		return
	}
	if upgrade {
		if out.AuthKey, err = decodeB64("authKey", r.AuthKey, authKeyBytes, authKeyBytes); err != nil {
			return
		}
	}
	if out.Proof, err = r.Proof.parse(); err != nil {
		return
	}
	if out.PublicKey, err = decodePublicKey(r.PublicKey); err != nil {
		return
	}
	if out.KDF, err = r.KDF.parse(); err != nil {
		return
	}
	if out.Bundle, err = r.Bundle.parse(maxBundle); err != nil {
		return
	}
	if out.Bundle.Revision < 1 {
		return out, invalid("bundle.revision is missing.")
	}
	return
}

func decodeProof(data []byte) (proofParams, error) {
	var r struct {
		Proof proofJSON `json:"proof"`
	}
	if err := decodeJSON(data, &r); err != nil {
		return proofParams{}, err
	}
	return r.Proof.parse()
}

// checkAddress and checkChallenge are the first two steps of checking a proof.
// Neither counts as a failed sign-in. They answer when they return false.
func (h *API) checkAddress(w http.ResponseWriter, p proofParams) bool {
	if !h.app.OwnAddress(p.Host, p.SPKI) {
		writeError(w, http.StatusMisdirectedRequest, "wrong-address", "This connection doesn't lead directly to this server. "+
			"A proxy, security software or someone else may be in between, or the server's administrator hasn't entered this address.")
		return false
	}
	return true
}

func (h *API) checkChallenge(w http.ResponseWriter, p proofParams, username string) bool {
	if !h.challenges.Valid(p.Challenge, username) {
		writeBadChallenge(w)
		return false
	}
	return true
}

func writeBadChallenge(w http.ResponseWriter) {
	writeError(w, http.StatusConflict, "challenge", "The sign-in took too long or was already used. Try again.")
}

// verifyProof is the third step: it checks the signature, with the lockouts and
// the sign-in log, and uses the challenge up. acc is nil for an unknown username.
func (h *API) verifyProof(w http.ResponseWriter, r *http.Request, acc *store.Account, username, purpose string, p proofParams, detail []byte, what string, se *session) bool {
	key := h.dummyKey
	if acc != nil {
		if key = acc.PublicKey(); key == nil {
			h.internalError(w, r, errors.New("an account has no public key"))
			return false
		}
	}
	msg := proof.Message(purpose, username, p.Host, p.SPKI, p.Challenge, detail)
	if !h.verify(w, r, acc, username, what, se, func(context.Context, *cryptoutil.Pool) (bool, error) {
		return proof.Verify(key, msg, p.Signature), nil
	}) {
		return false
	}
	if !h.challenges.Use(p.Challenge) {
		writeBadChallenge(w)
		return false
	}
	return true
}

func (h *API) preloginV2(w http.ResponseWriter, r *http.Request) {
	username, k, ok := h.preloginKDF(w, r, 2)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kdf": k, "challenge": base64.StdEncoding.EncodeToString(h.challenges.New(username))})
}

func (h *API) createAccountV2(w http.ResponseWriter, r *http.Request) {
	ipKey, netKey, ok := h.mayCreateAccount(w, r)
	if !ok {
		return
	}
	body, ok := readBody(w, r, bundleBody)
	if !ok {
		return
	}
	req, err := decodeCreateAccountV2(body, int(h.app.Config.Get().Limits.RecordBytes))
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
	if !h.checkAddress(w, req.Proof) || !h.checkChallenge(w, req.Proof, req.Username) {
		return
	}
	fail := func() {
		h.app.Limits.InviteFail.Fail(ipKey)
		if netKey != "" {
			h.app.Limits.InviteNetFail.Fail(netKey)
		}
	}
	msg := proof.Message(proof.Create, req.Username, req.Proof.Host, req.Proof.SPKI, req.Proof.Challenge, req.PublicKey)
	if !proof.Verify(req.PublicKey, msg, req.Proof.Signature) {
		fail()
		writeError(w, http.StatusUnauthorized, "unauthorised", "The new account's key doesn't match its proof.")
		return
	}
	if !h.challenges.Use(req.Proof.Challenge) {
		writeBadChallenge(w)
		return
	}
	inviteFail := func() {
		fail()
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
	tok := cryptoutil.NewToken()
	expires := h.app.Now().Add(tokenLifetime)
	accID, devID, err := h.app.Store.CreateAccount(r.Context(), 2, req.Username, store.PublicKeyCredential(req.PublicKey),
		store.KDF{Salt: req.KDF.Salt, Memory: req.KDF.Memory, Iterations: req.KDF.Iterations},
		store.Bundle{Nonce: req.Bundle.Nonce, Ciphertext: req.Bundle.Ciphertext},
		inviteHash, store.NewDevice{Name: req.DeviceName, Platform: req.Platform, TokenHash: cryptoutil.SHA256(tok), Expires: expires})
	switch {
	case errors.Is(err, store.ErrBadInvite):
		inviteFail()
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

func (h *API) createSessionV2(w http.ResponseWriter, r *http.Request) {
	body, ok := h.readSignIn(w, r)
	if !ok {
		return
	}
	req, err := decodeSessionV2(body)
	if err != nil {
		badRequest(w, err)
		return
	}
	if !h.checkAddress(w, req.Proof) || !h.checkChallenge(w, req.Proof, req.Username) {
		return
	}
	acc, ok := h.accountFor(w, r, req.Username, 2)
	if !ok || !h.verifyProof(w, r, acc, req.Username, proof.Session, req.Proof, nil, "sign-in", nil) {
		return
	}
	h.startSession(w, r, acc, req.DeviceName, req.Platform)
}

func (h *API) changePassphraseV2(w http.ResponseWriter, r *http.Request) {
	h.changeCredentials(w, r, false)
}

func (h *API) upgradeAccount(w http.ResponseWriter, r *http.Request) {
	if !h.app.SpeaksV2() {
		writeError(w, http.StatusForbidden, "forbidden", "The server's administrator must enter the server's address before accounts can move to version 2.")
		return
	}
	h.changeCredentials(w, r, true)
}

// changeCredentials replaces an account's public key, key parameters and
// bundle, after a proof with the current key. An upgrade needs version 1's
// authKey, and a proof with the new key: without it, an account could move to
// version 2 over a connection on which nobody can then sign in.
func (h *API) changeCredentials(w http.ResponseWriter, r *http.Request, upgrade bool) {
	se := current(r)
	body, ok := readBody(w, r, bundleBody)
	if !ok {
		return
	}
	req, err := decodeCredentials(body, int(h.app.Config.Get().Limits.RecordBytes), upgrade)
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
	if !h.checkAddress(w, req.Proof) {
		return
	}
	acc, ok := h.ownAccount(w, r, se)
	if !ok {
		return
	}
	if !h.checkChallenge(w, req.Proof, acc.Username) {
		return
	}
	if upgrade {
		msg := proof.Message(proof.Upgrade, acc.Username, req.Proof.Host, req.Proof.SPKI, req.Proof.Challenge, req.PublicKey)
		if !proof.Verify(req.PublicKey, msg, req.Proof.Signature) {
			writeError(w, http.StatusBadRequest, "invalid", "The new key doesn't match its proof.")
			return
		}
		if ok = h.verifyAuthKey(w, r, acc, acc.Username, req.AuthKey, "move to version 2", se); ok && !h.challenges.Use(req.Proof.Challenge) {
			writeBadChallenge(w)
			return
		}
	} else {
		ok = h.verifyProof(w, r, acc, acc.Username, proof.Passphrase, req.Proof, req.PublicKey, "passphrase change", se)
	}
	if !ok || !h.accountChange(w, se) {
		return
	}
	rev, err := h.app.Store.ChangePassphrase(r.Context(), 2, acc.ID, se.DeviceID, acc.AuthHash, store.PublicKeyCredential(req.PublicKey),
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
	if upgrade {
		h.app.Log.Info("account moved to protocol version 2", "account", acc.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev})
}

func (h *API) deleteAccountV2(w http.ResponseWriter, r *http.Request) {
	se := current(r)
	body, ok := readSmall(w, r)
	if !ok {
		return
	}
	p, err := decodeProof(body)
	if err != nil {
		badRequest(w, err)
		return
	}
	if !h.checkAddress(w, p) {
		return
	}
	acc, ok := h.ownAccount(w, r, se)
	if !ok || !h.checkChallenge(w, p, acc.Username) ||
		!h.verifyProof(w, r, acc, acc.Username, proof.Delete, p, nil, "account deletion", se) {
		return
	}
	h.finishDeletion(w, r, acc, se)
}

// accountFor finds an account by username for a request of a protocol version.
// An account of the other version is treated as an unknown username (nil).
func (h *API) accountFor(w http.ResponseWriter, r *http.Request, username string, version int) (*store.Account, bool) {
	acc, err := h.app.Store.AccountByUsername(r.Context(), username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		h.internalError(w, r, err)
		return nil, false
	}
	if err != nil || acc.Version != version {
		return nil, true
	}
	return acc, true
}

// ownAccount reads a session's account. The account may have moved to another
// protocol version since the request was authenticated.
func (h *API) ownAccount(w http.ResponseWriter, r *http.Request, se *session) (*store.Account, bool) {
	acc, err := h.app.Store.AccountByID(r.Context(), se.AccountID)
	if err != nil {
		h.internalError(w, r, err)
		return nil, false
	}
	if acc.Version != se.Version {
		writeWrongVersion(w, acc.Version)
		return nil, false
	}
	return acc, true
}

func writeWrongVersion(w http.ResponseWriter, version int) {
	writeError(w, http.StatusForbidden, "wrong-version", fmt.Sprintf("This account uses version %d of the sync protocol.", version))
}

// fakeKDF returns made-up but stable parameters for an unknown username, derived
// from the server secret, so prelogin doesn't reveal which accounts exist.
// They use the spec's defaults, which is what real accounts almost always have.
// Each protocol version has its own, as a real username has.
func (h *API) fakeKDF(username string, version int) kdfJSON {
	purpose := "prelogin"
	if version == 2 {
		purpose = "prelogin v2"
	}
	salt := cryptoutil.MAC(h.app.Key(purpose), strings.ToLower(username))[:kdfSaltBytes]
	return kdfJSON{Salt: base64.StdEncoding.EncodeToString(salt), Memory: 65536, Iterations: 3}
}
