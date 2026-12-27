package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validation patterns (spec 7.7; the space id follows the record id's rules).
var (
	collectionRE = regexp.MustCompile(`^[a-z][a-zA-Z]{0,31}$`)
	idRE         = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	usernameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$`)
	platformRE   = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	deviceIDRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// KDF limits clients accept (spec 3.1); the server refuses anything else.
const (
	kdfMemoryMin     = 65536
	kdfMemoryMax     = 1048576
	kdfIterationsMin = 3
	kdfIterationsMax = 10
	kdfSaltBytes     = 16
	authKeyBytes     = 32
	nonceBytes       = 12
	gcmTagBytes      = 16
)

// errInvalid wraps every validation failure; its text is safe to show.
type errInvalid struct{ msg string }

func (e errInvalid) Error() string { return e.msg }

func invalid(format string, a ...any) error { return errInvalid{fmt.Sprintf(format, a...)} }

// decodeJSON decodes exactly one JSON object. Unknown fields are ignored, so
// newer clients can add some (spec 9); trailing data is refused.
func decodeJSON(data []byte, v any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return invalid("The request body must be a JSON object.")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return invalid("The request body isn't valid JSON for this request.")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid("The request body has data after the JSON object.")
	}
	return nil
}

func decodeB64(field, s string, minLen, maxLen int) ([]byte, error) {
	if s == "" {
		return nil, invalid("%s is missing.", field)
	}
	if len(s) > base64.StdEncoding.EncodedLen(maxLen) {
		return nil, invalid("%s is too long.", field)
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, invalid("%s isn't valid base64.", field)
	}
	if len(b) < minLen || len(b) > maxLen {
		if minLen == maxLen {
			return nil, invalid("%s must be %d bytes.", field, minLen)
		}
		return nil, invalid("%s must be %d to %d bytes.", field, minLen, maxLen)
	}
	return b, nil
}

func checkUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return invalid("A username is 1 to 64 letters, digits and . _ @ + - characters, starting with a letter or digit.")
	}
	return nil
}

func checkDevice(name, platform string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Unnamed device"
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 {
		return "", "", invalid("deviceName must be at most 64 characters.")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) {
			return "", "", invalid("deviceName has characters that aren't allowed.")
		}
	}
	if platform == "" {
		platform = "unknown"
	}
	if !platformRE.MatchString(platform) {
		return "", "", invalid("platform must be 1 to 32 lower-case letters, digits or hyphens.")
	}
	return name, platform, nil
}

type kdfJSON struct {
	Salt       string `json:"salt"`
	Memory     int    `json:"memory"`
	Iterations int    `json:"iterations"`
}

type kdfParams struct {
	Salt       []byte
	Memory     int
	Iterations int
}

func (k kdfJSON) parse() (kdfParams, error) {
	salt, err := decodeB64("kdf.salt", k.Salt, kdfSaltBytes, kdfSaltBytes)
	if err != nil {
		return kdfParams{}, err
	}
	if k.Memory < kdfMemoryMin || k.Memory > kdfMemoryMax {
		return kdfParams{}, invalid("kdf.memory must be %d to %d KiB.", kdfMemoryMin, kdfMemoryMax)
	}
	if k.Iterations < kdfIterationsMin || k.Iterations > kdfIterationsMax {
		return kdfParams{}, invalid("kdf.iterations must be %d to %d.", kdfIterationsMin, kdfIterationsMax)
	}
	return kdfParams{salt, k.Memory, k.Iterations}, nil
}

type bundleJSON struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Revision   int64  `json:"revision,omitempty"`
}

type bundleParams struct {
	Nonce, Ciphertext []byte
	Revision          int64
}

func (b bundleJSON) parse(maxBytes int) (bundleParams, error) {
	n, err := decodeB64("bundle.nonce", b.Nonce, nonceBytes, nonceBytes)
	if err != nil {
		return bundleParams{}, err
	}
	c, err := decodeB64("bundle.ciphertext", b.Ciphertext, gcmTagBytes, maxBytes)
	if err != nil {
		return bundleParams{}, err
	}
	if b.Revision < 0 {
		return bundleParams{}, invalid("bundle.revision must be positive.")
	}
	return bundleParams{n, c, b.Revision}, nil
}

// createAccountRequest is POST /v1/accounts. deviceName and platform are
// optional additions: the response is a session, which belongs to a device.
type createAccountRequest struct {
	Username   string     `json:"username"`
	Invite     string     `json:"invite"`
	AuthKey    string     `json:"authKey"`
	KDF        kdfJSON    `json:"kdf"`
	Bundle     bundleJSON `json:"bundle"`
	DeviceName string     `json:"deviceName"`
	Platform   string     `json:"platform"`
}

type createAccount struct {
	Username, Invite     string
	AuthKey              []byte
	KDF                  kdfParams
	Bundle               bundleParams
	DeviceName, Platform string
}

func decodeCreateAccount(data []byte, maxBundle int) (createAccount, error) {
	var r createAccountRequest
	var out createAccount
	if err := decodeJSON(data, &r); err != nil {
		return out, err
	}
	if err := checkUsername(r.Username); err != nil {
		return out, err
	}
	if len(r.Invite) > 64 {
		return out, invalid("invite is too long.")
	}
	var err error
	if out.AuthKey, err = decodeB64("authKey", r.AuthKey, authKeyBytes, authKeyBytes); err != nil {
		return out, err
	}
	if out.KDF, err = r.KDF.parse(); err != nil {
		return out, err
	}
	if out.Bundle, err = r.Bundle.parse(maxBundle); err != nil {
		return out, err
	}
	if out.DeviceName, out.Platform, err = checkDevice(r.DeviceName, r.Platform); err != nil {
		return out, err
	}
	out.Username, out.Invite = r.Username, r.Invite
	return out, nil
}

type preloginRequest struct {
	Username string `json:"username"`
}

func decodePrelogin(data []byte) (string, error) {
	var r preloginRequest
	if err := decodeJSON(data, &r); err != nil {
		return "", err
	}
	return r.Username, checkUsername(r.Username)
}

type sessionRequest struct {
	Username   string `json:"username"`
	AuthKey    string `json:"authKey"`
	DeviceName string `json:"deviceName"`
	Platform   string `json:"platform"`
}

type signIn struct {
	Username             string
	AuthKey              []byte
	DeviceName, Platform string
}

func decodeSession(data []byte) (signIn, error) {
	var r sessionRequest
	var out signIn
	if err := decodeJSON(data, &r); err != nil {
		return out, err
	}
	if err := checkUsername(r.Username); err != nil {
		return out, err
	}
	var err error
	if out.AuthKey, err = decodeB64("authKey", r.AuthKey, authKeyBytes, authKeyBytes); err != nil {
		return out, err
	}
	if out.DeviceName, out.Platform, err = checkDevice(r.DeviceName, r.Platform); err != nil {
		return out, err
	}
	out.Username = r.Username
	return out, nil
}

type passphraseRequest struct {
	AuthKey    string     `json:"authKey"`
	NewAuthKey string     `json:"newAuthKey"`
	KDF        kdfJSON    `json:"kdf"`
	Bundle     bundleJSON `json:"bundle"`
}

type passphraseChange struct {
	AuthKey, NewAuthKey []byte
	KDF                 kdfParams
	Bundle              bundleParams
}

func decodePassphrase(data []byte, maxBundle int) (passphraseChange, error) {
	var r passphraseRequest
	var out passphraseChange
	if err := decodeJSON(data, &r); err != nil {
		return out, err
	}
	var err error
	if out.AuthKey, err = decodeB64("authKey", r.AuthKey, authKeyBytes, authKeyBytes); err != nil {
		return out, err
	}
	if out.NewAuthKey, err = decodeB64("newAuthKey", r.NewAuthKey, authKeyBytes, authKeyBytes); err != nil {
		return out, err
	}
	if out.KDF, err = r.KDF.parse(); err != nil {
		return out, err
	}
	if out.Bundle, err = r.Bundle.parse(maxBundle); err != nil {
		return out, err
	}
	return out, nil
}

type authKeyRequest struct {
	AuthKey string `json:"authKey"`
}

func decodeAuthKey(data []byte) ([]byte, error) {
	var r authKeyRequest
	if err := decodeJSON(data, &r); err != nil {
		return nil, err
	}
	return decodeB64("authKey", r.AuthKey, authKeyBytes, authKeyBytes)
}

func decodeBundle(data []byte, maxBundle int) (bundleParams, error) {
	var r bundleJSON
	if err := decodeJSON(data, &r); err != nil {
		return bundleParams{}, err
	}
	b, err := r.parse(maxBundle)
	if err != nil {
		return b, err
	}
	if b.Revision < 1 {
		return b, invalid("revision is missing.")
	}
	return b, nil
}

type recordJSON struct {
	Space      string `json:"space"`
	Collection string `json:"collection"`
	ID         string `json:"id"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Deleted    bool   `json:"deleted"`
	IfCursor   *int64 `json:"ifCursor"`
}

// recordList decodes at most max records, so that a batch of tiny elements
// can't grow to many times its size in memory before it is refused.
type recordList struct {
	max     int
	items   []recordJSON
	tooMany bool
}

func (l *recordList) UnmarshalJSON(b []byte) error {
	l.items, l.tooMany = nil, false
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	if t != json.Delim('[') {
		return errors.New("records must be an array")
	}
	for dec.More() {
		if len(l.items) == l.max {
			l.tooMany = true
			return nil
		}
		var x recordJSON
		if err := dec.Decode(&x); err != nil {
			return err
		}
		l.items = append(l.items, x)
	}
	return nil
}

type recordsRequest struct {
	Records        recordList `json:"records"`
	BundleRevision int64      `json:"bundleRevision"`
}

type recordIn struct {
	Space, Collection, ID string
	Nonce, Ciphertext     []byte
	Deleted               bool
	IfCursor              int64
	IfAbsent              bool // ifCursor is 0, which means something only in version 2
}

// decodeRecords checks a POST /v1/records body. Deletions carry an encrypted
// tombstone like any other record (spec 5.1). It returns the records and the
// bundle revision the batch was encrypted under, which is required (spec 7.7).
func decodeRecords(data []byte, maxRecords int, maxRecordBytes int) ([]recordIn, int64, error) {
	r := recordsRequest{Records: recordList{max: maxRecords}}
	if err := decodeJSON(data, &r); err != nil {
		return nil, 0, err
	}
	if r.Records.tooMany {
		return nil, 0, errTooMany{maxRecords}
	}
	if len(r.Records.items) == 0 {
		return nil, 0, invalid("records is empty.")
	}
	if r.BundleRevision < 1 {
		return nil, 0, invalid("bundleRevision is required: the revision of the key bundle that encrypted the batch.")
	}
	out := make([]recordIn, 0, len(r.Records.items))
	for i, x := range r.Records.items {
		if !idRE.MatchString(x.Space) {
			return nil, 0, invalid("records[%d].space must match [a-z0-9-]{1,64}.", i)
		}
		if !collectionRE.MatchString(x.Collection) {
			return nil, 0, invalid("records[%d].collection must match [a-z][a-zA-Z]{0,31}.", i)
		}
		if !idRE.MatchString(x.ID) {
			return nil, 0, invalid("records[%d].id must match [a-z0-9-]{1,64}.", i)
		}
		var ifCursor int64
		if x.IfCursor != nil {
			ifCursor = *x.IfCursor
		}
		if ifCursor < 0 {
			return nil, 0, invalid("records[%d].ifCursor must be a cursor.", i)
		}
		rec := recordIn{Space: x.Space, Collection: x.Collection, ID: x.ID, Deleted: x.Deleted, IfCursor: ifCursor,
			IfAbsent: x.IfCursor != nil && ifCursor == 0}
		if len(x.Ciphertext) > base64.StdEncoding.EncodedLen(maxRecordBytes) {
			return nil, 0, errRecordTooLarge{i, maxRecordBytes}
		}
		var err error
		if rec.Nonce, err = decodeB64(fmt.Sprintf("records[%d].nonce", i), x.Nonce, nonceBytes, nonceBytes); err != nil {
			return nil, 0, err
		}
		// Decode with room for base64 rounding, then check the exact size.
		if rec.Ciphertext, err = decodeB64(fmt.Sprintf("records[%d].ciphertext", i), x.Ciphertext, gcmTagBytes, maxRecordBytes+2); err != nil {
			return nil, 0, err
		}
		if len(rec.Ciphertext) > maxRecordBytes {
			return nil, 0, errRecordTooLarge{i, maxRecordBytes}
		}
		out = append(out, rec)
	}
	return out, r.BundleRevision, nil
}

type errTooMany struct{ max int }

func (e errTooMany) Error() string { return fmt.Sprintf("A batch holds at most %d records.", e.max) }

type errRecordTooLarge struct{ i, max int }

func (e errRecordTooLarge) Error() string {
	return fmt.Sprintf("records[%d]: the ciphertext is larger than %d bytes.", e.i, e.max)
}
