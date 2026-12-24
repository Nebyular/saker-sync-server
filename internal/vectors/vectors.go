// Package vectors computes the Saker Sync v1 test vectors (docs/sync/test-vectors.json)
// for clients: key derivation, the key bundle, record encryption, record ids, HLC
// stamps and URL normalisation. The server never derives these keys itself.
package vectors

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// File is the vectors file layout.
type File struct {
	Spec        string        `json:"spec"`
	Notes       []string      `json:"notes"`
	KDF         []KDFCase     `json:"kdf"`
	Bundle      BundleCase    `json:"bundle"`
	Record      RecordCase    `json:"record"`
	Tombstone   RecordCase    `json:"tombstone"`
	RecordIDs   []IDCase      `json:"recordIds"`
	HLC         HLCCases      `json:"hlc"`
	URLs        []URLCase     `json:"urlNormalisation"`
	Encoding    EncodingNotes `json:"encoding"`
	GeneratedBy string        `json:"generatedBy"`
}

// EncodingNotes say how bytes are written in this file.
type EncodingNotes struct {
	Hex    string `json:"hex"`
	Base64 string `json:"base64"`
}

// KDFCase is section 3.1.
type KDFCase struct {
	Name              string `json:"name"`
	Passphrase        string `json:"passphrase"`
	PassphraseNFCUTF8 string `json:"passphraseNfcUtf8Hex"`
	Salt              string `json:"saltBase64"`
	Memory            uint32 `json:"memoryKiB"`
	Iterations        uint32 `json:"iterations"`
	Parallelism       uint8  `json:"parallelism"`
	Stretched         string `json:"stretchedHex"`
	MasterKey         string `json:"masterKeyHex"`
	AuthKey           string `json:"authKeyHex"`
	AuthKeyBase64     string `json:"authKeyBase64"`
}

// BundleCase is section 3.2.
type BundleCase struct {
	MasterKey  string `json:"masterKeyHex"`
	Nonce      string `json:"nonceBase64"`
	AAD        string `json:"aad"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertextBase64"`
}

// RecordCase is section 3.3 (and 5.1 for a tombstone).
type RecordCase struct {
	DataKey    string `json:"dataKeyBase64"`
	Space      string `json:"space"`
	Collection string `json:"collection"`
	ID         string `json:"id"`
	AAD        string `json:"aad"`
	Nonce      string `json:"nonceBase64"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertextBase64"`
}

// IDCase is section 3.4.
type IDCase struct {
	IDKey      string `json:"idKeyBase64"`
	Collection string `json:"collection"`
	NaturalKey string `json:"naturalKey"`
	Message    string `json:"hmacMessage"`
	HMAC       string `json:"hmacHex"`
	RecordID   string `json:"recordId"`
}

// HLCCases is section 6.1.
type HLCCases struct {
	Format  []HLCFormat  `json:"format"`
	Compare []HLCCompare `json:"compare"`
	Tick    []HLCTick    `json:"tick"`
}

// HLCFormat formats a stamp.
type HLCFormat struct {
	Millis  int64  `json:"millis"`
	Counter int    `json:"counter"`
	Device  string `json:"device"`
	Stamp   string `json:"stamp"`
}

// HLCCompare orders two stamps (-1: a before b).
type HLCCompare struct {
	A      string `json:"a"`
	B      string `json:"b"`
	Result int    `json:"result"`
}

// HLCTick is a clock step: a received stamp (optional), then a local change at Now.
type HLCTick struct {
	Last     string `json:"last"`
	Received string `json:"received,omitempty"`
	Now      int64  `json:"nowMillis"`
	Device   string `json:"device"`
	Next     string `json:"next"`
}

// URLCase is section 5.4.
type URLCase struct {
	Input      string `json:"input"`
	Normalised string `json:"normalised"`
}

// Key derivation (spec 3.1).
func derive(pass []byte, salt []byte, mem, iter uint32, par uint8) (stretched, master, auth []byte) {
	stretched = argon2.IDKey(pass, salt, iter, mem, par, 32)
	master, _ = hkdf.Key(sha256.New, stretched, nil, "saker-sync v1 master", 32)
	auth, _ = hkdf.Key(sha256.New, stretched, nil, "saker-sync v1 auth", 32)
	return
}

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func gcmSeal(key, nonce, aad, pt []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, _ := cipher.NewGCM(block)
	return g.Seal(nil, nonce, pt, aad)
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// RecordID derives a natural-key record id (spec 3.4).
func RecordID(idKey []byte, collection, naturalKey string) (string, []byte) {
	m := hmac.New(sha256.New, idKey)
	m.Write([]byte(collection + "\n" + naturalKey))
	sum := m.Sum(nil)
	return strings.ToLower(b32.EncodeToString(sum))[:26], sum
}

// Stamp formats an HLC stamp (spec 6.1).
func Stamp(ms int64, counter int, device string) string {
	return fmt.Sprintf("%013d-%04d-%s", ms, counter, device)
}

func parseStamp(s string) (int64, int) {
	ms, _ := strconv.ParseInt(s[:13], 10, 64)
	c, _ := strconv.Atoi(s[14:18])
	return ms, c
}

// Tick returns the stamp for a local change: the later of now and last, with the
// counter reset when the clock moved on and increased when it didn't. A counter
// past 9999 moves to the next millisecond.
func Tick(last string, now int64, device string) string {
	ms, c := parseStamp(last)
	if now > ms {
		return Stamp(now, 0, device)
	}
	if c+1 > 9999 {
		return Stamp(ms+1, 0, device)
	}
	return Stamp(ms, c+1, device)
}

// Compare orders stamps as strings.
func Compare(a, b string) int { return strings.Compare(a, b) }

// NormaliseURL applies spec 5.4: scheme and host in lower case, default port
// removed, fragment removed. These vectors also fix that an empty path becomes
// "/", and that the path and query are otherwise kept byte for byte.
func NormaliseURL(s string) (string, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return "", fmt.Errorf("no scheme")
	}
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("not http or https")
	}
	rest, _, _ = strings.Cut(rest, "#")
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	authority, pathQuery := rest[:end], rest[end:]
	if strings.Contains(authority, "@") {
		return "", fmt.Errorf("user information isn't allowed")
	}
	host, port := authority, ""
	if i := strings.LastIndex(authority, ":"); i >= 0 && !strings.Contains(authority[i:], "]") {
		host, port = authority[:i], authority[i+1:]
	}
	host = strings.ToLower(host)
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	if pathQuery == "" || pathQuery[0] == '?' {
		pathQuery = "/" + pathQuery
	}
	return scheme + "://" + host + pathQuery, nil
}

// Generate computes every vector. The output is deterministic.
func Generate() (*File, error) {
	f := &File{
		Spec: "docs/sync/saker-sync-v1.md",
		Notes: []string{
			"Fixed nonces and salts are for these vectors only. Real clients MUST use random ones.",
			"stretched = Argon2id(UTF-8(NFC(passphrase)), salt, memory, iterations, parallelism, 32); masterKey and authKey are HKDF-SHA256 with an empty salt.",
			"passphraseNfcUtf8Hex is the exact Argon2id input. The 'nfc' case's passphrase is typed with a combining accent (e + U+0301); NFC turns it into U+00E9.",
			"Ciphertexts include the 16-byte GCM tag at the end. The bundle, record and tombstone plaintexts are the exact UTF-8 bytes encrypted.",
			"The bundle's revision is inside its plaintext and equals the revision stored beside it. A tombstone is a deletion's payload, sealed with the record's key and AAD.",
			"Record ids: base32 (RFC 4648 alphabet) of the HMAC, lower case, no padding, first 26 characters.",
			"HLC stamps compare as strings. A local change at time now: if now is later than last's millisecond, (now, 0); otherwise (last's millisecond, counter + 1); a counter past 9999 moves to the next millisecond. On receiving, last = max(last, received) first.",
			"URL normalisation: scheme and host lower case, default port removed, fragment removed, an empty path becomes '/', path and query otherwise unchanged.",
		},
		Encoding:    EncodingNotes{Hex: "lower-case hex", Base64: "standard alphabet with padding (RFC 4648 section 4)"},
		GeneratedBy: "go run ./cmd/vectors (saker-sync-server)",
	}

	// 3.1
	kdfInputs := []struct {
		name, typed string
		nfc         []byte
		salt        []byte
		mem, iter   uint32
	}{
		{"default parameters", "correct horse battery staple", []byte("correct horse battery staple"), seq(0, 16), 65536, 3},
		{"nfc", "Cafe\u0301 au lait, s'il vous pla\u00eet", nil, seq(16, 16), 65536, 3},
		{"stronger parameters", "twelve chars", []byte("twelve chars"), seq(32, 16), 98304, 4},
	}
	for _, in := range kdfInputs {
		pass := in.nfc
		if pass == nil {
			// NFC of the typed text: only e + U+0301 composes here.
			pass = []byte(strings.ReplaceAll(in.typed, "e\u0301", "\u00e9"))
		}
		st, mk, ak := derive(pass, in.salt, in.mem, in.iter, 1)
		f.KDF = append(f.KDF, KDFCase{Name: in.name, Passphrase: in.typed, PassphraseNFCUTF8: hex.EncodeToString(pass),
			Salt: base64.StdEncoding.EncodeToString(in.salt), Memory: in.mem, Iterations: in.iter, Parallelism: 1,
			Stretched: hex.EncodeToString(st), MasterKey: hex.EncodeToString(mk), AuthKey: hex.EncodeToString(ak),
			AuthKeyBase64: base64.StdEncoding.EncodeToString(ak)})
	}
	_, masterKey, _ := derive([]byte("correct horse battery staple"), seq(0, 16), 65536, 3, 1)

	// 3.2
	space := "8b0e3f5a-6c1d-4e2b-9a7f-0c1d2e3f4a5b"
	dataKey, idKey := seq(0x40, 32), seq(0x80, 32)
	bundle := map[string]any{"v": 1, "revision": 1, "spaces": map[string]any{space: map[string]string{
		"dataKey": base64.StdEncoding.EncodeToString(dataKey), "idKey": base64.StdEncoding.EncodeToString(idKey)}}}
	bpt, _ := json.Marshal(bundle)
	bnonce := seq(0xa0, 12)
	f.Bundle = BundleCase{MasterKey: hex.EncodeToString(masterKey), Nonce: base64.StdEncoding.EncodeToString(bnonce),
		AAD: "saker-sync v1 bundle", Plaintext: string(bpt),
		Ciphertext: base64.StdEncoding.EncodeToString(gcmSeal(masterKey, bnonce, []byte("saker-sync v1 bundle"), bpt))}

	// 3.3
	recID := "3f2a1b0c-4d5e-4f60-8172-93a4b5c6d7e8"
	payload := `{"v":1,"changed":"1765595700000-0000-d3c1a2b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d","title":"WebKit","url":"https://webkit.org/","folder":"Development/Web","position":"a0V"}`
	aad := "saker-sync v1|" + space + "|favourites|" + recID
	rnonce := seq(0xc0, 12)
	f.Record = RecordCase{DataKey: base64.StdEncoding.EncodeToString(dataKey), Space: space, Collection: "favourites", ID: recID,
		AAD: aad, Nonce: base64.StdEncoding.EncodeToString(rnonce), Plaintext: payload,
		Ciphertext: base64.StdEncoding.EncodeToString(gcmSeal(dataKey, rnonce, []byte(aad), []byte(payload)))}

	// 5.1: a deletion is a tombstone payload, sealed like any record.
	tomb := `{"v":1,"changed":"1765595800000-0000-d3c1a2b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d","deleted":true}`
	tnonce := seq(0xd0, 12)
	f.Tombstone = RecordCase{DataKey: base64.StdEncoding.EncodeToString(dataKey), Space: space, Collection: "favourites", ID: recID,
		AAD: aad, Nonce: base64.StdEncoding.EncodeToString(tnonce), Plaintext: tomb,
		Ciphertext: base64.StdEncoding.EncodeToString(gcmSeal(dataKey, tnonce, []byte(aad), []byte(tomb)))}

	// 3.4
	device := "d3c1a2b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	for _, c := range []struct{ coll, key string }{
		{"readingList", "https://webkit.org/blog/"},
		{"settings", "search.provider"},
		{"settings", "history-clear"},
		{"extensions", "firefox:{d634138d-c276-4fc8-924b-40a0ea21d284}"},
		{"extensions", "safari:com.example.SafariExtension"},
		{"profile", "profile"},
		{"tabs", device},
	} {
		id, sum := RecordID(idKey, c.coll, c.key)
		f.RecordIDs = append(f.RecordIDs, IDCase{IDKey: base64.StdEncoding.EncodeToString(idKey), Collection: c.coll, NaturalKey: c.key,
			Message: c.coll + "\n" + c.key, HMAC: hex.EncodeToString(sum), RecordID: id})
	}

	// 6.1
	other := "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	for _, x := range []struct {
		ms int64
		c  int
	}{{1765595700000, 0}, {1765595700000, 17}, {946684800000, 9999}, {1, 1}} {
		f.HLC.Format = append(f.HLC.Format, HLCFormat{x.ms, x.c, device, Stamp(x.ms, x.c, device)})
	}
	pairs := [][2]string{
		{Stamp(1765595700000, 0, device), Stamp(1765595700001, 0, device)},
		{Stamp(1765595700000, 2, device), Stamp(1765595700000, 10, device)},
		{Stamp(1765595700000, 1, other), Stamp(1765595700000, 1, device)},
		{Stamp(1765595700000, 1, device), Stamp(1765595700000, 1, device)},
		{Stamp(999999999999, 0, device), Stamp(1000000000000, 0, device)},
		{Stamp(1765595700000, 9999, device), Stamp(1765595700001, 0, other)},
	}
	for _, p := range pairs {
		f.HLC.Compare = append(f.HLC.Compare, HLCCompare{p[0], p[1], Compare(p[0], p[1])})
	}
	ticks := []struct {
		last, received string
		now            int64
	}{
		{Stamp(1765595700000, 0, device), "", 1765595700500},
		{Stamp(1765595700000, 0, device), "", 1765595700000},
		{Stamp(1765595700000, 3, device), "", 1765595600000},
		{Stamp(1765595700000, 9999, device), "", 1765595700000},
		{Stamp(1765595700000, 0, device), Stamp(1765595900000, 4, other), 1765595800000},
		{Stamp(1765595700000, 5, device), Stamp(1765595600000, 0, other), 1765595700000},
	}
	for _, x := range ticks {
		last := x.last
		if x.received != "" && Compare(x.received, last) > 0 {
			last = x.received
		}
		f.HLC.Tick = append(f.HLC.Tick, HLCTick{Last: x.last, Received: x.received, Now: x.now, Device: device, Next: Tick(last, x.now, device)})
	}

	// 5.4
	for _, in := range []string{
		"HTTPS://WebKit.ORG/",
		"https://webkit.org",
		"https://Example.COM:443/Path/Page.html?Q=Upper#Section",
		"http://example.com:80",
		"http://example.com:8080/a#",
		"https://example.com:80/",
		"https://example.com?q=1",
		"https://example.com/a%20b?x=%2F&y=1#top",
		"https://[2001:DB8::1]:443/x",
		"https://[2001:db8::1]:8443",
		"https://xn--bcher-kva.example/",
	} {
		n, err := NormaliseURL(in)
		if err != nil {
			return nil, err
		}
		f.URLs = append(f.URLs, URLCase{in, n})
	}
	return f, nil
}

// JSON renders the file as indented JSON with a final newline.
func (f *File) JSON() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(f) // ends with a newline
	return buf.Bytes()
}

// DeriveKeys returns masterKey and authKey for a passphrase (already NFC) as in spec 3.1.
func DeriveKeys(passphrase string, salt []byte, memoryKiB, iterations uint32) (masterKey, authKey []byte) {
	_, m, a := derive([]byte(passphrase), salt, memoryKiB, iterations, 1)
	return m, a
}

// Seal encrypts with AES-256-GCM (for tools that act as clients).
func Seal(key, nonce, aad, plaintext []byte) []byte { return gcmSeal(key, nonce, aad, plaintext) }
