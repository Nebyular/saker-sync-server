package vectors

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/Nebyular/saker-sync-server/internal/proof"
)

// FileV2 is the layout of docs/sync/test-vectors-v2.json: what version 2 changes.
type FileV2 struct {
	Spec        string        `json:"spec"`
	Notes       []string      `json:"notes"`
	Keys        []KeysV2      `json:"keys"`
	Scalars     []ScalarCase  `json:"signingKeyRange"`
	Hosts       []HostCase    `json:"hosts"`
	Proofs      []ProofCase   `json:"proofs"`
	Bundles     []BundleV2    `json:"bundles"`
	Records     []RecordV2    `json:"records"`
	RecordIDs   []IDCase      `json:"recordIds"`
	Permissions []PermCase    `json:"extensionPermissions"`
	Encoding    EncodingNotes `json:"encoding"`
	GeneratedBy string        `json:"generatedBy"`
}

// KeysV2 is section 3.1.
type KeysV2 struct {
	Name       string `json:"name"`
	Username   string `json:"username"`
	Passphrase string `json:"passphrase"`
	PassUTF8   string `json:"passphraseNfcUtf8Hex"`
	KDFSalt    string `json:"kdfSaltBase64"`
	Memory     uint32 `json:"memoryKiB"`
	Iterations uint32 `json:"iterations"`
	Salt       string `json:"saltHex"`
	Stretched  string `json:"stretchedHex"`
	MasterKey  string `json:"masterKeyHex"`
	SigningKey string `json:"signingKeyHex"`
	PublicKey  string `json:"publicKeyBase64"`
}

// ScalarCase says whether 32 bytes can be a P-256 private key.
type ScalarCase struct {
	Candidate string `json:"candidateHex"`
	Valid     bool   `json:"valid"`
}

// HostCase is a server address and the host its proofs name.
type HostCase struct {
	Address string `json:"address"`
	Host    string `json:"host"`
}

// ProofCase is section 7.3's proof.
type ProofCase struct {
	Purpose    string `json:"purpose"`
	Username   string `json:"username"`
	Host       string `json:"host"`
	SPKI       string `json:"spkiSha256Hex"`
	Challenge  string `json:"challengeBase64"`
	Detail     string `json:"detailBase64"`
	SigningKey string `json:"signingKeyHex"`
	PublicKey  string `json:"publicKeyBase64"`
	Message    string `json:"messageHex"`
	Signature  string `json:"signatureBase64"`
}

// BundleV2 is section 3.2.
type BundleV2 struct {
	Name string `json:"name"`
	BundleCase
}

// RecordV2 is a sealed payload, with the natural key's id key where it has one.
type RecordV2 struct {
	Name string `json:"name"`
	RecordCase
	IDKey string `json:"idKeyBase64,omitempty"`
}

// PermCase is section 5.10: whether an add-on may install by itself.
type PermCase struct {
	Approved  []string `json:"approved"`
	Asked     []string `json:"asked"`
	Automatic bool     `json:"automatic"`
}

// ValidScalar reports whether b is a P-256 private key: 1 to n-1.
func ValidScalar(b []byte) bool {
	x := new(big.Int).SetBytes(b)
	return len(b) == 32 && x.Sign() > 0 && x.Cmp(elliptic.P256().Params().N) < 0
}

func signingKey(stretched []byte) (*ecdsa.PrivateKey, []byte, error) {
	for i := range 256 {
		c, err := hkdf.Key(sha256.New, stretched, nil, "saker-sync v2 sign|"+strconv.Itoa(i), 32)
		if err != nil {
			return nil, nil, err
		}
		if ValidScalar(c) {
			k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), c)
			return k, c, err
		}
	}
	return nil, nil, fmt.Errorf("no signing key")
}

// DeriveKeysV2 is section 3.1: the master key and the signing key.
func DeriveKeysV2(username, passphrase string, kdfSalt []byte, memory, iterations uint32) ([]byte, *ecdsa.PrivateKey, error) {
	salt, err := hkdf.Key(sha256.New, kdfSalt, nil, "saker-sync v2 salt|"+strings.ToLower(username), 16)
	if err != nil {
		return nil, nil, err
	}
	st := argon2.IDKey([]byte(passphrase), salt, iterations, memory, 1, 32)
	master, err := hkdf.Key(sha256.New, st, nil, "saker-sync v2 master", 32)
	if err != nil {
		return nil, nil, err
	}
	k, _, err := signingKey(st)
	return master, k, err
}

// SignProof signs a proof's message, as r then s.
func SignProof(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) { return signP1363(k, msg) }

func signP1363(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	der, err := k.Sign(nil, sum[:], crypto.SHA256) // nil: deterministic (RFC 6979)
	if err != nil {
		return nil, err
	}
	var s struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &s); err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	s.R.FillBytes(out[:32])
	s.S.FillBytes(out[32:])
	return out, nil
}

// Automatic reports whether every permission asked for was approved (v2 section 5.10).
func Automatic(approved, asked []string) bool {
	has := map[string]bool{}
	for _, p := range approved {
		has[p] = true
	}
	for _, p := range asked {
		if !has[p] {
			return false
		}
	}
	return true
}

// GenerateV2 computes the version 2 vectors. The output is deterministic.
func GenerateV2() (*FileV2, error) {
	b64 := base64.StdEncoding.EncodeToString
	f := &FileV2{
		Spec: "docs/sync/saker-sync-v2.md",
		Notes: []string{
			"Only what version 2 changes. test-vectors.json still applies to record encryption, record ids, stamps and URL normalisation.",
			"Fixed nonces, salts, keys and challenges are for these vectors only. Real clients MUST use random ones.",
			"salt = HKDF-SHA256(ikm = kdfSalt, salt = empty, info = 'saker-sync v2 salt|' + lower-case username, 16). stretched = Argon2id with that salt.",
			"signingKey is the first of HKDF-SHA256(stretched, info = 'saker-sync v2 sign|<n>', 32), n = 0, 1, ..., that is from 1 to the P-256 group order minus 1.",
			"A proof's message is each field in order (label, purpose, lower-case username, host, SPKI SHA-256, challenge, detail), each after its length as 4 big-endian bytes.",
			"Signatures are ECDSA P-256 with SHA-256, as r then s, 32 bytes each. Clients may sign with a random nonce, so compare by verifying, not byte for byte.",
			"publicKey is the 65-byte uncompressed point (0x04, x, y).",
		},
		Encoding:    EncodingNotes{Hex: "lower-case hex", Base64: "standard alphabet with padding (RFC 4648 section 4)"},
		GeneratedBy: "go run ./cmd/vectors (saker-sync-server)",
	}
	var first *ecdsa.PrivateKey
	var firstRaw, firstMaster []byte
	for _, in := range []struct {
		name, user, typed string
		salt              []byte
		mem, iter         uint32
	}{
		{"default parameters", "alex", "correct horse battery staple", seq(0, 16), 65536, 3},
		{"the username's case doesn't matter", "Alex", "correct horse battery staple", seq(0, 16), 65536, 3},
		{"another username, same salt and passphrase", "sam", "correct horse battery staple", seq(0, 16), 65536, 3},
		{"nfc, stronger parameters", "alex@example.com", "Cafe\u0301 au lait, s'il vous pla\u00eet", seq(16, 16), 98304, 4},
	} {
		pass := []byte(strings.ReplaceAll(in.typed, "e\u0301", "\u00e9"))
		salt, err := hkdf.Key(sha256.New, in.salt, nil, "saker-sync v2 salt|"+strings.ToLower(in.user), 16)
		if err != nil {
			return nil, err
		}
		st := argon2.IDKey(pass, salt, in.iter, in.mem, 1, 32)
		master, err := hkdf.Key(sha256.New, st, nil, "saker-sync v2 master", 32)
		if err != nil {
			return nil, err
		}
		k, raw, err := signingKey(st)
		if err != nil {
			return nil, err
		}
		pub, err := k.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		if first == nil {
			first, firstRaw, firstMaster = k, raw, master
		}
		f.Keys = append(f.Keys, KeysV2{in.name, in.user, in.typed, hex.EncodeToString(pass), b64(in.salt), in.mem, in.iter,
			hex.EncodeToString(salt), hex.EncodeToString(st), hex.EncodeToString(master), hex.EncodeToString(raw), b64(pub)})
	}

	n := elliptic.P256().Params().N
	for _, x := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(n, big.NewInt(1)), n, new(big.Int).Add(n, big.NewInt(1)),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))} {
		b := x.FillBytes(make([]byte, 32))
		f.Scalars = append(f.Scalars, ScalarCase{hex.EncodeToString(b), ValidScalar(b)})
	}

	for _, a := range []string{"https://nas.local:8443/", "https://Sync.Example.COM/", "https://sync.example.com:443",
		"https://192.168.1.20:8443/", "https://[2001:DB8:0:0::1]:8443/", "https://xn--bcher-kva.example/"} {
		h, err := proof.Host(a)
		if err != nil {
			return nil, err
		}
		f.Hosts = append(f.Hosts, HostCase{a, h})
	}

	firstPub, _ := first.PublicKey.Bytes()
	spki := sha256.Sum256([]byte("an example certificate's SubjectPublicKeyInfo"))
	otherSPKI := sha256.Sum256([]byte("another server's SubjectPublicKeyInfo"))
	newPub, _ := base64.StdEncoding.DecodeString(f.Keys[3].PublicKey)
	challenge := seq(0x20, 56)
	for _, p := range []struct {
		purpose, host string
		spki, detail  []byte
	}{
		{"create", "nas.local:8443", spki[:], firstPub},
		{"session", "nas.local:8443", spki[:], nil},
		{"session", "sync.example.com:443", otherSPKI[:], nil},
		{"passphrase", "nas.local:8443", spki[:], newPub},
		{"delete", "nas.local:8443", spki[:], nil},
	} {
		m := proof.Message(p.purpose, "Alex", p.host, p.spki, challenge, p.detail)
		sig, err := signP1363(first, m)
		if err != nil {
			return nil, err
		}
		f.Proofs = append(f.Proofs, ProofCase{p.purpose, "Alex", p.host, hex.EncodeToString(p.spki), b64(challenge), b64(p.detail),
			hex.EncodeToString(firstRaw), b64(firstPub), hex.EncodeToString(m), b64(sig)})
	}

	const space = "8b0e3f5a-6c1d-4e2b-9a7f-0c1d2e3f4a5b"
	const device = "d3c1a2b4-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
	dataKey, idKey := seq(0x40, 32), seq(0x80, 32)
	dataNext, idNext := seq(0x60, 32), seq(0xa0, 32)
	steady := map[string]any{"dataKey": b64(dataKey), "idKey": b64(idKey)}
	rotating := map[string]any{"dataKey": b64(dataKey), "idKey": b64(idKey), "dataKeyNext": b64(dataNext), "idKeyNext": b64(idNext),
		"rotation": map[string]any{"device": device, "started": int64(1765595700000)}}
	for i, s := range []map[string]any{steady, rotating} {
		pt, err := json.Marshal(map[string]any{"v": 2, "revision": i + 1, "spaces": map[string]any{space: s}})
		if err != nil {
			return nil, err
		}
		nonce := seq(byte(0xb0+16*i), 12)
		f.Bundles = append(f.Bundles, BundleV2{[]string{"steady", "during a rotation"}[i], BundleCase{hex.EncodeToString(firstMaster), b64(nonce),
			"saker-sync v2 bundle", string(pt), b64(gcmSeal(firstMaster, nonce, []byte("saker-sync v2 bundle"), pt))}})
	}

	stamp := Stamp(1765595700000, 0, device)
	ext := "firefox:{d634138d-c276-4fc8-924b-40a0ea21d284}"
	setting, _ := RecordID(idKey, "settings", "privacy.httpsOnly")
	settingNext, _ := RecordID(idNext, "settings", "privacy.httpsOnly")
	extID, _ := RecordID(idKey, "extensions", ext)
	for i, r := range []struct {
		name, coll, id, pt string
		data, idk          []byte
	}{
		{"a setting", "settings", setting, `{"v":2,"changed":"` + stamp + `","key":"privacy.httpsOnly","value":true}`, dataKey, idKey},
		{"the same setting after a rotation", "settings", settingNext, `{"v":2,"changed":"` + stamp + `","key":"privacy.httpsOnly","value":true}`, dataNext, idNext},
		{"a void record left at the old id", "settings", setting, `{"v":2,"changed":"` + stamp + `","deleted":true,"void":true}`, dataNext, nil},
		{"a deleted setting", "settings", settingNext, `{"v":2,"changed":"` + stamp + `","key":"privacy.httpsOnly","deleted":true}`, dataNext, idNext},
		{"an add-on", "extensions", extID, `{"v":2,"changed":"` + stamp + `","key":"` + ext + `","kind":"firefox","id":"{d634138d-c276-4fc8-924b-40a0ea21d284}","name":"1Password – Password Manager","enabled":true,"permissions":["<all_urls>","storage","tabs"]}`, dataKey, idKey},
	} {
		aad := "saker-sync v1|" + space + "|" + r.coll + "|" + r.id
		nonce := seq(byte(0x10+16*i), 12)
		rec := RecordV2{Name: r.name, RecordCase: RecordCase{b64(r.data), space, r.coll, r.id, aad, b64(nonce), r.pt, b64(gcmSeal(r.data, nonce, []byte(aad), []byte(r.pt)))}}
		if r.idk != nil {
			rec.IDKey = b64(r.idk)
		}
		f.Records = append(f.Records, rec)
	}

	for _, c := range []struct{ coll, key string }{{"readingList", "https://webkit.org/blog/"}, {"settings", "privacy.httpsOnly"},
		{"extensions", ext}, {"profile", "profile"}, {"tabs", device}} {
		id, sum := RecordID(idNext, c.coll, c.key)
		f.RecordIDs = append(f.RecordIDs, IDCase{b64(idNext), c.coll, c.key, c.coll + "\n" + c.key, hex.EncodeToString(sum), id})
	}

	for _, c := range [][2][]string{
		{{"storage", "tabs"}, {"storage"}},
		{{"storage", "tabs"}, {"tabs", "storage"}},
		{{"storage"}, {"storage", "tabs"}},
		{{"storage", "https://example.com/*"}, {"storage", "<all_urls>"}},
		{{"<all_urls>"}, {"https://example.com/*"}},
		{{}, {}},
	} {
		f.Permissions = append(f.Permissions, PermCase{c[0], c[1], Automatic(c[0], c[1])})
	}
	return f, nil
}

// JSON renders the file as indented JSON with a final newline.
func (f *FileV2) JSON() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(f)
	return buf.Bytes()
}
