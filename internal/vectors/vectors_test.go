package vectors

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

const file = "../../docs/sync/test-vectors.json"

// TestFileUpToDate recomputes the vectors and checks the checked-in JSON.
func TestFileUpToDate(t *testing.T) {
	f, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (run: go run ./cmd/vectors)", err)
	}
	if !bytes.Equal(f.JSON(), want) {
		t.Fatal("docs/sync/test-vectors.json is out of date; run: go run ./cmd/vectors")
	}
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T, key, nonce, aad, ct []byte) []byte {
	t.Helper()
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	pt, err := g.Open(nil, nonce, ct, aad)
	if err != nil {
		t.Fatal("decryption failed:", err)
	}
	return pt
}

// TestVectorsConsistent reads the file the way a client would: it decrypts the
// bundle and the record, re-derives the ids, and checks the rules it states.
func TestVectorsConsistent(t *testing.T) {
	var f File
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.KDF) != 3 || f.KDF[1].PassphraseNFCUTF8 == hex.EncodeToString([]byte(f.KDF[1].Passphrase)) {
		t.Fatal("the NFC case should differ from the typed text")
	}
	if f.Bundle.MasterKey != f.KDF[0].MasterKey {
		t.Fatal("the bundle uses the first case's masterKey")
	}
	pt := open(t, unhex(t, f.Bundle.MasterKey), unb64(t, f.Bundle.Nonce), []byte(f.Bundle.AAD), unb64(t, f.Bundle.Ciphertext))
	if string(pt) != f.Bundle.Plaintext {
		t.Fatal("bundle plaintext")
	}
	var bundle struct {
		V        int `json:"v"`
		Revision int `json:"revision"`
		Spaces   map[string]struct {
			DataKey string `json:"dataKey"`
			IDKey   string `json:"idKey"`
		} `json:"spaces"`
	}
	if err := json.Unmarshal(pt, &bundle); err != nil {
		t.Fatal(err)
	}
	sp := bundle.Spaces[f.Record.Space]
	if bundle.V != 1 || bundle.Revision != 1 || sp.DataKey != f.Record.DataKey {
		t.Fatal("bundle contents")
	}
	pt = open(t, unb64(t, sp.DataKey), unb64(t, f.Record.Nonce), []byte(f.Record.AAD), unb64(t, f.Record.Ciphertext))
	if string(pt) != f.Record.Plaintext || f.Record.AAD != "saker-sync v1|"+f.Record.Space+"|"+f.Record.Collection+"|"+f.Record.ID {
		t.Fatal("record")
	}
	pt = open(t, unb64(t, sp.DataKey), unb64(t, f.Tombstone.Nonce), []byte(f.Tombstone.AAD), unb64(t, f.Tombstone.Ciphertext))
	var tomb struct {
		V       int    `json:"v"`
		Changed string `json:"changed"`
		Deleted bool   `json:"deleted"`
	}
	if string(pt) != f.Tombstone.Plaintext || json.Unmarshal(pt, &tomb) != nil || tomb.V != 1 || !tomb.Deleted || tomb.Changed <= "1765595700000" ||
		f.Tombstone.AAD != f.Record.AAD {
		t.Fatal("tombstone")
	}
	for _, k := range f.KDF {
		if k.Memory < 65536 || k.Iterations < 3 || len(unb64(t, k.Salt)) != 16 {
			t.Fatalf("KDF case %s is below what clients accept", k.Name)
		}
	}
	// The AAD binds the ciphertext to its id.
	block, _ := aes.NewCipher(unb64(t, sp.DataKey))
	g, _ := cipher.NewGCM(block)
	if _, err := g.Open(nil, unb64(t, f.Record.Nonce), unb64(t, f.Record.Ciphertext), []byte("saker-sync v1|"+f.Record.Space+"|favourites|other")); err == nil {
		t.Fatal("AAD not bound")
	}
	for _, c := range f.RecordIDs {
		id, _ := RecordID(unb64(t, sp.IDKey), c.Collection, c.NaturalKey)
		if id != c.RecordID || len(id) != 26 {
			t.Fatalf("record id for %s", c.NaturalKey)
		}
	}
	for _, c := range f.URLs {
		if n, _ := NormaliseURL(c.Normalised); n != c.Normalised {
			t.Fatalf("normalising %s again changed it", c.Normalised)
		}
	}
	for _, c := range f.HLC.Compare {
		if (c.A < c.B) != (c.Result < 0) {
			t.Fatal("compare")
		}
	}
	for _, c := range f.HLC.Format {
		if len(c.Stamp) != 13+1+4+1+len(c.Device) {
			t.Fatalf("stamp %s", c.Stamp)
		}
	}
}
