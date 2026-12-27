package vectors

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Nebyular/saker-sync-server/internal/proof"
)

const fileV2 = "../../docs/sync/test-vectors-v2.json"

func TestV2FileUpToDate(t *testing.T) {
	f, err := GenerateV2()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(fileV2)
	if err != nil {
		t.Fatalf("%v (run: go run ./cmd/vectors)", err)
	}
	if !bytes.Equal(f.JSON(), want) {
		t.Fatal("docs/sync/test-vectors-v2.json is out of date; run: go run ./cmd/vectors")
	}
}

// TestV2VectorsConsistent reads the file the way a server and a client would.
func TestV2VectorsConsistent(t *testing.T) {
	data, err := os.ReadFile(fileV2)
	if err != nil {
		t.Fatal(err)
	}
	var f FileV2
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}

	// The username's case doesn't change the keys; another username does (F267).
	if f.Keys[0].SigningKey != f.Keys[1].SigningKey || f.Keys[0].SigningKey == f.Keys[2].SigningKey || f.Keys[0].MasterKey == f.Keys[2].MasterKey {
		t.Error("keys don't follow the username")
	}

	for i, p := range f.Proofs {
		pub, sig := unb64(t, p.PublicKey), unb64(t, p.Signature)
		spki, ch, det := unhex(t, p.SPKI), unb64(t, p.Challenge), unb64(t, p.Detail)
		if !proof.Verify(pub, proof.Message(p.Purpose, p.Username, p.Host, spki, ch, det), sig) {
			t.Errorf("proof %d doesn't verify", i)
		}
		// A proof made for one server, purpose, name, challenge or key is no use for another (F59).
		other := append([]byte(nil), spki...)
		other[0] ^= 1
		for what, m := range map[string][]byte{
			"certificate": proof.Message(p.Purpose, p.Username, p.Host, other, ch, det),
			"host":        proof.Message(p.Purpose, p.Username, "other.example:443", spki, ch, det),
			"purpose":     proof.Message(p.Purpose+"x", p.Username, p.Host, spki, ch, det),
			"username":    proof.Message(p.Purpose, "sam", p.Host, spki, ch, det),
			"challenge":   proof.Message(p.Purpose, p.Username, p.Host, spki, ch[1:], det),
			"detail":      proof.Message(p.Purpose, p.Username, p.Host, spki, ch, append([]byte{1}, det...)),
		} {
			if proof.Verify(pub, m, sig) {
				t.Errorf("proof %d verifies with another %s", i, what)
			}
		}
	}

	for _, b := range f.Bundles {
		if got := open(t, unhex(t, b.MasterKey), unb64(t, b.Nonce), []byte(b.AAD), unb64(t, b.Ciphertext)); string(got) != b.Plaintext {
			t.Errorf("bundle %q differs", b.Name)
		}
	}
	ids := map[string]string{}
	for _, r := range f.Records {
		pt := open(t, unb64(t, r.DataKey), unb64(t, r.Nonce), []byte(r.AAD), unb64(t, r.Ciphertext))
		if string(pt) != r.Plaintext {
			t.Errorf("record %q differs", r.Name)
		}
		ids[r.Name] = r.ID
		if r.IDKey == "" {
			continue
		}
		var p struct{ Key string }
		if err := json.Unmarshal(pt, &p); err != nil {
			t.Fatal(err)
		}
		if id, _ := RecordID(unb64(t, r.IDKey), r.Collection, p.Key); id != r.ID {
			t.Errorf("record %q: id isn't its key's", r.Name)
		}
	}
	// A rotation moves a record with a natural key to another id (F118).
	if ids["a setting"] == ids["the same setting after a rotation"] || ids["a setting"] != ids["a void record left at the old id"] {
		t.Error("ids don't follow the rotation")
	}
	for _, p := range f.Permissions {
		if Automatic(p.Approved, p.Asked) != p.Automatic {
			t.Errorf("permissions %v, %v", p.Approved, p.Asked)
		}
	}
	for _, a := range []string{"http://nas.local/", "https://user@nas.local/", "nas.local", "https:///"} {
		if h, err := proof.Host(a); err == nil {
			t.Errorf("%q gave host %q", a, h)
		}
	}
}

// TestForeignSignatures checks proofs signed by other implementations: lines of
// "SIG <message hex> <public key> <signature>" in the file SAKER_SYNC_SIGNATURES names.
func TestForeignSignatures(t *testing.T) {
	path := os.Getenv("SAKER_SYNC_SIGNATURES")
	if path == "" {
		t.Skip("SAKER_SYNC_SIGNATURES isn't set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		p := strings.Fields(line)
		if len(p) != 4 || !proof.Verify(unb64(t, p[2]), unhex(t, p[1]), unb64(t, p[3])) {
			t.Errorf("refused: %.60s", line)
		}
		n++
	}
	t.Logf("%d signatures accepted", n)
}
