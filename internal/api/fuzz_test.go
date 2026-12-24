package api

import (
	"encoding/base64"
	"testing"
)

// Fuzz tests for every request decoder: none may panic, and whatever they
// accept must meet the validation rules.

func seeds(f *testing.F, s ...string) {
	for _, x := range s {
		f.Add([]byte(x))
	}
	f.Add([]byte(""))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Add([]byte(`{"a":`))
	f.Add([]byte("[1,2]"))
}

var (
	k32 = base64.StdEncoding.EncodeToString(make([]byte, 32))
	s16 = base64.StdEncoding.EncodeToString(make([]byte, 16))
	n12 = base64.StdEncoding.EncodeToString(make([]byte, 12))
	c32 = base64.StdEncoding.EncodeToString(make([]byte, 32))
)

func FuzzDecodeCreateAccount(f *testing.F) {
	seeds(f, `{"username":"alice","invite":"ABCD-EFGH-JKMN-PQRS","authKey":"`+k32+`","kdf":{"salt":"`+s16+`","memory":65536,"iterations":3},"bundle":{"nonce":"`+n12+`","ciphertext":"`+c32+`"},"deviceName":"Mac","platform":"macos"}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := decodeCreateAccount(data, 1024)
		if err != nil {
			return
		}
		if !usernameRE.MatchString(r.Username) || len(r.AuthKey) != 32 || len(r.KDF.Salt) != 16 || len(r.Bundle.Nonce) != 12 ||
			len(r.Bundle.Ciphertext) < 16 || len(r.Bundle.Ciphertext) > 1024 || r.KDF.Memory < kdfMemoryMin || r.KDF.Iterations > kdfIterationsMax ||
			!platformRE.MatchString(r.Platform) || len(r.Invite) > 64 {
			t.Fatalf("accepted invalid request: %+v", r)
		}
	})
}

func FuzzDecodePrelogin(f *testing.F) {
	seeds(f, `{"username":"alice"}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		u, err := decodePrelogin(data)
		if err == nil && !usernameRE.MatchString(u) {
			t.Fatalf("accepted %q", u)
		}
	})
}

func FuzzDecodeSession(f *testing.F) {
	seeds(f, `{"username":"alice","authKey":"`+k32+`","deviceName":"Alex's MacBook Pro","platform":"macos"}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := decodeSession(data)
		if err == nil && (!usernameRE.MatchString(r.Username) || len(r.AuthKey) != 32 || r.DeviceName == "" || len([]rune(r.DeviceName)) > 64) {
			t.Fatalf("accepted %+v", r)
		}
	})
}

func FuzzDecodePassphrase(f *testing.F) {
	seeds(f, `{"authKey":"`+k32+`","newAuthKey":"`+k32+`","kdf":{"salt":"`+s16+`","memory":65536,"iterations":3},"bundle":{"nonce":"`+n12+`","ciphertext":"`+c32+`","revision":2}}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := decodePassphrase(data, 1024)
		if err == nil && (len(r.AuthKey) != 32 || len(r.NewAuthKey) != 32 || len(r.Bundle.Nonce) != 12 || r.Bundle.Revision < 0) {
			t.Fatalf("accepted %+v", r)
		}
	})
}

func FuzzDecodeAuthKey(f *testing.F) {
	seeds(f, `{"authKey":"`+k32+`"}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := decodeAuthKey(data)
		if err == nil && len(k) != 32 {
			t.Fatalf("accepted %d bytes", len(k))
		}
	})
}

func FuzzDecodeBundle(f *testing.F) {
	seeds(f, `{"nonce":"`+n12+`","ciphertext":"`+c32+`","revision":2}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := decodeBundle(data, 1024)
		if err == nil && (len(b.Nonce) != 12 || len(b.Ciphertext) < 16 || len(b.Ciphertext) > 1024 || b.Revision < 1) {
			t.Fatalf("accepted %+v", b)
		}
	})
}

func FuzzDecodeRecords(f *testing.F) {
	seeds(f, `{"records":[{"space":"s1","collection":"favourites","id":"abc-1","nonce":"`+n12+`","ciphertext":"`+c32+`","deleted":false},{"space":"s1","collection":"history","id":"x","nonce":"`+n12+`","ciphertext":"`+c32+`","deleted":true,"ifCursor":7}],"bundleRevision":2}`)
	f.Fuzz(func(t *testing.T, data []byte) {
		recs, rev, err := decodeRecords(data, 50, 1024)
		if err != nil {
			return
		}
		if len(recs) == 0 || len(recs) > 50 || rev < 0 {
			t.Fatalf("accepted %d records", len(recs))
		}
		for _, r := range recs {
			if !idRE.MatchString(r.Space) || !collectionRE.MatchString(r.Collection) || !idRE.MatchString(r.ID) {
				t.Fatalf("accepted names %+v", r)
			}
			if len(r.Nonce) != 12 || len(r.Ciphertext) < 16 || len(r.Ciphertext) > 1024 || r.IfCursor < 0 {
				t.Fatalf("accepted sizes %+v", r)
			}
		}
	})
}
