package main

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func fullDirInfoRecord(name string, attrs uint32, last bool) []byte {
	u := utf16.Encode([]rune(name))
	size := (fullDirInfoName + 2*len(u) + 7) &^ 7
	b := make([]byte, size)
	if !last {
		binary.LittleEndian.PutUint32(b, uint32(size))
	}
	binary.LittleEndian.PutUint32(b[56:], attrs)
	binary.LittleEndian.PutUint32(b[60:], uint32(2*len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[fullDirInfoName+2*i:], c)
	}
	return b
}

func TestParseFullDirInfo(t *testing.T) {
	var b []byte
	b = append(b, fullDirInfoRecord(".", 0x10, false)...)
	b = append(b, fullDirInfoRecord("secret.key", 0x20, false)...)
	lastAt := len(b)
	b = append(b, fullDirInfoRecord("tlś", 0x410, true)...)
	got, err := parseFullDirInfo(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1].name != "secret.key" || got[1].attrs != 0x20 || got[2].name != "tlś" || got[2].attrs != 0x410 {
		t.Fatalf("%+v", got)
	}
	for _, bad := range [][]byte{b[:40], b[:lastAt+fullDirInfoName+3]} {
		if _, err := parseFullDirInfo(bad); err == nil {
			t.Errorf("truncated listing (%d bytes) accepted", len(bad))
		}
	}
	loop := fullDirInfoRecord("x", 0, true)
	binary.LittleEndian.PutUint32(loop, 4)
	if _, err := parseFullDirInfo(loop); err == nil {
		t.Error("bad offset accepted")
	}
}
