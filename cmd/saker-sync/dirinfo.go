package main

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// dirEntry is one entry of a directory listing read from a handle.
type dirEntry struct {
	name  string   // for messages: may lose what isn't valid UTF-16
	raw   []uint16 // the name as the file system has it
	attrs uint32   // FILE_ATTRIBUTE_*
}

// fullDirInfoName is the offset of FileName in FILE_FULL_DIR_INFO; FileAttributes
// is at 56 and FileNameLength (bytes) at 60.
const fullDirInfoName = 68

// parseFullDirInfo decodes the FILE_FULL_DIR_INFO records that
// GetFileInformationByHandleEx(FileFullDirectoryInfo) fills a buffer with.
func parseFullDirInfo(b []byte) ([]dirEntry, error) {
	var out []dirEntry
	le := binary.LittleEndian
	for off := 0; ; {
		if off < 0 || off+fullDirInfoName > len(b) {
			return nil, errors.New("directory listing truncated")
		}
		next := int(le.Uint32(b[off:]))
		n := int(le.Uint32(b[off+60:]))
		if n%2 != 0 || off+fullDirInfoName+n > len(b) {
			return nil, errors.New("directory listing has a bad name length")
		}
		u := make([]uint16, n/2)
		for i := range u {
			u[i] = le.Uint16(b[off+fullDirInfoName+2*i:])
		}
		out = append(out, dirEntry{name: string(utf16.Decode(u)), raw: u, attrs: le.Uint32(b[off+56:])})
		if next == 0 {
			return out, nil
		}
		if next < fullDirInfoName {
			return nil, errors.New("directory listing has a bad entry offset")
		}
		off += next
	}
}
