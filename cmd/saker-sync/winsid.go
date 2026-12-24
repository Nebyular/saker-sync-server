package main

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// serviceName is the Windows service's name; its virtual account is NT SERVICE\SakerSync.
const serviceName = "SakerSync"

// serviceSID computes a service's virtual-account SID: S-1-5-80 followed by the
// SHA-1 of the upper-case service name in UTF-16LE, as five little-endian
// 32-bit numbers. Using the SID keeps the ACL independent of the system language.
func serviceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha1.Sum(b)
	parts := []string{"S-1-5-80"}
	for i := 0; i < 5; i++ {
		parts = append(parts, fmt.Sprint(binary.LittleEndian.Uint32(sum[4*i:])))
	}
	return strings.Join(parts, "-")
}

// Well-known SIDs.
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// dataFileSDDL is the same as dataDirSDDL for a file.
func dataFileSDDL(serviceSID string) string {
	return "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;" + serviceSID + ")"
}

// dataDirSDDL is the data folder's security descriptor: owned by
// Administrators, and only SYSTEM, Administrators (full control) and the
// service (modify) have access; inheritance from the parent is blocked.
func dataDirSDDL(serviceSID string) string {
	return "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + serviceSID + ")"
}

// Access rights to a folder that let their holder replace what's in it.
const (
	rightDeleteChild = 0x40
	rightDelete      = 0x10000
	rightWriteDAC    = 0x40000
	rightWriteOwner  = 0x80000
	rightGenericAll  = 0x10000000
)

const sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func trustedSID(sid, serviceSID string) bool {
	return sid == sidSystem || sid == sidAdministrators || sid == sidTrustedInstaller || sid == serviceSID
}

// swapsChildren reports whether a right to a folder above the data folder lets
// its holder put another folder in the data folder's place. A drive's root
// can't itself be deleted or renamed.
func swapsChildren(mask uint32, root bool) bool {
	bad := uint32(rightDeleteChild | rightWriteDAC | rightWriteOwner | rightGenericAll)
	if !root {
		bad |= rightDelete
	}
	return mask&bad != 0
}

// checkExistingDataDir decides whether an existing data folder can be used as
// it is: owned by SYSTEM or Administrators, and with access entries only for
// SYSTEM, Administrators and the service. Anything else may mean another user
// created the folder first to keep a way in.
func checkExistingDataDir(owner string, aceSIDs []string, serviceSID string) error {
	if owner != sidSystem && owner != sidAdministrators {
		return fmt.Errorf("it is owned by %s, not SYSTEM or Administrators", owner)
	}
	for _, s := range aceSIDs {
		if s != sidSystem && s != sidAdministrators && s != serviceSID {
			return fmt.Errorf("it gives access to %s", s)
		}
	}
	return nil
}
