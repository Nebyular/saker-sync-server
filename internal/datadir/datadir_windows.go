package datadir

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Well-known SIDs, and the installed service's (NT SERVICE\SakerSync; a test
// in cmd/saker-sync checks it).
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	ServiceSID        = "S-1-5-80-915203644-3112148627-2406429101-1778230483-781242433"
)

func ensure(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	// Not when the folder is there: the service may not look at the ones above it.
	if _, err := os.Lstat(path); err != nil {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
	}
	me, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + ")")
	if err != nil {
		return err
	}
	if created, err := Create(path, sd); err != nil || created {
		return err
	}
	if err := check(path); err != nil {
		return fmt.Errorf("the folder %s can't be used: %w. It would hold the server's secrets: choose another folder, or limit this one to your account, SYSTEM and Administrators", path, err)
	}
	return nil
}

func check(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	me, err := currentUser()
	if err != nil {
		return err
	}
	owner, aces, err := Access(h)
	if err != nil {
		return err
	}
	ok := func(sid string) bool {
		return sid == me || sid == sidSystem || sid == sidAdministrators || sid == ServiceSID
	}
	if !ok(owner) {
		return fmt.Errorf("it belongs to another account (%s)", owner)
	}
	for _, a := range aces {
		if a.Allow && !a.InheritOnly && !ok(a.SID) {
			return fmt.Errorf("it gives access to %s", a.SID)
		}
	}
	return nil
}

func currentUser() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Create makes a folder with the descriptor in one step. created is false if
// something already exists at path.
func Create(path string, sd *windows.SECURITY_DESCRIPTOR) (created bool, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	err = windows.CreateDirectory(p, sa)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, nil
	}
	return false, fmt.Errorf("creating %s: %w", path, err)
}

// ACE is one entry of an access list.
type ACE struct {
	SID         string
	Mask        uint32
	Allow       bool // false: denies access
	InheritOnly bool // applies to what's inside, not to the object itself
}

// Everyone is the SID of everyone.
const Everyone = "S-1-1-0"

// Access returns an open object's owner and access list. An object without an
// access list is reported as one that gives everyone full access.
func Access(h windows.Handle) (owner string, aces []ACE, err error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", nil, err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return "", nil, err
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		return o.String(), []ACE{{SID: Everyone, Mask: windows.GENERIC_ALL, Allow: true}}, nil
	}
	if err != nil {
		return "", nil, err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "", nil, err
		}
		a := ACE{Mask: uint32(ace.Mask), InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, windows.ACCESS_DENIED_ACE_TYPE:
			a.Allow = ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		default: // laid out differently; not something Saker Sync makes
			a.Allow, a.SID = true, fmt.Sprintf("an unknown entry (type %d)", ace.Header.AceType)
		}
		aces = append(aces, a)
	}
	return o.String(), aces, nil
}
