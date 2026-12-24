//go:build windows

package main

import (
	"errors"
	"fmt"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Nebyular/saker-sync-server/internal/datadir"
)

// Security descriptors for a folder moved aside by --take-over: owned by
// Administrators, SYSTEM and Administrators only, nothing inherited. The entry
// that shuts anonymous users out is a mark: checkExistingDataDir refuses a
// folder that has it, so one that is moved back isn't taken for ours.
const (
	lockedDirSDDL  = "O:BAG:SYD:P(D;OICI;FA;;;AN)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	lockedFileSDDL = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// securityAccess is what's needed to read and replace an object's owner and access list.
const securityAccess = windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER

var procAdjustTokenPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// enablePrivileges turns on privileges an elevated administrator holds but has
// off: taking ownership, and backup and restore (which let the opens below
// ignore access lists that shut administrators out).
func enablePrivileges(names ...string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	for _, n := range names {
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(n), &luid); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		r, _, e := procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		if r == 0 {
			return fmt.Errorf("%s: %w", n, e)
		}
		if errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("this account doesn't hold %s", n)
		}
	}
	return nil
}

// openNoFollow opens a folder or file by path without following a link at
// its end, for reading and changing its owner and access list.
func openNoFollow(path string, access uint32, share uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// openChild opens one name inside an open folder, relative to its handle, so
// no part of a path is looked up again, and without following a link.
func openChild(dir windows.Handle, name []uint16) (windows.Handle, error) {
	if len(name) == 0 || len(name) > 32000 || slices.Contains(name, '\\') || slices.Contains(name, '/') {
		return 0, fmt.Errorf("unexpected name %q", windows.UTF16ToString(name))
	}
	// The name's own units: a Go string would lose what isn't valid UTF-16.
	u := &windows.NTUnicodeString{Length: uint16(2 * len(name)), MaximumLength: uint16(2 * len(name)), Buffer: &name[0]}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err := windows.NtCreateFile(&h, securityAccess|windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		&oa, &iosb, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return 0, err
	}
	return h, nil
}

// handleInfo returns an open object's attributes and hard-link count.
func handleInfo(h windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(h, &info)
	return info, err
}

func isReparse(attrs uint32) bool { return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 }
func isDir(attrs uint32) bool     { return attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 }

// listDir reads an open folder's entries from its handle.
func listDir(h windows.Handle) ([]dirEntry, error) {
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	var out []dirEntry
	class := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(h, class, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		es, err := parseFullDirInfo(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*8))
		if err != nil {
			return nil, err
		}
		out = append(out, es...)
		class = windows.FileFullDirectoryInfo
	}
}

// setSecurityOnly gives an open object the descriptor's owner and access list
// (protected by the descriptor's own "P" flag) and changes nothing else.
// Unlike SetSecurityInfo, SetKernelObjectSecurity doesn't propagate
// inheritable entries to existing children, so no entry is changed before
// lockTree has opened and checked it itself.
func setSecurityOnly(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	return windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, sd)
}

// lockTree takes ownership of an open folder and everything in it and limits
// them to SYSTEM and Administrators, top down, opening each entry relative to
// its folder's handle. It never follows a link: a reparse point (symbolic link,
// junction, mount point) or a file with more than one hard link anywhere in
// the tree stops it with an error, before that entry is changed (setSecurityOnly
// doesn't propagate to children).
func lockTree(dir windows.Handle, path string, dirSD, fileSD *windows.SECURITY_DESCRIPTOR) error {
	return walkTree(dir, path, 0, func(h windows.Handle, isDir bool) error {
		if isDir {
			return setSecurityOnly(h, dirSD)
		}
		return setSecurityOnly(h, fileSD)
	})
}

// checkOwners refuses a tree, without changing it, if anything in it is a link
// or belongs to someone other than SYSTEM, Administrators and the service:
// another user may have put it there.
func checkOwners(dir windows.Handle, path, svcSID string) error {
	return walkTree(dir, path, 0, func(h windows.Handle, _ bool) error {
		owner, _, err := datadir.Access(h)
		if err == nil && owner != sidSystem && owner != sidAdministrators && owner != svcSID {
			err = fmt.Errorf("it is owned by %s, not SYSTEM, Administrators or the service", owner)
		}
		return err
	})
}

// walkTree visits an open folder and everything in it, top down, as lockTree describes.
func walkTree(dir windows.Handle, path string, depth int, visit func(h windows.Handle, isDir bool) error) error {
	if depth > 64 {
		return fmt.Errorf("%s: folders nested too deeply", path)
	}
	if err := visit(dir, true); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	entries, err := listDir(dir)
	if err != nil {
		return fmt.Errorf("listing %s: %w", path, err)
	}
	for _, e := range entries {
		if e.name == "." || e.name == ".." {
			continue
		}
		child := path + `\` + e.name
		if isReparse(e.attrs) {
			return fmt.Errorf("%s is a link (reparse point); it was not followed", child)
		}
		h, err := openChild(dir, e.raw)
		if err != nil {
			return fmt.Errorf("opening %s: %w", child, err)
		}
		err = func() error {
			defer windows.CloseHandle(h)
			info, err := handleInfo(h)
			if err != nil {
				return fmt.Errorf("%s: %w", child, err)
			}
			if isReparse(info.FileAttributes) {
				return fmt.Errorf("%s is a link (reparse point); it was not followed", child)
			}
			if isDir(info.FileAttributes) {
				return walkTree(h, child, depth+1, visit)
			}
			if info.NumberOfLinks > 1 {
				return fmt.Errorf("%s has %d hard links, so it may be another file elsewhere; it was not changed", child, info.NumberOfLinks)
			}
			if err := visit(h, false); err != nil {
				return fmt.Errorf("%s: %w", child, err)
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// fileRenameInfo is FILE_RENAME_INFO without its variable-length name; Go lays
// it out as C does (the name starts at offset 20 on 64-bit Windows).
type fileRenameInfo struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// renameHandle renames the open object itself (not whatever its path names by
// now) to newPath, a full path in the same folder, without replacing anything.
// The handle needs DELETE access.
func renameHandle(h windows.Handle, newPath string) error {
	name, err := windows.UTF16FromString(newPath) // with the terminating NUL
	if err != nil {
		return err
	}
	off := unsafe.Offsetof(fileRenameInfo{}.FileName)
	size := off + uintptr(len(name))*2
	buf := make([]uint64, (size+7)/8) // zeroed: ReplaceIfExists false, no RootDirectory
	info := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	info.FileNameLength = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(&buf[0]), off)), len(name)), name)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfo, (*byte)(unsafe.Pointer(&buf[0])), uint32(size))
}

// takeOverDataDir handles --take-over for an existing data folder that failed
// the ownership check. It first renames the folder aside, through the handle
// that was checked, and only then locks the moved folder and its contents down
// to SYSTEM and Administrators, so a failure at any step can never leave a
// planted folder at the data path looking like ours: either nothing changed
// (and install still refuses it) or the path is empty. Nothing in the folder is
// used. top is the folder, opened by openNoFollow with securityAccess, DELETE
// and FILE_LIST_DIRECTORY; takeOverDataDir closes it.
func takeOverDataDir(path string, top windows.Handle) (string, error) {
	defer windows.CloseHandle(top)
	dirSD, err := windows.SecurityDescriptorFromString(lockedDirSDDL)
	if err != nil {
		return "", err
	}
	fileSD, err := windows.SecurityDescriptorFromString(lockedFileSDDL)
	if err != nil {
		return "", err
	}
	aside := path + ".untrusted-" + time.Now().Format("20060102-150405")
	if err := renameHandle(top, aside); err != nil {
		return "", fmt.Errorf("moving %s aside to %s: %w.\nNothing was changed and nothing in the folder was used. A program "+
			"may have something in it open: close it (or restart Windows), then run install --take-over again", path, aside, err)
	}
	if err := lockTree(top, aside, dirSD, fileSD); err != nil {
		return "", fmt.Errorf("the suspect data folder was moved aside to %s, but locking it down stopped: %w.\n"+
			"Nothing in it was used, and %s no longer exists. Check the moved folder and delete it yourself "+
			"(rd removes a link, not what it points to); running install again creates a new, empty data folder", aside, err, path)
	}
	return aside, nil
}
