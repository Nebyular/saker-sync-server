// Package datadir creates and checks the folders that hold the server's secrets.
package datadir

// Ensure creates a folder that only this account (and, on Windows, SYSTEM and
// Administrators) can use. On Windows it refuses an existing folder that
// belongs to, or gives access to, anyone else.
func Ensure(path string) error { return ensure(path) }

// Check reports, as an error, that other accounts can change a folder's
// contents (on Windows: have any access to it).
func Check(path string) error { return check(path) }
