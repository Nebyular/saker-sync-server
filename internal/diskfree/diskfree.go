// Package diskfree reports the free space of the file system holding a path.
package diskfree

// Space returns the bytes available to this process and the file system's size.
func Space(path string) (avail, total uint64, err error) { return space(path) }
