package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openProbeFileAt anchors a child name, or opens a readonly path when parent is
// nil. NOFOLLOW/nonblocking readback cannot follow or wait on a replacement.
func openProbeFileAt(parent *os.File, name string, flag int, mode os.FileMode) (*os.File, error) {
	if parent == nil {
		if flag != os.O_RDONLY {
			return nil, fmt.Errorf("unanchored file opening is readonly")
		}
		fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	if name == "." || name == ".." || filepath.Base(name) != name {
		return nil, fmt.Errorf("anchored file requires a parent and one child name")
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

// removeProbeFileAt removes only the named entry in the still-open parent.
func removeProbeFileAt(parent *os.File, name string, expected os.FileInfo) error {
	if parent == nil || name == "." || name == ".." || filepath.Base(name) != name {
		return fmt.Errorf("anchored removal requires a parent and one child name")
	}
	file, err := openProbeFileAt(parent, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || expected == nil || !os.SameFile(expected, info) {
		return fmt.Errorf("anchored removal identity differs")
	}
	return syscall.Unlinkat(int(parent.Fd()), name)
}
