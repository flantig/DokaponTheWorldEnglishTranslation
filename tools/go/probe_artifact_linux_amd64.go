//go:build linux && amd64

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

// renameProbeArtifact moves one basename within an open directory without
// replacing any destination. The source must still be expected's inode when
// opened through the parent; the rename itself is by name, so a swap between
// that check and renameat2 is the caller's to detect, which its identity
// readback of the archive does. Directory sync belongs to the caller.
// Unsupported kernels/filesystems refuse; there is no overwrite fallback.
func renameProbeArtifact(parent *os.File, oldBase, newBase string, expected os.FileInfo) error {
	if parent == nil || expected == nil || oldBase == "" || newBase == "" || oldBase == newBase || oldBase == "." || oldBase == ".." || newBase == "." || newBase == ".." || filepath.Base(oldBase) != oldBase || filepath.Base(newBase) != newBase {
		return fmt.Errorf("artifact rename requires distinct basenames, an open parent and the expected source")
	}
	info, err := parent.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("artifact rename parent is not a directory")
	}
	source, err := openProbeFileAt(parent, oldBase, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	opened, err := source.Stat()
	source.Close()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(expected, opened) {
		return fmt.Errorf("artifact rename source is not the expected file")
	}
	oldName, err := syscall.BytePtrFromString(oldBase)
	if err != nil {
		return err
	}
	newName, err := syscall.BytePtrFromString(newBase)
	if err != nil {
		return err
	}
	// Linux asm/unistd_64.h and linux/fs.h define this ABI and no-replace flag.
	const renameat2, renameNoReplace = 316, 1
	_, _, errno := syscall.Syscall6(renameat2, parent.Fd(), uintptr(unsafe.Pointer(oldName)), parent.Fd(), uintptr(unsafe.Pointer(newName)), renameNoReplace, 0)
	runtime.KeepAlive(parent)
	if errno != 0 {
		return &os.LinkError{Op: "rename_noreplace", Old: oldBase, New: newBase, Err: errno}
	}
	return nil
}
