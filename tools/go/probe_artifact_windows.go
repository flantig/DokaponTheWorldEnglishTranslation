package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// probeFileRenameInfo is FILE_RENAME_INFO: ReplaceIfExists shares a DWORD
// union with Flags, and FileName is the first unit of the new name.
type probeFileRenameInfo struct {
	ReplaceIfExists uint32
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

// renameProbeArtifact moves one basename within an open directory without
// replacing any destination. The source is opened relative to the parent
// HANDLE as a plain regular file (a reparse point refuses), must be expected's
// file, and that same handle is renamed through FileRenameInfo with
// ReplaceIfExists false, so an existing destination refuses. A sharing
// violation (another process holding the file without delete sharing) is
// retried five times over about 2 s and then reported with its error. Once
// the rename succeeded, a failing close of the handle is not an error.
// Directory sync belongs to the caller; there is no overwrite fallback.
func renameProbeArtifact(parent *os.File, oldBase, newBase string, expected os.FileInfo) error {
	if parent == nil || expected == nil || oldBase == newBase || !probeChildName(oldBase) || !probeChildName(newBase) {
		return fmt.Errorf("artifact rename requires distinct basenames, an open parent and the expected source")
	}
	info, err := parent.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("artifact rename parent is not a directory")
	}
	name, err := windows.UTF16FromString(newBase)
	if err != nil {
		return err
	}
	name = name[:len(name)-1]
	// A uint64 backing keeps the HANDLE field aligned. A NULL RootDirectory
	// with a simple name renames within the source's own directory.
	size := max(unsafe.Offsetof(probeFileRenameInfo{}.FileName)+uintptr(len(name))*2, unsafe.Sizeof(probeFileRenameInfo{}))
	buffer := make([]uint64, (size+7)/8)
	request := (*probeFileRenameInfo)(unsafe.Pointer(&buffer[0]))
	request.FileNameLength = uint32(len(name) * 2)
	copy(unsafe.Slice(&request.FileName[0], len(name)), name)
	for attempt, delay := 0, 125*time.Millisecond; ; attempt, delay = attempt+1, delay*2 {
		err = renameProbeHandle(parent, oldBase, expected, request, size)
		runtime.KeepAlive(buffer)
		if err == nil || attempt == 4 || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			break
		}
		time.Sleep(delay)
	}
	if err != nil {
		return &os.LinkError{Op: "rename_noreplace", Old: oldBase, New: newBase, Err: err}
	}
	return nil
}

// renameProbeHandle is one rename attempt on a freshly opened source handle.
func renameProbeHandle(parent *os.File, oldBase string, expected os.FileInfo, request *probeFileRenameInfo, size uintptr) error {
	source, err := openProbeChildForRemoval(parent, oldBase)
	if err != nil {
		return err
	}
	opened, err := source.Stat()
	if err != nil || !os.SameFile(expected, opened) {
		source.Close()
		return fmt.Errorf("artifact rename source is not the expected file")
	}
	err = windows.SetFileInformationByHandle(windows.Handle(source.Fd()), windows.FileRenameInfo, (*byte)(unsafe.Pointer(request)), uint32(size))
	closeErr := source.Close()
	if err != nil {
		return errors.Join(err, closeErr)
	}
	return nil
}
