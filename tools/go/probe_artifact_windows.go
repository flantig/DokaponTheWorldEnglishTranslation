package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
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
// HANDLE without following a reparse point, and FileRenameInfo with
// ReplaceIfExists false refuses an existing destination. Identity checks and
// directory sync belong to its caller; there is no overwrite fallback.
func renameProbeArtifact(parent *os.File, oldBase, newBase string) error {
	if parent == nil || oldBase == newBase || !probeChildName(oldBase) || !probeChildName(newBase) {
		return fmt.Errorf("artifact rename requires distinct basenames and an open parent")
	}
	info, err := parent.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("artifact rename parent is not a directory")
	}
	source, err := openProbeChildForRemoval(parent, oldBase)
	if err != nil {
		return &os.LinkError{Op: "rename_noreplace", Old: oldBase, New: newBase, Err: err}
	}
	name, err := windows.UTF16FromString(newBase)
	if err != nil {
		return errors.Join(err, source.Close())
	}
	name = name[:len(name)-1]
	// A uint64 backing keeps the HANDLE field aligned. A NULL RootDirectory
	// with a simple name renames within the source's own directory.
	size := unsafe.Offsetof(probeFileRenameInfo{}.FileName) + uintptr(len(name))*2
	buffer := make([]uint64, (size+7)/8)
	request := (*probeFileRenameInfo)(unsafe.Pointer(&buffer[0]))
	request.FileNameLength = uint32(len(name) * 2)
	copy(unsafe.Slice(&request.FileName[0], len(name)), name)
	err = windows.SetFileInformationByHandle(windows.Handle(source.Fd()), windows.FileRenameInfo, (*byte)(unsafe.Pointer(request)), uint32(size))
	runtime.KeepAlive(buffer)
	if err != nil {
		err = &os.LinkError{Op: "rename_noreplace", Old: oldBase, New: newBase, Err: err}
	}
	return errors.Join(err, source.Close())
}
