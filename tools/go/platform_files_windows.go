package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openProbeFileAt uses an actual parent HANDLE for child operations. A nil parent
// permits only readonly path opening without following the final reparse point.
// A private DACL applies to anchored creation; child alternate streams refuse.
func openProbeFileAt(parent *os.File, name string, flag int, mode os.FileMode) (*os.File, error) {
	if parent == nil {
		if flag != os.O_RDONLY {
			return nil, fmt.Errorf("unanchored file opening is readonly")
		}
		path, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		handle, err := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: name, Err: err}
		}
		return os.NewFile(uintptr(handle), name), nil
	}
	if name == "." || name == ".." || !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, `:/\`) || strings.TrimRight(name, ". ") != name {
		return nil, fmt.Errorf("anchored file requires a parent and one child name")
	}
	if flag & ^(os.O_RDONLY|os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_APPEND) != 0 {
		return nil, fmt.Errorf("unsupported anchored file flags")
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	fileAttrs := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	disposition := uint32(windows.FILE_OPEN)
	if flag&os.O_CREATE != 0 {
		if mode.Perm()&0200 == 0 {
			fileAttrs = windows.FILE_ATTRIBUTE_READONLY
		}
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return nil, err
		}
		attributes.SecurityDescriptor, err = windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")")
		if err != nil {
			return nil, err
		}
		disposition = windows.FILE_OPEN_IF
		if flag&os.O_EXCL != 0 {
			disposition = windows.FILE_CREATE
		}
	}
	access := uint32(windows.SYNCHRONIZE | windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	switch flag & (os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		access |= windows.FILE_GENERIC_WRITE
	case os.O_RDWR:
		access |= windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE
	default:
		access |= windows.FILE_GENERIC_READ
	}
	if flag&os.O_APPEND != 0 {
		access = access&^windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	}
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access, &attributes, &windows.IO_STATUS_BLOCK{}, nil, fileAttrs, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if status, ok := err.(windows.NTStatus); ok {
			err = status.Errno()
		}
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(handle), filepath.Join(parent.Name(), name))
	var facts windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &facts); err != nil || facts.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		file.Close()
		return nil, fmt.Errorf("anchored file authority unavailable or reparse point")
	}
	return file, nil
}

// removeProbeFileAt marks the exact anchored file handle for deletion on close.
func removeProbeFileAt(parent *os.File, name string, expected os.FileInfo) error {
	if parent == nil || name == "." || name == ".." || !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, `:/\`) || strings.TrimRight(name, ". ") != name {
		return fmt.Errorf("anchored removal requires a parent and one child name")
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return err
	}
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, &attributes, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(handle), filepath.Join(parent.Name(), name))
	info, err := file.Stat()
	if err != nil || expected == nil || !os.SameFile(expected, info) || !info.Mode().IsRegular() {
		file.Close()
		return fmt.Errorf("anchored removal identity differs")
	}
	readOnly := info.Mode().Perm()&0200 == 0
	if readOnly {
		if err := file.Chmod(info.Mode() | 0200); err != nil {
			file.Close()
			return err
		}
	}
	remove := byte(1)
	err = windows.NtSetInformationFile(windows.Handle(file.Fd()), &windows.IO_STATUS_BLOCK{}, &remove, 1, windows.FileDispositionInformation)
	if err != nil && readOnly {
		err = errors.Join(err, file.Chmod(info.Mode()))
	}
	return errors.Join(err, file.Close())
}
