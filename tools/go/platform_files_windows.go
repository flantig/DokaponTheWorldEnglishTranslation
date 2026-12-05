package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openProbeFileAt uses an actual parent HANDLE for child operations. A nil parent
// permits only readonly path opening without following the final reparse point.
// A private DACL applies to anchored creation; child alternate streams refuse.
func openProbeFileAt(parent *os.File, name string, flag int, mode os.FileMode) (*os.File, error) {
	if mode.IsDir() && (parent == nil || flag != os.O_CREATE|os.O_EXCL || mode != os.ModeDir|0700) {
		return nil, fmt.Errorf("directory creation requires an exclusive private child")
	}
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
	if !probeChildName(name) {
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
	options := uint32(windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if mode.IsDir() {
		// FILE_CREATE and OBJ_DONT_REPARSE bind a new directory to this exact parent.
		options = windows.FILE_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT
		access = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	}
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access, &attributes, &windows.IO_STATUS_BLOCK{}, nil, fileAttrs, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition, options, 0, 0)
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

// probeChildName admits one local basename that Windows cannot reinterpret as
// a stream, a device path or a trailing-dot alias of another name.
func probeChildName(name string) bool {
	return name != "." && name != ".." && filepath.IsLocal(name) && filepath.Base(name) == name && !strings.ContainsAny(name, `:/\`) && strings.TrimRight(name, ". ") == name
}

// openProbeChildForRemoval opens one existing regular child of the parent
// HANDLE with DELETE access. It opens a reparse point itself, never its
// target, and then refuses it, so only a plain regular file is returned.
// Removal marks it for deletion; the no-replace rename moves it.
func openProbeChildForRemoval(parent *os.File, name string) (*os.File, error) {
	if parent == nil || !probeChildName(name) {
		return nil, fmt.Errorf("anchored removal requires a parent and one child name")
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(parent.Fd()), ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, &attributes, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if status, ok := err.(windows.NTStatus); ok {
			err = status.Errno()
		}
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(handle), filepath.Join(parent.Name(), name))
	var facts windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &facts); err != nil || facts.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		file.Close()
		return nil, fmt.Errorf("anchored child is not a plain regular file: %s", name)
	}
	return file, nil
}

// removeProbeFileAt marks the exact anchored file handle for deletion on close.
func removeProbeFileAt(parent *os.File, name string, expected os.FileInfo) error {
	file, err := openProbeChildForRemoval(parent, name)
	if err != nil {
		return err
	}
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

// FILE_DELETE_CHILD is a directory mutation right not named by x/sys v0.38.0.
const probeWindowsDeleteChild = 0x40

// openProbeDirectory requests write access only for callers that sync the directory.
func openProbeDirectory(path string, forSync bool) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES)
	if forSync {
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	handle, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	info, err := file.Stat()
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		file.Close()
		return nil, fmt.Errorf("publication parent is not a directory")
	}
	return file, nil
}

// probeFileAuthority uses HANDLE identity, full link count and SID/DACL facts.
// SYSTEM/Administrators retain normal Windows administrative authority. Unknown
// ACE types refuse instead of interpreting complex conditional/object grants.
func probeFileAuthority(path string, info os.FileInfo, access probeFileAccess) (identity [2]uint64, links uint64, pin os.FileInfo, err error) {
	if info == nil || access > probePrivateDirectory {
		return identity, 0, nil, fmt.Errorf("file authority unavailable: %s", path)
	}
	if access == probePrivateFile && (!info.Mode().IsRegular() || info.Mode().Perm()&0200 == 0) {
		return identity, 0, nil, fmt.Errorf("private file must be a writable regular file: %s", path)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return identity, 0, nil, err
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return identity, 0, nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return identity, 0, nil, fmt.Errorf("file authority identity changed: %s", path)
	}
	var facts windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &facts); err != nil || facts.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return identity, 0, nil, fmt.Errorf("file authority unavailable or reparse point: %s", path)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return identity, 0, nil, err
	}
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return identity, 0, nil, err
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return identity, 0, nil, fmt.Errorf("file is not owned by current user %s (owner %v; run non-elevated with the root under the user profile): %s", user.User.Sid, owner, path)
	}
	identity = [2]uint64{uint64(facts.VolumeSerialNumber), uint64(facts.FileIndexHigh)<<32 | uint64(facts.FileIndexLow)}
	links = uint64(facts.NumberOfLinks)
	dacl, _, err := security.DACL()
	if err != nil || dacl == nil {
		return identity, 0, nil, fmt.Errorf("file requires an explicit restricting DACL: %s", path)
	}
	write := windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | probeWindowsDeleteChild | windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)
	restriction := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return identity, 0, nil, err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			// Denying a foreign SID only narrows access. Denying the owner
			// write access is the capture restriction (plan 1.7a): one exact
			// entry, on the folder of the open restriction only, like mode
			// 0500 on Linux. Anything else refuses as a lost root.
			if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !sid.Equals(user.User.Sid) || ace.Mask&write == 0 {
				continue
			}
			if restriction || !probeIsRestrictionACE(ace, user.User.Sid) || access != probePrivateDirectory || !probeCaptureRestricted(identity) {
				return identity, 0, nil, fmt.Errorf("file denies its owner write access outside one open capture restriction: %s", path)
			}
			restriction = true
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return identity, 0, nil, fmt.Errorf("unsupported file access entry: %s", path)
		}
		if access != probePrivateDirectory && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(user.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			continue
		}
		if (access == probePrivateDirectory || access == probePrivateFile) && ace.Mask != 0 || ace.Mask&write != 0 {
			return identity, 0, nil, fmt.Errorf("file grants foreign access: %s", path)
		}
	}
	return identity, links, opened, nil
}

// lockProbeFile locks the same dedicated byte for every Windows participant.
func lockProbeFile(file *os.File, acquire bool) error {
	var err error
	if acquire {
		err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	} else {
		err = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{})
	}
	if err == windows.ERROR_LOCK_VIOLATION {
		return syscall.EWOULDBLOCK
	}
	return err
}

// probeAvailableStorage queries the final name of an already-open directory.
// The common caller brackets this observation with its private identity checks.
func probeAvailableStorage(directory *os.File) (uint64, error) {
	name := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(directory.Fd()), &name[0], uint32(len(name)), 0)
	if err != nil || n == 0 || n >= uint32(len(name)) {
		return 0, fmt.Errorf("storage directory final name unavailable")
	}
	var available uint64
	if err := windows.GetDiskFreeSpaceEx(&name[0], &available, nil, nil); err != nil {
		return 0, err
	}
	return available, nil
}

// probeFileBasicInfo is FILE_BASIC_INFO; times count 100 ns from 1601.
type probeFileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
}

// readProbeHandleState reads one consistent state of path from ONE no-follow
// handle: the change time (FileBasicInfo) before and after the handle's size,
// write time, attributes and file ID (GetFileInformationByHandle), so a write
// between the reads shows as a moved change time and is refused. A zero
// change time means the volume does not keep one (not NTFS), which refuses.
func readProbeHandleState(path string) (probeObservation, uint64, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return probeObservation{}, 0, err
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return probeObservation{}, 0, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	var before, after probeFileBasicInfo
	var facts windows.ByHandleFileInformation
	size := uint32(unsafe.Sizeof(before))
	if err := windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&before)), size); err != nil {
		return probeObservation{}, 0, err
	}
	opened, statErr := file.Stat()
	factsErr := windows.GetFileInformationByHandle(handle, &facts)
	afterErr := windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&after)), size)
	if err := errors.Join(statErr, factsErr, afterErr); err != nil {
		return probeObservation{}, 0, err
	}
	written := windows.Filetime{LowDateTime: uint32(after.LastWriteTime), HighDateTime: uint32(after.LastWriteTime >> 32)}
	switch {
	case before.ChangeTime == 0:
		return probeObservation{}, 0, fmt.Errorf("volume supplies no change time (NTFS is required): %s", path)
	case before != after || !opened.ModTime().Equal(time.Unix(0, written.Nanoseconds())):
		return probeObservation{}, 0, fmt.Errorf("file changed while its state was read: %s", path)
	}
	changed := windows.Filetime{LowDateTime: uint32(after.ChangeTime), HighDateTime: uint32(after.ChangeTime >> 32)}
	return probeObservation{info: opened, changeNS: changed.Nanoseconds()}, uint64(facts.NumberOfLinks), nil
}

// observeProbeState returns the one-handle state of path, provided the
// handle names info's file. The state is the handle's, not info's: a file
// that grew since the caller's Lstat is recorded as it is now, which only
// makes a later comparison stricter. A transient read failure is retried
// with a doubling backoff that adds up to window over five tries; a lasting
// one is "change time unavailable", which callers refuse and never store.
// Residual window: a change landing after the second change-time read and
// before the next observation is seen by that next observation, not this one.
func observeProbeState(path string, info os.FileInfo, window time.Duration) (probeObservation, error) {
	last := fmt.Errorf("no observed file")
	if info == nil {
		return probeObservation{}, fmt.Errorf("change time unavailable: %s: %w", path, last)
	}
	for attempt, delay := 0, window/15; attempt < 5; attempt, delay = attempt+1, delay*2 {
		if attempt > 0 {
			time.Sleep(delay)
		}
		state, _, err := readProbeHandleState(path)
		if err == nil && !os.SameFile(info, state.info) {
			err = fmt.Errorf("path names another file")
		}
		if err == nil {
			return state, nil
		}
		last = err
	}
	return probeObservation{}, fmt.Errorf("change time unavailable: %s: %w", path, last)
}

// probeInodeFacts reads the link count and the NTFS change time (ns since the
// Unix epoch) for a refusal report, from one handle that must still be info's
// file. Windows has no numeric owner, so UID stays zero; a failure leaves
// ChangeNS -1.
func probeInodeFacts(path string, info os.FileInfo) probeInode {
	state, links, err := readProbeHandleState(path)
	if info == nil || err != nil || !os.SameFile(info, state.info) {
		return probeInode{ChangeNS: -1}
	}
	return probeInode{Links: links, ChangeNS: state.changeNS}
}
