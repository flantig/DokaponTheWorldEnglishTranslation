package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// openProbeFileAt anchors a child name, or opens a readonly path when parent is
// nil. NOFOLLOW/nonblocking readback cannot follow or wait on a replacement.
func openProbeFileAt(parent *os.File, name string, flag int, mode os.FileMode) (*os.File, error) {
	if mode.IsDir() && (parent == nil || flag != os.O_CREATE|os.O_EXCL || mode != os.ModeDir|0700) {
		return nil, fmt.Errorf("directory creation requires an exclusive private child")
	}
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
	if mode.IsDir() {
		if err := syscall.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
			return nil, &os.PathError{Op: "mkdirat", Path: name, Err: err}
		}
		flag = syscall.O_DIRECTORY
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

// openProbeDirectory uses a search-only anchor unless the caller must sync it.
func openProbeDirectory(path string, forSync bool) (*os.File, error) {
	flags := unix.O_PATH
	if forSync {
		flags = os.O_RDONLY
	}
	return os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
}

// probeFileAuthority returns kernel identity/link facts only after ownership and
// access checks. Private directories require 0700 and inventory forbids foreign writes.
func probeFileAuthority(path string, info os.FileInfo, access probeFileAccess) (identity [2]uint64, links uint64, pin os.FileInfo, err error) {
	if info == nil || access > probeLinuxSystemFile {
		return identity, 0, nil, fmt.Errorf("file authority unavailable: %s", path)
	}
	owner := uint32(os.Getuid())
	if access == probeLinuxSystemFile {
		owner = 0
	}
	if access == probePrivateFile && (!info.Mode().IsRegular() || info.Mode().Perm() != 0600) {
		return identity, 0, nil, fmt.Errorf("private file must be a writable 0600 regular file: %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return identity, 0, nil, fmt.Errorf("file owner or private access differs: %s", path)
	}
	// Card admission and event append validate content and modes at their call sites.
	if access != probeLinkCount {
		foreignWrite := access != probeOwnerAndLinks && info.Mode().Perm()&0022 != 0
		// The one folder a refused capture holds restricted keeps its authority
		// only while that restriction is open (plan 1.7a lost-root rule).
		restricted := info.Mode().Perm() == probeRestrictedDirectoryMode && probeCaptureRestricted([2]uint64{uint64(stat.Dev), stat.Ino})
		if stat.Uid != owner || foreignWrite || access == probePrivateDirectory && info.Mode().Perm() != 0700 && !restricted {
			return identity, 0, nil, fmt.Errorf("file owner or private access differs: %s", path)
		}
	}
	return [2]uint64{uint64(stat.Dev), stat.Ino}, uint64(stat.Nlink), info, nil
}

// lockProbeFile uses a nonblocking exclusive lifecycle/capture lock. All callers
// lock a dedicated file, so the Windows byte range has the same ownership scope.
func lockProbeFile(file *os.File, acquire bool) error {
	operation := syscall.LOCK_UN
	if acquire {
		operation = syscall.LOCK_EX | syscall.LOCK_NB
	}
	return syscall.Flock(int(file.Fd()), operation)
}

// probeAvailableStorage observes the already-pinned directory, never its path.
func probeAvailableStorage(directory *os.File) (uint64, error) {
	var disk syscall.Statfs_t
	if err := syscall.Fstatfs(int(directory.Fd()), &disk); err != nil {
		return 0, err
	}
	if disk.Bsize <= 0 || disk.Bavail > ^uint64(0)/uint64(disk.Bsize) {
		return 0, fmt.Errorf("storage observation exceeds available-byte range")
	}
	return disk.Bavail * uint64(disk.Bsize), nil
}

// observeProbeState pairs an Lstat result with the ctime it already holds.
func observeProbeState(path string, info os.FileInfo, _ time.Duration) (probeObservation, error) {
	if info == nil {
		return probeObservation{}, fmt.Errorf("change time unavailable: %s", path)
	}
	facts := probeInodeFacts(path, info)
	if facts.ChangeNS < 0 {
		return probeObservation{}, fmt.Errorf("change time unavailable: %s", path)
	}
	return probeObservation{info: info, changeNS: facts.ChangeNS}, nil
}

// probeInodeFacts reads the owner, link count and inode change time (ns) from
// an Lstat result; the path is unused on Linux. The change time moves on
// every write, chmod, link or rename, so equal change times mean the inode is
// untouched.
func probeInodeFacts(_ string, info os.FileInfo) probeInode {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return probeInode{ChangeNS: -1}
	}
	return probeInode{UID: stat.Uid, Links: uint64(stat.Nlink), ChangeNS: stat.Ctim.Sec*1e9 + stat.Ctim.Nsec}
}

// probeRestrictedDirectoryMode is the snaps folder mode during a refused
// capture: the owner keeps read and search, nobody may create a file.
const probeRestrictedDirectoryMode os.FileMode = 0500

// restrictProbeDirectory and restoreProbeDirectory change a held folder's
// mode through its descriptor, never its path, for a refused capture.
func restrictProbeDirectory(directory *os.File) error {
	return syscall.Fchmod(int(directory.Fd()), uint32(probeRestrictedDirectoryMode))
}

func restoreProbeDirectory(directory *os.File) error {
	return syscall.Fchmod(int(directory.Fd()), 0700)
}
