package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// exerciseProbeFileAccess owns OS-specific temporary access-control fixtures.
func exerciseProbeFileAccess(t *testing.T, root string) {
	t.Helper()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := probeFileAuthority(root, info, probePrivateDirectory); err == nil {
		t.Fatal("private root accepted foreign read access")
	}
	if _, _, _, err := probeFileAuthority(root, info, probeNoForeignWrites); err != nil {
		t.Fatal("nonprivate directory rejected safe read access", err)
	}
	if err := os.Chmod(root, 0770); err != nil {
		t.Fatal(err)
	}
	info, err = os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := probeFileAuthority(root, info, probeOwnerAndLinks); err != nil {
		t.Fatal("capture ownership rejected an owned entry", err)
	}
	if _, _, _, err := probeFileAuthority(root, info, probeNoForeignWrites); err == nil {
		t.Fatal("inventory accepted a group-writable directory")
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	// A capture restriction (plan 1.7a) makes the snaps folder read-only
	// (0500), which the private-folder check accepts only while that
	// restriction is open; restore makes it private again.
	snaps := filepath.Join(root, "snaps")
	if err := os.Mkdir(snaps, 0700); err != nil {
		t.Fatal(err)
	}
	journal := ProbeEventJournal{}
	restore, err := restrictProbeSnapshots(root, &journal, snaps, "2-refuse-capture")
	if err != nil {
		t.Fatal("capture restriction", err)
	}
	info, err = os.Lstat(snaps)
	if _, _, _, authorityErr := probeFileAuthority(snaps, info, probePrivateDirectory); err != nil || info.Mode().Perm() != probeRestrictedDirectoryMode || authorityErr != nil {
		t.Fatal("restricted snaps folder", info, err, authorityErr)
	}
	if err := os.WriteFile(filepath.Join(snaps, "frame.png"), nil, 0600); !errors.Is(err, os.ErrPermission) {
		t.Fatal("a restricted snaps folder admitted a write", err)
	}
	if err := restore(); err != nil {
		t.Fatal("capture restriction restore", err)
	}
	if info, err = os.Lstat(snaps); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("restored snaps folder", info, err)
	}
	if err := os.Chmod(snaps, probeRestrictedDirectoryMode); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(snaps)
	if _, _, _, err := probeFileAuthority(snaps, info, probePrivateDirectory); err == nil {
		t.Fatal("a read-only snaps folder was accepted with no restriction open")
	}
	if len(journal.Events) != 3 { // open, applied, restored
		t.Fatal("restriction events", len(journal.Events))
	}
}

// checkProbeStorageCapacity fails unless free is whole filesystem blocks within
// the volume holding path.
func checkProbeStorageCapacity(t *testing.T, label, path string, free uint64) {
	t.Helper()
	var disk syscall.Statfs_t
	if statErr := syscall.Statfs(path, &disk); statErr != nil || disk.Bsize <= 0 || disk.Blocks > ^uint64(0)/uint64(disk.Bsize) || free > disk.Blocks*uint64(disk.Bsize) || free%uint64(disk.Bsize) != 0 {
		t.Fatalf("%s storage facts are not available bytes within capacity: %d %v", label, free, statErr)
	}
}

// reapProbeTestProcess ends a still-owned test child and reaps it.
func reapProbeTestProcess(pid int) {
	_ = syscall.Kill(pid, syscall.SIGTERM)
	var status syscall.WaitStatus
	_, _ = syscall.Wait4(pid, &status, 0, nil)
}

// signalProbeTestSelf sends this process SIGKILL (a controlled crash) or
// SIGTERM (an interruption the controller handles).
func signalProbeTestSelf(kill bool) error {
	if kill {
		return syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	return syscall.Kill(os.Getpid(), syscall.SIGTERM)
}

// openProbeTestLog opens a fixture log without following a link or blocking
// on a FIFO.
func openProbeTestLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
