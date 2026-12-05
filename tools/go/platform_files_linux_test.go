package main

import (
	"fmt"
	"os"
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

// probeTestFileIdentity names a file by device and inode (the path is unused).
func probeTestFileIdentity(_ string, info os.FileInfo) (string, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino), true
}

// openProbeTestLog opens a fixture log without following a link or blocking
// on a FIFO.
func openProbeTestLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
