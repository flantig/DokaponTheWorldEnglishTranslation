package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// This boundary test can compile independently of Linux process/device fixtures,
// so the same actual file operations can be qualified by the Windows bundle.
func TestPlatformFiles(t *testing.T) {
	root := t.TempDir()
	exerciseProbeFileAccess(t, root)
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	created, err := openProbeFileAt(parent, "checkpoint-frames", os.O_CREATE|os.O_EXCL, os.ModeDir|0700)
	if err != nil {
		t.Fatal("private child directory", err)
	}
	childInfo, err := created.Stat()
	closeErr := created.Close()
	if err != nil || closeErr != nil || !childInfo.IsDir() {
		t.Fatal("private directory handle", err, closeErr)
	}
	if _, _, _, err := probeFileAuthority(filepath.Join(root, "checkpoint-frames"), childInfo, probePrivateDirectory); err != nil {
		t.Fatal("created checkpoint directory is not private", err)
	}
	if again, err := openProbeFileAt(parent, "checkpoint-frames", os.O_CREATE|os.O_EXCL, os.ModeDir|0700); !os.IsExist(err) {
		if again != nil {
			again.Close()
		}
		t.Fatal("exclusive checkpoint directory creation", err)
	}
	payload := []byte("owned platform file, \u96ea")
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	path := filepath.Join(root, "owned.bin")
	verified, err := writeNewFile(path, parent, bytes.NewReader(payload), int64(len(payload)), digest, 0400)
	if err != nil || verified == nil {
		t.Fatal("anchored writer", err)
	}
	identity, links, _, err := probeFileAuthority(path, verified, probeNoForeignWrites)
	if err != nil || links != 1 || identity == [2]uint64{} {
		t.Fatal("kernel authority", identity, links, err)
	}
	if _, _, _, err := probeFileAuthority(path, verified, probePrivateFile); err == nil {
		t.Fatal("read-only file accepted for private append")
	}
	if _, err := writeNewFile(path, parent, bytes.NewReader(payload), int64(len(payload)), digest, 0400); err == nil {
		t.Fatal("exclusive writer replaced existing file")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatal("existing output changed", err)
	}
	current, err := os.Lstat(path)
	if err != nil || verified.Mode().Perm()&0200 != 0 || current.Mode().Perm()&0200 != 0 || verified.ModTime() != current.ModTime() {
		t.Fatal("read-only output mode or final write time differs", err)
	}
	foreignPath := filepath.Join(root, "foreign.bin")
	if _, err := writeNewFile(foreignPath, nil, bytes.NewReader(payload), int64(len(payload)), digest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeProbeFileAt(parent, filepath.Base(foreignPath), verified); err == nil {
		t.Fatal("cleanup accepted a different object's delete handle")
	}
	if data, err := os.ReadFile(foreignPath); err != nil || !bytes.Equal(data, payload) {
		t.Fatal("mismatched cleanup removed foreign output", err)
	}
	for _, fault := range []string{"short", "digest"} {
		badSize, badDigest := int64(len(payload)), digest
		if fault == "short" {
			badSize++
		} else {
			badDigest = fmt.Sprintf("%064x", 0)
		}
		failed := filepath.Join(root, fault+".bin")
		info, err := writeNewFile(failed, parent, bytes.NewReader(payload), badSize, badDigest, 0400)
		if err == nil || info != nil {
			t.Fatal("failed writer acknowledged output", fault, err)
		}
		if _, err := os.Lstat(failed); !os.IsNotExist(err) {
			t.Fatal("owned failed output survived", fault, err)
		}
	}
	for _, name := range []string{"", ".", "..", "../escape.bin", "a/b"} {
		file, err := openProbeFileAt(parent, name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			file.Close()
			t.Fatal("unsafe anchored name accepted", name)
		}
	}
	alias := filepath.Join(root, "hardlink.bin")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	linked, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, access := range []probeFileAccess{probeNoForeignWrites, probeLinkCount} {
		if _, links, _, err := probeFileAuthority(path, linked, access); err != nil || links != 2 {
			t.Fatal("hardlink count hidden", access, links, err)
		}
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, alias); err == nil {
		file, err := openProbeFileAt(parent, filepath.Base(alias), os.O_RDONLY, 0)
		if err == nil {
			file.Close()
			t.Fatal("anchored read followed symlink")
		}
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("symlink fixture unavailable on this host:", err)
	}
	first, err := openProbeFileAt(parent, "scope.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	info, err := first.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, links, _, err := probeFileAuthority(first.Name(), info, probePrivateFile); err != nil || links != 1 {
		t.Fatal("exclusive writable file rejected", links, err)
	}
	second, err := openProbeFileAt(parent, "scope.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := lockProbeFile(first, true); err != nil {
		t.Fatal(err)
	}
	if err := lockProbeFile(second, true); err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
		t.Fatal("second lock did not refuse", err)
	}
	if err := lockProbeFile(first, false); err != nil {
		t.Fatal(err)
	}
	if err := lockProbeFile(second, true); err != nil {
		t.Fatal("lock not released", err)
	}
	if err := lockProbeFile(second, false); err != nil {
		t.Fatal(err)
	}
	if free, err := probeAvailableStorage(parent); err != nil || free == 0 {
		t.Fatal("descriptor space observation", free, err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rootPin, err := probeFileAuthority(root, rootInfo, probePrivateDirectory)
	if err != nil || rootPin == nil {
		t.Fatal("private root admission", err)
	}
	durableParent, syncErr := openProbeDirectory(root, true)
	if syncErr == nil {
		opened, err := durableParent.Stat()
		if err != nil || !os.SameFile(rootPin, opened) {
			durableParent.Close()
			t.Fatal("write-capable directory handle changed identity", err)
		}
		syncErr = durableParent.Sync()
		if err := durableParent.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if syncErr == nil {
		t.Log("PLATFORM_CAPABILITY parent_directory_sync=supported")
	} else {
		t.Logf("PLATFORM_CAPABILITY parent_directory_sync=unsupported error=%v", syncErr)
		if runtime.GOOS != "windows" {
			t.Fatal("Linux directory durability regressed", syncErr)
		}
	}
	budget := ProbeArtifactBudget{MaxFiles: 64, MaxBytes: 4 << 20, FinalizerFiles: 1, FinalizerBytes: 1024, Roots: map[string]os.FileInfo{root: rootPin}}
	budgetPath := filepath.Join(root, "budgeted.bin")
	writeErr := writeProbeArtifact(&budget, probeArtifactNormal, budgetPath, bytes.NewReader(payload), int64(len(payload)), digest, 0600)
	claimID := "artifact:" + budgetPath
	if syncErr == nil {
		if writeErr != nil || budget.active[claimID] || budget.observed[budgetPath].info == nil {
			t.Fatal("reserve/writer/durable commit failed", writeErr)
		}
		t.Log("PLATFORM_CAPABILITY budgeted_publication=committed")
	} else {
		if writeErr == nil || !budget.active[claimID] || budget.observed[budgetPath].info != nil {
			t.Fatal("unsupported durability did not hold reservation", writeErr)
		}
		t.Logf("PLATFORM_CAPABILITY budgeted_publication=held error=%v", writeErr)
	}
	failedPath := filepath.Join(root, "budget-digest.bin")
	if err := writeProbeArtifact(&budget, probeArtifactNormal, failedPath, bytes.NewReader(payload), int64(len(payload)), fmt.Sprintf("%064x", 0), 0600); err == nil || !budget.active["artifact:"+failedPath] {
		t.Fatal("failed budgeted writer released its reservation", err)
	}
	if _, err := os.Lstat(failedPath); !os.IsNotExist(err) {
		t.Fatal("failed budgeted writer left its owned failed file", err)
	}
	// The incremental audit relies on the change time moving on every change
	// that can keep size and modification time: a same-size rewrite with the
	// old time restored, an append and Sync through a handle held open across
	// both observations (a native writer), a mode change, and a new folder entry.
	statePath := filepath.Join(root, "change-time.bin")
	if err := os.WriteFile(statePath, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	held, err := os.OpenFile(statePath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	observe := func(path string) probeObservation {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		state, err := observeProbeState(path, info, probeObserveHot)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	for _, change := range []struct {
		name, path string
		apply      func() error
	}{
		{"same-size rewrite with restored mtime", statePath, func() error {
			info, err := os.Lstat(statePath)
			if err != nil {
				return err
			}
			if err := os.WriteFile(statePath, []byte("after!"), 0600); err != nil {
				return err
			}
			return os.Chtimes(statePath, info.ModTime(), info.ModTime())
		}},
		{"held-handle append and Sync", statePath, func() error {
			if _, err := held.Write([]byte("+")); err != nil {
				return err
			}
			return held.Sync()
		}},
		{"mode change", statePath, func() error { return os.Chmod(statePath, 0400) }},
		{"new folder entry", root, func() error { return os.WriteFile(filepath.Join(root, "change-time-entry.bin"), nil, 0600) }},
	} {
		before := observe(change.path)
		if !probeSameState(before, observe(change.path)) {
			t.Fatalf("%s: unchanged state differs", change.name)
		}
		time.Sleep(20 * time.Millisecond)
		if err := change.apply(); err != nil {
			t.Fatal(change.name, err)
		}
		if after := observe(change.path); probeSameState(before, after) || after.changeNS == before.changeNS {
			t.Fatalf("%s: change time did not move", change.name)
		}
		t.Logf("PLATFORM_CAPABILITY change_time_moves=%q", change.name)
	}
	// The read-only input rule (Perm()&0222 == 0) holds for a file whose write
	// bits are cleared on Linux or whose read-only attribute is set on Windows,
	// and refuses a writable one.
	if err := os.Chmod(statePath, 0600); err != nil {
		t.Fatal("restore writable fixture", err)
	}
	if info, err := os.Lstat(statePath); err != nil || info.Mode().Perm()&0222 == 0 {
		t.Fatal("writable input passes the read-only input rule", err)
	}
	if err := os.Chmod(statePath, 0444); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(statePath); err != nil || info.Mode().Perm()&0222 != 0 {
		t.Fatal("read-only input fails the read-only input rule", err)
	}
	if err := os.Chmod(statePath, 0600); err != nil {
		t.Fatal("restore writable fixture", err)
	}
}
