package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPlatformFiles(t *testing.T) {
	root := t.TempDir()
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	payload := []byte("owned platform file, \u96ea")
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	path := filepath.Join(root, "owned.bin")
	verified, err := writeNewFile(path, parent, bytes.NewReader(payload), int64(len(payload)), digest, 0400)
	if err != nil || verified == nil {
		t.Fatal("anchored writer", err)
	}
	if _, err := writeNewFile(path, parent, bytes.NewReader(payload), int64(len(payload)), digest, 0600); err == nil {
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
	alias := filepath.Join(root, "alias")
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
}
