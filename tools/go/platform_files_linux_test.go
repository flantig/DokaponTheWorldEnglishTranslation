package main

import (
	"os"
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
