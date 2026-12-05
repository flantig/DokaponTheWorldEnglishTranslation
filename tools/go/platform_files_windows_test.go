package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// exerciseProbeFileAccess changes ACLs only inside this test's temporary tree.
// The fixtures use the current ordinary user's own objects, never administrator
// privileges, another principal's files, a volume handle or a native game profile.
func exerciseProbeFileAccess(t *testing.T, root string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	t.Logf("PLATFORM_CAPABILITY ordinary_user=%t", !windows.GetCurrentProcessToken().IsElevated())
	base := "O:" + sid + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")"
	security, err := windows.SecurityDescriptorFromString(base)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := security.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal("own temporary root private DACL", err)
	}
	rootFile, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	rootInfo, err := rootFile.Stat()
	rootFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, _, pinned, err := probeFileAuthority(root, rootInfo, probePrivateDirectory)
	if err != nil || pinned == nil {
		t.Fatal("private root authority", err)
	}
	// Lifecycle also accepts preexisting private receipt directories. Its own
	// directory creator gives the directory a private, non-inheritable DACL.
	receiptRoot, err := openProbeDirectory(root, false)
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := openProbeFileAt(receiptRoot, "receipts", os.O_CREATE|os.O_EXCL, os.ModeDir|0700)
	receiptRoot.Close()
	if err != nil {
		t.Fatal(err)
	}
	receiptDir := receipts.Name()
	receiptPin, err := receipts.Stat()
	receipts.Close()
	if err != nil {
		t.Fatal(err)
	}
	budget := ProbeArtifactBudget{MaxFiles: 10, MaxBytes: 1024, Roots: map[string]os.FileInfo{receiptDir: receiptPin}}
	receiptData := []byte("receipt")
	for _, name := range []string{"budgeted", "ordinary"} {
		var accounting *ProbeArtifactBudget
		if name == "budgeted" {
			accounting = &budget
		}
		path := filepath.Join(receiptDir, name+".json")
		err := writeProbeArtifact(accounting, probeArtifactNormal, path, bytes.NewReader(receiptData), int64(len(receiptData)), fmt.Sprintf("%x", sha256.Sum256(receiptData)), 0600)
		if err != nil && (accounting == nil || err.Error() != "owned artifact parent durability unknown") {
			t.Fatalf("%s receipt creation: %v", name, err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, links, _, err := probeFileAuthority(path, info, probePrivateFile); err != nil || links != 1 {
			t.Fatal("private receipt authority", name, links, err)
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatal("receipt DACL depends on inheritance", name, err)
		}
	}
	child := filepath.Join(root, "acl-fixture")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	childInfo, err := os.Lstat(child)
	if err != nil {
		t.Fatal(err)
	}
	_, _, childInfo, err = probeFileAuthority(child, childInfo, probeNoForeignWrites)
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{"0x40", "FR"} {
		changed, err := windows.SecurityDescriptorFromString(base + "(A;;" + grant + ";;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		changedACL, _, err := changed.DACL()
		if err != nil {
			t.Fatal(err)
		}
		path, info, access := child, childInfo, probeNoForeignWrites
		if grant == "FR" {
			path, info, access = root, pinned, probePrivateDirectory
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, changedACL, nil); err != nil {
			t.Fatal(err)
		}
		_, _, _, authorityErr := probeFileAuthority(path, info, access)
		if authorityErr == nil {
			t.Fatal("foreign access grant admitted", grant)
		}
		if grant == "FR" {
			budget := ProbeArtifactBudget{MaxFiles: 10, MaxBytes: 1024, Roots: map[string]os.FileInfo{root: pinned}}
			if err := accountProbeArtifacts(&budget, probeArtifactReserve, nil); err == nil {
				t.Fatal("accounting accepted foreign-readable private root")
			}
			if _, _, _, err := probeFileAuthority(root, pinned, probeNoForeignWrites); err != nil {
				t.Fatal("read-only grant incorrectly classified as mutation", err)
			}
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	// A private parent does not authorize deletion of a child with a foreign write grant.
	snapshot := filepath.Join(child, "snapshot.png")
	if err := os.WriteFile(snapshot, []byte("owned snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshotInfo, err := os.Lstat(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, links, _, err := probeFileAuthority(snapshot, snapshotInfo, probeOwnerAndLinks); err != nil || links != 1 {
		t.Fatal("single-link snapshot admission", links, err)
	}
	foreignWrite, err := windows.SecurityDescriptorFromString(base + "(A;;FW;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	foreignACL, _, err := foreignWrite.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(snapshot, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, foreignACL, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := probeFileAuthority(snapshot, snapshotInfo, probeOwnerAndLinks); err == nil {
		t.Fatal("capture cleanup accepted foreign write access to its snapshot")
	}
	if err := os.Remove(snapshot); err != nil {
		t.Fatal(err)
	}
	// A reader must work without DELETE on either the file or its parent.
	filePath := filepath.Join(child, "read-only.bin")
	data := []byte("reader access")
	if _, err := writeNewFile(filePath, nil, bytes.NewReader(data), int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data)), 0600); err != nil {
		t.Fatal(err)
	}
	readOnly, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	readOnlyACL, _, err := readOnly.DACL()
	if err != nil {
		t.Fatal(err)
	}
	parentAccess, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	parentACL, _, err := parentAccess.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(filePath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, readOnlyACL, nil); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(child, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, parentACL, nil); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(child)
	if err != nil {
		t.Fatal(err)
	}
	reader, readErr := openProbeFileAt(parent, filepath.Base(filePath), os.O_RDONLY, 0)
	if reader != nil {
		reader.Close()
	}
	parent.Close()
	if err := windows.SetNamedSecurityInfo(filePath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(child, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if readErr != nil {
		t.Fatal("readonly handle requested unnecessary rights", readErr)
	}
	// The returned pin must retain the observed object after its path is replaced.
	if err := os.Rename(child, child+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := probeFileAuthority(child, childInfo, probeNoForeignWrites); err == nil {
		t.Fatal("replaced directory matched the observed pin")
	}
}

// checkProbeStorageCapacity fails unless free fits within the volume holding
// path (Windows reports bytes, not filesystem blocks).
func checkProbeStorageCapacity(t *testing.T, label, path string, free uint64) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	var total uint64
	if err == nil {
		err = windows.GetDiskFreeSpaceEx(name, nil, &total, nil)
	}
	if err != nil || free > total {
		t.Fatalf("%s storage facts are not available bytes within capacity: %d %v", label, free, err)
	}
}

// reapProbeTestProcess ends a still-owned test child and waits for it.
func reapProbeTestProcess(pid int) {
	if process, err := os.FindProcess(pid); err == nil {
		_ = process.Kill()
		_, _ = process.Wait()
	}
}

// signalProbeTestSelf ends this process for a controlled crash. Windows has no
// SIGTERM to deliver to oneself, so an interruption is reported unsupported.
func signalProbeTestSelf(kill bool) error {
	if !kill {
		return errors.New("self interruption is not supported on Windows")
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		return err
	}
	return self.Kill()
}

// probeTestFileIdentity names a file by volume serial and file index, read
// through a handle that does not follow a final reparse point.
func probeTestFileIdentity(path string, _ os.FileInfo) (string, bool) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(handle)
	var facts windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &facts) != nil {
		return "", false
	}
	return fmt.Sprintf("%d:%d", facts.VolumeSerialNumber, uint64(facts.FileIndexHigh)<<32|uint64(facts.FileIndexLow)), true
}

// openProbeTestLog opens a fixture log, refusing a link in its final name.
func openProbeTestLog(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path)
}
