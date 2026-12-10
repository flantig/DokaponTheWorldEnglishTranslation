package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// The capture restriction (plan 1.7a): restrict adds exactly one
	// deny-write ACE for the owner and restore removes exactly it; the folder
	// authority accepts that ACE only while the restriction for that folder
	// is open, and any other access-list change still refuses.
	authority := func(path string) ([2]uint64, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return [2]uint64{}, err
		}
		identity, _, _, err := probeFileAuthority(path, info, probePrivateDirectory)
		return identity, err
	}
	// apply changes a test folder's access list by path, as another tool would.
	apply := func(path string, entry windows.EXPLICIT_ACCESS) {
		t.Helper()
		security, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := security.DACL()
		if err != nil {
			t.Fatal(err)
		}
		edited, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, dacl)
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, edited, nil); err != nil {
			t.Fatal(err)
		}
	}
	open := func(identity [2]uint64) {
		probeCaptureRestriction.Lock()
		probeCaptureRestriction.open, probeCaptureRestriction.identity = true, identity
		probeCaptureRestriction.Unlock()
	}
	t.Cleanup(func() {
		probeCaptureRestriction.Lock()
		probeCaptureRestriction.open = false
		probeCaptureRestriction.Unlock()
	})
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}

	snaps := filepath.Join(root, "snaps")
	if err := os.Mkdir(snaps, 0700); err != nil {
		t.Fatal(err)
	}
	identity, err := authority(snaps)
	if err != nil {
		t.Fatal("private snaps folder", err)
	}
	directory, err := openProbeDirectory(snaps, true)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := restoreProbeDirectory(directory); err == nil {
		t.Fatal("restored a folder without the restriction")
	}
	if err := restrictProbeDirectory(directory); err != nil {
		t.Fatal("restrict", err)
	}
	if err := restrictProbeDirectory(directory); err == nil {
		t.Fatal("restricted twice")
	}
	if _, err := authority(snaps); err == nil || !strings.Contains(err.Error(), "outside one open capture restriction") {
		t.Fatal("restriction accepted with none open", err)
	}
	open(identity)
	if _, err := authority(snaps); err != nil {
		t.Fatal("open restriction refused", err)
	}
	if err := os.WriteFile(filepath.Join(snaps, "capture.png"), []byte("x"), 0600); err == nil {
		t.Fatal("restricted folder accepted a new file")
	}
	// A second, foreign entry still refuses while the restriction is open.
	foreign := windows.EXPLICIT_ACCESS{AccessPermissions: windows.FILE_WRITE_DATA, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(everyone)}}
	apply(snaps, foreign)
	if _, err := authority(snaps); err == nil || !strings.Contains(err.Error(), "grants foreign access") {
		t.Fatal("second foreign entry accepted", err)
	}
	foreign.AccessMode = windows.REVOKE_ACCESS
	apply(snaps, foreign)
	if _, err := authority(snaps); err != nil {
		t.Fatal("foreign entry removal", err)
	}
	if err := restoreProbeDirectory(directory); err != nil {
		t.Fatal("restore", err)
	}
	probeCaptureRestriction.Lock()
	probeCaptureRestriction.open = false
	probeCaptureRestriction.Unlock()
	if _, err := authority(snaps); err != nil {
		t.Fatal("restored folder", err)
	}
	if err := os.WriteFile(filepath.Join(snaps, "capture.png"), []byte("x"), 0600); err != nil {
		t.Fatal("restored folder refused a new file", err)
	}
	if err := restoreProbeDirectory(directory); err == nil {
		t.Fatal("restored twice")
	}

	// Another owner deny entry merges into the restriction and changes it:
	// the authority refuses even while open, and restore finds no exact
	// entry to remove.
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := authority(other)
	if err != nil {
		t.Fatal(err)
	}
	held, err := openProbeDirectory(other, true)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := restrictProbeDirectory(held); err != nil {
		t.Fatal("restrict other", err)
	}
	open(otherIdentity)
	apply(other, windows.EXPLICIT_ACCESS{AccessPermissions: windows.FILE_READ_EA, AccessMode: windows.DENY_ACCESS, Inheritance: windows.NO_INHERITANCE, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid)}})
	if _, err := authority(other); err == nil {
		t.Fatal("changed owner deny entry accepted")
	}
	if err := restoreProbeDirectory(held); err == nil {
		t.Fatal("restored a changed restriction entry")
	}
	// The shared lifecycle path journals and opens the restriction itself.
	journaled := filepath.Join(root, "journaled")
	if err := os.Mkdir(journaled, 0700); err != nil {
		t.Fatal(err)
	}
	journal := ProbeEventJournal{}
	restore, err := restrictProbeSnapshots(root, &journal, journaled, "2-refuse-capture")
	if err != nil {
		t.Fatal("capture restriction", err)
	}
	if _, err := authority(journaled); err != nil {
		t.Fatal("open journaled restriction refused", err)
	}
	if err := os.WriteFile(filepath.Join(journaled, "frame.png"), nil, 0600); err == nil {
		t.Fatal("a restricted snaps folder admitted a write")
	}
	states := func(folder string) []string {
		raw, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
		found := []string{}
		for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
			var event struct{ Event, State, Folder string }
			if json.Unmarshal(line, &event) == nil && event.Event == "go-capture-restriction" && event.Folder == folder {
				found = append(found, event.State)
			}
		}
		return found
	}
	if err := restore(); err != nil || !slices.Equal(states(journaled), []string{"open", "applied", "restored"}) {
		t.Fatal("capture restriction restore", err, states(journaled))
	}
	if _, err := authority(journaled); err != nil {
		t.Fatal("restored journaled folder", err)
	}
	// An owner-rights entry that denies changing the access list passes the
	// authority check (it only narrows) but makes the restriction impossible:
	// the journal records open and apply-failed, never restored.
	unappliable := filepath.Join(root, "unappliable")
	if err := os.Mkdir(unappliable, 0700); err != nil {
		t.Fatal(err)
	}
	locked, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(D;OICI;WD;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	lockedDACL, _, err := locked.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(unappliable, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, lockedDACL, nil); err != nil {
		t.Fatal("owner-rights deny entry", err)
	}
	unappliableID, err := authority(unappliable)
	if err != nil {
		t.Fatal("owner-rights deny entry refused", err)
	}
	if restore, err := restrictProbeSnapshots(root, &journal, unappliable, "3-refuse-capture"); err == nil || restore != nil || !slices.Equal(states(unappliable), []string{"open", "apply-failed"}) {
		t.Fatal("unappliable restriction", err, states(unappliable))
	}
	if probeCaptureRestricted(unappliableID) {
		t.Fatal("a failed restriction left one open")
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

// TestProbeInputShortPath builds an 8.3 short form of a pinned fixture and
// checks both halves of the W-0 short %TEMP% fix: the pinned-input check
// still refuses the short form (fail-closed), and filepath.EvalSymlinks
// expands it to the long form that TestMain relies on. It skips when the
// volume keeps no 8.3 names.
func TestProbeInputShortPath(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "long-directory-name")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(directory, "pinned.bin")
	data := []byte("pinned bytes")
	if err := os.WriteFile(long, data, 0400); err != nil {
		t.Fatal(err)
	}
	wide, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(wide, &buffer[0], uint32(len(buffer)))
	if err != nil || n == 0 || n >= uint32(len(buffer)) {
		t.Fatal("short path name", n, err)
	}
	short := filepath.Join(windows.UTF16ToString(buffer[:n]), "pinned.bin")
	if short == long {
		t.Skip("this volume keeps no 8.3 short names")
	}

	pin := RegistryInput{Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	pin.Path = long
	if got := checkProbeLifecycleInput("iso", pin, nil); got != probeInputAccepted {
		t.Fatalf("long form %q refused: %v", long, got)
	}
	pin.Path = short
	if got := checkProbeLifecycleInput("iso", pin, nil); got != probeInputIdentity {
		t.Fatalf("short form %q not refused as identity: %v", short, got)
	}
	if expanded, err := filepath.EvalSymlinks(short); err != nil || expanded != long {
		t.Fatalf("EvalSymlinks(%q) = %q, %v; want %q", short, expanded, err, long)
	}
}
