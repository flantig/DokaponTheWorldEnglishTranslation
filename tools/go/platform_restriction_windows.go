package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// probeRestrictionMask is what the one capture-restriction ACE denies the
// owner on the snaps folder: adding files and subfolders, deleting children
// and writing attributes or extended attributes. It is the Windows form of
// the Linux mode 0500; reading and the owner's implicit right to change the
// access list stay, so the restore needs no other right.
const probeRestrictionMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | probeWindowsDeleteChild | windows.FILE_WRITE_ATTRIBUTES

var (
	probeReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
	probeDeleteAce  = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")
)

// restrictProbeDirectory adds exactly one deny-write ACE for the owner to a
// held folder (plan 1.7a), and restoreProbeDirectory removes exactly that ACE.
// Both act through a handle reopened from the held one, never by path.
func restrictProbeDirectory(directory *os.File) error {
	return editProbeRestriction(directory, true)
}

func restoreProbeDirectory(directory *os.File) error {
	return editProbeRestriction(directory, false)
}

// editProbeRestriction adds or removes the capture-restriction ACE. The held
// handle has no WRITE_DAC, so ReOpenFile gives a handle to the same open file
// with it. Adding refuses a folder that already carries the ACE; removing
// requires exactly one. SetEntriesInAcl places the deny entry before the
// allow entries, so it takes effect; a protected DACL stays protected.
func editProbeRestriction(directory *os.File, restrict bool) error {
	reopened, _, callErr := probeReOpenFile.Call(directory.Fd(), uintptr(windows.READ_CONTROL|windows.WRITE_DAC), uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE), uintptr(windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT))
	handle := windows.Handle(reopened)
	if handle == windows.InvalidHandle || handle == 0 {
		return fmt.Errorf("held folder cannot reopen to change its access list: %v", callErr)
	}
	defer windows.CloseHandle(handle)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := security.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("held folder has no explicit access list")
	}
	control, _, err := security.Control()
	if err != nil {
		return err
	}
	information := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		information |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	found, err := probeRestrictionACEs(dacl, user.User.Sid)
	if err != nil {
		return err
	}
	var edited *windows.ACL
	switch {
	case restrict && len(found) != 0:
		return fmt.Errorf("held folder already carries the capture restriction")
	case restrict:
		edited, err = windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
			AccessPermissions: probeRestrictionMask,
			AccessMode:        windows.DENY_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid)},
		}}, dacl)
		if err != nil {
			return err
		}
	case len(found) != 1:
		return fmt.Errorf("held folder carries %d capture-restriction entries, not one", len(found))
	default:
		// Delete the entry from a copy; ACL.aclSize is unexported, at offset 2.
		size := *(*uint16)(unsafe.Add(unsafe.Pointer(dacl), 2))
		buffer := make([]byte, size)
		copy(buffer, unsafe.Slice((*byte)(unsafe.Pointer(dacl)), size))
		edited = (*windows.ACL)(unsafe.Pointer(&buffer[0]))
		if ok, _, callErr := probeDeleteAce.Call(uintptr(unsafe.Pointer(edited)), uintptr(found[0])); ok == 0 {
			return fmt.Errorf("capture-restriction entry removal failed: %v", callErr)
		}
	}
	return windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, information, nil, nil, edited, nil)
}

// probeRestrictionACEs lists the indexes of the entries that are exactly the
// capture restriction: a non-inherited deny ACE for owner with
// probeRestrictionMask and no flags.
func probeRestrictionACEs(dacl *windows.ACL, owner *windows.SID) ([]uint32, error) {
	var found []uint32
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return nil, err
		}
		if probeIsRestrictionACE(ace, owner) {
			found = append(found, index)
		}
	}
	return found, nil
}

// probeIsRestrictionACE reports whether ace is exactly the capture
// restriction for owner.
func probeIsRestrictionACE(ace *windows.ACCESS_ALLOWED_ACE, owner *windows.SID) bool {
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	return ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && ace.Header.AceFlags == 0 && ace.Mask == probeRestrictionMask && sid.Equals(owner)
}
