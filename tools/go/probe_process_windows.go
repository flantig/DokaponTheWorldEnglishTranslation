package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const probeWindowsProcessAssurance = "windows-owned-handle-creation-image"

// observeProbeProcess requires the launched handle for bootstrap. Later checks
// validate the expected lifetime on the supplied handle or one reopened by PID.
// Starttime is the creation FILETIME, both in the record returned and in the
// expected record checked. A matching EXITED record with os.ErrProcessDone
// proves exit. A handle error
// can wrap the same sentinel and return an empty record.
func observeProbeProcess(runtime ProbeMemoryRuntime, pid int, expected *ProbeProcessRecord, build string) (observed ProbeProcessRecord, result error) {
	if pid < 1 || strings.HasPrefix(runtime.Provenance, "synthetic_") || expected != nil && (expected.PID != pid || expected.Windows == nil || expected.Windows.CreationFILETIME == 0 || expected.Starttime != expected.Windows.CreationFILETIME || expected.Windows.Assurance != probeWindowsProcessAssurance) {
		return observed, fmt.Errorf("Windows process requires its native owned identity")
	}
	process := runtime.Process
	if expected == nil && (process == nil || runtime.Provenance != "owned_child") {
		return observed, fmt.Errorf("Windows bootstrap requires the actual launched process handle")
	}
	if process == nil {
		var err error
		process, err = os.FindProcess(pid)
		if err != nil {
			return observed, fmt.Errorf("Windows process handle unavailable: %w", err)
		}
		defer process.Release()
	}
	if process.Pid != pid {
		return observed, fmt.Errorf("Windows launched handle PID differs")
	}
	err := process.WithHandle(func(raw uintptr) {
		handle := windows.Handle(raw)
		actualPID, err := windows.GetProcessId(handle)
		if err != nil || int(actualPID) != pid {
			result = fmt.Errorf("Windows process handle identity unavailable")
			return
		}
		var creation, exit, kernel, user windows.Filetime
		if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
			result = fmt.Errorf("Windows process creation time unavailable: %w", err)
			return
		}
		created := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
		if created == 0 || expected != nil && created != expected.Windows.CreationFILETIME {
			result = fmt.Errorf("Windows process creation identity changed")
			return
		}
		observed = ProbeProcessRecord{PID: pid, Starttime: created, State: "RUNNING", Windows: &ProbeWindowsProcess{CreationFILETIME: created, PINEPort: probePINEPort, Assurance: probeWindowsProcessAssurance}}
		status, err := windows.WaitForSingleObject(handle, 0)
		if err != nil {
			result = fmt.Errorf("Windows process state unavailable: %w", err)
			return
		}
		if status == windows.WAIT_OBJECT_0 {
			observed.State = "EXITED"
			if expected != nil {
				result = os.ErrProcessDone
			} else {
				result = fmt.Errorf("launched Windows process exited before ownership")
			}
			return
		}
		if status != uint32(windows.WAIT_TIMEOUT) {
			result = fmt.Errorf("Windows process wait returned an unknown state")
			return
		}
		path := make([]uint16, 32768)
		length := uint32(len(path))
		if err := windows.QueryFullProcessImageName(handle, 0, &path[0], &length); err != nil || length == 0 || length >= uint32(len(path)) {
			result = fmt.Errorf("Windows process image path unavailable")
			return
		}
		imagePath := windows.UTF16ToString(path[:length])
		image, err := os.Open(imagePath)
		if err != nil {
			result = fmt.Errorf("Windows process image unavailable: %w", err)
			return
		}
		before, beforeErr := image.Stat()
		hash := sha256.New()
		count, hashErr := io.Copy(hash, io.LimitReader(image, (256<<20)+1))
		after, afterErr := image.Stat()
		closeErr := image.Close()
		if beforeErr != nil || hashErr != nil || afterErr != nil || closeErr != nil || !before.Mode().IsRegular() || count < 1 || count > 256<<20 || count != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() || fmt.Sprintf("%x", hash.Sum(nil)) != build {
			result = fmt.Errorf("Windows process image build differs")
			return
		}
		observed.Windows.Image = RegistryInput{Path: filepath.Clean(imagePath), Size: count, SHA256: build}
		// x/sys provides the native class and UNICODE_STRING ABI. Bound and
		// validate the returned pointer before decoding its in-buffer UTF16.
		var needed uint32
		queryErr := windows.NtQueryInformationProcess(handle, windows.ProcessCommandLineInformation, nil, 0, &needed)
		if errors.Is(queryErr, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(queryErr, windows.STATUS_NOT_IMPLEMENTED) {
			result = fmt.Errorf("Windows command-line query unsupported: %w", queryErr)
			return
		}
		if needed < uint32(unsafe.Sizeof(windows.NTUnicodeString{})) || needed > 1<<20 {
			result = fmt.Errorf("Windows command-line query unavailable or exceeds1MiB")
			return
		}
		buffer := make([]byte, needed)
		if err := windows.NtQueryInformationProcess(handle, windows.ProcessCommandLineInformation, unsafe.Pointer(&buffer[0]), uint32(len(buffer)), &needed); err != nil {
			result = fmt.Errorf("Windows command-line query unsupported: %w", err)
			return
		}
		observed.Cmdline, result = decodeProbeWindowsCommandLine(buffer, needed)
		if result != nil {
			return
		}
		if expected != nil && (!slices.Equal(observed.Cmdline, expected.Cmdline) || !strings.EqualFold(observed.Windows.Image.Path, expected.Windows.Image.Path) || observed.Windows.Image.Size != expected.Windows.Image.Size || observed.Windows.Image.SHA256 != expected.Windows.Image.SHA256 || expected.Windows.PINEPort != observed.Windows.PINEPort) {
			result = fmt.Errorf("Windows process command/image/endpoint identity changed")
		}
	})
	if err != nil {
		return ProbeProcessRecord{}, fmt.Errorf("Windows process handle lifetime unavailable: %w", err)
	}
	if result != nil && !errors.Is(result, os.ErrProcessDone) {
		return ProbeProcessRecord{}, result
	}
	return observed, result
}

// Decode only the Length bytes inside the returned NT buffer. MaximumLength is
// capacity, and the native pointer must never be used to construct an unbounded slice.
func decodeProbeWindowsCommandLine(buffer []byte, returned uint32) ([]string, error) {
	headerSize := unsafe.Sizeof(windows.NTUnicodeString{})
	if uintptr(returned) < headerSize || uint64(returned) > uint64(len(buffer)) || returned > 1<<20 {
		return nil, fmt.Errorf("Windows command-line buffer is invalid")
	}
	base := uintptr(unsafe.Pointer(&buffer[0]))
	if base%unsafe.Alignof(windows.NTUnicodeString{}) != 0 {
		return nil, fmt.Errorf("Windows command-line buffer is invalid")
	}
	header := (*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0]))
	pointer := uintptr(unsafe.Pointer(header.Buffer))
	if pointer < base || header.Length == 0 || header.Length%2 != 0 || header.Length > header.MaximumLength {
		return nil, fmt.Errorf("Windows command-line buffer is invalid")
	}
	offset := pointer - base
	if offset < headerSize || offset%2 != 0 || offset > uintptr(returned) || uintptr(header.Length) > uintptr(returned)-offset {
		return nil, fmt.Errorf("Windows command-line buffer is invalid")
	}
	raw := buffer[offset : offset+uintptr(header.Length)]
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
		if units[i] == 0 {
			return nil, fmt.Errorf("Windows command line is malformed")
		}
	}
	text := string(utf16.Decode(units))
	if !slices.Equal(utf16.Encode([]rune(text)), units) {
		return nil, fmt.Errorf("Windows command line is malformed")
	}
	args, err := windows.DecomposeCommandLine(text)
	if err != nil || len(args) == 0 || len(args) > 64 {
		return nil, fmt.Errorf("Windows command line is malformed")
	}
	return args, nil
}

func selectProbeProcesses(runtime ProbeMemoryRuntime, pids []int, build string, expectedArgs []string, notBefore uint64) (matched []ProbeProcessRecord, unqualified []ProbeProcessRecord, result error) {
	if runtime.Process == nil || len(pids) != 1 || pids[0] != runtime.Process.Pid || notBefore != 0 {
		return nil, nil, fmt.Errorf("Windows process adoption requires one directly launched handle; global discovery is unsupported")
	}
	observed, err := observeProbeProcess(runtime, pids[0], nil, build)
	if err != nil || expectedArgs != nil && !slices.Equal(observed.Cmdline, expectedArgs) {
		return nil, []ProbeProcessRecord{observed}, fmt.Errorf("Windows launched process is unqualified: %v", err)
	}
	return []ProbeProcessRecord{observed}, nil, nil
}

// startProbeProcess preserves the actual os.Process handle for bootstrap and
// lifetime control. No kill-on-close job is used; saved initial calls can survive.
func startProbeProcess(state *ProbeLifecycleProcesses, flatpak bool) error {
	if flatpak {
		return fmt.Errorf("Windows supports a directly launched PCSX2 executable; Flatpak is Linux-only")
	}
	return state.Command.Start()
}

// stopProbeProcess ends the originally launched process after validating its
// identity. STOP (SIGTERM is the only accepted request) asks first: WM_CLOSE
// goes to the one visible, unowned top-level window of the owned PID whose
// class is runtime.WindowClass, with the PID checked again just before the
// post; signaled reports that the post succeeded. No such window, or several,
// is recorded in observations and skips the request. Up to the terminate
// slice before deadline the process may exit on its own; otherwise preForce
// (when set) runs and its error refuses with nothing ended, then the held
// handle is terminated (os.Process.Kill) and waited on until deadline. The
// caller learns of the forced end only through preForce, so signaled keeps
// its Linux meaning. Access denied from a Kill racing the exit still counts
// as the forced end once the wait proves the exit.
func stopProbeProcess(runtime ProbeMemoryRuntime, identity ProbeProcessRecord, build string, signal syscall.Signal, deadline time.Time, preForce func() error) (exitedBefore, signaled bool, observations []string, result error) {
	if signal != syscall.SIGTERM {
		return false, false, nil, fmt.Errorf("Windows ends the owned emulator only for STOP")
	}
	if runtime.Process == nil || runtime.Process.Pid != identity.PID {
		return false, false, nil, fmt.Errorf("Windows exit observation requires the actual launched process handle")
	}
	if observed, err := observeProbeProcess(runtime, identity.PID, &identity, build); err != nil {
		if errors.Is(err, os.ErrProcessDone) && observed.PID == identity.PID && observed.State == "EXITED" && observed.Windows != nil {
			return true, false, nil, nil
		}
		return false, false, nil, err
	}
	mains, why := findProbeMainWindows(identity.PID, runtime.WindowClass)
	if len(mains) == 1 {
		signaled, why = postProbeClose(mains[0], identity.PID)
	}
	if why != "" {
		observations = append(observations, why)
	}
	slice := min(time.Second, time.Until(deadline)/4)
	graceful := deadline.Add(-slice)
	if !signaled {
		// Nothing was asked to close, so waiting cannot end it gracefully.
		graceful = time.Now()
	}
	exited, err := waitProbeHandle(runtime.Process, graceful)
	if err != nil || exited {
		return false, signaled, observations, err
	}
	// Check once more just before deciding, so a late graceful exit is not
	// recorded as forced. What race remains errs toward a forced end, which
	// only makes the evidence UNKNOWN.
	if exited, err := waitProbeHandle(runtime.Process, time.Now()); err != nil || exited {
		return false, signaled, observations, err
	}
	if preForce != nil {
		if err := preForce(); err != nil {
			return false, signaled, observations, fmt.Errorf("Windows forced end refused: %w", err)
		}
	}
	killErr := runtime.Process.Kill()
	exited, err = waitProbeHandle(runtime.Process, deadline)
	switch {
	case err != nil:
		return false, signaled, observations, err
	case !exited:
		return false, signaled, observations, errors.Join(fmt.Errorf("%w after the forced end", errProbeExitUnconfirmed), killErr)
	}
	return false, signaled, observations, nil
}

// waitProbeHandle waits on the held process handle until deadline and
// reports whether the process exited.
func waitProbeHandle(process *os.Process, deadline time.Time) (exited bool, result error) {
	err := process.WithHandle(func(raw uintptr) {
		remainingMS := max(0, min(time.Until(deadline).Milliseconds(), int64(0xfffffffe)))
		status, waitErr := windows.WaitForSingleObject(windows.Handle(raw), uint32(remainingMS))
		switch {
		case waitErr != nil:
			result = fmt.Errorf("Windows owned handle wait failed: %w", waitErr)
		case status == windows.WAIT_OBJECT_0:
			exited = true
		case status != uint32(windows.WAIT_TIMEOUT):
			result = fmt.Errorf("Windows owned handle returned unexpected wait state %d", status)
		}
	})
	return exited, errors.Join(result, err)
}

var (
	probeUser32      = windows.NewLazySystemDLL("user32.dll")
	probeGetWindow   = probeUser32.NewProc("GetWindow")
	probePostMessage = probeUser32.NewProc("PostMessageW")
	// One callback serves every enumeration; Windows limits their number.
	probeWindowSearch struct {
		sync.Mutex
		pid   uint32
		class string
		found []windows.HWND
	}
	probeWindowCallback = windows.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil || pid != probeWindowSearch.pid || !windows.IsWindowVisible(hwnd) {
			return 1
		}
		const gwOwner = 4
		if owner, _, _ := probeGetWindow.Call(uintptr(hwnd), gwOwner); owner != 0 {
			return 1
		}
		class := make([]uint16, 256)
		if count, err := windows.GetClassName(hwnd, &class[0], int32(len(class))); err == nil && windows.UTF16ToString(class[:count]) == probeWindowSearch.class {
			probeWindowSearch.found = append(probeWindowSearch.found, hwnd)
		}
		return 1
	})
)

// findProbeMainWindows lists the visible, unowned top-level windows of pid
// with exactly the pinned class, and says why none or several do not count.
func findProbeMainWindows(pid int, class string) ([]windows.HWND, string) {
	if class == "" {
		return nil, "no pinned main-window class; WM_CLOSE skipped"
	}
	probeWindowSearch.Lock()
	defer probeWindowSearch.Unlock()
	probeWindowSearch.pid, probeWindowSearch.class, probeWindowSearch.found = uint32(pid), class, nil
	if err := windows.EnumWindows(probeWindowCallback, nil); err != nil {
		return nil, fmt.Sprintf("window enumeration failed (%v); WM_CLOSE skipped", err)
	}
	found := slices.Clone(probeWindowSearch.found)
	if len(found) != 1 {
		return nil, fmt.Sprintf("%d main windows of class %s; WM_CLOSE skipped", len(found), class)
	}
	return found, ""
}

// postProbeClose posts WM_CLOSE after checking the window still belongs to
// pid; it reports whether the post succeeded and why not.
func postProbeClose(hwnd windows.HWND, pid int) (bool, string) {
	var owner uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &owner); err != nil || owner != uint32(pid) {
		return false, "main window changed owner; WM_CLOSE skipped"
	}
	const wmClose = 0x0010
	if posted, _, err := probePostMessage.Call(uintptr(hwnd), wmClose, 0, 0); posted == 0 {
		return false, fmt.Sprintf("WM_CLOSE post failed: %v", err)
	}
	return true, ""
}

// reapProbeLauncher waits/disposes only a terminated direct child; it never
// ends one itself (stopProbeProcess owns the close and any forced end).
func reapProbeLauncher(state *ProbeLifecycleProcesses, deadline time.Time) error {
	if state.Command == nil || state.LauncherReaped {
		return nil
	}
	if state.Command.Process == nil {
		return fmt.Errorf("Windows launcher handle is unavailable")
	}
	// A child can exit between a timed-out native wait and this reap. Keep
	// its original handle so the next attempt can prove the pending identity.
	for _, pending := range state.Candidates {
		if pending.PID == state.Command.Process.Pid {
			return fmt.Errorf("Windows native exit is pending proof on the original launcher handle")
		}
	}
	if exited, err := waitProbeHandle(state.Command.Process, time.Now()); err != nil || !exited {
		return fmt.Errorf("Windows launcher exit is unconfirmed; ownership retained")
	}
	var exitError *exec.ExitError
	if err := state.Command.Wait(); err != nil && !errors.As(err, &exitError) {
		return fmt.Errorf("Windows owned launcher wait failed: %w", err)
	}
	state.Command, state.LauncherReaped = nil, true
	return nil
}

// faultProbeNative needs a Linux pidfd; Windows ends the emulator only for STOP.
func faultProbeNative(raw []byte) (ProbeFaultReport, error) {
	return ProbeFaultReport{}, fmt.Errorf("the abnormal-exit fault requires Linux pidfd signaling")
}

// listProbeProcessImages snapshots every running process (Toolhelp).
func listProbeProcessImages() ([]windows.ProcessEntry32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var entries []windows.ProcessEntry32
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		entries = append(entries, entry)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return entries, nil
}

var probeGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// observeProbeNativeResidue lists any process whose image name starts with
// pcsx2 and any IPv4 TCP listener on the PINE port with its owning PID.
func observeProbeNativeResidue() ([]string, error) {
	return observeProbeWindowsResidue("")
}

// observeProbeWindowsResidue is observeProbeNativeResidue that also lists any
// process whose image name is program (case-insensitive), from the same one
// process snapshot.
func observeProbeWindowsResidue(program string) ([]string, error) {
	residue := []string{}
	entries, err := listProbeProcessImages()
	if err != nil {
		return residue, err
	}
	for _, entry := range entries {
		if image := windows.UTF16ToString(entry.ExeFile[:]); strings.HasPrefix(strings.ToLower(image), "pcsx2") || program != "" && strings.EqualFold(image, program) {
			residue = append(residue, fmt.Sprintf("%s pid %d", image, entry.ProcessID))
		}
	}
	rows, err := readProbeTCPTable(probeTCPListeners)
	for _, row := range rows {
		if row.Local.Port() == probePINEPort {
			residue = append(residue, fmt.Sprintf("PINE listener port %d pid %d", row.Local.Port(), row.PID))
		}
	}
	return residue, err
}

// GetExtendedTcpTable classes: TCP_TABLE_OWNER_PID_LISTENER and
// TCP_TABLE_OWNER_PID_ALL.
const probeTCPListeners, probeTCPAll = 3, 5

// readProbeTCPTable reads one IPv4 snapshot of the TCP table of a class. The
// table is its row count followed by MIB_TCPROW_OWNER_PID rows of six DWORDs:
// state, local address, local port, remote address, remote port (addresses
// and ports in network byte order) and owning PID. A table that keeps
// growing across three reads, or exceeds 1 MiB, is refused.
func readProbeTCPTable(class uintptr) ([]probeTCPRow, error) {
	const afInet = 2
	if err := probeGetExtendedTcpTable.Find(); err != nil {
		return nil, fmt.Errorf("TCP table API unavailable: %w", err)
	}
	endpoint := func(address, port uint32) netip.AddrPort {
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], address)
		return netip.AddrPortFrom(netip.AddrFrom4(ip), uint16(port&0xff)<<8|uint16(port>>8&0xff))
	}
	size := uint32(0)
	probeGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, class, 0)
	for range 3 {
		if size > 1<<20 {
			return nil, fmt.Errorf("TCP table exceeds 1 MiB")
		}
		table := make([]uint32, size/4+1)
		size = uint32(len(table) * 4)
		code, _, _ := probeGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&table[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, class, 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if code != 0 {
			return nil, fmt.Errorf("TCP table unavailable: %d", code)
		}
		count := int(table[0])
		if count < 0 || 1+count*6 > len(table) {
			return nil, fmt.Errorf("TCP table is malformed")
		}
		rows := make([]probeTCPRow, 0, count)
		for index := range count {
			fields := table[1+index*6 : 1+index*6+6]
			rows = append(rows, probeTCPRow{State: fields[0], Local: endpoint(fields[1], fields[2]), Remote: endpoint(fields[3], fields[4]), PID: fields[5]})
		}
		return rows, nil
	}
	return nil, fmt.Errorf("TCP table kept growing")
}

// refuseProbeNativeOwner refuses a launch while another PCSX2 may own the
// machine. Windows has no global discovery by build, so any PCSX2 process or
// PINE listener (observeProbeNativeResidue) refuses, and so does any process
// whose image name is the pinned program's (case-insensitive), whatever it
// is called.
func refuseProbeNativeOwner(profile ProbeLifecycleProfile) error {
	program := filepath.Base(profile.Program.Path)
	if profile.Program.Path == "" {
		program = ""
	}
	residue, err := observeProbeWindowsResidue(program)
	if err != nil {
		return fmt.Errorf("another PCSX2 may own this machine: %w", err)
	}
	if len(residue) != 0 {
		return fmt.Errorf("another PCSX2 may own this machine: %v", residue)
	}
	return nil
}
