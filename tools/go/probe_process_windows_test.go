package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsProcessObservation(t *testing.T) {
	const childKey = "DOKAPON_TEST_WINDOWS_OBSERVATION_CHILD"
	if os.Getenv(childKey) == "1" {
		fmt.Fprint(os.Stdout, "ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	// The residue observer reads every process and the TCP listener table.
	residue, err := observeProbeNativeResidue()
	if err != nil {
		t.Fatal("native residue unobserved", err)
	}
	// The launch guard of a Windows profile uses the residue observer, never
	// the unsupported global discovery: it refuses exactly when PCSX2 runs.
	if err := refuseProbeNativeOwner(ProbeLifecycleProfile{Windows: &ProbeWindowsLaunch{}}); (err != nil) != (len(residue) != 0) {
		t.Fatal("Windows launch guard", residue, err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A running process named like the pinned program refuses too, whatever
	// the case of its name: this test binary is one.
	named := ProbeLifecycleProfile{Windows: &ProbeWindowsLaunch{}, Program: RegistryInput{Path: strings.ToUpper(executable)}}
	if err := refuseProbeNativeOwner(named); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(filepath.Base(executable))) {
		t.Fatal("Windows launch guard missed the pinned program name", err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	build := fmt.Sprintf("%x", sha256.Sum256(data))
	child := exec.Command(executable, "-test.run=^TestWindowsProcessObservation$")
	child.Env = append(os.Environ(), childKey+"=1")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		input.Close()
		t.Fatal(err)
	}
	state := ProbeLifecycleProcesses{Command: child}
	if err := startProbeProcess(&state, true); err == nil || child.Process != nil {
		t.Fatal("Windows started a Flatpak launch")
	}
	if err := startProbeProcess(&state, false); err != nil {
		input.Close()
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if !state.LauncherReaped {
			if err := child.Wait(); err != nil {
				t.Error(err)
			}
		}
	}()
	ready := make([]byte, len("ready"))
	if _, err := io.ReadFull(output, ready); err != nil || string(ready) != "ready" {
		t.Fatalf("child readiness: %q, %v", ready, err)
	}
	pid := child.Process.Pid
	runtime := ProbeMemoryRuntime{Provenance: "owned_child", Process: child.Process}
	t.Run("refuse unverified identities", func(t *testing.T) {
		if _, err := observeProbeProcess(ProbeMemoryRuntime{}, pid, nil, build); err == nil {
			t.Fatal("PID alone bootstrapped an owned process")
		}
		if observed, err := observeProbeProcess(runtime, pid, nil, ""); err == nil || err.Error() != "Windows process image build differs" || !reflect.DeepEqual(observed, ProbeProcessRecord{}) {
			t.Fatal("unverified executable returned an observation", observed, err)
		}
		stale := ProbeProcessRecord{PID: pid, Starttime: ^uint64(0), Windows: &ProbeWindowsProcess{CreationFILETIME: ^uint64(0), Assurance: probeWindowsProcessAssurance}}
		if observed, err := observeProbeProcess(runtime, pid, &stale, build); err == nil || err.Error() != "Windows process creation identity changed" || !reflect.DeepEqual(observed, ProbeProcessRecord{}) {
			t.Fatal("different creation FILETIME returned an observation", observed, err)
		}
	})
	t.Run("qualified live identity", func(t *testing.T) {
		owned, err := observeProbeProcess(runtime, pid, nil, build)
		if errors.Is(err, windows.STATUS_INVALID_INFO_CLASS) || errors.Is(err, windows.STATUS_NOT_IMPLEMENTED) {
			if !reflect.DeepEqual(owned, ProbeProcessRecord{}) {
				t.Fatal("unsupported command-line query returned a partial identity", owned)
			}
			t.Skipf("host kernel cannot qualify the required command line: %v", err)
		}
		if err != nil || owned.Windows == nil || owned.Windows.CreationFILETIME == 0 || owned.Windows.Image.SHA256 != build || owned.Starttime != owned.Windows.CreationFILETIME || owned.State != "RUNNING" {
			t.Fatalf("launched child observation: %+v, %v", owned, err)
		}
		fresh, err := observeProbeProcess(ProbeMemoryRuntime{}, pid, &owned, build)
		if err != nil || !reflect.DeepEqual(fresh, owned) {
			t.Fatalf("creation/image/argv recheck: %+v, %v", fresh, err)
		}
		// The console child has no main window: STOP skips WM_CLOSE, and a
		// refused forced end leaves it running for the next subtest.
		refused := errors.New("test keeps the child")
		// With no close posted it goes straight to the forced end, well before
		// the graceful part of a 2 s deadline.
		started := time.Now()
		exited, signaled, observations, err := stopProbeProcess(ProbeMemoryRuntime{Process: runtime.Process, WindowClass: "Qt6110QWindowIcon"}, owned, build, syscall.SIGTERM, started.Add(2*time.Second), func() error { return refused })
		if time.Since(started) > 500*time.Millisecond || exited || signaled || !errors.Is(err, refused) || len(observations) != 1 || !strings.Contains(observations[0], "0 main windows") {
			t.Fatal("windowless child STOP", exited, signaled, observations, err)
		}
	})
	t.Run("qualified exit and child disposal", func(t *testing.T) {
		// Wine supplies independent kernel creation and exit facts even when
		// its command-line query cannot bootstrap a qualified live identity.
		var creation, exit, kernel, user windows.Filetime
		var queryErr error
		if err := child.Process.WithHandle(func(raw uintptr) {
			queryErr = windows.GetProcessTimes(windows.Handle(raw), &creation, &exit, &kernel, &user)
		}); err != nil || queryErr != nil {
			t.Fatal("child creation FILETIME", err, queryErr)
		}
		birth := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
		expected := ProbeProcessRecord{PID: pid, Starttime: birth, Windows: &ProbeWindowsProcess{CreationFILETIME: birth, Assurance: probeWindowsProcessAssurance}}
		deadline := time.Now().Add(3 * time.Second)
		if exited, _, _, err := stopProbeProcess(ProbeMemoryRuntime{}, expected, build, syscall.SIGTERM, deadline, nil); err == nil || exited {
			t.Fatal("stop accepted a missing launched process handle")
		}
		if err := reapProbeLauncher(&state, deadline); err == nil || state.Command != child || state.LauncherReaped {
			t.Fatal("a live direct child was released")
		}
		if err := input.Close(); err != nil {
			t.Fatal(err)
		}
		var status uint32
		if err := child.Process.WithHandle(func(raw uintptr) {
			status, queryErr = windows.WaitForSingleObject(windows.Handle(raw), 3000)
		}); err != nil || queryErr != nil || status != windows.WAIT_OBJECT_0 {
			t.Fatal("child exit", err, queryErr, status)
		}
		wrongBirth := *expected.Windows
		wrongBirth.CreationFILETIME++
		stale := ProbeProcessRecord{PID: pid, Starttime: ^uint64(0), Windows: &wrongBirth}
		if exited, _, _, err := stopProbeProcess(runtime, stale, build, syscall.SIGTERM, deadline, nil); err == nil || exited {
			t.Fatal("signaled child with different creation time qualified exit")
		}
		// Recreate the exact boundary after a timed-out attempt. The kernel
		// handle is now signaled and the original candidate still needs proof.
		state.Launched, state.Epoch, state.CleanupAttempts = true, 1, 1
		state.Native, state.Candidates = &expected, []ProbeProcessRecord{expected}
		if err := reapProbeLauncher(&state, deadline); err == nil || state.Command != child || state.LauncherReaped {
			t.Fatal("signaled child lost its pending candidate handle")
		}
		runtime.Root = t.TempDir()
		if exited, err := terminateProbeProcesses(&state, runtime, build, time.Second, nil); err != nil || !exited || state.CleanupAttempts != 2 || !state.NativeExited || !state.LauncherReaped || state.Command != nil || len(state.Candidates) != 0 {
			t.Fatal("retry failed to prove and reap the retained child", exited, err, state)
		}
		if exited, _, _, err := stopProbeProcess(runtime, expected, build, syscall.SIGTERM, deadline, nil); err == nil || exited {
			t.Fatal("released handle qualified native exit again")
		}
	})
}

func TestWindowsCommandLineBuffer(t *testing.T) {
	headerSize := int(unsafe.Sizeof(windows.NTUnicodeString{}))
	command := `"C:\game path\test.exe" "two words" 🙂`
	units := utf16.Encode([]rune(command))
	bodySize := 2 * len(units)
	extent := headerSize + bodySize
	for _, tc := range []struct {
		name                               string
		returned, offset, length, capacity int
		badUnit                            uint16
		valid                              bool
	}{
		{"counted command line", extent, headerSize, bodySize, bodySize, 0, true},
		{"capacity beyond returned bytes", extent, headerSize, bodySize, 65534, 0, true},
		{"short header", headerSize - 1, headerSize, bodySize, bodySize, 0, false},
		{"reported beyond allocation", extent + 9, headerSize, bodySize, bodySize, 0, false},
		{"short result", extent - 1, headerSize, bodySize, bodySize, 0, false},
		{"pointer into header", extent, 0, bodySize, bodySize, 0, false},
		{"pointer after result", extent, extent + 2, 2, 2, 0, false},
		{"unaligned text", extent, headerSize + 1, 2, 2, 0, false},
		{"zero length", extent, headerSize, 0, bodySize, 0, false},
		{"odd length", extent, headerSize, bodySize - 1, bodySize, 0, false},
		{"length beyond capacity", extent, headerSize, bodySize, bodySize - 1, 0, false},
		{"unpaired surrogate", extent, headerSize, 2, 2, 0xd800, false},
		{"embedded NUL", extent + 2, extent, 2, 2, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buffer := make([]byte, extent+8)
			for i, unit := range units {
				binary.LittleEndian.PutUint16(buffer[headerSize+2*i:], unit)
			}
			if tc.badUnit != 0 {
				binary.LittleEndian.PutUint16(buffer[headerSize:], tc.badUnit)
			}
			header := (*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0]))
			header.Buffer = (*uint16)(unsafe.Pointer(&buffer[tc.offset]))
			header.Length, header.MaximumLength = uint16(tc.length), uint16(tc.capacity)
			got, err := decodeProbeWindowsCommandLine(buffer, uint32(tc.returned))
			if tc.valid {
				want := []string{`C:\game path\test.exe`, "two words", "🙂"}
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("decoded %q, %v, want %q", got, err, want)
				}
			} else if err == nil || got != nil {
				t.Fatalf("malformed buffer returned %q, %v", got, err)
			}
		})
	}
}
