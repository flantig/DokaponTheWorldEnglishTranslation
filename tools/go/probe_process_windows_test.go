package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"testing"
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
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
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
	if err := child.Start(); err != nil {
		input.Close()
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if err := child.Wait(); err != nil {
			t.Error(err)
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
		stale := ProbeProcessRecord{PID: pid, Windows: &ProbeWindowsProcess{CreationFILETIME: ^uint64(0), Assurance: probeWindowsProcessAssurance}}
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
		if err != nil || owned.Windows == nil || owned.Windows.CreationFILETIME == 0 || owned.Windows.Image.SHA256 != build || owned.Starttime != 0 || owned.State != "RUNNING" {
			t.Fatalf("launched child observation: %+v, %v", owned, err)
		}
		fresh, err := observeProbeProcess(ProbeMemoryRuntime{}, pid, &owned, build)
		if err != nil || !reflect.DeepEqual(fresh, owned) {
			t.Fatalf("creation/image/argv recheck: %+v, %v", fresh, err)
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
