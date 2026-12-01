package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
	"unsafe"
)

const probeWindowsProcessAssurance = "windows-owned-handle-creation-image"

// observeProbeProcess bootstraps only from an actual launched Process handle.
// Later observations reopen a handle and revalidate the complete native identity.
// An inaccessible/reused process is unknown; only the matching handle's signaled
// state establishes exit. Native command-line query availability is fail-closed.
func observeProbeProcess(runtime ProbeMemoryRuntime, pid int, expected *ProbeProcessRecord, build string) (observed ProbeProcessRecord, result error) {
	if pid < 1 || strings.HasPrefix(runtime.Provenance, "synthetic_") || expected != nil && (expected.PID != pid || expected.Starttime != 0 || expected.Windows == nil || expected.Windows.CreationFILETIME == 0 || expected.Windows.Assurance != probeWindowsProcessAssurance) {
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
		observed = ProbeProcessRecord{PID: pid, State: "RUNNING", Windows: &ProbeWindowsProcess{CreationFILETIME: created, PINEPort: probePINEPort, Assurance: probeWindowsProcessAssurance}}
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
