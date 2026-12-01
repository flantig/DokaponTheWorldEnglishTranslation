package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
)

// observeProbeProcess is the shared kernel-observation contract. A nil expected
// identity permits only an explicitly launched child to be observed for adoption;
// callers still bind its argv. For a prior identity, os.ErrProcessDone denotes only
// absent stat or matching terminal state. Other errors never establish exit.
func observeProbeProcess(runtime ProbeMemoryRuntime, pid int, expected *ProbeProcessRecord, build string) (ProbeProcessRecord, error) {
	var observed ProbeProcessRecord
	if expected != nil && expected.Windows != nil {
		return observed, fmt.Errorf("Linux process observation requires its native start-tick identity")
	}
	slot := runtime.PINESlot
	if expected != nil {
		if slot != 0 && slot != expected.PINESlot {
			return observed, fmt.Errorf("owned emulator PINE slot changed")
		}
		slot = expected.PINESlot
	}
	if slot < 0 || slot > 65535 {
		return observed, fmt.Errorf("owned emulator PINE slot is outside1..65535")
	}
	namespace := runtime.Provenance == "owned_flatpak" || runtime.Provenance == "synthetic_flatpak" || expected != nil && expected.PINESocket != ""
	if slot != 0 && !namespace {
		return observed, fmt.Errorf("PINE slot requires the owned Flatpak namespace contract")
	}
	procRoot := "/proc"
	if runtime.Provenance == "synthetic_peer" || runtime.Provenance == "synthetic_flatpak" {
		procRoot = filepath.Join(runtime.Root, "proc")
	}
	processRoot := filepath.Join(procRoot, strconv.Itoa(pid))
	hasExpectedIdentity := expected != nil && pid > 0 && expected.PID == pid && expected.Starttime > 0
	if runtime.Provenance == "synthetic_peer" || runtime.Provenance == "synthetic_flatpak" {
		paths := []string{procRoot, processRoot, filepath.Join(processRoot, "stat"), filepath.Join(processRoot, "cmdline"), filepath.Join(processRoot, "exe")}
		if namespace {
			paths = append(paths, filepath.Join(processRoot, "environ"))
		}
		for _, path := range paths {
			info, err := os.Lstat(path)
			if err != nil && path != procRoot && os.IsNotExist(err) && hasExpectedIdentity {
				continue
			}
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				return observed, fmt.Errorf("synthetic probe process paths must not traverse symlinks")
			}
		}
	}
	statFile, statErr := os.Open(filepath.Join(processRoot, "stat"))
	if statErr != nil {
		root, rootErr := os.Lstat(procRoot)
		if os.IsNotExist(statErr) && hasExpectedIdentity && rootErr == nil && root.IsDir() {
			return observed, fmt.Errorf("probe runtime process stat unavailable: %w", os.ErrProcessDone)
		}
		return observed, fmt.Errorf("probe runtime process stat unavailable")
	}
	statBytes, readErr := io.ReadAll(io.LimitReader(statFile, 65537))
	_ = statFile.Close()
	end := bytes.LastIndexByte(statBytes, ')')
	fields := []string{}
	if end >= 0 {
		fields = strings.Fields(string(statBytes[end+1:]))
	}
	if readErr != nil || len(statBytes) > 65536 || len(fields) < 20 {
		return observed, fmt.Errorf("probe runtime process identity is stale")
	}
	starttime, parseErr := strconv.ParseUint(fields[19], 10, 64)
	pidText, _, _ := strings.Cut(string(statBytes), " ")
	actualPID, parsePIDErr := strconv.Atoi(pidText)
	if parseErr != nil || parsePIDErr != nil || actualPID != pid || expected != nil && (expected.PID != pid || expected.Starttime == 0 || starttime != expected.Starttime) {
		return observed, fmt.Errorf("probe runtime process identity is stale")
	}
	if fields[0] == "Z" || fields[0] == "X" {
		if hasExpectedIdentity {
			return observed, fmt.Errorf("probe runtime process identity is stale: %w", os.ErrProcessDone)
		}
		return ProbeProcessRecord{PID: pid, Starttime: starttime, State: fields[0]}, fmt.Errorf("probe runtime process identity is stale")
	}
	observed = ProbeProcessRecord{PID: pid, Starttime: starttime, State: fields[0]}
	cmdFile, cmdErr := os.Open(filepath.Join(processRoot, "cmdline"))
	if cmdErr != nil {
		return observed, fmt.Errorf("probe runtime process command unavailable")
	}
	cmdBytes, cmdErr := io.ReadAll(io.LimitReader(cmdFile, 65537))
	_ = cmdFile.Close()
	observed.Cmdline = strings.Split(strings.TrimSuffix(string(cmdBytes), "\x00"), "\x00")
	if cmdErr != nil || len(cmdBytes) > 65536 || expected != nil && !reflect.DeepEqual(observed.Cmdline, expected.Cmdline) {
		return observed, fmt.Errorf("probe runtime process command changed")
	}
	executable, exeErr := os.Open(filepath.Join(processRoot, "exe"))
	if exeErr != nil {
		return observed, fmt.Errorf("probe runtime executable unavailable")
	}
	before, exeErr := executable.Stat()
	if exeErr != nil {
		_ = executable.Close()
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	stat, statOK := before.Sys().(*syscall.Stat_t)
	if !statOK || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > 256<<20 {
		_ = executable.Close()
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	observed.ExecutableDevice = uint64(stat.Dev)
	observed.ExecutableInode = stat.Ino
	observed.ExecutableSize = before.Size()
	observed.ExecutableMtimeNS = before.ModTime().UnixNano()
	observed.ExecutableCtimeNS = stat.Ctim.Sec*1e9 + stat.Ctim.Nsec
	completePin := expected != nil && expected.ExecutableSHA256 != "" && expected.ExecutableDevice != 0 && expected.ExecutableInode != 0 && expected.ExecutableSize > 0 && expected.ExecutableMtimeNS != 0 && expected.ExecutableCtimeNS != 0
	if completePin && runtime.Provenance != "owned_launcher" && expected.ExecutableSHA256 != build {
		_ = executable.Close()
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	if completePin && (expected.ExecutableDevice != observed.ExecutableDevice || expected.ExecutableInode != observed.ExecutableInode || expected.ExecutableSize != observed.ExecutableSize || expected.ExecutableMtimeNS != observed.ExecutableMtimeNS || expected.ExecutableCtimeNS != observed.ExecutableCtimeNS) {
		_ = executable.Close()
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	hasher := sha256.New()
	count, hashErr := int64(0), error(nil)
	if !completePin {
		count, hashErr = io.Copy(hasher, io.LimitReader(executable, (256<<20)+1))
	}
	after, afterErr := executable.Stat()
	_ = executable.Close()
	if afterErr != nil {
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	afterStat, afterStatOK := after.Sys().(*syscall.Stat_t)
	if hashErr != nil || !afterStatOK || before.Size() != after.Size() || before.ModTime() != after.ModTime() || stat.Dev != afterStat.Dev || stat.Ino != afterStat.Ino || stat.Ctim != afterStat.Ctim || !completePin && (count < 1 || count > 256<<20 || count != before.Size() || runtime.Provenance != "owned_launcher" && fmt.Sprintf("%x", hasher.Sum(nil)) != build) {
		return observed, fmt.Errorf("probe runtime executable build differs")
	}
	if completePin {
		observed.ExecutableSHA256 = expected.ExecutableSHA256
	} else {
		observed.ExecutableSHA256 = fmt.Sprintf("%x", hasher.Sum(nil))
	}
	if namespace {
		environment, err := os.Open(filepath.Join(processRoot, "environ"))
		if err != nil {
			return observed, fmt.Errorf("owned emulator environment unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(environment, (1<<20)+1))
		_ = environment.Close()
		if readErr != nil || len(data) > 1<<20 {
			return observed, fmt.Errorf("owned emulator environment exceeds bounded contract")
		}
		runtimeDir, found := "/tmp", false
		for _, entry := range strings.Split(string(data), "\x00") {
			key, value, _ := strings.Cut(entry, "=")
			if key == "XDG_RUNTIME_DIR" {
				if found || !filepath.IsAbs(value) || filepath.Clean(value) != value {
					return observed, fmt.Errorf("owned emulator runtime directory is ambiguous")
				}
				runtimeDir, found = value, true
			}
		}
		// Stock PCSX2 appends the decimal slot only when it differs from28011.
		name := "pcsx2.sock"
		if slot != 0 && strconv.Itoa(slot) != probePINEDefaultSlot {
			name += "." + strconv.Itoa(slot)
		}
		observed.PINESocket = filepath.Join(runtimeDir, name)
		observed.PINESlot = slot
		observed.EnvironmentSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		if expected != nil && (expected.PINESocket != observed.PINESocket || expected.EnvironmentSHA256 != observed.EnvironmentSHA256) {
			return observed, fmt.Errorf("owned emulator namespace endpoint changed")
		}
	}
	return observed, nil
}
