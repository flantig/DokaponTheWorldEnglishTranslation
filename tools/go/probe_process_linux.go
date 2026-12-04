package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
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

// selectProbeProcesses is the shared source-PCXS2 discovery boundary. A nil PID
// scope scans only the selected proc root; offline callers restrict that scope.
// Unqualified candidates are evidence of uncertainty, never signaling authority.
func selectProbeProcesses(runtime ProbeMemoryRuntime, pids []int, build string, expectedArgs []string, notBefore uint64) (matched []ProbeProcessRecord, unqualified []ProbeProcessRecord, result error) {
	procRoot := "/proc"
	if runtime.Provenance == "synthetic_peer" || runtime.Provenance == "synthetic_flatpak" {
		procRoot = filepath.Join(runtime.Root, "proc")
		runtime.Provenance = "synthetic_flatpak"
	} else {
		runtime.Provenance = "owned_flatpak"
	}
	if pids == nil {
		entries, err := os.ReadDir(procRoot)
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
	}
	for _, pid := range pids {
		if runtime.Provenance == "synthetic_flatpak" {
			for _, path := range []string{procRoot, filepath.Join(procRoot, strconv.Itoa(pid)), filepath.Join(procRoot, strconv.Itoa(pid), "comm")} {
				info, err := os.Lstat(path)
				if err != nil || info.Mode()&os.ModeSymlink != 0 {
					return matched, unqualified, fmt.Errorf("synthetic process selection paths must not traverse symlinks")
				}
			}
		}
		comm, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("process candidate %d name unavailable", pid))
			unqualified = append(unqualified, ProbeProcessRecord{PID: pid})
			continue
		}
		name, readErr := io.ReadAll(io.LimitReader(comm, 257))
		_ = comm.Close()
		if readErr != nil || len(name) > 256 {
			result = errors.Join(result, fmt.Errorf("process candidate %d name malformed", pid))
			unqualified = append(unqualified, ProbeProcessRecord{PID: pid})
			continue
		}
		if !strings.Contains(strings.ToLower(string(name)), "pcsx2") {
			continue
		}
		observed, err := observeProbeProcess(runtime, pid, nil, build)
		if (observed.State == "Z" || observed.State == "X") && observed.Starttime > 0 {
			continue
		}
		if observed.PID == 0 {
			observed.PID = pid
		}
		if err != nil || observed.Starttime < notBefore || expectedArgs != nil && !slices.Equal(observed.Cmdline, expectedArgs) {
			result = errors.Join(result, fmt.Errorf("source emulator candidate %d is unqualified: %v", pid, err))
			unqualified = append(unqualified, observed)
			continue
		}
		matched = append(matched, observed)
	}
	return matched, unqualified, result
}

func startProbeProcess(state *ProbeLifecycleProcesses, flatpak bool) error {
	if flatpak {
		state.Command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	return state.Command.Start()
}

// stopProbeProcess binds a pidfd before revalidation. It never falls back to a
// numeric PID signal, and an observation failure never proves native exit.
// STOP sends SIGTERM; the abnormal-exit fault sends SIGKILL. Either way exactly
// one signal goes through the pidfd, and only after the full identity matched.
func stopProbeProcess(runtime ProbeMemoryRuntime, identity ProbeProcessRecord, build string, signal syscall.Signal, deadline time.Time) (exitedBefore bool, observationErrors []string, result error) {
	if goruntime.GOARCH != "amd64" {
		return false, nil, fmt.Errorf("stable process signaling requires the qualified Linux amd64 ABI")
	}
	if signal != syscall.SIGTERM && signal != syscall.SIGKILL {
		return false, nil, fmt.Errorf("owned process signal must be SIGTERM or SIGKILL")
	}
	descriptor, _, openErr := syscall.Syscall(434, uintptr(identity.PID), 0, 0)
	if openErr != 0 {
		if openErr == syscall.ESRCH {
			if _, err := observeProbeProcess(runtime, identity.PID, &identity, build); errors.Is(err, os.ErrProcessDone) {
				return true, nil, nil
			}
		}
		return false, nil, fmt.Errorf("stable native handle unavailable: %w", openErr)
	}
	_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
	if errors.Is(err, os.ErrProcessDone) {
		syscall.Close(int(descriptor))
		return true, nil, nil
	}
	if err != nil {
		syscall.Close(int(descriptor))
		return false, nil, err
	}
	_, _, signalErr := syscall.Syscall6(424, descriptor, uintptr(signal), 0, 0, 0, 0)
	syscall.Close(int(descriptor))
	if signalErr != 0 && signalErr != syscall.ESRCH {
		return false, nil, signalErr
	}
	var lastObservationError error
	for time.Now().Before(deadline) {
		_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
		if errors.Is(err, os.ErrProcessDone) {
			return false, observationErrors, nil
		}
		if err != nil {
			if lastObservationError == nil || err.Error() != lastObservationError.Error() {
				observationErrors = append(observationErrors, fmt.Sprintf("%d: %v", identity.PID, err))
			}
			lastObservationError = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false, observationErrors, errors.Join(lastObservationError, fmt.Errorf("owned native exit remains unconfirmed"))
}

// reapProbeLauncher disposes only the direct child; it does not prove native exit.
func reapProbeLauncher(state *ProbeLifecycleProcesses, deadline time.Time) error {
	if state.Command == nil || state.LauncherReaped {
		return nil
	}
	if !state.NativeExited {
		_ = state.Command.Process.Signal(syscall.SIGTERM)
	}
	for time.Now().Before(deadline) {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(state.Command.Process.Pid, &status, syscall.WNOHANG, nil)
		if err != nil {
			return fmt.Errorf("owned launcher wait failed: %w", err)
		}
		if pid == state.Command.Process.Pid {
			_ = state.Command.Process.Release()
			state.Command = nil
			state.LauncherReaped = true
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}
