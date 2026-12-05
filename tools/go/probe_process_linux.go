package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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
			// Field 52 (exit_code, Linux 3.5+) holds the waitpid status while
			// the process is a zombie; the reaping parent clears it.
			if fields[0] == "Z" && len(fields) >= 50 {
				if raw, err := strconv.ParseUint(fields[49], 10, 32); err == nil {
					exit := ProbeExitStatus{Process: "native", PID: pid, Code: int(raw>>8) & 0xff, Signal: int(raw & 0x7f)}
					if exit.Signal != 0 {
						exit.Code = -1
					}
					return observed, &probeExitedError{Exit: exit}
				}
			}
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
// STOP sends SIGTERM; the abnormal-exit fault sends SIGKILL. At most one signal
// goes through the pidfd, only after the full identity matched, and signaled
// reports whether pidfd_send_signal returned 0. A target that is gone at open
// or at send (ESRCH) reports exitedBefore with nothing sent. preSend, when
// set, runs after every identity check and immediately before the send; its
// error refuses with nothing sent. After a delivered signal the wait polls the
// pidfd, and a deadline miss wraps errProbeExitUnconfirmed.
func stopProbeProcess(runtime ProbeMemoryRuntime, identity ProbeProcessRecord, build string, signal syscall.Signal, deadline time.Time, preSend func() error) (exitedBefore, signaled bool, observationErrors []string, result error) {
	if goruntime.GOARCH != "amd64" {
		return false, false, nil, fmt.Errorf("stable process signaling requires the qualified Linux amd64 ABI")
	}
	if signal != syscall.SIGTERM && signal != syscall.SIGKILL {
		return false, false, nil, fmt.Errorf("owned process signal must be SIGTERM or SIGKILL")
	}
	exitedNow := func() bool {
		_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
		return errors.Is(err, os.ErrProcessDone)
	}
	descriptor, _, openErr := syscall.Syscall(434, uintptr(identity.PID), 0, 0)
	if openErr != 0 {
		if openErr == syscall.ESRCH && exitedNow() {
			return true, false, nil, nil
		}
		return false, false, nil, fmt.Errorf("stable native handle unavailable: %w", openErr)
	}
	defer syscall.Close(int(descriptor))
	_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
	if errors.Is(err, os.ErrProcessDone) {
		return true, false, nil, nil
	}
	if err != nil {
		return false, false, nil, err
	}
	if signal == syscall.SIGKILL {
		// A pending SIGKILL or SIGTERM means another sender already acted; a
		// second signal would make this report claim an exit it did not cause.
		if pending, err := probeSignalPending(identity.PID, syscall.SIGKILL, syscall.SIGTERM); err != nil || pending {
			return false, false, nil, errors.Join(err, fmt.Errorf("owned native already has a pending SIGKILL or SIGTERM, or unreadable signal state"))
		}
	}
	if preSend != nil {
		if err := preSend(); err != nil {
			return false, false, nil, err
		}
	}
	_, _, signalErr := syscall.Syscall6(424, descriptor, uintptr(signal), 0, 0, 0, 0)
	switch {
	case signalErr == syscall.ESRCH && exitedNow():
		return true, false, nil, nil
	case signalErr != 0:
		return false, false, nil, signalErr
	}
	var lastObservationError error
	for remaining := time.Until(deadline); remaining > 0; remaining = time.Until(deadline) {
		// POLLIN on a pidfd means this exact process has terminated. Each poll
		// timeout also reads /proc, which is how synthetic test roots (with no
		// such kernel state) and observation errors are seen.
		ready := []unix.PollFd{{Fd: int32(descriptor), Events: unix.POLLIN}}
		if count, err := unix.Poll(ready, int(min(remaining, 10*time.Millisecond).Milliseconds())+1); err == nil && count == 1 && ready[0].Revents&unix.POLLIN != 0 {
			return false, true, observationErrors, nil
		}
		_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
		if errors.Is(err, os.ErrProcessDone) {
			return false, true, observationErrors, nil
		}
		if err != nil {
			if lastObservationError == nil || err.Error() != lastObservationError.Error() {
				observationErrors = append(observationErrors, fmt.Sprintf("%d: %v", identity.PID, err))
			}
			lastObservationError = err
		}
	}
	return false, true, observationErrors, errors.Join(lastObservationError, errProbeExitUnconfirmed)
}

// probeSignalPending reads the thread and process pending masks of a live
// /proc/<pid>/status. Bit signal-1 is set while that signal awaits delivery;
// any of the given signals counts.
func probeSignalPending(pid int, signals ...syscall.Signal) (bool, error) {
	status, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return false, err
	}
	found := 0
	for _, line := range strings.Split(string(status), "\n") {
		name, value, _ := strings.Cut(line, ":")
		if name != "SigPnd" && name != "ShdPnd" {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil {
			return false, fmt.Errorf("pending signal mask unreadable: %w", err)
		}
		for _, signal := range signals {
			if mask&(1<<(uint(signal)-1)) != 0 {
				return true, nil
			}
		}
		found++
	}
	if found != 2 {
		return false, fmt.Errorf("pending signal masks missing")
	}
	return false, nil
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
			exit := ProbeExitStatus{Process: "direct-child", PID: pid, Code: status.ExitStatus()}
			if status.Signaled() {
				exit.Signal = int(status.Signal())
			}
			state.Exits = append(state.Exits, exit)
			_ = state.Command.Process.Release()
			state.Command = nil
			state.LauncherReaped = true
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

// faultProbeNative induces the lifecycle abnormal-exit scenario: one SIGKILL
// through a pidfd to the native emulator named by the running controller's
// startup receipt. It never reaps, flushes or writes under the runtime root;
// the controller detects the exit and owns disposal and recovery.
//
// It signals only while that controller still holds lifecycle.lock and its
// newest durable effect is an unfinished watch-progress, and it checks that
// phase again immediately before the signal. A STOP or relaunch the controller
// has already made durable therefore refuses it; one that starts after that
// last check is not excluded, only made unlikely.
//
// The startup receipt must be the profile's own (a completed step of this
// epoch carries its hash and the profile facts hash), and it stays flocked for
// the whole call, so a concurrent second fault refuses. A later epoch, an
// exited target or any identity difference refuses with no signal.
// report.Signal names only a signal the kernel accepted; an error wrapping
// errProbeExitUnconfirmed came after that signal.
func faultProbeNative(raw []byte) (report ProbeFaultReport, result error) {
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true}); err != nil {
		return report, err
	}
	var request ProbeFaultRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return report, err
	}
	if request.Version != 1 || request.Epoch < 0 {
		return report, fmt.Errorf("unsupported fault version or epoch")
	}
	profileRaw, err := readInput(request.Profile.Path, 1<<20)
	if err != nil {
		return report, err
	}
	if int64(len(profileRaw)) != request.Profile.Size || fmt.Sprintf("%x", sha256.Sum256(profileRaw)) != request.Profile.SHA256 {
		return report, fmt.Errorf("fault lifecycle profile differs from its pin")
	}
	var profile ProbeLifecycleProfile
	decoder = json.NewDecoder(bytes.NewReader(profileRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return report, err
	}
	if err := defaultProbeLifecycleDeadlines(&profile); err != nil {
		return report, err
	}
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if profile.Flatpak == nil || !filepath.IsAbs(profile.Root) || filepath.Clean(profile.Root) != profile.Root || !hash.MatchString(profile.Inputs["iso"].SHA256) || !hash.MatchString(profile.Program.SHA256) {
		return report, fmt.Errorf("fault requires an owned Flatpak lifecycle profile with an absolute root and pinned ISO and program")
	}

	// Authority: the controller's own private root, opened without symlinks.
	rootInfo, err := os.Lstat(profile.Root)
	if err != nil {
		return report, fmt.Errorf("fault root unavailable: %w", err)
	}
	if _, _, _, err := probeFileAuthority(profile.Root, rootInfo, probePrivateDirectory); err != nil {
		return report, fmt.Errorf("fault root is not a private owned directory")
	}
	anchor, err := openProbeDirectory(profile.Root, false)
	if err != nil {
		return report, err
	}
	defer anchor.Close()
	if opened, err := anchor.Stat(); err != nil || !os.SameFile(rootInfo, opened) {
		return report, fmt.Errorf("fault root changed while opening")
	}
	receiptName := fmt.Sprintf("startup-epoch-%d.json", request.Epoch)
	if _, err := os.Lstat(filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.json", request.Epoch+1))); !os.IsNotExist(err) {
		return report, fmt.Errorf("fault epoch is not the current startup epoch")
	}
	receiptFile, err := openProbeFileAt(anchor, receiptName, os.O_RDONLY, 0)
	if err != nil {
		return report, fmt.Errorf("fault startup receipt must be a private regular file: %w", err)
	}
	defer receiptFile.Close()
	receiptInfo, err := receiptFile.Stat()
	if err != nil {
		return report, fmt.Errorf("fault startup receipt must be a private regular file: %w", err)
	}
	stat, ok := receiptInfo.Sys().(*syscall.Stat_t)
	if !ok || !receiptInfo.Mode().IsRegular() || receiptInfo.Mode().Perm()&0077 != 0 || stat.Uid != uint32(os.Getuid()) {
		return report, fmt.Errorf("fault startup receipt must be a private regular file")
	}
	if err := syscall.Flock(int(receiptFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return report, fmt.Errorf("another fault already holds this startup receipt")
	}
	receiptRaw, err := io.ReadAll(io.LimitReader(receiptFile, 1<<20+1))
	if err != nil || len(receiptRaw) > 1<<20 {
		return report, fmt.Errorf("fault startup receipt unreadable")
	}
	var facts ProbeStartupFacts
	decoder = json.NewDecoder(bytes.NewReader(receiptRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&facts); err != nil {
		return report, err
	}

	// The receipt must name the exact launched native of this session before
	// stopProbeProcess revalidates it against the live kernel state.
	native := facts.Native
	profileDir := filepath.Join(profile.Root, "profile")
	datapath := slices.Index(native.Cmdline, "-datapath")
	switch {
	case facts.Epoch != request.Epoch || native.Epoch == nil || *native.Epoch != request.Epoch:
		return report, fmt.Errorf("fault startup receipt names another epoch")
	case native.Session != profile.Session:
		return report, fmt.Errorf("fault target belongs to another session")
	case native.PID <= 0 || native.Starttime == 0 || native.PINESocket == "" || native.EnvironmentSHA256 == "":
		return report, fmt.Errorf("fault target lacks an exact native identity")
	case native.Profile != profileDir || datapath < 0 || datapath+1 >= len(native.Cmdline) || native.Cmdline[datapath+1] != profileDir:
		return report, fmt.Errorf("fault target argv does not bind the private profile")
	case native.ExecutableSHA256 != profile.Program.SHA256 || native.ISOSHA256 != profile.Inputs["iso"].SHA256:
		return report, fmt.Errorf("fault target build or ISO differs from the profile")
	}
	phase := func() error {
		return checkProbeFaultPhase(anchor, profile, request.Epoch, fmt.Sprintf("%x", sha256.Sum256(receiptRaw)))
	}
	if err := phase(); err != nil {
		return report, err
	}
	card, err := readInput(filepath.Join(profileDir, "PCSX2", "memcards", "probe-slot1.ps2"), 64<<20)
	if err != nil {
		return report, fmt.Errorf("fault requires the private working card: %w", err)
	}

	report = ProbeFaultReport{Version: 1, Session: profile.Session, Epoch: request.Epoch, Native: native, CardSHA256Before: fmt.Sprintf("%x", sha256.Sum256(card)), RequestedAt: time.Now().UTC()}
	deadline := time.Now().Add(time.Duration(profile.StopTimeoutMS) * time.Millisecond)
	exitedBefore, signaled, observations, err := stopProbeProcess(ProbeMemoryRuntime{Root: profile.Root}, native, profile.Program.SHA256, syscall.SIGKILL, deadline, phase)
	report.ObservationErrors = observations
	if signaled {
		report.Signal = "SIGKILL"
	}
	switch {
	case exitedBefore:
		return report, fmt.Errorf("fault target exited before signal; no signal sent")
	case err != nil:
		return report, err
	}
	confirmed := time.Now().UTC()
	report.ExitConfirmedAt = &confirmed
	return report, nil
}

// checkProbeFaultPhase admits a fault only into a live controller's watch.
// lifecycle.lock must be held by another process, a completed step of this
// epoch must carry the startup receipt hash and the profile facts hash, and the
// newest pending effect receipt must be an unfinished watch-progress.
func checkProbeFaultPhase(anchor *os.File, profile ProbeLifecycleProfile, epoch int, receiptSHA string) error {
	lock, err := openProbeFileAt(anchor, "lifecycle.lock", os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("fault requires a running lifecycle controller")
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err == nil {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		return fmt.Errorf("fault requires a running lifecycle controller")
	} else if !errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("lifecycle controller lock unreadable: %w", err)
	}
	receipts, err := openProbeFileAt(anchor, "receipts", os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("fault requires the controller receipts: %w", err)
	}
	defer receipts.Close()
	names, err := receipts.Readdirnames(1025)
	if err != nil || len(names) > 1024 {
		return fmt.Errorf("controller receipts unreadable or over budget")
	}
	stepPattern := regexp.MustCompile(`^[1-9][0-9]*-[a-z-]+\.complete\.json$`)
	effectPattern := regexp.MustCompile(`^([1-9][0-9]*)-([a-z-]+)-([0-9]{2})-([a-z-]+?)(-repeat[0-9]+)?\.pending\.json$`)
	factsSHA := probeLifecycleFactsSHA(profile)
	launched := false
	var newest []string
	var newestKey [2]uint64
	for _, name := range names {
		if stepPattern.MatchString(name) && !launched {
			raw, err := readInput(filepath.Join(receipts.Name(), name), 1<<20)
			var step ProbeLifecycleStep
			launched = err == nil && json.Unmarshal(raw, &step) == nil && step.Status == "COMPLETED" && step.Epoch == epoch && step.ProfileSHA256 == factsSHA && step.Startup != nil && step.Startup.SHA256 == receiptSHA
		}
		parts := effectPattern.FindStringSubmatch(name)
		if parts == nil {
			continue
		}
		ordinal, _ := strconv.ParseUint(parts[1], 10, 64)
		index, _ := strconv.ParseUint(parts[3], 10, 64)
		if key := [2]uint64{ordinal, index}; newest == nil || key[0] > newestKey[0] || key[0] == newestKey[0] && key[1] > newestKey[1] {
			newest, newestKey = parts, key
		}
	}
	switch {
	case !launched:
		return fmt.Errorf("no completed step of this profile names the fault startup receipt")
	case newest == nil || newest[2] != "watch" || newest[4] != "watch-progress":
		return fmt.Errorf("fault requires the controller's newest effect to be watch-progress")
	}
	nonce := newest[1] + "-" + newest[2]
	effect := strings.TrimSuffix(newest[0], ".pending.json")
	for _, done := range []string{nonce + ".complete.json", effect + ".complete.json"} {
		if _, err := os.Lstat(filepath.Join(receipts.Name(), done)); !os.IsNotExist(err) {
			return fmt.Errorf("fault requires an unfinished watch-progress effect")
		}
	}
	return nil
}

// observeProbeNativeResidue lists any pcsx2-qt process, any Flatpak launcher
// or bwrap sandbox process of the PCSX2 app (port packet rule 7), and any
// listening PCSX2 PINE socket, read from /proc. Each process line carries its
// pid, name and argv, so the index records what was found.
func observeProbeNativeResidue() ([]string, error) {
	residue := []string{}
	// Every live PCSX2 process counts, qualified or not: the selector the
	// lifecycle uses to adopt the emulator, with no build or argv filter.
	matched, unqualified, _ := selectProbeProcesses(ProbeMemoryRuntime{}, nil, "", nil, 0)
	for _, process := range slices.Concat(matched, unqualified) {
		residue = append(residue, fmt.Sprintf("PCSX2 process pid %d argv %q", process.PID, process.Cmdline))
	}
	// The launcher and its sandbox can outlive the emulator. Their names are
	// generic, so only those whose argv names the PCSX2 app id count; one
	// whose argv cannot be read counts too.
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return residue, err
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		name := strings.TrimSpace(string(comm))
		if err != nil || name != "flatpak" && name != "bwrap" {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		argv := strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00")
		switch {
		case os.IsNotExist(err):
		case err != nil:
			residue = append(residue, fmt.Sprintf("%s process pid %d argv unreadable", name, pid))
		case slices.ContainsFunc(argv, func(arg string) bool { return strings.Contains(arg, probeFlatpakAppID) }):
			residue = append(residue, fmt.Sprintf("%s process pid %d argv %q", name, pid, argv))
		}
	}
	sockets, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return residue, err
	}
	pine := regexp.MustCompile(`/pcsx2\.sock(\.[0-9]+)?$`)
	for line := range strings.SplitSeq(string(sockets), "\n") {
		if fields := strings.Fields(line); len(fields) > 7 && pine.MatchString(fields[len(fields)-1]) {
			residue = append(residue, "PINE socket "+fields[len(fields)-1])
		}
	}
	return residue, nil
}

// refuseProbeNativeOwner refuses a launch while the pinned PCSX2 build runs
// or a candidate of it is uncertain, selected from /proc. A Windows block
// never launches here (runProbeLifecycle refuses it first).
func refuseProbeNativeOwner(profile ProbeLifecycleProfile) error {
	if profile.Windows != nil {
		return errProbeWindowsLaunch
	}
	before, uncertain, err := selectProbeProcesses(ProbeMemoryRuntime{}, nil, profile.Program.SHA256, nil, 0)
	if err != nil || len(before) != 0 || len(uncertain) != 0 {
		return errors.Join(fmt.Errorf("the pinned PCSX2 build is already running or uncertain"), err)
	}
	return nil
}
