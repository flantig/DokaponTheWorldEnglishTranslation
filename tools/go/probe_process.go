package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const probeFlatpakAppID = "net.pcsx2.PCSX2"
const probePINEPort uint16 = 28011

var probePINEDefaultSlot = strconv.Itoa(int(probePINEPort))

// ProbeLifecycleProcesses keeps launcher disposal separate from emulator exit.
// Only Native/Candidates have passed the exact runtime identity contract.
type ProbeLifecycleProcesses struct {
	Budget           *ProbeArtifactBudget
	ArtifactClass    ProbeArtifactClass
	Command          *exec.Cmd
	Launcher         *ProbeProcessRecord
	Native           *ProbeProcessRecord
	Candidates       []ProbeProcessRecord
	Unqualified      []ProbeProcessRecord
	NativeExited     bool
	LauncherReaped   bool
	Launched         bool
	Epoch            int
	CleanupAttempts  int
	Startup          *RegistryInput
	BootstrapPending bool
	PeerSocket       os.FileInfo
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

// terminateProbeProcesses is the sole signal/reap owner for stop and failure
// finalization. Launcher reaping never proves native exit or unlocks card writes.
func terminateProbeProcesses(state *ProbeLifecycleProcesses, runtime ProbeMemoryRuntime, build string, timeout time.Duration, retiredPad *ProbeArtifactClaim) (exitedBeforeStop bool, result error) {
	// Only the completed pad owner can acknowledge this unlink, before any writer
	// inventories the missing socket. The caller has received padDone first.
	if retiredPad != nil && retiredPad.ExpectedInfo != nil {
		path := filepath.Join(runtime.Root, "pad.sock")
		if retiredPad.ID != "native:"+path || retiredPad.Path != path || retiredPad.Class != probeArtifactNative || retiredPad.MaxFinalBytes != 0 || retiredPad.ExpectedInfo.Mode()&os.ModeSocket == 0 || state.ArtifactClass != probeArtifactFinalizer {
			result = fmt.Errorf("pad socket retirement is not its finalization witness")
		} else if state.Budget != nil {
			state.Budget.finalizing = true
			result = accountProbeArtifacts(state.Budget, probeArtifactRelease, []ProbeArtifactClaim{*retiredPad})
			if result == nil {
				*retiredPad = ProbeArtifactClaim{}
			}
		} else {
			result = fmt.Errorf("pad socket retirement lacks its owning artifact budget")
		}
	}
	if !state.Launched || state.NativeExited && state.LauncherReaped && len(state.Unqualified) == 0 {
		return false, result
	}
	if strings.HasPrefix(runtime.Provenance, "synthetic_") {
		return false, fmt.Errorf("synthetic process facts never authorize signaling")
	}
	if goruntime.GOOS != "linux" || goruntime.GOARCH != "amd64" {
		return false, fmt.Errorf("stable process signaling requires the qualified Linux amd64 ABI")
	}
	state.CleanupAttempts++
	deadline := time.Now().Add(timeout)
	known := append([]ProbeProcessRecord{}, state.Candidates...)
	if state.Native != nil {
		known = append(known, *state.Native)
	}
	seen := map[string]bool{}
	remaining := []ProbeProcessRecord{}
	observationErrors := []string{}
	for _, identity := range known {
		key := fmt.Sprintf("%d:%d", identity.PID, identity.Starttime)
		if seen[key] {
			continue
		}
		seen[key] = true
		// pidfd_open binds before revalidation; never fall back to a numeric PID.
		descriptor, _, openErr := syscall.Syscall(434, uintptr(identity.PID), 0, 0)
		if openErr != 0 {
			if openErr == syscall.ESRCH {
				_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
				if errors.Is(err, os.ErrProcessDone) {
					exitedBeforeStop = true
					continue
				}
			}
			remaining = append(remaining, identity)
			result = errors.Join(result, fmt.Errorf("stable native handle unavailable: %w", openErr))
			continue
		}
		_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
		if errors.Is(err, os.ErrProcessDone) {
			_ = syscall.Close(int(descriptor))
			exitedBeforeStop = true
			continue
		}
		if err != nil {
			_ = syscall.Close(int(descriptor))
			remaining = append(remaining, identity)
			result = errors.Join(result, err)
			continue
		}
		_, _, signalErr := syscall.Syscall6(424, descriptor, uintptr(syscall.SIGTERM), 0, 0, 0, 0)
		_ = syscall.Close(int(descriptor))
		if signalErr != 0 && signalErr != syscall.ESRCH {
			remaining = append(remaining, identity)
			result = errors.Join(result, signalErr)
			continue
		}
		stopped := false
		var lastObservationError error
		for time.Now().Before(deadline) {
			_, err := observeProbeProcess(runtime, identity.PID, &identity, build)
			if errors.Is(err, os.ErrProcessDone) {
				stopped = true
				break
			}
			if err != nil {
				if lastObservationError == nil || err.Error() != lastObservationError.Error() {
					observationErrors = append(observationErrors, fmt.Sprintf("%d: %v", identity.PID, err))
				}
				lastObservationError = err
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !stopped {
			remaining = append(remaining, identity)
			result = errors.Join(result, lastObservationError, fmt.Errorf("owned native exit remains unconfirmed"))
		}
	}
	state.Candidates = remaining
	if len(known) > 0 && len(remaining) == 0 {
		state.Native = nil
		state.NativeExited = len(state.Unqualified) == 0
	}
	if state.Command != nil && !state.LauncherReaped {
		if !state.NativeExited {
			// This handle is our unreaped direct child, including a wrapper that
			// changed executable. It never grants authority over unknown natives.
			_ = state.Command.Process.Signal(syscall.SIGTERM)
		}
		for time.Now().Before(deadline) {
			var status syscall.WaitStatus
			pid, err := syscall.Wait4(state.Command.Process.Pid, &status, syscall.WNOHANG, nil)
			if err != nil {
				result = errors.Join(result, fmt.Errorf("owned launcher wait failed: %w", err))
				break
			}
			if pid == state.Command.Process.Pid {
				_ = state.Command.Process.Release()
				state.Command = nil
				state.LauncherReaped = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !state.NativeExited || !state.LauncherReaped || len(state.Unqualified) != 0 {
		result = errors.Join(result, fmt.Errorf("native exit and launcher disposal are not both proven"))
	}
	if state.NativeExited && state.LauncherReaped && state.PeerSocket != nil {
		peer := filepath.Join(runtime.Root, "peer.sock")
		current, err := os.Lstat(peer)
		if os.IsNotExist(err) {
			state.PeerSocket = nil
		} else if err != nil {
			result = errors.Join(result, fmt.Errorf("owned PINE socket identity unavailable: %w", err))
		} else if current.Mode()&os.ModeSocket == 0 || !os.SameFile(state.PeerSocket, current) {
			result = errors.Join(result, fmt.Errorf("owned PINE socket identity changed before cleanup"))
		} else if err := os.Remove(peer); err != nil {
			result = errors.Join(result, fmt.Errorf("owned PINE socket cleanup failed: %w", err))
		} else {
			state.PeerSocket = nil
		}
	}
	detail, _ := json.Marshal(map[string]any{"native_exited": state.NativeExited, "launcher_reaped": state.LauncherReaped, "remaining_owned": state.Candidates, "unqualified": state.Unqualified, "post_signal_observation_errors": observationErrors, "error": fmt.Sprint(result)})
	if state.Budget != nil && state.NativeExited && state.LauncherReaped {
		peer := filepath.Join(runtime.Root, "peer.sock")
		if _, granted := state.Budget.NativeFiles[peer]; granted {
			if _, err := os.Lstat(peer); os.IsNotExist(err) {
				delete(state.Budget.NativeFiles, peer)
				claim := ProbeArtifactClaim{ID: "native:" + peer, Path: peer, Class: probeArtifactNative}
				// Retain exposure after ordinary exhaustion. The finalizer writer
				// still rechecks all authority, and card flush must remain possible.
				if !state.Budget.ordinaryExceeded {
					result = errors.Join(result, accountProbeArtifacts(state.Budget, probeArtifactRelease, []ProbeArtifactClaim{claim}))
				}
			}
		}
	}
	path := filepath.Join(runtime.Root, fmt.Sprintf("cleanup-epoch-%d-%d.json", state.Epoch, state.CleanupAttempts))
	if err := writeProbeArtifact(state.Budget, state.ArtifactClass, path, bytes.NewReader(detail), int64(len(detail)), fmt.Sprintf("%x", sha256.Sum256(detail)), 0600); err != nil {
		result = errors.Join(result, err)
	}
	return exitedBeforeStop, result
}
