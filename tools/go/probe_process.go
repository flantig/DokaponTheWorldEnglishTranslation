package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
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
	Exits            []ProbeExitStatus
	// ForcedEnd records that Windows STOP terminated the owned emulator in
	// this epoch, which leaves its last card write unproven.
	ForcedEnd bool
}

// probeExitedError is the stale-identity error for an owned process seen as a
// zombie. It carries the exit status read from /proc and still matches
// os.ErrProcessDone, with the same message as the plain stale error.
type probeExitedError struct {
	Exit ProbeExitStatus
}

func (e *probeExitedError) Error() string {
	return "probe runtime process identity is stale: " + os.ErrProcessDone.Error()
}

func (e *probeExitedError) Unwrap() error { return os.ErrProcessDone }

// probeTestForcedEnd exists only for tests and is nil in production. When it
// returns true for an identity that STOP ended, terminateProbeProcesses
// records a forced end, as a Windows STOP that had to end the emulator
// through its handle does, so lifecycle tests on any platform reach the
// forced-end rules with the fixture child.
var probeTestForcedEnd func(ProbeProcessRecord) bool

// terminateProbeProcesses owns process retirement for STOP and failure cleanup.
// exitedBeforeStop means at least one candidate had already exited and can be
// true alongside an error. Card writes require both native exit and launcher reap.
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
	if goruntime.GOOS == "linux" && goruntime.GOARCH != "amd64" {
		return false, fmt.Errorf("stable process signaling requires the qualified Linux amd64 ABI")
	}
	state.CleanupAttempts++
	deadline := time.Now().Add(timeout)
	known := append([]ProbeProcessRecord{}, state.Candidates...)
	if state.Native != nil {
		known = append(known, *state.Native)
	}
	if state.Command != nil {
		runtime.Process = state.Command.Process
	}
	type lifetime struct {
		pid     int
		birth   uint64
		windows bool
	}
	seen := map[lifetime]bool{}
	remaining := []ProbeProcessRecord{}
	observationErrors := []string{}
	closeSkipped := []string{}
	for _, identity := range known {
		key := lifetime{pid: identity.PID, birth: identity.Starttime}
		if identity.Windows != nil {
			key.windows = true
			key.birth = identity.Windows.CreationFILETIME
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		// Only a Windows STOP can end the emulator by force; it says so first.
		var preForce func() error
		if identity.Windows != nil {
			preForce = func() error {
				state.ForcedEnd = true
				return nil
			}
		}
		exited, _, observations, err := stopProbeProcess(runtime, identity, build, syscall.SIGTERM, deadline, preForce)
		if err == nil && probeTestForcedEnd != nil && probeTestForcedEnd(identity) {
			state.ForcedEnd = true
		}
		exitedBeforeStop = exitedBeforeStop || exited
		// A Windows STOP reports only why it skipped WM_CLOSE.
		if identity.Windows != nil {
			closeSkipped = append(closeSkipped, observations...)
		} else {
			observationErrors = append(observationErrors, observations...)
		}
		if err != nil {
			remaining = append(remaining, identity)
			result = errors.Join(result, err)
		}
	}
	state.Candidates = remaining
	if len(known) > 0 && len(remaining) == 0 {
		state.Native = nil
		state.NativeExited = len(state.Unqualified) == 0
	}
	if err := reapProbeLauncher(state, deadline); err != nil {
		result = errors.Join(result, err)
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
	facts := map[string]any{"native_exited": state.NativeExited, "launcher_reaped": state.LauncherReaped, "remaining_owned": state.Candidates, "unqualified": state.Unqualified, "post_signal_observation_errors": observationErrors, "error": fmt.Sprint(result)}
	if state.ForcedEnd {
		facts["forced_end"] = true
	}
	if len(closeSkipped) != 0 {
		facts["close_skipped"] = closeSkipped
	}
	detail, _ := json.Marshal(facts)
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

// errProbeExitUnconfirmed marks a signal that was delivered while the native
// exit was not observed before the deadline.
var errProbeExitUnconfirmed = errors.New("owned native exit remains unconfirmed")
