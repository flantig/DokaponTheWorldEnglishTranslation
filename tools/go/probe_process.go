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
		exited, observations, err := stopProbeProcess(runtime, identity, build, syscall.SIGTERM, deadline)
		exitedBeforeStop = exitedBeforeStop || exited
		observationErrors = append(observationErrors, observations...)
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

// faultProbeNative induces the lifecycle abnormal-exit scenario: exactly one
// SIGKILL through a pidfd to the native emulator named by the running
// controller's startup receipt. It never reaps, flushes or writes under the
// runtime root; the controller detects the exit and owns disposal and recovery.
// A later epoch, an already exited target or any identity difference refuses
// with no signal, so repeating a request cannot signal a second process. An
// error that mentions "exit remains unconfirmed" happened after the signal.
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
	if profile.Flatpak == nil || !filepath.IsAbs(profile.Root) || filepath.Clean(profile.Root) != profile.Root || profile.StopTimeoutMS < 1 {
		return report, fmt.Errorf("fault requires an owned Flatpak lifecycle profile with an absolute root and stop timeout")
	}

	receiptPath := func(epoch int) string {
		return filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.json", epoch))
	}
	if _, err := os.Lstat(receiptPath(request.Epoch + 1)); !os.IsNotExist(err) {
		return report, fmt.Errorf("fault epoch is not the current startup epoch")
	}
	info, err := os.Lstat(receiptPath(request.Epoch))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return report, fmt.Errorf("fault startup receipt must be a private regular file")
	}
	receiptRaw, err := readInput(receiptPath(request.Epoch), 1<<20)
	if err != nil {
		return report, err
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
	card, err := readInput(filepath.Join(profileDir, "PCSX2", "memcards", "probe-slot1.ps2"), 64<<20)
	if err != nil {
		return report, fmt.Errorf("fault requires the private working card: %w", err)
	}

	report = ProbeFaultReport{Version: 1, Session: profile.Session, Epoch: request.Epoch, Native: native, CardSHA256Before: fmt.Sprintf("%x", sha256.Sum256(card)), RequestedAt: time.Now().UTC()}
	deadline := time.Now().Add(time.Duration(profile.StopTimeoutMS) * time.Millisecond)
	exitedBefore, observations, err := stopProbeProcess(ProbeMemoryRuntime{Root: profile.Root}, native, profile.Program.SHA256, syscall.SIGKILL, deadline)
	report.ObservationErrors = observations
	switch {
	case exitedBefore:
		return report, fmt.Errorf("fault target had already exited; no signal sent")
	case err != nil:
		return report, err
	}
	confirmed := time.Now().UTC()
	report.Signal, report.ExitConfirmedAt = "SIGKILL", &confirmed
	return report, nil
}
