package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const probeControllerCutoff = "controller work deadline reached; orderly stop reserved"

// probeWatchPINEWindow bounds how long a watch keeps retrying a live owned
// emulator whose PINE does not answer, about the campaign driver's six tries.
var probeWatchPINEWindow = 40 * time.Second // A variable only so tests can shorten it.

const probePINEUnreachable = "owned PINE unreachable through the bounded watch retry window"

// probePINEBackoffCap caps the PINE retry backoff (2 s, 4 s, ... per retry).
const probePINEBackoffCap = 10 * time.Second

// probeUIRetryBackoff is the single wait before retrying a timed-out scenario
// or intro UI read.
var probeUIRetryBackoff = 2 * time.Second // A variable only so tests can shorten it.

// probeObservationPINEWindow bounds a status or verify read's timeout retries
// to one capped backoff step: 3 retries, about 12 s of waits, past the 0.3 to
// 3.9 s PINE stalls measured under load and a quarter of the watch's window.
// The step deadline still bounds it (a 10 s non-native deadline admits 2).
var probeObservationPINEWindow = probePINEBackoffCap // A variable only so tests can shorten it.

// probeObservationPINEUnreachable prefixes refusals when a status, verify or
// scenario/intro UI read exhausts its bounded PINE timeout retries.
const probeObservationPINEUnreachable = "owned observation failed through the bounded PINE retry window"

// probeCapturePreReadTimeout is the reason prefix of a capture pre-read
// whose reply missed the read deadline (owner decision 2026-12-05, after
// gate 2 ended on one such read under load).
const probeCapturePreReadTimeout = "capture pre-read timed out"

// probeTransientCaptureFailures are capture failure reasons (prefixes) a long
// run outlives: they count as capture errors, and only the 120s successful
// capture gap ends the run. Identity and authority refusals stay fatal. A
// missed snapshot deadline is not listed: the sampler still refuses it.
var probeTransientCaptureFailures = []string{
	probeCapturePreReadTimeout, // Counted apart, with the longest gap it caused.
	"capture lock timeout",
	"capture pre-read: probe memory read failed", // A PINE REFUSED reply, not an identity refusal.
	"capture lacks known source frame tags",
	"capture backend connection failed",
}

// bound keeps the original local limit for routes without a controller budget.
func (timing *ProbeLifecycleTiming) bound(local time.Time) time.Time {
	if timing != nil && timing.workDeadline.Before(local) {
		return timing.workDeadline
	}
	return local
}

// expired is checked at work admission points. STOP and disposal never use it.
// The wall cutoff is compared without the monotonic reading, so time the host
// spent asleep still counts against an outer wall deadline. A recorded
// interruption expires the work window at once.
func (timing *ProbeLifecycleTiming) expired(now time.Time) bool {
	if timing == nil {
		return false
	}
	interrupted := timing.interruption != nil && timing.interruption.Load() != nil
	if !interrupted && now.Before(timing.workDeadline) && (timing.wallCutoff.IsZero() || now.Round(0).Before(timing.wallCutoff)) {
		return false
	}
	timing.WorkExpired = true
	return true
}

// snapshot observes one monotonic instant without changing the live cutoff.
func (timing ProbeLifecycleTiming) snapshot(started, cleanupStarted time.Time) *ProbeLifecycleTiming {
	now := time.Now()
	timing.workDeadline, timing.wallCutoff, timing.interruption = time.Time{}, time.Time{}, nil
	timing.ElapsedNS = now.Sub(started).Nanoseconds()
	if !cleanupStarted.IsZero() {
		timing.CleanupNS += now.Sub(cleanupStarted).Nanoseconds()
	}
	timing.Overrun = timing.ElapsedNS >= (time.Duration(timing.LimitSeconds) * time.Second).Nanoseconds()
	return &timing
}

// waitProbeFrame preserves the caller's original monotonic wait barrier while
// servicing the same cooperative tick. Acquisition work can extend a wait, never
// shorten it; absent/unadmitted sampling retains the historical sleep behavior.
// Without a sampler, a controller cutoff (the outer wall deadline) still bounds
// the wait outside STOP, so frameless sessions stop work at the same instant.
func waitProbeFrame(profile ProbeLifecycleProfile, journal *ProbeEventJournal, state *ProbeFrameRun, duration time.Duration) error {
	if state == nil || state.Finalizing {
		var cutoff *ProbeLifecycleTiming
		if state == nil && journal != nil && !journal.Finalizing {
			cutoff = journal.timing
		}
		time.Sleep(time.Until(cutoff.bound(time.Now().Add(duration))))
		if cutoff.expired(time.Now()) {
			return fmt.Errorf(probeControllerCutoff)
		}
		return nil
	}
	var timing *ProbeLifecycleTiming
	if journal != nil {
		timing = journal.timing
	}
	deadline := timing.bound(time.Now().Add(duration))
	if !state.Ready {
		time.Sleep(time.Until(deadline))
		if timing.expired(time.Now()) {
			return fmt.Errorf(probeControllerCutoff)
		}
		return nil
	}
	for time.Now().Before(deadline) {
		if err := sampleProbeFrame(profile, journal, state, time.Now()); err != nil {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		wait := remaining
		due := time.Until(state.NextWake)
		if due <= 0 {
			continue
		}
		wait = min(wait, due)
		time.Sleep(wait)
	}
	return sampleProbeFrame(profile, journal, state, time.Now())
}

// sampleProbeFrame is one cooperative tick, shared by lifecycle wait sites.
// It never waits for a schedule or restarts a process. Successful acquisition is
// health even when filtered; retained state advances only in publishProbeFrame.
// Finalization reuses the same capture-gap policy without acquiring or publishing.
func sampleProbeFrame(profile ProbeLifecycleProfile, journal *ProbeEventJournal, state *ProbeFrameRun, now time.Time) error {
	if state != nil && !state.Finalizing && journal != nil && journal.timing.expired(now) {
		return fmt.Errorf(probeControllerCutoff)
	}
	if profile.Frames == nil || state == nil || state.Started.IsZero() && !state.Finalizing {
		return nil
	}
	var failure error
	attempted, cutoff := false, false
	for {
		if state.Summary.Failure != "" {
			failure = fmt.Errorf("frame sampler already failed: %s", state.Summary.Failure)
			break
		}
		if !state.Finalizing && now.Sub(state.Started) >= time.Duration(state.Policy.MaxRunSeconds)*time.Second {
			failure = fmt.Errorf("frame sampler run-time budget exhausted")
			break
		}
		if state.Finalizing && state.Summary.EpochCaptures == 0 && state.Summary.SamplingEnded == "" {
			failure = fmt.Errorf("frame sampler lacks a successful capture in the final epoch")
			break
		}
		// After a clean end of sampling no capture is due, so no gap can grow.
		if (state.Ready || state.Finalizing) && state.Summary.SamplingEnded == "" {
			anchor := state.EpochStarted
			if state.LastSample.After(anchor) {
				anchor = state.LastSample
			}
			gap := now.Sub(anchor).Seconds()
			if state.Finalizing {
				// The stopped-epoch observation is saved with its completed stop.
				// Replay must check that fact, not the wall clock of a later run.
				if state.Summary.FinalCaptureGapSeconds == nil && !state.Started.IsZero() {
					state.Summary.FinalCaptureGapSeconds = &gap
				}
				if state.Summary.FinalCaptureGapSeconds == nil || *state.Summary.FinalCaptureGapSeconds < 0 {
					failure = fmt.Errorf("frame sampler final capture gap is unavailable")
					break
				}
				gap = *state.Summary.FinalCaptureGapSeconds
			}
			if gap > probeCaptureGapSeconds {
				failure = fmt.Errorf("frame sampler successful capture gap exceeded%ds", probeCaptureGapSeconds)
				break
			}
		}
		if state.Finalizing {
			break
		}
		storageDue := !now.Before(state.NextStorage)
		healthDue := !now.Before(state.NextHealth)
		captureDue := state.Ready && state.Summary.SamplingEnded == "" && !state.OrdinaryCaptureInhibited && !now.Before(state.NextAttempt)
		if !storageDue && !healthDue && !captureDue {
			break
		}
		if state.Budget == nil || journal == nil || journal.Budget != state.Budget {
			failure = fmt.Errorf("frame sampler lacks its admitted accounting/journal owner")
			break
		}
		if err := accountProbeArtifacts(state.Budget, probeArtifactReserve, nil); err != nil {
			failure = err
			break
		}
		if storageDue {
			paths := []string{profile.Root, state.Runtime.Snapshots, filepath.Dir(state.CardPath)}
			minimum, err := observeProbeStorage(state.Budget, paths)
			if err != nil || minimum < 2<<30 {
				failure = fmt.Errorf("frame sampler storage unavailable or below2GiB reserve: %v", err)
				break
			}
			state.NextStorage = time.Now().Add(10 * time.Second)
		}
		if healthDue {
			event, _ := json.Marshal(map[string]any{"event": "go-frame-health", "event_id": len(journal.Events) + 1, "time": time.Now().UTC().Format("2006-01-02T15:04:05-0700"), "elapsed_s": now.Sub(state.Started).Seconds(), "frames": state.Summary, "artifact_audits": state.Budget.audits, "forced_audits": state.Budget.forcedAudits, "longest_audit_ms": state.Budget.longestAudit.Milliseconds()})
			if _, err := publishProbeEvent(profile.Root, journal, event); err != nil {
				failure = err
				break
			}
			state.Summary.HealthEvents++
			state.NextHealth = time.Now().Add(10 * time.Second)
		}
		if !captureDue {
			break
		}
		if state.Summary.SelectedCommits+state.Summary.CheckpointCommits >= state.Policy.MaxRetainedFrames {
			// The cap ends sampling cleanly; the watch and the run go on.
			state.Summary.SamplingEnded = "retained-frame cap reached"
			event, _ := json.Marshal(map[string]any{"event": "go-frame-sampling-ended", "event_id": len(journal.Events) + 1, "time": now.UTC().Format("2006-01-02T15:04:05-0700"), "reason": state.Summary.SamplingEnded, "frames": state.Summary.SelectedCommits})
			if _, err := publishProbeEvent(profile.Root, journal, event); err != nil {
				failure = err
			}
			break
		}
		captureID := fmt.Sprintf("frame-e%d-a%d", state.Summary.Epoch, state.Summary.Attempts+1)
		claim := ProbeArtifactClaim{ID: "native:" + captureID, Path: state.Runtime.Snapshots, Class: probeArtifactNative, MaxFinalBytes: 16 << 20}
		if err := accountProbeArtifacts(state.Budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
			failure = err
			break
		}
		state.NativeSlot = &claim
		releaseNativeSlot := func() error {
			claim.ExpectedInfo = state.Budget.SnapshotRoots[state.Runtime.Snapshots]
			if err := accountProbeArtifacts(state.Budget, probeArtifactRelease, []ProbeArtifactClaim{claim}); err != nil {
				return err
			}
			state.NativeSlot = nil
			return nil
		}
		event, _ := json.Marshal(map[string]any{"event": probeOrdinaryFrameEventKind, "event_id": len(journal.Events) + 1, "checkpoint": 0, "capture_id": captureID, "time": time.Now().UTC().Format("2006-01-02T15:04:05-0700")})
		published, err := publishProbeEvent(profile.Root, journal, event)
		if err != nil {
			failure = err
			break
		}
		memory := ProbeMemoryBundle{Version: 1, SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", Admission: state.Admission, BuildSHA256: profile.Program.SHA256}
		for index, field := range []struct {
			Opcode  uint8
			Address uint32
		}{{1, 0x56581c}, {1, 0x56b598}, {0, 0x56b18c}} {
			opcode, address := field.Opcode, field.Address
			memory.Requests = append(memory.Requests, ProbeMemoryRequest{ID: fmt.Sprintf("tag%d", index), Opcode: &opcode, Address: &address})
		}
		memory.Decoders = []ProbeMemoryDecoder{{ID: "source-tags", Kind: "frame_tags", Requests: []string{"tag0", "tag1", "tag2"}}}
		memoryRaw, _ := json.Marshal(memory)
		plan := ProbeCaptureProfile{Version: 1, SourceSHA256: memory.SourceSHA256, PadSourceSHA256: "1c1dab832d28026ad960eeb9d08e19c5ab40e00f9c30517aadc906921c555a36", Memory: memoryRaw, CaptureID: captureID, EventID: len(journal.Events), Checkpoint: 0, LogOffset: published.Offset, LogBytes: len(published.Data), LogSHA256: fmt.Sprintf("%x", sha256.Sum256(published.Data)), MaxSnapshotFiles: 256, MaxImageBytes: 16 << 20, MaxPixels: 1 << 20, MaxRetainedFiles: 2, MaxRetainedBytes: 20 << 20, LockTimeoutMS: 10000, CaptureTimeoutMS: 10000}
		if profile.PadBackend == "private-x11" {
			plan.TriggerBackend = "private-x11"
			plan.PadSourceSHA256 = fmt.Sprintf("%x", sha256.Sum256(probePadLayout))
		}
		planRaw, _ := json.Marshal(plan)
		runtimeRaw, _ := json.Marshal(state.Runtime)
		state.Summary.Attempts++
		attempted = true
		var sample ProbeFrameSample
		receipt, captureErr := captureProbeEvidence(planRaw, runtimeRaw, &sample, state.Budget, journal.timing)
		completed := time.Now()
		if !receipt.ManagedPineAt.IsZero() {
			state.LastPine = receipt.ManagedPineAt
			elapsed := state.LastPine.Sub(state.Started).Seconds()
			state.Summary.LastPineSeconds = &elapsed
		} else if receipt.ManagedPineAttempted {
			state.Summary.PineErrors++
		}
		if captureErr != nil || receipt.Status != "SAMPLED" {
			var transient bool
			cutoff, transient = classifyProbeCaptureFailure(receipt)
			if !cutoff {
				state.Summary.CaptureErrors++
			}
			if transient {
				if strings.HasPrefix(receipt.Reason, probeCapturePreReadTimeout) {
					state.Summary.PreReadTimeouts++
					if state.TimeoutGap.IsZero() {
						// The same anchor as the 120 s gap rule above.
						state.TimeoutGap = state.EpochStarted
						if state.LastSample.After(state.TimeoutGap) {
							state.TimeoutGap = state.LastSample
						}
					}
					state.Summary.TimeoutGapSeconds = max(state.Summary.TimeoutGapSeconds, completed.Sub(state.TimeoutGap).Seconds())
				}
				// The native slot is released only if no snapshot was born, so
				// a PNG written into the slot still ends the run as before.
				if err := releaseNativeSlot(); err != nil {
					failure = fmt.Errorf("frame sampler capture %s: native slot release: %w", receipt.Reason, err)
					break
				}
				break
			}
			if receipt.ManagedFailure != probeCaptureObservation {
				failure = fmt.Errorf("frame sampler capture %s: %s: %v", receipt.ManagedFailure, receipt.Reason, captureErr)
				// The run ends here, so the journal keeps what the cause needs.
				event, _ := json.Marshal(probeCaptureFailureFacts(state, receipt, captureID, completed, len(journal.Events)+1))
				if _, err := publishProbeEvent(profile.Root, journal, event); err != nil {
					failure = fmt.Errorf("%w (failure event: %v)", failure, err)
				}
				break
			}
			// Only a fully verified observation may release an unlinked input
			// or adopt its preserved native PNG.
			if receipt.Snapshot == "" || receipt.ImageSHA256 == "" {
				failure = fmt.Errorf("frame sampler observation has no verified native input")
				break
			}
			if !receipt.SnapshotPreserved {
				if err := releaseNativeSlot(); err != nil {
					failure = fmt.Errorf("frame sampler observation %s: native slot release: %w", receipt.Reason, err)
					break
				}
				break
			}
			path := filepath.Join(state.Runtime.Snapshots, receipt.Snapshot)
			info, statErr := os.Lstat(path)
			if statErr != nil {
				failure = statErr
				break
			}
			claim.Path, claim.ExpectedInfo, claim.ExpectedSHA256 = path, info, receipt.ImageSHA256
			if err := accountProbeArtifacts(state.Budget, probeArtifactCommit, []ProbeArtifactClaim{claim}); err != nil {
				failure = err
				break
			}
			state.NativeSlot = nil
			break
		}
		if !state.TimeoutGap.IsZero() {
			state.Summary.TimeoutGapSeconds = max(state.Summary.TimeoutGapSeconds, completed.Sub(state.TimeoutGap).Seconds())
			state.TimeoutGap = time.Time{}
		}
		state.LastSample = completed
		state.Summary.SampleSuccesses++
		state.Summary.EpochCaptures++
		elapsed := completed.Sub(state.Started).Seconds()
		state.Summary.LastSampleSeconds = &elapsed
		if err := releaseNativeSlot(); err != nil {
			failure = err
			break
		}
		mean := float64(999)
		if len(state.Previous) != 0 {
			_, mean, err = compareProbeFrames(sample.Sample, state.Previous)
			if err != nil {
				failure = err
				break
			}
		}
		state.Summary.LastMean = &mean
		if mean >= 1 {
			state.LastVisual = completed
			visual := completed.Sub(state.Started).Seconds()
			state.Summary.LastVisualSeconds = &visual
		}
		minChange := 2.0
		if state.Policy.MinChange != nil {
			minChange = *state.Policy.MinChange
		}
		if mean < minChange {
			break
		}
		if err := publishProbeFrame(profile, journal, state, sample, receipt, completed); err != nil {
			failure = err
		}
		break
	}
	// A refusal ends sampling with its facts; the lifecycle goes on to finalize.
	if reported, err := reportProbeArtifactRefusals(profile.Root, journal, state); failure == nil && (reported != 0 || err != nil) {
		failure = errors.Join(fmt.Errorf("frame sampler stopped: %s", state.Summary.Failure), err)
	}
	if attempted {
		state.NextAttempt = time.Now().Add(state.Policy.captureInterval())
	}
	state.NextWake = state.Started.Add(time.Duration(state.Policy.MaxRunSeconds) * time.Second)
	if journal != nil && !state.Finalizing {
		state.NextWake = journal.timing.bound(state.NextWake)
	}
	wakes := []time.Time{state.NextHealth, state.NextStorage}
	if !state.OrdinaryCaptureInhibited {
		wakes = append(wakes, state.NextAttempt)
	}
	for _, due := range wakes {
		if !due.IsZero() && due.Before(state.NextWake) {
			state.NextWake = due
		}
	}
	if failure != nil {
		state.Summary.Status = "UNKNOWN"
		if state.Summary.Failure == "" {
			state.Summary.Failure = failure.Error()
		}
	}
	// After the same bookkeeping as any tick, the cutoff stops work without a
	// failure. A failed native-slot release (or a refusal report) set failure
	// above, and that failure takes precedence over the cutoff.
	if failure == nil && cutoff {
		return fmt.Errorf(probeControllerCutoff)
	}
	return failure
}

// classifyProbeCaptureFailure sorts a capture that did not sample. The flagged
// controller cutoff (set only by captureProbeEvidence's admission check) is the
// orderly stop: transient, so the native slot is released, and no capture error.
// Listed reason prefixes are transient too; anything else ends the sampler.
func classifyProbeCaptureFailure(receipt ProbeCaptureReceipt) (cutoff, transient bool) {
	if receipt.ManagedCutoff {
		return true, true
	}
	return false, slices.ContainsFunc(probeTransientCaptureFailures, func(prefix string) bool {
		return strings.HasPrefix(receipt.Reason, prefix)
	})
}

// probeCaptureFailureFacts is the go-frame-capture-failure journal event for a
// capture failure that ends the sampler (for example a missed snapshot
// deadline). It records the cause and the state around it: frame index, ages
// of the last sample and PINE answer, sampler flags, the emulator's liveness
// by signal 0 and the snapshot folder's entry count. Read errors are recorded
// as text, never raised: the run is already ending for the capture failure.
func probeCaptureFailureFacts(state *ProbeFrameRun, receipt ProbeCaptureReceipt, captureID string, now time.Time, eventID int) map[string]any {
	age := func(at time.Time) any {
		if at.IsZero() {
			return nil
		}
		return now.Sub(at).Seconds()
	}
	alive := "unknown"
	if receipt.PID > 0 {
		alive = "alive"
		process, err := os.FindProcess(receipt.PID)
		if err == nil {
			err = process.Signal(syscall.Signal(0))
		}
		if err != nil {
			alive = err.Error()
		}
	}
	entries, err := os.ReadDir(state.Runtime.Snapshots)
	snapshots := any(len(entries))
	if err != nil {
		snapshots = err.Error()
	}
	return map[string]any{
		"event": "go-frame-capture-failure", "event_id": eventID, "time": now.UTC().Format("2006-01-02T15:04:05-0700"),
		"capture_id": captureID, "reason": receipt.Reason, "failure_kind": string(receipt.ManagedFailure),
		"frame_index": state.Summary.SelectedCommits + 1, "attempt": state.Summary.Attempts, "elapsed_s": now.Sub(state.Started).Seconds(),
		"last_sample_age_s": age(state.LastSample), "last_selected_age_s": age(state.LastSelected), "last_pine_age_s": age(state.LastPine),
		"pine_attempted": receipt.ManagedPineAttempted, "pine_answered": !receipt.ManagedPineAt.IsZero(),
		"emulator_pid": receipt.PID, "emulator": alive, "snapshot_entries": snapshots, "snapshot": receipt.Snapshot,
		"finalizing": state.Finalizing, "ordinary_capture_inhibited": state.OrdinaryCaptureInhibited,
		"capture_errors": state.Summary.CaptureErrors, "pine_errors": state.Summary.PineErrors,
	}
}
