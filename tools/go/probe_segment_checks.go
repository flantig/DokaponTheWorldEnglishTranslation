package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// checkProbeStory is the story segment check, shared by the sequence runner
// and the criteria verdict. The source lifecycle completed every request, its
// finish checkpoint passes and independently replays, the owned process exit
// is confirmed after stop, and the private postflush card equals the stop
// step's hash. It returns the finish step and those card bytes for the carry,
// or the reason the story does not qualify.
func checkProbeStory(profile ProbeLifecycleProfile, recipe string, result ProbeLifecycleReport, runErr error) (story *ProbeLifecycleStep, card []byte, reason string) {
	if runErr != nil || result.Status != "COMPLETED" || len(result.Steps) != len(profile.Requests) {
		return nil, nil, "source lifecycle failed or incomplete"
	}
	for position := range result.Steps {
		step := &result.Steps[position]
		if step.Status != "COMPLETED" {
			return nil, nil, "sequence has a refused/unknown effect"
		}
		if step.Request.Operation == "finish" {
			story = step
		}
	}
	stop := result.Steps[len(result.Steps)-1]
	if story == nil || story.Evidence == nil || story.Checkpoint == nil || story.Checkpoint.Status != "PASS" || stop.Request.Operation != "stop" || stop.CardAfter == "" || stop.Owned == nil {
		return nil, nil, "sequence lacks actual terminal/checkpoint/stopped-card evidence"
	}
	if _, err := observeProbeProcess(ProbeMemoryRuntime{}, stop.Owned.PID, stop.Owned, profile.Program.SHA256); !errors.Is(err, os.ErrProcessDone) {
		return nil, nil, "owned process exit is unconfirmed after stop"
	}
	evidenceRaw, err := readInput(story.Evidence.Path, 4<<20)
	if err != nil || int64(len(evidenceRaw)) != story.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(evidenceRaw)) != story.Evidence.SHA256 {
		return nil, nil, "final story evidence hash differs"
	}
	var storyBundle ProbeEvidenceBundle
	if json.Unmarshal(evidenceRaw, &storyBundle) != nil || storyBundle.Story == nil || storyBundle.Story.Phase != "complete" || storyBundle.Story.TerminalEventID < 1 || storyBundle.Story.Recipe != recipe {
		return nil, nil, "sequence lacks final source story scope"
	}
	qualified, err := reportProbeEvidence(evidenceRaw)
	if err != nil || qualified.Status != "PASS" || !reflect.DeepEqual(qualified, *story.Checkpoint) {
		return nil, nil, "final source report does not independently qualify"
	}
	cardPath := filepath.Join(profile.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2")
	info, err := os.Lstat(cardPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, "postflush card unavailable"
	}
	_, links, _, authorityErr := probeFileAuthority(cardPath, info, probeLinkCount)
	if authorityErr != nil || links != 1 {
		return nil, nil, "postflush card is aliased"
	}
	card, err = readInput(cardPath, 64<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != stop.CardAfter {
		return nil, nil, "actual postflush card hash differs"
	}
	return story, card, ""
}

// probeSegmentOperations pins the request order of the segment kinds whose
// recipe is fixed: the .05 packet Part 4 scenarios and the Part 2 S0 recipe.
var probeSegmentOperations = map[string][]string{
	"lifecycle-a": {"resume", "pause", "unpause", "load-saved", "select-saved-file", "warm", "load-saved", "cold", "load-saved", "restore-saved", "stop"},
	"lifecycle-d": {"resume", "cold", "pause", "unpause", "unpause", "stop"},
	"lifecycle-b": {"resume", "load-saved", "watch", "stop", "recover", "load-saved", "watch", "stop", "recover"},
	"lifecycle-c": {"resume", "watch", "stop", "recover", "stop"},
	"bundle-s0":   {"initial", "newgame", "prepare-scenario", "warm-load", "prepare-load", "resave", "warm-load", "load", "cold-load", "load", "restore", "stop"},
}

// probeSegmentLimitSeconds is the .05 Part 5 bound on the controller limit.
var probeSegmentLimitSeconds = map[string]uint64{"lifecycle-a": 400, "lifecycle-b": 400, "lifecycle-c": 400, "lifecycle-d": 400}

// probeSegmentUnknownOnMismatch names the operations whose unexpected outcome
// leaves the segment UNKNOWN instead of FAIL. .05 Part 5: a B watch that ends
// OBSERVED or a failed load-saved makes B INCOMPLETE, never retried.
var probeSegmentUnknownOnMismatch = map[string][]string{"lifecycle-b": {"watch", "load-saved"}}

// probeCampaignFreeBytes is the rig check's disk floor (plan N10).
const probeCampaignFreeBytes = 40 << 30

// add records one finding. FAIL beats UNKNOWN, and either beats PASS.
func (verdict *ProbeSegmentVerdict) add(status, reason string) {
	if status == "FAIL" || verdict.Status == "PASS" {
		verdict.Status = status
	}
	verdict.Reasons = append(verdict.Reasons, reason)
}

// checkProbeSegment is the one segment check the scheduler and the criteria
// verdict both call. Each step is compared with its expect entry (plan N1):
// an unexpected UNKNOWN, or a step that never ran, makes the segment
// UNKNOWN; any other mismatch makes it FAIL; FAIL beats UNKNOWN. A required
// UNKNOWN (B's stalled watch, C's exit watch) is expected and passes. The
// common checks always run; the kind's own checks run only on a clean step
// comparison, so a refused step is not reported twice.
func checkProbeSegment(spec ProbeSegmentSpec, run ProbeSegmentRun) ProbeSegmentVerdict {
	verdict := ProbeSegmentVerdict{Status: "PASS"}
	if run.Blocked != "" {
		verdict.add("UNKNOWN", "dependency "+run.Blocked+" did not pass")
		return verdict
	}
	if run.Halt != "" {
		verdict.add("FAIL", "the campaign halted here: "+run.Halt)
	}
	switch spec.Kind {
	case "rig":
		if run.Error != "" {
			verdict.add("UNKNOWN", "rig observation: "+run.Error)
		}
		if run.FreeBytes < probeCampaignFreeBytes {
			verdict.add("FAIL", "free disk is below the 40 GiB floor")
		}
		if len(run.Residual) != 0 {
			verdict.add("FAIL", fmt.Sprintf("residual emulator process or socket: %v", run.Residual))
		}
		return verdict
	case "bundle-s0b":
		switch qualified := run.Qualifier; {
		case run.Error != "":
			verdict.add("FAIL", "bundle assembly: "+run.Error)
		case qualified == nil:
			verdict.add("UNKNOWN", "bundle assembly left no qualifier report")
		case qualified.ResumeStatus != "QUALIFIED_SAVED_FACTS" || qualified.ResumeNextInterval == nil:
			verdict.add("FAIL", "bundle qualifier did not report QUALIFIED_SAVED_FACTS")
		}
		return verdict
	}
	if run.Report == nil || run.Profile == nil {
		verdict.add("UNKNOWN", "segment left no lifecycle report")
		return verdict
	}
	report, profile := *run.Report, *run.Profile
	operations := []string{}
	for _, request := range profile.Requests {
		operations = append(operations, request.Operation)
	}
	if fixed := probeSegmentOperations[spec.Kind]; fixed != nil && !slices.Equal(operations, fixed) {
		verdict.add("FAIL", "request order differs from the segment recipe")
		return verdict
	}
	for index, operation := range operations {
		want := ProbeStepExpect{Status: "COMPLETED"}
		if len(spec.Expect) != 0 {
			want = spec.Expect[index]
		}
		if index >= len(report.Steps) {
			verdict.add("UNKNOWN", fmt.Sprintf("step %d %s did not run", index+1, operation))
			continue
		}
		step := report.Steps[index]
		if step.Status == want.Status && strings.HasPrefix(step.Reason, want.Reason) {
			continue
		}
		status := "FAIL"
		if step.Status == "UNKNOWN" || slices.Contains(probeSegmentUnknownOnMismatch[spec.Kind], operation) {
			status = "UNKNOWN"
		}
		verdict.add(status, fmt.Sprintf("step %d %s is %s %q, expected %s %q", index+1, operation, step.Status, step.Reason, want.Status, want.Reason))
	}
	if len(report.Steps) > len(operations) {
		verdict.add("FAIL", "lifecycle reported more steps than requests")
	}
	clean := verdict.Status == "PASS"
	checkLifecycleCommon(spec.Kind, run, &verdict)
	if !clean || verdict.Status != "PASS" {
		return verdict
	}
	switch spec.Kind {
	case "lifecycle-a":
		checkLifecycleA(report, &verdict)
	case "lifecycle-d":
		checkLifecycleD(report, &verdict)
	case "lifecycle-b":
		checkLifecycleB(profile, report, &verdict)
	case "lifecycle-c":
		checkLifecycleC(profile, report, run, &verdict)
	case "bundle-s0":
		checkBundleS0(profile, &verdict)
	case "story":
		var runErr error
		if run.Error != "" {
			runErr = errors.New(run.Error)
		}
		if profile.Scenario == nil {
			verdict.add("FAIL", "story segment has no recipe")
		} else if _, _, reason := checkProbeStory(profile, profile.Scenario.Recipe, report, runErr); reason != "" {
			verdict.add("FAIL", reason)
		}
	case "smoke":
		checkProbeSmoke(profile, report, &verdict)
	case "cohort":
		checkProbeCohort(profile, report, &verdict)
	case "soak":
		checkProbeSoak(report, &verdict)
	}
	return verdict
}

// checkLifecycleCommon is the .05 Part 5 "All" row, applied to every
// lifecycle segment: a clean controller exit, every startup receipt bound to
// the private datapath and the pinned program, every source, BIOS, card and
// controller identity equal to its pin (the M3 guard check), sources
// unchanged, no residual process or socket, and no deadline reached.
func checkLifecycleCommon(kind string, run ProbeSegmentRun, verdict *ProbeSegmentVerdict) {
	report, profile := run.Report, run.Profile
	if run.Error != "" {
		verdict.add("FAIL", "controller error: "+run.Error)
	}
	limit := probeSegmentLimitSeconds[kind]
	switch timing := report.Timing; {
	case timing == nil && limit != 0:
		verdict.add("UNKNOWN", "controller timing was not reported")
	case timing == nil:
	case timing.WorkExpired || timing.Overrun:
		verdict.add("FAIL", "controller work cutoff or overall deadline reached")
	case limit != 0 && timing.LimitSeconds > limit:
		verdict.add("FAIL", fmt.Sprintf("controller limit %d s exceeds %d s", timing.LimitSeconds, limit))
	}
	for role, input := range profile.Inputs {
		if report.SourceSHA256[role] != input.SHA256 {
			verdict.add("FAIL", "source identity differs from its pin: "+role)
		}
	}
	if report.SourceSHA256["program"] != profile.Program.SHA256 {
		verdict.add("FAIL", "program identity differs from its pin")
	}
	if report.PadLayoutSHA256 != fmt.Sprintf("%x", sha256.Sum256(probePadLayout)) {
		verdict.add("FAIL", "controller layout identity differs from its pin")
	}
	switch {
	case len(run.SourcesBefore) == 0 || len(run.SourcesAfter) == 0:
		verdict.add("UNKNOWN", "source hashes were not recorded before and after")
	case !maps.Equal(run.SourcesBefore, run.SourcesAfter):
		verdict.add("FAIL", "a source changed during the segment")
	}
	if len(run.Residual) != 0 {
		verdict.add("FAIL", fmt.Sprintf("residual emulator process or socket: %v", run.Residual))
	}
	if profile.Flatpak == nil {
		return // Only the Flatpak launch writes startup receipts.
	}
	receipts, _ := filepath.Glob(filepath.Join(profile.Root, "startup-epoch-*.json"))
	if len(receipts) == 0 {
		verdict.add("UNKNOWN", "no startup receipt")
	}
	private := filepath.Join(profile.Root, "profile")
	for _, path := range receipts {
		var facts ProbeStartupFacts
		raw, err := readInput(path, 1<<20)
		if err != nil || json.Unmarshal(raw, &facts) != nil {
			verdict.add("UNKNOWN", "startup receipt unreadable: "+filepath.Base(path))
			continue
		}
		datapath := slices.Index(facts.Native.Cmdline, "-datapath")
		if facts.Native.Profile != private || datapath < 0 || datapath+1 >= len(facts.Native.Cmdline) || facts.Native.Cmdline[datapath+1] != private {
			verdict.add("FAIL", "startup datapath is not the private profile: "+filepath.Base(path))
		}
		if facts.Native.ExecutableSHA256 != profile.Program.SHA256 {
			verdict.add("FAIL", "startup executable differs from the program pin: "+filepath.Base(path))
		}
	}
}

// sameProbeProcess reports whether two steps name the same owned process
// identity and epoch.
func sameProbeProcess(first, second ProbeLifecycleStep) bool {
	return first.Owned != nil && second.Owned != nil && first.Owned.PID == second.Owned.PID && first.Owned.Starttime == second.Owned.Starttime && first.Epoch == second.Epoch
}

// checkLifecycleA is .05 Part 5 row A: pause and unpause keep the process,
// warm keeps PID, birth and epoch, cold gives a new process and epoch +1 with
// the card carried across, and stop leaves a card hash.
func checkLifecycleA(report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	steps := report.Steps
	resume, pause, unpause, warm, cold, after, stop := steps[0], steps[1], steps[2], steps[5], steps[7], steps[8], steps[10]
	if !sameProbeProcess(resume, pause) || !sameProbeProcess(pause, unpause) {
		verdict.add("FAIL", "pause or unpause changed the owned process or epoch")
	}
	if !sameProbeProcess(steps[4], warm) {
		verdict.add("FAIL", "warm changed the owned process or epoch")
	}
	if cold.Owned == nil || warm.Owned == nil || cold.Owned.PID == warm.Owned.PID && cold.Owned.Starttime == warm.Owned.Starttime || cold.Epoch != warm.Epoch+1 {
		verdict.add("FAIL", "cold did not start a new process at epoch +1")
	}
	if cold.CardAfter == "" || after.CardBefore != "" && after.CardBefore != cold.CardAfter {
		verdict.add("FAIL", "cold card does not carry into the next epoch")
	}
	if stop.CardAfter == "" {
		verdict.add("FAIL", "stop left no card hash")
	}
}

// checkLifecycleD is .05 Part 5 row D: both refusals have no effects and the
// owned process and epoch never change.
func checkLifecycleD(report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	steps := report.Steps
	if len(steps[1].Effects) != 0 || len(steps[3].Effects) != 0 {
		verdict.add("FAIL", "a refused request had effects")
	}
	for _, step := range steps[1 : len(steps)-1] {
		if step.Owned != nil && !sameProbeProcess(steps[0], step) {
			verdict.add("FAIL", "the owned process or epoch changed")
			return
		}
	}
}

// checkLifecycleB is .05 Part 5 row B: both watches stall after the policy's
// terminal repeats with no skips, the first recover relaunches at epoch +1
// with one attempt, and the final recover is refused with no effect receipts.
func checkLifecycleB(profile ProbeLifecycleProfile, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	steps := report.Steps
	for _, watch := range []ProbeLifecycleStep{steps[2], steps[6]} {
		if watch.WatchOutcome != "STALLED" || profile.Policy == nil || watch.Repeated != profile.Policy.TerminalRepeats || len(watch.Skips) != 0 {
			verdict.add("FAIL", "a watch did not stall cleanly at the terminal repeats")
		}
	}
	relaunch, final := steps[4], steps[8]
	if relaunch.RecoveryAttempts != 1 || relaunch.Epoch != steps[0].Epoch+1 || relaunch.Owned == nil || steps[0].Owned == nil || relaunch.Owned.PID == steps[0].Owned.PID && relaunch.Owned.Starttime == steps[0].Owned.Starttime {
		verdict.add("FAIL", "recover did not relaunch once at epoch +1")
	}
	leftovers, _ := filepath.Glob(filepath.Join(profile.Root, "receipts", final.Request.Nonce+"-*"))
	if len(final.Effects) != 0 || len(leftovers) != 0 {
		verdict.add("FAIL", "the refused recover left effects or effect receipts")
	}
}

// checkLifecycleC is .05 Part 5 row C: the scheduler's fault killed the exact
// startup identity with SIGKILL, confirmed before stop began; the watch ended
// on the exit rather than a stall; stop saw the exit; recover relaunched once
// at epoch +1 from a card backup equal to the stopped card.
func checkLifecycleC(profile ProbeLifecycleProfile, report ProbeLifecycleReport, run ProbeSegmentRun, verdict *ProbeSegmentVerdict) {
	steps := report.Steps
	watch, stop, relaunch := steps[1], steps[2], steps[3]
	fault := run.Fault
	if fault == nil {
		verdict.add("UNKNOWN", strings.TrimSuffix("the fault report is missing: "+run.FaultError, ": "))
		return
	}
	var startup ProbeStartupFacts
	raw, err := readInput(filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.json", fault.Epoch)), 1<<20)
	if err != nil || json.Unmarshal(raw, &startup) != nil {
		verdict.add("UNKNOWN", "the faulted epoch has no startup receipt")
	} else if fault.Signal != "SIGKILL" || fault.Native.PID != startup.Native.PID || fault.Native.Starttime != startup.Native.Starttime || fault.CardSHA256Before == "" || fault.Session != profile.Session {
		verdict.add("FAIL", "the fault did not kill the exact startup identity")
	}
	stopPending, err := os.Lstat(filepath.Join(profile.Root, "receipts", stop.Request.Nonce+"-00-terminate.pending.json"))
	if fault.ExitConfirmedAt == nil || err != nil || !fault.ExitConfirmedAt.Before(stopPending.ModTime()) {
		verdict.add("FAIL", "the fault exit was not confirmed before stop began")
	}
	if watch.WatchOutcome == "STALLED" {
		verdict.add("FAIL", "the watch stalled instead of seeing the exit")
	}
	if !stop.ExitedBeforeStop {
		verdict.add("FAIL", "stop did not see the exit")
	}
	if relaunch.RecoveryAttempts != 1 || relaunch.Epoch != fault.Epoch+1 || relaunch.CardAfter == "" || relaunch.CardAfter != stop.CardAfter {
		verdict.add("FAIL", "recover did not relaunch once at epoch +1 from the stopped card")
	}
}

// checkBundleS0 is the S0 bundle row: the Part 2 recipe (checked by the
// operation table) without frame sampling or a recovery budget.
func checkBundleS0(profile ProbeLifecycleProfile, verdict *ProbeSegmentVerdict) {
	if profile.Frames != nil || profile.Policy != nil && profile.Policy.MaxRecoveries != 0 {
		verdict.add("FAIL", "the bundle run carries frame sampling or a recovery budget")
	}
}

// checkProbeSmoke is the .06 packet 5.1 rule: every observe-frame step has a
// capture linked to the session, warm and cold epochs differ, and stop leaves
// the source card unchanged (no save in the smoke).
func checkProbeSmoke(profile ProbeLifecycleProfile, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	epochs := map[string]int{}
	for _, step := range report.Steps {
		switch step.Request.Operation {
		case "observe-frame":
			if step.Capture == nil || step.Capture.Session != profile.Session || step.Capture.Epoch != step.Epoch {
				verdict.add("FAIL", "a frame report is not linked to the session")
			}
		case "warm", "cold":
			epochs[step.Request.Operation] = step.Epoch
		}
	}
	if epochs["warm"] == epochs["cold"] {
		verdict.add("FAIL", "warm and cold share an epoch")
	}
	if stop := report.Steps[len(report.Steps)-1]; stop.CardAfter != profile.Inputs["card"].SHA256 {
		verdict.add("FAIL", "the smoke changed the card")
	}
}

// checkProbeCohort is the .06 packet 5.2 rule (owner D6): the storage step's
// checkpoint passes with its single row, the saved bundle is bound to the
// session and ISO and replays to the same report, any frame step has a
// session-linked capture, and the card is unchanged.
func checkProbeCohort(profile ProbeLifecycleProfile, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	for _, step := range report.Steps {
		switch step.Request.Operation {
		case "observe-storage":
			if step.Checkpoint == nil || step.Checkpoint.Status != "PASS" || len(step.Checkpoint.Rows) != 1 || step.Checkpoint.Rows[0].Status != "PASS" {
				verdict.add("FAIL", "the storage read did not pass its single row")
				continue
			}
			raw, err := readInput(filepath.Join(profile.Root, "storage-"+step.Request.Nonce+".evidence.json"), 4<<20)
			replayed, replayErr := reportProbeEvidence(raw)
			if err != nil || replayErr != nil || replayed.Session != profile.Session || replayed.ISOSHA256 != profile.Inputs["iso"].SHA256 || !reflect.DeepEqual(replayed, *step.Checkpoint) {
				verdict.add("FAIL", "the storage evidence does not replay to the same session-bound report")
			}
		case "observe-frame":
			if step.Capture == nil || step.Capture.Session != profile.Session {
				verdict.add("FAIL", "a frame report is not linked to the session")
			}
		}
	}
	if stop := report.Steps[len(report.Steps)-1]; stop.CardAfter != profile.Inputs["card"].SHA256 {
		verdict.add("FAIL", "the cohort run changed the card")
	}
}

// checkProbeSoak is the port packet gate 4 rule 1: the run ends on the story
// target and its watch reached TARGET or FINALE.
func checkProbeSoak(report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	reached := false
	for _, step := range report.Steps {
		reached = reached || step.WatchOutcome == "TARGET" || step.WatchOutcome == "FINALE"
	}
	if report.EndReason != "story_target_reached" || !reached {
		verdict.add("FAIL", "the soak did not end on the story target")
	}
}
