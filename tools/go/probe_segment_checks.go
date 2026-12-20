package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// checkProbeStory is the story segment check, shared by the sequence runner,
// the campaign scheduler and the criteria verdict. The source lifecycle
// completed every request, its finish checkpoint passes and independently
// replays to a report bound to the profile's session and ISO, the stop's
// cleanup receipt proves the native exit and the launcher reaped, and the
// private postflush card equals the stop step's hash. live
// adds an observation of the stopped process itself; only the machine that
// ran the story can make it. It returns the finish step and those card bytes
// for the carry, or the reason the story does not qualify.
func checkProbeStory(profile ProbeLifecycleProfile, recipe string, result ProbeLifecycleReport, runErr error, live bool) (story *ProbeLifecycleStep, card []byte, reason string) {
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
	// The report's exits name only processes the controller reaped, and on
	// the Flatpak path the native emulator is not its child, so the durable
	// cleanup receipt of the stop's epoch is the recorded proof.
	if reason := confirmProbeStopExit(profile.Root, stop); reason != "" {
		return nil, nil, reason
	}
	if live {
		if _, err := observeProbeProcess(ProbeMemoryRuntime{}, stop.Owned.PID, stop.Owned, profile.Program.SHA256); !errors.Is(err, os.ErrProcessDone) {
			return nil, nil, "owned process exit is unconfirmed after stop"
		}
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
	if qualified.Session != profile.Session || qualified.ISOSHA256 != profile.Inputs["iso"].SHA256 {
		return nil, nil, "final source report is not bound to the session and ISO"
	}
	if card, err = readProbePrivateCard(profile, stop.CardAfter); err != nil {
		return nil, nil, err.Error()
	}
	return story, card, ""
}

// confirmProbeStopExit reads the stop's cleanup receipts
// (cleanup-epoch-<epoch>-<attempt>.json, written by the lifecycle at every
// disposal) and requires the last attempt of the stop's epoch to record both
// the native exit and the reaped launcher.
func confirmProbeStopExit(root string, stop ProbeLifecycleStep) string {
	paths, _ := filepath.Glob(filepath.Join(root, fmt.Sprintf("cleanup-epoch-%d-*.json", stop.Epoch)))
	last, attempt := "", -1
	for _, path := range paths {
		var epoch, value int
		if _, err := fmt.Sscanf(filepath.Base(path), "cleanup-epoch-%d-%d.json", &epoch, &value); err == nil && epoch == stop.Epoch && value > attempt {
			last, attempt = path, value
		}
	}
	if last == "" {
		return "no cleanup receipt for the stop's epoch"
	}
	var facts struct {
		NativeExited   bool `json:"native_exited"`
		LauncherReaped bool `json:"launcher_reaped"`
	}
	if raw, err := readInput(last, 1<<20); err != nil || json.Unmarshal(raw, &facts) != nil {
		return "cleanup receipt unreadable: " + filepath.Base(last)
	}
	if !facts.NativeExited || !facts.LauncherReaped {
		return "owned process exit is unconfirmed after stop"
	}
	return ""
}

// probeSegmentOperations pins the request order of the segment kinds whose
// recipe is fixed: the .05 packet Part 4 scenarios, the Part 2 S0 recipe and
// the .06 packet 5.1 smoke, which taps Cross on the boot Multitap notice
// before its warm reset so the reset shows as the notice again. A cohort run
// is the text form or, for the image row, the form with one frame (5.2). A
// refused capture restricts exactly one capture (plan 1.7a). The .03
// diagnostic runs its single zone tripwire watch from a new game (zone
// credit plan 3b), then the typed oracle read of the zone, a read bound to
// another image, a cold relaunch and a read with the old session.
var probeSegmentOperations = map[string][][]string{
	"diagnostic-03":   {{"initial", "newgame", "watch", "observe-diagnostic", "refuse-read-image", "cold", "refuse-read-stale", "stop"}},
	"lifecycle-a":     {{"resume", "pause", "unpause", "load-saved", "select-saved-file", "warm", "load-saved", "cold", "load-saved", "restore-saved", "stop"}},
	"lifecycle-d":     {{"resume", "cold", "pause", "unpause", "unpause", "stop"}},
	"lifecycle-b":     {{"resume", "load-saved", "watch", "stop", "recover", "load-saved", "watch", "stop", "recover"}},
	"lifecycle-c":     {{"resume", "watch", "stop", "recover", "stop"}},
	"bundle-s0":       {{"initial", "newgame", "prepare-scenario", "warm-load", "prepare-load", "resave", "warm-load", "load", "cold-load", "load", "restore", "stop"}, {"initial", "newgame", "scenario", "warm-load", "load", "cold-load", "load", "restore", "stop"}},
	"smoke":           {{"initial", "observe-frame", "dismiss-notice", "warm", "observe-frame", "cold", "observe-frame", "stop"}},
	"cohort":          {{"initial", "observe-storage", "stop"}, {"initial", "observe-storage", "observe-frame", "stop"}},
	"refused-capture": {{"initial", "refuse-capture", "stop"}},
}

// probeSegmentRecovers reports whether a pinned recipe of kind holds a
// recover request (today lifecycle-b and -c, the .05 scenarios with a planned
// relaunch). Only those kinds may carry a recovery budget or a recover step:
// the spec check refuses the others at load and checkLifecycleCommon FAILs a
// recover step in their runs.
func probeSegmentRecovers(kind string) bool {
	return slices.ContainsFunc(probeSegmentOperations[kind], func(recipe []string) bool { return slices.Contains(recipe, "recover") })
}

// probeDiagnosticRefusals is the L-03 native refusal table. Each refusal
// operation replays the last completed observe-diagnostic step's admission
// with a diagnostic plan the reader must refuse before any packet:
// refuse-read-image binds the plan to the release image while the session
// runs the hook image, and refuse-read-stale reads after the cold relaunch
// with the old process identity. The step records Prefix, ": " and the
// reader's error. Causes are, per platform, the reader errors that mean the
// image guard fired or the old process is gone or reused, read from the
// code; a cause matches when the error starts with it.
//
// Linux: a gone PID gives "stat unavailable" wrapping os.ErrProcessDone
// (stat missing under a readable /proc); a reused PID or a zombie gives
// "identity is stale". The bare "stat unavailable" (EACCES, no /proc) is not
// a cause. Known residual: a short or unreadable stat also reads "identity
// is stale", indistinguishable by text.
//
// Windows: a gone PID makes OpenProcess fail with ERROR_INVALID_PARAMETER,
// whose message is "The parameter is incorrect." on an English system; a
// reused PID the user can open gives "creation identity changed". Known
// residuals, left UNKNOWN until the W-03 rehearsal: access denied on a PID
// reused by a protected process, a localised message, and os.ErrProcessDone
// if a handle on the exited process were still held. "Windows launched
// handle PID differs" cannot occur (the reader reopens by PID), and the
// setup refusals are never causes. The lifecycle step and the segment judge
// read this one table.
var probeDiagnosticRefusals = map[string]struct {
	Prefix string
	Causes map[string][]string
}{
	"refuse-read-image": {Prefix: "other image read refused", Causes: map[string][]string{
		"linux":   {"probe memory plan image differs from the session image"},
		"windows": {"probe memory plan image differs from the session image"},
	}},
	"refuse-read-stale": {Prefix: "stale session read refused", Causes: map[string][]string{
		"linux":   {"probe runtime process stat unavailable: os: process already finished", "probe runtime process identity is stale"},
		"windows": {"Windows process handle unavailable: OpenProcess: The parameter is incorrect.", "Windows process creation identity changed"},
	}},
}

// probeDiagnosticRefusalCause reports whether cause, a reader error on a
// refusal step of operation, is one the platform's table allows.
func probeDiagnosticRefusalCause(operation, platform, cause string) bool {
	return slices.ContainsFunc(probeDiagnosticRefusals[operation].Causes[platform], func(known string) bool { return strings.HasPrefix(cause, known) })
}

// probeSegmentExpect is the canonical per-step outcome of the .05 scenarios
// (Part 5) and of the refused capture (plan 1.7a, the owner's "keep fatal":
// the capture ends UNKNOWN with no frame and the stop is clean): a status and
// a reason prefix. A spec may repeat it but never change it. C's watch ends on whichever process-exit reason the probe sees
// first, so its reason is left to checkLifecycleC, which requires it is not
// the stall.
var probeSegmentExpect = map[string][]ProbeStepExpect{
	"diagnostic-03":   {{Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "REFUSED", Reason: probeDiagnosticRefusals["refuse-read-image"].Prefix}, {Status: "COMPLETED"}, {Status: "REFUSED", Reason: probeDiagnosticRefusals["refuse-read-stale"].Prefix}, {Status: "COMPLETED"}},
	"lifecycle-d":     {{Status: "COMPLETED"}, {Status: "REFUSED", Reason: "lifecycle request session differs"}, {Status: "COMPLETED"}, {Status: "REFUSED", Reason: "replayed or reordered lifecycle nonce"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}},
	"lifecycle-b":     {{Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "UNKNOWN", Reason: "progress stalled"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "UNKNOWN", Reason: "progress stalled"}, {Status: "COMPLETED"}, {Status: "REFUSED", Reason: "explicit Go recovery budget exhausted"}},
	"lifecycle-c":     {{Status: "COMPLETED"}, {Status: "UNKNOWN"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}},
	"refused-capture": {{Status: "COMPLETED"}, {Status: "UNKNOWN", Reason: "ordinary frame is unavailable:"}, {Status: "COMPLETED"}},
}

// probeSegmentLimitSeconds is the .05 Part 5 bound on the controller limit.
var probeSegmentLimitSeconds = map[string]uint64{"lifecycle-a": 400, "lifecycle-b": 400, "lifecycle-c": 400, "lifecycle-d": 400}

// probeCampaignFreeBytes is the rig check's disk floor (plan N10).
const probeCampaignFreeBytes = 40 << 30

// add records one finding. FAIL beats UNKNOWN, and either beats PASS.
func (verdict *ProbeSegmentVerdict) add(status, reason string) {
	if status == "FAIL" || verdict.Status == "PASS" {
		verdict.Status = status
	}
	if reason != "" {
		verdict.Reasons = append(verdict.Reasons, reason)
	}
}

// expectProbeSegment returns the per-step expect a segment is judged by: the
// canonical table, or every step COMPLETED.
func expectProbeSegment(spec ProbeSegmentSpec, requests int) []ProbeStepExpect {
	if canonical := probeSegmentExpect[spec.Kind]; canonical != nil {
		return canonical
	}
	expect := make([]ProbeStepExpect, requests)
	for index := range expect {
		expect[index].Status = "COMPLETED"
	}
	return expect
}

// checkProbeSegment is the one segment check the scheduler and the criteria
// verdict both call. Each step is compared with its expect (plan N1): a step
// that never ran, or an UNKNOWN where another status was expected, makes the
// segment UNKNOWN; any other mismatch, including a wrong reason on an
// expected status, makes it FAIL; FAIL beats UNKNOWN. In B, a watch that
// ends OBSERVED or a load-saved that ends UNKNOWN leaves B UNKNOWN (.05 Part
// 5), and every later mismatch is its consequence, also UNKNOWN. The common
// checks always run; the kind's own checks run once every step ran. When every
// step also matched its expect, the report status must be COMPLETED for an
// all-COMPLETED expect and INCOMPLETE otherwise (the lifecycle marks a run
// INCOMPLETE at any step that does not complete), else FAIL; a mismatched
// step is judged by its own reason. A kind without an encoded check gives
// UNKNOWN: no check, no credit.
func checkProbeSegment(platform string, spec ProbeSegmentSpec, run ProbeSegmentRun) ProbeSegmentVerdict {
	verdict := ProbeSegmentVerdict{Status: "PASS"}
	if run.Blocked != "" {
		verdict.add("UNKNOWN", "dependency "+run.Blocked+" did not pass")
		return verdict
	}
	if run.Halt != "" {
		status := "FAIL"
		if run.HaltBeforeRun {
			status = "UNKNOWN"
		}
		verdict.add(status, "the campaign halted here: "+run.Halt)
	}
	switch {
	case spec.Kind == "rig":
		if run.Error != "" {
			verdict.add("UNKNOWN", "rig observation: "+run.Error)
		}
		if run.FreeBytes < probeCampaignFreeBytes {
			verdict.add("FAIL", "free disk is below the 40 GiB floor")
		}
		if len(run.Residual) != 0 {
			verdict.add("FAIL", fmt.Sprintf("residual emulator process or socket: %v", run.Residual))
		}
		if platform == "windows" {
			checkProbeWindowsRig(spec, run, &verdict)
		}
		return verdict
	case spec.Kind == "bundle-s0b":
		switch qualified := run.Qualifier; {
		case run.Error != "":
			verdict.add("FAIL", "bundle assembly: "+run.Error)
		case qualified == nil:
			verdict.add("UNKNOWN", "bundle assembly left no qualifier report")
		case qualified.ResumeStatus != "QUALIFIED_SAVED_FACTS" || qualified.ResumeNextInterval == nil:
			verdict.add("FAIL", "bundle qualifier did not report QUALIFIED_SAVED_FACTS")
		}
		return verdict
	case run.Report == nil || run.Profile == nil:
		verdict.add("UNKNOWN", "segment left no lifecycle report")
		return verdict
	}
	report, profile := *run.Report, *run.Profile
	operations := []string{}
	for _, request := range profile.Requests {
		operations = append(operations, request.Operation)
	}
	if fixed := probeSegmentOperations[spec.Kind]; fixed != nil && !slices.ContainsFunc(fixed, func(recipe []string) bool { return slices.Equal(operations, recipe) }) {
		verdict.add("FAIL", "request order differs from the segment recipe")
		return verdict
	}
	expect := expectProbeSegment(spec, len(operations))
	if len(expect) != len(operations) {
		verdict.add("FAIL", "the expect does not cover every request")
		return verdict
	}
	consequence := false // B is UNKNOWN once its watch or load did not hold
	mismatched := false  // a step's own reason already judges the run
	for index, operation := range operations {
		want := expect[index]
		if index >= len(report.Steps) {
			verdict.add("UNKNOWN", fmt.Sprintf("step %d %s did not run", index+1, operation))
			continue
		}
		step := report.Steps[index]
		observed := spec.Kind == "lifecycle-b" && operation == "watch" && step.Status == "COMPLETED" && step.WatchOutcome == "OBSERVED"
		loadFailed := spec.Kind == "lifecycle-b" && operation == "load-saved" && step.Status == "UNKNOWN"
		matched := step.Status == want.Status && strings.HasPrefix(step.Reason, want.Reason)
		switch {
		case matched && !observed:
			continue
		case observed || loadFailed:
			consequence = true
			verdict.add("UNKNOWN", fmt.Sprintf("step %d %s leaves B incomplete: %s %q", index+1, operation, step.Status, step.Reason))
			continue
		}
		mismatched = true
		status := "FAIL"
		if consequence || step.Status == "UNKNOWN" && want.Status != "UNKNOWN" {
			status = "UNKNOWN"
		}
		verdict.add(status, fmt.Sprintf("step %d %s is %s %q, expected %s %q", index+1, operation, step.Status, step.Reason, want.Status, want.Reason))
	}
	if len(report.Steps) > len(operations) {
		verdict.add("FAIL", "lifecycle reported more steps than requests")
	}
	checkLifecycleCommon(spec.Kind, run, &verdict)
	if len(report.Steps) != len(operations) || consequence {
		return verdict
	}
	wantStatus := "COMPLETED"
	if slices.ContainsFunc(expect, func(want ProbeStepExpect) bool { return want.Status != "COMPLETED" }) {
		wantStatus = "INCOMPLETE"
	}
	if !mismatched && report.Status != wantStatus {
		verdict.add("FAIL", fmt.Sprintf("the report status is %q, expected %q", report.Status, wantStatus))
	}
	switch spec.Kind {
	case "lifecycle-a":
		checkLifecycleA(report, &verdict)
	case "lifecycle-d":
		checkLifecycleD(report, &verdict)
	case "lifecycle-b":
		checkLifecycleB(run, report, &verdict)
	case "lifecycle-c":
		checkLifecycleC(run, report, &verdict)
	case "bundle-s0":
		checkBundleS0(profile, &verdict)
	case "story":
		if profile.Scenario == nil {
			verdict.add("FAIL", "story segment has no recipe")
		} else {
			// The story reads its evidence and card where the root now is.
			local, steps := profile, slices.Clone(report.Steps)
			local.Root = run.localPath(profile.Root)
			for index := range steps {
				if evidence := steps[index].Evidence; evidence != nil {
					moved := *evidence
					moved.Path = run.localPath(evidence.Path)
					steps[index].Evidence = &moved
				}
			}
			movedReport := report
			movedReport.Steps = steps
			// Only the scheduler, judging where the story ran, sets no roots.
			if _, _, reason := checkProbeStory(local, profile.Scenario.Recipe, movedReport, nil, run.recordedRoot == ""); reason != "" {
				verdict.add("FAIL", reason)
			}
		}
	case "refused-capture":
		checkRefusedCapture(platform, run, report, &verdict)
	case "smoke":
		checkProbeSmoke(platform, run, report, &verdict)
	case "cohort":
		checkProbeCohort(run, report, &verdict)
	case "soak":
		checkProbeSoak(platform, run, report, &verdict)
	case "diagnostic-03":
		checkProbeDiagnostic03(platform, run, report, &verdict)
	default:
		verdict.add("UNKNOWN", "no segment check for kind "+spec.Kind)
	}
	return verdict
}

// probeW0NativeTests maps each native Windows test the W-0 run must pass to
// the fewest subtests that must pass within it (plan 3.2): no-replace rename
// (TestProbeRecords), change time (TestProbeArtifactIncremental), the DACL
// checks and the capture restriction (TestPlatformFiles), the pad transport
// and its refusals, process observation and the PINE peer, and the
// preflight item list and its refusal rows. The counts are the t.Run calls
// each test makes on Windows, so a test that quietly stops running its
// subtests fails.
var probeW0NativeTests = map[string]int{"TestProbeRecords": 1, "TestProbeArtifactIncremental": 7, "TestPlatformFiles": 0, "TestProbeLocalPadTransport": 0, "TestProbeVirtualPad": 0, "TestWindowsProcessObservation": 3, "TestWindowsPINEPeer": 0, "TestProbePreflight": 19}

// probeW0BinaryLine starts the line TestProbePreflight logs with the sha256
// of the test binary it runs in, so the native run names its own binary.
const probeW0BinaryLine = "test binary sha256="

// probeTestTimeoutPanic is the line a test binary prints, at a line start,
// when it reaches its -test.timeout and exits.
var probeTestTimeoutPanic = regexp.MustCompile(`(?m)^panic: test timed out after (\S+)`)

// checkProbeWindowsRig is the Windows rig (W-0) rule beyond disk and
// residue: the pinned preflight PASSed on Windows with every item of
// probePreflightWindowsChecks and probePreflightViGEmChecks (the Windows
// campaign drives the ViGEm pad), each check PASS and each owner_confirm item
// named in the owner's pinned owner-confirm.json (UNKNOWN until it is, so W-0
// cannot pass) and listed in the reasons; the native test binary is the
// one the segment pins. The scheduler ran that binary itself (-test.v=
// test2json, observeProbeWindowsRig), and each run must end in PASS, run
// only its required tests, pass each one with its subtests and skip none.
// The native run must name the pinned binary (probeW0BinaryLine), and the
// gate 2 scale test must have run the full probeSoakFrameCap frames. A run
// stopped by its -test.timeout is UNKNOWN, since it proves nothing. Missing
// evidence is UNKNOWN, contrary evidence FAIL.
func checkProbeWindowsRig(spec ProbeSegmentSpec, run ProbeSegmentRun, verdict *ProbeSegmentVerdict) {
	if preflight := run.Preflight; preflight == nil {
		verdict.add("UNKNOWN", "the Windows rig left no preflight report")
	} else {
		if preflight.Platform != "windows" || preflight.Status != "PASS" {
			verdict.add("FAIL", fmt.Sprintf("the preflight is %s on %s, not PASS on windows", preflight.Status, preflight.Platform))
		}
		seen := map[string]bool{}
		for _, check := range preflight.Checks {
			seen[check.Name] = true
			if check.Status != "PASS" {
				verdict.add("FAIL", fmt.Sprintf("preflight check %q is %s: %s", check.Name, check.Status, check.Detail))
			}
		}
		for _, item := range preflight.OwnerConfirm {
			seen[item.Name] = true
			switch {
			case item.Status != "OWNER_CONFIRM":
				verdict.add("FAIL", fmt.Sprintf("owner_confirm item %q is %s", item.Name, item.Status))
			case !slices.Contains(run.OwnerConfirmed, item.Name):
				verdict.add("UNKNOWN", fmt.Sprintf("owner-confirm.json does not confirm %q", item.Name))
			default:
				verdict.add("PASS", "the owner confirms in owner-confirm.json: "+item.Name)
			}
		}
		for _, name := range run.OwnerConfirmed {
			if !slices.ContainsFunc(preflight.OwnerConfirm, func(item ProbePreflightCheck) bool { return item.Name == name }) {
				verdict.add("FAIL", fmt.Sprintf("owner-confirm.json names %q, which the preflight does not leave to the owner", name))
			}
		}
		for _, name := range slices.Concat(probePreflightWindowsChecks, probePreflightViGEmChecks) {
			if !seen[name] {
				verdict.add("FAIL", "the preflight lacks "+name)
			}
		}
	}
	if spec.TestBinary == nil || run.TestBinarySHA256 != spec.TestBinary.SHA256 {
		verdict.add("FAIL", "the native test binary differs from the bundle pin")
	}
	binary := "(no pinned binary)"
	if spec.TestBinary != nil {
		binary = spec.TestBinary.SHA256
	}
	// Each run must log these lines. A line logged with another value
	// always fails; a missing one fails only a run that finished, since a
	// run stopped by its timeout may not have reached it yet.
	type probeW0Line struct{ prefix, value string }
	for _, stream := range []struct {
		name     string
		raw      []byte
		required map[string]int
		lines    []probeW0Line
	}{
		{"native tests", run.NativeTests, probeW0NativeTests, []probeW0Line{{probeW0BinaryLine, binary}}},
		{"scale test", run.ScaleTest, map[string]int{"TestProbeCampaignScale": 0}, []probeW0Line{{probeW0BinaryLine, binary}, {"frames=", strconv.Itoa(probeSoakFrameCap) + " "}}},
	} {
		if len(stream.raw) == 0 {
			verdict.add("UNKNOWN", "the rig pinned no "+stream.name+" run")
			continue
		}
		outcomes, passed := probeTestOutcomes(stream.raw)
		// A run stopped by its -test.timeout proves nothing about the tests
		// it did not finish, but everything it did show is still judged.
		timeout := probeTestTimeoutPanic.FindSubmatch(stream.raw)
		if timeout == nil && !passed {
			verdict.add("FAIL", stream.name+": the run did not end in PASS")
		}
		for _, name := range slices.Sorted(maps.Keys(stream.required)) {
			switch outcome := outcomes[name]; {
			case outcome.Result == "fail" || outcome.Result == "skip":
				verdict.add("FAIL", fmt.Sprintf("%s: %s did not pass (%q)", stream.name, name, outcome.Result))
			case outcome.Skipped:
				verdict.add("FAIL", fmt.Sprintf("%s: %s skipped a subtest", stream.name, name))
			case timeout != nil:
			case outcome.Result != "pass":
				verdict.add("FAIL", fmt.Sprintf("%s: %s did not pass (%q)", stream.name, name, outcome.Result))
			case outcome.Passed < stream.required[name]:
				verdict.add("FAIL", fmt.Sprintf("%s: %s passed %d subtests, %d required", stream.name, name, outcome.Passed, stream.required[name]))
			}
		}
		for _, name := range slices.Sorted(maps.Keys(outcomes)) {
			if _, required := stream.required[name]; !required {
				verdict.add("FAIL", fmt.Sprintf("%s: %s ran, but only the required tests may", stream.name, name))
			}
		}
		for _, line := range stream.lines {
			switch {
			case bytes.Contains(stream.raw, []byte(line.prefix+line.value)):
			case bytes.Contains(stream.raw, []byte(line.prefix)):
				verdict.add("FAIL", fmt.Sprintf("%s: the run logs %s with another value than %s", stream.name, line.prefix, strings.TrimSpace(line.value)))
			case timeout == nil:
				verdict.add("FAIL", fmt.Sprintf("%s: the run does not log %q", stream.name, line.prefix+strings.TrimSpace(line.value)))
			}
		}
		if timeout != nil {
			verdict.add("UNKNOWN", fmt.Sprintf("%s: the run timed out after %s", stream.name, timeout[1]))
		}
	}
}

// probeTestOutcome is one top-level test in a test binary run: its result
// (pass, fail or skip; a fail is never overwritten), how many of its
// first-level subtests passed (deeper ones do not count toward the
// minimums), and whether it or any subtest at any depth skipped.
type probeTestOutcome struct {
	Result  string
	Passed  int
	Skipped bool
}

// probeTestResultLine is a framed test result line, after its indentation.
var probeTestResultLine = regexp.MustCompile(`^--- (PASS|FAIL|SKIP): (\S+) \(`)

// probeTestOutcomes reads the output of a test binary run with
// -test.v=test2json. Only framed lines count: the testing package starts
// them with ^V (0x16), so test output cannot pose as a result. It returns
// each top-level test's outcome and whether the run ended in PASS.
func probeTestOutcomes(stream []byte) (map[string]probeTestOutcome, bool) {
	outcomes := map[string]probeTestOutcome{}
	passed := false
	for _, line := range strings.Split(string(stream), "\n") {
		framed, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "\x16")
		if !ok {
			continue
		}
		text := strings.TrimLeft(framed, " ")
		if text == "PASS" || text == "FAIL" {
			passed = text == "PASS"
			continue
		}
		match := probeTestResultLine.FindStringSubmatch(text)
		if match == nil {
			continue
		}
		name, subtest, nested := strings.Cut(match[2], "/")
		result := strings.ToLower(match[1])
		outcome := outcomes[name]
		outcome.Skipped = outcome.Skipped || result == "skip"
		switch {
		case nested && result == "pass" && !strings.Contains(subtest, "/"):
			outcome.Passed++
		case !nested && outcome.Result != "fail":
			outcome.Result = result
		}
		outcomes[name] = outcome
	}
	return outcomes, passed
}

// checkLifecycleCommon is the .05 Part 5 "All" row, applied to every
// lifecycle segment: a clean controller exit, every startup receipt bound to
// the private datapath and the pinned program, every source, BIOS, card and
// controller identity equal to its pin (the M3 guard check), sources
// unchanged, no residual process or socket, and no deadline reached. On every
// kind and platform a forced end (any step's or the run's
// forced_end_unknown, which only the Windows termination path writes), a
// frame sampler failure, an interruption or an unpublished timing receipt
// is FAIL; original_return_timing_unknown is a replay-only fact, not judged.
// A recover step in a kind whose pinned recipe has none is FAIL (the
// campaign allows only the .05 recoveries; the spec check refuses it first).
func checkLifecycleCommon(kind string, run ProbeSegmentRun, verdict *ProbeSegmentVerdict) {
	report, profile := run.Report, run.Profile
	if run.Error != "" {
		verdict.add("FAIL", "controller error: "+run.Error)
	}
	if !probeSegmentRecovers(kind) && slices.ContainsFunc(report.Steps, func(step ProbeLifecycleStep) bool { return step.Request.Operation == "recover" }) {
		verdict.add("FAIL", "the segment used a recovery, which the campaign allows only in the .05 scenarios")
	}
	for _, step := range report.Steps {
		if len(step.ForcedEndUnknown) != 0 {
			verdict.add("FAIL", "step "+step.Request.Nonce+" ended the emulator by force, so STOP was not graceful")
		}
	}
	if len(report.ForcedEndUnknown) != 0 {
		verdict.add("FAIL", "the run ended the emulator by force, cleanup included, so STOP was not graceful")
	}
	if report.Frames != nil && report.Frames.Failure != "" {
		verdict.add("FAIL", "the frame sampler failed: "+report.Frames.Failure)
	}
	if report.Interruption != nil {
		verdict.add("FAIL", "the controller was interrupted")
	}
	if report.TimingReceiptError != "" {
		verdict.add("FAIL", "the controller timing receipt was not published: "+report.TimingReceiptError)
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
	receipts, _ := filepath.Glob(filepath.Join(run.localPath(profile.Root), "startup-epoch-*.json"))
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

// checkBundleS0 is the S0 bundle row: the Part 2 recipe (checked by the
// operation table) without frame sampling or a recovery budget.
func checkBundleS0(profile ProbeLifecycleProfile, verdict *ProbeSegmentVerdict) {
	if profile.Frames != nil || profile.Policy != nil && profile.Policy.MaxRecoveries != 0 {
		verdict.add("FAIL", "the bundle run carries frame sampling or a recovery budget")
	}
}

// localPath maps a path recorded under the campaign root to where the root
// is now, so a root copied back from another machine (a Windows root judged
// on Linux) is read in place. Only the root itself and paths below it (the
// root, then a slash or backslash) move; a sibling sharing the root's prefix
// and paths outside stay as they are. The scheduler sets no roots, so it
// reads every path unchanged.
func (run ProbeSegmentRun) localPath(path string) string {
	rest, below := strings.CutPrefix(path, run.recordedRoot)
	switch {
	case run.recordedRoot == "" || !below:
		return path
	case rest != "" && rest[0] != '/' && rest[0] != '\\':
		return path // a sibling such as <root>-other
	}
	rest = strings.TrimLeft(strings.ReplaceAll(rest, `\`, "/"), "/")
	return filepath.Join(run.localRoot, filepath.FromSlash(rest))
}

// checkLifecycleB is .05 Part 5 row B: both watches stall cleanly at the
// terminal repeats with no skips, the first recover relaunches once at epoch
// +1 with a new process, and the refused final recover left no effects or
// effect receipts.
func checkLifecycleB(run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile, steps := *run.Profile, report.Steps
	for _, watch := range []ProbeLifecycleStep{steps[2], steps[6]} {
		if watch.WatchOutcome != "STALLED" || profile.Policy == nil || watch.Repeated != profile.Policy.TerminalRepeats || len(watch.Skips) != 0 {
			verdict.add("FAIL", "a watch did not stall cleanly at the terminal repeats")
		}
	}
	relaunch, final := steps[4], steps[8]
	if relaunch.RecoveryAttempts != 1 || relaunch.Epoch != steps[0].Epoch+1 || relaunch.Owned == nil || steps[0].Owned == nil || relaunch.Owned.PID == steps[0].Owned.PID && relaunch.Owned.Starttime == steps[0].Owned.Starttime {
		verdict.add("FAIL", "recover did not relaunch once at epoch +1")
	}
	leftovers, _ := filepath.Glob(filepath.Join(run.localPath(profile.Root), "receipts", final.Request.Nonce+"-*"))
	if len(final.Effects) != 0 || len(leftovers) != 0 {
		verdict.add("FAIL", "the refused recover left effects or effect receipts")
	}
}

// checkLifecycleC is .05 Part 5 row C: the scheduler's fault killed the exact
// startup identity with SIGKILL, its exit confirmed before stop wrote its
// first pending receipt (the time inside that receipt, not a file time); the
// watch ended on a process-exit reason rather than the stall; stop saw the
// exit; recover relaunched once at epoch +1 from a card backup equal to the
// stopped card.
func checkLifecycleC(run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile, steps := *run.Profile, report.Steps
	watch, stop, relaunch := steps[1], steps[2], steps[3]
	// The watch ends on whichever exit reason its first failed read reports,
	// so C names the reasons that are not an exit rather than the exit ones.
	notExit := []string{"progress stalled", "explicit Go skip budget exhausted", "checkpoint schedule prefix differs", "re-flip control write failed", "zone tripwire", "zone reads do not match the zone policy", probeControllerCutoff}
	// A trip whose event write failed keeps the TRIPPED outcome with the write
	// error as its reason, which names no exit either.
	if watch.WatchOutcome == "STALLED" || watch.WatchOutcome == "TRIPPED" || watch.Reason == "" || slices.ContainsFunc(notExit, func(reason string) bool { return strings.HasPrefix(watch.Reason, reason) }) {
		verdict.add("FAIL", "the watch did not end on the process exit: "+watch.Reason)
	}
	if !stop.ExitedBeforeStop {
		verdict.add("FAIL", "stop did not see the exit")
	}
	fault := run.Fault
	if fault == nil {
		verdict.add("UNKNOWN", strings.TrimSuffix("the fault report is missing: "+run.FaultError, ": "))
		return
	}
	var startup ProbeStartupFacts
	raw, err := readInput(filepath.Join(run.localPath(profile.Root), fmt.Sprintf("startup-epoch-%d.json", fault.Epoch)), 1<<20)
	if err != nil || json.Unmarshal(raw, &startup) != nil {
		verdict.add("UNKNOWN", "the faulted epoch has no startup receipt")
	} else if fault.Signal != "SIGKILL" || fault.Native.PID != startup.Native.PID || fault.Native.Starttime != startup.Native.Starttime || fault.CardSHA256Before == "" || fault.Session != profile.Session {
		verdict.add("FAIL", "the fault did not kill the exact startup identity")
	}
	var pending ProbeLifecycleEffect
	raw, err = readInput(filepath.Join(run.localPath(profile.Root), "receipts", stop.Request.Nonce+"-00-terminate.pending.json"), 1<<20)
	switch {
	case err != nil || json.Unmarshal(raw, &pending) != nil || pending.At == nil:
		verdict.add("UNKNOWN", "stop's first receipt records no start time")
	case fault.ExitConfirmedAt == nil || !fault.ExitConfirmedAt.Before(*pending.At):
		verdict.add("FAIL", "the fault exit was not confirmed before stop began")
	}
	if relaunch.RecoveryAttempts != 1 || relaunch.Epoch != fault.Epoch+1 || relaunch.CardAfter == "" || relaunch.CardAfter != stop.CardAfter {
		verdict.add("FAIL", "recover did not relaunch once at epoch +1 from the stopped card")
	}
}

// checkProbeSmoke is the .06 packet 5.1 rule (the request order is pinned):
// every frame report is linked to the session and its epoch, warm and cold
// run in different epochs, and the card is unchanged. A graceful STOP (no
// forced end) is checkLifecycleCommon's rule. The Windows smoke (W-1)
// runs only after the Windows rig (W-0), whose native test run carries the
// refusals (foreign target, second controller, known consumer, pad removal),
// and it carries that rig's preflight, which must have checked the very
// profile the smoke ran. The PINE tuple match is not recorded per session:
// the connection refuses without it.
func checkProbeSmoke(platform string, run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile := *run.Profile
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
	if platform != "windows" {
		return
	}
	profileRaw, _ := json.Marshal(profile)
	switch {
	case run.Preflight == nil:
		verdict.add("UNKNOWN", "the Windows smoke carries no rig preflight")
	case run.Preflight.ProfileSHA256 != fmt.Sprintf("%x", sha256.Sum256(profileRaw)):
		verdict.add("FAIL", "the rig preflight checked another profile than the one the smoke ran")
	}
}

// checkProbeCohort is the .06 packet 5.2 rule (owner D6): the storage step's
// single row passes in a clean report that replays from its session-bound
// bundle, only the image row takes a session frame, and the card is unchanged.
// Gotcha: a storage report has no checkpoints, so it stays UNKNOWN when its row
// passes (owner decision 2026-12-18); only that UNKNOWN is accepted.
func checkProbeCohort(run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile := *run.Profile
	if profile.Storage == nil {
		verdict.add("FAIL", "the cohort run names no storage row")
		return
	}
	framed := false
	for _, step := range report.Steps {
		switch step.Request.Operation {
		case "observe-storage":
			storage := step.Checkpoint
			if storage == nil || len(storage.Rows) != 1 || storage.Rows[0].Status != "PASS" {
				verdict.add("FAIL", "the storage read did not pass its single row")
				continue
			}
			// Only an unavailable capture can make a report UNKNOWN beyond its
			// missing checkpoints; a frame comparison without its frame is unclean too.
			// dupe:allow "ACCEPTED", the capture link status reportProbeEvidence sets
			unavailableCapture := slices.ContainsFunc(storage.Captures, func(link ProbeCaptureLink) bool { return link.Status != "ACCEPTED" })
			// dupe:allow "AVAILABLE", the frame comparison status reportProbeEvidence sets
			unavailableFrame := slices.ContainsFunc(storage.FrameComparisons, func(frame ProbeFrameComparisonResult) bool { return frame.Status != "AVAILABLE" })
			switch {
			case storage.Status == "FAIL":
				verdict.add("FAIL", "the storage report failed")
				continue
			case unavailableCapture || unavailableFrame:
				verdict.add("FAIL", "the storage report has an unavailable capture or frame comparison")
				continue
			}
			raw, err := readInput(filepath.Join(run.localPath(profile.Root), "storage-"+step.Request.Nonce+".evidence.json"), 4<<20)
			replayed, replayErr := reportProbeEvidence(raw)
			if err != nil || replayErr != nil || replayed.Session != profile.Session || replayed.ISOSHA256 != profile.Inputs["iso"].SHA256 || !reflect.DeepEqual(replayed, *step.Checkpoint) {
				verdict.add("FAIL", "the storage evidence does not replay to the same session-bound report")
			}
		case "observe-frame":
			framed = true
			if step.Capture == nil || step.Capture.Session != profile.Session {
				verdict.add("FAIL", "a frame report is not linked to the session")
			}
		}
	}
	if (profile.Storage.PNG != nil) != framed {
		verdict.add("FAIL", "only the image row takes a frame, and it must")
	}
	if stop := report.Steps[len(report.Steps)-1]; stop.CardAfter != profile.Inputs["card"].SHA256 {
		verdict.add("FAIL", "the cohort run changed the card")
	}
}

// probeSoakFrameRow is the port packet rule 3 frames.csv row.
var probeSoakFrameRow = regexp.MustCompile(`^part-[0-9]{3}/f[0-9]{4,}\.jpg,[0-9]+\.[0-9]{1,2},0x[0-9a-f]+,[0-9]+,[0-9]+$`)

// The gate 4 rule 5 bounds, accepted by the owner on 2026-12-07 for the soak
// profile that keeps at most probeSoakFrameCap frames. They judge the frames
// after the COM handoff: their count lies between probeSoakFrameFloor and the
// cap, their mean gap is at most probeSoakMeanGapSeconds, and their late mean
// gap is at most probeSoakLateDriftPercent above the early one.
// checkProbeSoakPace defines the gaps and the two means. The floor and the
// mean gap agree: a 30 h soak at exactly the mean gap bound has 43,200 frames.
const (
	probeSoakFrameCap         = 60000
	probeSoakFrameFloor       = 43000
	probeSoakMeanGapSeconds   = 2.5
	probeSoakLateDriftPercent = 10
	// probeSoakFrameBytes bounds one retained frame file.
	probeSoakFrameBytes = 16 << 20
)

// checkProbeSoakPace is gate 4 rule 5 over times, the frames.csv times of the
// frames after the COM handoff. The caller has already refused a time column
// that goes back.
//
// A gap is the difference between two consecutive times. The mean gap is the
// whole span (last time minus first) over the number of gaps (frames minus
// 1). A tenth is frames/10 gaps, rounded down: the early mean gap is taken
// over the first tenth, the late one over the last, and the remainder of the
// division sits in the middle.
//
// The bounds were set for the full soak profile, so a profile with another
// frame cap, such as a rehearsal soak, is UNKNOWN. On the full profile a
// frame count outside the bounds, or times that do not advance at all (a mean
// gap of 0 would keep every bound), is a FAIL that ends the check; the mean
// gap and the late drift each FAIL with their own reason. The check never
// adds a PASS: PASS is decided by the other rules.
func checkProbeSoakPace(capFrames uint64, times []float64, verdict *ProbeSegmentVerdict) {
	frames := len(times)
	switch {
	case capFrames != probeSoakFrameCap:
		verdict.add("UNKNOWN", fmt.Sprintf("gate 4 rule 5: judged only on the %d-frame soak profile, this one keeps at most %d frames (expected for a rehearsal or other short profile)", probeSoakFrameCap, capFrames))
		return
	case frames < probeSoakFrameFloor || frames > probeSoakFrameCap:
		verdict.add("FAIL", fmt.Sprintf("gate 4 rule 5: %d frames after the COM handoff, outside %d to %d", frames, probeSoakFrameFloor, probeSoakFrameCap))
		return
	case times[frames-1] <= times[0]:
		verdict.add("FAIL", fmt.Sprintf("gate 4 rule 5: the frames.csv time column does not advance over the %d frames after the COM handoff", frames))
		return
	}
	window := frames / 10
	mean := (times[frames-1] - times[0]) / float64(frames-1)
	early := (times[window] - times[0]) / float64(window)
	late := (times[frames-1] - times[frames-1-window]) / float64(window)
	if mean > probeSoakMeanGapSeconds {
		verdict.add("FAIL", fmt.Sprintf("gate 4 rule 5: mean gap %.2f s is above %.1f s", mean, probeSoakMeanGapSeconds))
	}
	// Both sides are scaled to whole percent, so a late gap exactly on the
	// bound is compared without a rounded 1.10 factor.
	if late*100 > early*(100+probeSoakLateDriftPercent) {
		verdict.add("FAIL", fmt.Sprintf("gate 4 rule 5: late mean gap %.2f s is more than %d percent above the early %.2f s", late, probeSoakLateDriftPercent, early))
	}
}

// checkProbeSoak is the port packet gate 4 pass rules 1 to 6 for the soak:
// (1) the run ends on the story target with TARGET or FINALE; (2) the new
// game reached the board through its boot handoff (control 1 written); (3)
// frames.csv equals its pin, every row has the fixed form and matches its
// go-frame-retained journal event in order (name, time, mode, story, week),
// the time column never goes back, every full part holds the policy's
// frames per part, and the rows and checkpoint events equal the report's
// frame summary; (4) every frame is read whole on both systems, equals its
// journaled hash and is a 640x480 JPEG, and on Windows (windows.06) no blank
// span (checkProbeCriterionFrame) lasts longer than the capture gap; (5)
// checkProbeSoakPace, which holds the frame count after the COM handoff for
// both systems; (6) no pinned emulator log (probeEmulogFiles) has a fault
// line (scanProbeSoakLog). The campaign allows no recovery in the soak
// (coordinator, 2026-12-05), which checkLifecycleCommon enforces for every
// kind without a planned recover.
func checkProbeSoak(platform string, run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile := *run.Profile
	root := run.localPath(profile.Root)
	reached := false
	for _, step := range report.Steps {
		reached = reached || step.WatchOutcome == "TARGET" || step.WatchOutcome == "FINALE"
	}
	if report.EndReason != "story_target_reached" || !reached {
		verdict.add("FAIL", "the soak did not end on the story target")
	}
	// Rule 2: the new game reached the board, its boot handoff having written
	// control 1 to the COM actor (with readback) before the board wait.
	if len(report.Steps) < 2 || report.Steps[1].Request.Operation != "newgame" || !slices.Contains(report.Steps[1].Effects, "boot-handoff") {
		verdict.add("FAIL", "the soak did not start a new game to the board through the boot handoff")
	}
	checkProbeSoakLogs(root, run, verdict)
	if profile.Frames == nil || profile.Frames.FramesPerPart == 0 {
		verdict.add("FAIL", "the soak samples no frames in fixed parts")
		return
	}
	csvPath := filepath.Join(root, "frames.csv")
	csvPin, pinned := run.evidence[csvPath]
	rows, err := readInput(csvPath, probeVerdictReadBytes)
	switch {
	case errors.Is(err, os.ErrNotExist):
		verdict.add("UNKNOWN", "no frames.csv")
		return
	case !pinned:
		verdict.add("UNKNOWN", "frames.csv is not pinned")
		return
	case err != nil:
		verdict.add("UNKNOWN", "frames.csv is unreadable")
		return
	case int64(len(rows)) != csvPin.Size || fmt.Sprintf("%x", sha256.Sum256(rows)) != csvPin.SHA256:
		verdict.add("FAIL", "frames.csv differs from its pin")
		return
	}
	retained, checkpoints, journalReason := probeSoakFrameEvents(run)
	if journalReason != "" {
		verdict.add("UNKNOWN", journalReason)
	}
	lines := strings.Split(strings.TrimSuffix(string(rows), "\n"), "\n")
	parts := map[string]int{}
	// plainParts holds the part folders already checked not to be links.
	plainParts := map[string]bool{}
	afterHandoff := []float64{} // frame times once the story column is at least 1 (after the COM handoff)
	// previous is the time of the row before, for the check that the time
	// column never goes back and for a blank span still open at the end.
	previous := 0.0
	// windows.06: the count of uniform frames, the longest blank span, the
	// time of the last frame that showed something (the screen may have gone
	// blank any time after it), and whether a blank span is open.
	uniform, longestBlank, lastContent, blank := 0, 0.0, 0.0, false
	for index, line := range lines[1:] {
		if !probeSoakFrameRow.MatchString(line) {
			verdict.add("FAIL", "a frames.csv row has the wrong form")
			return
		}
		fields := strings.Split(line, ",")
		name := fields[0]
		seconds, _ := strconv.ParseFloat(fields[1], 64)
		// The time column must never go back on either system (owner,
		// 2026-12-07): the rule 5 gaps and the windows.06 blank spans are only
		// meaningful on such a column.
		if index > 0 && seconds < previous {
			verdict.add("FAIL", "the frames.csv time column goes back at "+name)
			return
		}
		previous = seconds
		if story, _ := strconv.Atoi(fields[3]); story >= 1 {
			afterHandoff = append(afterHandoff, seconds)
		}
		parts[filepath.Dir(name)]++
		// Each row is the journaled frame event of the same position; the
		// frame bytes are then checked against that event's hash.
		event := probeSoakFrameEvent{}
		if journalReason == "" && index < len(retained) {
			event = retained[index]
			if !event.matches(fields) {
				verdict.add("FAIL", "frames.csv row "+name+" differs from its journal event")
				return
			}
		}
		frame, failure := readProbeSoakFrame(root, name, plainParts)
		if failure != "" {
			verdict.add("FAIL", failure)
			return
		}
		if event.JPEGSHA256 != "" && fmt.Sprintf("%x", sha256.Sum256(frame)) != event.JPEGSHA256 {
			verdict.add("FAIL", "a frame differs from its journaled hash: "+name)
			return
		}
		if platform != "windows" {
			if config, format, err := image.DecodeConfig(bytes.NewReader(frame)); err != nil || format != "jpeg" || config.Width != 640 || config.Height != 480 {
				verdict.add("FAIL", "a frame is not a 640x480 JPEG: "+name)
				return
			}
			continue
		}
		// windows.06 judges Windows frames by what they show. A short uniform
		// run is a normal fade; a blank screen held longer than the capture
		// gap is the failure. The sampler keeps no unchanged frame, so a held
		// screen is one uniform frame and a time gap: a blank span runs from
		// the last frame that showed something to the next one.
		if index == 0 {
			lastContent = seconds
		}
		_, _, err = checkProbeCriterionFrame(frame)
		switch {
		case errors.Is(err, errProbeUniformFrame):
			uniform, blank = uniform+1, true
		case err != nil:
			verdict.add("FAIL", "a frame fails the windows.06 criterion: "+name+": "+err.Error())
			return
		default:
			if blank {
				longestBlank, blank = max(longestBlank, seconds-lastContent), false
			}
			lastContent = seconds
		}
	}
	if platform == "windows" {
		if blank {
			longestBlank = max(longestBlank, previous-lastContent)
		}
		verdict.add("PASS", fmt.Sprintf("windows.06 information: %d uniform frames, longest blank span %.1f s", uniform, longestBlank))
		if longestBlank > probeCaptureGapSeconds {
			verdict.add("FAIL", fmt.Sprintf("windows.06: a blank span of %.1f s is longer than the %d s capture gap", longestBlank, probeCaptureGapSeconds))
		}
	}
	names := slices.Sorted(maps.Keys(parts))
	for index, name := range names {
		if index < len(names)-1 && parts[name] != int(profile.Frames.FramesPerPart) {
			verdict.add("FAIL", "a full frame part does not hold the frames per part: "+name)
		}
	}
	// The length credit counts the summary's frames, so they must be the
	// frames verified here.
	switch summary := report.Frames; {
	case journalReason != "":
	case len(retained) != len(lines)-1:
		verdict.add("FAIL", fmt.Sprintf("frames.csv has %d rows and the journal %d retained frames", len(lines)-1, len(retained)))
	case summary == nil:
		verdict.add("FAIL", "the soak report has no frame summary")
	case summary.SelectedCommits != uint64(len(retained)) || summary.CheckpointCommits != uint64(checkpoints):
		verdict.add("FAIL", "the frame counts differ from the verified frames")
	}
	checkProbeSoakPace(profile.Frames.MaxRetainedFrames, afterHandoff, verdict)
}

// readProbeSoakFrame reads one listed frame whole, as readInput would: a
// regular file of 1 B to probeSoakFrameBytes in a part folder, neither of
// them a link (the names come from the run's own CSV), and the file read the
// one Lstat saw. plainParts caches the part folders already checked. It
// returns the bytes or the FAIL reason.
func readProbeSoakFrame(root, name string, plainParts map[string]bool) ([]byte, string) {
	path := filepath.Join(root, filepath.FromSlash(name))
	if folder := filepath.Dir(path); !plainParts[folder] {
		info, err := os.Lstat(folder)
		if err != nil || !info.IsDir() {
			return nil, "a frame part is not a plain folder: " + filepath.Dir(name)
		}
		plainParts[folder] = true
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > probeSoakFrameBytes {
		return nil, "a listed frame is missing or not a bounded regular file: " + name
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, "a listed frame is missing or not a bounded regular file: " + name
	}
	defer file.Close()
	opened, statErr := file.Stat()
	frame, err := io.ReadAll(io.LimitReader(file, probeSoakFrameBytes+1))
	if statErr != nil || !os.SameFile(info, opened) || err != nil || int64(len(frame)) != info.Size() {
		return nil, "a listed frame changed while it was read: " + name
	}
	return frame, ""
}

// probeSoakFrameEvent is the part of a go-frame-retained journal event a
// frames.csv row is bound to.
type probeSoakFrameEvent struct {
	Checkpoint int     `json:"checkpoint"`
	T          float64 `json:"t"`
	Mode       uint64  `json:"mode"`
	Story      uint64  `json:"story"`
	Week       uint64  `json:"week"`
	JPEG       string  `json:"jpeg"`
	JPEGSHA256 string  `json:"jpeg_sha256"`
}

// matches reports whether a frames.csv row (already of the fixed form) is
// this event as the frame publisher wrote it: the name, the time to two
// decimals, the mode in hex, the story and the week.
func (event probeSoakFrameEvent) matches(fields []string) bool {
	mode, modeErr := strconv.ParseUint(fields[2][2:], 16, 64)
	story, storyErr := strconv.ParseUint(fields[3], 10, 64)
	week, weekErr := strconv.ParseUint(fields[4], 10, 64)
	return event.JPEG == fields[0] && strconv.FormatFloat(event.T, 'f', 2, 64) == fields[1] && modeErr == nil && mode == event.Mode && storyErr == nil && story == event.Story && weekErr == nil && week == event.Week
}

// probeSoakFrameEvents reads the soak's pinned journal through
// probeSegmentJournal and returns its go-frame-retained events with
// checkpoint 0, in order, and its count of go-checkpoint-jpeg events. Each
// line is first read for its event kind; a line that does not decode, or a
// frame event that does not, makes the journal unreadable (the reason), as
// in probeFirstComparedPoll: skipping a line could shift every later row.
// A retained event with no jpeg_sha256 makes it invalid the same way
// (UNKNOWN): its frame could not be bound to the journal, so it is not
// skipped.
func probeSoakFrameEvents(run ProbeSegmentRun) (retained []probeSoakFrameEvent, checkpoints int, reason string) {
	lines, err := probeSegmentJournal(run)
	if err != nil {
		return nil, 0, "the journal is unreadable"
	}
	for _, line := range lines {
		var kind struct {
			Event string `json:"event"`
		}
		if json.Unmarshal([]byte(line), &kind) != nil {
			return nil, 0, "the journal is unreadable"
		}
		switch kind.Event {
		case "go-checkpoint-jpeg":
			checkpoints++
		case "go-frame-retained":
			var event probeSoakFrameEvent
			if json.Unmarshal([]byte(line), &event) != nil {
				return nil, 0, "the journal is unreadable"
			}
			switch {
			case event.Checkpoint != 0:
			case event.JPEGSHA256 == "":
				return nil, 0, "the journal has a retained frame event with no hash"
			default:
				retained = append(retained, event)
			}
		}
	}
	return retained, checkpoints, ""
}

// probeSoakFaultLine is gate 4 rule 6: an emulator log line that is one of
// the seven fault messages read from the PCSX2 v2.8.2 binary (a TLB miss, an
// EE address or bus error, a jump to an unmapped recLUT page, the cpuTlbMiss
// and EXL exception traces, a nested Level 2 exception). The timestamp
// prefix is optional and indentation allowed, so a log written with
// EnableTimestamps=false is still judged. A new pinned emulator build means
// reading these strings again.
var probeSoakFaultLine = regexp.MustCompile(`^(\[ *[0-9]+\.[0-9]+\] +)? *(TLB Miss, pc=0x[0-9a-f]+ addr=0x[0-9a-f]+ \[|Address Error, addr=0x|Bus Error, addr=0x|Jump to unmapped recLUT page \(PC: 0x|cpuTlbMiss pc:|cpuException: Status\.EXL = 1 cause |\*PCSX2\* FIX ME: Level 2 cpuException)`)

// checkProbeSoakLogs is rule 6 over the emulator logs the lifecycle wrote
// (probeEmulogFiles): each must be pinned (UNKNOWN otherwise) and pass
// scanProbeSoakLog; a soak that left no live log is UNKNOWN.
func checkProbeSoakLogs(root string, run ProbeSegmentRun, verdict *ProbeSegmentVerdict) {
	logs := probeEmulogFiles(root)
	if len(logs) == 0 || filepath.Base(logs[0]) != probeEmulogName {
		verdict.add("UNKNOWN", "the soak left no emulator log")
	}
	for _, path := range logs {
		pin, pinned := run.evidence[path]
		if !pinned {
			verdict.add("UNKNOWN", "the emulator log "+filepath.Base(path)+" is not pinned")
			continue
		}
		if status, reason := scanProbeSoakLog(path, pin); status != "" {
			verdict.add(status, reason)
		}
	}
}

// scanProbeSoakLog reads one pinned emulator log in a single streaming pass:
// the bytes of the regular file Lstat saw, up to one past the pinned size,
// feed both a sha256 and a line scanner (lines up to 1 MiB) that counts
// probeSoakFaultLine matches and keeps the first. A log of another size or
// hash than its pin changed after pinning (FAIL), judged before any scanner
// error; a match is FAIL with the count and the first line; a line over
// 1 MiB in the pinned bytes or a read error is UNKNOWN. A clean log gives
// "", "".
func scanProbeSoakLog(path string, pin RegistryInput) (status, reason string) {
	name := filepath.Base(path)
	info, err := os.Lstat(path)
	switch {
	case err != nil || !info.Mode().IsRegular():
		return "UNKNOWN", "the emulator log is unreadable: " + name
	case info.Size() != pin.Size:
		return "FAIL", "the emulator log changed after it was pinned: " + name
	}
	file, err := openProbeFileAt(nil, path, os.O_RDONLY, 0)
	if err != nil {
		return "UNKNOWN", "the emulator log is unreadable: " + name
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(info, opened) {
		return "FAIL", "the emulator log changed after it was pinned: " + name
	}
	digest := sha256.New()
	stream := io.TeeReader(io.LimitReader(file, pin.Size+1), digest)
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
	faults, first := 0, ""
	for lines.Scan() {
		if probeSoakFaultLine.Match(lines.Bytes()) {
			if faults == 0 {
				first = lines.Text()
			}
			faults++
		}
	}
	// A scanner that stopped early (a line over 1 MiB) leaves bytes unhashed;
	// they are hashed before the scanner error is read, so a replaced log
	// reads as changed. One byte past the pin makes a grown log's hash differ.
	_, drainErr := io.Copy(io.Discard, stream)
	changed := fmt.Sprintf("%x", digest.Sum(nil)) != pin.SHA256
	switch {
	case drainErr == nil && changed:
		return "FAIL", "the emulator log changed after it was pinned: " + name
	case lines.Err() != nil:
		return "UNKNOWN", "the emulator log is unreadable: " + name + ": " + lines.Err().Error()
	case drainErr != nil:
		return "UNKNOWN", "the emulator log is unreadable: " + name + ": " + drainErr.Error()
	case faults != 0:
		return "FAIL", fmt.Sprintf("the emulator log %s has %d fault lines, the first: %s", name, faults, strings.TrimSpace(first))
	}
	return "", ""
}

// checkProbeDiagnostic03 judges what the .03 hook run itself shows of the
// L-03 rule, beyond every step ending COMPLETED: the watch's zone result is
// clean with compared polls, the hook counter ended above zero (the
// dispatcher ran and the board was reached; the tripwire already enforces
// that it only rose), whether a compared poll read the counter at 0 before
// the dispatcher ran (from the journal's raw rising reads; when none did,
// that rule is UNKNOWN, not assumed), the oracle reads and the
// truncated-packet replay pass judgeProbeDiagnosticReads, the two native
// refusals (below), the pinned zone battery report passes
// judgeProbeZoneBattery's rule (its counts lead the result), and the card is
// unchanged. Every L-03 rule is now judged, so the segment passes only when
// each of these legs passes; a FAIL outranks any UNKNOWN.
func checkProbeDiagnostic03(platform string, run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	// The steps follow probeSegmentOperations["diagnostic-03"] (initial,
	// newgame, watch, observe-diagnostic, refuse-read-image, cold,
	// refuse-read-stale, stop), so report.Steps[2] is the watch.
	profile, watch := *run.Profile, report.Steps[2]
	var zone *ProbeZoneWatch
	if profile.Policy != nil {
		zone = profile.Policy.Zone
	}
	counter := -1 // the counter's index in the zone words
	if zone != nil {
		counter = slices.IndexFunc(zone.Words, func(word ProbeZoneWord) bool { return word.Rises })
	}
	switch {
	case counter < 0:
		verdict.add("FAIL", "the diagnostic run declares no zone with a rising counter")
	case watch.Zone == nil:
		verdict.add("UNKNOWN", "the watch has no zone summary")
	case watch.Zone.Result == "tripped":
		verdict.add("FAIL", "the zone tripwire tripped")
	case watch.Zone.Result != "clean":
		verdict.add("UNKNOWN", "the zone result is "+watch.Zone.Result+": "+watch.Zone.Reason)
	case counter >= len(watch.Zone.Words) || watch.Zone.Words[counter] == 0:
		verdict.add("FAIL", "the hook counter is still 0 after the watch: the dispatcher never ran")
	default:
		verdict.add("PASS", fmt.Sprintf("the zone stayed clean over %d compared polls and the counter ended at %d", watch.Zone.Compared, watch.Zone.Words[counter]))
	}
	// Counter 0 before the dispatcher, from the first compared poll's raw
	// read: later polls can only read more, or the tripwire trips.
	if counter >= 0 {
		const rule = "L-03 counter 0 before the dispatcher"
		switch start, missing := probeFirstComparedPoll(run, zone.Words[counter].Address); {
		case missing != "":
			verdict.add("UNKNOWN", rule+" is not judged: "+missing)
		case start == 0:
			verdict.add("PASS", rule+": the first compared poll read the counter at 0")
		default:
			verdict.add("UNKNOWN", fmt.Sprintf("%s is not judged: the first compared poll read the counter at %d", rule, uint32(start)))
		}
	}
	// The last completed oracle read, the one the refusal steps replay.
	read := -1
	for index, step := range report.Steps {
		if step.Request.Operation == "observe-diagnostic" && step.Status == "COMPLETED" {
			read = index
		}
	}
	if counter >= 0 {
		judgeProbeDiagnosticReads(run, report, read, *zone, counter, verdict)
	} else {
		verdict.add("UNKNOWN", "L-03 oracle reads are not judged: the run declares no rising counter")
	}
	// The native refusals. Empty effects are true by construction (a
	// request-level refusal writes no effect receipt), so the PASS says what
	// the native run adds and what it does not. Steps are found by name, so
	// the rule holds whatever the operation table admitted; a refusal step
	// that did not end REFUSED leaves the rule UNKNOWN here, and the expect
	// rule judges the step itself.
	const refusalsUnjudged = "L-03 native refusals are not judged: "
	effects, wrongCause, unrefused := false, false, ""
	for _, operation := range []string{"refuse-read-image", "refuse-read-stale"} {
		index := slices.IndexFunc(report.Steps, func(step ProbeLifecycleStep) bool { return step.Request.Operation == operation })
		if index < 0 {
			unrefused = cmp.Or(unrefused, operation)
			continue
		}
		step := report.Steps[index]
		effects = effects || len(step.Effects) != 0 || step.Memory != nil
		if step.Status != "REFUSED" {
			unrefused = cmp.Or(unrefused, operation)
			continue
		}
		cause, prefixed := strings.CutPrefix(step.Reason, probeDiagnosticRefusals[operation].Prefix+": ")
		wrongCause = wrongCause || !prefixed || !probeDiagnosticRefusalCause(operation, platform, cause)
	}
	stale := slices.IndexFunc(report.Steps, func(step ProbeLifecycleStep) bool { return step.Request.Operation == "refuse-read-stale" })
	cold := -1
	if read >= 0 && stale > read {
		if found := slices.IndexFunc(report.Steps[read:stale], func(step ProbeLifecycleStep) bool { return step.Request.Operation == "cold" }); found >= 0 {
			cold = read + found
		}
	}
	switch {
	case read < 0:
		verdict.add("UNKNOWN", refusalsUnjudged+"the run has no completed oracle read")
	case effects:
		verdict.add("FAIL", "a refused diagnostic read had effects")
	case unrefused != "":
		verdict.add("UNKNOWN", refusalsUnjudged+unrefused+" did not end REFUSED")
	case wrongCause:
		verdict.add("FAIL", "refused diagnostic read for a cause outside the "+platform+" refusal table")
	case cold < 0:
		verdict.add("UNKNOWN", "the stale read has no relaunch before it")
	case report.Steps[cold].Status != "COMPLETED":
		verdict.add("UNKNOWN", refusalsUnjudged+"the relaunch before the stale read did not complete")
	// Identity only (epoch left out): a new epoch on the old process is no
	// relaunch either.
	case report.Steps[read].Owned == nil || report.Steps[cold].Owned == nil || report.Steps[cold].Epoch <= report.Steps[read].Epoch || sameProbeProcess(ProbeLifecycleStep{Owned: report.Steps[read].Owned}, ProbeLifecycleStep{Owned: report.Steps[cold].Owned}):
		verdict.add("FAIL", "the stale read was not stale: no relaunch")
	case !sameProbeProcess(report.Steps[cold], report.Steps[len(report.Steps)-1]):
		verdict.add("FAIL", "the stop did not end the relaunched process")
	default:
		verdict.add("PASS", "L-03 native refusals: other image and stale session refused with no effects, before any read, by the plan image check and the live process check (the PINE side is not observed)")
	}
	judgeProbeZoneBattery(run.ZoneBattery, verdict)
	// The card baseline is the pinned input card, as checkProbeSmoke,
	// checkProbeCohort and checkRefusedCapture judge it. No native run has
	// shown that hash unchanged over a hook run yet, so until the first real
	// diagnostic-03 run a difference is UNKNOWN with its own reason, not
	// FAIL (zone credit plan, to confirm natively).
	switch stop, card := report.Steps[len(report.Steps)-1], profile.Inputs["card"].SHA256; {
	case card == "" || stop.CardAfter == "":
		verdict.add("UNKNOWN", "L-03 card unchanged is not judged: the run carries no card evidence")
	case stop.CardAfter != card:
		verdict.add("UNKNOWN", "L-03 card unchanged is not judged: the card after the run differs from the pinned input card, and no native diagnostic-03 run has shown it unchanged yet")
	}
}

// judgeProbeDiagnosticReads judges the L-03 oracle reads from the last
// completed observe-diagnostic step, report.Steps[read], the one the
// refusal steps replay, and its memory report artifact. The step itself
// compared the hook image with the recipe (readback) and read the zone with
// every word but the counter guarded, so a COMPLETED step already means the
// reads equalled the recipe words; this judge rechecks that from the pinned
// artifact: the file is the step's report, bound to this session, the hook
// image and the embedded recipe, covers exactly the guards and zone words,
// and holds the zone's words. The counter is a reader cross-check against
// the watch's own last read, not proof the hook ran. The same artifact's
// packets then carry the truncated-packet replay, which needs the read's
// go-records admission in the run root. With no completed oracle read
// (read < 0) both rules are UNKNOWN here; the expect rule FAILs the step.
func judgeProbeDiagnosticReads(run ProbeSegmentRun, report ProbeLifecycleReport, read int, zone ProbeZoneWatch, counter int, verdict *ProbeSegmentVerdict) {
	const unjudged = "L-03 oracle reads are not judged: "
	const replayUnjudged = "L-03 truncated-packet replay is not judged: "
	if read < 0 {
		verdict.add("UNKNOWN", unjudged+"the run has no completed oracle read")
		verdict.add("UNKNOWN", replayUnjudged+"the run has no completed oracle read")
		return
	}
	profile, watch, step := *run.Profile, report.Steps[2], report.Steps[read]
	if step.Evidence == nil || step.Memory == nil {
		verdict.add("UNKNOWN", unjudged+"the diagnostic read left no memory report")
		verdict.add("UNKNOWN", replayUnjudged+"the diagnostic read left no memory report")
		return
	}
	raw, err := readInput(run.localPath(step.Evidence.Path), 4<<20)
	if err != nil {
		verdict.add("UNKNOWN", unjudged+"the memory report is unreadable")
		verdict.add("UNKNOWN", replayUnjudged+"the memory report is unreadable")
		return
	}
	var memory ProbeMemoryReport
	if int64(len(raw)) != step.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(raw)) != step.Evidence.SHA256 || json.Unmarshal(raw, &memory) != nil || !reflect.DeepEqual(memory, *step.Memory) {
		verdict.add("FAIL", "the diagnostic memory report differs from its step")
		return
	}
	// Each binding is its own term, named in the FAIL. The path is compared
	// where the root is now, so a root copied from another machine matches.
	var table probeLifecycleTable
	_ = json.Unmarshal(probeLifecycleActions, &table)
	iso := profile.Inputs["iso"].SHA256
	for _, binding := range []struct {
		term  string
		holds bool
	}{
		{"path", run.localPath(step.Evidence.Path) == filepath.Join(run.localPath(profile.Root), "diagnostic-"+step.Request.Nonce+".memory.json")},
		{"provenance", memory.Provenance == "owned_go" && memory.ProcessGuarded},
		{"session", memory.Session == profile.Session},
		{"epoch", memory.Epoch == step.Epoch},
		{"image", iso != "" && memory.ISOSHA256 == iso && memory.ImageSHA256 == iso},
		{"recipe", memory.DiagnosticVersion == fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData))},
		{"source", memory.SourceSHA256 == table.SourceSHA256},
		{"build", memory.BuildSHA256 == profile.Program.SHA256},
	} {
		if !binding.holds {
			verdict.add("FAIL", "the diagnostic read is not bound to this session, image and recipe: "+binding.term)
			return
		}
	}
	words := slices.Concat(zone.Guards[:], zone.Words)
	slices.SortFunc(words, func(a, b ProbeZoneWord) int { return cmp.Compare(a.Address, b.Address) })
	covered := len(memory.Observations) == len(words)
	for index := 0; covered && index < len(words); index++ {
		request, decodeErr := hex.DecodeString(memory.Observations[index].RequestHex)
		covered = decodeErr == nil && len(request) == 9 && request[4] == 2 && binary.LittleEndian.Uint32(request[5:]) == words[index].Address && memory.Observations[index].ID == fmt.Sprintf("0x%08x", words[index].Address)
	}
	if !covered {
		verdict.add("FAIL", "the diagnostic read does not cover the zone")
		return
	}
	// The truncated-packet replay over the read's own bytes: the recorded
	// packets, replayed whole through the saved reader under the admission
	// the read was bound to and the plan the step built, give the same
	// observations and decoded values; each packet cut short at every read
	// boundary (probeReplayCuts), the others whole, is refused with its exact
	// text and no report. An admission this host cannot admit, or one bound
	// to another step, epoch or image, leaves the rule UNKNOWN, not FAIL.
	// The lifecycle builds a read's admission from the last completed owned
	// step before it (lastOwnedStep), so that step's nonce is the one the
	// admission names, not the read's own.
	admission, admissionErr := readInput(filepath.Join(run.localPath(profile.Root), "go-records-"+step.Request.Nonce+".json"), 1<<20)
	admitted, admitErr := admitProbeRecords(admission, probeRecordsSaved)
	owner := ""
	for index := read - 1; index >= 0 && owner == ""; index-- {
		if report.Steps[index].Status == "COMPLETED" && report.Steps[index].Owned != nil {
			owner = report.Steps[index].Request.Nonce
		}
	}
	base, planErr := planProbeDiagnosticRead(ProbeMemoryBundle{Version: 1, SourceSHA256: memory.SourceSHA256, Admission: admission, BuildSHA256: memory.BuildSHA256, ImageSHA256: memory.ImageSHA256}, zone)
	var whole ProbeMemoryReport
	var wholeErr error
	if planErr == nil {
		whole, wholeErr = replayProbeMemoryObservations(base, memory.Observations)
	}
	switch {
	case admissionErr != nil || fmt.Sprintf("%x", sha256.Sum256(admission)) != memory.SessionEvidenceSHA256:
		verdict.add("UNKNOWN", replayUnjudged+"the read's admission is missing or differs from its report")
	case admitErr != nil:
		verdict.add("UNKNOWN", replayUnjudged+"the read's admission is not admitted on this host: "+admitErr.Error())
	case admitted.Nonce != owner || admitted.Epoch != step.Epoch || admitted.ISOSHA256 != iso:
		verdict.add("UNKNOWN", replayUnjudged+"the read's admission is bound to another step, epoch or image")
	case planErr != nil:
		verdict.add("UNKNOWN", replayUnjudged+planErr.Error())
	case wholeErr != nil || !reflect.DeepEqual(whole.Observations, memory.Observations) || !reflect.DeepEqual(whole.Decoded, memory.Decoded):
		verdict.add("FAIL", "the recorded diagnostic packets do not replay to the same report")
	default:
		cuts, refused := 0, true
	cutting:
		for index, observation := range memory.Observations {
			reply, _ := hex.DecodeString(observation.ReplyHex)
			for _, cut := range probeReplayCuts {
				observations := slices.Clone(memory.Observations)
				observations[index].ReplyHex = hex.EncodeToString(cut.Cut(reply))
				partial, err := replayProbeMemoryObservations(base, observations)
				switch {
				case err == nil || len(partial.Observations) != 0:
					verdict.add("FAIL", fmt.Sprintf("a truncated packet was accepted at %s cut %s", observation.ID, cut.Name))
				case err.Error() != cut.Refusal:
					verdict.add("FAIL", fmt.Sprintf("a truncated packet refused for the wrong reason at %s cut %s: %v", observation.ID, cut.Name, err))
				default:
					cuts++
					continue
				}
				refused = false
				break cutting
			}
		}
		if refused {
			verdict.add("PASS", fmt.Sprintf("L-03 truncated-packet replay: %d packets, %d cuts, all refused", len(memory.Observations), cuts))
		}
	}
	counted := uint64(0) // the counter word the oracle read saw
	for index, word := range words {
		value := memory.Observations[index].Value
		switch {
		case word.Rises:
			counted = value
		case value != uint64(word.Word):
			verdict.add("FAIL", fmt.Sprintf("L-03 oracle read differs at 0x%08x", word.Address))
			return
		}
	}
	switch {
	case counted == 0:
		verdict.add("FAIL", "L-03 counter read 0 after the watch (reader cross-check)")
	case watch.Zone == nil || counter >= len(watch.Zone.Words):
		verdict.add("UNKNOWN", unjudged+"the watch has no last counter read")
	case counted < uint64(watch.Zone.Words[counter]):
		verdict.add("FAIL", "L-03 counter read below the watch's last read (reader cross-check)")
	default:
		verdict.add("PASS", fmt.Sprintf("L-03 oracle reads: %d words equal the recipe words read back from the hook image; counter at %d, not below the watch", len(words)-1, counted))
	}
}

// countProbeZoneBattery groups a pinned battery report's findings into the
// numbers the .03 credit quotes (ProbeZoneBatteryCounts). The diagnostic-03
// check judges by them and the verdict output carries them, so both read
// one grouping.
func countProbeZoneBattery(report ZoneBatteryReport) ProbeZoneBatteryCounts {
	var counts ProbeZoneBatteryCounts
	for _, zone := range report.Zones {
		switch zone.Name {
		case zoneCounter:
			counts.CounterFindings += len(zone.Allowlisted) + len(zone.Remaining)
		case zoneStub:
			counts.StubFindings += len(zone.Allowlisted) + len(zone.Remaining)
			counts.Cleared += len(zone.Allowlisted)
			for _, finding := range zone.Remaining {
				switch {
				case finding.Review != "":
					counts.NotCleared++
				case finding.Reason == zoneLoopReason:
					counts.Loop++
				default:
					counts.NeverReviewed++
				}
			}
		}
	}
	return counts
}

// judgeProbeZoneBattery judges the diagnostic-03 segment's pinned zone
// battery report (zone credit plan sections 5 and 6, option B), which
// loadProbeSegmentRun has bound to this campaign. Its counts lead the
// result, before every other reason (owner decision 2026-12-07: a list of
// mostly not-cleared findings must be obvious to any reader). Then:
//   - the counter check, which proves the recipe's marked counter is the
//     stub's $gp target on the release image, must PASS, and any FAIL
//     check, reference hit, strict threat or $gp access FAILs;
//   - a zone may be UNKNOWN only for its remaining findings, which the
//     battery marks as RemainingOnly; any other zone gives each reason
//     with its status, such as UNKNOWN for a battery run with no ELF to
//     index;
//   - the stub's loop, cleared and not-cleared findings are accepted and
//     counted, a never-reviewed one leaves the rule UNKNOWN, and the
//     counter zone's findings are accepted under A3 (A1 and A3 are the
//     zone credit plan's assumptions, section 6).
//   - the report is the battery's own: a zone other than stub and counter,
//     or a check or zone status other than PASS, FAIL or UNKNOWN, FAILs
//     (loadProbeSegmentRun has refused unknown fields).
//
// Two choices of this rule: a report that lacks the counter check or a zone
// FAILs, as a report that cannot show the rule; and a check other than the
// counter and zone checks that is UNKNOWN (the caller-saved census without
// flow summaries) leaves the rule UNKNOWN rather than FAIL. It is its own
// function, not part of countProbeZoneBattery (which only groups findings
// and also serves the outcome) or judgeProbeZoneCoverage (which judges
// watch steps, not a report).
func judgeProbeZoneBattery(battery *ZoneBatteryReport, verdict *ProbeSegmentVerdict) {
	if battery == nil {
		verdict.add("UNKNOWN", "no pinned zone battery report")
		return
	}
	counts := countProbeZoneBattery(*battery)
	verdict.Reasons = append([]string{counts.String()}, verdict.Reasons...)
	// statuses are the ones the battery gives; a report with any other was
	// not made by it.
	statuses := []string{"PASS", "FAIL", "UNKNOWN"}
	countered := false
	for _, check := range battery.Checks {
		countered = countered || check.Name == "counter"
		switch {
		case !slices.Contains(statuses, check.Status):
			verdict.add("FAIL", fmt.Sprintf("the pinned zone battery check %q has the status %q, not PASS, FAIL or UNKNOWN", check.Name, check.Status))
		case check.Status == "PASS":
		case check.Name == "counter", check.Status == "FAIL":
			verdict.add("FAIL", fmt.Sprintf("the pinned zone battery check %q is %s: %s", check.Name, check.Status, check.Detail))
		case check.Name != "stub zone" && check.Name != "counter zone":
			verdict.add(check.Status, fmt.Sprintf("the pinned zone battery check %q is %s: %s", check.Name, check.Status, check.Detail))
		}
	}
	zones := map[string]bool{}
	for _, zone := range battery.Zones {
		zones[zone.Name] = true
		switch {
		case zone.Name != zoneStub && zone.Name != zoneCounter:
			verdict.add("FAIL", fmt.Sprintf("the pinned zone battery names a zone %q, not stub or counter", zone.Name))
			continue
		case !slices.Contains(statuses, zone.Status):
			verdict.add("FAIL", fmt.Sprintf("the pinned zone battery's %s zone has the status %q, not PASS, FAIL or UNKNOWN", zone.Name, zone.Status))
			continue
		case zone.RemainingOnly && zone.Status != "UNKNOWN":
			// The battery marks only an UNKNOWN zone; the mark on any other
			// would skip its reasons below.
			verdict.add("FAIL", fmt.Sprintf("the pinned zone battery's %s zone is %s yet marked UNKNOWN for its remaining findings alone", zone.Name, zone.Status))
			continue
		}
		if !zone.Clean || len(zone.StrictStrideThreats) != 0 || len(zone.GPAccesses) != 0 {
			verdict.add("FAIL", "the pinned zone battery finds a reference, strict threat or $gp access in the "+zone.Name+" zone")
		}
		if zone.RemainingOnly {
			continue
		}
		for _, reason := range zone.Reasons {
			verdict.add(zone.Status, fmt.Sprintf("the pinned zone battery's %s zone is %s: %s", zone.Name, zone.Status, reason))
		}
	}
	if !countered || !zones[zoneStub] || !zones[zoneCounter] {
		verdict.add("FAIL", "the pinned zone battery report lacks the counter check or a zone")
	}
	if counts.NeverReviewed != 0 {
		verdict.add("UNKNOWN", fmt.Sprintf("%d stub findings in the pinned zone battery were never reviewed", counts.NeverReviewed))
	}
}

// String is the counts as the .03 result and credit quote them: the three
// review outcomes first, then what the assumptions A1 and A3 accept (zone
// credit plan section 6). It is the one wording of the counts, and it
// leads two outputs: judgeProbeZoneBattery puts it first in the
// diagnostic-03 result, and verdictProbeCriteria first in the .03 line of
// the campaign report.
func (counts ProbeZoneBatteryCounts) String() string {
	return fmt.Sprintf("pinned zone battery: %d cleared, %d not cleared, %d never reviewed, of %d stub findings (%d loop findings under A1); %d counter findings accepted under A3",
		counts.Cleared, counts.NotCleared, counts.NeverReviewed, counts.StubFindings, counts.Loop, counts.CounterFindings)
}

// probeVerdictReadBytes is the largest pinned output the segment checks and
// the verdict read whole (maxInputBytes, the readInput maximum); the spec
// check bounds the journal and frames.csv by it.
const probeVerdictReadBytes = maxInputBytes

// probeSegmentJournal reads a segment run's events.jsonl (pinned by the
// index) as its lines, for the segment checks that judge journaled events.
func probeSegmentJournal(run ProbeSegmentRun) ([]string, error) {
	journal, err := readInput(filepath.Join(run.localPath(run.Profile.Root), "events.jsonl"), probeVerdictReadBytes)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(journal), "\n"), "\n"), nil
}

// probeFirstComparedPoll returns the raw read of the rising word at counter
// in a diagnostic run's first compared poll (the first go-watch-progress
// event with zone_checked), or why it has none. Unlike checkRefusedCapture,
// which skips a line it cannot decode, a line that does not decode makes
// the journal unreadable here: skipping it could make a later poll pass
// for the first one.
func probeFirstComparedPoll(run ProbeSegmentRun, counter uint32) (ProbeHexWord, string) {
	lines, err := probeSegmentJournal(run)
	if err != nil {
		return 0, "the journal is unreadable"
	}
	for _, line := range lines {
		var progress struct {
			Event   string                `json:"event"`
			Checked bool                  `json:"zone_checked"`
			Rising  []ProbeZoneRisingRead `json:"zone_rising"`
		}
		if json.Unmarshal([]byte(line), &progress) != nil {
			return 0, "the journal is unreadable"
		}
		if progress.Event != "go-watch-progress" || !progress.Checked {
			continue
		}
		for _, rising := range progress.Rising {
			if uint32(rising.Address) == counter {
				return rising.Read, ""
			}
		}
		return 0, "the first compared poll has no counter read"
	}
	return 0, "no compared poll"
}

// checkRefusedCapture is the plan 1.7a rule beyond the canonical expect. The
// journal (pinned by the index) must hold exactly open, applied and restored
// for the one refuse-capture step, on a snaps folder under the run's root.
// restored is journaled only after the restore confirmed the folder private
// again through its held handle, so the pinned journal is the restore proof;
// the folder of a copied root is never re-inspected. The capture took no
// frame and the card is unchanged.
func checkRefusedCapture(platform string, run ProbeSegmentRun, report ProbeLifecycleReport, verdict *ProbeSegmentVerdict) {
	profile := *run.Profile
	lines, err := probeSegmentJournal(run)
	if err != nil {
		verdict.add("UNKNOWN", "the journal is unreadable")
		return
	}
	states := map[string][]string{}
	folders := map[string][]string{}
	for _, line := range lines {
		var event struct {
			Event, State, Folder, Nonce string
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Event == "go-capture-restriction" {
			states[event.Nonce] = append(states[event.Nonce], event.State)
			folders[event.Nonce] = append(folders[event.Nonce], event.Folder)
		}
	}
	step := report.Steps[1]
	nonce := step.Request.Nonce
	if len(states) != 1 || !slices.Equal(states[nonce], []string{"open", "applied", "restored"}) {
		verdict.add("FAIL", "refused capture "+nonce+" lacks exactly its open, applied and restored events")
	}
	for _, folder := range folders[nonce] {
		if folder != folders[nonce][0] || !strings.HasPrefix(folder, profile.Root+probeSpecSeparator(platform)) {
			verdict.add("FAIL", "the restricted folder is not one snaps folder under the run root")
			break
		}
	}
	if step.Capture != nil && step.Capture.Status == "CAPTURED" {
		verdict.add("FAIL", "refused capture "+nonce+" took a frame")
	}
	if stop := report.Steps[len(report.Steps)-1]; stop.CardAfter != profile.Inputs["card"].SHA256 {
		verdict.add("FAIL", "the refused capture changed the card")
	}
}

// readProbePrivateCard reads a run's private memory card after STOP: a
// regular file with one link whose bytes hash to want. The story check, the
// story carry and the S0b assembly share it.
func readProbePrivateCard(profile ProbeLifecycleProfile, want string) ([]byte, error) {
	cardPath := filepath.Join(profile.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2")
	info, err := os.Lstat(cardPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("postflush card unavailable")
	}
	_, links, _, authorityErr := probeFileAuthority(cardPath, info, probeLinkCount)
	if authorityErr != nil || links != 1 {
		return nil, errors.New("postflush card is aliased")
	}
	card, err := readInput(cardPath, 64<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != want {
		return nil, errors.New("actual postflush card hash differs")
	}
	return card, nil
}
