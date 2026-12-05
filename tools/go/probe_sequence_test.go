package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSequenceWithoutPad(t *testing.T) {
	spec := ProbeSequenceSpec{Version: 1, SourceFormat: "go-probe-sequence-v1", Root: t.TempDir()}
	for index, recipe := range []string{"first-create", "new-game-overwrite", "alternate-slots"} {
		seed := uint64(index)
		session := fmt.Sprintf("run-%d", index+1)
		root := filepath.Join(spec.Root, session)
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		spec.Profiles = append(spec.Profiles, ProbeLifecycleProfile{
			Version: 1, SourceFormat: "go-owned-lifecycle-v1", Root: root, Session: session,
			Seed: &seed, Scenario: &ProbeScenarioSpec{Recipe: recipe}, ProgramArgs: []string{},
			Inputs:   map[string]RegistryInput{"iso": {}, "settings": {}, "bios": {}, "card": {}},
			Requests: []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "stop"}},
		})
	}
	// ViGEm is the Windows pad; elsewhere the sequence refuses it first.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(spec.Root, 0700); err != nil {
			t.Fatal(err)
		}
		vigem := spec
		vigem.Profiles = slices.Clone(spec.Profiles)
		vigem.Profiles[1].PadBackend = probeViGEmBackend
		raw, _ := json.Marshal(vigem)
		if report, err := runProbeSequence(raw); err == nil || err.Error() != "the vigem-x360 pad backend requires Windows" || len(report.Runs) != 0 {
			t.Fatal("ViGEm pad off Windows started a sequence", err)
		}
	}
	if probePadUnavailable == "" {
		t.Skip("requires an unavailable live pad provider")
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	report, err := runProbeSequence(raw)
	if err == nil || err.Error() != probePadUnavailable || len(report.Runs) != 0 {
		t.Fatalf("unavailable provider started a sequence: runs=%d, error=%v", len(report.Runs), err)
	}
	// Direct GUIDE capture must reject the same unavailable provider before
	// touching the run directory or trying to identify the emulator.
	var fixture struct{ Profile ProbeCaptureProfile }
	source, err := os.ReadFile("testdata/probe-capture.json")
	if err != nil || json.Unmarshal(source, &fixture) != nil {
		t.Fatal("capture profile fixture", err)
	}
	fixture.Profile.LogBytes = 1
	raw, err = json.Marshal(fixture.Profile)
	if err != nil {
		t.Fatal(err)
	}
	root := spec.Profiles[0].Root
	descriptor := ProbeCaptureRuntime{Memory: ProbeMemoryRuntime{Root: root, Provenance: "owned_go"}, Output: root, Snapshots: root, BackendPID: os.Getpid()}
	runtimeRaw, err := json.Marshal(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := captureProbeEvidence(raw, runtimeRaw, nil, nil, nil)
	if err == nil || err.Error() != probePadUnavailable || receipt.GuideCommand != "" || receipt.ManagedPineAttempted {
		t.Fatalf("unavailable provider reached capture: GUIDE %q, memory attempted %t, error %v", receipt.GuideCommand, receipt.ManagedPineAttempted, err)
	}
	entries, err := os.ReadDir(spec.Root)
	if err != nil || len(entries) != len(spec.Profiles) {
		t.Fatalf("sequence root changed: %v, %v", entries, err)
	}
	for _, profile := range spec.Profiles {
		if entries, err := os.ReadDir(profile.Root); err != nil || len(entries) != 0 {
			t.Fatalf("run root changed: %v, %v", entries, err)
		}
	}
}

// TestProbeCampaignChecks covers the shared segment checks (plan section
// 1.5), campaign spec loading and the criteria verdict on synthetic segment
// facts; the lifecycle tests produce the real reports these checks read.
func TestProbeCampaignChecks(t *testing.T) {
	process := func(pid int) *ProbeProcessRecord { return &ProbeProcessRecord{PID: pid, Starttime: uint64(pid) * 10} }
	pad := fmt.Sprintf("%x", sha256.Sum256(probePadLayout))
	release, hook := strings.Repeat("1", 64), strings.Repeat("2", 64)
	// segment builds a passing run of one kind: every step COMPLETED on
	// process 100 at epoch 1, then the kind's own expectations applied.
	segment := func(t *testing.T, kind string) (ProbeSegmentSpec, ProbeSegmentRun) {
		root := t.TempDir()
		profile := ProbeLifecycleProfile{Root: root, Session: "campaign", Program: RegistryInput{SHA256: "p"}, Inputs: map[string]RegistryInput{"iso": {SHA256: release}, "card": {SHA256: "c"}}, Policy: &ProbeLifecyclePolicy{TerminalRepeats: 10, MaxRecoveries: 1}}
		report := ProbeLifecycleReport{Status: "COMPLETED", SourceSHA256: map[string]string{"iso": release, "card": "c", "program": "p"}, PadLayoutSHA256: pad, Timing: &ProbeLifecycleTiming{LimitSeconds: 400}}
		operations := probeSegmentOperations[kind]
		if operations == nil {
			operations = []string{"initial", "observe-frame", "warm", "observe-frame", "cold", "observe-frame", "stop"}
		}
		for index, operation := range operations {
			request := ProbeLifecycleRequest{Session: "campaign", Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)}
			profile.Requests = append(profile.Requests, request)
			report.Steps = append(report.Steps, ProbeLifecycleStep{Request: request, Status: "COMPLETED", Epoch: 1, Owned: process(100), CardAfter: "c"})
		}
		spec := ProbeSegmentSpec{ID: "segment", Kind: kind}
		steps := report.Steps
		relaunched := func(from int) {
			for index := from; index < len(steps); index++ {
				steps[index].Owned, steps[index].Epoch = process(200), 2
			}
		}
		switch kind {
		case "lifecycle-a":
			relaunched(7)
		case "lifecycle-d":
			spec.Expect = []ProbeStepExpect{{Status: "COMPLETED"}, {Status: "REFUSED", Reason: "lifecycle request session differs"}, {Status: "COMPLETED"}, {Status: "REFUSED", Reason: "replayed or reordered lifecycle nonce"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}}
			steps[1].Status, steps[1].Reason = "REFUSED", "lifecycle request session differs"
			steps[3].Status, steps[3].Reason = "REFUSED", "replayed or reordered lifecycle nonce"
		case "lifecycle-b":
			spec.Expect = make([]ProbeStepExpect, len(steps))
			for index := range spec.Expect {
				spec.Expect[index].Status = "COMPLETED"
			}
			for _, index := range []int{2, 6} {
				spec.Expect[index] = ProbeStepExpect{Status: "UNKNOWN", Reason: "progress stalled"}
				steps[index].Status, steps[index].Reason, steps[index].WatchOutcome, steps[index].Repeated = "UNKNOWN", "progress stalled", "STALLED", 10
			}
			spec.Expect[8] = ProbeStepExpect{Status: "REFUSED", Reason: "explicit Go recovery budget exhausted"}
			steps[8].Status, steps[8].Reason = "REFUSED", "explicit Go recovery budget exhausted"
			relaunched(4)
			steps[4].RecoveryAttempts = 1
		case "lifecycle-c":
			spec.Expect = []ProbeStepExpect{{Status: "COMPLETED"}, {Status: "UNKNOWN"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}}
			steps[1].Status, steps[1].Reason = "UNKNOWN", "probe runtime process identity is stale"
			steps[2].ExitedBeforeStop = true
			relaunched(3)
			steps[3].RecoveryAttempts = 1
			startup, _ := json.Marshal(ProbeStartupFacts{Epoch: 1, Native: *process(100)})
			receipts := filepath.Join(root, "receipts")
			if os.WriteFile(filepath.Join(root, "startup-epoch-1.json"), startup, 0600) != nil || os.Mkdir(receipts, 0700) != nil || os.WriteFile(filepath.Join(receipts, "3-stop-00-terminate.pending.json"), []byte("{}"), 0600) != nil {
				t.Fatal("fault fixture")
			}
		case "bundle-s0":
			profile.Policy = nil
		case "smoke":
			for index := range steps {
				if steps[index].Request.Operation == "observe-frame" {
					steps[index].Capture = &ProbeCaptureReceipt{Session: "campaign", Epoch: steps[index].Epoch}
				}
			}
			relaunched(4)
			for index := range steps[4:] {
				if steps[4+index].Capture != nil {
					steps[4+index].Capture.Epoch = 2
				}
			}
		}
		run := ProbeSegmentRun{Profile: &profile, Report: &report, SourcesBefore: map[string]string{"iso": release}, SourcesAfter: map[string]string{"iso": release}, Residual: []string{}}
		if kind == "lifecycle-c" {
			confirmed := time.Now().Add(-time.Hour)
			run.Fault = &ProbeFaultReport{Session: "campaign", Epoch: 1, Native: *process(100), CardSHA256Before: "c", Signal: "SIGKILL", ExitConfirmedAt: &confirmed}
		}
		return spec, run
	}
	for _, row := range []struct {
		name, kind, status, reason string
		change                     func(*ProbeSegmentSpec, *ProbeSegmentRun)
	}{
		{name: "A passes", kind: "lifecycle-a", status: "PASS"},
		{name: "D passes with its two expected refusals", kind: "lifecycle-d", status: "PASS"},
		{name: "B passes with both stalls and the final refusal", kind: "lifecycle-b", status: "PASS"},
		{name: "C passes with the confirmed fault", kind: "lifecycle-c", status: "PASS"},
		{name: "S0 bundle passes", kind: "bundle-s0", status: "PASS"},
		{name: "smoke passes", kind: "smoke", status: "PASS"},
		{name: "an unexpected UNKNOWN step is UNKNOWN", kind: "lifecycle-a", status: "UNKNOWN", reason: "step 4 load-saved is UNKNOWN", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Status = "UNKNOWN"
		}},
		{name: "a step that never ran is UNKNOWN", kind: "lifecycle-a", status: "UNKNOWN", reason: "step 11 stop did not run", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps = run.Report.Steps[:10]
		}},
		{name: "an unexpected refusal is FAIL", kind: "lifecycle-a", status: "FAIL", reason: "step 6 warm is REFUSED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].Status = "REFUSED"
		}},
		{name: "a wrong expected reason is FAIL", kind: "lifecycle-d", status: "FAIL", reason: "step 2 cold is REFUSED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Reason = "lifecycle operation not valid in current state"
		}},
		{name: "FAIL beats UNKNOWN", kind: "lifecycle-a", status: "FAIL", reason: "step 6 warm is REFUSED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Status, run.Report.Steps[5].Status = "UNKNOWN", "REFUSED"
		}},
		{name: "an OBSERVED B watch is UNKNOWN, never FAIL", kind: "lifecycle-b", status: "UNKNOWN", reason: "step 3 watch is COMPLETED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Status, run.Report.Steps[2].Reason, run.Report.Steps[2].WatchOutcome = "COMPLETED", "", "OBSERVED"
		}},
		{name: "a refused D request with effects is FAIL", kind: "lifecycle-d", status: "FAIL", reason: "a refused request had effects", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Effects = []string{"status-paused"}
		}},
		{name: "a D process change is FAIL", kind: "lifecycle-d", status: "FAIL", reason: "the owned process or epoch changed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Owned = process(300)
		}},
		{name: "warm on a new process is FAIL", kind: "lifecycle-a", status: "FAIL", reason: "warm changed the owned process", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].Owned = process(300)
		}},
		{name: "cold without epoch +1 is FAIL", kind: "lifecycle-a", status: "FAIL", reason: "cold did not start a new process", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].Epoch = 3
		}},
		{name: "B recover receipts left by the refused recover are FAIL", kind: "lifecycle-b", status: "FAIL", reason: "the refused recover left effects", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			receipts := filepath.Join(run.Profile.Root, "receipts")
			if os.Mkdir(receipts, 0700) != nil || os.WriteFile(filepath.Join(receipts, "9-recover-00-backup.pending.json"), nil, 0600) != nil {
				t.Fatal("receipt fixture")
			}
		}},
		{name: "a B watch short of the terminal repeats is FAIL", kind: "lifecycle-b", status: "FAIL", reason: "a watch did not stall cleanly", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Repeated = 9
		}},
		{name: "a C fault on another process is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the fault did not kill the exact startup identity", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Fault.Native = *process(101)
		}},
		{name: "a C fault confirmed after stop began is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the fault exit was not confirmed before stop began", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			late := time.Now().Add(time.Hour)
			run.Fault.ExitConfirmedAt = &late
		}},
		{name: "a C recover from another card is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "recover did not relaunch once", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].CardAfter = "other"
		}},
		{name: "C without its fault report is UNKNOWN", kind: "lifecycle-c", status: "UNKNOWN", reason: "the fault report is missing", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Fault = nil
		}},
		{name: "S0 with frame sampling is FAIL", kind: "bundle-s0", status: "FAIL", reason: "carries frame sampling", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Frames = &ProbeFramePolicy{}
		}},
		{name: "a recipe out of order is FAIL", kind: "bundle-s0", status: "FAIL", reason: "request order differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Requests[3].Operation = "cold-load"
		}},
		{name: "a residual process is FAIL", kind: "smoke", status: "FAIL", reason: "residual emulator process", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Residual = []string{"pcsx2-qt 4242"}
		}},
		{name: "a changed source is FAIL", kind: "smoke", status: "FAIL", reason: "a source changed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.SourcesAfter = map[string]string{"iso": "j"}
		}},
		{name: "unrecorded sources are UNKNOWN", kind: "smoke", status: "UNKNOWN", reason: "source hashes were not recorded", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.SourcesAfter = nil
		}},
		{name: "a BIOS or card identity off its pin is FAIL", kind: "smoke", status: "FAIL", reason: "source identity differs from its pin: card", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.SourceSHA256["card"] = "x"
		}},
		{name: "a controller layout off its pin is FAIL", kind: "smoke", status: "FAIL", reason: "controller layout identity differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.PadLayoutSHA256 = "x"
		}},
		{name: "a .05 limit over 400 s is FAIL", kind: "lifecycle-a", status: "FAIL", reason: "exceeds 400 s", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Timing.LimitSeconds = 401
		}},
		{name: "a reached deadline is FAIL", kind: "lifecycle-d", status: "FAIL", reason: "overall deadline reached", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Timing.Overrun = true
		}},
		{name: "a controller error is FAIL", kind: "smoke", status: "FAIL", reason: "controller error", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Error = "lifecycle receipt budget exceeded"
		}},
		{name: "a smoke that changes the card is FAIL", kind: "smoke", status: "FAIL", reason: "the smoke changed the card", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].CardAfter = "d"
		}},
		{name: "a segment without a report is UNKNOWN", kind: "smoke", status: "UNKNOWN", reason: "no lifecycle report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report = nil
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			spec, run := segment(t, row.kind)
			if row.change != nil {
				row.change(&spec, &run)
			}
			verdict := checkProbeSegment(spec, run)
			if verdict.Status != row.status || row.reason != "" && !strings.Contains(strings.Join(verdict.Reasons, "; "), row.reason) {
				t.Fatalf("got %s %q, want %s containing %q", verdict.Status, verdict.Reasons, row.status, row.reason)
			}
		})
	}
	for _, row := range []struct {
		name   string
		run    ProbeSegmentRun
		status string
	}{
		{"rig passes above the floor", ProbeSegmentRun{FreeBytes: 41 << 30, Residual: []string{}}, "PASS"},
		{"rig below the floor is FAIL", ProbeSegmentRun{FreeBytes: 39 << 30}, "FAIL"},
	} {
		if verdict := checkProbeSegment(ProbeSegmentSpec{Kind: "rig"}, row.run); verdict.Status != row.status {
			t.Fatalf("%s: %+v", row.name, verdict)
		}
	}
	next := 7
	for _, row := range []struct {
		qualifier *ProbeEvidenceReport
		status    string
	}{{&ProbeEvidenceReport{ResumeStatus: "QUALIFIED_SAVED_FACTS", ResumeNextInterval: &next}, "PASS"}, {&ProbeEvidenceReport{ResumeStatus: "UNQUALIFIED"}, "FAIL"}, {nil, "UNKNOWN"}} {
		if verdict := checkProbeSegment(ProbeSegmentSpec{Kind: "bundle-s0b"}, ProbeSegmentRun{Qualifier: row.qualifier}); verdict.Status != row.status {
			t.Fatalf("S0b %v: %+v", row.qualifier, verdict)
		}
	}

	// The verdict re-checks a written campaign root: a passing smoke, a
	// failing story, and the S0 bundle that never ran.
	root := t.TempDir()
	criteriaSHA := fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData))
	smokeSpec, smokeRun := segment(t, "smoke")
	smokeSpec.ID = "L-06s"
	smokeRun.Profile.Root = filepath.Join(root, "L-06s")
	writePinned := func(name string, data []byte) *RegistryInput {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return &RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	}
	journal := func(tag ProbeSegmentTag, kinds ...string) []byte {
		lines := []byte{}
		probeJournal := ProbeEventJournal{}
		if err := probeJournal.stamp(tag); err != nil {
			t.Fatal(err)
		}
		for index, kind := range kinds {
			event, _ := json.Marshal(map[string]any{"event": kind, "event_id": index + 1})
			splice, mapped := probeJournal.tags[kind]
			if !mapped {
				splice = probeJournal.tags[""]
			}
			lines = append(append(append(lines, event[:len(event)-1]...), splice...), "}\n"...)
		}
		return lines
	}
	smokeTag := ProbeSegmentTag{ID: "L-06s", Kind: "smoke", Platform: "linux"}
	for index := range smokeRun.Report.Steps {
		smokeRun.Report.Steps[index].Segment, smokeRun.Report.Steps[index].Criteria = &smokeTag, []string{"probe_orchestration_evidence.06"}
	}
	untaggedProfile := *smokeRun.Profile
	smokeSpec.Profile = &untaggedProfile
	taggedProfile := untaggedProfile
	taggedProfile.Segment = &smokeTag
	profileRaw, _ := json.Marshal(taggedProfile)
	reportRaw, _ := json.Marshal(smokeRun.Report)
	smokeEntry := ProbeCampaignIndexEntry{Version: 1, Segment: smokeTag, Verdict: ProbeSegmentVerdict{Status: "PASS"}, Profile: writePinned("L-06s.profile.json", profileRaw), Report: writePinned("L-06s.stdout.json", reportRaw), Journal: writePinned("L-06s.events.jsonl", journal(smokeTag, "go-frame-capture", "go-frame-retained")), Run: smokeRun}
	bundleProfile := ProbeLifecycleProfile{Root: filepath.Join(root, "L-05S0"), Inputs: map[string]RegistryInput{"iso": {SHA256: release}}, Requests: []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "stop"}}}
	spec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: root, Platform: "linux", CriteriaSHA256: criteriaSHA, ReleaseImageSHA256: release, HookImageSHA256: hook, Segments: []ProbeSegmentSpec{
		{ID: "rig", Kind: "rig"},
		smokeSpec,
		{ID: "L-05S0", Kind: "bundle-s0", Profile: &bundleProfile, DependsOn: []string{"rig"}},
	}}
	write := func(spec ProbeSequenceSpec, entries ...ProbeCampaignIndexEntry) {
		raw, _ := json.Marshal(spec)
		index := []byte{}
		for _, entry := range entries {
			line, _ := json.Marshal(entry)
			index = append(append(index, line...), '\n')
		}
		if os.WriteFile(filepath.Join(root, "sequence.pending.json"), raw, 0600) != nil || os.WriteFile(filepath.Join(root, "campaign-index.jsonl"), index, 0600) != nil {
			t.Fatal("campaign fixture")
		}
	}
	rigEntry := ProbeCampaignIndexEntry{Version: 1, Segment: ProbeSegmentTag{ID: "rig", Kind: "rig", Platform: "linux"}, Verdict: ProbeSegmentVerdict{Status: "PASS"}, Run: ProbeSegmentRun{FreeBytes: 50 << 30, Residual: []string{}}}
	write(spec, rigEntry, smokeEntry)
	report, err := verdictProbeCriteria([]string{root})
	statusOf := map[string]string{}
	for _, criterion := range report.Criteria {
		statusOf[criterion.ID] = criterion.Status
	}
	if err != nil || statusOf["probe_orchestration_evidence.06"] != "PASS" || statusOf["probe_orchestration_evidence.05"] != "UNKNOWN" || statusOf["probe_orchestration_evidence.03"] != "UNKNOWN" || statusOf["probe_orchestration_evidence.windows.08"] != "UNKNOWN" || len(report.Criteria) != 11 {
		t.Fatalf("campaign verdict: %+v %v", report, err)
	}
	// A mis-tagged event fails its segment and names the event.
	wrongTag := smokeTag
	wrongTag.ID = "L-06c"
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", append(journal(smokeTag, "go-frame-capture"), journal(wrongTag, "go-frame-retained")[0:]...))
	write(spec, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	if err != nil || report.Criteria[2].ID != "probe_orchestration_evidence.06" || report.Criteria[2].Status != "FAIL" || !slices.Equal(report.Segments[1].FailingEvents, []int{1}) {
		t.Fatalf("mis-tagged event: %+v %v", report, err)
	}
	// Refusals: an unmapped event kind, an output off its hash, an unknown
	// index segment and a spec pinning another criteria map.
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, "go-frame-capture", "unmapped-kind"))
	write(spec, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), `"unmapped-kind" is missing from the criteria map`) {
		t.Fatalf("unmapped event kind admitted: %v", err)
	}
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, "go-frame-capture"))
	if err := os.WriteFile(smokeEntry.Report.Path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	write(spec, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "differs from its hash") {
		t.Fatalf("changed output admitted: %v", err)
	}
	stray := rigEntry
	stray.Segment.ID = "stray"
	write(spec, stray)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "which the spec lacks") {
		t.Fatalf("unknown index segment admitted: %v", err)
	}
	// withProfile gives segment index a new kind and a changed copy of its
	// profile, leaving the shared spec untouched.
	withProfile := func(spec ProbeSequenceSpec, index int, kind string, change func(*ProbeLifecycleProfile)) ProbeSequenceSpec {
		spec.Segments = slices.Clone(spec.Segments)
		profile := *spec.Segments[index].Profile
		profile.Inputs = maps.Clone(profile.Inputs)
		if change != nil {
			change(&profile)
		}
		spec.Segments[index].Kind, spec.Segments[index].Profile = kind, &profile
		return spec
	}
	if err := checkProbeCampaignSpec(spec); err != nil {
		t.Fatalf("campaign spec refused: %v", err)
	}
	for _, change := range []struct {
		reason string
		spec   func(ProbeSequenceSpec) ProbeSequenceSpec
	}{
		{"pins another criteria map", func(spec ProbeSequenceSpec) ProbeSequenceSpec { spec.CriteriaSHA256 = "0"; return spec }},
		{"is not an earlier segment", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[0].DependsOn = []string{"L-05S0"}
			return spec
		}},
		{"is repeated", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), spec.Segments[0])
			return spec
		}},
		{"is not in the criteria map", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[0].Kind = "lifecycle-z"
			return spec
		}},
		{"needs an untagged profile", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[1].Profile = &taggedProfile
			return spec
		}},
		{"expects 1 steps", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[2].Expect = []ProbeStepExpect{{Status: "COMPLETED"}}
			return spec
		}},
		{"only diagnostic-03 may use", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Inputs = map[string]RegistryInput{"iso": {SHA256: hook}} })
		}},
		{"must pin the hook image", func(spec ProbeSequenceSpec) ProbeSequenceSpec { return withProfile(spec, 1, "diagnostic-03", nil) }},
		{"does not pin the release image", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Inputs = nil })
		}},
		{"distinct hook image", func(spec ProbeSequenceSpec) ProbeSequenceSpec { spec.HookImageSHA256 = release; return spec }},
		{"resumes from a bundle-s0b", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "lifecycle-a", func(profile *ProbeLifecycleProfile) {
				profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}}
			})
		}},
		{"assembles exactly one bundle-s0", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b", DependsOn: []string{"rig"}})
			return spec
		}},
		{"leaves its saved resume and seed to the scheduler", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			resumed := ProbeSegmentSpec{ID: "L-05A", Profile: spec.Segments[1].Profile, DependsOn: []string{"L-05S0b"}}
			spec.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b", DependsOn: []string{"L-05S0"}}, resumed)
			seed := uint64(1)
			return withProfile(spec, 4, "lifecycle-a", func(profile *ProbeLifecycleProfile) {
				profile.Seed = &seed
				profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}}
			})
		}},
		{"needs a display entry", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
		}},
		{"display or lease is outside its bounds", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec = withProfile(spec, 2, "bundle-s0", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
			spec.Segments[2].Display = &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 3600}
			return spec
		}},
		{"after it was torn down", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			display := &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 14400}
			spec = withProfile(spec, 2, "bundle-s0", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
			spec.Segments[2].Display = display
			spec = withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
			spec.Segments[1].Display = display
			spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: "rig-2", Kind: "rig"}, spec.Segments[2])
			spec.Segments[4].ID = "L-05S0-again"
			return spec
		}},
		{"must declare it identically", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec = withProfile(spec, 2, "bundle-s0", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
			spec.Segments[2].Display = &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 14400}
			spec = withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.PadBackend = "private-x11" })
			spec.Segments[1].Display = &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 20000}
			return spec
		}},
	} {
		if err := checkProbeCampaignSpec(change.spec(spec)); err == nil || !strings.Contains(err.Error(), change.reason) {
			t.Fatalf("spec refusal %q: %v", change.reason, err)
		}
	}
}
