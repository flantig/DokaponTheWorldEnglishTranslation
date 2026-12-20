package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/bits"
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
		if report, err := runProbeSequence(raw, ""); err == nil || err.Error() != "the vigem-x360 pad backend requires Windows" || len(report.Runs) != 0 {
			t.Fatal("ViGEm pad off Windows started a sequence", err)
		}
	}
	// On Linux a root too long for its pad socket is refused before any run starts.
	if runtime.GOOS == "linux" {
		long := spec
		long.Profiles = slices.Clone(spec.Profiles)
		long.Profiles[1].Root = filepath.Join(spec.Root, strings.Repeat("r", 108))
		raw, _ := json.Marshal(long)
		if report, err := runProbeSequence(raw, ""); err == nil || !strings.HasPrefix(err.Error(), "run root socket "+filepath.Join(long.Profiles[1].Root, probeRootSockets[0])) || len(report.Runs) != 0 {
			t.Fatal("a root too long for its pad socket started a sequence", err)
		}
	}
	if probePadUnavailable == "" {
		t.Skip("requires an unavailable live pad provider")
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	report, err := runProbeSequence(raw, "")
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
	release, hook, program := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	// hookGlyphmap is the project glyph map the hook recipe pins
	// (glyphmap_sha256).
	const hookGlyphmap = "a662eb2f1e76182daf9a02080fecea85da8bcfd76e1621e1112be5caf2442b7d"
	// segment builds a passing run of one kind: every step COMPLETED on
	// process 100 at epoch 1, then the kind's own expectations applied.
	// restrictionJournal writes the run's journal with the refused capture's
	// restriction states for step 2, on folder or else the run's own snaps
	// folder.
	restrictionJournal := func(t *testing.T, root, folder string, states ...string) {
		if folder == "" {
			folder = filepath.Join(root, "profile", "PCSX2", "snaps")
		}
		lines := []byte{}
		for index, state := range states {
			event, _ := json.Marshal(map[string]any{"event": "go-capture-restriction", "event_id": index + 1, "state": state, "folder": folder, "nonce": "2-refuse-capture"})
			lines = append(append(lines, event...), '\n')
		}
		if err := os.WriteFile(filepath.Join(root, "events.jsonl"), lines, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// rewriteDiagnosticMemory applies edit to a copy of the observe-diagnostic
	// step's memory report and records the copy again as the step's report
	// and its pinned artifact under root, so a row changes both the same way.
	rewriteDiagnosticMemory := func(t *testing.T, root string, step *ProbeLifecycleStep, edit func(*ProbeMemoryReport)) {
		memory := *step.Memory
		memory.Observations, memory.Decoded = slices.Clone(memory.Observations), slices.Clone(memory.Decoded)
		if edit != nil {
			edit(&memory)
		}
		raw, _ := json.Marshal(memory)
		path := filepath.Join(root, "diagnostic-"+step.Request.Nonce+".memory.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		step.Memory = &memory
		step.Evidence = &RegistryInput{Path: path, Size: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	}
	// flatpakStartup puts the run on the Flatpak path, where the common rule
	// reads every startup receipt, and writes one for each epoch (1 and 2)
	// on the private profile and the program pin; broken names a receipt
	// written cut short instead.
	flatpakStartup := func(t *testing.T, run *ProbeSegmentRun, broken string) {
		profile := run.Profile
		profile.Flatpak = &ProbeFlatpakLaunch{}
		private := filepath.Join(profile.Root, "profile")
		for epoch := 1; epoch <= 2; epoch++ {
			name := fmt.Sprintf("startup-epoch-%d.json", epoch)
			raw, _ := json.Marshal(ProbeStartupFacts{Epoch: epoch, Native: ProbeProcessRecord{PID: 100 * epoch, Profile: private, Cmdline: []string{"pcsx2-qt", "-datapath", private}, ExecutableSHA256: profile.Program.SHA256}})
			if name == broken {
				raw = raw[:len(raw)/2]
			}
			if err := os.WriteFile(filepath.Join(profile.Root, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	// diagnosticAdmission builds the saved Go records an oracle read is bound
	// to: the owner of a direct child on root as the step before the read
	// left it (the lifecycle builds the admission from that step), every path
	// spelled with separator. ownerStep is that step's nonce: "3-watch" as a
	// run writes it, "4-observe-diagnostic" after an earlier read, "1-initial"
	// for an admission bound to another step. platform tags the profile ("" leaves it untagged, judged by this
	// host's path rules); "windows" also adds the Windows block, whose path
	// rules then judge it on any host.
	diagnosticAdmission := func(root, separator, platform, ownerStep string) []byte {
		join := func(parts ...string) string { return strings.Join(parts, separator) }
		effects := map[string][]string{"1-initial": {"prepare", "pad", "launch", "verify"}, "3-watch": {"watch-progress"}, "4-observe-diagnostic": {"observe-diagnostic"}}[ownerStep]
		request := ProbeLifecycleRequest{Session: "campaign", Operation: strings.SplitN(ownerStep, "-", 2)[1], Phase: "requested", Nonce: ownerStep}
		owner := ProbeLifecycleProfile{Version: 1, SourceFormat: "go-owned-lifecycle-v1", Root: root, Session: "campaign", Program: RegistryInput{Path: join(root, "pcsx2-qt"), Size: 1, SHA256: program}, Requests: []ProbeLifecycleRequest{request},
			Inputs: map[string]RegistryInput{"iso": {Path: join(root, "hook.iso"), Size: 1, SHA256: release}, "card": {Path: join(root, "card.ps2"), Size: 1, SHA256: "c"}, "settings": {Path: join(root, "PCSX2.ini"), Size: 1, SHA256: strings.Repeat("5", 64)}, "bios": {Path: join(root, "bios", "scph.bin"), Size: 1, SHA256: strings.Repeat("6", 64)}}}
		epoch, private := 1, join(root, "profile")
		owned := ProbeProcessRecord{PID: 100, Starttime: 1000, State: "S", Cmdline: []string{owner.Program.Path, "-datapath", private, "-batch", owner.Inputs["iso"].Path}, Session: "campaign", ISO: owner.Inputs["iso"].Path, ISOSHA256: release, Profile: private, Epoch: &epoch}
		step := ProbeLifecycleStep{Request: request, Status: "COMPLETED", Epoch: 1, Effects: effects}
		if platform != "" {
			owner.Segment = &ProbeSegmentTag{ID: "segment", Kind: "diagnostic-03", Platform: platform}
		}
		if platform == "windows" {
			owner.Windows = &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}
			owned.Windows = &ProbeWindowsProcess{CreationFILETIME: owned.Starttime, Assurance: "windows-owned-handle-creation-image"}
			// The Windows launch names the log after the private profile.
			owned.Cmdline = slices.Insert(owned.Cmdline, 3, "-logfile", join(private, probeEmulogName))
			step.Startup = &RegistryInput{Path: join(root, "startup-epoch-1.json"), Size: 1, SHA256: strings.Repeat("7", 64)}
		}
		step.Owned = &owned
		facts := owner
		facts.Requests = nil
		factsRaw, _ := json.Marshal(facts)
		step.ProfileSHA256 = fmt.Sprintf("%x", sha256.Sum256(factsRaw))
		dataRoot := join(private, "PCSX2")
		view := ProbeProfileRecord{Datapath: private, DataRoot: dataRoot, SourceSettings: owner.Inputs["settings"].Path, SourceSettingsSHA256: owner.Inputs["settings"].SHA256, SourceCard: owner.Inputs["card"].Path, SourceCardSHA256: "c", Card: join(dataRoot, "memcards", "probe-slot1.ps2"), CardInitialSHA256: "c", BIOS: join(dataRoot, "bios", "scph.bin")}
		viewRaw, _ := json.Marshal(view)
		ownedRaw, _ := json.Marshal(owned)
		raw, _ := json.Marshal(ProbeRecordBundle{Version: 1, SourceSchema: "go-probe-records-v1", SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", RunRoot: root, Context: "owned_go", Records: []ProbeRecord{{Role: "profile", Data: viewRaw}, {Role: "owned", Data: ownedRaw}}, AfterProcess: &owned, GoOwner: &ProbeGoOwner{Profile: owner, Step: step, CardSHA256: strings.Repeat("3", 64)}})
		return raw
	}
	segment := func(t *testing.T, kind string) (ProbeSegmentSpec, ProbeSegmentRun) {
		root := t.TempDir()
		profile := ProbeLifecycleProfile{Root: root, Session: "campaign", Program: RegistryInput{SHA256: program}, Inputs: map[string]RegistryInput{"iso": {SHA256: release}, "card": {SHA256: "c"}}, Policy: &ProbeLifecyclePolicy{TerminalRepeats: 10}}
		// Only the kinds with a planned recover (B and C) carry a recovery
		// budget; the spec check refuses one anywhere else.
		if probeSegmentRecovers(kind) {
			profile.Policy.MaxRecoveries = 1
		}
		report := ProbeLifecycleReport{Status: "COMPLETED", SourceSHA256: map[string]string{"iso": release, "card": "c", "program": program}, PadLayoutSHA256: pad, Timing: &ProbeLifecycleTiming{LimitSeconds: 400}}
		operations := probeSegmentOperations["smoke"][0]
		if recipes := probeSegmentOperations[kind]; recipes != nil {
			operations = recipes[0]
		}
		setProbeTestRunOperations(&ProbeSegmentRun{Profile: &profile, Report: &report}, operations, process(100))
		// The lifecycle ends INCOMPLETE when a step does not complete, as the
		// canonical expect of some kinds plans.
		if slices.ContainsFunc(probeSegmentExpect[kind], func(want ProbeStepExpect) bool { return want.Status != "COMPLETED" }) {
			report.Status = "INCOMPLETE"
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
			began := time.Now()
			stopBegan, _ := json.Marshal(ProbeLifecycleEffect{Nonce: "3-stop", Action: "terminate", Phase: "pending", At: &began})
			receipts := filepath.Join(root, "receipts")
			if os.WriteFile(filepath.Join(root, "startup-epoch-1.json"), startup, 0600) != nil || os.Mkdir(receipts, 0700) != nil || os.WriteFile(filepath.Join(receipts, "3-stop-00-terminate.pending.json"), stopBegan, 0600) != nil {
				t.Fatal("fault fixture")
			}
		case "refused-capture":
			steps[1].Status, steps[1].Reason = "UNKNOWN", "ordinary frame is unavailable: no snapshot"
			restrictionJournal(t, root, "", "open", "applied", "restored")
		case "diagnostic-03":
			steps[4].Status, steps[4].Reason = "REFUSED", "other image read refused: probe memory plan image differs from the session image"
			steps[6].Status, steps[6].Reason = "REFUSED", "stale session read refused: probe runtime process stat unavailable: os: process already finished"
			relaunched(5)
		case "bundle-s0":
			profile.Policy = nil
		case "smoke":
			for index := range steps {
				if steps[index].Request.Operation == "observe-frame" {
					steps[index].Capture = &ProbeCaptureReceipt{Session: "campaign", Epoch: steps[index].Epoch}
				}
			}
			relaunched(5)
			for index := range steps[5:] {
				if steps[5+index].Capture != nil {
					steps[5+index].Capture.Epoch = 2
				}
			}
		}
		// A watch kind carries the shared zone policy, and each watch step a
		// clean zone summary over 3 compared polls; on diagnostic-03 the
		// counter ends at 21 and the journal's first compared poll read it 0.
		if kind == "lifecycle-b" || kind == "lifecycle-c" || kind == "diagnostic-03" {
			hookImage := kind == "diagnostic-03"
			zone := probeTestZone(hookImage)
			zone.StopOnTrip = hookImage
			profile.Policy.Zone = zone
			words := []ProbeHexWord{}
			for _, word := range zone.Words {
				words = append(words, ProbeHexWord(word.Word))
				if word.Rises {
					words[len(words)-1] = 21
				}
			}
			for index := range steps {
				if steps[index].Request.Operation == "watch" {
					steps[index].Zone = &ProbeZoneStep{Result: "clean", Compared: 3, Unguarded: 1, Guards: []ProbeHexWord{ProbeHexWord(zone.Guards[0].Word), ProbeHexWord(zone.Guards[1].Word)}, Words: words}
				}
			}
		}
		if kind == "diagnostic-03" {
			lines := `{"event":"go-watch-progress","event_id":1,"zone_checked":false,"zone_guard_lost":false}` + "\n" +
				`{"event":"go-watch-progress","event_id":2,"zone_checked":true,"zone_guard_lost":false,"zone_rising":[{"address":"0x00537434","read":"0x00000000"}]}` + "\n" +
				`{"event":"go-watch-progress","event_id":3,"zone_checked":true,"zone_guard_lost":false,"zone_rising":[{"address":"0x00537434","read":"0x00000015"}]}` + "\n"
			if err := os.WriteFile(filepath.Join(root, "events.jsonl"), []byte(lines), 0600); err != nil {
				t.Fatal(err)
			}
			// Step 4's oracle read: the low guard, the zone words and the
			// high guard in that (ascending) order, each the hook image
			// word, the counter at 25, bound to the session, the image and
			// its saved admission, each read with its scalar decoder.
			admission := diagnosticAdmission(root, "/", "", "3-watch")
			if err := os.WriteFile(filepath.Join(root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			memory := ProbeMemoryReport{Version: 1, SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", BuildSHA256: program, Session: "campaign", Epoch: 1, ISOSHA256: release, ImageSHA256: release, Provenance: "owned_go", ProcessGuarded: true, SessionEvidenceSHA256: fmt.Sprintf("%x", sha256.Sum256(admission)), DiagnosticVersion: fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData)), Observations: []ProbeMemoryObservation{}, Decoded: []ProbeMemoryDecoded{}}
			zone := probeTestZone(true)
			for _, word := range slices.Concat(zone.Guards[:1], zone.Words, zone.Guards[1:]) {
				value := uint64(word.Word)
				if word.Rises {
					value = 25
				}
				id := fmt.Sprintf("0x%08x", word.Address)
				memory.Observations = append(memory.Observations, ProbeMemoryObservation{ID: id, RequestHex: fmt.Sprintf("0900000002%08x", bits.ReverseBytes32(word.Address)), ReplyHex: fmt.Sprintf("0900000000%08x", bits.ReverseBytes32(uint32(value))), Value: value})
				memory.Decoded = append(memory.Decoded, ProbeMemoryDecoded{ID: id, Kind: "scalar", Status: "KNOWN", Value: &value})
			}
			steps[3].Memory = &memory
			rewriteDiagnosticMemory(t, root, &steps[3], nil)
		}
		run := ProbeSegmentRun{Profile: &profile, Report: &report, SourcesBefore: map[string]string{"iso": release}, SourcesAfter: map[string]string{"iso": release}, Residual: []string{}}
		if kind == "diagnostic-03" {
			// The pinned battery report as loadProbeSegmentRun binds it, with
			// one stub finding of each accepted group and one counter finding.
			run.ZoneBattery = &ZoneBatteryReport{SourceSHA256: release, RecipeSHA256: fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData)), AllowlistSHA256: fmt.Sprintf("%x", sha256.Sum256(probeHookAllowlistData)), BatteryRevision: "0123abcd",
				Zones: []ZoneBatteryZone{
					{Name: "stub", Clean: true, Status: "UNKNOWN", Reasons: []string{"2 " + zoneRemainingReason}, RemainingOnly: true, Allowlisted: []ZoneBatteryRef{{VMA: "0x100000", Kind: "index", Reason: "cleared (no reach): a bounded table"}},
						Remaining: []ZoneBatteryRef{{VMA: "0x100004", Kind: "escape ($a0)", Reason: "a loop changes it"}, {VMA: "0x100008", Kind: "escape ($a0)", Reason: "returned to the caller", Review: "not cleared (open path): the caller stores it"}}},
					{Name: "counter", Clean: true, Status: "UNKNOWN", Reasons: []string{"1 " + zoneRemainingReason}, RemainingOnly: true, Remaining: []ZoneBatteryRef{{VMA: "0x10000c", Kind: "index"}}},
				},
				Checks: []ZoneBatteryCheck{{Name: "counter", Status: "PASS"}, {Name: "caller-saved census", Status: "PASS"}, {Name: "stub zone", Status: "UNKNOWN"}, {Name: "counter zone", Status: "UNKNOWN"}}}
		}
		if kind == "lifecycle-c" {
			confirmed := time.Now().Add(-time.Hour)
			run.Fault = &ProbeFaultReport{Session: "campaign", Epoch: 1, Native: *process(100), CardSHA256Before: "c", Signal: "SIGKILL", ExitConfirmedAt: &confirmed}
		}
		return spec, run
	}
	// recovered appends a completed recover step to a run.
	recovered := func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
		request := ProbeLifecycleRequest{Session: "campaign", Operation: "recover", Phase: "requested", Nonce: "8-recover"}
		run.Profile.Requests = append(run.Profile.Requests, request)
		run.Report.Steps = append(run.Report.Steps, ProbeLifecycleStep{Request: request, Status: "COMPLETED", Epoch: 2, Owned: process(200)})
	}
	for _, row := range []struct {
		name, kind, status, reason string
		platform                   string   // "linux" when empty
		coverage                   []string // the watch steps' tripwire leg statuses, when set
		absent                     string   // a reason the verdict must not carry
		direct                     bool     // judged by checkProbeDiagnostic03 alone, past the operation table
		change                     func(*ProbeSegmentSpec, *ProbeSegmentRun)
	}{
		{name: "A passes", kind: "lifecycle-a", status: "PASS"},
		{name: "D passes with its two expected refusals", kind: "lifecycle-d", status: "PASS"},
		// The .03 tripwire leg (judgeProbeZoneCoverage): a clean watch step
		// counts only when its segment passed, that is when the step ended
		// the way the segment expects; a trip FAILs whatever the end.
		{name: "B's clean watches on the planned stalls are credited", kind: "lifecycle-b", status: "PASS", coverage: []string{"PASS", "PASS"}},
		{name: "a B watch that tripped leaves B passing and FAILs the leg", kind: "lifecycle-b", status: "PASS", coverage: []string{"FAIL", "PASS"}, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Zone.Result = "tripped"
		}},
		{name: "a B watch without a zone summary is UNKNOWN for the leg", kind: "lifecycle-b", status: "PASS", coverage: []string{"PASS", "UNKNOWN"}, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Zone = nil
		}},
		{name: "C's clean watch on the proven injected crash is credited", kind: "lifecycle-c", status: "PASS", coverage: []string{"PASS"}},
		{name: "C's clean watch on an exit not proven to be the fault is UNKNOWN", kind: "lifecycle-c", status: "FAIL", reason: "the fault did not kill the exact startup identity", coverage: []string{"UNKNOWN"}, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Fault.Signal = "SIGTERM"
		}},
		{name: "a story watch clean until a crash is UNKNOWN for the leg", kind: "story", status: "FAIL", reason: `step 9 watch is UNKNOWN "owned emulator exited"`, coverage: []string{"UNKNOWN"}, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			watch := probeTestRequest("campaign", 9, "watch")
			run.Profile.Requests = append(run.Profile.Requests, watch)
			run.Report.Steps = append(run.Report.Steps, ProbeLifecycleStep{Request: watch, Status: "UNKNOWN", Reason: "owned emulator exited", Zone: &ProbeZoneStep{Result: "clean", Compared: 3}})
		}},
		{name: "a soak watch clean until a timeout is UNKNOWN for the leg", kind: "soak", status: "FAIL", reason: `step 9 watch is UNKNOWN "controller work deadline reached`, coverage: []string{"UNKNOWN"}, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			watch := probeTestRequest("campaign", 9, "watch")
			run.Profile.Requests = append(run.Profile.Requests, watch)
			run.Report.Steps = append(run.Report.Steps, ProbeLifecycleStep{Request: watch, Status: "UNKNOWN", Reason: probeControllerCutoff, Zone: &ProbeZoneStep{Result: "clean", Compared: 3}})
		}},
		{name: "C passes with the confirmed fault", kind: "lifecycle-c", status: "PASS"},
		// dupe:allow the built-in segment kind, as in the table above
		{name: "S0 bundle passes", kind: "bundle-s0", status: "PASS"},
		// dupe:allow the built-in segment kind, as in the table above
		{name: "S0 direct 9-step bundle passes", kind: "bundle-s0", status: "PASS", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			// dupe:allow the built-in segment kind, as in the table above
			setProbeTestRunOperations(run, probeSegmentOperations["bundle-s0"][1], process(100))
		}},
		// dupe:allow the built-in segment kind, as in the table above
		{name: "S0 direct 9-step recipe out of order is FAIL", kind: "bundle-s0", status: "FAIL", reason: "request order differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			// dupe:allow the built-in segment kind, as in the table above
			operations := slices.Clone(probeSegmentOperations["bundle-s0"][1])
			operations[2], operations[3] = operations[3], operations[2]
			setProbeTestRunOperations(run, operations, process(100))
		}},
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
		{name: "an OBSERVED B watch is UNKNOWN, never FAIL", kind: "lifecycle-b", status: "UNKNOWN", reason: "step 3 watch leaves B incomplete", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Status, run.Report.Steps[2].Reason, run.Report.Steps[2].WatchOutcome = "COMPLETED", "", "OBSERVED"
		}},
		{name: "a refused capture with open, applied and restored passes", kind: "refused-capture", status: "PASS"},
		{name: "a refused capture never applied is FAIL", kind: "refused-capture", status: "FAIL", reason: "lacks exactly its open, applied and restored events", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			restrictionJournal(t, run.Profile.Root, "", "open", "apply-failed")
		}},
		{name: "a refused capture whose restore failed is FAIL", kind: "refused-capture", status: "FAIL", reason: "lacks exactly its open, applied and restored events", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			restrictionJournal(t, run.Profile.Root, "", "open", "applied", "restore-failed")
		}},
		{name: "a refused capture on a folder outside the run root is FAIL", kind: "refused-capture", status: "FAIL", reason: "not one snaps folder under the run root", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			restrictionJournal(t, run.Profile.Root, run.Profile.Root+"-other/snaps", "open", "applied", "restored")
		}},
		{name: "a refused capture that took a frame is FAIL", kind: "refused-capture", status: "FAIL", reason: "took a frame", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Capture = &ProbeCaptureReceipt{Status: "CAPTURED"}
		}},
		{name: "two refused captures are FAIL", kind: "refused-capture", status: "FAIL", reason: "request order differs from the segment recipe", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			extra := run.Report.Steps[1]
			run.Report.Steps = slices.Insert(run.Report.Steps, 1, extra)
			run.Profile.Requests = slices.Insert(run.Profile.Requests, 1, extra.Request)
		}},
		{name: "a C watch that ran out of skips is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the watch did not end on the process exit: explicit Go skip budget exhausted", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Reason = "explicit Go skip budget exhausted"
		}},
		{name: "a C watch whose re-flip write failed is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the watch did not end on the process exit: re-flip control write failed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Reason = "re-flip control write failed: short write"
		}},
		{name: "a C watch that tripped and failed to journal the trip is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the watch did not end on the process exit: owned event prefix or identity changed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].WatchOutcome, run.Report.Steps[1].Reason = "TRIPPED", "owned event prefix or identity changed"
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
			run.Report.Steps[7].CardAfter = "d"
		}},
		{name: "a segment without a report is UNKNOWN", kind: "smoke", status: "UNKNOWN", reason: "no lifecycle report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report = nil
		}},
		{name: "a wrong reason on an expected UNKNOWN is FAIL", kind: "lifecycle-b", status: "FAIL", reason: "step 3 watch is UNKNOWN", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Reason = "controller work cutoff"
		}},
		{name: "after a failed B load every later mismatch is its UNKNOWN consequence", kind: "lifecycle-b", status: "UNKNOWN", reason: "step 2 load-saved leaves B incomplete", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Status = "UNKNOWN"
			run.Report.Steps[4].Status = "REFUSED"
		}},
		{name: "a refused B load is FAIL, not a consequence", kind: "lifecycle-b", status: "FAIL", reason: "step 2 load-saved is REFUSED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Status = "REFUSED"
		}},
		{name: "a halt before the run is UNKNOWN", kind: "smoke", status: "UNKNOWN", reason: "halted here: display start", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Halt, run.HaltBeforeRun = "display start: no server", true
		}},
		{name: "a halt the segment caused is FAIL", kind: "smoke", status: "FAIL", reason: "halted here: the game image", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Halt = "the game image changed"
		}},
		{name: "a blocked segment is UNKNOWN", kind: "smoke", status: "UNKNOWN", reason: "dependency rig did not pass", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Blocked = "rig"
		}},
		// diagnostic-03 judges every L-03 rule from what its run shows, so
		// the fixture passes; a FAIL outranks any UNKNOWN.
		// The oracle reads from step 4's memory report:
		// the fixture's 15 reads are the 14 hook words and the counter at 25,
		// and the watch's last counter read is 21.
		{name: "diagnostic-03 passes its oracle reads", kind: "diagnostic-03", status: "PASS", reason: "L-03 oracle reads: 14 words equal the recipe words read back from the hook image; counter at 25, not below the watch"},
		// A changed word keeps its packets consistent (reply and decoded
		// value). The counter is not guarded, so its rows replay and only
		// the oracle rule fires; a guarded word that differs also fails the
		// replay, whose plan guards it as the step's did.
		{name: "a diagnostic-03 oracle word that differs is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "L-03 oracle read differs at 0x001234ac", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				zero := uint64(0)
				memory.Observations[3].Value, memory.Observations[3].ReplyHex, memory.Decoded[3].Value = 0, "090000000000000000", &zero
			})
		}},
		{name: "a diagnostic-03 counter read 0 is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "L-03 counter read 0 after the watch (reader cross-check)", absent: "do not replay", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				zero := uint64(0)
				memory.Observations[13].Value, memory.Observations[13].ReplyHex, memory.Decoded[13].Value = 0, "090000000000000000", &zero
			})
		}},
		{name: "a diagnostic-03 counter read below the watch is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "L-03 counter read below the watch's last read (reader cross-check)", absent: "do not replay", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				twenty := uint64(20)
				memory.Observations[13].Value, memory.Observations[13].ReplyHex, memory.Decoded[13].Value = 20, "090000000014000000", &twenty
			})
		}},
		{name: "a diagnostic-03 read without its image guard is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: image", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.ImageSHA256 = "" })
		}},
		{name: "a diagnostic-03 saved read is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: provenance", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.Provenance = "saved" })
		}},
		{name: "a diagnostic-03 read on another image is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: image", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.ISOSHA256, memory.ImageSHA256 = hook, hook })
		}},
		{name: "a diagnostic-03 read under another recipe version is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: recipe", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.DiagnosticVersion = "literal-v1" })
		}},
		{name: "a diagnostic-03 read without its process guard is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: provenance", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.ProcessGuarded = false })
		}},
		{name: "a diagnostic-03 read of another session is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: session", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.Session = "campaign-other" })
		}},
		{name: "a diagnostic-03 read of another epoch is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: epoch", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.Epoch = 2 })
		}},
		{name: "a diagnostic-03 read of another source is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: source", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.SourceSHA256 = strings.Repeat("6", 64) })
		}},
		{name: "a diagnostic-03 read by another build is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: build", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.BuildSHA256 = release })
		}},
		{name: "a diagnostic-03 memory report under another name is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read is not bound to this session, image and recipe: path", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			step := &run.Report.Steps[3]
			moved := filepath.Join(run.Profile.Root, "storage-4-observe-diagnostic.memory.json")
			if err := os.Rename(step.Evidence.Path, moved); err != nil {
				t.Fatal(err)
			}
			step.Evidence.Path = moved
		}},
		// The judge reads the last completed oracle read, the one the
		// refusal steps replay; with none, every rule that needs it is UNKNOWN.
		{name: "a diagnostic-03 run with no completed oracle read judges none of its rules", kind: "diagnostic-03", direct: true, status: "UNKNOWN", reason: "L-03 oracle reads are not judged: the run has no completed oracle read", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Request.Operation = "observe-storage"
		}},
		{name: "a diagnostic-03 run with no completed oracle read does not judge its replay or refusals", kind: "diagnostic-03", direct: true, status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the run has no completed oracle read; L-03 native refusals are not judged: the run has no completed oracle read", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Status = "UNKNOWN"
		}},
		{name: "a diagnostic-03 judge reads the last completed oracle read", kind: "diagnostic-03", direct: true, status: "PASS", reason: "L-03 oracle reads: 14 words equal", absent: "left no memory report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			earlier := run.Report.Steps[3]
			earlier.Memory, earlier.Evidence = nil, nil
			run.Report.Steps = slices.Insert(run.Report.Steps, 3, earlier)
			// The later read's admission is built from the earlier read.
			admission := diagnosticAdmission(run.Profile.Root, "/", "", "4-observe-diagnostic")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[4], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		{name: "a diagnostic-03 run without a rising counter does not judge its oracle reads", kind: "diagnostic-03", status: "FAIL", reason: "L-03 oracle reads are not judged: the run declares no rising counter", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Policy.Zone.Words[12].Rises = false
		}},
		{name: "a diagnostic-03 judged directly without a rising counter leaves its oracle reads UNKNOWN", kind: "diagnostic-03", direct: true, status: "FAIL", reason: "the diagnostic run declares no zone with a rising counter; L-03 oracle reads are not judged: the run declares no rising counter", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Policy.Zone.Words[12].Rises = false
		}},
		{name: "a diagnostic-03 read missing the high guard is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read does not cover the zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) { memory.Observations = memory.Observations[:14] })
		}},
		{name: "a diagnostic-03 read of a u16 word is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic read does not cover the zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.Observations[0].RequestHex = "0900000001" + memory.Observations[0].RequestHex[10:]
			})
		}},
		{name: "a diagnostic-03 memory report changed after the step is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the diagnostic memory report differs from its step", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			path := run.Report.Steps[3].Evidence.Path
			raw, err := os.ReadFile(path)
			if err != nil || os.WriteFile(path, bytes.Replace(raw, []byte(`"epoch":1`), []byte(`"epoch":2`), 1), 0600) != nil {
				t.Fatal("memory report fixture", err)
			}
		}},
		{name: "a diagnostic-03 memory report gone is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 oracle reads are not judged: the memory report is unreadable", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			if err := os.Remove(run.Report.Steps[3].Evidence.Path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a diagnostic-03 read that left no report is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 oracle reads are not judged: the diagnostic read left no memory report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Memory = nil
		}},
		{name: "a diagnostic-03 oracle read that refused is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `step 4 observe-diagnostic is REFUSED "hook image words differ from the recipe`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Status, run.Report.Steps[3].Reason = "REFUSED", "hook image words differ from the recipe: 0x1234ac: pending"
		}},
		{name: "a diagnostic-03 run of the old four-step recipe is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "request order differs from the segment recipe", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Requests = slices.Delete(run.Profile.Requests, 3, 7)
			run.Report.Steps = slices.Delete(run.Report.Steps, 3, 7)
			run.ZoneBattery = nil // the order check ends the segment check before the battery counts
		}},
		{name: "a diagnostic-03 run of the five-step recipe is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "request order differs from the segment recipe", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Requests = slices.Delete(run.Profile.Requests, 4, 7)
			run.Report.Steps = slices.Delete(run.Report.Steps, 4, 7)
			run.ZoneBattery = nil
		}},
		// The native refusals: step 5 refused on the
		// image guard, step 6 a cold relaunch to process 200 at epoch 2, step
		// 7 refused on the gone process, neither refusal with effects.
		{name: "diagnostic-03 passes its native refusals", kind: "diagnostic-03", status: "PASS", reason: "L-03 native refusals: other image and stale session refused with no effects"},
		{name: "a diagnostic-03 refusal with effects is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "a refused diagnostic read had effects", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[4].Effects = []string{"observe-diagnostic"}
		}},
		{name: "a diagnostic-03 refusal with a memory report is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "a refused diagnostic read had effects", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Memory = &ProbeMemoryReport{}
		}},
		{name: "a diagnostic-03 stale read refused for a cause outside the table is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "refused diagnostic read for a cause outside the linux refusal table", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: probe runtime root identity changed"
		}},
		{name: "a diagnostic-03 Linux run refused with a Windows cause is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "refused diagnostic read for a cause outside the linux refusal table", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: Windows process creation identity changed"
		}},
		{name: "a diagnostic-03 stale read that was admitted is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `step 7 refuse-read-stale is COMPLETED`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Status, run.Report.Steps[6].Reason = "COMPLETED", "a stale or other-image read was admitted"
		}},
		{name: "a diagnostic-03 refusal without an admission is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: `step 5 refuse-read-image is UNKNOWN "no diagnostic admission to replay"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[4].Status, run.Report.Steps[4].Reason = "UNKNOWN", "no diagnostic admission to replay"
		}},
		{name: "a diagnostic-03 cold that kept the process is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the stale read was not stale: no relaunch", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			for index := 5; index < len(run.Report.Steps); index++ {
				run.Report.Steps[index].Owned, run.Report.Steps[index].Epoch = process(100), 1
			}
		}},
		{name: "a diagnostic-03 cold at a new epoch on the same process is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the stale read was not stale: no relaunch", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].Owned = process(100)
		}},
		{name: "a diagnostic-03 cold that did not complete leaves the refusals UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 native refusals are not judged: the relaunch before the stale read did not complete", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].Status, run.Report.Steps[5].Reason = "UNKNOWN", "owned emulator exited"
		}},
		{name: "a diagnostic-03 cold that was refused leaves the refusals UNKNOWN", kind: "diagnostic-03", status: "FAIL", reason: "L-03 native refusals are not judged: the relaunch before the stale read did not complete", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].Status, run.Report.Steps[5].Reason = "REFUSED", "lifecycle operation not valid in current state"
		}},
		{name: "a diagnostic-03 stop on another process than the relaunch is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the stop did not end the relaunched process", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].Owned = process(300)
		}},
		{name: "a diagnostic-03 stale read that was admitted leaves the refusals UNKNOWN", kind: "diagnostic-03", status: "FAIL", reason: "L-03 native refusals are not judged: refuse-read-stale did not end REFUSED", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Status, run.Report.Steps[6].Reason = "COMPLETED", "a stale or other-image read was admitted"
		}},
		// A bare stat refusal (EACCES, no /proc) is not a gone process.
		{name: "a diagnostic-03 stale read refused on an unwrapped stat error is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "refused diagnostic read for a cause outside the linux refusal table", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: probe runtime process stat unavailable"
		}},
		{name: "a Windows diagnostic-03 stale read refused on access denied is FAIL", kind: "diagnostic-03", platform: "windows", status: "FAIL", reason: "refused diagnostic read for a cause outside the windows refusal table", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: Windows process handle unavailable: OpenProcess: Access is denied."
		}},
		// Across the relaunch the common rule reads both startup receipts on
		// the Flatpak path, and the card is judged from stop alone.
		{name: "diagnostic-03 on Flatpak with both startup receipts adds no common reason", kind: "diagnostic-03", status: "PASS", reason: "L-03 native refusals: other image and stale session refused with no effects", absent: "startup", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			flatpakStartup(t, run, "")
		}},
		{name: "a diagnostic-03 stale read with no relaunch before it is UNKNOWN", kind: "diagnostic-03", direct: true, status: "UNKNOWN", reason: "the stale read has no relaunch before it", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps = slices.Delete(run.Report.Steps, 5, 6)
		}},
		{name: "a diagnostic-03 relaunch after the stale read does not make it stale", kind: "diagnostic-03", direct: true, status: "UNKNOWN", reason: "the stale read has no relaunch before it", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			cold := run.Report.Steps[5]
			run.Report.Steps = slices.Insert(slices.Delete(run.Report.Steps, 5, 6), 6, cold)
		}},
		{name: "a diagnostic-03 relaunch after the stale read is out of the recipe order", kind: "diagnostic-03", status: "FAIL", reason: "request order differs from the segment recipe", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			cold, request := run.Report.Steps[5], run.Profile.Requests[5]
			run.Report.Steps = slices.Insert(slices.Delete(run.Report.Steps, 5, 6), 6, cold)
			run.Profile.Requests = slices.Insert(slices.Delete(run.Profile.Requests, 5, 6), 6, request)
			run.ZoneBattery = nil
		}},
		{name: "the Windows diagnostic-03 passes its native refusals on a Windows cause", kind: "diagnostic-03", platform: "windows", status: "PASS", reason: "L-03 native refusals: other image and stale session refused with no effects", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: Windows process handle unavailable: OpenProcess: The parameter is incorrect."
		}},
		// The lifecycle step records a cause outside the table as UNKNOWN
		// until the table is reviewed; a REFUSED step carrying one was not
		// written by this table and FAILs.
		{name: "a Windows diagnostic-03 stale read refused for an unlisted cause is UNKNOWN", kind: "diagnostic-03", platform: "windows", status: "UNKNOWN", reason: `step 7 refuse-read-stale is UNKNOWN "refused for a cause outside the windows refusal table: os: process already finished"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Status, run.Report.Steps[6].Reason = "UNKNOWN", "refused for a cause outside the windows refusal table: os: process already finished"
		}},
		{name: "a Windows diagnostic-03 refusal recorded with an unlisted cause is FAIL", kind: "diagnostic-03", platform: "windows", status: "FAIL", reason: "refused diagnostic read for a cause outside the windows refusal table", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[6].Reason = "stale session read refused: os: process already finished"
		}},
		{name: "a diagnostic-03 second startup receipt unreadable is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "startup receipt unreadable: startup-epoch-2.json", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			flatpakStartup(t, run, "startup-epoch-2.json")
		}},
		{name: "a diagnostic-03 card changed only at cold is judged from stop", kind: "diagnostic-03", status: "PASS", reason: "L-03 native refusals: other image and stale session refused with no effects", absent: "L-03 card unchanged", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[5].CardAfter = "d"
		}},
		// The truncated-packet replay over step 4's own packets: 15 reads,
		// each cut at the 7 read boundaries of the framing, all refused.
		{name: "diagnostic-03 passes its truncated-packet replay", kind: "diagnostic-03", status: "PASS", reason: "L-03 truncated-packet replay: 15 packets, 105 cuts, all refused"},
		{name: "a diagnostic-03 memory report gone leaves the replay UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the memory report is unreadable", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			if err := os.Remove(run.Report.Steps[3].Evidence.Path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a diagnostic-03 read without its admission leaves the replay UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is missing or differs from its report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			if err := os.Remove(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a diagnostic-03 admission other than the read's leaves the replay UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is missing or differs from its report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			path := filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json")
			raw, err := os.ReadFile(path)
			if err != nil || os.WriteFile(path, append(raw, '\n'), 0600) != nil {
				t.Fatal("admission fixture", err)
			}
		}},
		{name: "a diagnostic-03 report whose values its packets do not give is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the recorded diagnostic packets do not replay to the same report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				recorded := uint64(26)
				memory.Observations[13].Value, memory.Decoded[13].Value = 26, &recorded
			})
		}},
		{name: "a diagnostic-03 recorded request with another length field is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the recorded diagnostic packets do not replay to the same report", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.Observations[5].RequestHex = "08" + memory.Observations[5].RequestHex[2:]
			})
		}},
		// A Windows root copied back is judged on this host: its admission
		// keeps its C:\ paths and is read by the Windows path rules its
		// segment tag names. A Linux-form root tagged windows is refused.
		{name: "a Windows diagnostic-03 root copied back replays on this host", kind: "diagnostic-03", platform: "windows", status: "PASS", reason: "L-03 truncated-packet replay: 15 packets, 105 cuts, all refused", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			local := run.Profile.Root
			run.recordedRoot, run.localRoot = `C:\campaign`, filepath.Dir(local)
			run.Profile.Root = `C:\campaign\` + filepath.Base(local)
			admission := diagnosticAdmission(run.Profile.Root, `\`, "windows", "3-watch")
			if err := os.WriteFile(filepath.Join(local, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, local, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
			run.Report.Steps[3].Evidence.Path = run.Profile.Root + `\diagnostic-4-observe-diagnostic.memory.json`
			run.Report.Steps[6].Reason = "stale session read refused: Windows process handle unavailable: OpenProcess: The parameter is incorrect."
		}},
		{name: "a Linux-form root tagged windows does not replay", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is not admitted on this host: Go lifecycle owner/epoch/profile identity differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			admission := diagnosticAdmission(run.Profile.Root, "/", "windows", "3-watch")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		// The tag names the path rules: a Windows-form root tagged linux is
		// refused, and an untagged root is judged by this (Linux) host's
		// rules, as a root tagged linux is.
		{name: "a Windows-form root tagged linux does not replay", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is not admitted on this host: Go lifecycle owner/epoch/profile identity differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			admission := diagnosticAdmission(`C:\campaign\`+filepath.Base(run.Profile.Root), `\`, "linux", "3-watch")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		{name: "an untagged Windows-form root is judged by this host's rules", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is not admitted on this host: Go lifecycle owner/epoch/profile identity differs", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			admission := diagnosticAdmission(`C:\campaign\`+filepath.Base(run.Profile.Root), `\`, "", "3-watch")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		{name: "a Linux root tagged linux replays as an untagged one", kind: "diagnostic-03", status: "PASS", reason: "L-03 truncated-packet replay: 15 packets, 105 cuts, all refused", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			admission := diagnosticAdmission(run.Profile.Root, "/", "linux", "3-watch")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		// The report pins the admission's hash, but the admission must also
		// name the step before the read, the read's epoch and the image.
		{name: "a diagnostic-03 admission bound to another step leaves the replay UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 truncated-packet replay is not judged: the read's admission is bound to another step, epoch or image", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			admission := diagnosticAdmission(run.Profile.Root, "/", "", "1-initial")
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "go-records-4-observe-diagnostic.json"), admission, 0600); err != nil {
				t.Fatal(err)
			}
			rewriteDiagnosticMemory(t, run.Profile.Root, &run.Report.Steps[3], func(memory *ProbeMemoryReport) {
				memory.SessionEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(admission))
			})
		}},
		{name: "diagnostic-03 reports its clean zone and final counter", kind: "diagnostic-03", status: "PASS", reason: "the zone stayed clean over 3 compared polls and the counter ended at 21"},
		{name: "diagnostic-03 reports the counter 0 its first compared poll read", kind: "diagnostic-03", status: "PASS", reason: "L-03 counter 0 before the dispatcher: the first compared poll read the counter at 0"},
		{name: "diagnostic-03 does not assume a counter 0 its first compared poll did not read", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 counter 0 before the dispatcher is not judged: the first compared poll read the counter at 7", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			late := `{"event":"go-watch-progress","event_id":1,"zone_checked":true,"zone_guard_lost":false,"zone_rising":[{"address":"0x00537434","read":"0x00000007"}]}` + "\n"
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "events.jsonl"), []byte(late), 0600); err != nil {
				panic(err)
			}
		}},
		{name: "diagnostic-03 without a compared poll in its journal does not judge the counter start", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 counter 0 before the dispatcher is not judged: no compared poll", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "events.jsonl"), []byte(`{"event":"go-watch-progress","event_id":1,"zone_checked":false}`+"\n"), 0600); err != nil {
				panic(err)
			}
		}},
		// A line that does not decode is never skipped: a later poll could
		// pass for the first compared one.
		{name: "diagnostic-03 with an undecodable journal line does not judge the counter start", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 counter 0 before the dispatcher is not judged: the journal is unreadable", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			lines := `{"event":"go-watch-progress","event_id":1,"zone_checked":true,"zone_rising":[{"address":"0x00537434","read":7}]}` + "\n" +
				`{"event":"go-watch-progress","event_id":2,"zone_checked":true,"zone_rising":[{"address":"0x00537434","read":"0x00000000"}]}` + "\n"
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "events.jsonl"), []byte(lines), 0600); err != nil {
				panic(err)
			}
		}},
		{name: "a diagnostic-03 trip is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the zone tripwire tripped", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Zone.Result = "tripped"
		}},
		{name: "a diagnostic-03 counter still 0 is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the hook counter is still 0 after the watch", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Zone.Words[12] = 0
		}},
		{name: "a diagnostic-03 watch that ended refused is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `step 3 watch is REFUSED "owned VM is not running"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Status, run.Report.Steps[2].Reason = "REFUSED", "owned VM is not running"
		}},
		{name: "a diagnostic-03 zone result unknown is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "the zone result is unknown: no compared poll", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].Zone = &ProbeZoneStep{}
			run.Report.Steps[2].Zone.settle()
		}},
		// The card baseline is the pinned input card, as the smoke judges it;
		// until a native run shows it stable a difference is UNKNOWN.
		{name: "a diagnostic-03 run that changed the card is UNKNOWN until a native run", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 card unchanged is not judged: the card after the run differs from the pinned input card", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].CardAfter = "d"
		}},
		// The pinned zone battery report (plan sections 5 and 6): a perfect
		// report is accepted and counted and the segment passes; each FAIL
		// cause FAILs; a never-reviewed stub finding leaves the rule UNKNOWN.
		// The runner checks that the counts lead every diagnostic-03 result
		// (owner decision 2026-12-07).
		{name: "diagnostic-03 accepts a perfect battery report", kind: "diagnostic-03", status: "PASS", reason: "pinned zone battery: 1 cleared, 1 not cleared, 0 never reviewed, of 3 stub findings (1 loop findings under A1); 1 counter findings accepted under A3"},
		{name: "diagnostic-03 with a never-reviewed stub finding is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "1 stub findings in the pinned zone battery were never reviewed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Remaining[1].Review = ""
		}},
		{name: "diagnostic-03 counts a stub finding with no reason as never reviewed", kind: "diagnostic-03", status: "UNKNOWN", reason: "1 stub findings in the pinned zone battery were never reviewed", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Remaining[1].Review, run.ZoneBattery.Zones[0].Remaining[1].Reason = "", ""
		}},
		// A zone may be UNKNOWN only for its remaining findings.
		{name: "diagnostic-03 with a battery zone UNKNOWN for another reason is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "the pinned zone battery's stub zone is UNKNOWN: no ELF to index the $gp-relative accesses", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Reasons = append(run.ZoneBattery.Zones[0].Reasons, "no ELF to index the $gp-relative accesses")
			run.ZoneBattery.Zones[0].RemainingOnly = false
		}},
		{name: "diagnostic-03 with a battery counter check not PASS is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `the pinned zone battery check "counter" is UNKNOWN`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Checks[0].Status = "UNKNOWN"
		}},
		{name: "diagnostic-03 with a stale record in the battery report is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `the pinned zone battery check "stub zone" is FAIL: allowlist record index 0x100000 base 0x100030 matches no finding`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Checks[2].Status, run.ZoneBattery.Checks[2].Detail = "FAIL", "allowlist record index 0x100000 base 0x100030 matches no finding, so it is stale"
		}},
		{name: "diagnostic-03 with another battery check UNKNOWN is UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: `the pinned zone battery check "caller-saved census" is UNKNOWN`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Checks[1].Status = "UNKNOWN"
		}},
		{name: "diagnostic-03 with a strict threat in the battery report is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery finds a reference, strict threat or $gp access in the stub zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].StrictStrideThreats = []ZoneBatteryStride{{}}
		}},
		{name: "diagnostic-03 with a $gp access in the battery report is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery finds a reference, strict threat or $gp access in the counter zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[1].GPAccesses = []ZoneBatteryRef{{}}
		}},
		{name: "diagnostic-03 with a reference hit in the battery report is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery finds a reference, strict threat or $gp access in the stub zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Clean = false
		}},
		{name: "diagnostic-03 with a battery report missing its counter check is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery report lacks the counter check or a zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Checks = run.ZoneBattery.Checks[1:]
		}},
		{name: "diagnostic-03 with a battery report missing a zone is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery report lacks the counter check or a zone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones = run.ZoneBattery.Zones[:1]
		}},
		// Only the battery's own zones and statuses are read.
		{name: "diagnostic-03 with a battery zone other than stub and counter is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `the pinned zone battery names a zone "glyphs", not stub or counter`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones = append(run.ZoneBattery.Zones, ZoneBatteryZone{Name: "glyphs", Clean: true, Status: "PASS"})
		}},
		{name: "diagnostic-03 with a battery check status the battery never gives is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `the pinned zone battery check "caller-saved census" has the status "SKIP"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Checks[1].Status = "SKIP"
		}},
		{name: "diagnostic-03 with a FAIL zone marked UNKNOWN for its remaining findings alone is FAIL", kind: "diagnostic-03", status: "FAIL", reason: "the pinned zone battery's stub zone is FAIL yet marked UNKNOWN for its remaining findings alone", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Status = "FAIL"
		}},
		{name: "diagnostic-03 with a battery zone status the battery never gives is FAIL", kind: "diagnostic-03", status: "FAIL", reason: `the pinned zone battery's counter zone has the status "WARN"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[1].Status = "WARN"
		}},
		// The counts: a reviewed loop finding counts as not cleared, not as a
		// loop finding; a counter finding a record clears is still a counter
		// finding, not a cleared stub finding.
		{name: "diagnostic-03 counts a reviewed loop finding as not cleared", kind: "diagnostic-03", status: "PASS", reason: "pinned zone battery: 1 cleared, 2 not cleared, 0 never reviewed, of 3 stub findings (0 loop findings under A1)", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[0].Remaining[0].Review = "not cleared (open path): the loop bound is a caller's"
		}},
		{name: "diagnostic-03 counts a cleared counter finding with the counter findings", kind: "diagnostic-03", status: "PASS", reason: "pinned zone battery: 1 cleared, 1 not cleared, 0 never reviewed, of 3 stub findings (1 loop findings under A1); 2 counter findings accepted under A3", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[1].Allowlisted = []ZoneBatteryRef{{VMA: "0x100010", Kind: "index", Reason: "cleared (no reach): a bounded table"}}
		}},
		// The battery marks a zone UNKNOWN for its remaining findings alone;
		// without that mark the reason counts, whatever it says.
		{name: "diagnostic-03 with a zone not marked as UNKNOWN for its remaining findings alone is UNKNOWN on its reason", kind: "diagnostic-03", status: "UNKNOWN", reason: "the pinned zone battery's counter zone is UNKNOWN: 1 " + zoneRemainingReason, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.ZoneBattery.Zones[1].RemainingOnly = false
		}},
		{name: "a diagnostic-03 run without card evidence leaves card unchanged UNKNOWN", kind: "diagnostic-03", status: "UNKNOWN", reason: "L-03 card unchanged is not judged: the run carries no card evidence", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].CardAfter = ""
		}},
		{name: "a kind without an encoded check is UNKNOWN", kind: "lifecycle-z", status: "UNKNOWN", reason: "no segment check for kind lifecycle-z"},
		{name: "the Windows smoke passes with a graceful STOP", kind: "smoke", platform: "windows", status: "PASS"},
		{name: "a Windows smoke after a forced end is FAIL", kind: "smoke", platform: "windows", status: "FAIL", reason: "step 8-stop ended the emulator by force", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].ForcedEndUnknown = []string{"PCSX2.ini", probePlaytimeFile}
		}},
		{name: "a Windows smoke whose cleanup ended by force is FAIL", kind: "smoke", platform: "windows", status: "FAIL", reason: "the run ended the emulator by force, cleanup included", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.ForcedEndUnknown = []string{probePlaytimeFile}
		}},
		{name: "a Windows smoke without its rig preflight is UNKNOWN", kind: "smoke", platform: "windows", status: "UNKNOWN", reason: "carries no rig preflight", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Preflight = nil
		}},
		{name: "a Windows smoke on another profile than its preflight is FAIL", kind: "smoke", platform: "windows", status: "FAIL", reason: "the rig preflight checked another profile", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Profile.Session += "-other"
		}},
		{name: "a smoke frame off the session is FAIL", kind: "smoke", status: "FAIL", reason: "not linked to the session", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[1].Capture = nil
		}},
		// The report status and failure fields, on every kind and platform.
		{name: "an INCOMPLETE smoke with every step COMPLETED is FAIL", kind: "smoke", status: "FAIL", reason: `the report status is "INCOMPLETE", expected "COMPLETED"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Status = "INCOMPLETE"
		}},
		{name: "an INCOMPLETE story with every step COMPLETED is FAIL twice", kind: "story", status: "FAIL", reason: `the report status is "INCOMPLETE", expected "COMPLETED"; source lifecycle failed or incomplete`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Status, run.Profile.Scenario = "INCOMPLETE", &ProbeScenarioSpec{Recipe: "first-create"}
		}},
		{name: "an INCOMPLETE cohort with every step COMPLETED is FAIL", kind: "cohort", status: "FAIL", reason: `the report status is "INCOMPLETE", expected "COMPLETED"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Status = "INCOMPLETE"
		}},
		{name: "an unexpected UNKNOWN step in an INCOMPLETE report stays UNKNOWN", kind: "lifecycle-a", status: "UNKNOWN", reason: "step 4 load-saved is UNKNOWN", absent: "the report status", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[3].Status, run.Report.Status = "UNKNOWN", "INCOMPLETE"
		}},
		{name: "a COMPLETED D report is FAIL", kind: "lifecycle-d", status: "FAIL", reason: `the report status is "COMPLETED", expected "INCOMPLETE"`, change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Status = "COMPLETED"
		}},
		{name: "a Linux smoke step after a forced end is FAIL (synthetic)", kind: "smoke", status: "FAIL", reason: "step 8-stop ended the emulator by force", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[7].ForcedEndUnknown = []string{probePlaytimeFile}
		}},
		{name: "a Linux cohort step after a forced end is FAIL (synthetic)", kind: "cohort", status: "FAIL", reason: "step 3-stop ended the emulator by force", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Steps[2].ForcedEndUnknown = []string{probePlaytimeFile}
		}},
		{name: "a frame sampler failure is FAIL", kind: "smoke", status: "FAIL", reason: "the frame sampler failed: journal full", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Frames = &ProbeFrameSummary{Failure: "journal full"}
		}},
		{name: "an interrupted controller is FAIL", kind: "lifecycle-a", status: "FAIL", reason: "the controller was interrupted", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.Interruption = &ProbeInterruption{Signal: "SIGTERM"}
		}},
		{name: "an unpublished timing receipt is FAIL", kind: "lifecycle-c", status: "FAIL", reason: "the controller timing receipt was not published: disk full", change: func(_ *ProbeSegmentSpec, run *ProbeSegmentRun) {
			run.Report.TimingReceiptError = "disk full"
		}},
		// A recover step outside the .05 scenarios B and C is FAIL; no test
		// covered the soak's own refusal before the rule became common.
		{name: "a story with a completed recover step is FAIL", kind: "story", status: "FAIL", reason: "the segment used a recovery, which the campaign allows only in the .05 scenarios", change: recovered},
		{name: "a soak with a completed recover step is FAIL", kind: "soak", status: "FAIL", reason: "the segment used a recovery, which the campaign allows only in the .05 scenarios", change: recovered},
		{name: "a cohort without its storage row is FAIL", kind: "cohort", status: "FAIL", reason: "names no storage row"},
	} {
		t.Run(row.name, func(t *testing.T) {
			spec, run := segment(t, row.kind)
			if row.platform == "" {
				row.platform = "linux"
			}
			// A Windows smoke carries its rig's preflight of this profile. The
			// verdict judges the profile reloaded from its pinned bytes, which
			// must hash the same once marshalled again.
			if row.platform == "windows" && row.kind == "smoke" {
				raw, _ := json.Marshal(*run.Profile)
				run.Preflight = &ProbePreflightReport{ProfileSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
				var reloaded ProbeLifecycleProfile
				if err := json.Unmarshal(raw, &reloaded); err != nil {
					t.Fatal(err)
				}
				if again, _ := json.Marshal(reloaded); !bytes.Equal(again, raw) {
					t.Fatal("a reloaded profile marshals to other bytes")
				}
				run.Profile = &reloaded
			}
			if row.change != nil {
				row.change(&spec, &run)
			}
			verdict := ProbeSegmentVerdict{Status: "PASS"}
			if row.direct {
				checkProbeDiagnostic03(row.platform, run, *run.Report, &verdict)
			} else {
				verdict = checkProbeSegment(row.platform, spec, run)
			}
			reasons := strings.Join(verdict.Reasons, "; ")
			if verdict.Status != row.status || row.reason != "" && !strings.Contains(reasons, row.reason) || row.absent != "" && strings.Contains(reasons, row.absent) {
				t.Fatalf("got %s %q, want %s containing %q", verdict.Status, verdict.Reasons, row.status, row.reason)
			}
			if run.ZoneBattery != nil && (len(verdict.Reasons) == 0 || verdict.Reasons[0] != countProbeZoneBattery(*run.ZoneBattery).String()) {
				t.Fatalf("the battery counts do not lead the result: %q", verdict.Reasons)
			}
			// A zone UNKNOWN for its remaining findings alone adds no reason.
			if run.ZoneBattery != nil {
				for _, zone := range run.ZoneBattery.Zones {
					if zone.RemainingOnly && zone.Status == "UNKNOWN" && slices.ContainsFunc(verdict.Reasons, func(reason string) bool {
						return strings.HasPrefix(reason, "the pinned zone battery's "+zone.Name+" zone is")
					}) {
						t.Fatalf("%s: the %s zone, UNKNOWN for its remaining findings alone, adds a reason: %q", row.name, zone.Name, verdict.Reasons)
					}
				}
			}
			if row.coverage != nil {
				statuses := []string{}
				for _, step := range judgeProbeZoneCoverage(*run.Profile, run.Report, verdict.Status) {
					statuses = append(statuses, step.Status)
				}
				if !slices.Equal(statuses, row.coverage) {
					t.Fatalf("tripwire leg %v, want %v", statuses, row.coverage)
				}
			}
		})
	}
	// The Windows rig (W-0) also needs its pinned preflight, the bundle's
	// native test binary, and the scheduler's passing runs of it, as the
	// testing package frames them for test2json (^V before each result).
	binary := strings.Repeat("b", 64)
	windowsRig := func() ProbeSegmentRun {
		preflight := ProbePreflightReport{Platform: "windows", Status: "PASS"}
		for _, name := range slices.Concat(probePreflightWindowsChecks, probePreflightViGEmChecks) {
			if name == "PCSX2 reads the pad in the background" {
				preflight.OwnerConfirm = append(preflight.OwnerConfirm, ProbePreflightCheck{Name: name, Status: "OWNER_CONFIRM"})
			} else {
				preflight.Checks = append(preflight.Checks, ProbePreflightCheck{Name: name, Status: "PASS"})
			}
		}
		tests := ""
		for _, name := range slices.Sorted(maps.Keys(probeW0NativeTests)) {
			tests += "\x16=== RUN   " + name + "\n"
			if name == "TestProbePreflight" {
				tests += "    probe_preflight_test.go:24: " + probeW0BinaryLine + binary + "\n"
			}
			for subtest := range probeW0NativeTests[name] {
				tests += fmt.Sprintf("\x16    --- PASS: %s/case_%d (0.00s)\n", name, subtest)
			}
			tests += "\x16--- PASS: " + name + " (0.01s)\n"
		}
		tests += "\x16PASS\n"
		scale := "\x16=== RUN   TestProbeCampaignScale\n    probe_watch_test.go:727: " + probeW0BinaryLine + binary + "\n    probe_watch_test.go:824: frames=60000 end=story_target_reached\n\x16--- PASS: TestProbeCampaignScale (900.00s)\n\x16PASS\n"
		return ProbeSegmentRun{FreeBytes: 41 << 30, Residual: []string{}, Preflight: &preflight, NativeTests: []byte(tests), ScaleTest: []byte(scale), TestBinarySHA256: binary, OwnerConfirmed: []string{"PCSX2 reads the pad in the background"}}
	}
	// replace edits one stream in place.
	replace := func(stream *[]byte, old, new string) {
		if !strings.Contains(string(*stream), old) {
			t.Fatalf("test stream lacks %q", old)
		}
		*stream = []byte(strings.Replace(string(*stream), old, new, 1))
	}
	for _, row := range []struct {
		name, platform string
		run            ProbeSegmentRun
		change         func(*ProbeSegmentRun)
		status, reason string
	}{
		{name: "rig passes above the floor", platform: "linux", run: ProbeSegmentRun{FreeBytes: 41 << 30, Residual: []string{}}, status: "PASS"},
		{name: "rig below the floor is FAIL", platform: "linux", run: ProbeSegmentRun{FreeBytes: 39 << 30}, status: "FAIL"},
		{name: "an unobserved rig is UNKNOWN", platform: "linux", run: ProbeSegmentRun{FreeBytes: 41 << 30, Residual: []string{}, Error: "statfs failed"}, status: "UNKNOWN"},
		{name: "the Windows rig passes and lists the owner items", platform: "windows", run: windowsRig(), status: "PASS", reason: "the owner confirms in owner-confirm.json: PCSX2 reads the pad in the background"},
		{name: "a Windows rig without a preflight is UNKNOWN", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.Preflight = nil }, status: "UNKNOWN", reason: "no preflight report"},
		{name: "a failed preflight check is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			run.Preflight.Status, run.Preflight.Checks[8] = "FAIL", ProbePreflightCheck{Name: "on AC power", Status: "FAIL", Detail: "on battery"}
		}, status: "FAIL", reason: `preflight check "on AC power" is FAIL: on battery`},
		{name: "an owner item not left to the owner is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.Preflight.OwnerConfirm[0].Status = "PASS" }, status: "FAIL", reason: `owner_confirm item "PCSX2 reads the pad in the background" is PASS`},
		{name: "an owner item without owner-confirm.json is UNKNOWN", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.OwnerConfirmed = nil }, status: "UNKNOWN", reason: `owner-confirm.json does not confirm "PCSX2 reads the pad in the background"`},
		{name: "an owner confirmation of an item the preflight checks is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.OwnerConfirmed = append(run.OwnerConfirmed, "on AC power") }, status: "FAIL", reason: `owner-confirm.json names "on AC power", which the preflight does not leave to the owner`},
		{name: "a preflight without the ViGEm checks is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			run.Preflight.Checks = run.Preflight.Checks[:len(run.Preflight.Checks)-2]
		}, status: "FAIL", reason: "the preflight lacks no real controller and no known consumer"},
		{name: "another test binary is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.TestBinarySHA256 = strings.Repeat("c", 64) }, status: "FAIL", reason: "native test binary differs"},
		{name: "a run that does not name the pinned binary is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { replace(&run.NativeTests, binary, strings.Repeat("c", 64)) }, status: "FAIL", reason: "native tests: the run logs test binary sha256= with another value than bbbb"},
		{name: "a failed native test stays failed after a later pass", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			run.NativeTests = append([]byte("\x16--- FAIL: TestWindowsPINEPeer (0.00s)\n"), run.NativeTests...)
		}, status: "FAIL", reason: `native tests: TestWindowsPINEPeer did not pass ("fail")`},
		{name: "a required native test skipped at the top level is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "--- PASS: TestProbeVirtualPad ", "--- SKIP: TestProbeVirtualPad ")
		}, status: "FAIL", reason: `native tests: TestProbeVirtualPad did not pass ("skip")`},
		{name: "a skipped subtest is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "--- PASS: TestWindowsProcessObservation/case_1 ", "--- SKIP: TestWindowsProcessObservation/case_1 ")
		}, status: "FAIL", reason: "native tests: TestWindowsProcessObservation skipped a subtest"},
		{name: "too few passing subtests is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16    --- PASS: TestProbeArtifactIncremental/case_6 (0.00s)\n", "")
		}, status: "FAIL", reason: "native tests: TestProbeArtifactIncremental passed 6 subtests, 7 required"},
		{name: "a nested subtest does not count toward the minimum", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "TestProbeArtifactIncremental/case_6 ", "TestProbeArtifactIncremental/case_5/inner ")
		}, status: "FAIL", reason: "native tests: TestProbeArtifactIncremental passed 6 subtests, 7 required"},
		{name: "a test beyond the required ones is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16PASS\n", "\x16--- PASS: TestProbeExtra (0.00s)\n\x16PASS\n")
		}, status: "FAIL", reason: "native tests: TestProbeExtra ran, but only the required tests may"},
		{name: "result lines without the framing mark do not count", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16--- PASS: TestPlatformFiles ", "--- PASS: TestPlatformFiles ")
		}, status: "FAIL", reason: `native tests: TestPlatformFiles did not pass ("")`},
		{name: "a run that does not end in PASS is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { replace(&run.NativeTests, "\x16PASS\n", "\x16FAIL\n") }, status: "FAIL", reason: "native tests: the run did not end in PASS"},
		{name: "a skipped scale test is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.ScaleTest, "--- PASS: TestProbeCampaignScale", "--- SKIP: TestProbeCampaignScale")
		}, status: "FAIL", reason: `scale test: TestProbeCampaignScale did not pass ("skip")`},
		{name: "a shorter scale run is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { replace(&run.ScaleTest, "frames=60000 ", "frames=600 ") }, status: "FAIL", reason: "scale test: the run logs frames= with another value than 60000"},
		{name: "a scale run stopped by its timeout is UNKNOWN", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			run.ScaleTest = []byte("\x16=== RUN   TestProbeCampaignScale\npanic: test timed out after 4h0m0s\n\trunning tests:\n\t\tTestProbeCampaignScale (4h0m0s)\n")
		}, status: "UNKNOWN", reason: "scale test: the run timed out after 4h0m0s"},
		{name: "a native run stopped by its timeout is UNKNOWN", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16PASS\n", "panic: test timed out after 30m0s\n")
		}, status: "UNKNOWN", reason: "native tests: the run timed out after 30m0s"},
		{name: "a framed FAIL before the timeout still fails", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16--- PASS: TestProbeVirtualPad ", "\x16--- FAIL: TestProbeVirtualPad ")
			replace(&run.NativeTests, "\x16PASS\n", "panic: test timed out after 30m0s\n")
		}, status: "FAIL", reason: `native tests: TestProbeVirtualPad did not pass ("fail")`},
		{name: "a finished run without the binary line is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { replace(&run.NativeTests, probeW0BinaryLine+binary, "") }, status: "FAIL", reason: `native tests: the run does not log "test binary sha256=bbbb`},
		{name: "a timed-out run that ran an extra test is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16PASS\n", "\x16--- PASS: TestProbeExtra (0.00s)\npanic: test timed out after 30m0s\n")
		}, status: "FAIL", reason: "native tests: TestProbeExtra ran, but only the required tests may"},
		{name: "a timed-out run naming another binary is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, binary, strings.Repeat("c", 64))
			replace(&run.NativeTests, "\x16PASS\n", "panic: test timed out after 30m0s\n")
		}, status: "FAIL", reason: "native tests: the run logs test binary sha256= with another value"},
		{name: "a timeout text inside a log line is no timeout", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) {
			replace(&run.NativeTests, "\x16PASS\n", "    probe_records_test.go:9: panic: test timed out after 1s\n\x16PASS\n")
		}, status: "PASS"},
		{name: "a scale run that does not name the pinned binary is FAIL", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { replace(&run.ScaleTest, binary, strings.Repeat("c", 64)) }, status: "FAIL", reason: "scale test: the run logs test binary sha256= with another value than bbbb"},
		{name: "a Windows rig without its test runs is UNKNOWN", platform: "windows", run: windowsRig(), change: func(run *ProbeSegmentRun) { run.NativeTests, run.ScaleTest = nil, nil }, status: "UNKNOWN", reason: "the rig pinned no native tests run"},
	} {
		if row.change != nil {
			row.change(&row.run)
		}
		verdict := checkProbeSegment(row.platform, ProbeSegmentSpec{Kind: "rig", TestBinary: &RegistryInput{Path: `C:\Dokapon\kit\dokapon-go-tools.test.exe`, Size: 1, SHA256: binary}}, row.run)
		if verdict.Status != row.status || row.reason != "" && !strings.Contains(strings.Join(verdict.Reasons, "; "), row.reason) {
			t.Fatalf("%s: %+v", row.name, verdict)
		}
	}
	// The rig runs its test binary copy through runProbeTestBinary: a shell
	// stands in for it here. The copy is re-hashed first; a nonzero exit is
	// no error; too much output and a run past the deadline are errors that
	// keep what was printed.
	if runtime.GOOS == "linux" {
		shell, err := os.ReadFile("/bin/sh")
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			name, script, output, reason, note string
			limit                              int
			deadline                           time.Duration
			tamper                             bool
		}{
			{name: "a failing run is no error", script: "echo ok; exit 3", output: "ok\n", limit: 1 << 10, deadline: time.Minute},
			{name: "a changed copy does not run", script: "echo ok", tamper: true, reason: "no longer matches its pin", limit: 1 << 10, deadline: time.Minute},
			// The shell ignores the broken pipe, so only the kill at the first
			// write past the limit ends it well before the deadline.
			{name: "too much output", script: "trap '' PIPE; while :; do echo 0123456789 2>/dev/null; done", reason: "printed more than 1024 bytes and was killed", limit: 1 << 10, deadline: time.Minute},
			{name: "a run past the deadline is killed", script: "echo partial; exec sleep 30", output: "partial\n", reason: "still ran after 1s and was killed", limit: 1 << 10, deadline: time.Second},
			{name: "a run that prints nothing", script: "exit 0", reason: "printed nothing", limit: 1 << 10, deadline: time.Minute},
			{name: "a leftover child holding the pipe after a clean exit", script: "sleep 12 & echo ok; exit 0", output: "ok\n", note: "a child process kept the output pipe open", limit: 1 << 10, deadline: time.Minute},
		} {
			path := filepath.Join(t.TempDir(), "rig.test")
			if err := os.WriteFile(path, shell, 0700); err != nil {
				t.Fatal(err)
			}
			identity, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if row.tamper {
				if err := os.WriteFile(path, append(slices.Clone(shell), 0), 0700); err != nil {
					t.Fatal(err)
				}
			}
			program := RegistryInput{Path: path, Size: int64(len(shell)), SHA256: fmt.Sprintf("%x", sha256.Sum256(shell))}
			started := time.Now()
			output, note, err := runProbeTestBinary(program, identity, t.TempDir(), nil, []string{"-c", row.script}, row.deadline, row.limit)
			if row.reason == "" && err != nil || row.reason != "" && (err == nil || !strings.Contains(err.Error(), row.reason)) || row.output != "" && string(output) != row.output || note != row.note || time.Since(started) > 30*time.Second {
				t.Fatalf("%s: %q %q %v after %s", row.name, output, note, err, time.Since(started))
			}
		}
	}
	next := 7
	for _, row := range []struct {
		qualifier *ProbeEvidenceReport
		status    string
	}{{&ProbeEvidenceReport{ResumeStatus: "QUALIFIED_SAVED_FACTS", ResumeNextInterval: &next}, "PASS"}, {&ProbeEvidenceReport{ResumeStatus: "UNQUALIFIED"}, "FAIL"}, {nil, "UNKNOWN"}} {
		if verdict := checkProbeSegment("linux", ProbeSegmentSpec{Kind: "bundle-s0b"}, ProbeSegmentRun{Qualifier: row.qualifier}); verdict.Status != row.status {
			t.Fatalf("S0b %v: %+v", row.qualifier, verdict)
		}
	}

	// The verdict re-checks a written campaign root: a passing smoke, a
	// failing story, and the S0 bundle that never ran.
	root := t.TempDir()
	// A final verdict credits only a program the map pins; the test adds the
	// fixture program to the shipped pins.
	shippedCriteria := probeCriteriaData
	probeCriteriaData = bytes.Replace(shippedCriteria, []byte(`"emulators": [`), []byte(`"emulators": ["`+program+`", `), 1)
	t.Cleanup(func() { probeCriteriaData = shippedCriteria })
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
	journal := func(tag ProbeSegmentTag, first int, kinds ...string) []byte {
		lines := []byte{}
		probeJournal := ProbeEventJournal{}
		if err := probeJournal.stamp(tag); err != nil {
			t.Fatal(err)
		}
		for index, kind := range kinds {
			event, _ := json.Marshal(map[string]any{"event": kind, "event_id": first + index})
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
	smokeEntry := ProbeCampaignIndexEntry{Version: 1, Segment: smokeTag, Verdict: ProbeSegmentVerdict{Status: "PASS"}, Profile: writePinned("L-06s.profile.json", profileRaw), Report: writePinned("L-06s.stdout.json", reportRaw), Journal: writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture", "go-frame-retained")), Run: smokeRun}
	bundleProfile := ProbeLifecycleProfile{Root: filepath.Join(root, "L-05S0"), Program: RegistryInput{SHA256: program}, Inputs: map[string]RegistryInput{"iso": {SHA256: release}}, Requests: []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "stop"}}}
	spec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: root, Platform: "linux", Purpose: "final", ProgramSHA256: program, CriteriaSHA256: criteriaSHA, ReleaseImageSHA256: release, HookImageSHA256: hook, Segments: []ProbeSegmentSpec{
		{ID: "rig", Kind: "rig"},
		smokeSpec,
		{ID: "L-05S0", Kind: "bundle-s0", Profile: &bundleProfile, DependsOn: []string{"rig"}},
	}}
	// write stamps each entry with the spec it ran and, unless the row sets
	// one, a clean controller.
	clean := ProbeCampaignController{SHA256: strings.Repeat("c", 64), Revision: "0123abcd"}
	write := func(spec ProbeSequenceSpec, entries ...ProbeCampaignIndexEntry) {
		raw, _ := json.Marshal(spec)
		index := []byte{}
		for _, entry := range entries {
			if entry.SpecSHA256 == "" {
				entry.SpecSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
			}
			if entry.Controller == (ProbeCampaignController{}) {
				entry.Controller = clean
			}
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
	campaignCredited := err == nil && report.Event == "campaign" && report.Inputs[0].Credit == "campaign"
	unknownRows := statusOf["probe_orchestration_evidence.06"] == "UNKNOWN" && statusOf["probe_orchestration_evidence.05"] == "UNKNOWN" &&
		statusOf["probe_orchestration_evidence.03"] == "UNKNOWN" && statusOf["probe_orchestration_evidence.windows.08"] == "UNKNOWN"
	needsCohort := report.Criteria[2].Reason == "needs a passing cohort segment for 0x457e10"
	if !campaignCredited || !unknownRows || !needsCohort || report.Status != "UNKNOWN" || report.Segments[1].Status != "PASS" || len(report.Criteria) != 11 {
		t.Fatalf("campaign verdict: %+v %v", report, err)
	}
	// A mis-tagged event fails its segment and names the event (id 2, the
	// second event; ids continue across the two journal halves).
	wrongTag := smokeTag
	wrongTag.ID = "L-06c"
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", append(journal(smokeTag, 1, "go-frame-capture"), journal(wrongTag, 2, "go-frame-retained")...))
	write(spec, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	if err != nil || report.Criteria[2].ID != "probe_orchestration_evidence.06" || report.Criteria[2].Status != "FAIL" || !slices.Equal(report.Segments[1].FailingEvents, []int{2}) {
		t.Fatalf("mis-tagged event: %+v %v", report, err)
	}
	// A cleanup or startup receipt the checks would read but the index did
	// not pin fails the segment.
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture", "go-frame-retained"))
	write(spec, rigEntry, smokeEntry)
	if os.MkdirAll(smokeRun.Profile.Root, 0700) != nil || os.WriteFile(filepath.Join(smokeRun.Profile.Root, "cleanup-epoch-1-1.json"), []byte("{}"), 0600) != nil {
		t.Fatal("receipt fixture")
	}
	report, err = verdictProbeCriteria([]string{root})
	if err != nil || report.Segments[1].Status != "FAIL" || !slices.Contains(report.Segments[1].Reasons, "receipt cleanup-epoch-1-1.json is not pinned in the index") {
		t.Fatalf("unpinned receipt: %+v %v", report.Segments, err)
	}
	if err := os.RemoveAll(smokeRun.Profile.Root); err != nil {
		t.Fatal(err)
	}
	// A soak's frames.csv and emulator logs must be pinned: a live log the
	// entry leaves unpinned fails the segment, and an evidence pin whose
	// file is gone stops the verdict.
	soakTag := ProbeSegmentTag{ID: "L-SOAK", Kind: "soak", Platform: "linux"}
	soakProfile := untaggedProfile
	soakProfile.Root = filepath.Join(root, "L-SOAK")
	soakProfile.Requests = append(slices.Clone(soakProfile.Requests), ProbeLifecycleRequest{Operation: "watch"})
	soakProfile.Policy = &ProbeLifecyclePolicy{PollMS: 20000, Zone: probeTestZone(false)}
	soakSpec := spec
	soakSpec.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-SOAK", Kind: "soak", Profile: &soakProfile, DependsOn: []string{"rig"}})
	taggedSoak := soakProfile
	taggedSoak.Segment = &soakTag
	soakProfileRaw, _ := json.Marshal(taggedSoak)
	csvPath, logPath := filepath.Join(soakProfile.Root, "frames.csv"), filepath.Join(soakProfile.Root, "profile", probeEmulogName)
	if os.MkdirAll(filepath.Dir(logPath), 0700) != nil || os.WriteFile(csvPath, []byte("frame,t,mode,story,week\n"), 0600) != nil || os.WriteFile(logPath, []byte("[    0.1996] PCSX2 v2.8.2\n"), 0600) != nil {
		t.Fatal("soak output fixture")
	}
	csvPin, csvErr := pinProbeOutput(csvPath)
	logPin, logErr := pinProbeOutput(logPath)
	if csvErr != nil || logErr != nil {
		t.Fatal(csvErr, logErr)
	}
	soakEntry := ProbeCampaignIndexEntry{Version: 1, Segment: soakTag, Verdict: ProbeSegmentVerdict{Status: "UNKNOWN"}, Profile: writePinned("L-SOAK.profile.json", soakProfileRaw), Evidence: []RegistryInput{*csvPin}}
	write(soakSpec, rigEntry, smokeEntry, soakEntry)
	report, err = verdictProbeCriteria([]string{root})
	soakReasons := []string{}
	for _, outcome := range report.Segments {
		if outcome.Segment.ID == "L-SOAK" {
			soakReasons = outcome.Reasons
		}
	}
	if err != nil || !slices.Contains(soakReasons, "soak output emulog.txt is not pinned in the index") || slices.Contains(soakReasons, "soak output frames.csv is not pinned in the index") {
		t.Fatalf("a soak log left unpinned: %v %v", soakReasons, err)
	}
	soakEntry.Evidence = append(soakEntry.Evidence, *logPin)
	write(soakSpec, rigEntry, smokeEntry, soakEntry)
	if err := os.Remove(csvPath); err != nil {
		t.Fatal(err)
	}
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "campaign index output differs from its hash: "+csvPath) {
		t.Fatalf("a pinned soak output that is gone: %v", err)
	}
	if err := os.RemoveAll(soakProfile.Root); err != nil {
		t.Fatal(err)
	}
	// The tripwire leg in the verdict: a journaled zone trip FAILs .03, the
	// criterion the trip event serves, while the smoke segment and its .06
	// stay as they were (zone credit plan 3e, M8).
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture", "go-zone-tripwire"))
	write(spec, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	statusOf = map[string]string{}
	for _, criterion := range report.Criteria {
		statusOf[criterion.ID] = criterion.Status
		if criterion.ID == "probe_orchestration_evidence.03" && criterion.Reason != "zone tripwire: segment L-06s journaled zone trip event 2" {
			t.Fatalf("zone trip reason: %+v", criterion)
		}
	}
	if err != nil || statusOf["probe_orchestration_evidence.03"] != "FAIL" || statusOf["probe_orchestration_evidence.06"] != "UNKNOWN" || report.Segments[1].Status != "PASS" || !slices.Equal(report.Segments[1].ZoneTripEvents, []int{2}) {
		t.Fatalf("zone trip in a final root: %+v %v", report, err)
	}
	// A declared watch step that never ran is UNKNOWN for the leg, with no
	// compared polls; a rehearsal root judges no leg at all.
	watched := spec
	watched.Segments = slices.Clone(spec.Segments)
	watchedBundle := bundleProfile
	watchedBundle.Requests = []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "watch"}, {Operation: "stop"}}
	watchedBundle.Policy = &ProbeLifecyclePolicy{PollMS: 1000, Zone: probeTestZone(false)}
	watched.Segments[2].Profile = &watchedBundle
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture"))
	write(watched, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	if err != nil || !slices.Equal(report.Segments[2].ZoneSteps, []ProbeZoneCoverage{{Step: 2, Status: "UNKNOWN", Reason: "the watch step did not run"}}) || report.Segments[1].ZoneSteps != nil {
		t.Fatalf("a watch step that never ran: %+v %v", report.Segments, err)
	}
	// That UNKNOWN step lowers .03, which passed until the leg (no segment
	// here serves it, and its required evidence is judged after the leg).
	for _, criterion := range report.Criteria {
		if criterion.ID == "probe_orchestration_evidence.03" && (criterion.Status != "UNKNOWN" || criterion.Reason != "zone tripwire: segment L-05S0 step 2: the watch step did not run") {
			t.Fatalf("an UNKNOWN leg on a passing .03: %+v", criterion)
		}
	}
	// A rehearsal root judges the leg too, though the bundle's missing line
	// keeps every segment from credit.
	watched.Purpose = "rehearsal"
	write(watched, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	legJudged := err == nil && len(report.Segments[2].ZoneSteps) == 1
	noCredit := report.Segments[0].NonCredit && report.Inputs[0].Credit == "none: segment L-05S0 has no index line"
	if !legJudged || !noCredit {
		t.Fatalf("a rehearsal root without the tripwire leg: %+v %v", report, err)
	}
	// A trip FAILs .03 even when a segment serving it is already UNKNOWN
	// (the diagnostic-03 segment that never ran, whose watch step is then
	// UNKNOWN for the leg too), and the leg's reasons follow the
	// criterion's own.
	diagnosticZone := probeTestZone(true)
	diagnosticZone.StopOnTrip = true
	diagnosticProfile := ProbeLifecycleProfile{Root: filepath.Join(root, "L-03"), Program: RegistryInput{SHA256: program}, Inputs: map[string]RegistryInput{"iso": {SHA256: hook}}, Requests: []ProbeLifecycleRequest{{Operation: "initial"}, {Operation: "newgame"}, {Operation: "watch"}, {Operation: "observe-diagnostic"}, {Operation: "refuse-read-image"}, {Operation: "cold"}, {Operation: "refuse-read-stale"}, {Operation: "stop"}}, Policy: &ProbeLifecyclePolicy{PollMS: 1000, Zone: diagnosticZone}, Scenario: &ProbeScenarioSpec{Glyphmap: RegistryInput{SHA256: hookGlyphmap}}}
	diagnosed := spec
	// Spec load refuses a diagnostic-03 segment without a pinned battery
	// report.
	diagnosed.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-03", Kind: "diagnostic-03", Profile: &diagnosticProfile, DependsOn: []string{"rig"}})
	write(diagnosed, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "the spec pins no zone battery report") {
		t.Fatalf("a diagnostic-03 spec without a battery report: %v", err)
	}
	_, diagnosticRun := segment(t, "diagnostic-03")
	batteryRaw, _ := json.Marshal(diagnosticRun.ZoneBattery)
	diagnosed.ZoneBattery = writePinned("zone-battery.json", batteryRaw)
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture", "go-zone-tripwire"))
	write(diagnosed, rigEntry, smokeEntry)
	report, err = verdictProbeCriteria([]string{root})
	tripped := ProbeCriterionOutcome{}
	for _, criterion := range report.Criteria {
		if criterion.ID == "probe_orchestration_evidence.03" {
			tripped = criterion
		}
	}
	if err != nil || tripped.Status != "FAIL" || tripped.Reason != "segment L-03 did not pass; zone tripwire: segment L-06s journaled zone trip event 2; segment L-03 step 3: the watch step did not run" {
		t.Fatalf("a trip on an UNKNOWN .03: %+v %v", tripped, err)
	}
	// A diagnostic-03 run that ran is judged with the pinned report, whose
	// counts go into its outcome; a report that is not the battery's run of
	// the embedded recipe and allowlist on the release image at the campaign's revision,
	// that is marked unpinnable or that differs from its pin is refused.
	diagnosticTag := ProbeSegmentTag{ID: "L-03", Kind: "diagnostic-03", Platform: "linux"}
	for index := range diagnosticRun.Report.Steps {
		diagnosticRun.Report.Steps[index].Segment, diagnosticRun.Report.Steps[index].Criteria = &diagnosticTag, []string{"probe_orchestration_evidence.03"}
	}
	taggedDiagnostic := diagnosticProfile
	taggedDiagnostic.Segment = &diagnosticTag
	diagnosticProfileRaw, _ := json.Marshal(taggedDiagnostic)
	diagnosticReportRaw, _ := json.Marshal(diagnosticRun.Report)
	diagnosticEntry := ProbeCampaignIndexEntry{Version: 1, Segment: diagnosticTag, Verdict: ProbeSegmentVerdict{Status: "UNKNOWN"}, Profile: writePinned("L-03.profile.json", diagnosticProfileRaw), Report: writePinned("L-03.stdout.json", diagnosticReportRaw)}
	for _, row := range []struct {
		name, refusal string
		change        func(*ZoneBatteryReport)
		noRevision    bool // the controller of every entry has no revision
	}{
		{name: "the battery's run for this campaign"},
		{name: "a run of another recipe", refusal: "ran another hook recipe", change: func(battery *ZoneBatteryReport) { battery.RecipeSHA256 = strings.Repeat("0", 64) }},
		{name: "a run with another allowlist", refusal: "ran another allowlist", change: func(battery *ZoneBatteryReport) { battery.AllowlistSHA256 = strings.Repeat("0", 64) }},
		{name: "a run on another image", refusal: "not the release image", change: func(battery *ZoneBatteryReport) { battery.SourceSHA256 = strings.Repeat("e", 64) }},
		{name: "a run on the hook image", refusal: "not the release image", change: func(battery *ZoneBatteryReport) { battery.SourceSHA256 = hook }},
		{name: "a battery of another revision", refusal: `not the campaign's "0123abcd"`, change: func(battery *ZoneBatteryReport) { battery.BatteryRevision = "fedcba98" }},
		{name: "a battery and a controller both without a revision", refusal: `was built from revision "", not the campaign's ""`, noRevision: true, change: func(battery *ZoneBatteryReport) { battery.BatteryRevision = "" }},
		{name: "a battery marked unpinnable", refusal: "marked unpinnable", change: func(battery *ZoneBatteryReport) {
			battery.UnpinnableReason = "the battery was built from an unknown or modified source revision"
		}},
		{name: "a report changed after it was pinned", refusal: "differs from its hash"},
		{name: "a report with a field the battery does not write", refusal: `unknown field "verdict"`},
	} {
		changed := *diagnosticRun.ZoneBattery
		if row.change != nil {
			row.change(&changed)
		}
		raw, _ := json.Marshal(changed)
		if row.refusal == `unknown field "verdict"` {
			raw = append([]byte(`{"verdict":"PASS",`), raw[1:]...)
		}
		pinnedReport := diagnosed
		pinnedReport.ZoneBattery = writePinned("zone-battery.json", raw)
		if row.refusal == "differs from its hash" {
			if err := os.WriteFile(pinnedReport.ZoneBattery.Path, append(raw, ' '), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if row.noRevision {
			clean.Revision = ""
		}
		write(pinnedReport, rigEntry, smokeEntry, diagnosticEntry)
		clean.Revision = "0123abcd"
		report, err = verdictProbeCriteria([]string{root})
		switch {
		case row.refusal != "" && (err == nil || !strings.Contains(err.Error(), row.refusal)):
			t.Fatalf("%s: refusal %v", row.name, err)
		case row.refusal == "" && (err != nil || report.Segments[3].ZoneBatteryCounts == nil || *report.Segments[3].ZoneBatteryCounts != ProbeZoneBatteryCounts{StubFindings: 3, Loop: 1, Cleared: 1, NotCleared: 1, CounterFindings: 1}):
			t.Fatalf("%s: %+v %v", row.name, report.Segments, err)
		}
		// The counts also lead the .03 line of the campaign report.
		for _, criterion := range report.Criteria {
			if row.refusal == "" && criterion.ID == "probe_orchestration_evidence.03" && !strings.HasPrefix(criterion.Reason, "pinned zone battery: 1 cleared, 1 not cleared, 0 never reviewed, of 3 stub findings") {
				t.Fatalf("%s: the .03 line does not lead with the battery counts: %q", row.name, criterion.Reason)
			}
		}
	}
	// A zone trip is mapped on both platforms and adds the criterion the
	// tripwire serves to the segment's own: a trip in a story is tagged
	// with the story's criterion and .03 (zone credit plan 3e).
	criteria, err := loadProbeCriteria()
	if err != nil {
		t.Fatal(err)
	}
	// The map loader keeps the long legs from a 1 h credit (R1 to R3): no
	// soak or story entry, none on a criterion that needs stories, and each
	// entry one of the criterion's own required entries.
	soakJSON := `{"kind": "soak", "count": 1, "min_seconds": 108000, "min_frames": 60000}`
	for _, row := range []struct{ old, new, refusal string }{
		{`"rehearsal_required": [{"kind": "rig", "count": 1}]}`, `"rehearsal_required": [{"kind": "rig", "count": 1}, ` + soakJSON + `]}`, "windows.01 takes soak evidence from a rehearsal"},
		{`"rehearsal_required": [{"kind": "smoke", "count": 1}]}`, `"rehearsal_required": [{"kind": "story", "recipes": ["first-create"]}]}`, "windows.02 takes story evidence from a rehearsal"},
		{soakJSON + "]},\n    {\"id\": \"probe_orchestration_evidence.windows.01\"", soakJSON + "], \"rehearsal_required\": [{\"kind\": \"smoke\", \"count\": 1}]},\n    {\"id\": \"probe_orchestration_evidence.windows.01\"", "evidence.06 needs stories"},
		{soakJSON + "]}\n  ],", soakJSON + "], \"rehearsal_required\": [{\"kind\": \"smoke\", \"count\": 1}]}\n  ],", "windows.08 needs stories"},
		{`"required": [{"kind": "rig", "count": 1}], "rehearsal_required": [{"kind": "rig", "count": 1}]}`, `"required": [{"kind": "rig", "count": 1}], "rehearsal_required": [{"kind": "rig", "count": 2}]}`, "windows.07 has a rehearsal rig entry that is not one of its required entries"},
	} {
		pinned := probeCriteriaData
		probeCriteriaData = bytes.Replace(pinned, []byte(row.old), []byte(row.new), 1)
		_, err := loadProbeCriteria()
		changed := !bytes.Equal(probeCriteriaData, pinned)
		probeCriteriaData = pinned
		if !changed || err == nil || !strings.Contains(err.Error(), row.refusal) {
			t.Fatalf("criteria map admitted %q (edited %v): %v", row.refusal, changed, err)
		}
	}
	for tag, want := range map[ProbeSegmentTag][]string{
		{ID: "L-06a", Kind: "story", Platform: "linux"}:        {"probe_orchestration_evidence.03", "probe_orchestration_evidence.06"},
		{ID: "W-06a", Kind: "story", Platform: "windows"}:      {"probe_orchestration_evidence.windows.05", "probe_orchestration_evidence.windows.08"},
		{ID: "L-03", Kind: "diagnostic-03", Platform: "linux"}: {"probe_orchestration_evidence.03"},
	} {
		if ids, mapped, err := criteria.union(tag, "go-zone-tripwire"); err != nil || !mapped || !slices.Equal(ids, want) {
			t.Fatalf("zone trip criteria on %s/%s: %v %v %v", tag.Platform, tag.Kind, ids, mapped, err)
		}
	}
	// Refusals: an unmapped event kind, an output off its hash, an unknown
	// index segment and a spec pinning another criteria map.
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture", "unmapped-kind"))
	write(spec, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), `"unmapped-kind" is missing from the criteria map`) {
		t.Fatalf("unmapped event kind admitted: %v", err)
	}
	smokeEntry.Journal = writePinned("L-06s.events.jsonl", journal(smokeTag, 1, "go-frame-capture"))
	if err := os.WriteFile(smokeEntry.Report.Path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	write(spec, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "differs from its hash") {
		t.Fatalf("changed output admitted: %v", err)
	}
	// A run-time profile that differs from the spec segment beyond the
	// scheduler's fields fails its segment; a recorded FAIL is never
	// upgraded; entries from two controllers are refused.
	smokeEntry.Report = writePinned("L-06s.stdout.json", reportRaw)
	changedProfile := taggedProfile
	changedProfile.QuietMS++
	changedRaw, _ := json.Marshal(changedProfile)
	changed := smokeEntry
	changed.Profile = writePinned("L-06s.changed.json", changedRaw)
	recordedFail := smokeEntry
	recordedFail.Verdict = ProbeSegmentVerdict{Status: "FAIL", Reasons: []string{"recorded failure"}}
	otherController := smokeEntry
	otherController.Controller.SHA256 = "other"
	otherSpec := smokeEntry
	otherSpec.SpecSHA256 = strings.Repeat("0", 64)
	modified := smokeEntry
	modified.Controller = clean
	modified.Controller.Modified = true
	for _, row := range []struct {
		entry          ProbeCampaignIndexEntry
		status, reason string
	}{
		{changed, "FAIL", "the run-time profile differs from the spec segment"},
		{recordedFail, "FAIL", "recorded failure"},
		{otherController, "", "run by another controller"},
		{otherSpec, "", "was written for another spec"},
	} {
		write(spec, rigEntry, row.entry)
		report, err := verdictProbeCriteria([]string{root})
		switch {
		case row.status == "" && (err == nil || !strings.Contains(err.Error(), row.reason)):
			t.Fatalf("verdict admitted %q: %v", row.reason, err)
		case row.status != "" && (err != nil || report.Segments[1].Status != row.status || !slices.Contains(report.Segments[1].Reasons, row.reason)):
			t.Fatalf("verdict row %q: %+v %v", row.reason, report.Segments, err)
		}
	}
	// A -stop-after line ends the index in spec order, whatever the line
	// order, and only a rehearsal may carry one.
	stoppedRig := rigEntry
	stoppedRig.Run.StopAfter = true
	stoppedSmoke := smokeEntry
	stoppedSmoke.Run.StopAfter = true
	for _, row := range []struct {
		entries []ProbeCampaignIndexEntry
		reason  string
	}{
		{[]ProbeCampaignIndexEntry{stoppedRig, smokeEntry}, "campaign index continues after segment rig, where the run stopped"},
		{[]ProbeCampaignIndexEntry{smokeEntry, stoppedRig}, "campaign index continues after segment rig, where the run stopped"},
		{[]ProbeCampaignIndexEntry{rigEntry, stoppedSmoke}, "campaign index segment L-06s stopped the run early (-stop-after), which only a rehearsal may do"},
	} {
		write(spec, row.entries...)
		if _, err := verdictProbeCriteria([]string{root}); err == nil || err.Error() != row.reason {
			t.Fatalf("verdict admitted %q: %v", row.reason, err)
		}
	}
	// A final root needs a clean controller and a pinned emulator.
	modifiedRig := rigEntry
	modifiedRig.Controller = modified.Controller
	write(spec, modifiedRig, modified)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "needs a clean source revision") {
		t.Fatalf("modified final controller admitted: %v", err)
	}
	probeCriteriaData = shippedCriteria
	unpinned := spec
	unpinned.CriteriaSHA256 = fmt.Sprintf("%x", sha256.Sum256(shippedCriteria))
	write(unpinned, rigEntry, smokeEntry)
	if _, err := verdictProbeCriteria([]string{root}); err == nil || !strings.Contains(err.Error(), "is not a pinned emulator") {
		t.Fatalf("unpinned final program admitted: %v", err)
	}
	probeCriteriaData = bytes.Replace(shippedCriteria, []byte(`"emulators": [`), []byte(`"emulators": ["`+program+`", `), 1)
	// The 1 h gate on one complete rehearsal root (rig and smoke): it credits
	// only when nothing stopped, halted or failed and its program and
	// controller are pinned and clean, and .06 is held for the campaign.
	rehearsal := spec
	rehearsal.Purpose, rehearsal.Segments = "rehearsal", spec.Segments[:2]
	haltedSmoke, failedSmoke, dirtyRig, dirtySmoke := smokeEntry, smokeEntry, rigEntry, smokeEntry
	haltedSmoke.Run.Halt = "the display did not start"
	failedSmoke.Verdict.Status = "FAIL"
	dirtyRig.Controller = ProbeCampaignController{SHA256: clean.SHA256, Revision: clean.Revision, Modified: true}
	dirtySmoke.Controller = dirtyRig.Controller
	rehearsalSoak := rehearsal
	rehearsalSoak.Segments = append(slices.Clone(rehearsal.Segments), soakSpec.Segments[len(soakSpec.Segments)-1])
	unpinnedRehearsal := rehearsal
	unpinnedRehearsal.CriteriaSHA256 = fmt.Sprintf("%x", sha256.Sum256(shippedCriteria))
	// The soak outputs were removed above; restore and repin them for the soak row.
	if os.MkdirAll(filepath.Dir(logPath), 0700) != nil || os.WriteFile(csvPath, []byte("frame,t,mode,story,week\n"), 0600) != nil || os.WriteFile(logPath, []byte("[    0.1996] PCSX2 v2.8.2\n"), 0600) != nil {
		t.Fatal("soak output fixture")
	}
	csvPin, csvErr = pinProbeOutput(csvPath)
	logPin, logErr = pinProbeOutput(logPath)
	if csvErr != nil || logErr != nil {
		t.Fatal(csvErr, logErr)
	}
	soakEntry.Evidence = []RegistryInput{*csvPin, *logPin}
	for _, row := range []struct {
		spec     ProbeSequenceSpec
		entries  []ProbeCampaignIndexEntry
		shipped  bool // judge with the shipped map, which does not pin the fixture program
		soakHeld bool // the soak segment (index 2) must stay out of credit
		credit   string
	}{
		{rehearsal, []ProbeCampaignIndexEntry{rigEntry, smokeEntry}, false, false, "rehearsal-1h"},
		{rehearsalSoak, []ProbeCampaignIndexEntry{rigEntry, smokeEntry, soakEntry}, false, true, "rehearsal-1h"},
		{rehearsal, []ProbeCampaignIndexEntry{stoppedRig}, false, false, "none: stopped after rig"},
		{rehearsal, []ProbeCampaignIndexEntry{rigEntry, haltedSmoke}, false, false, "none: halted at L-06s"},
		{rehearsal, []ProbeCampaignIndexEntry{rigEntry, failedSmoke}, false, false, "none: segment L-06s failed"},
		{rehearsal, []ProbeCampaignIndexEntry{dirtyRig, dirtySmoke}, false, false, "none: the controller has no clean source revision"},
		{unpinnedRehearsal, []ProbeCampaignIndexEntry{rigEntry, smokeEntry}, true, false, "none: program " + program + " is not a pinned emulator"},
	} {
		pinned := probeCriteriaData
		if row.shipped {
			probeCriteriaData = shippedCriteria
		}
		write(row.spec, row.entries...)
		report, err := verdictProbeCriteria([]string{root})
		probeCriteriaData = pinned
		held := slices.ContainsFunc(report.Criteria, func(criterion ProbeCriterionOutcome) bool {
			return criterion.ID == "probe_orchestration_evidence.06" && criterion.Status == "UNKNOWN" && criterion.Reason == "held for the full campaign (soak or stories)"
		})
		credits := row.credit == "rehearsal-1h"
		soakKept := !row.soakHeld || len(report.Segments) > 2 && report.Segments[2].NonCredit
		if err != nil || report.Event != "rehearsal-1h" || report.Inputs[0].Credit != row.credit || report.Segments[0].NonCredit == credits || !held && credits || !soakKept {
			t.Fatalf("rehearsal gate %q: %+v %v", row.credit, report, err)
		}
	}
	// Two roots: Linux and Windows controllers differ in hash but must
	// share one clean revision, and both pin the same game images (plan 5.3).
	windowsRoot := t.TempDir()
	windowsSpec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: `C:\campaign`, Platform: "windows", Purpose: "final", ProgramSHA256: program, CriteriaSHA256: criteriaSHA, ReleaseImageSHA256: release, HookImageSHA256: hook, Segments: []ProbeSegmentSpec{{ID: "W-rig", Kind: "rig", TestBinary: &RegistryInput{Path: `C:\campaign\kit.test.exe`, Size: 7, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("MZ copy")))}}}}
	// The owner confirmations come from the pinned owner-confirm.json: an
	// index line naming others than the file, or naming any without it, is
	// FAIL.
	confirmFile := []byte(`{"version": 1, "confirmed": ["PCSX2 reads the pad in the background"]}`)
	for _, row := range []struct {
		revision, release, reason string
		confirmed                 []string
		file                      []byte
		outcome                   string
		copy                      string // the rig's pinned test binary copy; the spec pins "MZ copy"
		written                   string // the copy as found, when it differs from the pin
		second                    bool   // the index pins the copy twice
		extra                     string // a further pinned copy of the file, at this recorded path
		purpose                   string // the Windows root's purpose, final when empty
		notes                     []string
		status                    string // the rig's status, when the row checks it
		passing                   bool   // the rig is otherwise PASS: pinned preflight and passing runs of the spec's binary
		linux                     string // the Linux root: final when empty; rehearsal (rig and smoke) or rehearsal-short (the bundle never ran)
		credits                   [2]string
		passes                    []string // the criteria that PASS
	}{
		{revision: clean.Revision, release: release},
		{revision: "fedcba98", release: release, reason: "different or modified source revisions"},
		{revision: clean.Revision, release: strings.Repeat("e", 64), reason: "pin different game images"},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background", "on AC power"}, file: confirmFile, outcome: "the index owner confirmations differ from the pinned owner-confirm.json"},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, outcome: "the index owner confirmations differ from the pinned owner-confirm.json"},
		{revision: clean.Revision, release: release, copy: "MZ copy"},
		{revision: clean.Revision, release: release, copy: "MZ copy", written: "MZ changed", reason: "campaign index output differs from its hash"},
		{revision: clean.Revision, release: release, outcome: "the index pins no test binary copy"},
		// A copy of another size, and one of the same size with another hash.
		{revision: clean.Revision, release: release, copy: "MZ other copy", outcome: `the index pins another or a second test binary copy: C:\campaign\W-rig.test.exe`, status: "FAIL"},
		{revision: clean.Revision, release: release, copy: "MZ copz", outcome: `the index pins another or a second test binary copy: C:\campaign\W-rig.test.exe`, status: "FAIL"},
		{revision: clean.Revision, release: release, copy: "MZ copy", second: true, outcome: `the index pins another or a second test binary copy: C:\campaign\W-rig.test.exe`, status: "FAIL"},
		// A rig that otherwise passes shows what a leftover-pipe note does:
		// UNKNOWN on a final root, only a reason on a rehearsal.
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, status: "PASS"},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, notes: []string{"native tests: a child process kept the output pipe open"}, outcome: "native tests: a child process kept the output pipe open", status: "UNKNOWN"},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, purpose: "rehearsal", notes: []string{"native tests: a child process kept the output pipe open"}, outcome: "native tests: a child process kept the output pipe open", status: "PASS", linux: "rehearsal"},
		// The 1 h credit per root: a complete pair credits windows.01 and .07
		// from the rig; a root that fails its gate credits nothing while the
		// other still earns; two revisions gate both roots. A final pair and
		// a mixed pair as before.
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, status: "PASS", credits: [2]string{"campaign", "campaign"}, passes: []string{"probe_orchestration_evidence.windows.07"}},
		{revision: clean.Revision, release: release, purpose: "rehearsal", reason: "the campaign roots mix a rehearsal and a final campaign"},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, purpose: "rehearsal", linux: "rehearsal", status: "PASS", credits: [2]string{"rehearsal-1h", "rehearsal-1h"}, passes: []string{"probe_orchestration_evidence.windows.01", "probe_orchestration_evidence.windows.07"}},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, purpose: "rehearsal", linux: "rehearsal-short", status: "PASS", credits: [2]string{"none: segment L-05S0 has no index line", "rehearsal-1h"}, passes: []string{"probe_orchestration_evidence.windows.01", "probe_orchestration_evidence.windows.07"}},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", purpose: "rehearsal", linux: "rehearsal", credits: [2]string{"rehearsal-1h", "none: segment W-rig failed"}, passes: []string{}},
		{revision: "fedcba98", release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, copy: "MZ copy", passing: true, purpose: "rehearsal", linux: "rehearsal", status: "PASS", credits: [2]string{"none: the campaign roots were run from different or modified source revisions", "none: the campaign roots were run from different or modified source revisions"}, passes: []string{}},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, extra: `C:\campaign\owner-confirm.json`, outcome: `the index pins another or a second owner-confirm.json: C:\campaign\owner-confirm.json`},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, file: confirmFile, extra: `C:\campaign\W-rig\owner-confirm.json`, outcome: `the index pins another or a second owner-confirm.json: C:\campaign\W-rig\owner-confirm.json`},
		{revision: clean.Revision, release: release, confirmed: []string{"PCSX2 reads the pad in the background"}, extra: `C:\campaign\W-rig\owner-confirm.json`, outcome: `the index owner confirmations differ from the pinned owner-confirm.json`},
	} {
		windowsSpec.ReleaseImageSHA256, windowsSpec.Purpose = row.release, cmp.Or(row.purpose, "final")
		windowsRaw, _ := json.Marshal(windowsSpec)
		windowsEntry := ProbeCampaignIndexEntry{Version: 1, Segment: ProbeSegmentTag{ID: "W-rig", Kind: "rig", Platform: "windows"}, SpecSHA256: fmt.Sprintf("%x", sha256.Sum256(windowsRaw)), Verdict: ProbeSegmentVerdict{Status: "UNKNOWN"}, Controller: ProbeCampaignController{SHA256: strings.Repeat("d", 64), Revision: row.revision}, Run: ProbeSegmentRun{FreeBytes: 50 << 30, Residual: []string{}, OwnerConfirmed: row.confirmed, TestRunNotes: row.notes}}
		if row.file != nil {
			if err := os.WriteFile(filepath.Join(windowsRoot, "owner-confirm.json"), row.file, 0600); err != nil {
				t.Fatal(err)
			}
			windowsEntry.Evidence = []RegistryInput{{Path: `C:\campaign\owner-confirm.json`, Size: int64(len(row.file)), SHA256: fmt.Sprintf("%x", sha256.Sum256(row.file))}}
		}
		if row.passing {
			// The checks' passing rig, its runs naming the spec's binary,
			// with each output pinned in the root as the scheduler does.
			passing, pinnedBinary := windowsRig(), windowsSpec.Segments[0].TestBinary.SHA256
			replace(&passing.NativeTests, binary, pinnedBinary)
			replace(&passing.ScaleTest, binary, pinnedBinary)
			preflight, _ := json.Marshal(passing.Preflight)
			for _, output := range []struct {
				name  string
				raw   []byte
				input **RegistryInput
			}{{"W-rig.preflight.json", preflight, &windowsEntry.Preflight}, {"W-rig.native-tests.txt", passing.NativeTests, &windowsEntry.NativeTests}, {"W-rig.scale-test.txt", passing.ScaleTest, &windowsEntry.ScaleTest}} {
				if err := os.WriteFile(filepath.Join(windowsRoot, output.name), output.raw, 0600); err != nil {
					t.Fatal(err)
				}
				*output.input = &RegistryInput{Path: `C:\campaign\` + output.name, Size: int64(len(output.raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(output.raw))}
			}
			windowsEntry.Run.TestBinarySHA256, windowsEntry.Verdict.Status = pinnedBinary, "PASS"
		}
		if row.extra != "" {
			local := filepath.Join(windowsRoot, filepath.FromSlash(strings.ReplaceAll(strings.TrimPrefix(row.extra, `C:\campaign\`), `\`, "/")))
			if os.MkdirAll(filepath.Dir(local), 0700) != nil || os.WriteFile(local, confirmFile, 0600) != nil {
				t.Fatal("extra owner-confirm.json")
			}
			windowsEntry.Evidence = append(windowsEntry.Evidence, RegistryInput{Path: row.extra, Size: int64(len(confirmFile)), SHA256: fmt.Sprintf("%x", sha256.Sum256(confirmFile))})
		}
		if row.copy != "" {
			_ = os.Remove(filepath.Join(windowsRoot, "W-rig.test.exe")) // read-only from the previous row
			if err := os.WriteFile(filepath.Join(windowsRoot, "W-rig.test.exe"), []byte(cmp.Or(row.written, row.copy)), 0400); err != nil {
				t.Fatal(err)
			}
			pin := RegistryInput{Path: `C:\campaign\W-rig.test.exe`, Size: int64(len(row.copy)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(row.copy)))}
			windowsEntry.Evidence = append(windowsEntry.Evidence, pin)
			if row.second {
				windowsEntry.Evidence = append(windowsEntry.Evidence, pin)
			}
		}
		line, _ := json.Marshal(windowsEntry)
		if os.WriteFile(filepath.Join(windowsRoot, "sequence.pending.json"), windowsRaw, 0600) != nil || os.WriteFile(filepath.Join(windowsRoot, "campaign-index.jsonl"), append(line, '\n'), 0600) != nil {
			t.Fatal("windows campaign fixture")
		}
		switch row.linux {
		case "":
			write(spec, rigEntry, smokeEntry)
		case "rehearsal":
			write(rehearsal, rigEntry, smokeEntry)
		case "rehearsal-short":
			short := spec
			short.Purpose = "rehearsal"
			write(short, rigEntry, smokeEntry)
		}
		report, err := verdictProbeCriteria([]string{root, windowsRoot})
		switch {
		case row.reason == "" && (err != nil || len(report.Inputs) != 2):
			t.Fatalf("two roots from one revision refused: %v", err)
		case row.reason != "" && (err == nil || !strings.Contains(err.Error(), row.reason)):
			t.Fatalf("two roots from different revisions admitted: %v", err)
		case row.credits != [2]string{} && (report.Inputs[0].Credit != row.credits[0] || report.Inputs[1].Credit != row.credits[1]):
			t.Fatalf("credits %v, want %v", []string{report.Inputs[0].Credit, report.Inputs[1].Credit}, row.credits)
		}
		for _, outcome := range report.Segments {
			if outcome.Segment.ID != "W-rig" {
				continue
			}
			evidence := slices.ContainsFunc(outcome.Reasons, func(reason string) bool {
				return strings.Contains(reason, "pins another or a second") || strings.Contains(reason, "confirmations differ") || strings.Contains(reason, "output pipe")
			})
			if row.outcome == "" && evidence || row.outcome != "" && !slices.Contains(outcome.Reasons, row.outcome) || row.status != "" && outcome.Status != row.status {
				t.Fatalf("owner confirmations %v with file %q and %q, copy %q: %s %v", row.confirmed, row.file, row.extra, row.copy, outcome.Status, outcome.Reasons)
			}
		}
		for _, criterion := range report.Criteria {
			if row.passes != nil && (criterion.Status == "PASS") != slices.Contains(row.passes, criterion.ID) {
				t.Fatalf("credits %v: %s is %s, %s", row.credits, criterion.ID, criterion.Status, criterion.Reason)
			}
		}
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
		{"takes no expect", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[2].Expect = []ProbeStepExpect{{Status: "COMPLETED"}}
			return spec
		}},
		{"only diagnostic-03 may use", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Inputs = map[string]RegistryInput{"iso": {SHA256: hook}} })
		}},
		{"must pin the hook image", func(spec ProbeSequenceSpec) ProbeSequenceSpec { return withProfile(spec, 1, "diagnostic-03", nil) }},
		{"is diagnostic-03 and its scenario glyph map is not the hook recipe's pinned glyph map", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.ZoneBattery = &RegistryInput{Path: filepath.Join(spec.Root, "zone-battery.json"), SHA256: strings.Repeat("4", 64)}
			return withProfile(spec, 1, "diagnostic-03", func(profile *ProbeLifecycleProfile) {
				profile.Inputs["iso"] = RegistryInput{SHA256: hook}
				profile.Scenario = &ProbeScenarioSpec{Glyphmap: RegistryInput{SHA256: strings.Repeat("5", 64)}}
			})
		}},
		// No scenario at all: the same refusal as a wrong glyph map.
		{"is diagnostic-03 and its scenario glyph map is not the hook recipe's", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.ZoneBattery = &RegistryInput{Path: filepath.Join(spec.Root, "zone-battery.json"), SHA256: strings.Repeat("4", 64)}
			return withProfile(spec, 1, "diagnostic-03", func(profile *ProbeLifecycleProfile) {
				profile.Inputs["iso"] = RegistryInput{SHA256: hook}
				profile.Scenario = nil
			})
		}},
		{"does not pin the release image", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Inputs = nil })
		}},
		{"distinct hook image", func(spec ProbeSequenceSpec) ProbeSequenceSpec { spec.HookImageSHA256 = release; return spec }},
		{"resumes from a bundle-s0b", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "lifecycle-a", func(profile *ProbeLifecycleProfile) {
				profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}}
			})
		}},
		{"a Windows rig, and only it, pins the native test binary", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = slices.Clone(spec.Segments)
			spec.Segments[0].TestBinary = &RegistryInput{Path: "/kit/test", Size: 1, SHA256: strings.Repeat("b", 64)}
			return spec
		}},
		{"a Windows rig, and only it, pins the native test binary", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Platform, spec.Root = "windows", `C:\campaign`
			return spec
		}},
		{"is the Windows smoke (W-1) and must depend on the rig (W-0)", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Platform, spec.Root, spec.Segments = "windows", `C:\campaign`, slices.Clone(spec.Segments)
			spec.Segments[0].TestBinary = &RegistryInput{Path: `C:\kit\test.exe`, Size: 1, SHA256: strings.Repeat("b", 64)}
			spec.Segments[1].DependsOn = nil
			return spec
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
	// The zone tripwire at spec load (zone credit plan 3c-pin): a segment
	// with a watch step declares the shared zone fixture, release words with
	// the watch going on, or on diagnostic-03 the hook words and the stop.
	// Each row changes one fact of that segment; reason "" passes.
	for _, row := range []struct {
		reason, kind string
		watch        bool
		pollMS       int
		zone         func(zone *ProbeZoneWatch) *ProbeZoneWatch
	}{
		{"", "soak", true, 20000, nil},
		{"", "diagnostic-03", true, 1000, nil},
		{"", "lifecycle-b", true, 1000, nil},
		{"", "lifecycle-c", true, 1000, nil},
		{"declares a zone if and only if it has a watch step", "lifecycle-b", true, 1000, func(*ProbeZoneWatch) *ProbeZoneWatch { return nil }},
		{"declares a zone if and only if it has a watch step", "lifecycle-c", true, 1000, func(*ProbeZoneWatch) *ProbeZoneWatch { return nil }},
		{"is a soak segment and needs a watch step", "soak", false, 20000, func(*ProbeZoneWatch) *ProbeZoneWatch { return nil }},
		{"is a story segment and needs a watch step", "story", false, 20000, func(*ProbeZoneWatch) *ProbeZoneWatch { return nil }},
		{"needs a go_policy poll_ms", "diagnostic-03", true, 0, nil},
		{"needs a go_policy poll_ms", "story", true, 0, nil},
		{"declares a zone if and only if it has a watch step", "soak", true, 20000, func(*ProbeZoneWatch) *ProbeZoneWatch { return nil }},
		{"declares a zone if and only if it has a watch step", "smoke", false, 0, nil},
		{"stop_on_trip is set exactly on diagnostic-03", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.StopOnTrip = true; return zone }},
		{"stop_on_trip is set exactly on diagnostic-03", "diagnostic-03", true, 1000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.StopOnTrip = false; return zone }},
		{"declares a zone with no words", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.Words = nil; return zone }},
		{"has a zero zone guard word", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.Guards[1].Word = 0; return zone }},
		{"the zone guards do not bracket every watched word", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Guards[0] = zone.Words[0]
			return zone
		}},
		{"the zone guards do not bracket every watched word", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Guards[0], zone.Guards[1] = zone.Guards[1], zone.Guards[0]
			return zone
		}},
		{"zone words must ascend by address, at 0x001234b8 after 0x001234bc", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words[5], zone.Words[6] = zone.Words[6], zone.Words[5]
			return zone
		}},
		{"zone words must ascend by address, at 0x001234b8 after 0x001234b8", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words[6] = zone.Words[5] // a repeated word in place of another
			return zone
		}},
		{"zone word 0x8fa200b0 at 0x001234ac is not the hook recipe's word for this image", "soak", true, 20000, func(*ProbeZoneWatch) *ProbeZoneWatch { return probeTestZone(true) }},
		{"zone word 0x00000000 at 0x001234ac is not the hook recipe's word for this image", "diagnostic-03", true, 1000, func(*ProbeZoneWatch) *ProbeZoneWatch {
			zone := probeTestZone(false)
			zone.StopOnTrip = true
			return zone
		}},
		{"zone word 0x70000c29 at 0x00100008 is not the hook recipe's word for this image", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.Guards[0].Word++; return zone }},
		{"zone word 0x00000000 at 0x00537438 is not the hook recipe's word for this image", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words = append(zone.Words, ProbeZoneWord{Address: 0x537438})
			return zone
		}},
		{"the zone watches 14 of the hook recipe's 15 words", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words = slices.Delete(zone.Words, 0, 1)
			return zone
		}},
		{"zone word at 0x00100008: only the hook recipe's counter at 0x00537434 rises, and only on diagnostic-03", "diagnostic-03", true, 1000, func(zone *ProbeZoneWatch) *ProbeZoneWatch { zone.Guards[0].Rises = true; return zone }},
		{"zone word at 0x00537434: only the hook recipe's counter at 0x00537434 rises, and only on diagnostic-03", "diagnostic-03", true, 1000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words[len(zone.Words)-1].Rises = false
			return zone
		}},
		{"zone word at 0x00537434: only the hook recipe's counter at 0x00537434 rises, and only on diagnostic-03", "soak", true, 20000, func(zone *ProbeZoneWatch) *ProbeZoneWatch {
			zone.Words[len(zone.Words)-1].Rises = true
			return zone
		}},
	} {
		hookImage := row.kind == "diagnostic-03"
		// A lifecycle-b or -c segment resumes from a bundle-s0b it depends on.
		target, resumed := 1, strings.HasPrefix(row.kind, "lifecycle-")
		base := spec
		if resumed {
			base.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b", DependsOn: []string{"L-05S0"}}, ProbeSegmentSpec{ID: "L-05B", Profile: spec.Segments[1].Profile, DependsOn: []string{"L-05S0b"}})
			target = 4
		}
		zoned := withProfile(base, target, row.kind, func(profile *ProbeLifecycleProfile) {
			zone := probeTestZone(hookImage)
			zone.StopOnTrip = hookImage
			if row.zone != nil {
				zone = row.zone(zone)
			}
			profile.Policy = &ProbeLifecyclePolicy{PollMS: row.pollMS, Zone: zone}
			if row.kind == "story" {
				profile.Scenario = &ProbeScenarioSpec{Recipe: "first-create"}
			}
			if resumed {
				profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}}
			}
			if row.watch {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "watch"})
			}
			if hookImage {
				profile.Inputs["iso"] = RegistryInput{SHA256: hook}
				profile.Scenario = &ProbeScenarioSpec{Glyphmap: RegistryInput{SHA256: hookGlyphmap}}
			}
		})
		if hookImage {
			zoned.ZoneBattery = &RegistryInput{Path: filepath.Join(zoned.Root, "zone-battery.json"), SHA256: strings.Repeat("4", 64)}
		}
		if err := checkProbeCampaignSpec(zoned); row.reason == "" && err != nil || row.reason != "" && (err == nil || !strings.Contains(err.Error(), row.reason)) {
			t.Fatalf("zone at spec load, %s %q: %v", row.kind, row.reason, err)
		}
	}
	// The counter is the entry the recipe marks, not a zero word: with a
	// zero neighbour added to the recipe after the counter, the hook zone
	// watches that word as fixed, and marking it to rise is refused.
	shippedRecipe := probeHookRecipeData
	t.Cleanup(func() { probeHookRecipeData = shippedRecipe })
	var zeroNeighbour Recipes
	if err := json.Unmarshal(shippedRecipe, &zeroNeighbour); err != nil {
		t.Fatal(err)
	}
	zeroNeighbour.Entries["0x537438"] = Recipe{ExpectedHex: "00000000", Words: []Word{{Hex: "0x00000000", Assembly: "nop"}}, Evidence: "Neighbour: a test zero word after the counter."}
	probeHookRecipeData, _ = json.Marshal(zeroNeighbour)
	for _, rises := range []bool{false, true} {
		zone := probeTestZone(true)
		zone.StopOnTrip = true
		zone.Words = append(zone.Words, ProbeZoneWord{Address: 0x537438, Rises: rises})
		segment := ProbeSegmentSpec{ID: "zone", Kind: "diagnostic-03", Profile: &ProbeLifecycleProfile{Requests: []ProbeLifecycleRequest{{Operation: "watch"}}, Policy: &ProbeLifecyclePolicy{PollMS: 1000, Zone: zone}}}
		if err := checkProbeSegmentWatch(segment); rises != (err != nil) || rises && !strings.Contains(err.Error(), "zone word at 0x00537438: only the hook recipe's counter at 0x00537434 rises") {
			t.Fatalf("a zero neighbour that rises %v: %v", rises, err)
		}
	}
	probeHookRecipeData = shippedRecipe
	story := func(id, recipe, card string, dependsOn ...string) ProbeSegmentSpec {
		profile := untaggedProfile
		profile.Root = filepath.Join(root, id)
		profile.Inputs = map[string]RegistryInput{"iso": {SHA256: release}}
		if card != "" {
			profile.Inputs["card"] = RegistryInput{SHA256: card}
		}
		profile.Scenario = &ProbeScenarioSpec{Recipe: recipe}
		profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "watch"})
		profile.Policy = &ProbeLifecyclePolicy{PollMS: 20000, Zone: probeTestZone(false)}
		return ProbeSegmentSpec{ID: id, Kind: "story", Profile: &profile, DependsOn: dependsOn}
	}
	for _, change := range []struct {
		reason string
		spec   func(ProbeSequenceSpec) ProbeSequenceSpec
	}{
		{"requires version 2, a platform, a purpose", func(spec ProbeSequenceSpec) ProbeSequenceSpec { spec.Purpose = "practice"; return spec }},
		{"needs the emulator program hash", func(spec ProbeSequenceSpec) ProbeSequenceSpec { spec.ProgramSHA256 = ""; return spec }},
		{"does not pin the campaign emulator", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Program.SHA256 = release })
		}},
		{"changes the canonical expect of refused-capture", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec = withProfile(spec, 1, "refused-capture", nil)
			spec.Segments[1].Expect = []ProbeStepExpect{{Status: "COMPLETED"}, {Status: "COMPLETED"}, {Status: "COMPLETED"}}
			return spec
		}},
		{"restricts a capture", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "refuse-capture"})
			})
		}},
		{"runs a diagnostic read, which only a diagnostic-03 segment may do", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "observe-diagnostic"})
			})
		}},
		{"runs a diagnostic read, which only a diagnostic-03 segment may do", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "cohort", func(profile *ProbeLifecycleProfile) {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "observe-diagnostic"})
			})
		}},
		{"runs a diagnostic read, which only a diagnostic-03 segment may do", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "refuse-read-image"})
			})
		}},
		{"runs a diagnostic read, which only a diagnostic-03 segment may do", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) {
				profile.Requests = append(slices.Clone(profile.Requests), ProbeLifecycleRequest{Operation: "refuse-read-stale"})
			})
		}},
		{"carries its card from the story it depends on and names none", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06b", "new-game-overwrite", "c", "L-06a"))
			return spec
		}},
		{"is out of the story order", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06c", "alternate-slots", "", "L-06a"))
			return spec
		}},
		{"is out of the story order", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06b", "new-game-overwrite", "c", "rig"))
			return spec
		}},
		{"is out of the story order", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06b", "first-create", "", "L-06a"))
			return spec
		}},
		{"is not a built-in story", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06x", "bonus", "c", "rig"))
			return spec
		}},
		// The verdict reads the journal and frames.csv whole, so their bound
		// is at most its read bound.
		{"bounds its journal above 128 MiB, the verdict's read bound", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) {
				profile.Frames = &ProbeFramePolicy{MaxJournalBytes: probeVerdictReadBytes + 1}
			})
		}},
		{"diagnostic-03 and must not enable frame_sampling", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			// dupe:allow segment kind literal matching the surrounding refusal rows
			spec = withProfile(spec, 1, "diagnostic-03", func(profile *ProbeLifecycleProfile) {
				profile.Inputs["iso"] = RegistryInput{SHA256: hook}
				profile.Scenario = &ProbeScenarioSpec{Glyphmap: RegistryInput{SHA256: hookGlyphmap}}
				profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 60}
			})
			spec.ZoneBattery = &RegistryInput{Path: filepath.Join(spec.Root, "zone-battery.json"), SHA256: strings.Repeat("4", 64)}
			return spec
		}},
		// The recovery rule: only B and C recover, and a nil policy or a zero
		// budget does not admit a recover request.
		{"takes no recovery: the campaign allows only the recoveries of the .05 scenarios", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			recovering := story("L-06a", "first-create", "c", "rig")
			recovering.Profile.Policy.MaxRecoveries = 1
			recovering.Profile.Requests = append(recovering.Profile.Requests, ProbeLifecycleRequest{Operation: "recover"})
			spec.Segments = append(slices.Clone(spec.Segments), recovering)
			return spec
		}},
		{"campaign segment L-06s takes no recovery", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			return withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Policy = &ProbeLifecyclePolicy{MaxRecoveries: 1} })
		}},
		{"campaign segment L-06a takes no recovery", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			recovering := story("L-06a", "first-create", "c", "rig")
			recovering.Profile.Requests = append(recovering.Profile.Requests, ProbeLifecycleRequest{Operation: "recover"})
			spec.Segments = append(slices.Clone(spec.Segments), recovering)
			return spec
		}},
		// No story reruns; a repeat out of order keeps the order refusal.
		{`campaign story L-06a2 repeats recipe "first-create": the campaign runs no story reruns`, func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06a2", "first-create", "c", "rig"))
			return spec
		}},
		{"campaign story L-06d (new-game-overwrite) is out of the story order", func(spec ProbeSequenceSpec) ProbeSequenceSpec {
			spec.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06b", "new-game-overwrite", "", "L-06a"), story("L-06c", "alternate-slots", "", "L-06b"), story("L-06d", "new-game-overwrite", "", "L-06c"))
			return spec
		}},
	} {
		if err := checkProbeCampaignSpec(change.spec(spec)); err == nil || !strings.Contains(err.Error(), change.reason) {
			t.Fatalf("spec refusal %q: %v", change.reason, err)
		}
	}
	carried := spec
	carried.Segments = append(slices.Clone(spec.Segments), story("L-06a", "first-create", "c", "rig"), story("L-06b", "new-game-overwrite", "", "L-06a"), story("L-06c", "alternate-slots", "", "L-06b"))
	if err := checkProbeCampaignSpec(carried); err != nil {
		t.Fatalf("a carried story refused: %v", err)
	}
	// A zone trip journaled by a rehearsal story FAILs .03, though the
	// story serves no criterion and the root credits nothing.
	tripStory := rehearsal
	tripStory.Segments = append(slices.Clone(rehearsal.Segments), story("L-06a", "first-create", "c", "rig"))
	storyTag := ProbeSegmentTag{ID: "L-06a", Kind: "story", Platform: "linux"}
	tripProfile := *tripStory.Segments[2].Profile
	tripProfile.Segment = &storyTag
	tripProfileRaw, _ := json.Marshal(tripProfile)
	tripEntry := ProbeCampaignIndexEntry{Version: 1, Segment: storyTag, Verdict: ProbeSegmentVerdict{Status: "PASS"}, Profile: writePinned("L-06a.profile.json", tripProfileRaw), Report: writePinned("L-06a.stdout.json", reportRaw), Journal: writePinned("L-06a.events.jsonl", journal(storyTag, 1, "go-zone-tripwire")), Run: smokeRun}
	write(tripStory, rigEntry, smokeEntry, tripEntry)
	report, err = verdictProbeCriteria([]string{root})
	tripped = ProbeCriterionOutcome{}
	for _, criterion := range report.Criteria {
		if criterion.ID == "probe_orchestration_evidence.03" {
			tripped = criterion
		}
	}
	if err != nil || tripped.Status != "FAIL" || !strings.Contains(tripped.Reason, "zone tripwire: segment L-06a journaled zone trip event 1") || !report.Segments[2].NonCredit || !strings.HasPrefix(report.Inputs[0].Credit, "none: ") {
		t.Fatalf("a rehearsal story's zone trip: %+v %+v %v", tripped, report.Inputs, err)
	}
	// The recovery rule admits B and C with their planned recover and
	// budget, and a profile with no policy.
	for _, kind := range []string{"lifecycle-b", "lifecycle-c"} {
		recovering := spec
		recovering.Segments = append(slices.Clone(spec.Segments), ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b", DependsOn: []string{"L-05S0"}}, ProbeSegmentSpec{ID: "L-05R", Profile: spec.Segments[1].Profile, DependsOn: []string{"L-05S0b"}})
		recovering = withProfile(recovering, 4, kind, func(profile *ProbeLifecycleProfile) {
			profile.Policy = &ProbeLifecyclePolicy{PollMS: 1000, MaxRecoveries: 1, Zone: probeTestZone(false)}
			profile.Requests = []ProbeLifecycleRequest{{Operation: "resume"}, {Operation: "watch"}, {Operation: "stop"}, {Operation: "recover"}}
		})
		if err := checkProbeCampaignSpec(recovering); err != nil {
			t.Fatalf("%s with its recovery refused: %v", kind, err)
		}
	}
	if err := checkProbeCampaignSpec(withProfile(spec, 1, "smoke", func(profile *ProbeLifecycleProfile) { profile.Policy = nil })); err != nil {
		t.Fatalf("a profile without a policy refused: %v", err)
	}

	// The story carry binding: the second story must start from the first
	// story's pinned carry, which equals that story's stopped card.
	first, second := carried.Segments[3], carried.Segments[4]
	stopped := ProbeLifecycleReport{Steps: []ProbeLifecycleStep{{Request: ProbeLifecycleRequest{Operation: "stop"}, CardAfter: "d"}}}
	entries := map[string]ProbeCampaignIndexEntry{first.ID: {Carry: &RegistryInput{SHA256: "d", Size: 8}}}
	loaded := map[string]ProbeSegmentRun{first.ID: {Report: &stopped}}
	judged := map[string]ProbeSegmentOutcome{first.ID: {Status: "PASS"}}
	secondTag := ProbeSegmentTag{ID: second.ID, Kind: "story", Platform: "linux"}
	for _, row := range []struct {
		card   RegistryInput
		carry  string
		reason string
	}{
		{RegistryInput{SHA256: "d", Size: 8}, "d", ""},
		{RegistryInput{SHA256: "e", Size: 8}, "d", "the story card is not the carry of the story before it"},
		{RegistryInput{SHA256: "e", Size: 8}, "e", "the story card is not the carry of the story before it"},
	} {
		entries[first.ID] = ProbeCampaignIndexEntry{Carry: &RegistryInput{SHA256: row.carry, Size: 8}}
		runtime := *second.Profile
		runtime.Inputs = maps.Clone(runtime.Inputs)
		runtime.Inputs["card"], runtime.Segment = row.card, &secondTag
		reasons := bindProbeSegmentRun(carried, second, secondTag, ProbeSegmentRun{Profile: &runtime}, entries, loaded, judged)
		if row.reason == "" && len(reasons) != 0 || row.reason != "" && !slices.Contains(reasons, row.reason) {
			t.Fatalf("story carry %+v: %v", row, reasons)
		}
	}
	if reasons := bindProbeSegmentRun(carried, second, secondTag, ProbeSegmentRun{Blocked: first.ID}, entries, loaded, judged); !slices.Contains(reasons, "skipped for a dependency that passed or is not its own") {
		t.Fatalf("a skip past a passing dependency admitted: %v", reasons)
	}

	// The Windows smoke must pin the very preflight file its rig pinned.
	rigSpec := ProbeSegmentSpec{ID: "W-0", Kind: "rig"}
	w1Spec := ProbeSegmentSpec{ID: "W-1", Kind: "smoke", DependsOn: []string{rigSpec.ID}}
	w1Tag := ProbeSegmentTag{ID: w1Spec.ID, Kind: w1Spec.Kind, Platform: "windows"}
	rigPin := RegistryInput{Path: `C:\campaign\W-0\W-0.preflight.json`, Size: 64, SHA256: strings.Repeat("a", 64)}
	rigPassed := map[string]ProbeSegmentOutcome{rigSpec.ID: {Status: "PASS"}}
	for _, row := range []struct {
		name       string
		rig, smoke *RegistryInput
		mismatch   bool
	}{
		{"the rig's own pin", &rigPin, &rigPin, false},
		{"another preflight file", &rigPin, &RegistryInput{Path: rigPin.Path, Size: 64, SHA256: strings.Repeat("c", 64)}, true},
		{"a rig that pinned no preflight", nil, &rigPin, true},
	} {
		entries := map[string]ProbeCampaignIndexEntry{
			rigSpec.ID: {Segment: ProbeSegmentTag{ID: rigSpec.ID, Kind: "rig", Platform: "windows"}, Preflight: row.rig},
			w1Spec.ID:  {Segment: w1Tag, Preflight: row.smoke},
		}
		reasons := bindProbeSegmentRun(spec, w1Spec, w1Tag, ProbeSegmentRun{}, entries, nil, rigPassed)
		if slices.Contains(reasons, "the smoke's preflight is not the pinned preflight of its rig") != row.mismatch {
			t.Fatalf("smoke preflight pin, %s: %v", row.name, reasons)
		}
	}

	// Required evidence: counts, recipes, cohorts and the soak's run cap.
	credit := func(kind string, change func(*ProbeLifecycleProfile, *ProbeLifecycleReport)) probeCreditedSegment {
		profile, report := ProbeLifecycleProfile{}, ProbeLifecycleReport{}
		if change != nil {
			change(&profile, &report)
		}
		return probeCreditedSegment{kind, ProbeSegmentRun{Profile: &profile, Report: &report}}
	}
	recipe := func(name string) probeCreditedSegment {
		return credit("story", func(profile *ProbeLifecycleProfile, _ *ProbeLifecycleReport) {
			profile.Scenario = &ProbeScenarioSpec{Recipe: name}
		})
	}
	soak := func(seconds int64, frames uint64) probeCreditedSegment {
		return credit("soak", func(_ *ProbeLifecycleProfile, report *ProbeLifecycleReport) {
			report.Timing, report.Frames = &ProbeLifecycleTiming{ElapsedNS: seconds * int64(time.Second)}, &ProbeFrameSummary{SelectedCommits: frames}
		})
	}
	stories := []ProbeCriterionRequirement{{Kind: "story", Recipes: []string{"first-create", "new-game-overwrite"}}}
	soakCap := []ProbeCriterionRequirement{{Kind: "soak", Count: 1, MinSeconds: 108000, MinFrames: 60000}}
	for _, row := range []struct {
		required []ProbeCriterionRequirement
		passed   []probeCreditedSegment
		missing  string
	}{
		{[]ProbeCriterionRequirement{{Kind: "smoke", Count: 1}}, []probeCreditedSegment{credit("smoke", nil)}, ""},
		{[]ProbeCriterionRequirement{{Kind: "smoke", Count: 1}}, []probeCreditedSegment{credit("cohort", nil)}, "needs 1 passing smoke segments, has 0"},
		{stories, []probeCreditedSegment{recipe("first-create"), recipe("new-game-overwrite")}, ""},
		{stories, []probeCreditedSegment{recipe("first-create"), recipe("first-create")}, "needs a passing story segment for new-game-overwrite"},
		{soakCap, []probeCreditedSegment{soak(108000, 1)}, ""},
		{soakCap, []probeCreditedSegment{soak(1, 60000)}, ""},
		{soakCap, []probeCreditedSegment{soak(107999, 59999)}, "needs 1 passing soak segments, has 0"},
		// The kit's rehearsal floor never reaches the verdict: a 1 h soak earns no credit.
		{soakCap, []probeCreditedSegment{soak(probeRehearsalSoakSeconds, 0)}, "needs 1 passing soak segments, has 0"},
		// The frame bound counts the checkpoint frames too.
		{soakCap, []probeCreditedSegment{credit("soak", func(_ *ProbeLifecycleProfile, report *ProbeLifecycleReport) {
			report.Timing, report.Frames = &ProbeLifecycleTiming{ElapsedNS: int64(time.Second)}, &ProbeFrameSummary{SelectedCommits: 59990, CheckpointCommits: 10}
		})}, ""},
	} {
		if missing := missingProbeEvidence(row.required, row.passed); missing != row.missing {
			t.Fatalf("required %+v: %q, want %q", row.required, missing, row.missing)
		}
	}
	// Gate 4 rule 5 (checkProbeSoakPace, whose bounds are the probeSoak
	// constants): the full soak profile only, then the frame count, times
	// that advance, the mean gap and the late drift. Each bound has a row on
	// it (PASS, no reason) and a row just beyond it (FAIL). pace gives frame
	// times with one gap up to the last tenth of the gaps and lateGap in it,
	// the tenth rounded down as in the check. The rows on a bound use gaps
	// that are exact in binary, so their sums and means are exact too.
	pace := func(frames int, gap, lateGap float64) []float64 {
		times := make([]float64, frames)
		for index := 1; index < frames; index++ {
			seconds := gap
			if index >= frames-frames/10 {
				seconds = lateGap
			}
			times[index] = times[index-1] + seconds
		}
		return times
	}
	for _, row := range []struct {
		capFrames      uint64
		times          []float64
		status, reason string
	}{
		// Another frame cap, smaller, larger or none: not judged.
		{6000, pace(5000, 2, 2), "UNKNOWN", "gate 4 rule 5: judged only on the 60000-frame soak profile, this one keeps at most 6000 frames (expected for a rehearsal or other short profile)"},
		{60001, pace(50000, 2, 2), "UNKNOWN", "this one keeps at most 60001 frames"},
		{0, pace(50000, 2, 2), "UNKNOWN", "this one keeps at most 0 frames"},
		// The frame count.
		{60000, nil, "FAIL", "gate 4 rule 5: 0 frames after the COM handoff, outside 43000 to 60000"},
		{60000, pace(42999, 2, 2), "FAIL", "42999 frames after the COM handoff, outside 43000 to 60000"},
		{60000, pace(43000, 2, 2), "PASS", ""},
		{60000, pace(50000, 2, 2), "PASS", ""},
		{60000, pace(60000, 2, 2), "PASS", ""},
		{60000, pace(60001, 2, 2), "FAIL", "60001 frames after the COM handoff, outside 43000 to 60000"},
		// Times that never advance would keep every other bound.
		{60000, pace(50000, 0, 0), "FAIL", "gate 4 rule 5: the frames.csv time column does not advance over the 50000 frames after the COM handoff"},
		// The mean gap.
		{60000, pace(50000, 2.5, 2.5), "PASS", ""},
		{60000, pace(50000, 2.51, 2.51), "FAIL", "gate 4 rule 5: mean gap 2.51 s is above 2.5 s"},
		// The late drift: on the bound, one step of 1/65536 s beyond it, well
		// beyond it, and a late tenth faster than the early one.
		{60000, pace(50000, 1.25, 1.375), "PASS", ""},
		{60000, pace(50000, 1.25, 1.375+1.0/65536), "FAIL", "gate 4 rule 5: late mean gap 1.38 s is more than 10 percent above the early 1.25 s"},
		{60000, pace(50000, 2, 2.3), "FAIL", "late mean gap 2.30 s is more than 10 percent above the early 2.00 s"},
		{60000, pace(50000, 2, 1.5), "PASS", ""},
		// A count that ten does not divide: the tenth is 4,300 gaps. Were it
		// rounded up, one early gap would join the late mean and hide the
		// drift of the second row.
		{60000, pace(43007, 1.25, 1.375), "PASS", ""},
		{60000, pace(43007, 1.25, 1.375+1.0/65536), "FAIL", "late mean gap 1.38 s is more than 10 percent above the early 1.25 s"},
		// The mean gap and the late drift both broken: one reason each.
		{60000, pace(50000, 2.6, 3), "FAIL", "gate 4 rule 5: mean gap 2.64 s is above 2.5 s; gate 4 rule 5: late mean gap 3.00 s is more than 10 percent above the early 2.60 s"},
	} {
		verdict := ProbeSegmentVerdict{Status: "PASS"}
		checkProbeSoakPace(row.capFrames, row.times, &verdict)
		reasons := strings.Join(verdict.Reasons, "; ")
		if verdict.Status != row.status || !strings.Contains(reasons, row.reason) || (row.status == "PASS" && reasons != "") {
			t.Fatalf("soak pace, cap %d, %d frames: %+v, want %s %q", row.capFrames, len(row.times), verdict, row.status, row.reason)
		}
	}

	// localPath moves only the recorded root and paths below it.
	for _, row := range []struct{ recorded, path, local string }{
		{`C:\campaign`, `C:\campaign\L-06s\events.jsonl`, filepath.Join("/copy", "L-06s", "events.jsonl")},
		{`C:\campaign`, `C:\campaign`, "/copy"},
		{`C:\campaign`, `C:\campaign-other\events.jsonl`, `C:\campaign-other\events.jsonl`},
		{"/r", "/r/L-06s/card.ps2", filepath.Join("/copy", "L-06s", "card.ps2")},
		{"/r", "/r2/card.ps2", "/r2/card.ps2"},
	} {
		if local := (ProbeSegmentRun{recordedRoot: row.recorded, localRoot: "/copy"}).localPath(row.path); local != row.local {
			t.Fatalf("localPath(%q) under %q: %q, want %q", row.path, row.recorded, local, row.local)
		}
	}

	// A Flatpak story: the report's exits hold only the reaped launcher, never
	// the native emulator, so the stop's cleanup receipt is the exit proof.
	// The last attempt of the stop's epoch decides; past it the check goes on
	// to the story evidence, which this row does not provide.
	storyRoot := t.TempDir()
	storyProfile := ProbeLifecycleProfile{Root: storyRoot, Requests: make([]ProbeLifecycleRequest, 2)}
	storyReport := ProbeLifecycleReport{Status: "COMPLETED", Exits: []ProbeExitStatus{{Process: "launcher", PID: 41}}, Steps: []ProbeLifecycleStep{
		{Status: "COMPLETED", Request: ProbeLifecycleRequest{Operation: "finish"}, Evidence: &RegistryInput{Path: filepath.Join(storyRoot, "absent.json")}, Checkpoint: &ProbeEvidenceReport{Status: "PASS"}},
		{Status: "COMPLETED", Request: ProbeLifecycleRequest{Operation: "stop"}, Epoch: 2, CardAfter: "card", Owned: &ProbeProcessRecord{PID: 4242}},
	}}
	for _, row := range []struct {
		name, body, reason string
	}{
		{"", "", "no cleanup receipt for the stop's epoch"},
		{"cleanup-epoch-1-1.json", `{"native_exited":true,"launcher_reaped":true}`, "no cleanup receipt for the stop's epoch"},
		{"cleanup-epoch-2-1.json", `{"native_exited":false,"launcher_reaped":true}`, "owned process exit is unconfirmed after stop"},
		{"cleanup-epoch-2-2.json", `{"native_exited":true,"launcher_reaped":true}`, "final story evidence hash differs"},
		{"cleanup-epoch-2-3.json", `{"native_exited":true,"launcher_reaped":false}`, "owned process exit is unconfirmed after stop"},
	} {
		if row.name != "" {
			if err := os.WriteFile(filepath.Join(storyRoot, row.name), []byte(row.body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, reason := checkProbeStory(storyProfile, "first-create", storyReport, nil, false); reason != row.reason {
			t.Fatalf("story exit after %q: %q, want %q", row.name, reason, row.reason)
		}
	}

	// The .05 map requirement is met by a bundle assembly with no lifecycle
	// profile or report, and windows.01 by a rig and a soak.
	mapped, err := loadProbeCriteria()
	if err != nil {
		t.Fatal(err)
	}
	requiredFor := func(id string) []ProbeCriterionRequirement {
		for _, criterion := range mapped.Criteria {
			if criterion.ID == id {
				return criterion.Required
			}
		}
		t.Fatal("criterion missing from the map: " + id)
		return nil
	}
	five := []probeCreditedSegment{credit("bundle-s0", nil), {kind: "bundle-s0b"}, credit("lifecycle-a", nil), credit("lifecycle-d", nil), credit("lifecycle-b", nil), credit("lifecycle-c", nil)}
	if missing := missingProbeEvidence(requiredFor("probe_orchestration_evidence.05"), five); missing != "" {
		t.Fatalf(".05 with every segment passing: %q", missing)
	}
	if missing := missingProbeEvidence(requiredFor("probe_orchestration_evidence.05"), five[:5]); missing != "needs 1 passing lifecycle-c segments, has 0" {
		t.Fatalf(".05 without C: %q", missing)
	}
	if missing := missingProbeEvidence(requiredFor("probe_orchestration_evidence.windows.01"), []probeCreditedSegment{{kind: "rig"}, soak(108000, 0)}); missing != "" {
		t.Fatalf("windows.01 with a rig and a soak: %q", missing)
	}

	// The display seam: a display that does not start halts the campaign
	// before its segment runs, so that segment is UNKNOWN, not FAIL.
	t.Run("a display start failure halts before the segment runs", func(t *testing.T) {
		if probeHostOS != "linux" {
			t.Skip("the private display is Linux only")
		}
		campaign := privateProbeTestRoot(t)
		probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
		probeCampaignResidue = func(*ProbeLifecycleProfile) ([]string, error) { return []string{}, nil }
		probeStartDisplay = func(ProbeSegmentDisplay) (ProbeX11Spec, func() error, error) {
			return ProbeX11Spec{}, nil, errors.New("no server")
		}
		t.Cleanup(func() {
			probeCampaignFreeDisk, probeCampaignResidue, probeStartDisplay = probeAvailableStorage, observeProbeCampaignResidue, startProbeDisplay
		})
		profile := untaggedProfile
		profile.Root, profile.PadBackend = filepath.Join(campaign, "L-05S0"), "private-x11"
		profile.Requests = slices.Clone(profile.Requests)
		profile.ProgramArgs = []string{}
		if err := os.Mkdir(profile.Root, 0700); err != nil {
			t.Fatal(err)
		}
		bundle := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: campaign, Platform: "linux", Purpose: "rehearsal", ProgramSHA256: program, CriteriaSHA256: criteriaSHA, ReleaseImageSHA256: release, Segments: []ProbeSegmentSpec{
			{ID: "rig", Kind: "rig"},
			{ID: "L-05S0", Kind: "bundle-s0", Profile: &profile, DependsOn: []string{"rig"}, Display: &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 14400}},
		}}
		raw, _ := json.Marshal(bundle)
		report, err := runProbeSequence(raw, "")
		if err != nil || report.Status != "HALTED" || len(report.Segments) != 2 || report.Segments[1].Status != "UNKNOWN" || !strings.Contains(strings.Join(report.Segments[1].Reasons, ";"), "display start: no server") {
			t.Fatalf("display start failure: %+v %v", report, err)
		}
	})

	// -stop-after ends a rehearsal cleanly once the named segment's line is
	// written: refused before any effect for a final, v1, unknown or last
	// segment; a halt on the named segment still wins; otherwise STOPPED,
	// with later roots empty and the verdict naming the stop, crediting nothing.
	t.Run("-stop-after ends a rehearsal cleanly after the named segment", func(t *testing.T) {
		residue := []string{}
		probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
		probeCampaignResidue = func(*ProbeLifecycleProfile) ([]string, error) { return residue, nil }
		t.Cleanup(func() {
			probeCampaignFreeDisk, probeCampaignResidue = probeAvailableStorage, observeProbeCampaignResidue
		})
		// stopSpec builds [rig, L-06s, L-05S0] on a fresh root; both later
		// segments use the private display, so launch planning is deferred.
		stopSpec := func(t *testing.T) ProbeSequenceSpec {
			campaign := privateProbeTestRoot(t)
			display := &ProbeSegmentDisplay{Display: ":42", LeaseSeconds: 14400}
			spec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: campaign, Platform: "linux", Purpose: "rehearsal", ProgramSHA256: program, CriteriaSHA256: criteriaSHA, ReleaseImageSHA256: release, Segments: []ProbeSegmentSpec{{ID: "rig", Kind: "rig"}}}
			for _, later := range []ProbeSegmentSpec{{ID: "L-06s", Kind: "smoke"}, {ID: "L-05S0", Kind: "bundle-s0"}} {
				profile := untaggedProfile
				profile.Root, profile.Session, profile.PadBackend = filepath.Join(campaign, later.ID), later.ID, "private-x11"
				profile.Requests, profile.ProgramArgs = slices.Clone(profile.Requests), []string{}
				if err := os.Mkdir(profile.Root, 0700); err != nil {
					t.Fatal(err)
				}
				later.Profile, later.DependsOn, later.Display = &profile, []string{"rig"}, display
				spec.Segments = append(spec.Segments, later)
			}
			return spec
		}
		refused := func(t *testing.T, spec ProbeSequenceSpec, stopAfter, refusal string) {
			raw, _ := json.Marshal(spec)
			if _, err := runProbeSequence(raw, stopAfter); err == nil || err.Error() != refusal {
				t.Fatalf("-stop-after %s: %v, want %q", stopAfter, err, refusal)
			}
			if _, err := os.Lstat(filepath.Join(spec.Root, "sequence.pending.json")); !os.IsNotExist(err) {
				t.Fatal("a refused -stop-after published the pending spec")
			}
		}
		final := stopSpec(t)
		final.Purpose = "final"
		refused(t, final, "rig", "-stop-after is for a rehearsal campaign; a final campaign runs every segment")
		refused(t, stopSpec(t), "L-99", `-stop-after names segment "L-99", which the campaign spec lacks`)
		refused(t, stopSpec(t), "L-05S0", "-stop-after names L-05S0, the last segment; run the campaign without it")
		version1 := stopSpec(t)
		version1.Version, version1.SourceFormat, version1.Seed = 1, "go-probe-sequence-v1", 0
		version1.Profiles = []ProbeLifecycleProfile{*version1.Segments[1].Profile, *version1.Segments[1].Profile, *version1.Segments[1].Profile}
		version1.Segments = nil
		refused(t, version1, "rig", "-stop-after takes a version 2 campaign spec")

		// indexLines reads the written index back as entries.
		indexLines := func(t *testing.T, root string) []ProbeCampaignIndexEntry {
			raw, err := os.ReadFile(filepath.Join(root, "campaign-index.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			entries := []ProbeCampaignIndexEntry{}
			for line := range bytes.SplitSeq(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'}) {
				var entry ProbeCampaignIndexEntry
				if err := json.Unmarshal(line, &entry); err != nil {
					t.Fatal(err)
				}
				entries = append(entries, entry)
			}
			return entries
		}
		// A halt on the named segment is the stronger fact: HALTED, and the
		// line still records the stop.
		residue = []string{"PCSX2 process pid 1"}
		halted := stopSpec(t)
		raw, _ := json.Marshal(halted)
		report, err := runProbeSequence(raw, "rig")
		if lines := indexLines(t, halted.Root); err != nil || report.Status != "HALTED" || len(lines) != 1 || !lines[0].Run.StopAfter {
			t.Fatalf("halt on the named segment: %+v %v", report, err)
		}
		residue = []string{}
		// copyRoot copies a written root so the verdict reads it where it now is.
		copyRoot := func(t *testing.T, root string) string {
			moved := filepath.Join(t.TempDir(), "copied-root")
			if err := os.CopyFS(moved, os.DirFS(root)); err != nil || os.Chmod(moved, 0700) != nil {
				t.Fatal(err)
			}
			return moved
		}

		// A stop segment that halted before it ran: the halt, not the stop,
		// is why the later segment did not run, as the report says HALTED.
		// The rig observes the disk once and passes; every later look is below the floor.
		looks := 0
		probeCampaignFreeDisk = func(*os.File) (uint64, error) {
			looks++
			if looks == 1 {
				return 50 << 30, nil
			}
			return 1 << 30, nil
		}
		haltedStop := stopSpec(t)
		raw, _ = json.Marshal(haltedStop)
		report, err = runProbeSequence(raw, "L-06s")
		probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
		if lines := indexLines(t, haltedStop.Root); err != nil || report.Status != "HALTED" || len(lines) != 2 || !lines[1].Run.StopAfter || !lines[1].Run.HaltBeforeRun {
			t.Fatalf("halt before the stop segment ran: %+v %v", report, err)
		}
		haltedVerdict, err := verdictProbeCriteria([]string{copyRoot(t, haltedStop.Root)})
		if err != nil || len(haltedVerdict.Segments) != 3 || !slices.Equal(haltedVerdict.Segments[2].Reasons, []string{"segment did not run"}) {
			t.Fatalf("halted stop verdict: %+v %v", haltedVerdict, err)
		}

		stopped := stopSpec(t)
		raw, _ = json.Marshal(stopped)
		report, err = runProbeSequence(raw, "rig")
		if err != nil || report.Status != "STOPPED" || report.Reason != "stopped after rig as -stop-after asked; not run: L-06s, L-05S0" || len(report.Segments) != 1 || report.Segments[0].Status != "PASS" {
			t.Fatalf("stopped campaign: %+v %v", report, err)
		}
		if lines := indexLines(t, stopped.Root); len(lines) != 1 || !lines[0].Run.StopAfter {
			t.Fatalf("stopped index: %+v", lines)
		}
		for _, later := range stopped.Segments[1:] {
			if entries, _ := os.ReadDir(later.Profile.Root); len(entries) != 0 {
				t.Fatal("a segment ran after the stop:", later.ID)
			}
		}
		// The verdict over a copy: rig keeps its status, the rest did not run
		// because of the stop, and a rehearsal credits nothing.
		verdict, err := verdictProbeCriteria([]string{copyRoot(t, stopped.Root)})
		if err != nil || verdict.Status != "UNKNOWN" || len(verdict.Segments) != 3 || verdict.Segments[0].Status != "PASS" {
			t.Fatalf("stopped verdict: %+v %v", verdict, err)
		}
		for _, outcome := range verdict.Segments[1:] {
			if outcome.Status != "UNKNOWN" || !slices.Equal(outcome.Reasons, []string{"segment did not run: the run stopped after rig (-stop-after)"}) {
				t.Fatalf("not-run outcome %+v", outcome)
			}
		}
		for _, outcome := range verdict.Segments {
			if !outcome.NonCredit {
				t.Fatalf("a stopped rehearsal gave credit: %+v", outcome)
			}
		}
		for _, criterion := range verdict.Criteria {
			if criterion.Status != "UNKNOWN" {
				t.Fatalf("a stopped rehearsal credited %+v", criterion)
			}
		}
	})

	// The C fault trigger (plan H8) through the probeCampaignFault seam: it
	// waits for a parsed watch-progress receipt of this watch, session and
	// segment, ignores one that does not match, then faults the newest
	// startup epoch once and pins the report; a lifecycle that ends first
	// gets no fault.
	t.Run("the C fault waits for a verified watch-progress receipt", func(t *testing.T) {
		campaign := privateProbeTestRoot(t)
		directory, err := openProbeDirectory(campaign, true)
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		rootInfo, _ := os.Lstat(campaign)
		tag := ProbeSegmentTag{ID: "L-05C", Kind: "lifecycle-c", Platform: "linux"}
		profile := ProbeLifecycleProfile{Root: filepath.Join(campaign, "L-05C"), Session: "native05-c", Segment: &tag}
		for index, operation := range []string{"resume", "watch", "stop", "recover", "stop"} {
			profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("2400%d-%s", index+1, operation)})
		}
		receipts := filepath.Join(profile.Root, "receipts")
		if err := os.MkdirAll(receipts, 0700); err != nil {
			t.Fatal(err)
		}
		for _, epoch := range []int{1, 2} {
			if err := os.WriteFile(filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.json", epoch)), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		requests := make(chan ProbeFaultRequest, 2)
		probeCampaignFault = func(raw []byte) (ProbeFaultReport, error) {
			var request ProbeFaultRequest
			_ = json.Unmarshal(raw, &request)
			requests <- request
			return ProbeFaultReport{Session: profile.Session, Epoch: request.Epoch, Signal: "SIGKILL"}, nil
		}
		t.Cleanup(func() { probeCampaignFault = faultProbeNative })
		watchRaw, _ := json.Marshal(profile.Requests[1])
		receipt := ProbeLifecycleEffect{Version: 1, Session: "another-session", Segment: &tag, Nonce: profile.Requests[1].Nonce, RequestSHA256: fmt.Sprintf("%x", sha256.Sum256(watchRaw)), Action: "watch-progress", Phase: "pending"}
		progress := filepath.Join(receipts, profile.Requests[1].Nonce+"-00-watch-progress.pending.json")
		write := func() {
			raw, _ := json.Marshal(receipt)
			if err := os.WriteFile(progress, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		write()
		pin := RegistryInput{Path: filepath.Join(campaign, "L-05C.profile.json"), SHA256: "p"}
		segment := ProbeSegmentSpec{ID: tag.ID, Kind: tag.Kind}
		faultSpec := ProbeSequenceSpec{Root: campaign}
		var entry ProbeCampaignIndexEntry
		ended := make(chan struct{})
		done := make(chan struct{})
		go func() {
			faultProbeCampaignWatch(faultSpec, segment, profile, pin, directory, rootInfo, ended, &entry)
			close(done)
		}()
		select {
		case request := <-requests:
			t.Fatalf("faulted on another session's receipt: %+v", request)
		case <-time.After(300 * time.Millisecond):
		}
		receipt.Session = profile.Session
		write()
		select {
		case request := <-requests:
			if request.Epoch != 2 || request.Profile != pin {
				t.Fatalf("fault request %+v", request)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no fault after the matching receipt")
		}
		<-done
		if entry.Fault == nil || entry.Run.Fault == nil || entry.Run.Fault.Epoch != 2 || entry.Run.FaultError != "" {
			t.Fatalf("fault not pinned: %+v %+v", entry.Fault, entry.Run)
		}
		// A lifecycle that ends before any receipt records why no fault ran.
		if err := os.Remove(progress); err != nil {
			t.Fatal(err)
		}
		entry = ProbeCampaignIndexEntry{}
		close(ended)
		faultProbeCampaignWatch(faultSpec, segment, profile, pin, directory, rootInfo, ended, &entry)
		if entry.Fault != nil || entry.Run.FaultError != "the lifecycle ended before its first watch-progress receipt" || len(requests) != 0 {
			t.Fatalf("fault after the lifecycle ended: %+v", entry.Run)
		}
	})

	// The S0b assembly over a multi-checkpoint restore: it takes the facts
	// of the checkpoint 1 save, never a neighbour's, and a later checkpoint 1
	// event that lacks the actor is refused rather than inheriting the
	// earlier event's (review H1).
	t.Run("the S0b assembly takes only checkpoint 1 save facts", func(t *testing.T) {
		for _, row := range []struct {
			name, refusal string
			events        []string
		}{
			{"three checkpoints", "", []string{
				`{"event":"save-complete","checkpoint":0,"state":{"story":0},"actor":9}`,
				`{"event":"save-complete","checkpoint":1,"state":{"story":1},"actor":2,"slot":1}`,
				`{"event":"save-complete","checkpoint":2,"state":{"story":2},"actor":3}`,
			}},
			{"a later checkpoint 1 without its actor", "checkpoint 1 has no save-complete facts", []string{
				`{"event":"save-complete","checkpoint":1,"state":{"story":1},"actor":2}`,
				`{"event":"save-complete","checkpoint":1,"state":{"story":1}}`,
			}},
		} {
			campaign := privateProbeTestRoot(t)
			directory, err := openProbeDirectory(campaign, true)
			if err != nil {
				t.Fatal(err)
			}
			rootInfo, _ := os.Lstat(campaign)
			seed := uint64(7)
			profile := ProbeLifecycleProfile{Root: filepath.Join(campaign, "L-05S0"), Seed: &seed, Inputs: map[string]RegistryInput{"iso": {SHA256: release}}}
			memcards := filepath.Join(profile.Root, "profile", "PCSX2", "memcards")
			card := []byte("stopped card")
			if os.MkdirAll(memcards, 0700) != nil || os.WriteFile(filepath.Join(memcards, "probe-slot1.ps2"), card, 0600) != nil {
				t.Fatal("card fixture")
			}
			evidence := ProbeEvidenceBundle{}
			for index, event := range row.events {
				evidence.Events = append(evidence.Events, ProbeEvidenceEvent{Offset: int64(index), Data: json.RawMessage(event)})
			}
			evidenceRaw, _ := json.Marshal(evidence)
			evidencePath := filepath.Join(profile.Root, "11-restore-evidence.json")
			if os.WriteFile(evidencePath, evidenceRaw, 0600) != nil {
				t.Fatal("evidence fixture")
			}
			report := ProbeLifecycleReport{Steps: []ProbeLifecycleStep{
				{Request: ProbeLifecycleRequest{Operation: "restore"}, Evidence: &RegistryInput{Path: evidencePath, Size: int64(len(evidenceRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(evidenceRaw))}, Checkpoint: &ProbeEvidenceReport{}},
				{Request: ProbeLifecycleRequest{Operation: "stop"}, CardAfter: fmt.Sprintf("%x", sha256.Sum256(card))},
			}}
			segment := ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b"}
			_, _, err = assembleProbeBundle(ProbeSequenceSpec{Root: campaign}, segment, directory, rootInfo, ProbeSegmentRun{Profile: &profile, Report: &report}, []byte(`{"run":1}`), &ProbeCampaignIndexEntry{})
			directory.Close()
			if row.refusal != "" {
				if err == nil || err.Error() != row.refusal {
					t.Fatalf("%s: %v", row.name, err)
				}
				continue
			}
			// The synthetic evidence does not qualify, but the receipt is
			// written before the qualifier runs.
			var receipt ProbeResumeFacts
			raw, readErr := os.ReadFile(filepath.Join(campaign, segment.ID, "resume-receipt.json"))
			if readErr != nil || json.Unmarshal(raw, &receipt) != nil || receipt.Actor == nil || *receipt.Actor != 2 || receipt.Slot == nil || *receipt.Slot != 1 || receipt.Expected == nil || receipt.Expected.Story == nil || *receipt.Expected.Story != 1 {
				t.Fatalf("%s: receipt %s %v (assembly %v)", row.name, raw, readErr, err)
			}
		}
	})
}

// TestProbeSocketPathLimit pins the Linux root socket bound at its last byte
// (sun_path less its NUL) and no bound on other hosts, which bind no root
// socket; on Linux a direct lifecycle run refuses a long root at its pad effect.
func TestProbeSocketPathLimit(t *testing.T) {
	for _, row := range []struct {
		goos   string
		length int
		fits   bool
	}{
		{"linux", 107, true},
		{"linux", 108, false},
		{"darwin", 4096, true},
		{"windows", 4096, true},
	} {
		// The root is sized so peer.sock, the longer root socket, has the row's length.
		peer := probeRootSockets[1]
		root := "/" + strings.Repeat("r", row.length-len(peer)-2)
		err := checkProbeSocketPaths(row.goos, root)
		path := filepath.Join(root, peer)
		want := fmt.Sprintf("run root socket %s is %d bytes, over the 107-byte Linux Unix socket path limit: use a shorter root", path, row.length)
		if len(path) != row.length || row.fits != (err == nil) || err != nil && err.Error() != want {
			t.Errorf("%s %d-byte socket path: %v", row.goos, row.length, err)
		}
	}
	if runtime.GOOS != "linux" {
		return
	}
	profile, _ := probeLifecycleTestProfile(t, "long-root")
	profile.Root = filepath.Join(privateProbeTestRoot(t), strings.Repeat("r", 108))
	// dupe:allow the private folder mode every fixture folder uses
	if err := os.Mkdir(profile.Root, 0700); err != nil {
		t.Fatal(err)
	}
	profile.Requests = probeTestRequests(profile.Session, "initial", "stop")
	raw, _ := json.Marshal(profile)
	report, err := runProbeLifecycle(raw, time.Now())
	want := "pad service failed: run root socket " + filepath.Join(profile.Root, probeRootSockets[0])
	if err != nil || len(report.Steps) == 0 || !strings.HasPrefix(report.Steps[0].Reason, want) || slices.Contains(report.Steps[0].Effects, "launch") {
		t.Fatal("a direct lifecycle run took a root too long for its pad socket", report.Steps, err)
	}
	if _, err := os.Lstat(filepath.Join(profile.Root, probeRootSockets[0])); !os.IsNotExist(err) {
		t.Fatal("a refused long root bound its pad socket", err)
	}
}

// TestProbeZoneBatteryLoader verifies the shared zone battery loader and
// scheduler gate used by both runProbeCampaign and loadProbeSegmentRun.
func TestProbeZoneBatteryLoader(t *testing.T) {
	root := t.TempDir()
	release := strings.Repeat("a", 64)
	const revision = "0123abcd"
	valid := ZoneBatteryReport{
		SourceSHA256:    release,
		RecipeSHA256:    fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData)),
		AllowlistSHA256: fmt.Sprintf("%x", sha256.Sum256(probeHookAllowlistData)),
		BatteryRevision: revision,
		Checks:          []ZoneBatteryCheck{{Name: "counter", Status: "PASS"}, {Name: "caller-saved census", Status: "PASS"}, {Name: "stub zone", Status: "UNKNOWN"}, {Name: "counter zone", Status: "UNKNOWN"}},
		Zones:           []ZoneBatteryZone{{Name: "stub", Clean: true, Status: "UNKNOWN"}, {Name: "counter", Clean: true, Status: "UNKNOWN"}},
	}
	pinFile := func(name string, raw []byte) *RegistryInput {
		path := filepath.Join(root, name)
		// dupe:allow private file mode used by every fixture file
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return &RegistryInput{Path: path, Size: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	}
	validRaw, _ := json.Marshal(valid)
	validPin := pinFile("zone-battery.json", validRaw)
	got, err := loadProbeZoneBattery(validPin, release, revision)
	if err != nil || got.BatteryRevision != revision || got.SourceSHA256 != release {
		t.Fatalf("valid zone battery refused: %+v %v", got, err)
	}
	for _, row := range []struct {
		name, refusal string
		input         func() *RegistryInput
		revision      string
	}{
		{"nil input", "spec pins no zone battery report", func() *RegistryInput { return nil }, revision},
		{"missing file", "differs from its hash", func() *RegistryInput {
			return &RegistryInput{Path: filepath.Join(root, "missing.json"), Size: int64(len(validRaw)), SHA256: validPin.SHA256}
		}, revision},
		{"wrong sha256", "differs from its hash", func() *RegistryInput {
			return &RegistryInput{Path: validPin.Path, Size: validPin.Size, SHA256: strings.Repeat("0", 64)}
		}, revision},
		{"wrong revision", `not the campaign's "deadbeef"`, func() *RegistryInput { return validPin }, "deadbeef"},
		{"empty battery revision", `was built from revision ""`, func() *RegistryInput {
			b := valid
			b.BatteryRevision = ""
			raw, _ := json.Marshal(b)
			return pinFile("no-rev.json", raw)
		}, revision},
		{"empty expected revision", `was built from revision ""`, func() *RegistryInput {
			b := valid
			b.BatteryRevision = ""
			raw, _ := json.Marshal(b)
			return pinFile("both-no-rev.json", raw)
		}, ""},
		{"unpinnable report", "marked unpinnable", func() *RegistryInput {
			b := valid
			b.UnpinnableReason = "modified tree"
			raw, _ := json.Marshal(b)
			return pinFile("unpinnable.json", raw)
		}, revision},
		{"unknown field", `unknown field "extra"`, func() *RegistryInput {
			raw := append([]byte(`{"extra":1,`), validRaw[1:]...)
			return pinFile("extra.json", raw)
		}, revision},
	} {
		if _, err := loadProbeZoneBattery(row.input(), release, row.revision); err == nil || !strings.Contains(err.Error(), row.refusal) {
			t.Fatalf("%s: expected refusal containing %q, got %v", row.name, row.refusal, err)
		}
	}
	// Only scheduled diagnostic-03 segments (at or before stopAfter) trigger
	// zone battery loading; non-diagnostic specs are unaffected.
	// dupe:allow segment kind literal shared across the schedule checks below
	const diagnosticKind = "diagnostic-03"
	segments := []ProbeSegmentSpec{
		{ID: "L-00", Kind: "rig"},
		{ID: "L-06s", Kind: "smoke"},
		{ID: "L-03", Kind: diagnosticKind},
	}
	if probeCampaignSchedulesKind(segments[:2], "", diagnosticKind) {
		t.Fatal("non-diagnostic spec reported a scheduled diagnostic-03 segment")
	}
	if probeCampaignSchedulesKind(segments, "L-06s", diagnosticKind) {
		t.Fatal("diagnostic-03 after stopAfter reported as scheduled")
	}
	if !probeCampaignSchedulesKind(segments, "L-03", diagnosticKind) || !probeCampaignSchedulesKind(segments, "", diagnosticKind) {
		t.Fatal("scheduled diagnostic-03 segment not detected")
	}
	// Attaching the loaded battery clears the "no pinned zone battery report"
	// finding in checkProbeSegment.
	var without, with ProbeSegmentVerdict
	judgeProbeZoneBattery(nil, &without)
	judgeProbeZoneBattery(&got, &with)
	if !strings.Contains(strings.Join(without.Reasons, "; "), "no pinned zone battery report") {
		t.Fatalf("expected missing battery reason without attachment, got %v", without.Reasons)
	}
	if strings.Contains(strings.Join(with.Reasons, "; "), "no pinned zone battery report") || with.Status != "" {
		t.Fatalf("attached battery did not satisfy judgeProbeZoneBattery: %+v", with)
	}
}

func setProbeTestRunOperations(run *ProbeSegmentRun, operations []string, owned *ProbeProcessRecord) {
	run.Profile.Requests, run.Report.Steps = nil, nil
	for index, operation := range operations {
		request := probeTestRequest("campaign", index+1, operation)
		run.Profile.Requests = append(run.Profile.Requests, request)
		// dupe:allow lifecycle step status literal in test helper
		run.Report.Steps = append(run.Report.Steps, ProbeLifecycleStep{Request: request, Status: "COMPLETED", Epoch: 1, Owned: owned, CardAfter: "c"})
	}
}
