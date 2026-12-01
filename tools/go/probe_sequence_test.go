package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSequenceWithoutPad(t *testing.T) {
	if probePadUnavailable == "" {
		t.Skip("requires an unavailable live pad provider")
	}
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
