package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"
)

// runProbeSequence only succeeds across three fresh immutable lifecycle profiles.
// Pending sequence roots never replay. Carry is copied only after actual source
// completion, stopped ownership and the controller's stable postflush hash.
func runProbeSequence(raw []byte) (ProbeSequenceReport, error) {
	report := ProbeSequenceReport{Version: 1, SourceFormat: "go-probe-sequence-v1", Status: "INCOMPLETE", Runs: []ProbeSequenceRun{}, Limits: "Controlled/offline sequence evidence only. No native stories, device parity, comparison-family coverage, resource/soak agreement or handover acceptance."}
	if len(raw) == 0 || len(raw) > 4<<20 {
		return report, fmt.Errorf("sequence input exceeds4MiB")
	}
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true}); err != nil {
		return report, err
	}
	var spec ProbeSequenceSpec
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return report, err
	}
	if spec.Version != 1 || spec.SourceFormat != report.SourceFormat || len(spec.Profiles) != 3 || spec.Seed > ^uint64(0)-2 {
		return report, fmt.Errorf("sequence requires exactly three bounded source recipes")
	}
	if probePadUnavailable != "" {
		return report, errors.New(probePadUnavailable)
	}
	root, err := os.Lstat(spec.Root)
	resolved, resolveErr := filepath.EvalSymlinks(spec.Root)
	if err != nil || resolveErr != nil || resolved != spec.Root || !filepath.IsAbs(spec.Root) || !root.IsDir() || runtime.GOOS != "windows" && root.Mode().Perm() != 0700 {
		return report, fmt.Errorf("sequence requires canonical private0700 root")
	}
	_, _, root, err = probeFileAuthority(spec.Root, root, probePrivateDirectory)
	if err != nil {
		return report, fmt.Errorf("sequence root is not owned")
	}
	var recipeData struct {
		SequenceOrder []string `json:"sequence_order"`
	}
	if json.Unmarshal(probeScenarioData, &recipeData) != nil || len(recipeData.SequenceOrder) != 3 {
		return report, fmt.Errorf("invalid built-in sequence order")
	}
	recipes := recipeData.SequenceOrder
	sessions := map[string]bool{}
	roots := map[string]bool{}
	padBackend := ""
	for index, profile := range spec.Profiles {
		effectiveBackend := profile.PadBackend
		switch effectiveBackend {
		case "":
			effectiveBackend = "event-sink"
		case "event-sink", "uinput", "private-x11":
		default:
			return report, fmt.Errorf("unsupported owned pad backend")
		}
		if index > 0 && effectiveBackend != padBackend {
			return report, fmt.Errorf("sequence pad backend differs")
		}
		padBackend = effectiveBackend
		if profile.Scenario == nil || profile.Scenario.Recipe != recipes[index] || profile.SourceFormat != "go-owned-lifecycle-v1" || profile.Version != 1 || profile.Resume != nil || profile.Seed == nil || *profile.Seed != spec.Seed+uint64(index) || profile.Session == "" || sessions[profile.Session] || roots[profile.Root] || len(profile.Inputs) != 4 || len(profile.Requests) < 1 || len(profile.Requests) > 32 || profile.Requests[0].Operation != "initial" || profile.Requests[len(profile.Requests)-1].Operation != "stop" {
			return report, fmt.Errorf("sequence recipe/profile/session/request boundary differs")
		}
		if _, _, _, err := planProbeLaunch(profile); err != nil {
			return report, err
		}
		if !reflect.DeepEqual(profile.Flatpak, spec.Profiles[0].Flatpak) || profile.Program != spec.Profiles[0].Program || profile.Inputs["iso"] != spec.Profiles[0].Inputs["iso"] || profile.Inputs["settings"] != spec.Profiles[0].Inputs["settings"] || profile.Inputs["bios"] != spec.Profiles[0].Inputs["bios"] {
			return report, fmt.Errorf("sequence source/build/input lineage differs")
		}
		if index > 0 && profile.Inputs["card"] != (RegistryInput{}) {
			return report, fmt.Errorf("later sequence card must be an unclaimed carry placeholder")
		}
		info, err := os.Lstat(profile.Root)
		canonical, canonicalErr := filepath.EvalSymlinks(profile.Root)
		if err != nil || canonicalErr != nil || canonical != profile.Root || !strings.HasPrefix(profile.Root, spec.Root+string(os.PathSeparator)) || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			return report, fmt.Errorf("sequence run root is not a fresh private descendant")
		}
		if runtime.GOOS == "windows" {
			if _, _, _, err := probeFileAuthority(profile.Root, info, probePrivateDirectory); err != nil {
				return report, fmt.Errorf("sequence run root is not a fresh private descendant")
			}
		}
		files, err := os.ReadDir(profile.Root)
		if err != nil || len(files) != 0 {
			return report, fmt.Errorf("sequence run root already has evidence or pending effects")
		}
		sessions[profile.Session], roots[profile.Root] = true, true
	}
	directory, err := openProbeDirectory(spec.Root, true)
	if err != nil {
		return report, err
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil || !os.SameFile(root, opened) {
		return report, fmt.Errorf("sequence root changed before acquiring ownership")
	}
	lock, err := openProbeFileAt(directory, "sequence.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return report, err
	}
	defer lock.Close()
	if err := lockProbeFile(lock, true); err != nil {
		return report, fmt.Errorf("sequence already has an owner")
	}
	defer lockProbeFile(lock, false)
	pending := RegistryInput{Path: filepath.Join(spec.Root, "sequence.pending.json"), Size: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	pendingPin, err := writeNewFile(pending.Path, directory, bytes.NewReader(raw), pending.Size, pending.SHA256, 0400)
	if err != nil {
		return report, fmt.Errorf("pending sequence prevents replay: %w", err)
	}
	if err := directory.Sync(); err != nil {
		return report, err
	}
	if _, err := bindProbeSequenceOutput(root, pendingPin, pending); err != nil {
		return report, err
	}
	carry := spec.Profiles[0].Inputs["card"]
	var carryPin os.FileInfo
	for index, declared := range spec.Profiles {
		started := time.Now()
		profile := declared
		profile.Inputs = map[string]RegistryInput{}
		for role, input := range declared.Inputs {
			profile.Inputs[role] = input
		}
		profile.Inputs["card"] = carry
		profileRaw, _ := json.Marshal(profile)
		profilePath := filepath.Join(spec.Root, fmt.Sprintf("run-%d-profile.json", index+1))
		profileOutput := RegistryInput{Path: profilePath, Size: int64(len(profileRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(profileRaw))}
		profilePin, err := writeNewFile(profilePath, directory, bytes.NewReader(profileRaw), profileOutput.Size, profileOutput.SHA256, 0400)
		if err != nil {
			return report, err
		}
		if err := directory.Sync(); err != nil {
			return report, err
		}
		if carryPin != nil {
			if _, err := bindProbeSequenceOutput(root, carryPin, carry); err != nil {
				return report, err
			}
		}
		profileOutput, err = bindProbeSequenceOutput(root, profilePin, profileOutput)
		if err != nil {
			return report, err
		}
		result, runErr := runProbeLifecycle(profileRaw, started)
		row := ProbeSequenceRun{Recipe: recipes[index], Profile: profileOutput, InitialCardSHA256: carry.SHA256, Lifecycle: result}
		report.Runs = append(report.Runs, row)
		if runErr != nil || result.Status != "COMPLETED" || len(result.Steps) != len(profile.Requests) {
			report.Reason = "source lifecycle failed or incomplete"
			return report, nil
		}
		var story *ProbeLifecycleStep
		for position := range result.Steps {
			step := &result.Steps[position]
			if step.Status != "COMPLETED" {
				report.Reason = "sequence has a refused/unknown effect"
				return report, nil
			}
			if step.Request.Operation == "finish" {
				story = step
			}
		}
		stop := result.Steps[len(result.Steps)-1]
		if story == nil || story.Evidence == nil || story.Checkpoint == nil || story.Checkpoint.Status != "PASS" || stop.Request.Operation != "stop" || stop.CardAfter == "" || stop.Owned == nil {
			report.Reason = "sequence lacks actual terminal/checkpoint/stopped-card evidence"
			return report, nil
		}
		if _, err := observeProbeProcess(ProbeMemoryRuntime{}, stop.Owned.PID, stop.Owned, profile.Program.SHA256); !errors.Is(err, os.ErrProcessDone) {
			report.Reason = "owned process exit is unconfirmed after stop"
			return report, nil
		}
		evidenceRaw, err := readInput(story.Evidence.Path, 4<<20)
		if err != nil || int64(len(evidenceRaw)) != story.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(evidenceRaw)) != story.Evidence.SHA256 {
			report.Reason = "final story evidence hash differs"
			return report, nil
		}
		var storyBundle ProbeEvidenceBundle
		if json.Unmarshal(evidenceRaw, &storyBundle) != nil || storyBundle.Story == nil || storyBundle.Story.Phase != "complete" || storyBundle.Story.TerminalEventID < 1 || storyBundle.Story.Recipe != recipes[index] {
			report.Reason = "sequence lacks final source story scope"
			return report, nil
		}
		qualified, err := reportProbeEvidence(evidenceRaw)
		if err != nil || qualified.Status != "PASS" || !reflect.DeepEqual(qualified, *story.Checkpoint) {
			report.Reason = "final source report does not independently qualify"
			return report, nil
		}
		cardPath := filepath.Join(profile.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2")
		info, err := os.Lstat(cardPath)
		if err != nil || !info.Mode().IsRegular() {
			report.Reason = "postflush card unavailable"
			return report, nil
		}
		_, links, _, authorityErr := probeFileAuthority(cardPath, info, probePostflushLinks)
		if authorityErr != nil || links != 1 {
			report.Reason = "postflush card is aliased"
			return report, nil
		}
		card, err := readInput(cardPath, 64<<20)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != stop.CardAfter {
			report.Reason = "actual postflush card hash differs"
			return report, nil
		}
		carryPath := filepath.Join(spec.Root, fmt.Sprintf("carry-%d.ps2", index+1))
		carryPin, err = writeNewFile(carryPath, directory, bytes.NewReader(card), int64(len(card)), stop.CardAfter, 0400)
		if err != nil {
			return report, err
		}
		if err := directory.Sync(); err != nil {
			return report, err
		}
		carry, err = bindProbeSequenceOutput(root, carryPin, RegistryInput{Path: carryPath, Size: int64(len(card)), SHA256: stop.CardAfter})
		if err != nil {
			return report, err
		}
		promoted := carry
		report.Runs[index].Carry = &promoted
		evidence := *story.Evidence
		report.Runs[index].Evidence = &evidence
	}
	report.Status = "PASS"
	return report, nil
}

// bindProbeSequenceOutput admits a pathname only while it still identifies the
// writer's file in the canonical sequence directory. A descriptor can survive a rename.
func bindProbeSequenceOutput(root, written os.FileInfo, output RegistryInput) (RegistryInput, error) {
	directory := filepath.Dir(output.Path)
	resolved, resolveErr := filepath.EvalSymlinks(directory)
	actual, fileErr := os.Lstat(output.Path)
	current, rootErr := os.Lstat(directory)
	if resolveErr != nil || resolved != directory || rootErr != nil || !os.SameFile(root, current) {
		return RegistryInput{}, fmt.Errorf("sequence output no longer names its pinned root")
	}
	if fileErr != nil || !actual.Mode().IsRegular() || !os.SameFile(written, actual) || actual.Mode() != written.Mode() || actual.Size() != output.Size || actual.ModTime() != written.ModTime() {
		return RegistryInput{}, fmt.Errorf("sequence output no longer names its published file")
	}
	return output, nil
}
