package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// runProbeSequence runs either three fresh immutable story profiles (version
// 1) or a campaign of segments (version 2, runProbeCampaign). Pending
// sequence roots never replay. Carry is copied only after actual source
// completion, stopped ownership and the controller's stable postflush hash.
// stopAfter (rehearsal v2 only) ends the run after that segment's index line.
func runProbeSequence(raw []byte, stopAfter string) (ProbeSequenceReport, error) {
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
	campaign := spec.Version == 2
	profiles := spec.Profiles
	if campaign {
		report.Version, report.SourceFormat, report.Segments = 2, "go-probe-sequence-v2", []ProbeSegmentOutcome{}
		report.Limits = "Scheduled campaign segments with the shared segment checks. Criterion credit follows only from -probe-criteria-verdict and the gold-stamp review."
		if err := checkProbeCampaignSpec(spec); err != nil {
			return report, err
		}
		for _, segment := range spec.Segments {
			if segment.Profile != nil {
				profiles = append(profiles, *segment.Profile)
			}
		}
	} else if spec.Version != 1 || spec.SourceFormat != report.SourceFormat || len(spec.Profiles) != 3 || spec.Seed > ^uint64(0)-2 {
		return report, fmt.Errorf("sequence requires exactly three bounded source recipes")
	}
	if err := checkProbeStopAfter(spec, stopAfter); err != nil {
		return report, err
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
	recipes, err := probeStoryOrder()
	if err != nil {
		return report, err
	}
	sessions := map[string]bool{}
	roots := map[string]bool{}
	padBackend := ""
	// A fresh campaign (no index yet) starts every lifecycle segment on an
	// empty root the owner made, so a reused rehearsal root cannot replay
	// its receipts as a continuation.
	_, indexErr := os.Lstat(filepath.Join(spec.Root, "campaign-index.jsonl"))
	fresh := campaign && os.IsNotExist(indexErr)
	for index, profile := range profiles {
		effectiveBackend, err := probePadBackend(profile.PadBackend)
		if err != nil {
			return report, err
		}
		if err := checkProbeSocketPaths(runtime.GOOS, profile.Root); err != nil {
			return report, err
		}
		distinct := profile.Session != "" && !sessions[profile.Session] && !roots[profile.Root]
		if campaign {
			// A campaign mixes pad backends per segment; checkProbeCampaignSpec
			// has already bounded each segment's profile.
			if !distinct {
				return report, fmt.Errorf("campaign segment sessions and run roots must be distinct")
			}
			if files, err := os.ReadDir(profile.Root); fresh && (err != nil || len(files) != 0) {
				return report, fmt.Errorf("campaign run root %s must exist and be empty on a fresh campaign", profile.Root)
			}
		} else {
			// A story sequence keeps one pad backend and runs the built-in
			// recipes in order, each from initial to stop with its own seed.
			if index > 0 && effectiveBackend != padBackend {
				return report, fmt.Errorf("sequence pad backend differs")
			}
			recipe := profile.Scenario != nil && profile.Scenario.Recipe == recipes[index]
			source := profile.SourceFormat == "go-owned-lifecycle-v1" && profile.Version == 1 && profile.Resume == nil && len(profile.Inputs) == 4
			seeded := profile.Seed != nil && *profile.Seed == spec.Seed+uint64(index)
			bounded := len(profile.Requests) >= 1 && len(profile.Requests) <= 32 && profile.Requests[0].Operation == "initial" && profile.Requests[len(profile.Requests)-1].Operation == "stop"
			if !recipe || !source || !seeded || !distinct || !bounded {
				return report, fmt.Errorf("sequence recipe/profile/session/request boundary differs")
			}
		}
		padBackend = effectiveBackend
		// A campaign completes the saved resume and the private display at run
		// time; the lifecycle validates those profiles when it starts them.
		deferred := campaign && (profile.PadBackend == "private-x11" || len(profile.Requests) > 0 && profile.Requests[0].Operation == "resume")
		if !deferred {
			if _, _, _, err := planProbeLaunch(profile); err != nil {
				return report, err
			}
		}
		if !campaign {
			// Every story shares the first one's launch, build and inputs;
			// only the first names a card, the others take the carry.
			first := spec.Profiles[0]
			sameLaunch := reflect.DeepEqual(profile.Flatpak, first.Flatpak) && reflect.DeepEqual(profile.Windows, first.Windows) && profile.Program == first.Program
			sameInputs := profile.Inputs["iso"] == first.Inputs["iso"] && profile.Inputs["settings"] == first.Inputs["settings"] && profile.Inputs["bios"] == first.Inputs["bios"]
			if !sameLaunch || !sameInputs {
				return report, fmt.Errorf("sequence source/build/input lineage differs")
			}
			if index > 0 && profile.Inputs["card"] != (RegistryInput{}) {
				return report, fmt.Errorf("later sequence card must be an unclaimed carry placeholder")
			}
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
	if _, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, "sequence.pending.json"), raw); err != nil {
		return report, fmt.Errorf("pending sequence prevents replay: %w", err)
	}
	if campaign {
		return runProbeCampaign(spec, fmt.Sprintf("%x", sha256.Sum256(raw)), report, directory, root, stopAfter)
	}
	carry := spec.Profiles[0].Inputs["card"]
	var carryPin os.FileInfo
	for index, declared := range spec.Profiles {
		started := time.Now()
		profile := declared
		profile.Inputs = maps.Clone(declared.Inputs)
		profile.Inputs["card"] = carry
		profileRaw, _ := json.Marshal(profile)
		profileOutput, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, fmt.Sprintf("run-%d-profile.json", index+1)), profileRaw)
		if err != nil {
			return report, err
		}
		if carryPin != nil {
			if _, err := bindProbeSequenceOutput(root, carryPin, carry); err != nil {
				return report, err
			}
		}
		result, runErr := runProbeLifecycle(profileRaw, started)
		row := ProbeSequenceRun{Recipe: recipes[index], Profile: profileOutput, InitialCardSHA256: carry.SHA256, Lifecycle: result}
		report.Runs = append(report.Runs, row)
		story, card, reason := checkProbeStory(profile, recipes[index], result, runErr, true)
		if reason != "" {
			report.Reason = reason
			return report, nil
		}
		carry, carryPin, err = publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, fmt.Sprintf("carry-%d.ps2", index+1)), card)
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

// publishProbeSequenceOutput writes one new read-only file into a held
// sequence directory, makes its entry durable and returns its pin and the
// written identity once the path still names that file.
func publishProbeSequenceOutput(directory *os.File, root os.FileInfo, path string, data []byte) (RegistryInput, os.FileInfo, error) {
	output := RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	written, err := writeNewFile(path, directory, bytes.NewReader(data), output.Size, output.SHA256, 0400)
	if err != nil {
		return output, nil, err
	}
	if err := directory.Sync(); err != nil {
		return output, nil, err
	}
	output, err = bindProbeSequenceOutput(root, written, output)
	return output, written, err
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

// probeDisplayLeaseSeconds is the shortest supervisor lease per kind (plan
// N7): the S0 bundle story waits up to 3.5 h, a .05 scenario at most 10 min.
var probeDisplayLeaseSeconds = map[string]int{"bundle-s0": 14400, "lifecycle-a": 3600, "lifecycle-b": 3600, "lifecycle-c": 3600, "lifecycle-d": 3600}

// checkProbeCampaignSpec validates a go-probe-sequence-v2 spec before any
// effect; the scheduler and the criteria verdict load specs only through it.
//   - Segment ids are unique plain names and each kind is in the pinned
//     criteria map for the spec's platform.
//   - Dependencies name earlier segments, so the graph is acyclic by order.
//     An S0b assembly depends on one S0 bundle; a .05 scenario, whose saved
//     resume and seed the scheduler fills in, depends on an S0b assembly; a
//     story with an empty card placeholder depends on the story it carries
//     from.
//   - Lifecycle kinds carry an untagged profile under the campaign root (the
//     scheduler stamps the segment) and an expect list with one known status
//     per request, or none. A Linux profile has no windows block and no
//     vigem-x360 pad; a Windows profile has no flatpak block.
//   - R1: the hook image is pinned only by diagnostic-03 segments, which must
//     pin it; every other lifecycle segment pins the release image.
//   - Only a kind whose pinned recipe holds a recover (the .05 scenarios B
//     and C) may carry a recover request or a recovery budget; a nil policy
//     is a zero budget.
//   - Stories keep the built-in order, and a recipe already run by an
//     earlier story is refused after the order rule: no story reruns.
//   - frames.max_journal_bytes is at most probeVerdictReadBytes, so the
//     verdict can read the journal and frames.csv it bounds.
//   - A private-x11 segment names its display and no server of its own; the
//     lease meets the kind's minimum, and segments sharing a display are
//     consecutive with one identical display entry.
func checkProbeCampaignSpec(spec ProbeSequenceSpec) error {
	criteria, err := loadProbeCriteria()
	if err != nil {
		return err
	}
	if spec.Version != 2 || spec.SourceFormat != "go-probe-sequence-v2" || spec.Platform != "linux" && spec.Platform != "windows" || len(spec.Profiles) != 0 || len(spec.Segments) < 1 || len(spec.Segments) > 64 || !probeSpecAbsolute(spec.Platform, spec.Root) || spec.Purpose != "final" && spec.Purpose != "rehearsal" {
		return fmt.Errorf("campaign spec requires version 2, a platform, a purpose, an absolute root and 1 to 64 segments")
	}
	if spec.CriteriaSHA256 != fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData)) {
		return fmt.Errorf("campaign spec pins another criteria map")
	}
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if !hash.MatchString(spec.ProgramSHA256) {
		return fmt.Errorf("campaign spec needs the emulator program hash")
	}
	if !hash.MatchString(spec.ReleaseImageSHA256) || spec.HookImageSHA256 != "" && (!hash.MatchString(spec.HookImageSHA256) || spec.HookImageSHA256 == spec.ReleaseImageSHA256) {
		return fmt.Errorf("campaign spec needs a release image hash and a distinct hook image hash")
	}
	for _, path := range spec.Guarded {
		if !probeSpecAbsolute(spec.Platform, path) {
			return fmt.Errorf("guarded campaign file %q is not absolute", path)
		}
	}
	storyOrder, err := probeStoryOrder()
	if err != nil {
		return err
	}
	storyRecipes := map[string]string{} // story segment id to its recipe
	kinds := map[string]string{}
	var display *ProbeSegmentDisplay
	closed := map[string]bool{}
	for _, segment := range spec.Segments {
		if _, _, err := criteria.union(ProbeSegmentTag{ID: segment.ID, Kind: segment.Kind, Platform: spec.Platform}, ""); err != nil {
			return err
		}
		if kinds[segment.ID] != "" {
			return fmt.Errorf("campaign segment %s is repeated", segment.ID)
		}
		dependencyKinds := []string{}
		for _, dependency := range segment.DependsOn {
			if kinds[dependency] == "" {
				return fmt.Errorf("campaign segment %s depends on %s, which is not an earlier segment", segment.ID, dependency)
			}
			dependencyKinds = append(dependencyKinds, kinds[dependency])
		}
		kinds[segment.ID] = segment.Kind
		resumed := strings.HasPrefix(segment.Kind, "lifecycle-")
		windowsRig := segment.Kind == "rig" && spec.Platform == "windows"
		switch {
		case segment.Kind == "bundle-s0b" && !slices.Equal(dependencyKinds, []string{"bundle-s0"}):
			return fmt.Errorf("campaign segment %s assembles exactly one bundle-s0 run", segment.ID)
		case resumed && !slices.Contains(dependencyKinds, "bundle-s0b"):
			return fmt.Errorf("campaign segment %s resumes from a bundle-s0b segment it must depend on", segment.ID)
		case segment.Kind == "smoke" && spec.Platform == "windows" && !slices.Contains(dependencyKinds, "rig"):
			return fmt.Errorf("campaign segment %s is the Windows smoke (W-1) and must depend on the rig (W-0)", segment.ID)
		case windowsRig != (segment.TestBinary != nil):
			return fmt.Errorf("campaign segment %s: a Windows rig, and only it, pins the native test binary", segment.ID)
		case windowsRig && (segment.TestBinary.Path == "" || segment.TestBinary.Size < 1 || len(segment.TestBinary.SHA256) != 64):
			return fmt.Errorf("campaign segment %s pins its native test binary by path, size and sha256", segment.ID)
		}
		if display != nil && (segment.Display == nil || segment.Display.Display != display.Display) {
			closed[display.Display] = true
		}
		display = segment.Display
		if display != nil && closed[display.Display] {
			return fmt.Errorf("campaign segment %s reuses display %s after it was torn down", segment.ID, display.Display)
		}
		offline := segment.Kind == "rig" || segment.Kind == "bundle-s0b"
		profile := segment.Profile
		switch {
		case offline && (profile != nil || len(segment.Expect) != 0 || segment.Display != nil):
			return fmt.Errorf("campaign segment %s runs no lifecycle and takes no profile, expect or display", segment.ID)
		case offline:
			continue
		case profile == nil || profile.Segment != nil || !strings.HasPrefix(profile.Root, spec.Root+probeSpecSeparator(spec.Platform)):
			return fmt.Errorf("campaign segment %s needs an untagged profile under the campaign root", segment.ID)
		case profile.Program.SHA256 != spec.ProgramSHA256:
			return fmt.Errorf("campaign segment %s does not pin the campaign emulator", segment.ID)
		case spec.Platform == "linux" && (profile.Windows != nil || profile.PadBackend == "vigem-x360"):
			return fmt.Errorf("campaign segment %s runs on Linux and takes no windows block (its ViGEm DLL) or vigem-x360 pad", segment.ID)
		case spec.Platform == "windows" && profile.Flatpak != nil:
			return fmt.Errorf("campaign segment %s runs on Windows and takes no flatpak block", segment.ID)
		case probeSegmentExpect[segment.Kind] != nil && len(segment.Expect) != 0 && !slices.Equal(segment.Expect, probeSegmentExpect[segment.Kind]):
			return fmt.Errorf("campaign segment %s changes the canonical expect of %s", segment.ID, segment.Kind)
		case probeSegmentExpect[segment.Kind] == nil && len(segment.Expect) != 0:
			return fmt.Errorf("campaign segment %s takes no expect: every step of %s completes", segment.ID, segment.Kind)
		case resumed && (profile.Resume != nil || profile.Seed != nil || len(profile.Requests) == 0 || profile.Requests[0].Operation != "resume"):
			return fmt.Errorf("campaign segment %s starts with resume and leaves its saved resume and seed to the scheduler", segment.ID)
		case segment.Kind == "story" && (profile.Scenario == nil || profile.Scenario.Recipe == "" || profile.Inputs["card"] == (RegistryInput{}) && !slices.Contains(dependencyKinds, "story")):
			return fmt.Errorf("campaign story %s needs a recipe and either a card or a story to carry from", segment.ID)
		case segment.Kind == "story" && slices.Contains(dependencyKinds, "story") && profile.Inputs["card"] != (RegistryInput{}):
			return fmt.Errorf("campaign story %s carries its card from the story it depends on and names none", segment.ID)
		case profile.Frames != nil && profile.Frames.MaxJournalBytes > probeVerdictReadBytes:
			return fmt.Errorf("campaign segment %s bounds its journal above %d MiB, the verdict's read bound", segment.ID, probeVerdictReadBytes>>20)
		case !probeSegmentRecovers(segment.Kind) && (profile.Policy != nil && profile.Policy.MaxRecoveries != 0 || slices.ContainsFunc(profile.Requests, func(request ProbeLifecycleRequest) bool { return request.Operation == "recover" })):
			return fmt.Errorf("campaign segment %s takes no recovery: the campaign allows only the recoveries of the .05 scenarios", segment.ID)
		}
		if segment.Kind == "story" {
			// The stories run in the built-in order, each carrying from the
			// one before: first-create from its named card, then
			// new-game-overwrite, then alternate-slots.
			carriedFrom := []string{}
			for _, dependency := range segment.DependsOn {
				if recipe, story := storyRecipes[dependency]; story {
					carriedFrom = append(carriedFrom, recipe)
				}
			}
			position := slices.Index(storyOrder, profile.Scenario.Recipe)
			switch {
			case position < 0:
				return fmt.Errorf("campaign story %s has recipe %q, which is not a built-in story", segment.ID, profile.Scenario.Recipe)
			case position == 0 && len(carriedFrom) != 0, position > 0 && !slices.Equal(carriedFrom, storyOrder[position-1:position]):
				return fmt.Errorf("campaign story %s (%s) is out of the story order %v", segment.ID, profile.Scenario.Recipe, storyOrder)
			}
			if slices.Contains(slices.Collect(maps.Values(storyRecipes)), profile.Scenario.Recipe) {
				return fmt.Errorf("campaign story %s repeats recipe %q: the campaign runs no story reruns", segment.ID, profile.Scenario.Recipe)
			}
			storyRecipes[segment.ID] = profile.Scenario.Recipe
		}
		// The oracle read plans the hook recipe with the scenario glyph map,
		// which must be the one the recipe pins: refused here, before a
		// native run, rather than at the read.
		hook, err := probeHookRecipe()
		if err != nil {
			return err
		}
		switch iso := profile.Inputs["iso"].SHA256; {
		case segment.Kind == "diagnostic-03" && (spec.HookImageSHA256 == "" || iso != spec.HookImageSHA256):
			return fmt.Errorf("campaign segment %s is diagnostic-03 and must pin the hook image", segment.ID)
		case segment.Kind == "diagnostic-03" && (spec.ZoneBattery == nil || spec.ZoneBattery.Path == "" || spec.ZoneBattery.SHA256 == ""):
			return fmt.Errorf("campaign segment %s is diagnostic-03 and the spec pins no zone battery report", segment.ID)
		case segment.Kind == "diagnostic-03" && (profile.Scenario == nil || profile.Scenario.Glyphmap.SHA256 != hook.GlyphmapSHA256):
			return fmt.Errorf("campaign segment %s is diagnostic-03 and its scenario glyph map is not the hook recipe's pinned glyph map", segment.ID)
		// dupe:allow segment kind literal matching the enclosing switch arms
		case segment.Kind == "diagnostic-03" && profile.Frames != nil:
			return fmt.Errorf("campaign segment %s is diagnostic-03 and must not enable frame_sampling", segment.ID)
		case segment.Kind != "diagnostic-03" && iso == spec.HookImageSHA256 && iso != "":
			return fmt.Errorf("campaign segment %s pins the hook image, which only diagnostic-03 may use", segment.ID)
		case segment.Kind != "diagnostic-03" && iso != spec.ReleaseImageSHA256:
			return fmt.Errorf("campaign segment %s does not pin the release image", segment.ID)
		}
		if err := checkProbeSegmentWatch(segment); err != nil {
			return err
		}
		x11 := profile.PadBackend == "private-x11"
		switch {
		case x11 != (segment.Display != nil) || profile.PrivateX11 != nil:
			return fmt.Errorf("campaign segment %s: a private-x11 pad needs a display entry and no server of its own", segment.ID)
		case !x11:
		case spec.Platform != "linux" || !regexp.MustCompile(`^:[1-9][0-9]{1,3}$`).MatchString(segment.Display.Display) || segment.Display.LeaseSeconds < probeDisplayLeaseSeconds[segment.Kind] || segment.Display.LeaseSeconds > 7*24*3600:
			return fmt.Errorf("campaign segment %s display or lease is outside its bounds", segment.ID)
		}
		for _, request := range profile.Requests {
			if request.Operation == "refuse-capture" && segment.Kind != "refused-capture" {
				return fmt.Errorf("campaign segment %s restricts a capture, which only a refused-capture segment may do", segment.ID)
			}
			if _, refusal := probeDiagnosticRefusals[request.Operation]; (refusal || request.Operation == "observe-diagnostic") && segment.Kind != "diagnostic-03" {
				return fmt.Errorf("campaign segment %s runs a diagnostic read, which only a diagnostic-03 segment may do", segment.ID)
			}
		}
	}
	for index := 1; index < len(spec.Segments); index++ {
		previous, current := spec.Segments[index-1].Display, spec.Segments[index].Display
		if previous != nil && current != nil && previous.Display == current.Display && *previous != *current {
			return fmt.Errorf("campaign segments sharing display %s must declare it identically", current.Display)
		}
	}
	return nil
}

// probeHookRecipeWords reads the embedded hook recipe word by word: per
// word address, its release image word (the recipe's expected bytes) and
// its hook image word (the recipe's new words), and the address of the
// marked counter. It shares the entry parse with the zone battery
// (parseZoneHookEntries) and judges nothing against an image.
func probeHookRecipeWords() (map[uint32][2]uint32, uint32, error) {
	recipes, err := probeHookRecipe()
	if err != nil {
		return nil, 0, err
	}
	entries, err := parseZoneHookEntries(recipes)
	if err != nil {
		return nil, 0, fmt.Errorf("embedded hook recipe: %w", err)
	}
	words, counter := map[uint32][2]uint32{}, uint32(0)
	for _, entry := range entries {
		// Each zone read is one aligned 32-bit PINE read. Image builds
		// refuse an unaligned guarded_words entry too, but the shared parse
		// leaves alignment to its callers: the battery reports an unaligned
		// counter as its own FAIL.
		if entry.vma%4 != 0 {
			return nil, 0, fmt.Errorf("embedded hook recipe entry 0x%x is not word aligned", entry.vma)
		}
		for index, word := range entry.words {
			words[entry.vma+uint32(4*index)] = [2]uint32{binary.LittleEndian.Uint32(entry.expected[4*index:]), word}
		}
		if entry.counter {
			counter = entry.vma
		}
	}
	return words, counter, nil
}

// checkProbeSegmentWatch is spec load's check of one lifecycle segment's
// watch policy (zone credit plan 3b, 3c, 3c-pin):
//   - a story or soak segment needs a watch step, and a story, soak or
//     diagnostic-03 segment a go_policy poll_ms;
//   - a segment declares a zone exactly when it has a watch step;
//   - stop_on_trip is set exactly on diagnostic-03;
//   - guards are nonzero and bracket every watched word, and a zone has
//     words;
//   - the watched words ascend by address;
//   - the guards and words are exactly the hook recipe's words, with the
//     release image's values, or on diagnostic-03 the hook image's;
//   - on diagnostic-03 the recipe's marked counter rises, and no other
//     word does, so a guard never rises.
func checkProbeSegmentWatch(segment ProbeSegmentSpec) error {
	profile, kind := segment.Profile, segment.Kind
	watched := slices.ContainsFunc(profile.Requests, func(request ProbeLifecycleRequest) bool { return request.Operation == "watch" })
	var zone *ProbeZoneWatch
	if profile.Policy != nil {
		zone = profile.Policy.Zone
	}
	hook := kind == "diagnostic-03"
	switch {
	case (kind == "story" || kind == "soak") && !watched:
		return fmt.Errorf("campaign segment %s is a %s segment and needs a watch step", segment.ID, kind)
	case (kind == "story" || kind == "soak" || hook) && (profile.Policy == nil || profile.Policy.PollMS == 0):
		return fmt.Errorf("campaign segment %s needs a go_policy poll_ms", segment.ID)
	case watched != (zone != nil):
		return fmt.Errorf("campaign segment %s declares a zone if and only if it has a watch step", segment.ID)
	}
	if zone == nil {
		return nil
	}
	switch {
	case zone.StopOnTrip != hook:
		return fmt.Errorf("campaign segment %s: stop_on_trip is set exactly on diagnostic-03", segment.ID)
	case len(zone.Words) == 0:
		return fmt.Errorf("campaign segment %s declares a zone with no words", segment.ID)
	case zone.Guards[0].Word == 0 || zone.Guards[1].Word == 0:
		return fmt.Errorf("campaign segment %s has a zero zone guard word", segment.ID)
	case zone.Guards[0].Address >= zone.Words[0].Address || zone.Guards[1].Address <= zone.Words[len(zone.Words)-1].Address:
		return fmt.Errorf("campaign segment %s: the zone guards do not bracket every watched word", segment.ID)
	}
	for index := 1; index < len(zone.Words); index++ {
		if previous, word := zone.Words[index-1], zone.Words[index]; word.Address <= previous.Address {
			return fmt.Errorf("campaign segment %s: zone words must ascend by address, at 0x%08x after 0x%08x", segment.ID, word.Address, previous.Address)
		}
	}
	recipe, counter, err := probeHookRecipeWords()
	if err != nil {
		return err
	}
	image := 0 // the release image's words
	if hook {
		image = 1
	}
	for _, word := range slices.Concat(zone.Guards[:], zone.Words) {
		images, listed := recipe[word.Address]
		switch {
		case !listed || images[image] != word.Word:
			return fmt.Errorf("campaign segment %s: zone word 0x%08x at 0x%08x is not the hook recipe's word for this image", segment.ID, word.Word, word.Address)
		case word.Rises != (hook && word.Address == counter):
			return fmt.Errorf("campaign segment %s: zone word at 0x%08x: only the hook recipe's counter at 0x%08x rises, and only on diagnostic-03", segment.ID, word.Address, counter)
		}
	}
	if 2+len(zone.Words) != len(recipe) {
		return fmt.Errorf("campaign segment %s: the zone watches %d of the hook recipe's %d words", segment.ID, 2+len(zone.Words), len(recipe))
	}
	return nil
}

// Seams for the offline rehearsal: the scheduler's display, fault and residue
// observations. Production uses the real implementations.
var (
	probeStartDisplay     = startProbeDisplay
	probeCampaignFault    = faultProbeNative
	probeCampaignResidue  = observeProbeCampaignResidue
	probeCampaignFreeDisk = probeAvailableStorage
)

// probeCampaignBundle is an assembled S0b source: the saved resume a .05
// scenario profile is completed with, the bundle card and the S0 seed.
type probeCampaignBundle struct {
	Resume ProbeLifecycleResume
	Card   RegistryInput
	Seed   uint64
}

// checkProbeStopAfter admits a -stop-after value before any effect, in five
// cases: "" admits everything; a v1 spec, a final spec, an unknown segment
// and the last segment are refused. It is a run option, so it stays out of
// checkProbeCampaignSpec, which the kit and the verdict also call.
func checkProbeStopAfter(spec ProbeSequenceSpec, stopAfter string) error {
	position := slices.IndexFunc(spec.Segments, func(segment ProbeSegmentSpec) bool { return segment.ID == stopAfter })
	switch {
	case stopAfter == "":
		return nil
	case spec.Version != 2:
		return fmt.Errorf("-stop-after takes a version 2 campaign spec")
	case spec.Purpose != "rehearsal":
		return fmt.Errorf("-stop-after is for a rehearsal campaign; a final campaign runs every segment")
	case position < 0:
		return fmt.Errorf("-stop-after names segment %q, which the campaign spec lacks", stopAfter)
	case position == len(spec.Segments)-1:
		return fmt.Errorf("-stop-after names %s, the last segment; run the campaign without it", stopAfter)
	}
	return nil
}

// runProbeCampaign runs the segments of a validated v2 spec in order on the
// held, locked campaign root (plan section 1.4). A segment whose dependency
// did not PASS is recorded UNKNOWN and skipped; independent segments
// continue. Every segment appends one line to campaign-index.jsonl with its
// completed run-time profile, its outputs pinned by hash, the source hashes
// before and after, the residue after it and the shared segment verdict. A
// halting failure (rig, residual emulator, changed source or guarded file,
// release image refused at run time, lost root, display teardown) stops the
// machine: later segments get no entry and stay UNKNOWN in the verdict.
// The segment stopAfter names ends the run the same way, but cleanly: its
// line carries stop_after and, unless it also halted, the report is STOPPED.
func runProbeCampaign(spec ProbeSequenceSpec, specSHA string, report ProbeSequenceReport, directory *os.File, root os.FileInfo, stopAfter string) (ProbeSequenceReport, error) {
	var index probeAppendFile
	defer index.close()
	indexPath := filepath.Join(spec.Root, "campaign-index.jsonl")
	// stopDisplay is set while the private display of the current segments runs.
	var x11 ProbeX11Spec
	var stopDisplay func() error
	defer func() {
		if stopDisplay != nil {
			_ = stopDisplay()
		}
	}()
	controller, err := observeProbeController()
	if err != nil {
		return report, err
	}
	var zoneBattery *ZoneBatteryReport
	// dupe:allow segment kind literal matching the campaign spec checks above
	if probeCampaignSchedulesKind(spec.Segments, stopAfter, "diagnostic-03") {
		battery, err := loadProbeZoneBattery(spec.ZoneBattery, spec.ReleaseImageSHA256, controller.Revision)
		if err != nil {
			return report, err
		}
		zoneBattery = &battery
	}
	verdicts := map[string]string{}
	runs := map[string]ProbeSegmentRun{}
	reports := map[string][]byte{}
	carries := map[string]RegistryInput{}
	bundles := map[string]probeCampaignBundle{}
	preflights := map[string]*RegistryInput{} // a Windows rig's preflight pin, for its smoke
	statuses := []string{}
	for position, segment := range spec.Segments {
		if current, err := os.Lstat(spec.Root); err != nil || !os.SameFile(root, current) {
			return report, fmt.Errorf("campaign root was lost: halting")
		}
		tag := ProbeSegmentTag{ID: segment.ID, Kind: segment.Kind, Platform: spec.Platform}
		entry := ProbeCampaignIndexEntry{Version: 1, Segment: tag, SpecSHA256: specSHA, Run: ProbeSegmentRun{Residual: []string{}}, Controller: controller}
		run := &entry.Run
		halt := ""
		for _, dependency := range segment.DependsOn {
			if verdicts[dependency] != "PASS" {
				run.Blocked = dependency
			}
		}
		// Disk below the floor halts before any further segment runs (plan 3.3).
		if segment.Kind != "rig" && run.Blocked == "" {
			free, err := probeCampaignFreeDisk(directory)
			run.FreeBytes = free
			if err != nil || free < probeCampaignFreeBytes {
				halt, run.HaltBeforeRun = "free disk is below the 40 GiB floor or unobserved", true
			}
		}
		switch {
		case run.Blocked != "" || halt != "":
		case segment.Kind == "rig":
			free, err := probeCampaignFreeDisk(directory)
			residue, residueErr := probeCampaignResidue(nil)
			run.FreeBytes, run.Residual = free, residue
			if spec.Platform == "windows" {
				err = errors.Join(err, observeProbeWindowsRig(spec, position, directory, root, &entry))
				preflights[segment.ID] = entry.Preflight
			}
			if err = errors.Join(err, residueErr); err != nil {
				run.Error = err.Error()
			}
		case segment.Kind == "bundle-s0b":
			source := segment.DependsOn[0]
			bundle, qualifier, err := assembleProbeBundle(spec, segment, directory, root, runs[source], reports[source], &entry)
			if err != nil {
				run.Error = err.Error()
			} else {
				bundles[segment.ID] = bundle
			}
			run.Qualifier = qualifier
		default:
			profile := *segment.Profile
			profile.Inputs = maps.Clone(segment.Profile.Inputs)
			profile.Segment = &tag
			for _, dependency := range segment.DependsOn {
				if carry, carried := carries[dependency]; carried && segment.Kind == "story" {
					profile.Inputs["card"] = carry
				}
				if bundle, assembled := bundles[dependency]; assembled {
					resume, seed := bundle.Resume, bundle.Seed
					profile.Resume, profile.Seed, profile.Inputs["card"] = &resume, &seed, bundle.Card
				}
			}
			if segment.Display != nil && stopDisplay == nil {
				var err error
				if x11, stopDisplay, err = probeStartDisplay(*segment.Display); err != nil {
					stopDisplay, halt, run.HaltBeforeRun = nil, "display start: "+err.Error(), true
					break
				}
			}
			if segment.Display != nil {
				server := x11
				profile.PrivateX11 = &server
			}
			// The Windows smoke carries its rig's preflight, which must have
			// checked this very profile (checkProbeSmoke).
			for _, dependency := range segment.DependsOn {
				if pin := preflights[dependency]; pin != nil && segment.Kind == "smoke" {
					entry.Preflight, run.Preflight = pin, runs[dependency].Preflight
				}
			}
			reportRaw, err := runProbeCampaignLifecycle(spec, segment, profile, directory, root, &entry)
			reports[segment.ID] = reportRaw
			if err != nil {
				halt = err.Error()
			}
		}
		run.Halt = halt
		// dupe:allow segment kind literal matching the campaign spec checks above
		if segment.Kind == "diagnostic-03" {
			run.ZoneBattery = zoneBattery
		}
		entry.Verdict = checkProbeSegment(spec.Platform, segment, *run)
		// The display lives while consecutive segments declare it and pass;
		// the spec check guarantees they declare it identically. A segment
		// that did not pass gets a fresh display for the next one.
		next := position + 1
		if stopDisplay != nil && (halt != "" || entry.Verdict.Status != "PASS" || next == len(spec.Segments) || segment.ID == stopAfter || spec.Segments[next].Display == nil || segment.Display == nil || *spec.Segments[next].Display != *segment.Display) {
			if err := stopDisplay(); err != nil && halt == "" {
				halt = "display teardown: " + err.Error()
				run.Halt = halt
				entry.Verdict = checkProbeSegment(spec.Platform, segment, *run)
			}
			stopDisplay = nil
		}
		if segment.Kind == "rig" && (entry.Verdict.Status == "FAIL" || run.Error != "") {
			halt = "rig check failed"
		}
		if segment.Kind == "story" && entry.Verdict.Status == "PASS" {
			carry, err := publishProbeStoryCarry(spec, segment, directory, root, *run)
			if err != nil {
				return report, err
			}
			carries[segment.ID], entry.Carry = carry, &carry
		}
		// Safe after checkProbeSegment: StopAfter never changes the segment verdict.
		run.StopAfter = segment.ID == stopAfter
		line, _ := json.Marshal(entry)
		line = append(line, '\n')
		if index.file == nil {
			written, err := writeNewFile(indexPath, directory, bytes.NewReader(line), int64(len(line)), fmt.Sprintf("%x", sha256.Sum256(line)), 0600)
			if err == nil {
				err = directory.Sync()
			}
			if err == nil {
				err = index.adopt(nil, directory, indexPath, line, written)
			}
			if err != nil {
				return report, fmt.Errorf("campaign index: %w", err)
			}
		} else if _, _, err := index.append(line); err != nil {
			return report, fmt.Errorf("campaign index: %w", err)
		}
		verdicts[segment.ID], runs[segment.ID] = entry.Verdict.Status, *run
		statuses = append(statuses, entry.Verdict.Status)
		report.Segments = append(report.Segments, ProbeSegmentOutcome{Root: spec.Root, Segment: tag, Status: entry.Verdict.Status, Reasons: entry.Verdict.Reasons})
		if halt != "" {
			report.Status, report.Reason = "HALTED", "halted after "+segment.ID+": "+halt
			return report, nil
		}
		if run.StopAfter {
			notRun := []string{}
			for _, later := range spec.Segments[position+1:] {
				notRun = append(notRun, later.ID)
			}
			report.Status, report.Reason = "STOPPED", "stopped after "+segment.ID+" as -stop-after asked; not run: "+strings.Join(notRun, ", ")
			return report, nil
		}
	}
	report.Status = "PASS"
	switch {
	case slices.Contains(statuses, "FAIL"):
		report.Status = "FAIL"
	case slices.Contains(statuses, "UNKNOWN"):
		report.Status = "UNKNOWN"
	}
	return report, nil
}

// publishProbeStoryCarry copies a passing story's private card, after STOP,
// into the campaign root for the story after it. The card must be the run's
// only link and equal STOP's hash.
func publishProbeStoryCarry(spec ProbeSequenceSpec, segment ProbeSegmentSpec, directory *os.File, root os.FileInfo, run ProbeSegmentRun) (RegistryInput, error) {
	card, err := readProbePrivateCard(*run.Profile, run.Report.Steps[len(run.Report.Steps)-1].CardAfter)
	if err != nil {
		return RegistryInput{}, err
	}
	carry, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, "carry-"+segment.ID+".ps2"), card)
	return carry, err
}

// observeProbeController identifies the running controller for the index:
// the executable's hash and the VCS revision Go stamped into the build.
func observeProbeController() (ProbeCampaignController, error) {
	var controller ProbeCampaignController
	executable, err := os.Executable()
	if err == nil {
		executable, err = filepath.EvalSymlinks(executable)
	}
	var info os.FileInfo
	if err == nil {
		info, err = os.Stat(executable)
	}
	if err == nil {
		controller.SHA256, _, err = hashProbeFile(executable, 0, info)
	}
	if err != nil {
		return controller, fmt.Errorf("controller executable unavailable: %w", err)
	}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				controller.Revision = setting.Value
			case "vcs.modified":
				controller.Modified = setting.Value == "true"
			}
		}
	}
	return controller, nil
}

// runProbeCampaignLifecycle runs one lifecycle segment from its completed
// run-time profile and fills the index entry: the profile, stdout report,
// journal, effect receipts, evidence (receipts, bundles, frames.csv, the
// emulator logs; also kept in run.evidence) and (lifecycle-c) fault report,
// each pinned by hash, plus the source hashes before and after and the
// residue after. It returns the stdout report bytes and a halting error: the
// release or hook image refused at run time, a changed source or guarded
// file, or residue.
func runProbeCampaignLifecycle(spec ProbeSequenceSpec, segment ProbeSegmentSpec, profile ProbeLifecycleProfile, directory *os.File, root os.FileInfo, entry *ProbeCampaignIndexEntry) ([]byte, error) {
	run := &entry.Run
	run.Profile = &profile
	profileRaw, _ := json.Marshal(profile)
	profilePin, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".profile.json"), profileRaw)
	if err != nil {
		return nil, err
	}
	entry.Profile = &profilePin
	paths := slices.Clone(spec.Guarded)
	for _, input := range profile.Inputs {
		paths = append(paths, input.Path)
	}
	hashSources := func() map[string]string {
		hashes := map[string]string{}
		for _, path := range paths {
			info, err := os.Lstat(path)
			if err == nil {
				hashes[path], _, err = hashProbeFile(path, 0, info)
			}
			if err != nil {
				hashes[path] = "unavailable: " + err.Error()
			}
		}
		return hashes
	}
	run.SourcesBefore = hashSources()
	image := spec.ReleaseImageSHA256
	if segment.Kind == "diagnostic-03" {
		image = spec.HookImageSHA256
	}
	if run.SourcesBefore[profile.Inputs["iso"].Path] != image {
		run.Error, run.HaltBeforeRun = "game image differs from its campaign pin", true
		return nil, fmt.Errorf("the game image was refused at run time")
	}
	ended := make(chan struct{})
	faulted := make(chan struct{})
	if segment.Kind == "lifecycle-c" {
		go func() {
			defer close(faulted)
			faultProbeCampaignWatch(spec, segment, profile, profilePin, directory, root, ended, entry)
		}()
	} else {
		close(faulted)
	}
	result, runErr := runProbeLifecycle(profileRaw, time.Now())
	close(ended)
	<-faulted
	run.Report = &result
	if runErr != nil {
		run.Error = runErr.Error()
	}
	reportRaw, _ := json.Marshal(result)
	reportPin, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".stdout.json"), reportRaw)
	if err != nil {
		return reportRaw, err
	}
	entry.Report = &reportPin
	if entry.Journal, err = pinProbeOutput(filepath.Join(profile.Root, "events.jsonl")); err != nil {
		return reportRaw, err
	}
	receipts, _ := os.ReadDir(filepath.Join(profile.Root, "receipts"))
	for _, receipt := range receipts {
		pinned, err := pinProbeOutput(filepath.Join(profile.Root, "receipts", receipt.Name()))
		if err != nil {
			return reportRaw, err
		}
		if pinned != nil {
			entry.Receipts = append(entry.Receipts, *pinned)
		}
	}
	// The startup and cleanup receipts, the evidence bundles, frames.csv and
	// the emulator logs the checks read are pinned too, right after STOP
	// proved the native exit and before the residue check.
	evidence, _ := filepath.Glob(filepath.Join(profile.Root, "startup-epoch-*.json"))
	cleanups, _ := filepath.Glob(filepath.Join(profile.Root, "cleanup-epoch-*.json"))
	storage, _ := filepath.Glob(filepath.Join(profile.Root, "storage-*.evidence.json"))
	evidence = slices.Concat(evidence, cleanups, storage, []string{filepath.Join(profile.Root, "frames.csv")}, probeEmulogFiles(profile.Root))
	for _, step := range result.Steps {
		if step.Evidence != nil && !slices.Contains(evidence, step.Evidence.Path) {
			evidence = append(evidence, step.Evidence.Path)
		}
	}
	run.evidence = map[string]RegistryInput{}
	for _, path := range evidence {
		pinned, err := pinProbeOutput(path)
		if err != nil {
			return reportRaw, err
		}
		if pinned != nil {
			entry.Evidence = append(entry.Evidence, *pinned)
			run.evidence[path] = *pinned
		}
	}
	run.SourcesAfter = hashSources()
	residue, residueErr := probeCampaignResidue(&profile)
	run.Residual = residue
	switch {
	case residueErr != nil:
		run.Residual = append(run.Residual, "residue unobserved: "+residueErr.Error())
		return reportRaw, fmt.Errorf("residue unobserved")
	case len(residue) != 0:
		return reportRaw, fmt.Errorf("residual emulator process or socket")
	case !maps.Equal(run.SourcesBefore, run.SourcesAfter):
		return reportRaw, fmt.Errorf("a source or guarded file changed")
	}
	return reportRaw, nil
}

// pinProbeOutput pins one segment output by a streaming hash of the regular
// file Lstat saw (hashProbeFile), so outputs of any size, including empty
// ones, are pinned without loading them. A missing file gives nil and no
// error; anything but a regular file is an error. The scheduler pins with it
// and the verdict verifies each evidence pin with it.
func pinProbeOutput(path string) (*RegistryInput, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("segment output is not a regular file: %s", path)
	}
	digest, _, err := hashProbeFile(path, 0, info)
	return &RegistryInput{Path: path, Size: info.Size(), SHA256: digest}, err
}

// faultProbeCampaignWatch is the scheduler-run timed fault of lifecycle-c
// (plan H8). It waits for the first durable watch-progress effect receipt of
// the profile's watch request, then sends one --probe-fault for the newest
// startup epoch through the same identity checks as the manual packet, and
// pins the fault report in the index entry. It gives up when the lifecycle
// ends first; the C check then finds no fault report (UNKNOWN).
func faultProbeCampaignWatch(spec ProbeSequenceSpec, segment ProbeSegmentSpec, profile ProbeLifecycleProfile, profilePin RegistryInput, directory *os.File, root os.FileInfo, ended <-chan struct{}, entry *ProbeCampaignIndexEntry) {
	var watch ProbeLifecycleRequest
	for _, request := range profile.Requests {
		if request.Operation == "watch" && watch.Nonce == "" {
			watch = request
		}
	}
	watchRaw, _ := json.Marshal(watch)
	watchSHA := fmt.Sprintf("%x", sha256.Sum256(watchRaw))
	progress := regexp.MustCompile(`^` + regexp.QuoteMeta(watch.Nonce) + `-[0-9]{2}-watch-progress\.pending\.json$`)
	for {
		// The trigger is a parsed receipt of this watch, not a file name.
		names, _ := filepath.Glob(filepath.Join(profile.Root, "receipts", watch.Nonce+"-*-watch-progress.pending.json"))
		if watch.Nonce != "" && len(names) != 0 && progress.MatchString(filepath.Base(names[0])) {
			var receipt ProbeLifecycleEffect
			raw, err := readInput(names[0], 1<<20)
			if err == nil && json.Unmarshal(raw, &receipt) == nil && receipt.Nonce == watch.Nonce && receipt.Session == profile.Session && receipt.Action == "watch-progress" && receipt.Phase == "pending" && receipt.RequestSHA256 == watchSHA && receipt.Segment != nil && profile.Segment != nil && *receipt.Segment == *profile.Segment {
				break
			}
		}
		select {
		case <-ended:
			entry.Run.FaultError = "the lifecycle ended before its first watch-progress receipt"
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	epoch := -1
	startups, _ := filepath.Glob(filepath.Join(profile.Root, "startup-epoch-*.json"))
	for _, path := range startups {
		var value int
		if _, err := fmt.Sscanf(filepath.Base(path), "startup-epoch-%d.json", &value); err == nil && value > epoch {
			epoch = value
		}
	}
	request, _ := json.Marshal(ProbeFaultRequest{Version: 1, Profile: profilePin, Epoch: epoch})
	result, err := probeCampaignFault(request)
	if err != nil {
		entry.Run.FaultError = err.Error()
		return
	}
	raw, _ := json.Marshal(result)
	pinned, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".fault.json"), raw)
	if err != nil {
		entry.Run.FaultError = err.Error()
		return
	}
	entry.Fault, entry.Run.Fault = &pinned, &result
}

// assembleProbeBundle is the S0b step (.05 packet Part 2): from the S0 run it
// writes run.json (the S0 stdout report, byte for byte), card.ps2 (the
// private card after STOP, equal to STOP's hash), resume-evidence.json (the
// accepting restore step's evidence, byte for byte) and resume-receipt.json
// (seed, ISO, artifacts, checkpoint 1, the restore step's draws and coverage,
// and the saved facts of checkpoint 1's last save-complete event) into a new
// read-only folder named after the segment. It then runs the qualifier on
// what the resume loader will build and pins its report in the index entry.
func assembleProbeBundle(spec ProbeSequenceSpec, segment ProbeSegmentSpec, directory *os.File, root os.FileInfo, s0 ProbeSegmentRun, runRaw []byte, entry *ProbeCampaignIndexEntry) (probeCampaignBundle, *ProbeEvidenceReport, error) {
	var bundle probeCampaignBundle
	if s0.Report == nil || s0.Profile == nil || s0.Profile.Seed == nil || len(runRaw) == 0 {
		return bundle, nil, fmt.Errorf("the S0 run left no report to assemble")
	}
	steps := s0.Report.Steps
	var restore *ProbeLifecycleStep
	for index := range steps {
		if steps[index].Request.Operation == "restore" {
			restore = &steps[index]
		}
	}
	stop := steps[len(steps)-1]
	if restore == nil || restore.Evidence == nil || restore.Checkpoint == nil || stop.Request.Operation != "stop" || stop.CardAfter == "" {
		return bundle, nil, fmt.Errorf("the S0 run lacks its accepting restore or stopped card")
	}
	card, err := readProbePrivateCard(*s0.Profile, stop.CardAfter)
	if err != nil {
		return bundle, nil, fmt.Errorf("the S0 card: %w", err)
	}
	evidenceRaw, err := readInput(restore.Evidence.Path, 4<<20)
	var evidence ProbeEvidenceBundle
	if err != nil || int64(len(evidenceRaw)) != restore.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(evidenceRaw)) != restore.Evidence.SHA256 || json.Unmarshal(evidenceRaw, &evidence) != nil {
		return bundle, nil, fmt.Errorf("the restore evidence differs from its record")
	}
	type savedFacts struct {
		Event           string           `json:"event"`
		Checkpoint      int              `json:"checkpoint"`
		State           *ProbeSavedState `json:"state"`
		Slot            *int             `json:"slot"`
		Actor           *uint32          `json:"actor"`
		OriginalControl *uint32          `json:"original_control"`
	}
	var saved savedFacts
	found := false
	for _, event := range evidence.Events {
		var candidate savedFacts // fresh each event: an absent field must stay nil
		if json.Unmarshal(event.Data, &candidate) == nil && candidate.Event == "save-complete" && candidate.Checkpoint == 1 {
			saved, found = candidate, true
		}
	}
	if !found || saved.State == nil || saved.Actor == nil {
		return bundle, nil, fmt.Errorf("checkpoint 1 has no save-complete facts")
	}
	folder := filepath.Join(spec.Root, segment.ID)
	if err := os.Mkdir(folder, 0700); err != nil {
		return bundle, nil, err
	}
	held, err := openProbeDirectory(folder, true)
	if err != nil {
		return bundle, nil, err
	}
	defer held.Close()
	heldInfo, err := held.Stat()
	if err != nil {
		return bundle, nil, err
	}
	seed := *s0.Profile.Seed
	receipt := ProbeResumeFacts{ISOSHA256: s0.Profile.Inputs["iso"].SHA256, Seed: &seed, AcceptedCheckpoints: []int{1}, Slot: saved.Slot, Actor: saved.Actor, OriginalControl: saved.OriginalControl, Expected: saved.State, Coverage: restore.Checkpoint.CoveredAreas, ScheduledIntervals: restore.ScheduledIntervals, Artifacts: map[string]RegistryInput{}}
	for _, artifact := range []struct {
		role, name string
		data       []byte
	}{{"run", "run.json", runRaw}, {"card", "card.ps2", card}} {
		pinned, _, err := publishProbeSequenceOutput(held, heldInfo, filepath.Join(folder, artifact.name), artifact.data)
		if err != nil {
			return bundle, nil, err
		}
		receipt.Artifacts[artifact.role] = pinned
	}
	receiptRaw, _ := json.Marshal(receipt)
	receiptPin, _, err := publishProbeSequenceOutput(held, heldInfo, filepath.Join(folder, "resume-receipt.json"), receiptRaw)
	if err != nil {
		return bundle, nil, err
	}
	evidencePin, _, err := publishProbeSequenceOutput(held, heldInfo, filepath.Join(folder, "resume-evidence.json"), evidenceRaw)
	if err != nil {
		return bundle, nil, err
	}
	// The qualifier sees what the resume loader builds: the evidence with
	// the receipt and the loaded run report.
	receipt.Run = runRaw
	evidence.Resume = &receipt
	qualifierInput, _ := json.Marshal(evidence)
	qualified, err := reportProbeEvidence(qualifierInput)
	if err != nil {
		return bundle, nil, fmt.Errorf("bundle qualifier: %w", err)
	}
	qualifiedRaw, _ := json.Marshal(qualified)
	qualifierPin, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".qualifier.json"), qualifiedRaw)
	if err != nil {
		return bundle, nil, err
	}
	entry.Qualifier = &qualifierPin
	bundle = probeCampaignBundle{Resume: ProbeLifecycleResume{Root: folder, Receipt: receiptPin, Evidence: evidencePin}, Card: receipt.Artifacts["card"], Seed: seed}
	return bundle, &qualified, nil
}

// probeRigSmokeProfile is the profile a rig preflights: the first later smoke
// that depends on the rig at position, exactly as the scheduler will run it
// (the declared profile tagged with its segment; a smoke that depends only
// on the rig gets nothing else filled in). The W-0 rig and the kit's
// profiles/preflight.profile.json both use it, so the owner's manual
// preflight and W-0 hash the same bytes. It returns nil when no smoke
// depends on the rig.
func probeRigSmokeProfile(spec ProbeSequenceSpec, position int) *ProbeLifecycleProfile {
	for _, later := range spec.Segments[position+1:] {
		if later.Kind == "smoke" && slices.Contains(later.DependsOn, spec.Segments[position].ID) {
			tagged := *later.Profile
			tagged.Inputs = maps.Clone(later.Profile.Inputs)
			tagged.Segment = &ProbeSegmentTag{ID: later.ID, Kind: later.Kind, Platform: spec.Platform}
			return &tagged
		}
	}
	return nil
}

// observeProbeWindowsRig gathers the Windows rig's (W-0) evidence into the
// index entry and its run: the preflight of the run-time profile of the
// smoke (W-1) that depends on it (published as <id>.preflight.json; the
// scheduler hands the same pin to that smoke), the owner's
// owner-confirm.json when the campaign root holds one (pinned in place),
// then the runs of the native test binary the segment pins. The binary must
// match its pin and be a PE file; the scheduler copies it into the root
// (<id>.test.exe) and runs that copy itself (runProbeTestBinary), from the
// kit's folder (the bundle ships the fixtures the tests read in testdata/
// there), with -test.v=test2json and a fixed environment: the native tests
// (probeW0NativeTests) and then the gate 2 scale test at probeSoakFrameCap
// frames. Each output is published as it is (<id>.native-tests.txt,
// <id>.scale-test.txt). It judges nothing; checkProbeSegment does. A
// missing item or a run that could not finish is an error, so the rig is
// UNKNOWN and the machine halts.
func observeProbeWindowsRig(spec ProbeSequenceSpec, position int, directory *os.File, root os.FileInfo, entry *ProbeCampaignIndexEntry) error {
	segment, run := spec.Segments[position], &entry.Run
	profile := probeRigSmokeProfile(spec, position)
	if profile == nil {
		return fmt.Errorf("the Windows rig has no smoke depending on it to preflight")
	}
	raw, _ := json.Marshal(profile)
	preflight, err := preflightProbeRig(raw)
	if err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	preflightRaw, _ := json.Marshal(preflight)
	pin, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".preflight.json"), preflightRaw)
	if err != nil {
		return err
	}
	entry.Preflight, run.Preflight = &pin, &preflight
	// The owner's confirmation of the owner_confirm items, when written.
	confirmPath := filepath.Join(spec.Root, "owner-confirm.json")
	switch confirmRaw, err := readInput(confirmPath, 1<<20); {
	case os.IsNotExist(err):
	case err != nil:
		return fmt.Errorf("owner-confirm.json: %w", err)
	default:
		if run.OwnerConfirmed, err = decodeProbeOwnerConfirm(confirmRaw); err != nil {
			return fmt.Errorf("owner-confirm.json: %w", err)
		}
		entry.Evidence = append(entry.Evidence, RegistryInput{Path: confirmPath, Size: int64(len(confirmRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(confirmRaw))})
	}
	// The binary is read once, checked against its pin and copied into the
	// private campaign root; each run re-hashes and executes that copy, so
	// the kit's file can change without effect. The working folder stays
	// the kit's, where the tests find testdata. The binary is read with the
	// 64 MiB cap the verdict uses for pinned outputs (it is 30 to 40 MB).
	binary := *segment.TestBinary
	program, err := readInput(binary.Path, 64<<20)
	if err != nil {
		return fmt.Errorf("native test binary: %w", err)
	}
	if run.TestBinarySHA256 = fmt.Sprintf("%x", sha256.Sum256(program)); run.TestBinarySHA256 != binary.SHA256 || int64(len(program)) != binary.Size {
		return fmt.Errorf("native test binary %s differs from its pin", binary.Path)
	}
	if _, err := pe.NewFile(bytes.NewReader(program)); err != nil {
		return fmt.Errorf("native test binary is not a PE file: %w", err)
	}
	copied, identity, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, segment.ID+".test.exe"), program)
	if err != nil {
		return err
	}
	// The verdict re-hashes the copy offline, like every pinned output.
	entry.Evidence = append(entry.Evidence, copied)
	// The tests see only the variables Windows needs to run a program and
	// find its temporary folder, never the controller's own settings.
	environment := []string{}
	for _, name := range []string{"SystemRoot", "SystemDrive", "windir", "PATH", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	native := slices.Sorted(maps.Keys(probeW0NativeTests))
	for _, output := range []struct {
		name    string
		input   **RegistryInput
		stream  *[]byte
		args    []string
		env     []string
		timeout time.Duration
	}{
		{segment.ID + ".native-tests.txt", &entry.NativeTests, &run.NativeTests, []string{"-test.run", "^(" + strings.Join(native, "|") + ")$"}, nil, probeW0NativeTimeout},
		// The scale test's full gate: the soak cap, not the injection mode.
		{segment.ID + ".scale-test.txt", &entry.ScaleTest, &run.ScaleTest, []string{"-test.run", "^TestProbeCampaignScale$"}, []string{"DOKAPON_CAMPAIGN_SCALE_FRAMES=" + strconv.Itoa(probeSoakFrameCap)}, probeW0ScaleTimeout},
	} {
		// The binary panics at its own -test.timeout, and its output says so
		// (checkProbeWindowsRig: UNKNOWN). The kill deadline is the backstop
		// for a binary that does not end even then.
		args := append([]string{"-test.v=test2json", "-test.count", "1", "-test.timeout", output.timeout.String()}, output.args...)
		stream, note, err := runProbeTestBinary(copied, identity, filepath.Dir(binary.Path), slices.Concat(environment, output.env), args, output.timeout+probeW0KillGrace, probeW0StreamBytes)
		if err != nil {
			// What the run printed is kept for diagnosis but not pinned: it
			// proves nothing, and the error leaves the rig UNKNOWN.
			if len(stream) != 0 {
				_, _, _ = publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, output.name), stream)
			}
			return fmt.Errorf("%s: %w", output.name, err)
		}
		pin, _, err := publishProbeSequenceOutput(directory, root, filepath.Join(spec.Root, output.name), stream)
		if err != nil {
			return err
		}
		*output.input, *output.stream = &pin, stream
		if note != "" {
			run.TestRunNotes = append(run.TestRunNotes, output.name+": "+note)
		}
	}
	return nil
}

// runProbeTestBinary runs one pinned program copy and returns what it
// printed (stdout and stderr together). It first re-hashes the copy, which
// must still be the file identity names with the pinned hash. A nonzero
// exit is no error: the output says why. It is an error when the program
// cannot start, prints nothing, prints more than limit bytes (it is killed
// at the first write past the limit), or still runs at the deadline (it is
// killed then); the output so far is returned with the error. A child
// process the program left holding the output pipe is waited for only
// probeW0PipeWait after a clean exit; the run then still counts, and note
// says so.
func runProbeTestBinary(program RegistryInput, identity os.FileInfo, dir string, env, args []string, deadline time.Duration, limit int) (stream []byte, note string, err error) {
	digest, _, err := hashProbeFile(program.Path, 0, identity)
	if err != nil || digest != program.SHA256 {
		return nil, "", fmt.Errorf("the test binary copy %s no longer matches its pin", program.Path)
	}
	bounded, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	command := exec.CommandContext(bounded, program.Path, args...)
	command.Dir, command.Env = dir, env
	output := probeCodecOutput{limit: limit, onExceeded: cancel}
	command.Stdout, command.Stderr = &output, &output
	command.WaitDelay = probeW0PipeWait
	err = command.Run()
	// Reading output after Run is safe: Run returns only after the goroutines
	// copying the pipes into it have finished, also when WaitDelay closed the
	// pipes first.
	var exit *exec.ExitError
	switch {
	case output.exceeded:
		return output.data, "", fmt.Errorf("the test binary printed more than %d bytes and was killed", limit)
	case bounded.Err() != nil:
		return output.data, "", fmt.Errorf("the test binary still ran after %s and was killed", deadline)
	case errors.Is(err, exec.ErrWaitDelay) && command.ProcessState.ExitCode() == 0:
		note = "a child process kept the output pipe open"
	case err != nil && !errors.As(err, &exit):
		return output.data, "", fmt.Errorf("the test binary did not run: %w", err)
	}
	if len(output.data) == 0 {
		return nil, "", fmt.Errorf("the test binary printed nothing")
	}
	return output.data, note, nil
}

// The W-0 test run bounds: about three times the expected duration (gate 2
// on Linux reached 32,000 frames in about 45 minutes, so 60,000 frames take
// about 85 minutes; the native tests take minutes), the extra time the
// scheduler waits past a binary's own timeout before it kills it, how long
// it waits for an output pipe a leftover child process holds after a clean
// exit, and the most output a run may print (the verdict reloads each
// pinned stream with the same 64 MiB cap).
const (
	probeW0NativeTimeout = 30 * time.Minute
	probeW0ScaleTimeout  = 4 * time.Hour
	probeW0KillGrace     = 10 * time.Minute
	probeW0PipeWait      = 10 * time.Second
	probeW0StreamBytes   = 64 << 20
)

// startProbeDisplay starts one private Xephyr exactly as the .05 packet step
// 3 does: under `timeout --foreground` with the declared lease, file-size and
// core limits and nice 19, with the argv planProbeLaunch requires. The server
// is the supervisor's only child; its identity is observed and pinned before
// any segment uses it. stop ends the supervisor (TERM, then kill after 15 s)
// and requires the display socket to be gone.
func startProbeDisplay(declared ProbeSegmentDisplay) (ProbeX11Spec, func() error, error) {
	spec := ProbeX11Spec{Display: declared.Display, Authority: declared.Authority, ServerProgram: declared.ServerProgram}
	number := strings.TrimPrefix(declared.Display, ":")
	socket := "/tmp/.X11-unix/X" + number
	for _, path := range []string{socket, "/tmp/.X" + number + "-lock"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return spec, nil, fmt.Errorf("private display %s is already in use", declared.Display)
		}
	}
	for _, input := range []RegistryInput{declared.Authority, declared.ServerProgram} {
		info, err := os.Lstat(input.Path)
		if err == nil {
			var digest string
			digest, _, err = hashProbeFile(input.Path, 0, info)
			if err == nil && (digest != input.SHA256 || info.Size() != input.Size) {
				err = fmt.Errorf("hash differs")
			}
		}
		if err != nil {
			return spec, nil, fmt.Errorf("display input %s: %w", input.Path, err)
		}
	}
	argv := probeXephyrArgv(declared.ServerProgram.Path, declared.Display, declared.Authority.Path)
	supervisor := exec.Command("/usr/bin/timeout", append([]string{"--foreground", "--signal=TERM", "--kill-after=5s", strconv.Itoa(declared.LeaseSeconds), "/usr/bin/prlimit", "--fsize=8388608:8388608", "--core=0:0", "/usr/bin/nice", "-n", "19"}, argv...)...)
	if err := supervisor.Start(); err != nil {
		return spec, nil, err
	}
	waited := make(chan struct{})
	go func() {
		_ = supervisor.Wait()
		close(waited)
	}()
	stop := func() error {
		_ = supervisor.Process.Signal(syscall.SIGTERM)
		select {
		case <-waited:
		case <-time.After(15 * time.Second):
			_ = supervisor.Process.Kill()
			<-waited
		}
		if _, err := os.Lstat(socket); !os.IsNotExist(err) {
			return fmt.Errorf("private display socket remains after teardown")
		}
		return nil
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Lstat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = stop()
			return spec, nil, fmt.Errorf("private display %s did not start", declared.Display)
		}
		time.Sleep(200 * time.Millisecond)
	}
	pid := supervisor.Process.Pid
	children, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	fields := strings.Fields(string(children))
	server := 0
	if err == nil && len(fields) == 1 {
		server, err = strconv.Atoi(fields[0])
	}
	if err == nil && server > 0 {
		spec.Server, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child"}, server, nil, declared.ServerProgram.SHA256)
	}
	if err != nil || server < 1 || !slices.Equal(spec.Server.Cmdline, argv) {
		_ = stop()
		return spec, nil, fmt.Errorf("private display server identity is not the declared Xephyr: %v", err)
	}
	return spec, stop, nil
}

// observeProbeCampaignResidue lists what a finished segment must not leave
// behind (.05 Part 5 "All", port packet rule 7): any PCSX2 process, a
// listening PCSX2 PINE endpoint (observeProbeNativeResidue, per platform),
// and the profile root's pad and peer sockets.
func observeProbeCampaignResidue(profile *ProbeLifecycleProfile) ([]string, error) {
	residue, err := observeProbeNativeResidue()
	if err != nil {
		return residue, err
	}
	if profile != nil {
		for _, name := range probeRootSockets {
			if _, err := os.Lstat(filepath.Join(profile.Root, name)); !os.IsNotExist(err) {
				residue = append(residue, "socket "+filepath.Join(profile.Root, name))
			}
		}
	}
	return residue, nil
}

// probeRootSockets are the Unix sockets a Linux run binds in its profile root:
// the pad controller service and the PINE peer.
var probeRootSockets = []string{"pad.sock", "peer.sock"}

// probeLinuxSocketPathMax is the longest path a Linux Unix socket can bind:
// sun_path is 108 bytes, less its terminating NUL.
const probeLinuxSocketPathMax = 108 - 1

// checkProbeSocketPaths refuses a run root whose root sockets would not fit
// Linux's sun_path, so a long root fails at validation, before any launch,
// instead of at bind with a bare "invalid argument". Gotcha: only Linux binds
// root sockets (every Linux pad backend serves pad.sock; on Windows ViGEm uses
// pipes and PINE uses TCP), so every other goos passes unchecked.
func checkProbeSocketPaths(goos, root string) error {
	if goos != "linux" {
		return nil
	}
	for _, name := range probeRootSockets {
		if path := filepath.Join(root, name); len(path) > probeLinuxSocketPathMax {
			return fmt.Errorf("run root socket %s is %d bytes, over the %d-byte Linux Unix socket path limit: use a shorter root", path, len(path), probeLinuxSocketPathMax)
		}
	}
	return nil
}

// probeSpecSeparator and probeSpecAbsolute read a spec's paths by the
// platform it ran on, so a Windows campaign spec loads on Linux for the
// verdict.
func probeSpecSeparator(platform string) string {
	if platform == "windows" {
		return `\`
	}
	return "/"
}

func probeSpecAbsolute(platform, path string) bool {
	if platform == "windows" {
		return regexp.MustCompile(`^[A-Za-z]:\\`).MatchString(path)
	}
	return strings.HasPrefix(path, "/")
}

// probeRecordedPaths returns the lexical rules a recorded lifecycle profile's
// paths are judged by: those of the platform its segment tag names, so a
// Windows root copied back is admitted on a Linux verdict host, and the
// host's own filepath rules for an untagged profile or one recorded on this
// platform (the lifecycle refuses a segment of another platform, so a run
// always records under its host's rules). The Windows rules read the
// recorded text only: absolute is a drive letter and a backslash
// (probeSpecAbsolute), clean is path.Clean over backslash separators after
// the drive, so a forward slash is never clean. Nothing is opened or
// followed on this host.
func probeRecordedPaths(profile ProbeLifecycleProfile) (isAbs func(string) bool, clean func(string) string, join func(...string) string, base func(string) string) {
	platform := runtime.GOOS
	if profile.Segment != nil {
		platform = profile.Segment.Platform
	}
	// runtime.GOOS is a constant, so the host case cannot share the switch.
	if platform == runtime.GOOS {
		return filepath.IsAbs, filepath.Clean, filepath.Join, filepath.Base
	}
	switch platform {
	case "windows":
		slashed := func(name string) string { return strings.ReplaceAll(name, `\`, "/") }
		clean = func(name string) string {
			drive, rest := "", slashed(name)
			if probeSpecAbsolute("windows", name) {
				drive, rest = name[:2], rest[2:]
			}
			return drive + strings.ReplaceAll(path.Clean(rest), "/", `\`)
		}
		join = func(elements ...string) string {
			return clean(strings.Join(slices.DeleteFunc(slices.Clone(elements), func(element string) bool { return element == "" }), `\`))
		}
		base = func(name string) string { return path.Base(slashed(name)) }
		return func(name string) bool { return probeSpecAbsolute("windows", name) }, clean, join, base
	default:
		return path.IsAbs, path.Clean, path.Join, path.Base
	}
}

// probeStoryOrder is the built-in story order from the scenario table: the
// three recipes a story sequence runs, each carrying the card of the one
// before. The v1 sequence and the campaign spec check both follow it.
func probeStoryOrder() ([]string, error) {
	var recipeData struct {
		SequenceOrder []string `json:"sequence_order"`
	}
	if json.Unmarshal(probeScenarioData, &recipeData) != nil || len(recipeData.SequenceOrder) != 3 {
		return nil, fmt.Errorf("invalid built-in sequence order")
	}
	return recipeData.SequenceOrder, nil
}
