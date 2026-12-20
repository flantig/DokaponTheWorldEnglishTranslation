package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

// probeCriteriaData maps campaign segment kinds and journal event kinds to the
// roadmap criteria they give evidence for. Its sha256 is pinned by the campaign spec.
//
//go:embed profiles/probe/criteria.json
var probeCriteriaData []byte

// probeHookRecipeData is the .03 counter hook recipe. Spec load checks every
// segment's zone policy against it (zone credit plan 3c-pin); the same file
// is pinned by testdata/runtime-tables.json.
//
//go:embed recipes/diagnostic/probe03-d2-hook.json
var probeHookRecipeData []byte

// probeHookRecipe parses the embedded hook recipe, the one place it is
// decoded. It reads probeHookRecipeData on every call, so a test that swaps
// the bytes is seen by every caller. A parse failure is an error each caller
// must refuse on, never a reason to fall back to another image or pin.
func probeHookRecipe() (Recipes, error) {
	var recipe Recipes
	if err := json.Unmarshal(probeHookRecipeData, &recipe); err != nil {
		return Recipes{}, fmt.Errorf("embedded hook recipe: %w", err)
	}
	return recipe, nil
}

// probeHookAllowlistData is the hook recipe's allowlist file, pinned beside
// it. The verdict binds a pinned zone battery report to both by the same
// rule: the report's hashes must equal the embedded files'.
//
//go:embed recipes/diagnostic/probe03-d2-allowlist.jsonl
var probeHookAllowlistData []byte

// ProbeCriteriaMap is the parsed criteria map. Kinds and Events are keyed
// "<platform>/<kind>"; the same segment kind can serve different criteria on
// Linux and Windows. Events lists every journal event kind the controller
// writes, with the extra ids it adds; an event kind missing here is unmapped.
type ProbeCriteriaMap struct {
	Version int `json:"version"`
	// Emulators lists the program hashes a final campaign may credit (and a
	// rehearsal root must run to earn credit). Empty, every final verdict
	// refuses.
	Emulators []string `json:"emulators"`
	Criteria  []struct {
		ID       string                      `json:"id"`
		Platform string                      `json:"platform"`
		Required []ProbeCriterionRequirement `json:"required"`
		// RehearsalRequired is what a passing 1 h rehearsal root must give for
		// the criterion; empty, only the full campaign credits it.
		RehearsalRequired []ProbeCriterionRequirement `json:"rehearsal_required,omitempty"`
	} `json:"criteria"`
	Kinds  map[string][]string `json:"kinds"`
	Events map[string][]string `json:"events"`
}

// ProbeCriterionRequirement is evidence a criterion needs from passing final
// segments of one kind: a count, or one per story recipe or cohort storage
// row, and for the soak the run cap it must have reached (either bound): the
// report's controller_timing.elapsed_ns of at least MinSeconds, OR its
// frame_sampling selected_commits plus checkpoint_commits of at least MinFrames.
type ProbeCriterionRequirement struct {
	Kind       string   `json:"kind"`
	Count      int      `json:"count,omitempty"`
	Recipes    []string `json:"recipes,omitempty"`
	Cohorts    []string `json:"cohorts,omitempty"`
	MinSeconds int64    `json:"min_seconds,omitempty"`
	MinFrames  uint64   `json:"min_frames,omitempty"`
}

// ProbeSegmentTag names the campaign segment a lifecycle run belongs to. The
// platform is recorded, not taken from the replaying host, so Windows evidence
// replays on Linux with the Windows criteria.
type ProbeSegmentTag struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Platform string `json:"platform"`
}

var probeSegmentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// loadProbeCriteria parses the embedded map and checks that every listed id is
// a declared criterion of the same platform, sorted and without repeats.
func loadProbeCriteria() (ProbeCriteriaMap, error) {
	var criteria ProbeCriteriaMap
	if err := checkJSON(checkedJSON{raw: probeCriteriaData, allObjects: true, text: true, nonNull: true}); err != nil {
		return criteria, err
	}
	decoder := json.NewDecoder(bytes.NewReader(probeCriteriaData))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&criteria); err != nil {
		return criteria, err
	}
	if criteria.Version != 1 || len(criteria.Criteria) == 0 || len(criteria.Kinds) == 0 || len(criteria.Events) == 0 {
		return criteria, fmt.Errorf("unsupported criteria map version or empty table")
	}
	for _, program := range criteria.Emulators {
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(program) {
			return criteria, fmt.Errorf("criteria map emulator %q is not a sha256", program)
		}
	}
	platformOf := map[string]string{}
	for _, criterion := range criteria.Criteria {
		if criterion.ID == "" || platformOf[criterion.ID] != "" || criterion.Platform != "linux" && criterion.Platform != "windows" {
			return criteria, fmt.Errorf("criteria map criterion %q is repeated or has no platform", criterion.ID)
		}
		platformOf[criterion.ID] = criterion.Platform
	}
	for _, criterion := range criteria.Criteria {
		if len(criterion.Required) == 0 {
			return criteria, fmt.Errorf("criteria map criterion %s requires no evidence", criterion.ID)
		}
		for _, required := range criterion.Required {
			if !slices.Contains(criteria.Kinds[criterion.Platform+"/"+required.Kind], criterion.ID) || required.Count < 1 && len(required.Recipes) == 0 && len(required.Cohorts) == 0 {
				return criteria, fmt.Errorf("criteria map criterion %s requires %s evidence that kind does not give", criterion.ID, required.Kind)
			}
		}
		if err := checkProbeRehearsalRequired(criterion.ID, criterion.Required, criterion.RehearsalRequired); err != nil {
			return criteria, err
		}
	}
	for _, table := range []map[string][]string{criteria.Kinds, criteria.Events} {
		for key, ids := range table {
			platform, kind, found := strings.Cut(key, "/")
			if !found || platform != "linux" && platform != "windows" || kind == "" || ids == nil || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
				return criteria, fmt.Errorf("criteria map entry %q is not a sorted platform list", key)
			}
			for _, id := range ids {
				if platformOf[id] != platform {
					return criteria, fmt.Errorf("criteria map entry %q names %q from another platform", key, id)
				}
			}
		}
	}
	return criteria, nil
}

// checkProbeRehearsalRequired keeps a bad map from crediting the long legs
// from a 1 h run: a criterion that needs stories takes no rehearsal entries
// (R3), and each entry is neither a soak nor a story (R2) and deep-equals one
// of the criterion's own required entries (R1), so it is never looser.
func checkProbeRehearsalRequired(id string, required, rehearsal []ProbeCriterionRequirement) error {
	stories := slices.ContainsFunc(required, func(entry ProbeCriterionRequirement) bool { return entry.Kind == "story" })
	if stories && len(rehearsal) != 0 {
		return fmt.Errorf("criteria map criterion %s needs stories, so no rehearsal credits it", id)
	}
	for _, entry := range rehearsal {
		if entry.Kind == "soak" || entry.Kind == "story" {
			return fmt.Errorf("criteria map criterion %s takes %s evidence from a rehearsal", id, entry.Kind)
		}
		if !slices.ContainsFunc(required, func(full ProbeCriterionRequirement) bool { return reflect.DeepEqual(full, entry) }) {
			return fmt.Errorf("criteria map criterion %s has a rehearsal %s entry that is not one of its required entries", id, entry.Kind)
		}
	}
	return nil
}

// union returns the sorted criteria for one segment and, when event is not
// empty, one journal event kind: the segment kind's ids plus the event's extra
// ids. An unknown segment kind is an error. An unmapped event kind returns the
// segment's ids with mapped false, so publication proceeds and the verdict
// fails closed on it.
func (criteria ProbeCriteriaMap) union(segment ProbeSegmentTag, event string) (ids []string, mapped bool, err error) {
	if !probeSegmentIDPattern.MatchString(segment.ID) {
		return nil, false, fmt.Errorf("campaign segment id %q is not a plain name", segment.ID)
	}
	kindIDs, known := criteria.Kinds[segment.Platform+"/"+segment.Kind]
	if !known {
		return nil, false, fmt.Errorf("campaign segment kind %s/%s is not in the criteria map", segment.Platform, segment.Kind)
	}
	ids = slices.Clone(kindIDs)
	if event == "" {
		return ids, true, nil
	}
	extra, mapped := criteria.Events[segment.Platform+"/"+event]
	ids = append(ids, extra...)
	slices.Sort(ids)
	return slices.Compact(ids), mapped, nil
}

// stamp tags a new journal with its segment. It builds every event kind's
// splice once (json.Marshal of the tag values, never a map round trip of the
// event), so publishProbeEvent only appends bytes. A journal is stamped at most
// once, before its first event.
func (journal *ProbeEventJournal) stamp(segment ProbeSegmentTag) error {
	if journal.Segment != nil || len(journal.Events) != 0 {
		return fmt.Errorf("event journal is already tagged or has events")
	}
	criteria, err := loadProbeCriteria()
	if err != nil {
		return err
	}
	ids, _, err := criteria.union(segment, "")
	if err != nil {
		return err
	}
	segmentJSON, _ := json.Marshal(segment)
	splice := func(ids []string) []byte {
		idsJSON, _ := json.Marshal(ids)
		return slices.Concat([]byte(`,"segment":`), segmentJSON, []byte(`,"criteria":`), idsJSON)
	}
	journal.tags = map[string][]byte{"": splice(ids)}
	prefix := segment.Platform + "/"
	for key := range criteria.Events {
		if event, found := strings.CutPrefix(key, prefix); found {
			eventIDs, _, _ := criteria.union(segment, event)
			journal.tags[event] = splice(eventIDs)
		}
	}
	journal.Segment, journal.Criteria = &segment, ids
	return nil
}

// verdictProbeCriteria is -probe-criteria-verdict over one campaign root per
// platform, judged where the roots now are: every recorded path is read
// relative to its root, and nothing depends on the live host. It fails
// closed (error) when a spec does not load, pins another criteria map, an
// index output no longer matches its hash, the index names a segment the
// spec lacks or was written for another spec, a root's entries were written
// by different controllers, the roots were built from different or modified
// source revisions, a final root's program is not a pinned emulator or its
// controller has no clean revision, or a journal holds an event kind missing
// from the map. Otherwise each segment
// is re-checked from its pinned outputs with the same checkProbeSegment the
// scheduler used; its status is the worse of that and the recorded one.
// The run-time profile must be the spec's with only the scheduler's fields
// filled in, a story's card must be the carry of the story before it, a
// skipped segment must name a dependency that did not pass, and every step,
// receipt and journal line must carry the segment's tags. A criterion FAILs
// when a final segment serving it failed, and PASSes only when the passing
// final segments meet its required evidence; otherwise it is UNKNOWN. The
// .03 tripwire leg (judgeProbeZoneCoverage) also FAILs the criteria the
// zone trip event serves on a journaled trip or a tripped watch step, and
// leaves them UNKNOWN when any watch step is not credited clean; it reads
// every segment, a rehearsal's too. Roots never mix purposes. Segments are
// judged first and credited second: a rehearsal root credits only through
// its gate (gateProbeRehearsal), never from a soak or story, and only the
// rows with rehearsal_required, the rest held UNKNOWN. A -stop-after line
// must be the last in spec order and only on a rehearsal; the segments after
// it are UNKNOWN with the stop named.
func verdictProbeCriteria(roots []string) (ProbeCriteriaVerdict, error) {
	verdict := ProbeCriteriaVerdict{Version: 1, CriteriaSHA256: fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData)), Roots: roots, Inputs: []ProbeVerdictInput{}, Segments: []ProbeSegmentOutcome{}, Criteria: []ProbeCriterionOutcome{}, Limits: "Recorded campaign evidence only: the verdict re-checks pinned outputs and tags where the roots now are; it does not rerun any segment or observe live processes."}
	criteria, err := loadProbeCriteria()
	if err != nil {
		return verdict, err
	}
	if len(roots) < 1 || len(roots) > 2 {
		return verdict, fmt.Errorf("criteria verdict takes one or two campaign roots")
	}
	servedBy := map[string][]ProbeSegmentOutcome{}  // final segments per criterion
	zoneLeg := map[string]*ProbeSegmentVerdict{}    // the .03 tripwire leg per criterion
	credited := map[string][]probeCreditedSegment{} // passing final segments per platform
	platforms := map[string]bool{}
	// One controller per root; across roots (Linux and Windows builds differ)
	// one clean source revision.
	controllers := []ProbeCampaignController{}
	judgedRoots := []probeJudgedRoot{}
	for _, root := range roots {
		raw, err := readInput(filepath.Join(root, "sequence.pending.json"), 4<<20)
		if err != nil {
			return verdict, err
		}
		var spec ProbeSequenceSpec
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&spec); err != nil {
			return verdict, err
		}
		if err := checkProbeCampaignSpec(spec); err != nil {
			return verdict, err
		}
		if platforms[spec.Platform] {
			return verdict, fmt.Errorf("criteria verdict takes one campaign root per platform")
		}
		platforms[spec.Platform] = true
		indexRaw, err := readInput(filepath.Join(root, "campaign-index.jsonl"), 16<<20)
		if err != nil && !os.IsNotExist(err) {
			return verdict, err
		}
		specSHA := fmt.Sprintf("%x", sha256.Sum256(raw))
		input := ProbeVerdictInput{Root: root, Platform: spec.Platform, Purpose: spec.Purpose, SpecSHA256: specSHA, IndexSHA256: fmt.Sprintf("%x", sha256.Sum256(indexRaw)), ReleaseImageSHA256: spec.ReleaseImageSHA256, HookImageSHA256: spec.HookImageSHA256}
		// One event per verdict: a rehearsal and a final campaign never share
		// one, so a 1 h credit can never pass for a campaign credit.
		if len(verdict.Inputs) != 0 && verdict.Inputs[0].Purpose != input.Purpose {
			return verdict, fmt.Errorf("the campaign roots mix a rehearsal and a final campaign")
		}
		// Both machines run the same game images (plan 5.3).
		if len(verdict.Inputs) != 0 && (verdict.Inputs[0].ReleaseImageSHA256 != input.ReleaseImageSHA256 || verdict.Inputs[0].HookImageSHA256 != input.HookImageSHA256) {
			return verdict, fmt.Errorf("the two campaign roots pin different game images")
		}
		verdict.Event = "campaign"
		if spec.Purpose != "final" {
			verdict.Event = "rehearsal-1h"
		}
		verdict.Inputs = append(verdict.Inputs, input)
		if spec.Purpose == "final" && !slices.Contains(criteria.Emulators, spec.ProgramSHA256) {
			return verdict, fmt.Errorf("final campaign program %s is not a pinned emulator in the criteria map", spec.ProgramSHA256)
		}
		var controller *ProbeCampaignController
		entries := map[string]ProbeCampaignIndexEntry{}
		for line := range bytes.SplitSeq(bytes.TrimSuffix(indexRaw, []byte{'\n'}), []byte{'\n'}) {
			if len(line) == 0 {
				continue
			}
			var entry ProbeCampaignIndexEntry
			decoder := json.NewDecoder(bytes.NewReader(line))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&entry); err != nil {
				return verdict, fmt.Errorf("campaign index line: %w", err)
			}
			if _, repeated := entries[entry.Segment.ID]; repeated || entry.Version != 1 || entry.Segment.Platform != spec.Platform {
				return verdict, fmt.Errorf("campaign index repeats segment %s or names another platform", entry.Segment.ID)
			}
			if entry.SpecSHA256 != specSHA {
				return verdict, fmt.Errorf("campaign index segment %s was written for another spec", entry.Segment.ID)
			}
			if controller == nil {
				controller = &entry.Controller
				controllers = append(controllers, entry.Controller)
			} else if entry.Controller != *controller {
				return verdict, fmt.Errorf("campaign index segment %s was run by another controller", entry.Segment.ID)
			}
			entries[entry.Segment.ID] = entry
		}
		// A -stop-after line ends a rehearsal: no segment after it in spec order
		// may have a line, and a final root may not stop early at all.
		stoppedAt, stopped, stopHalted := len(spec.Segments), "", false
		for position, segment := range spec.Segments {
			entry, ran := entries[segment.ID]
			if ran && stopped != "" {
				return verdict, fmt.Errorf("campaign index continues after segment %s, where the run stopped", stopped)
			}
			if ran && entry.Run.StopAfter {
				stoppedAt, stopped = position, segment.ID
				stopHalted = entry.Run.Halt != ""
			}
		}
		if stopped != "" && spec.Purpose == "final" {
			return verdict, fmt.Errorf("campaign index segment %s stopped the run early (-stop-after), which only a rehearsal may do", stopped)
		}
		known := map[string]bool{}
		judged := map[string]ProbeSegmentOutcome{}
		loaded := map[string]ProbeSegmentRun{}
		for position, segment := range spec.Segments {
			known[segment.ID] = true
			tag := ProbeSegmentTag{ID: segment.ID, Kind: segment.Kind, Platform: spec.Platform}
			outcome := ProbeSegmentOutcome{Root: root, Segment: tag, Status: "UNKNOWN", Reasons: []string{"segment did not run"}}
			if position > stoppedAt && !stopHalted {
				outcome.Reasons = []string{"segment did not run: the run stopped after " + stopped + " (-stop-after)"}
			}
			if entry, ran := entries[segment.ID]; ran {
				if entry.Segment != tag {
					return verdict, fmt.Errorf("campaign index segment %s differs from the spec", segment.ID)
				}
				outcome.Reasons = nil
				checked := ProbeSegmentVerdict{Status: "PASS"}
				run, err := loadProbeSegmentRun(criteria, spec, segment, root, entry, &outcome, &checked)
				if err != nil {
					return verdict, err
				}
				loaded[segment.ID] = run
				if run.ZoneBattery != nil {
					counts := countProbeZoneBattery(*run.ZoneBattery)
					outcome.ZoneBatteryCounts = &counts
				}
				recomputed := checkProbeSegment(spec.Platform, segment, run)
				checked.add(recomputed.Status, "")
				checked.Reasons = append(checked.Reasons, recomputed.Reasons...)
				for _, reason := range bindProbeSegmentRun(spec, segment, tag, run, entries, loaded, judged) {
					checked.add("FAIL", reason)
				}
				// The worse of the recomputed and the recorded status, with
				// every reason once, sorted so the output is deterministic.
				switch entry.Verdict.Status {
				case "PASS", "UNKNOWN", "FAIL":
					checked.add(entry.Verdict.Status, "")
				default:
					checked.add("FAIL", "the index records no segment status")
				}
				outcome.Status = checked.Status
				outcome.Reasons = slices.Compact(slices.Sorted(slices.Values(slices.Concat(checked.Reasons, entry.Verdict.Reasons))))
			}
			// Every segment with a zone policy is judged for the tripwire leg,
			// a rehearsal's too: a trip anywhere still FAILs .03.
			if declared := segment.Profile; declared != nil && declared.Policy != nil && declared.Policy.Zone != nil {
				outcome.ZoneSteps = judgeProbeZoneCoverage(*declared, loaded[segment.ID].Report, outcome.Status)
			}
			judged[segment.ID] = outcome
		}
		for id := range entries {
			if !known[id] {
				return verdict, fmt.Errorf("campaign index names segment %s, which the spec lacks", id)
			}
		}
		if controller != nil && spec.Purpose == "final" && (controller.Revision == "" || controller.Modified) {
			return verdict, fmt.Errorf("final campaign controller needs a clean source revision")
		}
		gate := gateProbeRehearsal(criteria, spec, entries, judged, controller, stopped)
		judgedRoots = append(judgedRoots, probeJudgedRoot{spec: spec, judged: judged, loaded: loaded, gate: gate})
	}
	if len(controllers) == 2 && (controllers[0].Revision == "" || controllers[0].Modified || controllers[1].Modified || controllers[0].Revision != controllers[1].Revision) {
		const reason = "the campaign roots were run from different or modified source revisions"
		if verdict.Event == "campaign" {
			return verdict, errors.New(reason)
		}
		for index := range judgedRoots {
			judgedRoots[index].gate = cmp.Or(judgedRoots[index].gate, reason)
		}
	}
	// The credit step: each root's outcomes in spec order, its gate deciding
	// which serve criteria; the tripwire leg reads every outcome.
	for index, root := range judgedRoots {
		verdict.Inputs[index].Credit = root.credit()
		for _, segment := range root.spec.Segments {
			outcome := root.judged[segment.ID]
			outcome.NonCredit = root.spec.Purpose != "final" && (root.gate != "" || segment.Kind == "soak" || segment.Kind == "story")
			verdict.Segments = append(verdict.Segments, outcome)
			// A trip or a watch step not credited clean reaches the criteria the
			// trip event serves (.03, windows.05), whatever the segment's own
			// criterion: a story keeps its .06 (zone credit plan 3e, M8).
			for _, id := range criteria.Events[root.spec.Platform+"/go-zone-tripwire"] {
				if zoneLeg[id] == nil {
					zoneLeg[id] = &ProbeSegmentVerdict{Status: "PASS"}
				}
				for _, eventID := range outcome.ZoneTripEvents {
					zoneLeg[id].add("FAIL", fmt.Sprintf("segment %s journaled zone trip event %d", segment.ID, eventID))
				}
				for _, step := range outcome.ZoneSteps {
					if step.Status != "PASS" {
						zoneLeg[id].add(step.Status, fmt.Sprintf("segment %s step %d: %s", segment.ID, step.Step, step.Reason))
					}
				}
			}
			if outcome.NonCredit {
				continue
			}
			ids, _, _ := criteria.union(outcome.Segment, "")
			for _, id := range ids {
				servedBy[id] = append(servedBy[id], outcome)
			}
			if outcome.Status == "PASS" {
				credited[root.spec.Platform] = append(credited[root.spec.Platform], probeCreditedSegment{segment.Kind, root.loaded[segment.ID]})
			}
		}
	}
	verdict.Status = "PASS"
	for _, criterion := range criteria.Criteria {
		outcome := ProbeCriterionOutcome{ID: criterion.ID, Status: "PASS", Segments: []string{}}
		for _, segment := range servedBy[criterion.ID] {
			outcome.Segments = append(outcome.Segments, segment.Segment.ID)
			switch {
			case segment.Status == "FAIL":
				outcome.Status, outcome.Reason = "FAIL", "segment "+segment.Segment.ID+" failed"
			case segment.Status != "PASS" && outcome.Status == "PASS":
				outcome.Status, outcome.Reason = "UNKNOWN", "segment "+segment.Segment.ID+" did not pass"
			}
		}
		// The tripwire leg can only lower a criterion, by the ranking
		// ProbeSegmentVerdict.add keeps (a FAIL beats any other status, an
		// UNKNOWN only a PASS); its reason follows the criterion's own.
		if leg := zoneLeg[criterion.ID]; leg != nil && len(leg.Reasons) != 0 {
			lowered := ProbeSegmentVerdict{Status: outcome.Status}
			if outcome.Reason != "" {
				lowered.Reasons = []string{outcome.Reason}
			}
			lowered.add(leg.Status, "zone tripwire: "+strings.Join(leg.Reasons, "; "))
			outcome.Status, outcome.Reason = lowered.Status, strings.Join(lowered.Reasons, "; ")
		}
		// A 1 h verdict holds the rows only the full campaign can serve, before
		// any PASS path, and judges the rest by their rehearsal entries.
		required := criterion.Required
		if verdict.Event == "rehearsal-1h" {
			required = criterion.RehearsalRequired
		}
		switch {
		case outcome.Status != "PASS":
		case len(required) == 0:
			outcome.Status, outcome.Reason = "UNKNOWN", "held for the full campaign (soak or stories)"
		default:
			if missing := missingProbeEvidence(required, credited[criterion.Platform]); missing != "" {
				outcome.Status, outcome.Reason = "UNKNOWN", missing
			}
		}
		// The pinned zone battery's counts lead the line of every criterion
		// a diagnostic-03 segment serves (owner decision 2026-12-07).
		for _, segment := range servedBy[criterion.ID] {
			if counts := segment.ZoneBatteryCounts; counts != nil {
				outcome.Reason = strings.TrimSuffix(counts.String()+"; "+outcome.Reason, "; ")
			}
		}
		switch {
		case outcome.Status == "FAIL":
			verdict.Status = "FAIL"
		case outcome.Status == "UNKNOWN" && verdict.Status == "PASS":
			verdict.Status = "UNKNOWN"
		}
		verdict.Criteria = append(verdict.Criteria, outcome)
	}
	return verdict, nil
}

// probeJudgedRoot is one root after the judging pass: its outcomes and loaded
// runs by segment id, and the first reason its rehearsal gate refuses credit
// ("" for a final root or a rehearsal that credits).
type probeJudgedRoot struct {
	spec   ProbeSequenceSpec
	judged map[string]ProbeSegmentOutcome
	loaded map[string]ProbeSegmentRun
	gate   string
}

// credit is the root's ProbeVerdictInput.Credit.
func (root probeJudgedRoot) credit() string {
	switch {
	case root.spec.Purpose == "final":
		return "campaign"
	case root.gate != "":
		return "none: " + root.gate
	}
	return "rehearsal-1h"
}

// gateProbeRehearsal returns why a rehearsal root credits nothing, or "" when
// it may: it ran every spec segment, with no -stop-after, no halt and no
// FAIL, every segment but a soak or story PASSed, and its program is pinned
// and its controller revision clean. A final root returns "": its program
// and controller are hard errors elsewhere. The cross-root revision check is
// the caller's, after both roots are judged.
func gateProbeRehearsal(criteria ProbeCriteriaMap, spec ProbeSequenceSpec, entries map[string]ProbeCampaignIndexEntry, judged map[string]ProbeSegmentOutcome, controller *ProbeCampaignController, stopped string) string {
	if spec.Purpose == "final" {
		return ""
	}
	if stopped != "" {
		return "stopped after " + stopped
	}
	for _, segment := range spec.Segments {
		if entry, ran := entries[segment.ID]; ran && entry.Run.Halt != "" {
			return "halted at " + segment.ID
		}
	}
	for _, segment := range spec.Segments {
		status := judged[segment.ID].Status
		if _, ran := entries[segment.ID]; !ran {
			return "segment " + segment.ID + " has no index line"
		}
		if status == "FAIL" {
			return "segment " + segment.ID + " failed"
		}
		if status != "PASS" && segment.Kind != "soak" && segment.Kind != "story" {
			return "segment " + segment.ID + " did not pass"
		}
	}
	if !slices.Contains(criteria.Emulators, spec.ProgramSHA256) {
		return "program " + spec.ProgramSHA256 + " is not a pinned emulator"
	}
	if controller == nil || controller.Revision == "" || controller.Modified {
		return "the controller has no clean source revision"
	}
	return ""
}

// judgeProbeZoneCoverage judges each watch step a segment declares for the
// .03 tripwire leg (zone credit plan 3b, N7). A tripped step FAILs. A clean
// step counts only when its segment passed: the segment check already
// proves each step ended the way the segment expects (the canonical expect,
// lifecycle-b's planned stall, checkLifecycleC's proof that the exit was the
// injected fault), so a clean step that ended any other way is UNKNOWN.
// Strict COMPLETED is not the test, because the b and c watch steps never
// complete by design. A step that did not run, carries no zone summary or
// reads unknown is UNKNOWN: silence never counts as protection.
func judgeProbeZoneCoverage(declared ProbeLifecycleProfile, report *ProbeLifecycleReport, segmentStatus string) []ProbeZoneCoverage {
	coverage := []ProbeZoneCoverage{}
	for index, request := range declared.Requests {
		if request.Operation != "watch" {
			continue
		}
		judged := ProbeZoneCoverage{Step: index + 1, Status: "UNKNOWN"}
		var step *ProbeLifecycleStep
		if report != nil && index < len(report.Steps) {
			step = &report.Steps[index]
		}
		switch {
		case step == nil:
			judged.Reason = "the watch step did not run"
		case step.Zone == nil:
			judged.Reason = "the watch step has no zone summary"
		case step.Zone.Result == "tripped":
			judged.Status, judged.Reason = "FAIL", "the zone tripped"
		case step.Zone.Result != "clean":
			judged.Reason = "the zone result is " + step.Zone.Result + ": " + step.Zone.Reason
		case segmentStatus != "PASS":
			judged.Reason = "clean, but the segment did not pass, so the step's end is not proven to be the planned one"
		default:
			judged.Status = "PASS"
		}
		if step != nil && step.Zone != nil {
			judged.ComparedPolls = step.Zone.Compared
		}
		coverage = append(coverage, judged)
	}
	return coverage
}

// probeCreditedSegment is a passing final segment as the requirements read it.
type probeCreditedSegment struct {
	kind string
	run  ProbeSegmentRun
}

// missingProbeEvidence names the first requirement the passing final
// segments do not meet, or returns "" when all are met. A soak meets a length
// bound by elapsed time OR by selected plus checkpoint frames, which the soak
// check has tied to the frames it verified.
func missingProbeEvidence(required []ProbeCriterionRequirement, passed []probeCreditedSegment) string {
	for _, requirement := range required {
		count := 0
		seen := map[string]bool{}
		for _, segment := range passed {
			if segment.kind != requirement.Kind {
				continue
			}
			// Only the length rule reads the report and only recipes and cohorts
			// read the profile: a bundle assembly or a rig has neither and
			// still counts.
			profile, report := segment.run.Profile, segment.run.Report
			if requirement.MinSeconds != 0 || requirement.MinFrames != 0 {
				if report == nil {
					continue
				}
				elapsed := report.Timing != nil && report.Timing.ElapsedNS >= requirement.MinSeconds*int64(time.Second)
				framed := report.Frames != nil && report.Frames.SelectedCommits+report.Frames.CheckpointCommits >= requirement.MinFrames
				if !elapsed && !framed {
					continue
				}
			}
			count++
			if profile != nil && profile.Scenario != nil {
				seen[profile.Scenario.Recipe] = true
			}
			if profile != nil && profile.Storage != nil {
				seen[profile.Storage.ID] = true
			}
		}
		if count < requirement.Count {
			return fmt.Sprintf("needs %d passing %s segments, has %d", requirement.Count, requirement.Kind, count)
		}
		for _, name := range slices.Concat(requirement.Recipes, requirement.Cohorts) {
			if !seen[name] {
				return fmt.Sprintf("needs a passing %s segment for %s", requirement.Kind, name)
			}
		}
	}
	return ""
}

// loadPinnedProbeFile reads path within probeVerdictReadBytes and checks that
// its exact byte count and SHA-256 match input.
func loadPinnedProbeFile(path string, input *RegistryInput) ([]byte, error) {
	raw, err := readInput(path, probeVerdictReadBytes)
	if err != nil || int64(len(raw)) != input.Size || fmt.Sprintf("%x", sha256.Sum256(raw)) != input.SHA256 {
		return nil, fmt.Errorf("campaign index output differs from its hash: %s", path)
	}
	return raw, nil
}

// parseProbeZoneBattery strictly decodes a pinned zone battery report and
// verifies it ran the embedded hook recipe and allowlist on releaseImageSHA256
// at expectedRevision with no unpinnable reason.
func parseProbeZoneBattery(raw []byte, path, releaseImageSHA256, expectedRevision string) (ZoneBatteryReport, error) {
	var battery ZoneBatteryReport
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&battery); err != nil {
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s: %w", path, err)
	}
	switch {
	case battery.UnpinnableReason != "":
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s is marked unpinnable: %s", path, battery.UnpinnableReason)
	case battery.RecipeSHA256 != fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData)):
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s ran another hook recipe", path)
	case battery.AllowlistSHA256 != fmt.Sprintf("%x", sha256.Sum256(probeHookAllowlistData)):
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s ran another allowlist", path)
	case battery.SourceSHA256 != releaseImageSHA256:
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s ran on %s, not the release image", path, battery.SourceSHA256)
	case battery.BatteryRevision == "" || battery.BatteryRevision != expectedRevision:
		return ZoneBatteryReport{}, fmt.Errorf("zone battery report %s was built from revision %q, not the campaign's %q", path, battery.BatteryRevision, expectedRevision)
	}
	return battery, nil
}

// loadProbeZoneBattery reads a pinned zone battery report from disk and
// validates it against releaseImageSHA256 and expectedRevision.
func loadProbeZoneBattery(input *RegistryInput, releaseImageSHA256, expectedRevision string) (ZoneBatteryReport, error) {
	if input == nil || input.Path == "" || input.SHA256 == "" {
		return ZoneBatteryReport{}, fmt.Errorf("spec pins no zone battery report")
	}
	raw, err := loadPinnedProbeFile(input.Path, input)
	if err != nil {
		return ZoneBatteryReport{}, err
	}
	return parseProbeZoneBattery(raw, input.Path, releaseImageSHA256, expectedRevision)
}

// probeCampaignSchedulesKind reports whether any segment scheduled to run
// before or including stopAfter matches kind.
func probeCampaignSchedulesKind(segments []ProbeSegmentSpec, stopAfter, kind string) bool {
	for _, segment := range segments {
		if segment.Kind == kind {
			return true
		}
		if stopAfter != "" && segment.ID == stopAfter {
			break
		}
	}
	return false
}

// loadProbeSegmentRun reloads one index entry where its root now is: every
// pinned output must still match its hash (outputs read whole are bounded
// by probeVerdictReadBytes; evidence is verified by a streaming hash and
// kept in run.evidence for the soak check); the profile, report, fault,
// qualifier and Windows rig evidence are loaded into the run; receipts and
// the journal must carry the segment's tags (mis-tagged journal events are
// listed in the outcome), and what it finds goes into checked. A kind that
// writes events without a pinned journal is UNKNOWN.
func loadProbeSegmentRun(criteria ProbeCriteriaMap, spec ProbeSequenceSpec, segment ProbeSegmentSpec, root string, entry ProbeCampaignIndexEntry, outcome *ProbeSegmentOutcome, checked *ProbeSegmentVerdict) (ProbeSegmentRun, error) {
	run := entry.Run
	run.recordedRoot, run.localRoot = spec.Root, root
	tag := entry.Segment
	want, _, _ := criteria.union(tag, "")
	pinned := func(input *RegistryInput) ([]byte, error) {
		return loadPinnedProbeFile(run.localPath(input.Path), input)
	}
	for _, output := range []struct {
		input  *RegistryInput
		target any
	}{{entry.Profile, &run.Profile}, {entry.Report, &run.Report}, {entry.Fault, &run.Fault}, {entry.Qualifier, &run.Qualifier}, {entry.Preflight, &run.Preflight}} {
		if output.input == nil {
			continue
		}
		raw, err := pinned(output.input)
		if err != nil {
			return run, err
		}
		if err := json.Unmarshal(raw, output.target); err != nil {
			return run, fmt.Errorf("campaign index output %s: %w", output.input.Path, err)
		}
	}
	// A diagnostic-03 run is judged with the spec's pinned zone battery
	// report (plan section 5, option B), which must be the battery's run
	// of the embedded hook recipe and allowlist on the spec's release
	// image, built from the source revision this campaign's controller
	// ran: anything else is refused like any other pinned input that does
	// not match.
	// checkProbeCampaignSpec has refused a diagnostic-03 spec without it.
	if tag.Kind == "diagnostic-03" {
		raw, err := pinned(spec.ZoneBattery)
		if err != nil {
			return run, err
		}
		battery, err := parseProbeZoneBattery(raw, spec.ZoneBattery.Path, spec.ReleaseImageSHA256, entry.Controller.Revision)
		if err != nil {
			return run, err
		}
		run.ZoneBattery = &battery
	}
	// The Windows rig runs the pinned test binary itself; its framed
	// test2json output, pinned as <id>.native-tests.txt and
	// <id>.scale-test.txt, is judged as it is.
	for _, output := range []struct {
		input  *RegistryInput
		stream *[]byte
	}{{entry.NativeTests, &run.NativeTests}, {entry.ScaleTest, &run.ScaleTest}} {
		if output.input == nil {
			continue
		}
		raw, err := pinned(output.input)
		if err != nil {
			return run, err
		}
		*output.stream = raw
	}
	run.evidence = map[string]RegistryInput{}
	// A Windows rig's owner confirmations come from the pinned
	// owner-confirm.json at the campaign root, not from the index line
	// alone, which must agree with it; any other or a second one is FAIL.
	// Its test binary copy, <root>/<id>.test.exe, must be pinned once and be
	// the spec's test binary: a missing copy is UNKNOWN, another or a second
	// one FAIL.
	windowsRig := tag.Kind == "rig" && tag.Platform == "windows"
	indexed := run.OwnerConfirmed
	run.OwnerConfirmed = nil
	confirmPath, confirmed := filepath.Join(root, "owner-confirm.json"), false
	copyPath, copies := filepath.Join(root, tag.ID+".test.exe"), 0
	// Evidence is verified by a streaming hash, so a soak's large logs and
	// frames.csv are never loaded here; only owner-confirm.json is read.
	for _, input := range entry.Evidence {
		local := run.localPath(input.Path)
		if found, err := pinProbeOutput(local); err != nil || found == nil || found.Size != input.Size || found.SHA256 != input.SHA256 {
			return run, fmt.Errorf("campaign index output differs from its hash: %s", local)
		}
		run.evidence[local] = input
		switch {
		case !windowsRig:
		case local == copyPath:
			copies++
			binary := segment.TestBinary
			if copies > 1 || binary == nil || input.SHA256 != binary.SHA256 || input.Size != binary.Size {
				checked.add("FAIL", "the index pins another or a second test binary copy: "+input.Path)
			}
		case filepath.Base(local) != "owner-confirm.json":
		case local != confirmPath || confirmed:
			checked.add("FAIL", "the index pins another or a second owner-confirm.json: "+input.Path)
		default:
			raw, err := pinned(&input)
			if err != nil {
				return run, err
			}
			if run.OwnerConfirmed, err = decodeProbeOwnerConfirm(raw); err != nil {
				return run, fmt.Errorf("campaign index output %s: %w", input.Path, err)
			}
			confirmed = true
		}
	}
	if !slices.Equal(indexed, run.OwnerConfirmed) {
		checked.add("FAIL", "the index owner confirmations differ from the pinned owner-confirm.json")
	}
	if windowsRig && copies == 0 {
		checked.add("UNKNOWN", "the index pins no test binary copy")
	}
	// A clean rig leaves no process behind, so a leftover child that held a
	// test run's output pipe keeps a final rig from passing. A rehearsal
	// only reports it.
	for _, note := range run.TestRunNotes {
		if spec.Purpose == "final" {
			checked.add("UNKNOWN", note)
		} else {
			checked.add("PASS", note)
		}
	}
	// The checks read every startup and cleanup receipt in the run root, so
	// each must be one the index pinned; so must a soak's frames.csv and
	// emulator logs (a missing live log is the soak check's own UNKNOWN).
	if run.Profile != nil {
		local := run.localPath(run.Profile.Root)
		startups, _ := filepath.Glob(filepath.Join(local, "startup-epoch-*.json"))
		cleanups, _ := filepath.Glob(filepath.Join(local, "cleanup-epoch-*.json"))
		for _, path := range slices.Concat(startups, cleanups) {
			if _, ok := run.evidence[path]; !ok {
				checked.add("FAIL", "receipt "+filepath.Base(path)+" is not pinned in the index")
			}
		}
		if tag.Kind == "soak" {
			outputs := probeEmulogFiles(local)
			if _, err := os.Lstat(filepath.Join(local, "frames.csv")); err == nil {
				outputs = append(outputs, filepath.Join(local, "frames.csv"))
			}
			for _, path := range outputs {
				if _, ok := run.evidence[path]; !ok {
					checked.add("FAIL", "soak output "+filepath.Base(path)+" is not pinned in the index")
				}
			}
		}
	}
	if entry.Carry != nil {
		if _, err := pinned(entry.Carry); err != nil {
			return run, err
		}
	}
	for _, receipt := range entry.Receipts {
		raw, err := pinned(&receipt)
		if err != nil {
			return run, err
		}
		if !strings.HasSuffix(receipt.Path, ".pending.json") && !strings.HasSuffix(receipt.Path, ".complete.json") {
			continue
		}
		var tagged struct {
			Segment  *ProbeSegmentTag `json:"segment"`
			Criteria []string         `json:"criteria"`
		}
		if json.Unmarshal(raw, &tagged) != nil || tagged.Segment == nil || *tagged.Segment != tag || !slices.Equal(tagged.Criteria, want) {
			checked.add("FAIL", "receipt "+filepath.Base(run.localPath(receipt.Path))+" is not tagged with its segment")
		}
	}
	if run.Report != nil {
		for _, step := range run.Report.Steps {
			if step.Segment == nil || *step.Segment != tag || !slices.Equal(step.Criteria, want) {
				checked.add("FAIL", "step "+step.Request.Nonce+" is not tagged with its segment")
			}
			if step.Request.Operation == "recover" && step.Status == "COMPLETED" {
				outcome.Recoveries = append(outcome.Recoveries, step.Request.Nonce)
			}
		}
	}
	if entry.Journal == nil {
		if run.Report != nil && probeSegmentJournaled[tag.Kind] {
			checked.add("UNKNOWN", "the segment left no event journal")
		}
		return run, nil
	}
	journal, err := pinned(entry.Journal)
	if err != nil {
		return run, err
	}
	for line := range bytes.SplitSeq(bytes.TrimSuffix(journal, []byte{'\n'}), []byte{'\n'}) {
		var event struct {
			Event    string           `json:"event"`
			EventID  int              `json:"event_id"`
			Segment  *ProbeSegmentTag `json:"segment"`
			Criteria []string         `json:"criteria"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			return run, fmt.Errorf("segment %s journal line: %w", tag.ID, err)
		}
		ids, mapped, _ := criteria.union(tag, event.Event)
		if event.Event == "" || !mapped {
			return run, fmt.Errorf("segment %s journal event kind %q is missing from the criteria map", tag.ID, event.Event)
		}
		if event.Segment == nil || *event.Segment != tag || !slices.Equal(ids, event.Criteria) {
			outcome.FailingEvents = append(outcome.FailingEvents, event.EventID)
		}
		if event.Event == "go-zone-tripwire" {
			outcome.ZoneTripEvents = append(outcome.ZoneTripEvents, event.EventID)
		}
	}
	if len(outcome.FailingEvents) != 0 {
		checked.add("FAIL", "journal events are not tagged with the segment's criteria")
	}
	return run, nil
}

// decodeProbeOwnerConfirm reads owner-confirm.json, which names the
// preflight owner_confirm items the owner checked by hand. The Windows rig
// and the verdict read it with this one decoder.
func decodeProbeOwnerConfirm(raw []byte) ([]string, error) {
	var confirm struct {
		Version   int      `json:"version"`
		Confirmed []string `json:"confirmed"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&confirm); err != nil || confirm.Version != 1 || confirm.Confirmed == nil {
		return nil, fmt.Errorf(`want {"version": 1, "confirmed": [item names]}`)
	}
	return confirm.Confirmed, nil
}

// probeSegmentJournaled names the kinds whose runs always write events.jsonl.
var probeSegmentJournaled = map[string]bool{"bundle-s0": true, "story": true, "soak": true, "smoke": true, "cohort": true, "refused-capture": true, "diagnostic-03": true}

// bindProbeSegmentRun returns why a reloaded run does not belong to its spec
// segment: the run-time profile must equal the declared one except the
// fields the scheduler fills in (the segment tag, the carried or bundle
// card, the saved resume and seed, the private display), pin the release
// image (the hook image for diagnostic-03); a story carrying from a story
// must start from that story's recorded carry, equal to its stop card; and a
// skipped segment must name a dependency that did not pass, while a segment
// that ran needs every dependency to have passed. A smoke that pins a
// preflight (the Windows W-1) must pin the same file as the rig it depends on.
func bindProbeSegmentRun(spec ProbeSequenceSpec, segment ProbeSegmentSpec, tag ProbeSegmentTag, run ProbeSegmentRun, entries map[string]ProbeCampaignIndexEntry, loaded map[string]ProbeSegmentRun, judged map[string]ProbeSegmentOutcome) []string {
	reasons := []string{}
	if run.Blocked != "" {
		if !slices.Contains(segment.DependsOn, run.Blocked) || judged[run.Blocked].Status == "PASS" {
			reasons = append(reasons, "skipped for a dependency that passed or is not its own")
		}
		return reasons
	}
	for _, dependency := range segment.DependsOn {
		if judged[dependency].Status != "PASS" {
			reasons = append(reasons, "ran although dependency "+dependency+" did not pass")
		}
	}
	// The scheduler hands the rig's own preflight pin to its smoke, so any
	// other file is a preflight the rig did not run.
	if own := entries[segment.ID].Preflight; segment.Kind == "smoke" && own != nil {
		matched := false
		for _, dependency := range segment.DependsOn {
			rig := entries[dependency]
			matched = matched || rig.Segment.Kind == "rig" && rig.Preflight != nil && rig.Preflight.SHA256 == own.SHA256 && rig.Preflight.Size == own.Size
		}
		if !matched {
			reasons = append(reasons, "the smoke's preflight is not the pinned preflight of its rig")
		}
	}
	if run.Profile == nil || segment.Profile == nil {
		return reasons
	}
	declared, actual := *segment.Profile, *run.Profile
	if actual.Segment == nil || *actual.Segment != tag {
		reasons = append(reasons, "the run-time profile names another segment")
	}
	image := spec.ReleaseImageSHA256
	if segment.Kind == "diagnostic-03" {
		image = spec.HookImageSHA256
	}
	if actual.Inputs["iso"].SHA256 != image {
		reasons = append(reasons, "the run-time profile does not pin the campaign image")
	}
	card := actual.Inputs["card"]
	for _, profile := range []*ProbeLifecycleProfile{&declared, &actual} {
		profile.Segment, profile.Resume, profile.Seed, profile.PrivateX11 = nil, nil, nil, nil
		profile.Inputs = maps.Clone(profile.Inputs)
		delete(profile.Inputs, "card")
	}
	declaredRaw, _ := json.Marshal(declared)
	actualRaw, _ := json.Marshal(actual)
	if !bytes.Equal(declaredRaw, actualRaw) {
		reasons = append(reasons, "the run-time profile differs from the spec segment")
	}
	if segment.Kind == "story" && segment.Profile.Inputs["card"] == (RegistryInput{}) {
		carried := false
		for _, dependency := range segment.DependsOn {
			carry, source := entries[dependency].Carry, loaded[dependency]
			if carry == nil || source.Report == nil || len(source.Report.Steps) == 0 {
				continue
			}
			stop := source.Report.Steps[len(source.Report.Steps)-1]
			carried = carried || card.SHA256 == carry.SHA256 && card.Size == carry.Size && carry.SHA256 == stop.CardAfter
		}
		if !carried {
			reasons = append(reasons, "the story card is not the carry of the story before it")
		}
	} else if !strings.HasPrefix(segment.Kind, "lifecycle-") && card != segment.Profile.Inputs["card"] {
		reasons = append(reasons, "the run-time card differs from the spec segment")
	}
	return reasons
}
