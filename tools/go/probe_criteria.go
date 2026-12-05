package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// probeCriteriaData maps campaign segment kinds and journal event kinds to the
// roadmap criteria they give evidence for. Its sha256 is pinned by the campaign spec.
//
//go:embed profiles/probe/criteria.json
var probeCriteriaData []byte

// ProbeCriteriaMap is the parsed criteria map. Kinds and Events are keyed
// "<platform>/<kind>"; the same segment kind can serve different criteria on
// Linux and Windows. Events lists every journal event kind the controller
// writes, with the extra ids it adds; an event kind missing here is unmapped.
type ProbeCriteriaMap struct {
	Version  int `json:"version"`
	Criteria []struct {
		ID       string `json:"id"`
		Platform string `json:"platform"`
	} `json:"criteria"`
	Kinds  map[string][]string `json:"kinds"`
	Events map[string][]string `json:"events"`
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
	platformOf := map[string]string{}
	for _, criterion := range criteria.Criteria {
		if criterion.ID == "" || platformOf[criterion.ID] != "" || criterion.Platform != "linux" && criterion.Platform != "windows" {
			return criteria, fmt.Errorf("criteria map criterion %q is repeated or has no platform", criterion.ID)
		}
		platformOf[criterion.ID] = criterion.Platform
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
// platform. It refuses (fails closed) when a spec pins another criteria map,
// an index output no longer matches its hash, an index line names a segment
// the spec lacks, or a journal holds an event kind missing from the map.
// Otherwise every segment is re-checked from its pinned outputs with the
// same checkProbeSegment the scheduler used, every journal line and step
// must carry its segment's tags, and each criterion is FAIL if a segment it
// takes evidence from failed, UNKNOWN if one did not run or ended UNKNOWN (or
// none exists on the given roots), and PASS otherwise.
func verdictProbeCriteria(roots []string) (ProbeCriteriaVerdict, error) {
	verdict := ProbeCriteriaVerdict{Version: 1, CriteriaSHA256: fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData)), Roots: roots, Segments: []ProbeSegmentOutcome{}, Criteria: []ProbeCriterionOutcome{}, Limits: "Recorded campaign evidence only: the verdict re-checks pinned outputs and tags; it does not rerun any segment or observe live processes beyond the story check's exit confirmation."}
	criteria, err := loadProbeCriteria()
	if err != nil {
		return verdict, err
	}
	if len(roots) < 1 || len(roots) > 2 {
		return verdict, fmt.Errorf("criteria verdict takes one or two campaign roots")
	}
	pinned := func(input *RegistryInput) ([]byte, error) {
		raw, err := readInput(input.Path, 64<<20)
		if err != nil || int64(len(raw)) != input.Size || fmt.Sprintf("%x", sha256.Sum256(raw)) != input.SHA256 {
			return nil, fmt.Errorf("campaign index output differs from its hash: %s", input.Path)
		}
		return raw, nil
	}
	segmentsOf := map[string][]ProbeSegmentOutcome{}
	platforms := map[string]bool{}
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
		if spec.Root != root || platforms[spec.Platform] {
			return verdict, fmt.Errorf("criteria verdict takes one campaign root per platform, named by its own spec")
		}
		platforms[spec.Platform] = true
		indexRaw, err := readInput(filepath.Join(root, "campaign-index.jsonl"), 16<<20)
		if err != nil && !os.IsNotExist(err) {
			return verdict, err
		}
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
			entries[entry.Segment.ID] = entry
		}
		known := map[string]bool{}
		for _, segment := range spec.Segments {
			known[segment.ID] = true
			tag := ProbeSegmentTag{ID: segment.ID, Kind: segment.Kind, Platform: spec.Platform}
			outcome := ProbeSegmentOutcome{Root: root, Segment: tag, Status: "UNKNOWN", Reasons: []string{"segment did not run"}}
			entry, ran := entries[segment.ID]
			if ran {
				if entry.Segment != tag {
					return verdict, fmt.Errorf("campaign index segment %s differs from the spec", segment.ID)
				}
				run := entry.Run
				for _, output := range []struct {
					input  *RegistryInput
					target any
				}{{entry.Profile, &run.Profile}, {entry.Report, &run.Report}, {entry.Fault, &run.Fault}, {entry.Qualifier, &run.Qualifier}} {
					if output.input == nil {
						continue
					}
					raw, err := pinned(output.input)
					if err != nil {
						return verdict, err
					}
					if err := json.Unmarshal(raw, output.target); err != nil {
						return verdict, fmt.Errorf("campaign index output %s: %w", output.input.Path, err)
					}
				}
				for index := range entry.Receipts {
					if _, err := pinned(&entry.Receipts[index]); err != nil {
						return verdict, err
					}
				}
				checked := checkProbeSegment(segment, run)
				outcome.Status, outcome.Reasons = checked.Status, checked.Reasons
				want, _, _ := criteria.union(tag, "")
				if run.Report != nil {
					for _, step := range run.Report.Steps {
						if step.Segment == nil || *step.Segment != tag || !slices.Equal(step.Criteria, want) {
							outcome.Status = "FAIL"
							outcome.Reasons = append(outcome.Reasons, "step "+step.Request.Nonce+" is not tagged with its segment")
						}
						if step.Request.Operation == "recover" && step.Status == "COMPLETED" {
							outcome.Recoveries = append(outcome.Recoveries, step.Request.Nonce)
						}
					}
				}
				if entry.Journal != nil {
					journal, err := pinned(entry.Journal)
					if err != nil {
						return verdict, err
					}
					for line := range bytes.SplitSeq(bytes.TrimSuffix(journal, []byte{'\n'}), []byte{'\n'}) {
						var event struct {
							Event    string           `json:"event"`
							EventID  int              `json:"event_id"`
							Segment  *ProbeSegmentTag `json:"segment"`
							Criteria []string         `json:"criteria"`
						}
						if err := json.Unmarshal(line, &event); err != nil {
							return verdict, fmt.Errorf("segment %s journal line: %w", segment.ID, err)
						}
						ids, mapped, _ := criteria.union(tag, event.Event)
						if !mapped {
							return verdict, fmt.Errorf("segment %s journal event kind %q is missing from the criteria map", segment.ID, event.Event)
						}
						if event.Segment == nil || *event.Segment != tag || !slices.Equal(ids, event.Criteria) {
							outcome.FailingEvents = append(outcome.FailingEvents, event.EventID)
						}
					}
					if len(outcome.FailingEvents) != 0 {
						outcome.Status = "FAIL"
						outcome.Reasons = append(outcome.Reasons, "journal events are not tagged with the segment's criteria")
					}
				}
			}
			verdict.Segments = append(verdict.Segments, outcome)
			ids, _, _ := criteria.union(tag, "")
			for _, id := range ids {
				segmentsOf[id] = append(segmentsOf[id], outcome)
			}
		}
		for id := range entries {
			if !known[id] {
				return verdict, fmt.Errorf("campaign index names segment %s, which the spec lacks", id)
			}
		}
	}
	for _, criterion := range criteria.Criteria {
		outcome := ProbeCriterionOutcome{ID: criterion.ID, Status: "PASS", Segments: []string{}}
		for _, segment := range segmentsOf[criterion.ID] {
			outcome.Segments = append(outcome.Segments, segment.Segment.ID)
			switch {
			case segment.Status == "FAIL":
				outcome.Status = "FAIL"
			case segment.Status != "PASS" && outcome.Status == "PASS":
				outcome.Status = "UNKNOWN"
			}
		}
		if len(outcome.Segments) == 0 {
			outcome.Status, outcome.Reason = "UNKNOWN", "no campaign segment on these roots gives evidence for it"
		}
		verdict.Criteria = append(verdict.Criteria, outcome)
	}
	return verdict, nil
}
