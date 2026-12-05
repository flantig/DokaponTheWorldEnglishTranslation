package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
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
