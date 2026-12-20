package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func probeCampaignFinale(t *testing.T) ProbeWatchFinale {
	t.Helper()
	var table struct {
		Finale ProbeWatchFinale `json:"campaign_finale"`
	}
	if err := json.Unmarshal(probeLifecycleActions, &table); err != nil || table.Finale.HoldMS == 0 {
		t.Fatal("built-in campaign finale facts", err)
	}
	return table.Finale
}

// probeTestZoneGuards and probeTestZoneWords are the zone tripwire's facts
// for the v1.0.1-pre-3 image 88a1 (equal to 020f and 3f79 in the hook zone) and its
// D2 hook image, the one copy of them in the tests
// (zone credit plan 3c): both guards, then the watched words in policy
// order, each with its release and hook image word. The counter is the
// hook image's rising word. TestProbeZoneFixtureMatchesRecipe holds this
// table to the hook recipe, so the decide rows, the campaign rows and the
// test child all watch the recipe's words.
var probeTestZoneGuards = [2]ProbeZoneWord{{Address: 0x100008, Word: 0x70000c28}, {Address: 0x5374f0, Word: 0x27bdffe0}}

const probeTestZoneCounter = 0x537434

var probeTestZoneWords = []struct{ Address, Release, Hook uint32 }{
	{0x1234a4, 0x03e00008, 0x03e00008},
	{0x1234a8, 0x27bd0040, 0x27bd0040},
	{0x1234ac, 0, 0x8fa200b0},
	{0x1234b0, 0, 0x8f880844},
	{0x1234b4, 0, 0x25080001},
	{0x1234b8, 0, 0x080d9a4e},
	{0x1234bc, 0, 0xaf880844},
	{0x1234c0, 0x3c1a0054, 0x3c1a0054},
	{0x366930, 0x8fa200b0, 0x08048d2b},
	{0x366934, 0x0000b82d, 0x0000b82d},
	{0x53742c, 0x03e00008, 0x03e00008},
	{0x537430, 0x00c08825, 0x00c08825},
	{probeTestZoneCounter, 0, 0},
}

// probeTestZone builds one image's zone policy from the table: every word,
// or only the given addresses, always in table order. On the hook image the
// counter rises. StopOnTrip is the caller's.
func probeTestZone(hook bool, addresses ...uint32) *ProbeZoneWatch {
	zone := &ProbeZoneWatch{Guards: probeTestZoneGuards}
	for _, row := range probeTestZoneWords {
		if len(addresses) != 0 && !slices.Contains(addresses, row.Address) {
			continue
		}
		word := ProbeZoneWord{Address: row.Address, Word: row.Release}
		if hook {
			word.Word, word.Rises = row.Hook, row.Address == probeTestZoneCounter
		}
		zone.Words = append(zone.Words, word)
	}
	return zone
}

// TestProbeZoneFixtureMatchesRecipe holds the shared zone fixture to the
// embedded hook recipe through spec load's own zone check, the drift guard:
// the fixture's release zone must pass on a soak segment and its hook zone
// on diagnostic-03, so every recipe word, and only those, is in the fixture
// with its release and hook value.
func TestProbeZoneFixtureMatchesRecipe(t *testing.T) {
	for _, kind := range []string{"soak", "diagnostic-03"} {
		zone := probeTestZone(kind == "diagnostic-03")
		zone.StopOnTrip = kind == "diagnostic-03"
		profile := &ProbeLifecycleProfile{Requests: []ProbeLifecycleRequest{{Operation: "watch"}}, Policy: &ProbeLifecyclePolicy{PollMS: 1000, Zone: zone}}
		if err := checkProbeSegmentWatch(ProbeSegmentSpec{ID: "zone", Kind: kind, Profile: profile}); err != nil {
			t.Fatalf("the shared zone fixture differs from the hook recipe: %v", err)
		}
	}
}

func TestDecideProbeWatch(t *testing.T) {
	finale := probeCampaignFinale(t)
	if finale != (ProbeWatchFinale{UntilStory: 50, Story: 49, Mode: 0x280, HoldMS: 60000}) {
		t.Fatalf("campaign finale constants changed: %+v", finale)
	}
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	poll := func(seconds int, story, mode uint64, controls []uint64, progress ...uint64) ProbeWatchSample {
		return ProbeWatchSample{At: start.Add(time.Duration(seconds) * time.Second), Story: story, Mode: mode, Controls: controls, Progress: append([]uint64{story}, progress...)}
	}
	com := []uint64{1, 2, 1, 3}
	// The zone rows watch the site word (0x8fa200b0 on release, 0x08048d2b
	// on the hook image) and the counter between the two guards, from the
	// shared fixture.
	guards := probeTestZoneGuards
	loaded := [2]ProbeHexWord{ProbeHexWord(guards[0].Word), ProbeHexWord(guards[1].Word)}
	release := probeTestZone(false, 0x366930, probeTestZoneCounter)
	hook := probeTestZone(true, 0x366930, probeTestZoneCounter)
	hook.StopOnTrip = true
	for _, row := range []struct {
		name     string
		policy   ProbeLifecyclePolicy
		samples  []ProbeWatchSample
		outcomes []string
		warnings []bool
		reflips  [][]int
		// zone and trips are per poll. zone is the poll's zone answer: "",
		// "checked", "guard lost" or "invalid". A nil zone column (the rows
		// before the zone rows) expects "" and no trips on every poll.
		zone  []string
		trips [][]ProbeZoneTrip
		// result is the step's zone result after recording every poll,
		// as "result: reason" when it has a reason.
		result string
	}{
		{
			name:     "stall marks then stall end",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 2, TerminalRepeats: 3, UntilStory: 50},
			samples:  []ProbeWatchSample{poll(0, 5, 0x250, com, 1), poll(20, 5, 0x1b0, com, 1), poll(40, 5, 0x250, com, 1), poll(60, 5, 0x250, com, 1)},
			outcomes: []string{"", "", "", "STALLED"},
			warnings: []bool{false, false, true, true},
			reflips:  [][]int{nil, nil, nil, nil},
		},
		{
			name:     "progress resets the repeat count",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 1, TerminalRepeats: 2, UntilStory: 50},
			samples:  []ProbeWatchSample{poll(0, 5, 0x250, com, 1), poll(20, 5, 0x250, com, 1), poll(40, 5, 0x250, com, 2), poll(60, 5, 0x250, com, 2)},
			outcomes: []string{"", "", "", ""},
			warnings: []bool{false, true, false, true},
			reflips:  [][]int{nil, nil, nil, nil},
		},
		{
			name:     "target wins over stall end on the same poll",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 1, TerminalRepeats: 1, UntilStory: 3},
			samples:  []ProbeWatchSample{poll(0, 3, 0x250, com, 1), poll(20, 3, 0x250, com, 1)},
			outcomes: []string{"TARGET", "TARGET"},
			warnings: []bool{false, true},
			reflips:  [][]int{nil, nil},
		},
		{
			name:     "re-flip only humans, and only with a story target",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 50},
			samples:  []ProbeWatchSample{poll(0, 7, 0x250, []uint64{0, 1, 0, 2}, 1)},
			outcomes: []string{""},
			warnings: []bool{false},
			reflips:  [][]int{{0, 2}},
		},
		{
			name:     "scenario watch never re-flips",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9},
			samples:  []ProbeWatchSample{poll(0, 7, 0x250, []uint64{0, 1, 0, 2}, 1)},
			outcomes: []string{""},
			warnings: []bool{false},
			reflips:  [][]int{nil},
		},
		{
			name:   "finale hold completes after 60s and never counts a stall",
			policy: ProbeLifecyclePolicy{WarnRepeats: 1, TerminalRepeats: 2, UntilStory: 50},
			samples: []ProbeWatchSample{
				poll(0, 49, 0x280, []uint64{1, 0, 1, 1}, 1),
				poll(20, 49, 0x280, make([]uint64, 4), 1),
				poll(40, 49, 0x280, make([]uint64, 4), 1),
				poll(60, 49, 0x280, make([]uint64, 4), 1),
				poll(80, 49, 0x280, make([]uint64, 4), 1),
			},
			outcomes: []string{"", "", "", "", "FINALE"},
			warnings: []bool{false, false, false, false, false},
			reflips:  [][]int{{1}, nil, nil, nil, nil},
		},
		{
			name:   "leaving the cleared state restarts the hold",
			policy: ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 50},
			samples: []ProbeWatchSample{
				poll(0, 49, 0x280, make([]uint64, 4), 1),
				poll(50, 49, 0x250, make([]uint64, 4), 1),
				poll(70, 49, 0x280, make([]uint64, 4), 1),
				poll(120, 49, 0x280, make([]uint64, 4), 1),
				poll(130, 49, 0x280, make([]uint64, 4), 1),
			},
			outcomes: []string{"", "", "", "", "FINALE"},
			warnings: []bool{false, false, false, false, false},
			reflips:  [][]int{nil, {0, 1, 2, 3}, nil, nil, nil},
		},
		{
			name:     "cleared state is not a finale for another target",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 60},
			samples:  []ProbeWatchSample{poll(0, 49, 0x280, make([]uint64, 4), 1), poll(70, 49, 0x280, make([]uint64, 4), 1)},
			outcomes: []string{"", ""},
			warnings: []bool{false, false},
			reflips:  [][]int{{0, 1, 2, 3}, {0, 1, 2, 3}},
		},
		{
			// The first poll's guards and words are all zero, as before the
			// ELF is loaded; then one guard at a time; then both.
			name:   "zone: no poll is compared before both guards hold their image words",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: release},
			samples: []ProbeWatchSample{
				{Zone: []ProbeHexWord{0, 0}},
				{ZoneGuards: [2]ProbeHexWord{0x70000c28, 0}, Zone: []ProbeHexWord{1, 2}},
				{ZoneGuards: [2]ProbeHexWord{0, 0x27bdffe0}, Zone: []ProbeHexWord{1, 2}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 0}},
			},
			outcomes: []string{"", "", "", ""},
			warnings: []bool{false, false, false, false},
			reflips:  [][]int{nil, nil, nil, nil},
			zone:     []string{"", "", "", "checked"},
			result:   "clean",
			trips:    [][]ProbeZoneTrip{nil, nil, nil, nil},
		},
		{
			name:     "zone: a poll without the zone words is not compared",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: release},
			samples:  []ProbeWatchSample{{ZoneGuards: loaded}},
			outcomes: []string{""},
			warnings: []bool{false},
			reflips:  [][]int{nil},
			zone:     []string{""},
			result:   "unknown: no compared poll",
			trips:    [][]ProbeZoneTrip{nil},
		},
		{
			name:   "zone: a zone slice of the wrong length is invalid, not compared",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: release},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 0}},
			},
			outcomes: []string{"", ""},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"invalid", "checked"},
			result:   "unknown: the zone reads did not match the zone policy",
			trips:    [][]ProbeZoneTrip{nil, nil},
		},
		{
			// A reset inside the step: the guards and words read zero again.
			name:   "zone: guards lost after a compared poll are reported, not judged",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: release},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 0}},
				{Zone: []ProbeHexWord{0, 0}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 0}},
			},
			outcomes: []string{"", "", ""},
			warnings: []bool{false, false, false},
			reflips:  [][]int{nil, nil, nil},
			zone:     []string{"checked", "guard lost", "checked"},
			result:   "unknown: the guards were lost after a compared poll",
			trips:    [][]ProbeZoneTrip{nil, nil, nil},
		},
		{
			name:   "zone: a lost guard does not end a hook watch, and the floor survives it",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: hook},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 9}},
				{Zone: []ProbeHexWord{0, 0}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 5}},
			},
			outcomes: []string{"", "", "TRIPPED"},
			warnings: []bool{false, false, false},
			reflips:  [][]int{nil, nil, nil},
			zone:     []string{"checked", "guard lost", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, nil, {{Address: 0x537434, Expected: 9, Read: 5}}},
		},
		{
			name:   "zone: on the release image any change fails and the watch goes on",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: release},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 1}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b1, 0}},
			},
			outcomes: []string{"", ""},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{{{Address: 0x537434, Read: 1}}, {{Address: 0x366930, Expected: 0x8fa200b0, Read: 0x8fa200b1}}},
		},
		{
			name:   "zone: the hook counter may rise and never fall",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: hook},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 0}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 5}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 5}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 9}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 7}},
			},
			outcomes: []string{"", "", "", "", "TRIPPED"},
			warnings: []bool{false, false, false, false, false},
			reflips:  [][]int{nil, nil, nil, nil, nil},
			zone:     []string{"checked", "checked", "checked", "checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, nil, nil, nil, {{Address: 0x537434, Expected: 9, Read: 7}}},
		},
		{
			// Without stop_on_trip the floor stays at 9: every poll below it
			// trips again until the word is back at or above it.
			name:   "zone: a rising word below its floor trips until it recovers",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: &ProbeZoneWatch{Guards: guards, Words: []ProbeZoneWord{{Address: 0x537434, Rises: true}}}},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{9}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{7}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{7}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{8}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{9}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{10}},
			},
			outcomes: []string{"", "", "", "", "", ""},
			warnings: []bool{false, false, false, false, false, false},
			reflips:  [][]int{nil, nil, nil, nil, nil, nil},
			zone:     []string{"checked", "checked", "checked", "checked", "checked", "checked"},
			result:   "tripped",
			trips: [][]ProbeZoneTrip{
				nil,
				{{Address: 0x537434, Expected: 9, Read: 7}},
				{{Address: 0x537434, Expected: 9, Read: 7}},
				{{Address: 0x537434, Expected: 9, Read: 8}},
				nil,
				nil,
			},
		},
		{
			name:   "zone: a u32 wrap of the hook counter is a decrease",
			policy: ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: hook},
			samples: []ProbeWatchSample{
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 0xffffffff}},
				{ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 2}},
			},
			outcomes: []string{"", "TRIPPED"},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, {{Address: 0x537434, Expected: 0xffffffff, Read: 2}}},
		},
		{
			// The image word is the floor of the step's first compared poll.
			name:     "zone: a rising word below its image word trips",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 99, TerminalRepeats: 99, Zone: &ProbeZoneWatch{Guards: guards, Words: []ProbeZoneWord{{Address: 0x537434, Word: 2, Rises: true}}, StopOnTrip: true}},
			samples:  []ProbeWatchSample{{ZoneGuards: loaded, Zone: []ProbeHexWord{1}}},
			outcomes: []string{"TRIPPED"},
			warnings: []bool{false},
			reflips:  [][]int{nil},
			zone:     []string{"checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{{{Address: 0x537434, Expected: 2, Read: 1}}},
		},
		{
			name:   "zone: a hook trip wins over the target and the stall end",
			policy: ProbeLifecyclePolicy{WarnRepeats: 1, TerminalRepeats: 1, UntilStory: 3, Zone: hook},
			samples: []ProbeWatchSample{
				{At: start, Story: 3, Mode: 0x250, Controls: com, Progress: []uint64{3, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 0}},
				{At: start.Add(20 * time.Second), Story: 3, Mode: 0x250, Controls: com, Progress: []uint64{3, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0, 0}},
			},
			outcomes: []string{"TARGET", "TRIPPED"},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, {{Address: 0x366930, Expected: 0x08048d2b}}},
		},
		{
			name:   "zone: a hook trip wins over the finale",
			policy: ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 50, Zone: hook},
			samples: []ProbeWatchSample{
				{At: start, Story: 49, Mode: 0x280, Controls: make([]uint64, 4), Progress: []uint64{49, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0x08048d2b, 0}},
				{At: start.Add(60 * time.Second), Story: 49, Mode: 0x280, Controls: make([]uint64, 4), Progress: []uint64{49, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0, 0}},
			},
			outcomes: []string{"", "TRIPPED"},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, {{Address: 0x366930, Expected: 0x08048d2b}}},
		},
		{
			name:   "zone: a release trip during the finale hold is reported and the finale still ends the watch",
			policy: ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 50, Zone: release},
			samples: []ProbeWatchSample{
				{At: start, Story: 49, Mode: 0x280, Controls: make([]uint64, 4), Progress: []uint64{49, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 0}},
				{At: start.Add(60 * time.Second), Story: 49, Mode: 0x280, Controls: make([]uint64, 4), Progress: []uint64{49, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0, 0}},
			},
			outcomes: []string{"", "FINALE"},
			warnings: []bool{false, false},
			reflips:  [][]int{nil, nil},
			zone:     []string{"checked", "checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{nil, {{Address: 0x366930, Expected: 0x8fa200b0}}},
		},
		{
			name:     "zone: without stop_on_trip a trip is reported and the target still ends the watch",
			policy:   ProbeLifecyclePolicy{WarnRepeats: 9, TerminalRepeats: 9, UntilStory: 3, Zone: release},
			samples:  []ProbeWatchSample{{At: start, Story: 3, Mode: 0x250, Controls: com, Progress: []uint64{3, 1}, ZoneGuards: loaded, Zone: []ProbeHexWord{0x8fa200b0, 1}}},
			outcomes: []string{"TARGET"},
			warnings: []bool{false},
			reflips:  [][]int{nil},
			zone:     []string{"checked"},
			result:   "tripped",
			trips:    [][]ProbeZoneTrip{{{Address: 0x537434, Read: 1}}},
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			var state ProbeWatchState
			summary := &ProbeZoneStep{}
			summary.settle()
			for index, sample := range row.samples {
				verdict := decideProbeWatch(state, sample, row.policy, finale)
				state = verdict.State
				summary.record(sample, verdict)
				wantZone, wantTrips := "", []ProbeZoneTrip(nil)
				if row.zone != nil {
					wantZone, wantTrips = row.zone[index], row.trips[index]
				}
				zone := ""
				switch {
				case verdict.ZoneChecked && !verdict.ZoneGuardLost && !verdict.ZoneInvalid:
					zone = "checked"
				case verdict.ZoneGuardLost && !verdict.ZoneChecked && !verdict.ZoneInvalid:
					zone = "guard lost"
				case verdict.ZoneInvalid && !verdict.ZoneChecked && !verdict.ZoneGuardLost:
					zone = "invalid"
				case verdict.ZoneChecked || verdict.ZoneGuardLost || verdict.ZoneInvalid:
					zone = "several flags"
				}
				if verdict.Outcome != row.outcomes[index] || verdict.Warning != row.warnings[index] || !slices.Equal(verdict.Reflip, row.reflips[index]) || zone != wantZone || !slices.Equal(verdict.Trips, wantTrips) {
					t.Fatalf("poll %d: %+v", index, verdict)
				}
			}
			if got := strings.TrimSuffix(summary.Result+": "+summary.Reason, ": "); row.policy.Zone != nil && got != row.result {
				t.Fatalf("step zone result %q, want %q", got, row.result)
			}
		})
	}
}

// TestProbeWatchTraceReplay is plan gate 1: it feeds the per-poll lines of
// recorded campaign driver logs through decideProbeWatch. The logs are run
// records kept outside the repository; DOKAPON_CAMPAIGN_TRACES lists run
// directories (each with autoplay.log and run.json) separated by the OS path
// list separator. The driver polled every 20s with stall marks at 10 and the
// stall end at 60 repeats. It logs no poll line while holding the cleared
// finale, so that hold is rebuilt from the reset marker and END times.
func TestProbeWatchTraceReplay(t *testing.T) {
	traces := os.Getenv("DOKAPON_CAMPAIGN_TRACES")
	if traces == "" {
		t.Skip("DOKAPON_CAMPAIGN_TRACES names no recorded campaign runs")
	}
	finale := probeCampaignFinale(t)
	pollLine := regexp.MustCompile(`^(\d\d):(\d\d):(\d\d) wk\s*(\d+) story\s*(\d+) \S+\s+mode 0x([0-9a-f]+)\s+(.*?)(  STALL)?$`)
	player := regexp.MustCompile(`sq\s*(\d+) \$\s*(\d+) c(\d+)`)
	reflipLine := regexp.MustCompile(`^\d\d:\d\d:\d\d player (\d) reverted to human control`)
	stamp := regexp.MustCompile(`^(\d\d):(\d\d):(\d\d) `)
	for _, run := range filepath.SplitList(traces) {
		t.Run(filepath.Base(filepath.Dir(run))+"/"+filepath.Base(run), func(t *testing.T) {
			var facts struct {
				UntilStory int `json:"until_story"`
			}
			raw, err := os.ReadFile(filepath.Join(run, "run.json"))
			if err != nil || json.Unmarshal(raw, &facts) != nil || facts.UntilStory == 0 {
				t.Fatal("run facts", err)
			}
			policy := ProbeLifecyclePolicy{WarnRepeats: 10, TerminalRepeats: 60, UntilStory: facts.UntilStory}
			log, err := os.Open(filepath.Join(run, "autoplay.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			var state ProbeWatchState
			var last ProbeWatchSample
			var pending []int
			var day time.Duration
			var previousClock time.Duration
			clock := func(match []string) time.Time {
				hours, _ := strconv.Atoi(match[1])
				minutes, _ := strconv.Atoi(match[2])
				seconds, _ := strconv.Atoi(match[3])
				at := time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute + time.Duration(seconds)*time.Second
				if at < previousClock {
					day += 24 * time.Hour
				}
				previousClock = at
				return time.Time{}.Add(day + at)
			}
			polls, stalls, reflips := 0, 0, 0
			outcome, marker := "", time.Time{}
			scanner := bufio.NewScanner(log)
			for scanner.Scan() {
				line := scanner.Text()
				if match := reflipLine.FindStringSubmatch(line); match != nil {
					index, _ := strconv.Atoi(match[1])
					pending = append(pending, index)
					continue
				}
				if match := pollLine.FindStringSubmatch(line); match != nil {
					if outcome != "" {
						t.Fatalf("poll after replayed %s: %s", outcome, line)
					}
					week, _ := strconv.ParseUint(match[4], 10, 64)
					story, _ := strconv.ParseUint(match[5], 10, 64)
					mode, _ := strconv.ParseUint(match[6], 16, 64)
					sample := ProbeWatchSample{At: clock(match), Story: story, Mode: mode, Progress: []uint64{story, week}}
					players := player.FindAllStringSubmatch(match[7], -1)
					if len(players) != 4 {
						t.Fatalf("poll line players: %s", line)
					}
					for _, fields := range players {
						square, _ := strconv.ParseUint(fields[1], 10, 64)
						money, _ := strconv.ParseUint(fields[2], 10, 64)
						control, _ := strconv.ParseUint(fields[3], 10, 64)
						sample.Progress = append(sample.Progress, square, money)
						sample.Controls = append(sample.Controls, control)
					}
					verdict := decideProbeWatch(state, sample, policy, finale)
					state, last, outcome = verdict.State, sample, verdict.Outcome
					// The replay declares no zone policy, so the tripwire stays off.
					zoneOff := !verdict.ZoneChecked && !verdict.ZoneGuardLost && !verdict.ZoneInvalid && len(verdict.Trips) == 0 && verdict.State.ZoneFloor == nil
					if verdict.Holding || verdict.Warning != (match[8] != "") || !slices.Equal(verdict.Reflip, pending) || !zoneOff {
						t.Fatalf("poll %d differs from the driver: %+v\n%s\nlogged re-flips %v", polls+1, verdict, line, pending)
					}
					polls++
					pending = nil
					if verdict.Warning {
						stalls++
					}
					reflips += len(verdict.Reflip)
					continue
				}
				if strings.Contains(line, " finale controller reset; waiting") {
					marker = clock(stamp.FindStringSubmatch(line))
					continue
				}
				end, found := strings.CutPrefix(line[min(len(line), 9):], "END: ")
				if !found || !stamp.MatchString(line) {
					continue
				}
				ended := clock(stamp.FindStringSubmatch(line))
				switch {
				case strings.HasPrefix(end, "reached story "):
					if outcome != "TARGET" {
						t.Fatalf("driver reached its target, replay %q", outcome)
					}
				case strings.HasPrefix(end, "stalled at "):
					if outcome != "STALLED" {
						t.Fatalf("driver stalled, replay %q", outcome)
					}
				case end == "completed finale at post-clear prompt":
					if outcome != "" || marker.IsZero() {
						t.Fatalf("finale without its reset marker or after %q", outcome)
					}
					cleared := last
					cleared.Mode, cleared.Controls = finale.Mode, make([]uint64, 4)
					for _, at := range []time.Time{marker, ended.Add(-20 * time.Second), ended} {
						if at.Before(marker) {
							continue
						}
						cleared.At = at
						verdict := decideProbeWatch(state, cleared, policy, finale)
						state, outcome = verdict.State, verdict.Outcome
						if !verdict.Holding || (outcome == "FINALE") != at.Equal(ended) {
							t.Fatalf("finale hold at +%s: %+v", at.Sub(marker), verdict)
						}
					}
				default:
					t.Fatalf("unrecognized driver end: %s", end)
				}
			}
			if err := scanner.Err(); err != nil || polls == 0 {
				t.Fatal("trace read", polls, err)
			}
			t.Logf("polls=%d stall_marks=%d reflips=%d end=%q", polls, stalls, reflips, outcome)
		})
	}
}

// TestProbeLifecycleCampaign drives the controlled child through a whole
// campaign watch with campaign frame settings: story target, one re-flip,
// one progress event per poll, and every frame kept in part folders.
func TestProbeLifecycleCampaign(t *testing.T) {
	for _, row := range []struct {
		name, child     string
		until           int
		frames          bool
		outcome         string
		samples         int // zero when the finale hold makes the count timing-bound
		holdMS, reflips int
		endReason       string
		interruptAfter  time.Duration // SIGTERM to this process once the run is under way
		newgame         bool          // initial, newgame, watch, stop through the source front end
		captureFailure  bool          // the first screenshot never lands in time
		frameCap        uint64        // max_retained_frames; reaching it ends sampling cleanly
		pineWindow      time.Duration
		maxPolls        int // a watch poll limit other than 50, which also sets the watch deadline
		extra           string
		captureErrors   uint64
		preReadTimeouts uint64           // transient pre-read timeouts the frame summary counts
		failure         string           // the frame failure a runner_error row ends on
		segment         *ProbeSegmentTag // a campaign segment tags every event, effect receipt and step
		zone            string           // a zone-* child variant; declares the test zone policy
		stopOnTrip      bool
		zoneResult      string
		zoneReason      string
		zoneTripped     int
		zoneLost        int
		zoneTrip        string // the one trip, as journaled
	}{
		{name: "target with campaign frames", child: "watch-campaign-target", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, endReason: "story_target_reached"},
		{name: "a campaign segment tags every event, receipt and step", child: "watch-campaign-target", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, endReason: "story_target_reached", segment: &ProbeSegmentTag{ID: "L-SOAK", Kind: "soak", Platform: "linux"}},
		{name: "new game front end then watch", child: "watch-campaign-target", extra: "scenario-newgame", newgame: true, until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached"},
		{name: "the retained-frame cap ends sampling and the campaign still passes", child: "watch-campaign-target", until: 3, frames: true, frameCap: 3, outcome: "TARGET", samples: 4, reflips: 1, endReason: "story_target_reached"},
		// Zone rows: the child answers the tripwire reads from the shared
		// fixture (zone-* in the peer; release-* serves the release image,
		// the rest the hook image), poll 1 unguarded. zoneTripped is the
		// trip polls and trip events, and zoneLost the guard-lost polls.
		{name: "zone: an unguarded first poll, then compared polls read clean", child: "watch-campaign-target", zone: "clean", until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached", zoneResult: "clean"},
		{name: "zone: a changed site word on the release image is journaled, the watch reaches TARGET and the step reads tripped", child: "watch-campaign-target", zone: "release-site", until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached", zoneResult: "tripped", zoneTripped: 1, zoneTrip: `{"address":"0x00366930","expected":"0x8fa200b0","read":"0x8fa200b1"}`},
		{name: "zone: a counter below its floor ends a hook watch TRIPPED", child: "watch-campaign-target", zone: "counter", stopOnTrip: true, until: 3, outcome: "TRIPPED", endReason: "zone_tripwire", zoneResult: "tripped", zoneTripped: 1, zoneTrip: `{"address":"0x00537434","expected":"0x0000000e","read":"0x00000001"}`},
		{name: "zone: a failed trip event write still ends the watch zone_tripwire", child: "watch-campaign-target", zone: "counter-journal-break", stopOnTrip: true, until: 3, outcome: "TRIPPED", endReason: "zone_tripwire", zoneResult: "tripped", zoneTripped: 1},
		{name: "zone: guards lost after a compared poll leave the step unknown", child: "watch-campaign-target", zone: "guard-lost", until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached", zoneResult: "unknown", zoneReason: "the guards were lost after a compared poll", zoneLost: 1},
		{name: "zone: a refused zone read is retried and is not a poll", child: "watch-campaign-target", zone: "read-error", until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached", zoneResult: "clean"},
		{name: "zone: a stopped VM ends the watch before the decision", child: "watch-campaign-target", zone: "vm-stopped", until: 3, samples: 2, endReason: "autoplay_failure", zoneResult: "clean"},
		{name: "zone: an unreadable zone address ends the watch naming the zone read", child: "watch-campaign-target", zone: "unreadable", until: 3, samples: 1, pineWindow: 3 * time.Second, endReason: "pine_unreachable", zoneResult: "unknown", zoneReason: "no compared poll"},
		{name: "finale hold", child: "watch-campaign-finale", until: 50, outcome: "FINALE", holdMS: 50, reflips: 1, endReason: "story_target_reached"},
		{name: "a refused capture pre-read is a counted transient", child: "watch-campaign-target", extra: "capture-pre-read-refusal", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, captureErrors: 1, endReason: "story_target_reached"},
		{name: "a timed-out capture pre-read is a counted transient", child: "watch-campaign-target", extra: "capture-pre-read-timeout", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, preReadTimeouts: 1, endReason: "story_target_reached"},
		{name: "a short capture pre-read without a timeout ends the run", child: "watch-campaign-target", extra: "capture-pre-read-short", until: 3, frames: true, failure: "capture pre-read: incomplete probe packet: unexpected EOF", endReason: "runner_error"},
		{name: "PINE silence ends the watch after its window", child: "watch-campaign-silent", until: 50, samples: 2, pineWindow: 3 * time.Second, endReason: "pine_unreachable"},
		// 5 polls of 1 s plus the 2 s ready time: the backoff that would pass this
		// deadline is not started, and the watch ends PINE unreachable at once.
		{name: "PINE silence near the watch deadline ends PINE unreachable", child: "watch-campaign-silent", until: 50, samples: 2, maxPolls: 5, endReason: "pine_unreachable"},
		{name: "a missed snapshot deadline ends the run with its causes journaled", child: "watch-campaign-target", extra: "frame-late-on-stop", until: 3, frames: true, captureFailure: true, endReason: "runner_error"},
		{name: "SIGTERM stops work and still disposes", child: "watch-campaign-target", until: 99, frames: true, interruptAfter: 3 * time.Second, endReason: "runner_error"},
		{name: "SIGTERM inside a capture is the orderly cutoff, not a capture failure", child: "watch-campaign-target", extra: "capture-pre-read-held", until: 99, frames: true, endReason: "runner_error"},
	} {
		t.Run(row.name, func(t *testing.T) {
			// The held pre-read row signals once the child marks the capture under way.
			held := row.extra == "capture-pre-read-held"
			if (row.interruptAfter > 0 || held) && goruntime.GOOS == "windows" {
				t.Skip("Windows has no SIGTERM for a process to send itself")
			}
			args := []string{row.child}
			if row.extra != "" {
				args = append(args, row.extra)
			}
			if row.zone != "" {
				args = append(args, "zone-"+row.zone)
			}
			profile, sourceCard := probeLifecycleTestProfile(t, "offline-campaign", args...)
			profile.Root = privateProbeTestRoot(t)
			policy := *profile.Policy
			policy.PollMS, policy.MaxPolls, policy.UntilStory = 1000, 50, row.until
			if row.maxPolls > 0 {
				policy.MaxPolls = row.maxPolls
			}
			policy.WarnRepeats, policy.TerminalRepeats = 10, 60
			if row.holdMS > 0 {
				// A controlled hold stands in for the 60s post-clear hold.
				original := probeLifecycleActions
				probeLifecycleActions = bytes.Replace(original, []byte(`"hold_ms": 60000`), []byte(fmt.Sprintf(`"hold_ms": %d`, row.holdMS)), 1)
				t.Cleanup(func() { probeLifecycleActions = original })
				policy.PollMS = 20
			}
			if row.zone != "" {
				policy.Zone = probeTestZone(!strings.HasPrefix(row.zone, "release-"))
				policy.Zone.StopOnTrip = row.stopOnTrip
			}
			profile.Policy = &policy
			if row.pineWindow > 0 {
				original := probeWatchPINEWindow
				probeWatchPINEWindow = row.pineWindow
				t.Cleanup(func() { probeWatchPINEWindow = original })
			}
			if row.frames {
				zero := 0.0
				profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 90, MaxRetainedFrames: 4096, MaxManagedFiles: 4096, MaxManagedBytes: 512 << 20, MaxJournalBytes: 8 << 20, CaptureIntervalMS: 50, MinChange: &zero, FramesPerPart: 2}
				if row.frameCap > 0 {
					profile.Frames.MaxRetainedFrames = row.frameCap
				}
			}
			operations := []string{"initial", "watch", "stop"}
			if row.newgame {
				operations = []string{"initial", "newgame", "watch", "stop"}
			}
			for index, operation := range operations {
				profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			if row.segment != nil {
				// The segment platform is the recording host's; another is refused at load.
				profile.Segment = &ProbeSegmentTag{ID: row.segment.ID, Kind: row.segment.Kind, Platform: "windows"}
				foreign, _ := json.Marshal(profile)
				if _, err := runProbeLifecycle(foreign, time.Now()); err == nil || err.Error() != "campaign segment platform differs from this host" {
					t.Fatalf("foreign segment platform admitted: %v", err)
				}
				if entries, _ := os.ReadDir(profile.Root); len(entries) != 0 {
					t.Fatalf("refused segment wrote into the run root: %v", entries)
				}
				profile.Segment = row.segment
			}
			input, _ := json.Marshal(profile)
			if row.captureFailure {
				profile.StopTimeoutMS = 10000 // The controlled writer may finish its late screenshot during stop.
			}
			if row.interruptAfter > 0 {
				// The controller installs its handler first, so this never kills the test.
				time.AfterFunc(row.interruptAfter, func() { _ = signalProbeTestSelf(false) })
			}
			// The held row's watcher stops, and is waited for, before the run's signal handler goes.
			stopWatch, watchDone := make(chan struct{}), make(chan struct{})
			if held {
				go func() {
					defer close(watchDone)
					for {
						select {
						case <-stopWatch:
							return
						case <-time.After(5 * time.Millisecond):
						}
						if _, err := os.Lstat(probeFixtureSidePath(profile.Root, "capture-pre-read-held")); err == nil {
							_ = signalProbeTestSelf(false)
							return
						}
					}
				}()
			} else {
				close(watchDone)
			}
			result, err := runProbeLifecycle(input, time.Now())
			close(stopWatch)
			<-watchDone
			if row.zone == "counter-journal-break" {
				// The child appends to the journal at the trip poll, so the
				// trip event write fails: the watch still ends as a trip, and
				// the broken journal fails the steps after it.
				index := slices.IndexFunc(result.Steps, func(step ProbeLifecycleStep) bool { return step.Request.Operation == "watch" })
				if index < 0 || result.EndReason != row.endReason {
					t.Fatalf("journal break end %s: %+v %v", result.EndReason, result.Steps, err)
				}
				watch := result.Steps[index]
				if watch.WatchOutcome != "TRIPPED" || !strings.HasPrefix(watch.Reason, "owned event prefix or identity changed") || watch.Zone == nil || watch.Zone.Result != "tripped" || watch.Zone.Tripped != 1 {
					t.Fatalf("journal break watch: %+v zone %+v", watch, watch.Zone)
				}
				return
			}
			if err != nil || len(result.Steps) != len(operations) || result.EndReason != row.endReason {
				t.Fatalf("campaign end %s: %+v frames=%+v %v", result.EndReason, result.Steps[len(result.Steps)-2], result.Frames, err)
			}
			watch, stop := result.Steps[len(result.Steps)-2], result.Steps[len(result.Steps)-1]
			// A normal offline run never refuses one of its own files.
			if events, err := os.ReadFile(filepath.Join(profile.Root, "events.jsonl")); row.frames && (err != nil || bytes.Contains(events, []byte(`"go-artifact-refusal"`))) {
				t.Fatalf("offline run refused its own artifacts: %v\n%s", err, events)
			}
			if card, err := os.ReadFile(profile.Inputs["card"].Path); err != nil || string(card) != sourceCard || stop.Status != "COMPLETED" || stop.CardAfter == "" {
				t.Fatalf("campaign disposal or source card: %+v %v", stop, err)
			}
			// The journal is read once here; the checks below use it too.
			journal, err := os.ReadFile(filepath.Join(profile.Root, "events.jsonl"))
			if row.zone == "" {
				// No zone policy: no zone read, field or event, so every
				// existing report and journal keeps its bytes.
				if watch.Zone != nil || bytes.Contains(journal, []byte(`"zone`)) || bytes.Contains(journal, []byte(`go-zone-tripwire`)) {
					t.Fatalf("a watch without a zone policy wrote zone facts: %+v", watch.Zone)
				}
			} else {
				zone := watch.Zone
				if zone == nil || zone.Result != row.zoneResult || zone.Reason != row.zoneReason || zone.Unguarded != 1 || zone.GuardLost != row.zoneLost || zone.Tripped != row.zoneTripped || zone.Invalid != 0 || zone.Compared+zone.GuardLost+zone.Unguarded != watch.Samples || len(zone.Guards) != 2 || len(zone.Words) != len(policy.Zone.Words) {
					t.Fatalf("zone summary: %+v samples=%d %s", zone, watch.Samples, watch.Reason)
				}
				// The zone reads stay out of the legacy memory report.
				if watch.Memory == nil || slices.ContainsFunc(watch.Memory.Observations, func(observation ProbeMemoryObservation) bool { return strings.HasPrefix(observation.ID, "zone") }) {
					t.Fatal("zone reads reached the watch memory report")
				}
				lines := strings.Split(strings.TrimSpace(string(journal)), "\n")
				compared, trips := 0, 0
				for index, line := range lines {
					if strings.Contains(line, `"event":"go-watch-progress"`) && strings.Contains(line, `"zone_checked":true`) {
						compared++
						// The release image has no rising word.
						rising := `"zone_rising":[{"address":"0x00537434","read":"0x`
						if strings.HasPrefix(row.zone, "release-") {
							rising = `"zone_rising":[]`
						}
						if !strings.Contains(line, rising) {
							t.Fatalf("a compared poll lacks its raw rising read: %s", line)
						}
					}
					if strings.Contains(line, `"event":"go-zone-tripwire"`) {
						trips++
						// Written just before the same poll's progress event: both
						// carry that poll's read time.
						pollTime := regexp.MustCompile(`"time":"[^"]+"`).FindString(line)
						if !strings.Contains(line, `"trips":[`+row.zoneTrip+`]`) || pollTime == "" || index+1 == len(lines) || !strings.Contains(lines[index+1], `"event":"go-watch-progress"`) || !strings.Contains(lines[index+1], pollTime) {
							t.Fatalf("tripwire event: %s", line)
						}
					}
				}
				if compared != zone.Compared || trips != row.zoneTripped {
					t.Fatalf("journal has %d compared polls and %d trips, step %+v", compared, trips, zone)
				}
				_, refused := os.Lstat(probeFixtureSidePath(profile.Root, "zone-read-refused"))
				if (row.zone == "read-error" || row.zone == "unreadable") != (refused == nil) {
					t.Fatal("the zone read refusal did not happen as scripted", refused)
				}
				if row.zone == "unreadable" && !strings.HasPrefix(watch.Reason, probePINEUnreachable+": zone read at 0x00100008: ") {
					t.Fatalf("an unreadable zone address is not named: %s", watch.Reason)
				}
				switch row.endReason {
				case "zone_tripwire":
					if watch.WatchOutcome != "TRIPPED" || watch.Reason != "zone tripwire" || watch.Status != "UNKNOWN" {
						t.Fatalf("tripped watch: %+v", watch)
					}
					return
				case "autoplay_failure":
					if watch.Reason != "owned VM is not running" || watch.Samples != row.samples {
						t.Fatalf("stopped VM watch: %+v", watch)
					}
					return
				}
			}
			switch row.endReason {
			case "pine_unreachable":
				if watch.Status != "UNKNOWN" || !strings.HasPrefix(watch.Reason, probePINEUnreachable) || watch.Samples < 1 || watch.Samples > row.samples {
					// Under -race a slow first poll can still be reading when the child goes silent.
					t.Fatalf("PINE window: %+v", watch)
				}
				return
			case "runner_error":
				if row.failure != "" {
					if result.Frames == nil || !strings.Contains(result.Frames.Failure, row.failure) || result.Frames.PreReadTimeouts != 0 {
						t.Fatalf("frame failure: %+v", result.Frames)
					}
					return
				}
				if row.captureFailure {
					journal, _ := os.ReadFile(filepath.Join(profile.Root, "events.jsonl"))
					var facts map[string]any
					for line := range strings.SplitSeq(strings.TrimSpace(string(journal)), "\n") {
						if strings.Contains(line, `"event":"go-frame-capture-failure"`) {
							_ = json.Unmarshal([]byte(line), &facts)
						}
					}
					if facts == nil || facts["reason"] != "capture deadline expired without a complete stable PNG" || facts["failure_kind"] != "authority" || facts["frame_index"] != 1.0 || facts["emulator"] != "alive" || facts["pine_answered"] != true || facts["snapshot_entries"] != 0.0 || !strings.Contains(result.Frames.Failure, "capture deadline expired") {
						t.Fatalf("capture failure facts: %v frames=%+v", facts, result.Frames)
					}
					return
				}
				if result.Interruption == nil || result.Interruption.Signal != syscall.SIGTERM.String() {
					t.Fatalf("interruption: %+v", result.Interruption)
				}
				if watch.Reason != probeControllerCutoff || result.Status != "INCOMPLETE" {
					t.Fatalf("cutoff: status %s watch %+v", result.Status, watch)
				}
				if result.Frames == nil || result.Frames.Failure != "" || result.Frames.CaptureErrors != 0 {
					t.Fatalf("cutoff counted as a capture failure: frames=%+v", result.Frames)
				}
				// For the held row: the second capture was admitted and the first
				// succeeded, so the signal landed inside the second capture before
				// its own expiry check (a later signal lets that capture succeed).
				if held && (result.Frames.Attempts != 2 || result.Frames.SampleSuccesses != 1) {
					t.Fatalf("held signal missed the second capture: frames=%+v", result.Frames)
				}
				return
			}
			if result.Status != "COMPLETED" {
				t.Fatalf("campaign lifecycle: %+v", result)
			}
			progress := bytes.Count(journal, []byte(`"event":"go-watch-progress"`))
			if err != nil || watch.WatchOutcome != row.outcome || watch.Reflips != row.reflips || row.samples != 0 && watch.Samples != row.samples || progress != watch.Samples {
				t.Fatalf("campaign watch: %+v progress=%d %v\n%s", watch, progress, err, journal)
			}
			if row.segment != nil {
				criteria, err := loadProbeCriteria()
				want, _, _ := criteria.union(*row.segment, "")
				if err != nil || len(want) != 1 {
					t.Fatal("criteria map", want, err)
				}
				type tags struct {
					Event    string
					Segment  *ProbeSegmentTag
					Criteria []string
				}
				for line := range bytes.SplitSeq(bytes.TrimSuffix(journal, []byte{'\n'}), []byte{'\n'}) {
					var event tags
					err := json.Unmarshal(line, &event)
					ids, mapped, _ := criteria.union(*row.segment, event.Event)
					if err != nil || event.Segment == nil || *event.Segment != *row.segment || !mapped || !slices.Equal(ids, event.Criteria) || !bytes.HasSuffix(line, []byte(`"criteria":["probe_orchestration_evidence.06"]}`)) {
						t.Fatalf("journal line lacks its spliced segment or mapped criteria: %s", line)
					}
				}
				for _, step := range result.Steps {
					if step.Segment == nil || *step.Segment != *row.segment || !slices.Equal(step.Criteria, want) {
						t.Fatalf("step lacks its segment tags: %+v", step)
					}
				}
				entries, err := os.ReadDir(filepath.Join(profile.Root, "receipts"))
				effects := 0
				for _, entry := range entries {
					if !regexp.MustCompile(`\.(pending|acquiring|acknowledged|complete)\.json$`).MatchString(entry.Name()) {
						continue
					}
					raw, _ := os.ReadFile(filepath.Join(profile.Root, "receipts", entry.Name()))
					var receipt tags
					if json.Unmarshal(raw, &receipt) != nil || receipt.Segment == nil || *receipt.Segment != *row.segment || !slices.Equal(receipt.Criteria, want) {
						t.Fatalf("receipt %s lacks its segment tags: %s", entry.Name(), raw)
					}
					effects++
				}
				if err != nil || effects < len(result.Steps) {
					t.Fatalf("tagged receipts: %d %v", effects, err)
				}
			}
			if !row.frames {
				return
			}
			frames := result.Frames
			csv, err := os.ReadFile(filepath.Join(profile.Root, "frames.csv"))
			if err != nil || frames == nil {
				t.Fatal("campaign frames", err)
			}
			rows := strings.Split(strings.TrimSuffix(string(csv), "\n"), "\n")[1:]
			layout := regexp.MustCompile(`^part-[0-9]{3}/f[0-9]{4,}\.jpg,[0-9]+\.[0-9]{1,2},0x[0-9a-f]+,[0-9]+,[0-9]+$`)
			for index, line := range rows {
				name, _, _ := strings.Cut(line, ",")
				if !layout.MatchString(line) || name != fmt.Sprintf("part-%03d/f%04d.jpg", index/2+1, index+1) {
					t.Fatal("frame row outside the part layout", index, line)
				}
				if _, err := os.Stat(filepath.Join(profile.Root, name)); err != nil {
					t.Fatal("frame row names no JPEG", err)
				}
			}
			if row.frameCap > 0 {
				if uint64(len(rows)) != row.frameCap || frames.SamplingEnded != "retained-frame cap reached" || frames.Status != "COMPLETED" || frames.Failure != "" || !bytes.Contains(journal, []byte(`"event":"go-frame-sampling-ended"`)) {
					t.Fatalf("frame cap did not end sampling cleanly: rows=%d %+v", len(rows), frames)
				}
				return
			}
			// The fixture repeats one image, so only a zero threshold keeps them
			// all, and a 4s cadence could fit at most two into four 1s polls. The
			// floor stays low because -race slows each capture several times.
			if len(rows) < 4 || uint64(len(rows)) != frames.SelectedCommits || frames.SelectedCommits != frames.SampleSuccesses || frames.CaptureErrors != row.captureErrors+frames.PreReadTimeouts || frames.PreReadTimeouts < row.preReadTimeouts || (row.preReadTimeouts == 0) != (frames.PreReadTimeouts == 0) || (frames.PreReadTimeouts == 0) != (frames.TimeoutGapSeconds == 0) || frames.Failure != "" {
				t.Fatalf("cadence or zero change threshold not applied: rows=%d %+v", len(rows), frames)
			}
		})
	}
	// Only a refused-capture segment may restrict a capture (plan 1.7a);
	// the restriction itself is a TestProbeLifecycle ordinary-capture row.
	t.Run("a capture restriction outside its segment is refused at load", func(t *testing.T) {
		profile, _ := probeLifecycleTestProfile(t, "offline-refused-capture", "watch-campaign-target")
		profile.Root = privateProbeTestRoot(t)
		for index, operation := range []string{"initial", "refuse-capture", "stop"} {
			profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
		}
		profile.Segment = &ProbeSegmentTag{ID: "L-06s", Kind: "smoke", Platform: probeHostOS}
		input, _ := json.Marshal(profile)
		if _, err := runProbeLifecycle(input, time.Now()); err == nil || err.Error() != "a capture restriction needs a refused-capture campaign segment" {
			t.Fatalf("capture restriction outside its segment: %v", err)
		}
		if entries, _ := os.ReadDir(profile.Root); len(entries) != 0 {
			t.Fatalf("refused profile wrote into the run root: %v", entries)
		}
	})
	// The diagnostic-03 recipe against the test child:
	// the child serves the hook zone words, and the ISO input is a synthetic
	// image whose only bytes are the hook recipe's edits. The embedded recipe
	// pins the real images and glyph map, so the row swaps in a copy that
	// pins this image and the child's glyph map instead; its words, and so
	// the zone, are unchanged. On the hook image the oracle read completes,
	// the other-image read is refused, cold relaunches the child, the stale
	// read is refused on the gone process, and the judge passes both rules;
	// on the release image the readback refuses the step before any read.
	for _, row := range []struct {
		name     string
		hook     bool
		reason   string // the observe-diagnostic step's reason when it does not complete
		shipped  bool   // keep the embedded recipe's real pins (image and glyph map)
		glyphPin bool   // keep only the embedded recipe's real glyph map pin
		noZone   bool   // the profile declares no zone policy
		runErr   string // the lifecycle's error
	}{
		{name: "diagnostic-03 reads the zone on the hook image and passes its oracle judge", hook: true},
		{name: "diagnostic-03 refuses the oracle read on an image without the hook words", reason: "hook image words differ from the recipe: 0x1234ac: pending"},
		{name: "the shipped recipe refuses an ISO that is not its output before hashing it", hook: true, shipped: true, reason: "hook image source is not the recipe's output image"},
		{name: "a scenario glyph map other than the recipe's pin is refused before the ISO hash", hook: true, glyphPin: true, reason: "the scenario glyph map is not the hook recipe's glyph map"},
		{name: "an oracle read without a zone policy ends the run", hook: true, noZone: true, runErr: "diagnostic request requires its pinned glyph map and zone policy"},
	} {
		t.Run(row.name, func(t *testing.T) {
			profile, _ := probeLifecycleTestProfile(t, "offline-diagnostic", "watch-campaign-target", "scenario-newgame", "zone-clean")
			profile.Root = privateProbeTestRoot(t)
			policy := *profile.Policy
			policy.PollMS, policy.MaxPolls, policy.UntilStory = 1000, 50, 3
			policy.WarnRepeats, policy.TerminalRepeats = 10, 60
			policy.Zone = probeTestZone(true)
			policy.Zone.StopOnTrip = true
			profile.Policy = &policy
			for index, operation := range probeSegmentOperations["diagnostic-03"][0] {
				profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			glyphs, err := os.ReadFile(profile.Scenario.Glyphmap.Path)
			if err != nil {
				t.Fatal(err)
			}
			var recipe map[string]json.RawMessage
			if err := json.Unmarshal(probeHookRecipeData, &recipe); err != nil {
				t.Fatal(err)
			}
			image := make([]byte, 0x4d6d80)
			recipe["source_size"], _ = json.Marshal(len(image))
			recipe["glyphmap_sha256"], _ = json.Marshal(fmt.Sprintf("%x", sha256.Sum256(glyphs)))
			var planned Recipes
			raw, _ := json.Marshal(recipe)
			if err := json.Unmarshal(raw, &planned); err != nil {
				t.Fatal(err)
			}
			edits, err := plan([]Recipes{planned}, Registry{}, glyphs, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, edit := range edits {
				words := edit.Old
				if row.hook {
					words = edit.New
				}
				copy(image[edit.Offset:], words)
			}
			isoPath := filepath.Join(t.TempDir(), "hook.iso")
			if err := os.WriteFile(isoPath, image, 0400); err != nil {
				t.Fatal(err)
			}
			isoSHA := fmt.Sprintf("%x", sha256.Sum256(image))
			profile.Inputs["iso"] = RegistryInput{Path: isoPath, Size: int64(len(image)), SHA256: isoSHA}
			recipe["output_sha256"], _ = json.Marshal(isoSHA)
			if row.glyphPin {
				recipe["glyphmap_sha256"], _ = json.Marshal("a662eb2f1e76182daf9a02080fecea85da8bcfd76e1621e1112be5caf2442b7d")
			}
			if !row.shipped {
				shipped := probeHookRecipeData
				t.Cleanup(func() { probeHookRecipeData = shipped })
				probeHookRecipeData, _ = json.Marshal(recipe)
			}
			if row.noZone {
				policy.Zone = nil
			}

			input, _ := json.Marshal(profile)
			result, err := runProbeLifecycle(input, time.Now())
			if row.runErr != "" {
				if err == nil || err.Error() != row.runErr || len(result.Steps) != 3 {
					t.Fatalf("diagnostic run without its zone: %v %+v", err, result.Steps)
				}
				return
			}
			if err != nil || len(result.Steps) != 8 || result.Steps[2].Zone == nil || result.Steps[2].Zone.Result != "clean" || result.Steps[7].Status != "COMPLETED" {
				t.Fatalf("diagnostic run: %v %+v", err, result.Steps)
			}
			read, cold := result.Steps[3], result.Steps[5]
			// Both refusal steps are request-level: no effect, memory report
			// or effect receipt.
			receipts, err := os.ReadDir(filepath.Join(profile.Root, "receipts"))
			if err != nil {
				t.Fatal(err)
			}
			for _, index := range []int{4, 6} {
				step := result.Steps[index]
				if len(step.Effects) != 0 || step.Memory != nil || step.Evidence != nil || slices.ContainsFunc(receipts, func(entry os.DirEntry) bool { return strings.HasPrefix(entry.Name(), step.Request.Nonce+"-") }) {
					t.Fatalf("a refused diagnostic read left effects: %+v", step)
				}
			}
			artifact := filepath.Join(profile.Root, "diagnostic-4-observe-diagnostic.memory.json")
			if row.reason != "" {
				if _, statErr := os.Lstat(artifact); read.Status == "COMPLETED" || read.Reason != row.reason || read.Memory != nil || read.Evidence != nil || !os.IsNotExist(statErr) {
					t.Fatalf("a readback refusal still read or recorded: %+v %v", read, statErr)
				}
				// The failed step left the state unknown, so the refusal
				// steps and the relaunch are refused by the operation table.
				for _, step := range result.Steps[4:7] {
					if step.Status != "REFUSED" || step.Reason != "lifecycle operation not valid in current state" {
						t.Fatalf("a step after a failed oracle read: %+v", step)
					}
				}
				return
			}
			// The cold relaunch: a new process at epoch 2.
			if cold.Status != "COMPLETED" || cold.Owned == nil || result.Steps[2].Owned == nil || cold.Owned.PID == result.Steps[2].Owned.PID || cold.Epoch != result.Steps[2].Epoch+1 {
				t.Fatalf("cold relaunch: %+v", cold)
			}
			if image, stale := result.Steps[4], result.Steps[6]; image.Status != "REFUSED" || image.Reason != "other image read refused: probe memory plan image differs from the session image" || stale.Status != "REFUSED" || stale.Reason != "stale session read refused: probe runtime process stat unavailable: os: process already finished" && !strings.HasPrefix(stale.Reason, "stale session read refused: probe runtime process identity is stale") {
				t.Fatalf("native refusals: %+v %+v", image, stale)
			}
			memory := read.Memory
			if read.Status != "COMPLETED" || memory == nil || read.Evidence == nil || read.Evidence.Path != artifact || memory.Provenance != "owned_go" || !memory.ProcessGuarded || memory.ImageSHA256 != isoSHA || memory.ISOSHA256 != isoSHA || len(memory.Observations) != 15 {
				t.Fatalf("oracle read step: %+v memory %+v", read, memory)
			}
			// The guarded reads returned the hook words; the counter is above
			// the watch's last read.
			if memory.Observations[0].ID != "0x00100008" || memory.Observations[0].Value != 0x70000c28 || memory.Observations[3].ID != "0x001234ac" || memory.Observations[3].Value != 0x8fa200b0 || memory.Observations[13].ID != "0x00537434" || memory.Observations[13].Value <= uint64(result.Steps[2].Zone.Words[12]) {
				t.Fatalf("oracle read values: %+v", memory.Observations)
			}
			// The diagnostic-03 judge over the produced report passes both
			// rules it can judge offline (no battery report is pinned here).
			verdict := &ProbeSegmentVerdict{Status: "PASS"}
			checkProbeDiagnostic03(probeHostOS, ProbeSegmentRun{Profile: &profile}, result, verdict)
			for _, want := range []string{"L-03 oracle reads: 14 words equal the recipe words read back from the hook image; counter at ", "L-03 native refusals: other image and stale session refused with no effects"} {
				if !slices.ContainsFunc(verdict.Reasons, func(reason string) bool { return strings.HasPrefix(reason, want) }) {
					t.Fatalf("diagnostic judge over the produced report: %s %q", verdict.Status, verdict.Reasons)
				}
			}
		})
	}
	// The diagnostic plan (planProbeDiagnosticRead) on the shared hook zone:
	// 15 u32 reads, every word but the counter guarded; refused without an
	// image, with a word the recipe does not list, or with an address twice.
	t.Run("the diagnostic plan and its refusals", func(t *testing.T) {
		base := ProbeMemoryBundle{Version: 1, ImageSHA256: strings.Repeat("2", 64)}
		for _, row := range []struct {
			name, refusal string
			change        func(*ProbeMemoryBundle, *ProbeZoneWatch)
		}{
			{name: "the hook zone"},
			{name: "no image", refusal: "a diagnostic read must bind its image", change: func(base *ProbeMemoryBundle, _ *ProbeZoneWatch) { base.ImageSHA256 = "" }},
			{name: "a word outside the recipe", refusal: "diagnostic zone word 0x00100000 is not a hook recipe word", change: func(_ *ProbeMemoryBundle, zone *ProbeZoneWatch) {
				zone.Words = append(zone.Words, ProbeZoneWord{Address: 0x100000})
			}},
			{name: "a guard listed as a word too", refusal: "diagnostic zone lists a word address twice", change: func(_ *ProbeMemoryBundle, zone *ProbeZoneWatch) {
				zone.Words = append(zone.Words, zone.Guards[0])
			}},
		} {
			planned, zone := base, probeTestZone(true)
			if row.change != nil {
				row.change(&planned, zone)
			}
			got, err := planProbeDiagnosticRead(planned, *zone)
			switch {
			case row.refusal != "" && (err == nil || err.Error() != row.refusal):
				t.Fatalf("%s: %v", row.name, err)
			case row.refusal == "" && (err != nil || len(got.Requests) != 15 || len(got.Decoders) != 15 || len(got.WordGuards) != 14 || got.Requests[0].ID != "0x00100008" || got.Requests[14].ID != "0x005374f0" || got.WordGuards["0x001234ac"] != 0x8fa200b0 || got.ImageSHA256 != base.ImageSHA256):
				t.Fatalf("%s: %+v %v", row.name, got, err)
			}
			if _, counterGuarded := got.WordGuards["0x00537434"]; counterGuarded {
				t.Fatal("the rising counter is guarded")
			}
		}
	})
	// The offline rehearsal (plan 3.5): a v2 campaign drives fixture soak
	// segments through the scheduler. A full soak (UNKNOWN: rule 5 judges
	// only the 60,000-frame profile), a soak without frame sampling (FAIL), a
	// dependent of that soak (skipped, UNKNOWN), an independent soak that
	// leaves residue (FAIL, halts) and one segment the halt never reaches.
	// The criteria verdict re-checks the same outcomes and, the root being a
	// rehearsal, credits nothing. A second root stops on the blocked
	// dependent with -stop-after.
	t.Run("a v2 campaign continues past failures, skips dependents and halts on residue", func(t *testing.T) {
		root := privateProbeTestRoot(t)
		// Segment L-SOAK3 leaves one stray emulator behind.
		probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
		probeCampaignResidue = func(profile *ProbeLifecycleProfile) ([]string, error) {
			if profile != nil && profile.Session == "L-SOAK3" {
				return []string{"PCSX2 process pid 1"}, nil
			}
			return []string{}, nil
		}
		t.Cleanup(func() {
			probeCampaignFreeDisk, probeCampaignResidue = probeAvailableStorage, observeProbeCampaignResidue
		})
		spec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: root, Platform: probeHostOS, Purpose: "rehearsal", CriteriaSHA256: fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData))}
		spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: "rig", Kind: "rig"})
		for _, segment := range []struct {
			id        string
			dependsOn []string
			frames    bool
		}{
			{"L-SOAK1", []string{"rig"}, true},
			{"L-SOAK2", []string{"rig"}, false},
			// Short ids keep each root socket path within the Linux sun_path bound.
			{"L-SOAK2B", []string{"L-SOAK2"}, true},
			{"L-SOAK3", []string{"rig"}, true},
			{"L-SOAK4", []string{"rig"}, true},
		} {
			profile, _ := probeLifecycleTestProfile(t, segment.id, "watch-campaign-target", "scenario-newgame", "zone-release-clean")
			profile.Root = filepath.Join(root, segment.id)
			if err := os.Mkdir(profile.Root, 0700); err != nil {
				t.Fatal(err)
			}
			policy := *profile.Policy
			policy.PollMS, policy.MaxPolls, policy.UntilStory = 1000, 50, 3
			policy.WarnRepeats, policy.TerminalRepeats = 10, 60
			policy.MaxRecoveries = 0           // the campaign allows no recovery outside the .05 scenarios B and C
			policy.Zone = probeTestZone(false) // spec load requires the zone on every watch segment
			profile.Policy = &policy
			if segment.frames {
				zero := 0.0
				profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 90, MaxRetainedFrames: 4096, MaxManagedFiles: 4096, MaxManagedBytes: 512 << 20, MaxJournalBytes: 8 << 20, CaptureIntervalMS: 50, MinChange: &zero, FramesPerPart: 2}
			}
			for index, operation := range []string{"initial", "newgame", "watch", "stop"} {
				profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			spec.ReleaseImageSHA256, spec.ProgramSHA256 = profile.Inputs["iso"].SHA256, profile.Program.SHA256
			spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: segment.id, Kind: "soak", Profile: &profile, DependsOn: segment.dependsOn})
		}
		raw, _ := json.Marshal(spec)
		// A fresh campaign refuses a segment root that is not empty (a reused
		// rehearsal root), before anything is written.
		stray := filepath.Join(root, "L-SOAK4", "1-initial.complete.json")
		if err := os.WriteFile(stray, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := runProbeSequence(raw, ""); err == nil || !strings.Contains(err.Error(), "must exist and be empty on a fresh campaign") {
			t.Fatal("a fresh campaign took a used segment root:", err)
		}
		if err := os.Remove(stray); err != nil {
			t.Fatal(err)
		}
		report, err := runProbeSequence(raw, "")
		statuses := map[string]string{}
		reasons := map[string][]string{}
		for _, outcome := range report.Segments {
			statuses[outcome.Segment.ID], reasons[outcome.Segment.ID] = outcome.Status, outcome.Reasons
		}
		want := map[string]string{"rig": "PASS", "L-SOAK1": "UNKNOWN", "L-SOAK2": "FAIL", "L-SOAK2B": "UNKNOWN", "L-SOAK3": "FAIL"}
		if err != nil || report.Status != "HALTED" || !strings.Contains(report.Reason, "L-SOAK3") || len(statuses) != len(want) || fmt.Sprint(statuses) != fmt.Sprint(want) {
			t.Fatalf("campaign outcome %s %q: %v %v %v", report.Status, report.Reason, statuses, reasons, err)
		}
		// The full soak is UNKNOWN only for what a rehearsal cannot show: rule 5
		// (its frame cap is not the 60,000 one) and the emulator log.
		for _, reason := range reasons["L-SOAK1"] {
			if !strings.HasPrefix(reason, "gate 4 rule 5") && reason != "the soak left no emulator log" {
				t.Fatalf("full soak reason %q", reason)
			}
		}
		if entries, _ := os.ReadDir(filepath.Join(root, "L-SOAK2B")); len(entries) != 0 {
			t.Fatal("a skipped dependent ran")
		}
		if entries, _ := os.ReadDir(filepath.Join(root, "L-SOAK4")); len(entries) != 0 {
			t.Fatal("a segment ran after the halt")
		}
		// Each run-time profile is the declared one plus its segment tag, and
		// the index pins it with the controller that ran it.
		index, err := os.ReadFile(filepath.Join(root, "campaign-index.jsonl"))
		lines := bytes.Split(bytes.TrimSuffix(index, []byte{'\n'}), []byte{'\n'})
		if err != nil || len(lines) != len(want) {
			t.Fatalf("campaign index: %d lines %v", len(lines), err)
		}
		var first ProbeCampaignIndexEntry
		if json.Unmarshal(lines[1], &first) != nil || first.Profile == nil || first.Report == nil || first.Journal == nil || len(first.Receipts) == 0 || first.Controller.SHA256 == "" {
			t.Fatalf("first soak index entry: %s", lines[1])
		}
		// The scheduler pins the soak's frames.csv among its evidence; the
		// fixture child writes no emulator log, so none is pinned.
		pinnedName := func(prefix string) bool {
			return slices.ContainsFunc(first.Evidence, func(input RegistryInput) bool { return strings.HasPrefix(filepath.Base(input.Path), prefix) })
		}
		if !pinnedName("frames.csv") || pinnedName("emulog") {
			t.Fatalf("first soak evidence pins: %+v", first.Evidence)
		}
		profileRaw, _ := os.ReadFile(first.Profile.Path)
		declared := *spec.Segments[1].Profile
		declared.Segment = &first.Segment
		declaredRaw, _ := json.Marshal(declared)
		if fmt.Sprintf("%x", sha256.Sum256(profileRaw)) != first.Profile.SHA256 || !bytes.Equal(profileRaw, declaredRaw) {
			t.Fatalf("run-time profile differs from the declared one:\n%s", profileRaw)
		}
		// The verdict re-checks the same outcomes from a copy of the root, so
		// no recorded absolute path is read; L-SOAK4 never ran.
		moved := filepath.Join(t.TempDir(), "copied-root")
		if err := os.CopyFS(moved, os.DirFS(root)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(moved, 0700); err != nil {
			t.Fatal(err)
		}
		verdict, err := verdictProbeCriteria([]string{moved})
		if err != nil {
			t.Fatal(err)
		}
		for _, outcome := range verdict.Segments {
			expected, ran := want[outcome.Segment.ID]
			if !ran {
				expected = "UNKNOWN"
			}
			if outcome.Status != expected || !outcome.NonCredit {
				t.Fatalf("verdict for %s is %s %v (non-credit %v), scheduler said %s", outcome.Segment.ID, outcome.Status, outcome.Reasons, outcome.NonCredit, expected)
			}
		}
		specRaw, _ := os.ReadFile(filepath.Join(root, "sequence.pending.json"))
		if verdict.Status != "UNKNOWN" || len(verdict.Inputs) != 1 || verdict.Inputs[0].Purpose != "rehearsal" || verdict.Inputs[0].SpecSHA256 != fmt.Sprintf("%x", sha256.Sum256(specRaw)) || verdict.Inputs[0].IndexSHA256 != fmt.Sprintf("%x", sha256.Sum256(index)) {
			t.Fatalf("verdict inputs %s %+v", verdict.Status, verdict.Inputs)
		}
		for _, criterion := range verdict.Criteria {
			if criterion.Status != "UNKNOWN" {
				t.Fatalf("a rehearsal credited %+v", criterion)
			}
		}
		// -stop-after on a blocked segment still stops cleanly: its line is
		// written, its own UNKNOWN stays in segments, and nothing after runs.
		blocked := spec
		blocked.Root = privateProbeTestRoot(t)
		blocked.Segments = []ProbeSegmentSpec{spec.Segments[0]}
		for _, kept := range []ProbeSegmentSpec{spec.Segments[2], spec.Segments[3], spec.Segments[5]} {
			profile := *kept.Profile
			profile.Root = filepath.Join(blocked.Root, kept.ID)
			if err := os.Mkdir(profile.Root, 0700); err != nil {
				t.Fatal(err)
			}
			kept.Profile = &profile
			blocked.Segments = append(blocked.Segments, kept)
		}
		blockedRaw, _ := json.Marshal(blocked)
		report, err = runProbeSequence(blockedRaw, "L-SOAK2B")
		if err != nil || report.Status != "STOPPED" || report.Reason != "stopped after L-SOAK2B as -stop-after asked; not run: L-SOAK4" || len(report.Segments) != 3 || report.Segments[2].Status != "UNKNOWN" {
			t.Fatalf("stop on a blocked segment: %+v %v", report, err)
		}
		if entries, _ := os.ReadDir(filepath.Join(blocked.Root, "L-SOAK4")); len(entries) != 0 {
			t.Fatal("a segment ran after the stop")
		}
	})
}

func TestProbeEndReason(t *testing.T) {
	step := func(outcome, reason string, exited bool) ProbeLifecycleStep {
		return ProbeLifecycleStep{WatchOutcome: outcome, Reason: reason, ExitedBeforeStop: exited}
	}
	gap := "frame sampler successful capture gap exceeded120s"
	for _, row := range []struct {
		name   string
		report ProbeLifecycleReport
		timing *ProbeLifecycleTiming
		want   string
	}{
		{"fatal signal wins over a reached target", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("TARGET", "", false)}, Exits: []ProbeExitStatus{{Process: "native", Code: -1, Signal: 11}}}, nil, "crash_signal_observed"},
		{"SIGKILL is an exit of unknown cause", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", "probe runtime process identity is stale: process already finished", false), step("", "", true)}, Exits: []ProbeExitStatus{{Process: "native", Code: -1, Signal: 9}}}, nil, "emulator_exited_cause_unknown"},
		{"interruption", ProbeLifecycleReport{Interruption: &ProbeInterruption{Signal: "terminated"}}, &ProbeLifecycleTiming{WorkExpired: true}, "runner_error"},
		{"controller deadline", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", probeControllerCutoff, false)}}, &ProbeLifecycleTiming{WorkExpired: true}, "runner_time_limit"},
		{"sampler run time", ProbeLifecycleReport{Frames: &ProbeFrameSummary{Failure: "frame sampler run-time budget exhausted"}}, nil, "runner_time_limit"},
		{"sampler gap ended the watch", ProbeLifecycleReport{Frames: &ProbeFrameSummary{Failure: gap}, Steps: []ProbeLifecycleStep{step("", gap, false)}}, nil, "runner_error"},
		{"final health after the target", ProbeLifecycleReport{Frames: &ProbeFrameSummary{Failure: gap}, Steps: []ProbeLifecycleStep{step("FINALE", "", false)}}, nil, "runner_error"},
		{"final health after an exit", ProbeLifecycleReport{Frames: &ProbeFrameSummary{Failure: gap}, Steps: []ProbeLifecycleStep{step("", "", true)}}, nil, "emulator_exited_cause_unknown"},
		{"sampler failure caused by an exit", ProbeLifecycleReport{Frames: &ProbeFrameSummary{Failure: "frame sampler capture capture pre-read: probe runtime process identity is stale: os: process already finished"}, Steps: []ProbeLifecycleStep{step("", "frame sampler capture capture pre-read: probe runtime process identity is stale: os: process already finished", false), step("", "", true)}}, nil, "emulator_exited_cause_unknown"},
		{"a trip ranks after a fatal signal", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("TRIPPED", "zone tripwire", false)}, Exits: []ProbeExitStatus{{Process: "native", Code: -1, Signal: 11}}}, nil, "crash_signal_observed"},
		{"a trip ranks after an interruption", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("TRIPPED", "zone tripwire", false)}, Interruption: &ProbeInterruption{Signal: "terminated"}}, nil, "runner_error"},
		{"a trip ranks above the time limit and a stall", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("STALLED", "progress stalled", false), step("TRIPPED", "zone tripwire", false)}}, &ProbeLifecycleTiming{WorkExpired: true}, "zone_tripwire"},
		{"stall", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("STALLED", "progress stalled", false)}}, nil, "watchdog_stall"},
		{"target", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("TARGET", "", false)}}, nil, "story_target_reached"},
		{"PINE", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", probePINEUnreachable+": EOF", false)}}, nil, "pine_unreachable"},
		{"PINE on a status or verify read", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", probeObservationPINEUnreachable+": incomplete probe packet: i/o timeout", false)}}, nil, "pine_unreachable"},
		{"PINE on a scenario UI read", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", probeObservationPINEUnreachable+": UI acquisition deadline exhausted: i/o timeout", false)}}, nil, "pine_unreachable"},
		{"anything else", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", "fresh intro handoff owner changed", false)}}, nil, "autoplay_failure"},
	} {
		if got := probeEndReason(row.report, row.timing); got != row.want {
			t.Errorf("%s: %s, want %s", row.name, got, row.want)
		}
	}
}

// probeCampaignPeakRSSKB is gate 2's controller peak RSS bound (VmHWM, kB)
// for a 60,000-frame, 30 h run. It is an acceptance limit, not a controller
// input, so it is not in examples/probe-campaign/profile.json (which the
// controller decodes strictly). Owner decision 2026-12-05: 300 MB, up from
// 200 MB. B3 tracks every retained file (about 1 KB of live heap each) and
// Go's collector keeps headroom on top; measured 77 MB at 6,000 frames and
// 256 MB at 60,000, with no heap left in use after the run (not a leak).
const probeCampaignPeakRSSKB = 300 << 10

// TestProbeCampaignScale is gate 2 for long frame runs and is env gated.
//
// DOKAPON_CAMPAIGN_SCALE_FRAMES=N runs one sampled offline campaign until the
// retained-frame cap N ends sampling (capture waits only 1 ms, so the frame
// gaps are controller overhead). It checks that the median gap of the last
// 1,000 frames is within 10 % of the first 1,000 and both are under 150 ms,
// that the process RSS high-water stays under probeCampaignPeakRSSKB, that no artifact audit
// took 2 s, that forced audits stay within frames/200 + 4, and that the
// journal projected per frame to the campaign profile's retained-frame cap
// (plus 30 h of health events) stays under its journal limit.
//
// DOKAPON_CAMPAIGN_SCALE_INJECT=all instead runs each tampering injection in
// a short run (DOKAPON_CAMPAIGN_SCALE_FRAMES, default 600) and checks it is
// refused no later than its listed point: the next sampler tick for a new or
// changed name or an append-file change, the next audit for an in-place
// change, and the stop's finalization for a file planted just before STOP.
// TestProbeZoneStepReaders checks the optional step zone field against every
// reader of a lifecycle report (zone credit plan 3c). Each reader decodes
// with plain json.Unmarshal into the type named here, so the row decodes a
// report with a zone step into that type and expects it back byte for byte; a report
// without one must keep its bytes, so no existing report changes.
func TestProbeZoneStepReaders(t *testing.T) {
	zone := &ProbeZoneStep{Result: "clean", Compared: 3, Unguarded: 2, Guards: []ProbeHexWord{0x70000c28, 0x27bdffe0}, Words: []ProbeHexWord{0x8fa200b0, 0}}
	report := ProbeLifecycleReport{Version: 1, Session: "zone-readers", Steps: []ProbeLifecycleStep{{Status: "COMPLETED", WatchOutcome: "OBSERVED", Samples: 5, Zone: zone}}}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	sequenceRaw, err := json.Marshal(ProbeSequenceRun{Recipe: "zone-readers", Lifecycle: report})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		reader string
		data   []byte
		target any
	}{
		{"campaign index loader (probe_criteria.go, run.Report)", raw, &ProbeLifecycleReport{}},
		{"resume source run (probe_lifecycle.go, source)", raw, &ProbeLifecycleReport{}},
		{"Go resume evidence (probe_evidence.go, run)", raw, &ProbeLifecycleReport{}},
		{"sequence entry (ProbeSequenceRun.Lifecycle)", sequenceRaw, &ProbeSequenceRun{}},
	} {
		err := json.Unmarshal(row.data, row.target)
		var decoded ProbeLifecycleReport
		switch target := row.target.(type) {
		case *ProbeLifecycleReport:
			decoded = *target
		case *ProbeSequenceRun:
			decoded = target.Lifecycle
		}
		again, _ := json.Marshal(decoded)
		if err != nil || len(decoded.Steps) != 1 || decoded.Steps[0].Zone == nil || !bytes.Equal(again, raw) {
			t.Errorf("%s: %+v %v", row.reader, decoded.Steps, err)
		}
	}
	// A zone word decodes only from the form it is written in.
	for _, bad := range []string{`1`, `"0x1"`, `"00x0537434"`, `"0x0053743g"`, `"0x100000000"`} {
		var word ProbeHexWord
		if json.Unmarshal([]byte(bad), &word) == nil {
			t.Errorf("zone word %s decoded as 0x%x", bad, uint32(word))
		}
	}
	report.Steps[0].Zone = nil
	plain, _ := json.Marshal(report)
	if bytes.Contains(plain, []byte(`"zone"`)) {
		t.Fatalf("a step without a zone policy writes the zone field: %s", plain)
	}
}

func TestProbeCampaignScale(t *testing.T) {
	frames, framesErr := strconv.Atoi(os.Getenv("DOKAPON_CAMPAIGN_SCALE_FRAMES"))
	inject := os.Getenv("DOKAPON_CAMPAIGN_SCALE_INJECT")
	if framesErr != nil && inject == "" {
		t.Skip("set DOKAPON_CAMPAIGN_SCALE_FRAMES or DOKAPON_CAMPAIGN_SCALE_INJECT=all to run the frame scale gate")
	}
	if framesErr != nil {
		frames = 600
	}
	// run drives one campaign. At injectAt retained frames it calls tamper
	// once; at the cap it lets the fixture reach the story target.
	run := func(t *testing.T, injectAt int, tamper func(root string)) (ProbeLifecycleReport, string, []float64, int) {
		profile, _ := probeLifecycleTestProfile(t, "offline-campaign-scale", "watch-campaign-target", "campaign-scale")
		// The Windows rig (W-0) requires this line in its scale run: the
		// binary that ran, hashed by the profile builder.
		t.Logf("%s%s", probeW0BinaryLine, profile.Program.SHA256)
		profile.Root = privateProbeTestRoot(t)
		// A campaign soak is tagged, so the projection counts the spliced tags.
		profile.Segment = &ProbeSegmentTag{ID: "L-SOAK", Kind: "soak", Platform: "linux"}
		policy := *profile.Policy
		policy.PollMS, policy.MaxPolls, policy.UntilStory = 20000, 4096, 99
		policy.WarnRepeats, policy.TerminalRepeats = 10, 4096
		profile.Policy = &policy
		zero := 0.0
		profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 6 * 3600, MaxRetainedFrames: uint64(frames), MaxManagedFiles: 1 << 20, MaxManagedBytes: 64 << 30, MaxJournalBytes: 128 << 20, CaptureIntervalMS: 1, MinChange: &zero, FramesPerPart: 200}
		for index, operation := range []string{"initial", "watch", "stop"} {
			profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
		}
		input, _ := json.Marshal(profile)
		finished, watched := make(chan struct{}), make(chan int, 1)
		go func() {
			tampered := -1
			defer func() { watched <- tampered }()
			for {
				select {
				case <-finished:
					return
				case <-time.After(200 * time.Millisecond):
				}
				csv, _ := os.ReadFile(filepath.Join(profile.Root, "frames.csv"))
				rows := bytes.Count(csv, []byte{'\n'}) - 1
				if tamper != nil && tampered < 0 && rows >= injectAt {
					tamper(profile.Root)
					tampered = rows
				}
				if rows >= frames {
					_ = os.WriteFile(probeFixtureSidePath(profile.Root, "scale-done"), nil, 0600)
				}
			}
		}()
		result, err := runProbeLifecycle(input, time.Now())
		close(finished)
		tamperedAt := <-watched
		if len(result.Steps) != 3 || result.Frames == nil || tamper == nil && err != nil {
			t.Fatalf("scale run: %+v %v", result, err)
		}
		csv, _ := os.ReadFile(filepath.Join(profile.Root, "frames.csv"))
		var times []float64
		for _, line := range strings.Split(strings.TrimSuffix(string(csv), "\n"), "\n")[1:] {
			fields := strings.Split(line, ",")
			value, err := strconv.ParseFloat(fields[1], 64)
			if err != nil {
				t.Fatal("frame time", line)
			}
			times = append(times, value)
		}
		return result, profile.Root, times, tamperedAt
	}
	if inject == "" {
		result, root, times, _ := run(t, 0, nil)
		// STOP cleanup must stay inside its reserve and still write its timing
		// receipt, at any frame count.
		_, receiptErr := os.Stat(filepath.Join(root, "receipts", "controller-timing.json"))
		if result.Timing == nil || result.Timing.CleanupNS >= result.Timing.StopReserveNS || receiptErr != nil || result.Steps[2].Status != "COMPLETED" {
			t.Fatalf("STOP cleanup outside its reserve or without its timing receipt: %+v %v", result.Timing, receiptErr)
		}
		if len(times) < 2002 {
			t.Fatalf("too few frames for the gate: %d (failure %q)", len(times), result.Frames.Failure)
		}
		// Frame gaps (ms), sorted, for the median, p99 and maximum.
		gaps := func(part []float64) []float64 {
			sorted := make([]float64, 0, len(part)-1)
			for index := 1; index < len(part); index++ {
				sorted = append(sorted, (part[index]-part[index-1])*1000)
			}
			slices.Sort(sorted)
			return sorted
		}
		all, first, last := gaps(times), gaps(times[:1001]), gaps(times[len(times)-1001:])
		early, late := first[len(first)/2], last[len(last)/2]
		p99, longest := all[len(all)*99/100], all[len(all)-1]
		status, _ := os.ReadFile("/proc/self/status")
		highWater := ""
		for line := range strings.SplitSeq(string(status), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				highWater = strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:"))
			}
		}
		kilobytes, _ := strconv.Atoi(strings.TrimSuffix(highWater, " kB"))
		journal, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
		var health struct {
			Audits  int   `json:"artifact_audits"`
			Forced  int   `json:"forced_audits"`
			Longest int64 `json:"longest_audit_ms"`
		}
		healthBytes, healthEvents := 0, 0
		for line := range bytes.SplitSeq(journal, []byte{'\n'}) {
			if bytes.Contains(line, []byte(`"go-frame-health"`)) {
				_ = json.Unmarshal(line, &health)
				healthBytes, healthEvents = healthBytes+len(line)+1, healthEvents+1
			}
		}
		// Owner decision: an offline run is far faster than native pace, so the
		// journal is projected per frame, not per hour: the run's bytes per frame
		// (health events excluded) times the campaign profile's retained-frame
		// cap, plus one health event every 10 s for 30 h, against that profile's
		// journal limit. Events written after the cap ends sampling (watch polls
		// until the story target) are not projected.
		campaignRaw, err := os.ReadFile("examples/probe-campaign/profile.json")
		var campaign ProbeLifecycleProfile
		if err != nil || json.Unmarshal(campaignRaw, &campaign) != nil || campaign.Frames == nil {
			t.Fatal("campaign profile limits", err)
		}
		retainedCap, journalLimit := float64(campaign.Frames.MaxRetainedFrames), float64(campaign.Frames.MaxJournalBytes)
		perFrame := float64(len(journal)-healthBytes) / float64(len(times))
		perHealth := float64(healthBytes) / float64(max(healthEvents, 1))
		projected := perFrame*retainedCap + perHealth*30*3600/10
		t.Logf("frames=%d end=%s early_median_ms=%.1f late_median_ms=%.1f p99_ms=%.1f max_ms=%.1f stop_cleanup_ms=%d rss_hwm=%s audits=%d forced=%d longest_audit_ms=%d journal_bytes=%d journal_projected_bytes=%.0f (%.0f B/frame) failure=%q", len(times), result.EndReason, early, late, p99, longest, result.Timing.CleanupNS/1e6, highWater, health.Audits, health.Forced, health.Longest, len(journal), projected, perFrame, result.Frames.Failure)
		// Forced audits come from new part folders (one per 200 frames) and epoch
		// changes, not from each capture's own snapshot and part-folder churn.
		forcedBound := len(times)/200 + 4
		if result.Frames.Failure != "" || result.Frames.SamplingEnded == "" || early >= 150 || late >= 150 || late > early*1.1 || kilobytes >= probeCampaignPeakRSSKB || health.Longest >= 2000 || health.Forced > forcedBound || projected > journalLimit {
			t.Fatalf("gate 2 thresholds missed: early %.1f ms, late %.1f ms, rss %s, longest audit %d ms, forced audits %d (bound %d), journal %.0f B projected", early, late, highWater, health.Longest, health.Forced, forcedBound, projected)
		}
		return
	}
	firstJPEG := func(root string) string {
		matches, _ := filepath.Glob(filepath.Join(root, "part-001", "*.jpg"))
		if len(matches) == 0 {
			t.Error("no JPEG to tamper with")
			return filepath.Join(root, "part-001", "missing.jpg")
		}
		return matches[0]
	}
	audit := probeArtifactAuditPeriod.Seconds() + 3
	for _, row := range []struct {
		name string
		// path (relative to the run root) and the rules a refusal of it may carry.
		path  string
		rules []string
		atCap bool
		// Frame time (s) allowed after the tamper; 0 means the next tick.
		within float64
		tamper func(root string)
	}{
		{name: "plant after an audit", path: "unexpected.bin", rules: []string{"unclaimed-name"}, tamper: func(root string) { _ = os.WriteFile(filepath.Join(root, "unexpected.bin"), []byte("x"), 0600) }},
		{name: "plant before STOP", path: "late.bin", rules: []string{"unclaimed-name"}, atCap: true, tamper: func(root string) { _ = os.WriteFile(filepath.Join(root, "late.bin"), []byte("{}"), 0600) }},
		{name: "hard link", path: "part-001/linked.jpg", rules: []string{"hard-link"}, tamper: func(root string) { _ = os.Link(firstJPEG(root), filepath.Join(root, "part-001", "linked.jpg")) }},
		{name: "0666", path: "part-001/f0001.jpg", rules: []string{"foreign-access"}, within: audit, tamper: func(root string) { _ = os.Chmod(firstJPEG(root), 0666) }},
		{name: "symlink", path: "link", rules: []string{"not-regular"}, tamper: func(root string) { _ = os.Symlink("/etc/hostname", filepath.Join(root, "link")) }},
		{name: "same-size JPEG edit", path: "part-001/f0001.jpg", rules: []string{"changed-immutable"}, within: audit, tamper: func(root string) {
			if file, err := os.OpenFile(firstJPEG(root), os.O_WRONLY, 0); err == nil {
				_, _ = file.WriteAt([]byte{0}, 100)
				_ = file.Close()
			}
		}},
		{name: "truncate then regrow the CSV", path: "frames.csv", rules: []string{"changed-immutable", "append-changed", "append-tail"}, tamper: func(root string) {
			path := filepath.Join(root, "frames.csv")
			if data, err := os.ReadFile(path); err == nil {
				_ = os.Truncate(path, 0)
				_ = os.WriteFile(path, data, 0600)
			}
		}},
		{name: "journal byte rewrite", path: "events.jsonl", rules: []string{"changed-immutable", "append-changed", "append-tail"}, tamper: func(root string) {
			if file, err := os.OpenFile(filepath.Join(root, "events.jsonl"), os.O_WRONLY, 0); err == nil {
				_, _ = file.WriteAt([]byte{' '}, 1)
				_ = file.Close()
			}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			injectAt := frames / 2
			if row.atCap {
				injectAt = frames
			}
			result, root, times, tamperedAt := run(t, injectAt, row.tamper)
			// Refusal facts from the journaled events, and from the failure for a
			// tampered journal that cannot take its own refusal event.
			journal, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
			var refusals []probeArtifactRefusal
			facts := [][]byte{[]byte(strings.TrimPrefix(result.Frames.Failure, "artifact refusal: "))}
			for line := range bytes.SplitSeq(journal, []byte{'\n'}) {
				if bytes.Contains(line, []byte(`"event":"go-artifact-refusal"`)) {
					facts = append(facts, line)
				}
			}
			for _, data := range facts {
				var refusal probeArtifactRefusal
				if json.Unmarshal(data, &refusal) == nil && refusal.Path != "" {
					refusals = append(refusals, refusal)
				}
			}
			if tamperedAt < 0 || !slices.ContainsFunc(refusals, func(refusal probeArtifactRefusal) bool {
				return refusal.Path == filepath.Join(root, row.path) && slices.Contains(row.rules, refusal.Rule)
			}) {
				t.Fatalf("tamper at %d frames not refused as %s %v: %+v (failure %q)", tamperedAt, row.path, row.rules, refusals, result.Frames.Failure)
			}
			if row.atCap {
				// Planted just before STOP: the stop completes and writes its receipt.
				_, receiptErr := os.Stat(filepath.Join(root, "receipts", "controller-timing.json"))
				if result.Steps[2].Status != "COMPLETED" || receiptErr != nil {
					t.Fatalf("STOP after a late plant: %s %q %v", result.Steps[2].Status, result.Steps[2].Reason, receiptErr)
				}
			}
			// No later than the listed point: frames retained after the tamper.
			if !row.atCap && tamperedAt < len(times) {
				after := times[len(times)-1] - times[max(0, tamperedAt-1)]
				if row.within == 0 && len(times) > tamperedAt+3 || row.within > 0 && after > row.within {
					t.Fatalf("refused too late: tamper at %d, %d frames retained, %.1f s after", tamperedAt, len(times), after)
				}
			}
			t.Logf("tamper at %d of %d frames refused: %q", tamperedAt, len(times), result.Frames.Failure)
		})
	}
}

// TestProbeCampaignExample keeps the documented example profile and settings
// decodable with the campaign values the README states.
func TestProbeCampaignExample(t *testing.T) {
	raw, err := os.ReadFile("examples/probe-campaign/profile.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var profile ProbeLifecycleProfile
	if err := decoder.Decode(&profile); err != nil {
		t.Fatal("example profile", err)
	}
	operations := []string{}
	for _, request := range profile.Requests {
		operations = append(operations, request.Operation)
	}
	frames, policy := profile.Frames, profile.Policy
	if policy == nil || frames == nil || frames.MinChange == nil || policy.UntilStory != 50 || policy.MaxDistinctSkips < 1 || policy.MaxDistinctSkips > 32 || policy.PollMS != 20000 || policy.WarnRepeats != 10 || policy.TerminalRepeats != 60 || frames.MaxRunSeconds != 72*3600 || frames.CaptureIntervalMS != 50 || *frames.MinChange != 0 || frames.FramesPerPart != 200 || frames.MaxJournalBytes != 128<<20 || profile.PadBackend != "uinput" || !slices.Equal(operations, []string{"initial", "newgame", "watch", "stop"}) {
		t.Fatalf("example profile drifted from the README: %+v %+v %v", policy, frames, operations)
	}
	settings, err := os.ReadFile("examples/probe-campaign/settings.ini")
	if err != nil {
		t.Fatal(err)
	}
	values, _, _, err := parseProbeSettings(settings, "uinput", true)
	if err != nil || values["EmuCore/GS.upscale_multiplier"] != "1" || values["EmuCore/GS.ScreenshotSize"] != "2" || values["EmuCore.PINESlot"] != strconv.Itoa(profile.Flatpak.PINESlot) || values["InputSources.SDL"] != "true" {
		t.Fatalf("example settings: %v %v", values, err)
	}
}

// TestProbeWindowsProfileScope checks the owner's platform scope: Windows
// refuses frame runs over 30 h or 60,000 retained frames before any effect,
// off Windows the Windows block and the ViGEm pad refuse, and the settings
// contract (shared by the prepare effect and the preflight) holds the Windows
// pins.
func TestProbeWindowsProfileScope(t *testing.T) {
	original := probeHostOS
	probeHostOS = "windows"
	t.Cleanup(func() { probeHostOS = original })
	for _, row := range []struct {
		seconds, frames uint64
		refused         bool
	}{{30 * 3600, 60000, false}, {30*3600 + 1, 10, true}, {600, 60001, true}} {
		profile, _ := probeLifecycleTestProfile(t, "offline-windows-scope", "watch-campaign-target")
		profile.Root = privateProbeTestRoot(t)
		profile.Frames = &ProbeFramePolicy{MaxRunSeconds: row.seconds, MaxRetainedFrames: row.frames, MaxManagedFiles: 4096, MaxManagedBytes: 512 << 20, MaxJournalBytes: 8 << 20}
		profile.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "2-stop"}}
		input, _ := json.Marshal(profile)
		_, err := runProbeLifecycle(input, time.Now())
		refused := err != nil && strings.Contains(err.Error(), "frame runs on Windows are limited")
		if refused != row.refused {
			t.Errorf("seconds=%d frames=%d: %v", row.seconds, row.frames, err)
		}
		if entries, _ := os.ReadDir(profile.Root); row.refused && len(entries) != 0 {
			t.Errorf("refusal left effects: %v", entries)
		}
	}
	if goruntime.GOOS == "windows" {
		return
	}
	profile, _ := probeLifecycleTestProfile(t, "offline-windows-pins")
	profile.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "2-stop"}}
	profile.PadBackend = probeViGEmBackend
	profile.Root = privateProbeTestRoot(t)
	input, _ := json.Marshal(profile)
	if _, err := runProbeLifecycle(input, time.Now()); err == nil || err.Error() != "the vigem-x360 pad backend requires Windows" {
		t.Fatal("ViGEm pad off Windows", err)
	}
	if entries, _ := os.ReadDir(profile.Root); len(entries) != 0 {
		t.Fatal("ViGEm refusal left effects", entries)
	}
	// Off Windows a Windows block refuses before any side effect.
	profile.PadBackend, profile.Windows = "", &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}
	input, _ = json.Marshal(profile)
	if _, err := runProbeLifecycle(input, time.Now()); err != errProbeWindowsLaunch {
		t.Fatal("Windows block off Windows", err)
	}
	if entries, _ := os.ReadDir(profile.Root); len(entries) != 0 {
		t.Fatal("Windows block refusal left effects", entries)
	}
	// The Windows block adds its pins (plan 5.2) to the settings contract that
	// the prepare effect and the preflight check share. Off Windows the block
	// never admits, so the contract is checked on the admitted shape directly.
	linux, err := os.ReadFile("examples/probe-campaign/settings.ini")
	if err != nil {
		t.Fatal(err)
	}
	linux = bytes.Replace(linux, []byte("BIOS=SCPH-77000_BIOS_V15_JAP_220.BIN"), []byte("BIOS=bios.bin"), 1)
	linux = bytes.Replace(linux, []byte("PINESlot=28111"), []byte("PINESlot="+probePINEDefaultSlot), 1)
	windows := slices.Clone(linux)
	for _, pin := range [][2]string{{"[UI]\n", "ConfirmShutdown=false\nPauseOnFocusLoss=false\nRenderToSeparateWindow=false\nHideMainWindowWhenRunning=false\n"}, {"[EmuCore]\n", "SaveStateOnShutdown=false\n"}, {"[EmuCore/GS]\n", "Renderer=14\n"}, {"[InputSources]\n", "XInput=false\nDInput=false\n"}} {
		windows = bytes.Replace(windows, []byte(pin[0]), []byte(pin[0]+pin[1]), 1)
	}
	windows = append(windows, "[AutoUpdater]\nCheckAtStartup=false\n"...)
	for _, row := range []struct {
		name     string
		windows  bool
		settings []byte
		reason   string
	}{
		{"Linux settings, Windows block", true, linux, "private settings contract differs: "},
		{"Windows pins", true, windows, ""},
		{"Windows pin changed", true, bytes.Replace(windows, []byte("ConfirmShutdown=false"), []byte("ConfirmShutdown=true"), 1), "private settings contract differs: UI.ConfirmShutdown"},
		{"Linux settings", false, linux, ""},
		{"second card enabled", false, bytes.Replace(linux, []byte("\nSlot2_Enable=false"), []byte("\nSlot2_Enable=true"), 1), "private settings contract differs: MemoryCards.Slot2_Enable"},
		{"cheats enabled", true, bytes.Replace(windows, []byte("EnableCheats=false"), []byte("EnableCheats=true"), 1), "private settings contract differs: EmuCore.EnableCheats"},
		{"fast boot off", true, bytes.Replace(windows, []byte("EnableFastBoot=true"), []byte("EnableFastBoot=false"), 1), "private settings contract differs: EmuCore.EnableFastBoot"},
		// Log timestamps may be left at the default or set true, never off.
		{"log timestamps off", false, append(slices.Clone(linux), "[Logging]\nEnableTimestamps=false\n"...), "private settings contract differs: Logging.EnableTimestamps"},
		{"log timestamps on", false, append(slices.Clone(linux), "[Logging]\nEnableTimestamps=true\n"...), ""},
		{"Windows log timestamps off", true, append(slices.Clone(windows), "[Logging]\nEnableTimestamps=false\n"...), "private settings contract differs: Logging.EnableTimestamps"},
	} {
		settings := profile.Inputs["settings"]
		_ = os.Chmod(settings.Path, 0600)
		if err := os.WriteFile(settings.Path, row.settings, 0400); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(settings.Path, 0400)
		settings.Size, settings.SHA256 = int64(len(row.settings)), fmt.Sprintf("%x", sha256.Sum256(row.settings))
		profile.Inputs["settings"], profile.Windows = settings, nil
		var got error
		if row.windows {
			profile.Windows = &ProbeWindowsLaunch{WindowClass: "Qt6110QWindowIcon"}
			_, _, got = probeLifecycleStart{Profile: profile, PadBackend: "event-sink"}.checkProbeSourceSettings()
		} else {
			// The preflight runs the same start validation and settings check.
			input, _ = json.Marshal(profile)
			report, err := preflightProbeRig(input)
			if err != nil {
				t.Fatal(row.name, err)
			}
			for _, check := range report.Checks {
				if check.Name == "lifecycle launch contract" && check.Status != "PASS" {
					t.Fatal(row.name, "start validation", check)
				}
				if check.Name == "source PCSX2.ini settings contract" && check.Status != "PASS" {
					got = errors.New(check.Detail)
				}
			}
		}
		switch {
		case row.reason == "" && got != nil, row.reason != "" && (got == nil || !strings.HasPrefix(got.Error(), row.reason)):
			t.Fatal(row.name, got)
		case row.name == "Linux settings, Windows block":
			// Only a Windows pin is missing from the Linux settings.
			missing := strings.TrimPrefix(got.Error(), row.reason)
			if !slices.Contains([]string{"UI.ConfirmShutdown", "UI.PauseOnFocusLoss", "UI.RenderToSeparateWindow", "UI.HideMainWindowWhenRunning", "EmuCore.SaveStateOnShutdown", "EmuCore/GS.Renderer", "InputSources.XInput", "InputSources.DInput", "AutoUpdater.CheckAtStartup"}, missing) {
				t.Fatal(row.name, "missing a non-Windows key", missing)
			}
		}
	}
}
