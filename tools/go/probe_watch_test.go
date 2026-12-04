package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	for _, row := range []struct {
		name     string
		policy   ProbeLifecyclePolicy
		samples  []ProbeWatchSample
		outcomes []string
		warnings []bool
		reflips  [][]int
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
	} {
		t.Run(row.name, func(t *testing.T) {
			var state ProbeWatchState
			for index, sample := range row.samples {
				verdict := decideProbeWatch(state, sample, row.policy, finale)
				state = verdict.State
				if verdict.Outcome != row.outcomes[index] || verdict.Warning != row.warnings[index] || !slices.Equal(verdict.Reflip, row.reflips[index]) {
					t.Fatalf("poll %d: %+v", index, verdict)
				}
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
					if verdict.Holding || verdict.Warning != (match[8] != "") || !slices.Equal(verdict.Reflip, pending) {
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
