package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
		extra           string
		captureErrors   uint64
	}{
		{name: "target with campaign frames", child: "watch-campaign-target", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, endReason: "story_target_reached"},
		{name: "new game front end then watch", child: "watch-campaign-target", extra: "scenario-newgame", newgame: true, until: 3, outcome: "TARGET", reflips: 1, endReason: "story_target_reached"},
		{name: "the retained-frame cap ends sampling and the campaign still passes", child: "watch-campaign-target", until: 3, frames: true, frameCap: 3, outcome: "TARGET", samples: 4, reflips: 1, endReason: "story_target_reached"},
		{name: "finale hold", child: "watch-campaign-finale", until: 50, outcome: "FINALE", holdMS: 50, reflips: 1, endReason: "story_target_reached"},
		{name: "a refused capture pre-read is a counted transient", child: "watch-campaign-target", extra: "capture-pre-read-refusal", until: 3, frames: true, outcome: "TARGET", samples: 4, reflips: 1, captureErrors: 1, endReason: "story_target_reached"},
		{name: "PINE silence ends the watch after its window", child: "watch-campaign-silent", until: 50, samples: 2, pineWindow: 3 * time.Second, endReason: "pine_unreachable"},
		{name: "a missed snapshot deadline ends the run with its causes journaled", child: "watch-campaign-target", extra: "frame-late-on-stop", until: 3, frames: true, captureFailure: true, endReason: "runner_error"},
		{name: "SIGTERM stops work and still disposes", child: "watch-campaign-target", until: 99, frames: true, interruptAfter: 3 * time.Second, endReason: "runner_error"},
	} {
		t.Run(row.name, func(t *testing.T) {
			args := []string{row.child}
			if row.extra != "" {
				args = append(args, row.extra)
			}
			profile, sourceCard := probeLifecycleTestProfile(t, "offline-campaign", args...)
			profile.Root = privateProbeTestRoot(t)
			policy := *profile.Policy
			policy.PollMS, policy.MaxPolls, policy.UntilStory = 1000, 50, row.until
			policy.WarnRepeats, policy.TerminalRepeats = 10, 60
			if row.holdMS > 0 {
				// A controlled hold stands in for the 60s post-clear hold.
				original := probeLifecycleActions
				probeLifecycleActions = bytes.Replace(original, []byte(`"hold_ms": 60000`), []byte(fmt.Sprintf(`"hold_ms": %d`, row.holdMS)), 1)
				t.Cleanup(func() { probeLifecycleActions = original })
				policy.PollMS = 20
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
				glyphs := map[string]string{}
				for character := 32; character < 127; character++ {
					glyphs[strconv.Itoa(character)] = string(rune(character))
				}
				glyphRaw, _ := json.Marshal(glyphs)
				glyphPath := filepath.Join(t.TempDir(), "glyphmap.json")
				if err := os.WriteFile(glyphPath, glyphRaw, 0400); err != nil {
					t.Fatal(err)
				}
				profile.ProgramArgs = append(profile.ProgramArgs, "startup-card-ready")
				card, err := os.ReadFile("testdata/probe-paired-card-initial.bin")
				if err != nil {
					t.Fatal(err)
				}
				cardPath := filepath.Join(t.TempDir(), "card.bin")
				if err := os.WriteFile(cardPath, card, 0400); err != nil {
					t.Fatal(err)
				}
				profile.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
				sourceCard = string(card)
				profile.Scenario = &ProbeScenarioSpec{ID: "first-save-nondefault", Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 30000, FrontEndTimeoutMS: 120000, NoTutorial: true, MaxUIReads: 4096}
			}
			for index, operation := range operations {
				profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			input, _ := json.Marshal(profile)
			if row.captureFailure {
				profile.StopTimeoutMS = 10000 // The controlled writer may finish its late screenshot during stop.
			}
			if row.interruptAfter > 0 {
				// The controller installs its handler first, so this never kills the test.
				time.AfterFunc(row.interruptAfter, func() { _ = syscall.Kill(os.Getpid(), syscall.SIGTERM) })
			}
			result, err := runProbeLifecycle(input, time.Now())
			if err != nil || len(result.Steps) != len(operations) || result.EndReason != row.endReason {
				t.Fatalf("campaign end %s: %+v %v", result.EndReason, result.Steps[len(result.Steps)-2], err)
			}
			watch, stop := result.Steps[len(result.Steps)-2], result.Steps[len(result.Steps)-1]
			if card, err := os.ReadFile(profile.Inputs["card"].Path); err != nil || string(card) != sourceCard || stop.Status != "COMPLETED" || stop.CardAfter == "" {
				t.Fatalf("campaign disposal or source card: %+v %v", stop, err)
			}
			switch row.endReason {
			case "pine_unreachable":
				if watch.Status != "UNKNOWN" || !strings.HasPrefix(watch.Reason, probePINEUnreachable) || watch.Samples < 1 || watch.Samples > row.samples {
					// Under -race a slow first poll can still be reading when the child goes silent.
					t.Fatalf("PINE window: %+v", watch)
				}
				return
			case "runner_error":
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
				if result.Interruption == nil || result.Interruption.Signal != syscall.SIGTERM.String() || watch.Reason != probeControllerCutoff || result.Status != "INCOMPLETE" {
					t.Fatalf("interruption: %+v %+v", result.Interruption, watch)
				}
				return
			}
			if result.Status != "COMPLETED" {
				t.Fatalf("campaign lifecycle: %+v", result)
			}
			journal, err := os.ReadFile(filepath.Join(profile.Root, "events.jsonl"))
			progress := bytes.Count(journal, []byte(`"event":"go-watch-progress"`))
			if err != nil || watch.WatchOutcome != row.outcome || watch.Reflips != row.reflips || row.samples != 0 && watch.Samples != row.samples || progress != watch.Samples {
				t.Fatalf("campaign watch: %+v progress=%d %v\n%s", watch, progress, err, journal)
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
			if len(rows) < 4 || uint64(len(rows)) != frames.SelectedCommits || frames.SelectedCommits != frames.SampleSuccesses || frames.CaptureErrors != row.captureErrors || frames.Failure != "" {
				t.Fatalf("cadence or zero change threshold not applied: rows=%d %+v", len(rows), frames)
			}
		})
	}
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
		{"stall", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("STALLED", "progress stalled", false)}}, nil, "watchdog_stall"},
		{"target", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("TARGET", "", false)}}, nil, "story_target_reached"},
		{"PINE", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", probePINEUnreachable+": EOF", false)}}, nil, "pine_unreachable"},
		{"anything else", ProbeLifecycleReport{Steps: []ProbeLifecycleStep{step("", "fresh intro handoff owner changed", false)}}, nil, "autoplay_failure"},
	} {
		if got := probeEndReason(row.report, row.timing); got != row.want {
			t.Errorf("%s: %s, want %s", row.name, got, row.want)
		}
	}
}

// TestProbeCampaignScale is plan gate 2, env-gated because a 50,000 frame run
// takes tens of minutes. DOKAPON_CAMPAIGN_SCALE_POLL_MS sets the poll interval;
// the stalled watch then lasts about 62 polls, so the interval sets the frame
// count. It logs the mean gap between retained frames (controller overhead
// per frame, since capture waits only 1 ms) for the first and last thousand
// rows and the test process high-water RSS, and checks the gate thresholds
// once the run retains 50,000 frames. With DOKAPON_CAMPAIGN_SCALE_INJECT set
// to a poll number, the child plants an unexpected file in the root then, and
// the run must refuse it.
func TestProbeCampaignScale(t *testing.T) {
	pollMS, err := strconv.Atoi(os.Getenv("DOKAPON_CAMPAIGN_SCALE_POLL_MS"))
	if err != nil {
		t.Skip("set DOKAPON_CAMPAIGN_SCALE_POLL_MS to run the frame scale gate")
	}
	args := []string{"watch-campaign-target", "campaign-scale"}
	inject := os.Getenv("DOKAPON_CAMPAIGN_SCALE_INJECT")
	if inject != "" {
		args = append(args, "inject-unexpected-at="+inject)
	}
	profile, _ := probeLifecycleTestProfile(t, "offline-campaign-scale", args...)
	profile.Root = privateProbeTestRoot(t)
	policy := *profile.Policy
	policy.PollMS, policy.MaxPolls, policy.UntilStory = pollMS, 100, 99
	policy.WarnRepeats, policy.TerminalRepeats = 10, 60
	profile.Policy = &policy
	zero := 0.0
	profile.Frames = &ProbeFramePolicy{MaxRunSeconds: 6 * 3600, MaxRetainedFrames: 1 << 20, MaxManagedFiles: 1 << 20, MaxManagedBytes: 64 << 30, MaxJournalBytes: 128 << 20, CaptureIntervalMS: 1, MinChange: &zero, FramesPerPart: 200}
	for index, operation := range []string{"initial", "watch", "stop"} {
		profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
	}
	input, _ := json.Marshal(profile)
	result, err := runProbeLifecycle(input, time.Now())
	if err != nil || len(result.Steps) != 3 || result.Frames == nil {
		t.Fatalf("scale run: %+v %v", result, err)
	}
	watch := result.Steps[1]
	if inject != "" {
		if !strings.Contains(watch.Reason+result.Frames.Failure, "unexpected") && !strings.Contains(watch.Reason+result.Frames.Failure, "unowned") {
			t.Fatalf("injected file not refused: watch=%q frames=%q", watch.Reason, result.Frames.Failure)
		}
		t.Logf("injected file refused: watch=%q frames=%q", watch.Reason, result.Frames.Failure)
		return
	}
	csv, err := os.ReadFile(filepath.Join(profile.Root, "frames.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSuffix(string(csv), "\n"), "\n")[1:]
	times := make([]float64, 0, len(rows))
	for _, line := range rows {
		fields := strings.Split(line, ",")
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatal("frame time", line)
		}
		times = append(times, value)
	}
	window := min(1000, len(times)/2)
	meanGap := func(part []float64) float64 {
		return (part[len(part)-1] - part[0]) / float64(len(part)-1) * 1000
	}
	if window < 2 {
		t.Fatalf("too few frames: %d", len(times))
	}
	early, late := meanGap(times[:window]), meanGap(times[len(times)-window:])
	status, _ := os.ReadFile("/proc/self/status")
	highWater := ""
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			highWater = strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:"))
		}
	}
	for _, step := range result.Steps {
		t.Logf("step %s status=%s exited=%v reason=%q", step.Request.Operation, step.Status, step.ExitedBeforeStop, step.Reason)
	}
	t.Logf("frames=%d outcome=%s end=%s early_gap_ms=%.1f late_gap_ms=%.1f rss_hwm=%s failure=%q", len(times), watch.WatchOutcome, result.EndReason, early, late, highWater, result.Frames.Failure)
	kilobytes, _ := strconv.Atoi(strings.TrimSuffix(highWater, " kB"))
	if len(times) >= 50000 && (early >= 150 || late >= 150 || kilobytes >= 200<<10) {
		t.Fatalf("gate 2 thresholds missed: early %.1f ms, late %.1f ms, rss %s", early, late, highWater)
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

// TestProbeWindowsLongRunRefusal checks the owner's platform scope: Windows
// refuses frame runs over 4 h or 6000 retained frames before any effect.
func TestProbeWindowsLongRunRefusal(t *testing.T) {
	original := probeHostOS
	probeHostOS = "windows"
	t.Cleanup(func() { probeHostOS = original })
	for _, row := range []struct {
		seconds, frames uint64
		refused         bool
	}{{4 * 3600, 6000, false}, {4*3600 + 1, 10, true}, {600, 6001, true}} {
		profile, _ := probeLifecycleTestProfile(t, "offline-windows-scope", "watch-campaign-target")
		profile.Root = privateProbeTestRoot(t)
		profile.Frames = &ProbeFramePolicy{MaxRunSeconds: row.seconds, MaxRetainedFrames: row.frames, MaxManagedFiles: 4096, MaxManagedBytes: 512 << 20, MaxJournalBytes: 8 << 20}
		profile.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "2-stop"}}
		input, _ := json.Marshal(profile)
		_, err := runProbeLifecycle(input, time.Now())
		refused := err != nil && strings.Contains(err.Error(), "Linux only")
		if refused != row.refused {
			t.Errorf("seconds=%d frames=%d: %v", row.seconds, row.frames, err)
		}
		if entries, _ := os.ReadDir(profile.Root); row.refused && len(entries) != 0 {
			t.Errorf("refusal left effects: %v", entries)
		}
	}
}
