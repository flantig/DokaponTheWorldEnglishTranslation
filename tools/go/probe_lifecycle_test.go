package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// probeTestSlowUITimeoutMS is the shortened whole-walk UI timeout shared by
// TestProbeLifecycleChild's ui-slow injector and the pine-retry subtests.
const probeTestSlowUITimeoutMS = 500

// TestProbeLifecycleChild is a gated test executable, never a production mode.
// One synchronous deadline-bound server owns its socket and flushes its private
// fixture card on SIGTERM, so cold/stop can prove changed post-exit bytes.
func TestProbeLifecycleChild(t *testing.T) {
	if os.Getenv("DOKAPON_PROBE_LIFECYCLE_CHILD") != "1" {
		t.Skip("controlled child only")
	}
	root := os.Getenv("DOKAPON_PROBE_SESSION_ROOT")
	if root == "" {
		t.Fatal("missing controlled root")
	}
	// The child is the side-channel writer, so it creates their folder once.
	if err := os.MkdirAll(probeFixtureSidePath(root, ""), 0700); err != nil {
		t.Fatal(err)
	}
	role := os.Getenv("DOKAPON_PROBE_FIXTURE_ROLE")
	if role != "" {
		if role != "launcher" && role != "native" || os.Getenv("XDG_RUNTIME_DIR") != filepath.Join(root, "xdg") {
			t.Fatal("controlled launcher requires its private runtime directory")
		}
		if err := syscall.SetNonblock(3, true); err != nil {
			t.Fatal("missing controlled lifetime pipe", err)
		}
	}
	if role == "launcher" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(executable, os.Args[1:]...)
		child.Args[0] = "pcsx2-fixture"
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "DOKAPON_PROBE_FIXTURE_ROLE=") {
				child.Env = append(child.Env, entry)
			}
		}
		child.Env = append(child.Env, "DOKAPON_PROBE_FIXTURE_ROLE=native")
		controller := os.NewFile(3, "controlled-lifetime")
		defer controller.Close()
		child.ExtraFiles = []*os.File{controller}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		defer child.Process.Release()
		witness, _ := json.Marshal(map[string]any{"launcher_pid": os.Getpid(), "native_pid": child.Process.Pid, "native_args": child.Args})
		if err := os.WriteFile(probeFixtureSidePath(root, "launcher-native.json"), witness, 0600); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(root, "release-launcher")); err == nil {
				return
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var data [1]byte
			count, err := syscall.Read(3, data[:])
			if count == 0 && err == nil {
				return
			}
			if count > 0 || err != syscall.EAGAIN && err != syscall.EINTR {
				t.Fatal("controlled lifetime pipe changed", count, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("controlled launcher release timed out")
	}
	if role == "native" {
		if err := os.WriteFile("/proc/self/comm", []byte("pcsx2-fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	stopped := make(chan os.Signal, 1)
	parentPID := os.Getppid()
	expires := time.Now().Add(30 * time.Second)
	signal.Notify(stopped, syscall.SIGTERM)
	defer signal.Stop(stopped)
	socketPath := filepath.Join(root, "peer.sock")
	if role == "native" {
		socketPath = filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "pcsx2.sock")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	entries, err := os.ReadDir(filepath.Join(root, "receipts"))
	if err != nil {
		t.Fatal(err)
	}
	pending := []string{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".pending.json") {
			pending = append(pending, entry.Name())
		}
	}
	childEvidence := map[string]any{"pid": os.Getpid(), "argv": os.Args, "pending": pending}
	if role == "native" {
		childEvidence["launcher_pid"] = parentPID
	}
	evidence, _ := json.Marshal(childEvidence)
	if err := os.WriteFile(probeFixtureSidePath(root, fmt.Sprintf("child-evidence-%d.json", os.Getpid())), evidence, 0600); err != nil {
		t.Fatal(err)
	}
	mode := uint16(608)
	watchAdvance := slices.Contains(os.Args, "watch-advance")
	watchStall := slices.Contains(os.Args, "watch-stall")
	watchCrash := slices.Contains(os.Args, "watch-crash")
	// watch-campaign-target and watch-campaign-finale script story, mode and
	// controls per watch poll, and accept COM re-flip writes only.
	watchCampaign := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "watch-campaign-") {
			watchCampaign = strings.TrimPrefix(argument, "watch-campaign-")
		}
	}
	campaignControls := [4]byte{1, 1, 1, 1}
	// zone-* answers the zone tripwire's 32-bit reads in a campaign watch
	// from the shared fixture (probeTestZone): the release image for
	// release-* variants, else the hook image, whose counter rises by 7 a
	// poll. zonePolls counts the polls that read the low guard, the first
	// zone read of every poll; poll 1 is always unguarded (both guards 0).
	zoneVariant, zonePolls := "", 0
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "zone-") {
			zoneVariant = strings.TrimPrefix(argument, "zone-")
		}
	}
	zoneHook := !strings.HasPrefix(zoneVariant, "release-")
	zoneWords := map[uint32]uint32{}
	if zoneVariant != "" {
		zone := probeTestZone(zoneHook)
		for _, word := range slices.Concat(zone.Guards[:], zone.Words) {
			zoneWords[word.Address] = word.Word
		}
	}
	// A campaign after a new game leaves the scenario script at the first
	// watch control read that follows the boot handoff.
	bootHandedOff, campaignWatching := false, false
	// The scale gate reaches the story target once its side file says so.
	campaignScale := slices.Contains(os.Args, "campaign-scale")
	preReadRefusal := slices.Contains(os.Args, "capture-pre-read-refusal")
	// A pre-read reply that never comes (the controller's read deadline
	// ends it) or that is cut short with the connection closed.
	preReadTimeout := slices.Contains(os.Args, "capture-pre-read-timeout")
	preReadShort := slices.Contains(os.Args, "capture-pre-read-short")
	// The second capture's pre-read reply (the third tag read: each capture reads
	// before and after) is held after marking it, so the test signals inside a
	// capture once one sample has succeeded.
	preReadHeld := slices.Contains(os.Args, "capture-pre-read-held")
	heldPreReads := 0
	exitMarker := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "watch-exit=") {
			exitMarker = strings.TrimPrefix(argument, "watch-exit=")
		}
	}
	watchExit := exitMarker != ""
	replacePeer := slices.Contains(os.Args, "replace-peer")
	removePeer := slices.Contains(os.Args, "remove-peer")
	toggleTimeout := slices.Contains(os.Args, "toggle-timeout")
	fillAfterPause := slices.Contains(os.Args, "exhaust-after-pause")
	watchSample, modeReads, seenPause := 0, 0, 0
	vmStatus := uint32(0)
	verifyStatusDelay := slices.Contains(os.Args, "verify-status-delay")
	verifyStatusStuck := slices.Contains(os.Args, "verify-status-stuck")
	verifyStatusExit := slices.Contains(os.Args, "verify-status-exit")
	verifyStatusReads := 0
	// status-stall=1,4 holds the listed VM status requests (counted from 1)
	// past the controller's 100 ms PINE deadline and then closes the
	// connection, as a loaded host did. ui-stall=, ui-slow= and ui-eof= inject
	// per-phase timeout, whole-walk deadline expiry and immediate EOF on the
	// listed UI walks (counted from 1 at the first header request).
	parseOrdinals := func(prefix string) []int {
		var result []int
		for _, argument := range os.Args {
			if ordinals, found := strings.CutPrefix(argument, prefix); found {
				for _, ordinal := range strings.Split(ordinals, ",") {
					number, _ := strconv.Atoi(ordinal)
					result = append(result, number)
				}
			}
		}
		return result
	}
	stalledStatus, statusRequests := parseOrdinals("status-stall="), 0
	stalledUI, slowUI, eofUI, uiWalks := parseOrdinals("ui-stall="), parseOrdinals("ui-slow="), parseOrdinals("ui-eof="), 0
	slowWalkActive, slowWalkPhase := false, 0
	// dupe:allow 15, the PINE MsgStatus opcode, named once for the child's three status matches
	statusRequest := []byte{15}
	if verifyStatusDelay || verifyStatusStuck || verifyStatusExit {
		vmStatus = 1
	}
	acquisitionRetry := slices.Contains(os.Args, "acquisition-retry")
	acquisitionReceiptBound := slices.Contains(os.Args, "acquisition-receipt-bound")
	acquisitionUnexplained := slices.Contains(os.Args, "acquisition-unexplained")
	acquisitionUnsupported := slices.Contains(os.Args, "acquisition-unsupported")
	// The board-turn fixtures keep a game clock from prepare-scenario's first
	// wait-board until its takeover: one tick per running UI header batch (a
	// wait poll) and per running VM status reply, so a paused game stands still
	// and every pause and resume costs ticks, as it costs a real game time.
	// acquire-com-turn-first shows COM player 3 (tutorial bit set, board task
	// ready) for ticks 1 and 2, then the uninitialized human, ready.
	// acquire-human-brief then shows the human with no AI producer for ticks 3
	// to 5, ready for ticks 6 and 7, and the cursor off Move (the AI chose) after.
	// acquire-com-only keeps the COM turn for good. acquire-tutorial-flip shows the
	// human's tutorial bit set while the game is paused, until the first paused
	// acquisition check has completed.
	comOnly := slices.Contains(os.Args, "acquire-com-only")
	skipThenCOMOnly := slices.Contains(os.Args, "acquire-skip-then-com-only")
	comTurnFirst := comOnly || skipThenCOMOnly || slices.Contains(os.Args, "acquire-com-turn-first")
	humanBrief := slices.Contains(os.Args, "acquire-human-brief")
	tutorialFlip := slices.Contains(os.Args, "acquire-tutorial-flip")
	preemptNoHandle := slices.Contains(os.Args, "preempt-no-handle")
	preemptStuckCombat := slices.Contains(os.Args, "preempt-stuck-combat")
	preemptDriftMode := slices.Contains(os.Args, "preempt-drift-mode")
	preemptNoTarget := slices.Contains(os.Args, "preempt-no-target")
	preemptBadMenu, preemptBadMenuReads, preemptPauses := 0, 0, 0
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "preempt-bad-menu=") {
			preemptBadMenu, _ = strconv.Atoi(strings.TrimPrefix(argument, "preempt-bad-menu="))
		}
	}
	preemptHandoffPaused := false
	preemptTakeoverPaused := false
	preemptTookOver := false
	preemptMenuTouched := false
	turnTicks := 0
	tickTurn := func() {
		waits, _ := filepath.Glob(probeTestReceiptPath(root, "*-prepare-scenario-00-wait-board*.pending.json"))
		takeovers, _ := filepath.Glob(probeTestReceiptPath(root, "*-prepare-scenario-*-takeover-control*.pending.json"))
		if len(waits) != 0 && len(takeovers) == 0 {
			turnTicks++
		}
	}
	var uiHeaderRequest []byte
	if acquisitionRetry || comTurnFirst || preemptBadMenu > 0 || len(stalledUI) > 0 || len(slowUI) > 0 || len(eofUI) > 0 {
		var source struct{ Headers map[string][]uint32 }
		if json.Unmarshal(probeUISource, &source) != nil || len(source.Headers) == 0 {
			t.Fatal("controlled UI header layout")
		}
		keys := make([]string, 0, len(source.Headers))
		for key := range source.Headers {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		first := source.Headers[keys[0]]
		if len(first) != 2 || first[0] > 3 {
			t.Fatal("controlled first UI header request")
		}
		uiHeaderRequest = []byte{byte(first[0]), 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(uiHeaderRequest[1:], first[1])
	}
	acquisitionPolls, acquisitionPauses, delayedResume, heldHeaderReads, humanHandoffWrites := 0, 0, 0, 0, 0
	pausedGuides, resumedGuides, pausedHealth, heldHealthBefore := 0, 0, 0, 0
	lastOrdinaryAttempt, anchorAttempt, armedAttempt, prePauseGuides := 0, 0, 0, 0
	var ordinaryReturnedAt time.Time
	var armedElapsed, candidateReadDelay time.Duration
	var heldDelayUntil time.Time
	acquisitionFacts := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "acquisition-facts=") {
			acquisitionFacts = strings.TrimPrefix(argument, "acquisition-facts=")
		}
	}
	failedReady := slices.Contains(os.Args, "failed-ready")
	streamVariant := ""
	gridVariant := ""
	capacityVariant := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "stream-") {
			streamVariant = argument
		}
		if strings.HasPrefix(argument, "grid-") {
			gridVariant = argument
		}
		if strings.HasPrefix(argument, "capacity-") {
			capacityVariant = argument
		}
	}
	startupVariant := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "startup-card-") {
			startupVariant = strings.TrimPrefix(argument, "startup-card-")
		}
	}
	startupReads, startupAcknowledged := 0, false
	// A drawing-* boot Checking message is still being drawn (Ready 0) until the
	// third UI read, as on Linux step15; drawing-stuck never finishes drawing.
	startupDrawing, startupGlyphReads := strings.HasPrefix(startupVariant, "drawing-"), 0
	startupReady := startupVariant != "unready" && startupVariant != "empty" && startupVariant != "busy" && !startupDrawing
	newGame := slices.Contains(os.Args, "scenario-newgame")
	sequenceRun := 0
	for index := 1; index <= 3; index++ {
		if slices.Contains(os.Args, fmt.Sprintf("sequence-run%d", index)) {
			sequenceRun = index
			newGame = true
		}
	}
	savedResume := slices.Contains(os.Args, "scenario-saved-resume")
	directAfterLoad := savedResume && slices.Contains(os.Args, "direct-human-file-menu")
	paired := slices.Contains(os.Args, "scenario-paired") || newGame || savedResume
	scenario := slices.Contains(os.Args, "scenario-first-save") || paired
	// a27Board children present the A27 held human board that the scenario
	// action hands off (profiles/probe/scenarios.json handoff).
	a27Board := slices.Contains(os.Args, "scenario-first-save") || slices.Contains(os.Args, "scenario-paired")
	if scenario {
		expires = time.Now().Add(120 * time.Second)
	}
	if paired || acquisitionRetry {
		expires = time.Now().Add(600 * time.Second)
	}
	if campaignScale {
		expires = time.Now().Add(6 * time.Hour) // The env-gated frame scale gate.
	}
	scenarioStage, boardCursor, tabCursor, fileCursor, eventOffset := 0, 0, 0, 0, 0
	if savedResume {
		scenarioStage = 8
	}
	choiceVariant := ""
	for _, argument := range os.Args {
		if strings.HasPrefix(argument, "save-dialog-") {
			choiceVariant = strings.TrimPrefix(argument, "save-dialog-")
		}
	}
	cardSaveChecking := strings.HasPrefix(choiceVariant, "card-checking")
	filePhaseTransition := strings.HasPrefix(choiceVariant, "card-checking-file-phase")
	messageFileRows := strings.HasPrefix(choiceVariant, "card-checking-message-rows")
	createFile2 := strings.HasPrefix(choiceVariant, "create-file2")
	createDowns := 0
	filePhaseStatic := choiceVariant == "card-checking-file-phase-static"
	fileMenuSamples := 0
	savingSamples := 0
	completionCircles, completionSample, completionCircleAt := 0, 0, time.Time{}
	terminalSave := strings.HasPrefix(choiceVariant, "terminal-")
	unconfirmedCompletion := choiceVariant == "target-skipped-dialog" || choiceVariant == "target-lost-after-up"
	fileSelectionAttempts := 0
	fileLoadAttempts := 0
	ackInjected := false
	scenarioControl := byte(1)
	if a27Board {
		scenarioControl = 0
	}
	activeActor := 0
	if slices.Contains(os.Args, "handoff-wrong-current") {
		activeActor = 1
	}
	frameCurrentReads := 0
	tutorialFlag := byte(1)
	yesNoCursor := uint32(0)
	introSamples := 0
	quietFileObserved := false
	postCheckingTitle := slices.Contains(os.Args, "saved-post-checking-title") || slices.Contains(os.Args, "saved-post-checking-title-repeat") || slices.Contains(os.Args, "saved-post-checking-title-mixed")
	postCheckingRepeat := slices.Contains(os.Args, "saved-post-checking-title-repeat")
	titleFirstCheckingRepeat := slices.Contains(os.Args, "saved-title-first-checking-repeat")
	passiveCheckingSamples := 0
	emptyCheckingSamples := 0
	skeletonCheckingSamples := 0
	titleSkeletonSamples := 0
	saveCheckingAcknowledged := false
	preparationAcks := 0
	preparationImageSamples := 0
	baseSquare := byte(9)
	if sequenceRun > 0 {
		baseSquare = byte(9 + 10*(sequenceRun-1))
	}
	expectedFile := 1
	if savedResume {
		expectedFile = 0
	}
	if sequenceRun == 1 || sequenceRun == 2 {
		expectedFile = 0
	}
	gameDataCreated, overwriting := sequenceRun != 1, false
	if newGame {
		activeActor = 2
		tutorialFlag = 0
		if sequenceRun > 1 {
			tutorialFlag = 1
		}
		scenarioControl = 2
		scenarioStage = 8
	}
	scenarioModeReads := 0
	scenarioWrites := 0
	scenarioTrace := []string{}
	var loadedRecords, loadedHeaders []byte
	var playerData []byte
	titleCursor, advanceAtMode := 0, 0
	peerPreviewSamples := 0
	prefixTampered := false
	if failedReady {
		mode = 424
	}
	padBytes, _ := os.ReadFile(filepath.Join(root, "pad-events.bin"))
	if paired {
		for _, name := range pending {
			// A recover relaunches like a cold boot: earlier pad events belong to the old epoch.
			if strings.Contains(name, "-cold-load-") || savedResume && (strings.Contains(name, "-cold-") || strings.Contains(name, "-recover-")) {
				scenarioStage = 8
				scenarioControl = 2
				eventOffset = len(padBytes)
			}
			if sequenceRun == 3 && strings.HasPrefix(name, "12-cold-load-") {
				expectedFile = 0
			}
		}
		prior, _ := os.ReadFile(probeFixtureSidePath(root, "scenario-inputs.json"))
		_ = json.Unmarshal(prior, &scenarioTrace)
		priorWrites, _ := os.ReadFile(probeFixtureSidePath(root, "scenario-write-count.txt"))
		scenarioWrites, _ = strconv.Atoi(string(priorWrites))
	}
	// The bare game boots to the Multitap notice (608) and stays there until a
	// Cross press, which starts the intro movie (588); Cross anywhere else does
	// nothing. A reset reads the cleared mode word (0) for rebootReads reads and
	// then the notice again, as measured on step15 (measurements.md). reset-ignored
	// takes the reset tap without a reset while the movie moves on to the title
	// (608); boot-movie boots past the notice, into the movie. Presses before this
	// launch belong to an earlier epoch.
	seenReset, seenCross := probeTestPadPresses(padBytes, 318), probeTestPadPresses(padBytes, 304)
	resetIgnored, rebootReads := slices.Contains(os.Args, "reset-ignored"), 0
	if slices.Contains(os.Args, "boot-movie") {
		mode = 588
	}
	renderedGuides := probeTestPadPresses(padBytes, 316)
	var latePNG []byte
	var latePNGAfter time.Time
	for {
		currentParent := os.Getppid()
		expired := time.Now().After(expires)
		parentLost := currentParent != parentPID
		if role == "native" {
			// The launcher may exit; EOF still detects loss of the original controller.
			var data [1]byte
			count, err := syscall.Read(3, data[:])
			parentLost = count == 0 && err == nil
			if count > 0 || err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
				t.Fatal("controlled lifetime pipe changed", count, err)
			}
		}
		if parentLost || expired {
			fmt.Fprintf(os.Stderr, "controlled child return: parent_loss=%t expected_parent=%d actual_parent=%d expired=%t expires=%s\n", parentLost, parentPID, currentParent, expired, expires.Format(time.RFC3339Nano))
			return
		}
		if fillAfterPause {
			events, err := os.ReadFile(filepath.Join(root, "pad-events.bin"))
			if err != nil {
				t.Fatal(err)
			}
			if probeTestPadPresses(events, 317) > 0 {
				// Native growth lands in the emulator tree, as with the real emulator.
				path := filepath.Join(root, "profile", "controlled-ordinary-extent")
				// dupe:allow the private file mode every fixture side file uses
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				// dupe:allow the 512 MiB growth that fills the ordinary capture budget
				if err := os.Truncate(path, 512<<20); err != nil {
					t.Fatal(err)
				}
				fillAfterPause = false
			}
		}
		if scenario || watchCampaign != "" {
			// The controlled VM observes input independently, as a real renderer
			// would; capture must not need another memory request to create PNG.
			events, _ := os.ReadFile(filepath.Join(root, "pad-events.bin"))
			guideCount := 0
			for offset := 0; offset+24 <= len(events); offset += 24 {
				if binary.LittleEndian.Uint16(events[offset+16:]) == 1 && binary.LittleEndian.Uint16(events[offset+18:]) == 316 && binary.LittleEndian.Uint32(events[offset+20:]) == 1 {
					guideCount++
					// Cleanup of a rendered PNG must not replay its past GUIDE, including after boot.
					if guideCount <= renderedGuides {
						continue
					}
					renderedGuides = guideCount
					if acquisitionRetry {
						journal, err := os.ReadFile(filepath.Join(root, "events.jsonl"))
						last := bytes.TrimSpace(journal)
						last = last[bytes.LastIndexByte(last, '\n')+1:]
						var event ProbeCaptureEvent
						if err != nil || json.Unmarshal(last, &event) != nil {
							t.Fatal("controlled acquisition capture event", err)
						}
						if event.Event == probeOrdinaryFrameEventKind {
							lastOrdinaryAttempt = event.EventID
							if vmStatus == 1 {
								pausedGuides++
								continue // A paused renderer cannot satisfy ordinary capture.
							}
							if acquisitionPauses > 0 {
								resumedGuides++
							}
							suffix := ""
							if acquisitionPauses > 0 {
								suffix = "-repeat" + strconv.Itoa(acquisitionPauses)
							}
							candidateEffect := "2-scenario-00-wait-board"
							if humanHandoffWrites > 0 {
								candidateEffect = "2-scenario-07-wait-board"
							}
							_, candidateErr := os.Stat(filepath.Join(root, "receipts", candidateEffect+suffix+".complete.json"))
							if candidateErr == nil {
								prePauseGuides++
							}
						}
					}
					name := "first-save.png"
					if guideCount > 1 {
						name = fmt.Sprintf("capture-%d.png", guideCount)
					}
					if slices.Contains(os.Args, "frame-no-image") {
						continue // Keep the real GUIDE service/ack; omit only the controlled PNG.
					}
					path := filepath.Join(root, "profile", "PCSX2", "snaps", name)
					if _, err := os.Stat(path); os.IsNotExist(err) {
						var fixture struct {
							ImageHex string `json:"image_hex"`
						}
						data, _ := os.ReadFile("testdata/probe-capture.json")
						if json.Unmarshal(data, &fixture) != nil {
							t.Fatal("capture fixture")
						}
						imageBytes, err := hex.DecodeString(fixture.ImageHex)
						if err != nil {
							t.Fatal(err)
						}
						if slices.Contains(os.Args, "frame-late-on-stop") {
							latePNG, latePNGAfter = imageBytes, time.Now().Add(10*time.Second)
							continue
						}
						if slices.Contains(os.Args, "frame-checkpoint-contrast") {
							journal, err := os.ReadFile(filepath.Join(root, "events.jsonl"))
							last := bytes.TrimSpace(journal)
							last = last[bytes.LastIndexByte(last, '\n')+1:]
							var event ProbeCaptureEvent
							if err != nil || json.Unmarshal(last, &event) != nil {
								t.Fatal("controlled contrast source event", err)
							}
							if event.Checkpoint != nil && *event.Checkpoint > 0 {
								var contrasting bytes.Buffer
								if err := png.Encode(&contrasting, &image.NRGBA{Pix: []byte{255, 17, 33, 255}, Stride: 4, Rect: image.Rect(0, 0, 1, 1)}); err != nil {
									t.Fatal(err)
								}
								imageBytes = contrasting.Bytes()
							}
						}
						if err := os.WriteFile(path, imageBytes, 0600); errors.Is(err, os.ErrPermission) {
							continue // A refused capture: the snaps folder is read-only.
						} else if err != nil {
							t.Fatal(err)
						}
						if guideCount == 1 && slices.Contains(os.Args, "frame-csv-conflict") {
							if err := os.WriteFile(filepath.Join(root, "frames.csv"), []byte("controlled CSV conflict\n"), 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
			}
		}
		select {
		case <-stopped:
			if slices.Contains(os.Args, "delayed-final-flush") {
				time.Sleep(2 * time.Second)
			}
			if latePNG != nil {
				// Finish the first GUIDE after its full acquisition window, even
				// if owned shutdown begins before this delayed producer completes.
				if delay := time.Until(latePNGAfter); delay > 0 {
					time.Sleep(delay)
				}
				if err := os.WriteFile(filepath.Join(root, "profile", "PCSX2", "snaps", "late.png"), latePNG, 0600); err != nil {
					t.Fatal(err)
				}
			}
			card := filepath.Join(root, "profile", "PCSX2", "memcards", "probe-slot1.ps2")
			data, err := os.ReadFile(card)
			if err != nil || len(data) == 0 {
				t.Fatalf("private card: %v", err)
			}
			if !paired {
				data[0]++
			}
			file, err := os.OpenFile(card, os.O_WRONLY|os.O_TRUNC, 0600)
			if err != nil {
				t.Fatal(err)
			}
			_, err = file.Write(data)
			if err == nil {
				err = file.Sync()
			}
			closeErr := file.Close()
			if err != nil || closeErr != nil {
				t.Fatalf("flush: %v %v", err, closeErr)
			}
			return
		default:
		}
		_ = listener.SetDeadline(time.Now().Add(50 * time.Millisecond))
		connection, err := listener.AcceptUnix()
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			t.Fatal(err)
		}
		// The deadline is reset for each frame's read and reply. A single
		// 1 s deadline for the whole connection expired on a busy machine
		// while the controller kept the connection open, failing the reply.
		const frameDeadline = 5 * time.Second
		frameIndex := 0
		var firstFrame []byte
		for {
			_ = connection.SetDeadline(time.Now().Add(frameDeadline))
			header := make([]byte, 4)
			if _, err := io.ReadFull(connection, header); err != nil {
				if err != io.EOF {
					t.Error(err)
				}
				break
			}
			length := int(binary.LittleEndian.Uint32(header))
			if length != 5 && length != 9 && !((scenario || watchCampaign != "") && length == 10) {
				t.Errorf("bad frame size%d", length)
				break
			}
			payload := make([]byte, length-4)
			if _, err := io.ReadFull(connection, payload); err != nil {
				t.Error(err)
				break
			}
			if watchCampaign == "silent" && watchSample >= 2 {
				break // A live emulator whose PINE stops answering.
			}
			if bytes.Equal(payload, statusRequest) {
				statusRequests++
				if slices.Contains(stalledStatus, statusRequests) {
					time.Sleep(300 * time.Millisecond)
					break
				}
			}
			if frameIndex == 0 && len(uiHeaderRequest) > 0 && bytes.Equal(payload, uiHeaderRequest) {
				uiWalks++
				slowWalkActive, slowWalkPhase = false, 0
				if slices.Contains(eofUI, uiWalks) {
					break
				}
				if slices.Contains(stalledUI, uiWalks) {
					// Hold without replying until the controller's per-phase deadline closes the socket.
					_ = connection.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
					_, _ = connection.Read(make([]byte, 1))
					break
				}
				if slices.Contains(slowUI, uiWalks) {
					slowWalkActive = true
				}
			}
			if slowWalkActive && frameIndex == 0 && length == 9 {
				// Spread >probeTestSlowUITimeoutMS of cumulative delay across the first four phases
				// (1/2 + 1/3 + 1/5 + 1/10 = 1.13x) so early phases finish cleanly and the walk
				// always expires even on an idle host, while the retry walk runs unthrottled.
				budget := time.Duration(probeTestSlowUITimeoutMS) * time.Millisecond
				delays := []time.Duration{budget / 2, budget / 3, budget / 5, budget / 10}
				if slowWalkPhase < len(delays) {
					time.Sleep(delays[slowWalkPhase])
					slowWalkPhase++
				} else {
					slowWalkActive = false
				}
			}
			if (preReadTimeout || preReadShort) && frameIndex == 0 && bytes.Equal(payload, []byte{1, 0x1c, 0x58, 0x56, 0}) {
				if preReadShort {
					_, _ = connection.Write([]byte{7, 0})
					break
				}
				// No reply until well past the controller's read deadline (at
				// most 1 s), then the connection closes.
				preReadTimeout = false
				time.Sleep(3 * time.Second)
				break
			}
			if preReadHeld && frameIndex == 0 && bytes.Equal(payload, []byte{1, 0x1c, 0x58, 0x56, 0}) {
				heldPreReads++
			}
			if preReadHeld && heldPreReads == 3 {
				// Well inside the controller's read deadline (at most 1 s), then answered.
				preReadHeld = false
				// dupe:allow the private file mode every fixture side file uses
				_ = os.WriteFile(probeFixtureSidePath(root, "capture-pre-read-held"), nil, 0600)
				time.Sleep(500 * time.Millisecond)
			}
			if preReadRefusal && frameIndex == 0 && bytes.Equal(payload, []byte{1, 0x1c, 0x58, 0x56, 0}) {
				// Only a capture opens its connection with a tag read; refuse the first one.
				preReadRefusal = false
				_, _ = connection.Write([]byte{7, 0, 0, 0, 1, 0, 0})
				frameIndex++
				continue
			}
			if replacePeer {
				replacePeer = false
				listener.SetUnlinkOnClose(false)
				if err := os.Remove(socketPath); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(socketPath, []byte("foreign replacement"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if removePeer {
				removePeer = false
				listener.SetUnlinkOnClose(false)
				if err := os.Remove(socketPath); err != nil {
					t.Fatal(err)
				}
			}
			if frameIndex == 0 {
				firstFrame = bytes.Clone(payload)
				if comTurnFirst && vmStatus == 0 && bytes.Equal(payload, uiHeaderRequest) {
					tickTurn()
				}
				if acquisitionRetry && !acquisitionReceiptBound && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 0 && acquisitionPauses == 0 && lastOrdinaryAttempt > 0 && bytes.Equal(payload, uiHeaderRequest) {
					if anchorAttempt != lastOrdinaryAttempt {
						// This genuine compact batch follows a completed ordinary tick:
						// its NextAttempt was already set no later than this time +4s.
						anchorAttempt, ordinaryReturnedAt = lastOrdinaryAttempt, time.Now()
					}
					if acquisitionPolls >= 259 && armedAttempt == 0 {
						delay := time.Until(ordinaryReturnedAt.Add(4*time.Second + time.Millisecond))
						if delay > 0 && delay <= 700*time.Millisecond {
							time.Sleep(delay)
							armedAttempt, armedElapsed, candidateReadDelay = anchorAttempt, time.Since(ordinaryReturnedAt), delay
						}
					}
				}
				if len(payload) == 5 && payload[0] <= 3 && vmStatus == 1 && time.Now().Before(heldDelayUntil) {
					// Spread a real held interval across bounded reads, never delay status.
					time.Sleep(min(700*time.Millisecond, time.Until(heldDelayUntil)))
				}
				if len(payload) == 5 && payload[0] <= 3 && slices.Contains(os.Args, "pre-acquisition-delay") {
					_, started := os.Stat(filepath.Join(root, "go-records-2-scenario.json"))
					_, completed := os.Stat(filepath.Join(root, "receipts", "2-scenario-11-acquire-board.complete.json"))
					if started == nil && os.IsNotExist(completed) && humanHandoffWrites > 0 {
						time.Sleep(700 * time.Millisecond)
					}
				}
			}
			if paired && scenarioStage == 9 && frameIndex == 1 && bytes.Equal(firstFrame, []byte{1, 0x1c, 0x58, 0x56, 0}) && bytes.Equal(payload, []byte{2, 8, 1, 0x57, 0}) {
				peerPreviewSamples++
			}
			if savedResume && scenarioStage == 9 && peerPreviewSamples == 40 && slices.Contains(os.Args, "saved-early-board") {
				if _, err := os.Lstat(filepath.Join(root, "receipts", "4-load-saved-04-card-load.pending.json")); err == nil {
					card, err := os.ReadFile(filepath.Join(root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
					if err != nil || len(card) != 4112 {
						t.Fatal("early board card", err)
					}
					loadedHeaders, loadedRecords = bytes.Clone(card[8:28]), bytes.Clone(card[28:2060])
					scenarioControl, scenarioStage, introSamples = loadedRecords[241], 12, 2
				}
			}
			if watchCampaign != "" && bootHandedOff && bytes.Equal(payload, []byte{0, 0xc1, 0xbf, 0x56, 0}) {
				campaignWatching = true
			}
			var reply []byte
			if scenario && !campaignWatching {
				events, _ := os.ReadFile(filepath.Join(root, "pad-events.bin"))
				for ; eventOffset+24 <= len(events); eventOffset += 24 {
					event := events[eventOffset:]
					kind, code, value := binary.LittleEndian.Uint16(event[16:]), binary.LittleEndian.Uint16(event[18:]), int32(binary.LittleEndian.Uint32(event[20:]))
					if directAfterLoad && (choiceVariant == "target-wrong-file" && scenarioStage == 3 || unconfirmedCompletion && scenarioStage == 5) && (kind == 1 || kind == 3) && value != 0 {
						_ = os.WriteFile(probeFixtureSidePath(root, "wrong-dialog-input.txt"), []byte(strconv.Itoa(int(code))), 0600)
					}
					forbidFileInput := filePhaseTransition && (fileMenuSamples < 5 || choiceVariant != "card-checking-file-phase") || messageFileRows && (fileMenuSamples < 4 || choiceVariant != "card-checking-message-rows")
					if forbidFileInput && saveCheckingAcknowledged && scenarioStage == 2 && (kind == 1 || kind == 3) && value != 0 {
						_ = os.WriteFile(probeFixtureSidePath(root, "early-file-input.txt"), []byte(strconv.Itoa(int(code))), 0600)
						t.Fatal("pad input before two fresh phase-0 File samples", fileMenuSamples, code)
					}
					name := ""
					if kind == 3 && code == 17 && value != 0 {
						delta := int(value)
						name = "DOWN"
						if value < 0 {
							name = "UP"
						}
						switch scenarioStage {
						case 0, 12:
							boardCursor += delta
						case 1:
							tabCursor += delta
						case 2, 6, 9:
							if choiceVariant == "occupancy-drift" && scenarioStage == 2 {
								_ = os.WriteFile(probeFixtureSidePath(root, "occupancy-navigation.txt"), []byte(name), 0600)
							}
							if createFile2 && scenarioStage == 2 && saveCheckingAcknowledged {
								createDowns++
								_ = os.WriteFile(probeFixtureSidePath(root, "create-downs.txt"), []byte(strconv.Itoa(createDowns)), 0600)
								if fileMenuSamples < 3 || createDowns != 1 || name != "DOWN" {
									t.Fatal("unexpected File2 navigation", fileMenuSamples, createDowns, name)
								}
								if choiceVariant == "create-file2-stuck" {
									break
								}
							}
							fileCursor += delta
						case 8:
							titleCursor += delta
						case 3, 21, 23:
							yesNoCursor = uint32(int(yesNoCursor) + delta)
							if scenarioStage == 3 && choiceVariant == "target-lost-after-up" && name == "UP" {
								_ = os.WriteFile(probeFixtureSidePath(root, "target-no-up.txt"), []byte(name), 0600)
								scenarioStage = 5
							}
						}
					}
					if kind == 1 && value == 1 {
						switch code {
						case 315:
							name = "START"
							if savedResume && scenarioStage == 9 && introSamples == 2 {
								if emptyCheckingSamples < 4 {
									emptyCheckingSamples++
								} else if skeletonCheckingSamples == 0 {
									skeletonCheckingSamples++
									introSamples = 3
								}
							}
						case 317:
							name = "L3"
						case 318:
							name = "R3"
							if paired {
								scenarioStage = 8
								titleCursor = 0
								fileCursor = 0
								scenarioControl = 2
								if newGame {
									tutorialFlag = 0
									if sequenceRun > 1 {
										tutorialFlag = 1
									}
								}
								loadedRecords = nil
								loadedHeaders = nil
							}
						case 305:
							name = "CIRCLE"
							if choiceVariant == "target-flags-false" && scenarioStage == 2 {
								_ = os.WriteFile(probeFixtureSidePath(root, "destructive-confirmation-circle.txt"), []byte("CIRCLE"), 0600)
								t.Fatal("unproved File2 confirmation reached stage2")
							}
							if savedResume && (scenarioStage == 2 && !directAfterLoad && (saveCheckingAcknowledged || slices.Contains(os.Args, "saved-select-dialog")) || scenarioStage == 10 && (slices.Contains(os.Args, "saved-wrong-file") || slices.Contains(os.Args, "saved-save-prompt") || slices.Contains(os.Args, "saved-creating")) || scenarioStage == 9 && introSamples > 0 && slices.Contains(os.Args, "saved-premature")) {
								_ = os.WriteFile(probeFixtureSidePath(root, "saved-forbidden-confirm.txt"), []byte(strconv.Itoa(scenarioStage)), 0600)
								t.Fatal("forbidden saved-route confirmation", scenarioStage)
							}
							switch scenarioStage {
							case 0, 12:
								if boardCursor == 4 {
									scenarioStage = 1
								}
							case 1:
								if tabCursor == 4 {
									scenarioStage = 2
									if directAfterLoad {
										expectedFile = 1
									}
									if !gameDataCreated {
										scenarioStage = 26
										yesNoCursor = 0
									}
								}
							case 2:
								if (savedResume || cardSaveChecking) && !saveCheckingAcknowledged {
									saveCheckingAcknowledged = true
									_ = os.WriteFile(probeFixtureSidePath(root, "save-checking-ack.txt"), []byte("CIRCLE"), 0600)
									break
								}
								if choiceVariant == "card-checking-repeat" {
									_ = os.WriteFile(probeFixtureSidePath(root, "save-checking-second-circle.txt"), []byte("CIRCLE"), 0600)
									t.Fatal("repeated save Checking received a second CIRCLE")
								}
								if directAfterLoad {
									_ = os.WriteFile(probeFixtureSidePath(root, "selected-save-slot.txt"), []byte(strconv.Itoa(fileCursor)), 0600)
								}
								if fileCursor == expectedFile {
									fileSelectionAttempts++
									_ = os.WriteFile(probeFixtureSidePath(root, "file-selection-attempts.txt"), []byte(strconv.Itoa(fileSelectionAttempts)), 0600)
									if choiceVariant == "retry-bound" || (choiceVariant == "delayed-selection" || choiceVariant == "shifted-cursor") && fileSelectionAttempts <= 2 {
										if choiceVariant == "shifted-cursor" {
											fileCursor = 0
										}
										break
									}
									scenarioStage = 3
									yesNoCursor = 0
									if choiceVariant == "target-skipped-dialog" {
										scenarioStage = 5
									}
									if choiceVariant == "header-yes-widget-no" || choiceVariant == "target-lost-after-up" {
										yesNoCursor = 1
									}
									if sequenceRun > 0 {
										card, _ := os.ReadFile(filepath.Join(root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
										offset := 8 + fileCursor*2052
										if len(card) != 4112 {
											t.Fatal("sequence card size")
										}
										overwriting = !bytes.Equal(card[offset:offset+2052], make([]byte, 2052))
									}
								}
								if !(sequenceRun > 0 && fileCursor == expectedFile && !overwriting) && (!createFile2 || fileCursor != 1 || createDowns != 1) {
									break
								}
								// On an empty row the selection CIRCLE saves with no question (X178r, X178s, X178t).
								fallthrough
							case 3:
								_ = os.WriteFile(probeFixtureSidePath(root, "destructive-confirmation-circle.txt"), []byte("CIRCLE"), 0600)
								if choiceVariant == "header-yes-widget-no" && yesNoCursor != 0 {
									t.Fatal("card confirmation ignored visible No cursor")
								}
								if choiceVariant == "header-no-widget-yes" && yesNoCursor != 0 {
									t.Fatal("stale No header moved the visible Yes cursor")
								}
								if choiceVariant == "dialog-return" {
									scenarioStage = 2
									break
								}
								if paired {
									cardPath := filepath.Join(root, "profile", "PCSX2", "memcards", "probe-slot1.ps2")
									card, err := os.ReadFile(cardPath)
									if err != nil || len(card) != 4112 || len(playerData) != 2032 {
										t.Fatal("controlled card source layout")
									}
									offset := 2060
									if sequenceRun > 0 || directAfterLoad {
										offset = 8 + fileCursor*2052
									}
									binary.LittleEndian.PutUint32(card[offset:], 1)
									if a27Board {
										// The A27 progress header: story, week, day, (current), area.
										for field, value := range map[int]uint32{0: 26, 4: 37, 8: 1, 16: 5} {
											binary.LittleEndian.PutUint32(card[offset+field:], value)
										}
									}
									binary.LittleEndian.PutUint32(card[offset+12:], uint32(activeActor))
									copy(card[offset+20:], playerData)
									file, err := os.OpenFile(cardPath, os.O_WRONLY|os.O_TRUNC, 0600)
									if err != nil {
										t.Fatal(err)
									}
									_, err = file.Write(card)
									if err == nil {
										err = file.Sync()
									}
									_ = file.Close()
									if err != nil {
										t.Fatal(err)
									}
								}
								scenarioStage = 5
							case 5:
								if createFile2 {
									// X178s: the first settled CIRCLE leaves Savecomplete showing. The second,
									// at least a second later, dismisses it one read on. A third must never arrive.
									completionCircles++
									if savingSamples <= 2 || completionCircles > 2 || time.Since(completionCircleAt) < time.Second {
										t.Fatal("File2 creation input before the settled Savecomplete, an early resend or a third CIRCLE", savingSamples, completionCircles)
									}
									completionSample, completionCircleAt = savingSamples, time.Now()
									break
								}
								if terminalSave {
									marker := filepath.Join(root, "terminal-savecomplete-circle.txt")
									if _, err := os.Lstat(marker); err == nil {
										t.Fatal("repeated Savecomplete received a second CIRCLE")
									}
									_ = os.WriteFile(marker, []byte("CIRCLE"), 0600)
									if choiceVariant == "terminal-repeat" {
										break
									}
								}
								scenarioStage = 6
							case 8:
								if startupVariant != "" && !startupAcknowledged {
									if !startupReady {
										t.Fatal("startup CIRCLE before ready")
									}
									startupAcknowledged = true
									ack, _ := json.Marshal(map[string]int{"ui_reads": startupReads, "press_offset": eventOffset})
									_ = os.WriteFile(probeFixtureSidePath(root, "startup-card-ack.json"), ack, 0600)
									break
								}
								if newGame && titleCursor == 0 {
									scenarioStage = 20
									scenarioControl = 0
									break
								}
								if titleCursor == 2 {
									scenarioStage = 9
									fileCursor = 0
									peerPreviewSamples = 0
									if savedResume {
										introSamples = 0
										passiveCheckingSamples = 0
										emptyCheckingSamples = 0
										skeletonCheckingSamples = 0
										titleSkeletonSamples = 0
									}
								}
							case 9:
								if savedResume && introSamples == 1 && titleFirstCheckingRepeat {
									_ = os.WriteFile(probeFixtureSidePath(root, "saved-title-first-repeat-circle.txt"), []byte("unexpected"), 0600)
									introSamples++
									break
								}
								if savedResume && introSamples == 3 && postCheckingTitle {
									countData, _ := os.ReadFile(probeFixtureSidePath(root, "saved-post-checking-title-circle.txt"))
									count, _ := strconv.Atoi(string(countData))
									_ = os.WriteFile(probeFixtureSidePath(root, "saved-post-checking-title-circle.txt"), []byte(strconv.Itoa(count+1)), 0600)
									introSamples++
									break
								}
								if savedResume && introSamples == 4 && postCheckingTitle {
									countData, _ := os.ReadFile(probeFixtureSidePath(root, "saved-post-title-checking-circle.txt"))
									count, _ := strconv.Atoi(string(countData))
									_ = os.WriteFile(probeFixtureSidePath(root, "saved-post-title-checking-circle.txt"), []byte(strconv.Itoa(count+1)), 0600)
									introSamples++
									break
								}
								if savedResume && introSamples > 0 && introSamples < 4 {
									t.Fatal("second Checking or mixed-header CIRCLE", introSamples)
								}
								if savedResume && introSamples == 0 {
									introSamples++
									_ = os.WriteFile(probeFixtureSidePath(root, "saved-checking-ack.txt"), []byte("Checking before preview, no file selected"), 0600)
									break
								}
								if fileCursor == expectedFile {
									if choiceVariant == "delayed-selection" {
										fileLoadAttempts++
										_ = os.WriteFile(probeFixtureSidePath(root, "file-load-attempts.txt"), []byte(strconv.Itoa(fileLoadAttempts)), 0600)
										if fileLoadAttempts <= 2 {
											break
										}
									}
									if paired && peerPreviewSamples != 40 {
										t.Fatalf("Load before all40 successful preview exchanges: %d", peerPreviewSamples)
									}
									scenarioStage = 10
									yesNoCursor = 0
								}
							case 10:
								card, err := os.ReadFile(filepath.Join(root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
								if err != nil || len(card) != 4112 {
									t.Fatal("controlled Load card")
								}
								offset := 2060
								if sequenceRun > 0 || savedResume {
									offset = 8 + fileCursor*2052
								}
								loadedHeaders = bytes.Clone(card[offset : offset+20])
								loadedRecords = bytes.Clone(card[offset+20 : offset+2052])
								if savedResume {
									introSamples = 0
									_ = os.WriteFile(probeFixtureSidePath(root, "saved-loaded-slot.txt"), []byte(strconv.Itoa(fileCursor)), 0600)
								}
								scenarioControl = loadedRecords[activeActor*508+241]
								scenarioStage = 12
								if newGame && loadedRecords[activeActor*508]&1 == 0 {
									loadedRecords[activeActor*508] |= 1
									tutorialFlag = 1
									scenarioStage = 25
								}
								boardCursor = 0
								tabCursor = 0
							case 20:
								scenarioStage = 21
								yesNoCursor = 1
							case 21:
								if yesNoCursor != 0 {
									t.Fatal("first yes/no not rechecked")
								}
								scenarioStage = 22
							case 22:
								scenarioStage = 23
								yesNoCursor = 0
							case 23:
								if yesNoCursor != 1 {
									t.Fatal("second yes/no not declined/rechecked")
								}
								scenarioStage = 24
								scenarioControl = 0
							case 25:
								if preparationImageSamples < 2 || len(loadedRecords) != 2032 || loadedRecords[activeActor*508]&1 == 0 {
									t.Fatal("ack cannot initialize tutorial flag")
								}
								preparationAcks++
								_ = os.WriteFile(probeFixtureSidePath(root, "preparation-acks.txt"), []byte(strconv.Itoa(preparationAcks)), 0600)
								scenarioStage = 12
							case 26:
								scenarioStage = 27
							case 27:
								gameDataCreated = true
								scenarioStage = 2
							}
						case 316:
							name = "GUIDE"
						}
					}
					if quietFileObserved && savedResume && scenarioStage == 9 && slices.Contains(os.Args, "saved-quiet-file-message") && name != "" {
						_ = os.WriteFile(probeFixtureSidePath(root, "saved-quiet-file-input.txt"), []byte(name), 0600)
						t.Fatal("input while File1 is message-owned", name)
					}
					if name != "" {
						scenarioTrace = append(scenarioTrace, name)
					}
				}
				if !slices.Contains(os.Args, "frame-no-trace") {
					trace, _ := json.Marshal(scenarioTrace)
					_ = os.WriteFile(probeFixtureSidePath(root, "scenario-inputs.json"), trace, 0600)
				}
				if savedResume && scenarioStage == 9 && introSamples > 0 && introSamples < 4 && len(payload) == 5 && payload[0] == 0 && binary.LittleEndian.Uint32(payload[1:]) == 0x56b192 {
					if introSamples == 3 && slices.Contains(os.Args, "saved-quiet-file-message") {
						quietFileObserved = true
					}
					if introSamples == 1 && passiveCheckingSamples == 0 && slices.Contains(os.Args, "saved-passive-checking") {
						passiveCheckingSamples++
					} else if introSamples == 2 && slices.Contains(os.Args, "saved-empty-checking") {
					} else if introSamples == 3 && titleSkeletonSamples < 3 && slices.Contains(os.Args, "saved-title-skeleton") {
						titleSkeletonSamples++
					} else if introSamples != 3 || !slices.Contains(os.Args, "saved-quiet-file-message-stale") {
						introSamples++
					}
					entries, _ := os.ReadDir(filepath.Join(root, "receipts"))
					currentLoad := 0
					for _, entry := range entries {
						if strings.HasSuffix(entry.Name(), "-load-saved-00-qualify-load.complete.json") {
							ordinal, _ := strconv.Atoi(strings.Split(entry.Name(), "-")[0])
							currentLoad = max(currentLoad, ordinal)
						}
					}
					if introSamples <= 4 {
						if _, err := os.Stat(filepath.Join(root, "receipts", fmt.Sprintf("%d-load-saved-02-card-preview.pending.json", currentLoad))); !os.IsNotExist(err) {
							t.Fatal("preview before coherent file header", currentLoad, introSamples)
						}
					}
					trace, _ := os.ReadFile(probeFixtureSidePath(root, "saved-handoff-observations.txt"))
					trace = append(trace, []byte(fmt.Sprintf("%d:%d\n", currentLoad, introSamples))...)
					_ = os.WriteFile(probeFixtureSidePath(root, "saved-handoff-observations.txt"), trace, 0600)
				}
				if savedResume && scenarioStage == 9 && introSamples == 4 && len(payload) == 5 && payload[0] == 0 && binary.LittleEndian.Uint32(payload[1:]) == 0x56b192 && slices.Contains(os.Args, "saved-quiet-file-message") {
					quietFileObserved = false
				}
				if startupVariant != "" && !startupAcknowledged && len(payload) == 5 && payload[0] <= 3 && binary.LittleEndian.Uint32(payload[1:]) == 0x56b192 {
					startupReads++
					if startupVariant == "unready" || startupVariant == "empty" || startupDrawing && startupVariant != "drawing-stuck" {
						startupReady = startupReads >= 3
					}
				}
				if paired && slices.Contains(os.Args, "tampered-prefix") && !prefixTampered && scenarioStage == 6 {
					if _, err := os.Stat(filepath.Join(root, "save-report.json")); err == nil {
						file, err := os.OpenFile(filepath.Join(root, "events.jsonl"), os.O_WRONLY, 0600)
						if err != nil {
							t.Fatal(err)
						}
						_, err = file.WriteAt([]byte{'['}, 0)
						if err == nil {
							err = file.Sync()
						}
						_ = file.Close()
						if err != nil {
							t.Fatal(err)
						}
						prefixTampered = true
					}
				}
				memory := map[uint32]byte{}
				if choiceVariant == "unknown-ack" && scenarioStage == 2 && fileCursor == expectedFile && !ackInjected {
					ackInjected = true
					padPath := filepath.Join(root, "pad.sock")
					originalPath := filepath.Join(root, "pad-original.sock")
					if err := os.Rename(padPath, originalPath); err != nil {
						t.Fatal(err)
					}
					peer, err := net.ListenUnix("unix", &net.UnixAddr{Name: padPath, Net: "unix"})
					if err != nil {
						t.Fatal(err)
					}
					go func() {
						connection, err := peer.AcceptUnix()
						if err == nil {
							_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
							command, _ := io.ReadAll(io.LimitReader(connection, 257))
							_ = os.WriteFile(probeFixtureSidePath(root, "unknown-ack-command.txt"), command, 0600)
							_, _ = io.WriteString(connection, "unknown\n")
							_ = connection.Close()
						}
						_ = peer.Close()
						_ = os.Rename(originalPath, padPath)
					}()
				}
				if newGame && scenarioStage == 24 && len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == 0x56581c {
					introSamples++
				}
				if newGame && scenarioStage == 25 && len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == 0x56581c {
					preparationImageSamples++
				}
				if paired && advanceAtMode > 0 && len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == 0x56581c && scenarioModeReads+1 >= advanceAtMode {
					if sequenceRun > 0 {
						loadedRecords[activeActor*508+250]++
						scenarioStage = 12
						boardCursor = 0
						tabCursor = 0
						if sequenceRun == 3 {
							expectedFile = 1 - expectedFile
						}
					} else if newGame {
						loadedRecords[activeActor*508+250] = 10
					} else {
						loadedRecords[250] = 13
					}
					scenarioStage = 12
					boardCursor = 0
					advanceAtMode = 0
				}
				for player := 0; player < 4; player++ {
					base := uint32(0x56bed0 + 508*player)
					memory[base] = 1
					memory[base+241] = []byte{scenarioControl, 1, 3, 3}[player]
					if slices.Contains(os.Args, "handoff-wrong-peer") && player == 1 {
						memory[base+241] = 2
					}
					memory[base+250] = byte(12 + player)
					if newGame {
						memory[base+241] = []byte{1, 2, scenarioControl, 1}[player]
						memory[base+250] = baseSquare
						if player == activeActor {
							memory[base] = tutorialFlag
							if tutorialFlip && vmStatus == 1 {
								checked, _ := filepath.Glob(probeTestReceiptPath(root, "*-prepare-scenario-04-acquire-board*.complete.json"))
								if len(checked) == 0 {
									memory[base] = 1
								}
							}
						}
						if scenarioStage == 24 && introSamples < 2 && player == 3 {
							memory[base+250] = baseSquare + 1
						}
					}
					for index, word := range []uint32{uint32(65 + player), uint32(66 + player), 0, 0, 0} {
						if sequenceRun > 1 && player == 0 && index == 0 {
							word = uint32(65 + 10*(sequenceRun-1))
						}
						for b := 0; b < 4; b++ {
							memory[base+252+uint32(index*4+b)] = byte(word >> (8 * b))
						}
					}
					for b := 0; b < 4; b++ {
						memory[base+304+uint32(b)] = byte(uint32(100*(player+1)) >> (8 * b))
					}
					if acquisitionUnexplained && scenarioControl != 0 && acquisitionPauses > 0 && player == 0 && vmStatus == 1 && heldHeaderReads >= 2 {
						memory[base+304]++
					}
					if preemptNoTarget && !preemptHandoffPaused && preemptPauses == 1 && vmStatus == 1 {
						memory[base] = 0
					}
				}
				if paired && len(loadedRecords) == 2032 {
					// The changed record appears with the loaded board, after the passive
					// load transition (which only waits on an exact fingerprint).
					if savedResume && slices.Contains(os.Args, "saved-fingerprint") && scenarioStage == 12 && introSamples > 2 {
						loadedRecords[304] = 101
					}
					if savedResume && slices.Contains(os.Args, "saved-navigation-stale") && !ackInjected {
						if _, err := os.Lstat(filepath.Join(root, "receipts", "5-select-saved-file-00-qualify-saved.pending.json")); err == nil {
							loadedRecords[304] = 101
							ackInjected = true
						}
					}
					for offset, value := range loadedRecords {
						memory[0x56bed0+uint32(offset)] = value
					}
				}
				playerData = make([]byte, 2032)
				for offset := range playerData {
					playerData[offset] = memory[0x56bed0+uint32(offset)]
				}
				// The race rows target the takeover (write 2), after the human handoff.
				if scenarioControl == 0 && humanHandoffWrites > 0 && slices.Contains(os.Args, "owner-race") {
					memory[0x56bed0+100] = 7
				}
				innerWidth := uint32(0x1b0)
				if scenarioStage != 0 && scenarioStage != 12 {
					innerWidth = 0x2e0
				}
				if scenarioStage >= 8 && scenarioStage <= 10 {
					innerWidth = 0x260
				}
				if scenarioStage == 20 || scenarioStage == 22 {
					innerWidth = 0x195
				}
				if scenarioStage == 21 || scenarioStage == 23 {
					innerWidth = 0x1b8
				}
				if scenarioStage == 24 {
					innerWidth = 0x192
				}
				if scenarioStage == 25 {
					innerWidth = 0x1d7
				}
				if scenarioStage == 26 || scenarioStage == 27 {
					innerWidth = 0x2e0
				}
				if startupVariant != "" && !startupAcknowledged && scenarioStage == 8 {
					innerWidth = 588
					if startupVariant == "mode" {
						innerWidth = 608
					}
				}
				queueFlags := uint32(5)
				if acquisitionRetry && scenarioControl != 0 && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 1 && acquisitionPauses == 4 {
					// Stable headers and valid controls, but no eligible native task yet.
					queueFlags = 0
				}
				boardCurrent, menuCursor := activeActor, uint32(boardCursor)
				// dupe:allow loaded board stage number used across child fixture
				preemptActive := !directAfterLoad && !slices.Contains(os.Args, "handoff-wrong-current") && (newGame && tutorialFlag == 1 || humanHandoffWrites > 0) && (scenarioStage == 0 || scenarioStage == 12)
				if preemptActive {
					waitBoardPending, _ := filepath.Glob(probeTestReceiptPath(root, "*-scenario-*-wait-board*.pending.json"))
					preparePending, _ := filepath.Glob(probeTestReceiptPath(root, "*-prepare-scenario-*.pending.json"))
					preemptActive = len(waitBoardPending) > 0 && len(preparePending) == 0
				}
				if preemptActive && !preemptHandoffPaused && (scenarioControl != 0 || preemptTakeoverPaused) {
					boardCurrent = (activeActor + 3) % 4
					if acquisitionRetry && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 1 && acquisitionPauses == 3 {
						if takeovers, _ := filepath.Glob(probeTestReceiptPath(root, "2-scenario-12-takeover-control*.pending.json")); len(takeovers) > 0 {
							// Flip current to the preempt target between acquire-board and takeover-control.
							boardCurrent = activeActor
						}
					}
				}
				if comTurnFirst && turnTicks > 0 {
					skipChecked, _ := filepath.Glob(probeTestReceiptPath(root, "*-prepare-scenario-04-acquire-board*.complete.json"))
					switch {
					case turnTicks <= 2 || comOnly || skipThenCOMOnly && len(skipChecked) > 0:
						boardCurrent = 3
					case !humanBrief:
					case turnTicks <= 5:
						queueFlags = 0
					case turnTicks > 7:
						menuCursor = 1
					}
				}
				boardHandle, boardOptions := uint32(1), uint32(5)
				if preemptActive && preemptNoHandle && !preemptHandoffPaused && (scenarioControl != 0 || preemptTakeoverPaused) {
					boardHandle = 0
				}
				if preemptActive && preemptBadMenu > 0 && preemptTookOver && vmStatus == 0 && scenarioControl == 0 && !preemptTakeoverPaused && boardCurrent == activeActor && preemptBadMenuReads < preemptBadMenu {
					boardOptions = 4
				}
				if preemptActive && preemptStuckCombat && preemptTookOver && vmStatus == 0 && scenarioControl == 0 && !preemptTakeoverPaused && scenarioStage == 0 {
					innerWidth = 0x260
				}
				if preemptActive && preemptDriftMode && !preemptHandoffPaused && preemptPauses == 1 && vmStatus == 1 && scenarioControl != 0 {
					innerWidth = 0x260
				}
				if preemptActive && acquisitionRetry && !acquisitionUnexplained && !acquisitionUnsupported && scenarioControl != 0 && vmStatus == 1 && (acquisitionPauses == 1 || acquisitionPauses == 2 || acquisitionPauses == 4) {
					innerWidth = 0x260
				}
				for address, value := range map[uint32]uint32{0x56581c: innerWidth, 0x56b598: 1, 0x56b190: uint32(boardCurrent), 0x579ba6: yesNoCursor, 0x56a804: boardOptions, 0x56a800: boardHandle, 0x56a808: menuCursor, 0x56a8e0: queueFlags, 0x56a8e4: 1, 0x56a8e8: 0x200 + uint32(boardCurrent)} {
					for b := 0; b < 4; b++ {
						memory[address+uint32(b)] = byte(value >> (8 * b))
					}
				}
				if savedResume && scenarioStage == 12 && scenarioControl == 0 && introSamples < 2 {
					// The original boot reload can reach board RAM before its Move menu.
					for b := uint32(0); b < 4; b++ {
						memory[0x56581c+b] = byte(uint32(0x260) >> (8 * b))
						memory[0x57011c+b] = 0xff
					}
					if introSamples < 2 {
						memory[0x56a800] = 0
					}
				}
				if acquisitionRetry && scenarioControl != 0 && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 1 && (acquisitionPauses == 1 || acquisitionPauses == 2) {
					// The first candidate was already lost before submission;
					// the second loses its handle across the owned pause.
					memory[0x56a800] = 0
				}
				if paired && scenarioStage >= 8 && scenarioStage <= 10 {
					preemptTookOver = false
					memory[0x56b598] = 0
					memory[0x56b190] = 0
				}
				if paired && len(loadedHeaders) == 20 {
					for index, address := range []uint32{0x56b598, 0x56b18c, 0x56b18e, 0x56b190, 0x56b192} {
						width := 2
						if index == 2 || index == 4 {
							width = 1
						}
						for b := 0; b < width; b++ {
							memory[address+uint32(b)] = loadedHeaders[index*4+b]
						}
					}
					if preemptActive && !preemptHandoffPaused && (scenarioControl != 0 || preemptTakeoverPaused || preemptTookOver && vmStatus == 0) {
						if finishPending, _ := filepath.Glob(probeTestReceiptPath(root, "*-finish-*.pending.json")); len(finishPending) == 0 {
							for b := uint32(0); b < 4; b++ {
								memory[0x56b190+b] = byte(uint32(boardCurrent) >> (8 * b))
							}
						}
					}
				}
				// A loaded card and the reload boot screens (stages 8 to 10) keep their own headers.
				if a27Board && len(loadedHeaders) != 20 && (scenarioStage < 8 || scenarioStage > 10) {
					for address, value := range map[uint32]uint32{0x56b598: 26, 0x56b18c: 37, 0x56b18e: 1, 0x56b192: 5} {
						memory[address], memory[address+1] = byte(value), byte(value>>8)
					}
					if slices.Contains(os.Args, "handoff-wrong-area") {
						memory[0x56b192] = 6
					}
				}
				if sequenceRun > 0 {
					pendingRows, _ := os.ReadDir(filepath.Join(root, "receipts"))
					for _, entry := range pendingRows {
						if strings.Contains(entry.Name(), "-finish-") && strings.HasSuffix(entry.Name(), ".pending.json") {
							memory[0x56b598] = 50
							memory[0x56b599] = 0
						}
					}
				}
				prematureQuestion := false
				if savedResume && scenarioStage == 9 && slices.Contains(os.Args, "saved-premature") {
					_, err := os.Lstat(filepath.Join(root, "receipts", "4-load-saved-02-card-preview.pending.json"))
					prematureQuestion = err == nil
				}
				texts := map[int]string{}
				selections := map[int]int{}
				populatedLoadTransition := savedResume && scenarioStage == 12 && introSamples <= 2 && slices.Contains(os.Args, "saved-populated-load-transition")
				if populatedLoadTransition && introSamples == 2 {
					// Board mode returns one read before its Move menu handle is ready.
					memory[0x56a800] = 0
				}
				if !paired && scenarioStage == 6 {
					texts[19] = strings.Repeat("x", 129)
				}
				sources := map[int]uint32{}
				ready := map[int]byte{}
				if scenarioStage == 0 || scenarioStage == 12 {
					texts[0] = "Move"
					sources[0] = 0x534bc0
					if a27Board && len(loadedHeaders) != 20 || directAfterLoad && scenarioStage == 12 && introSamples > 2 {
						delete(texts, 0)
						delete(sources, 0)
						texts[5], sources[5], selections[5] = "Move", 0x534bc0, 0
					}
					if populatedLoadTransition {
						for widget, text := range []string{"Cologne9,360", "", "AAAAAAAA", "Pudding", "T-Bomb", "Move", "", "", "", ""} {
							texts[widget] = text
							if widget >= 5 {
								sources[widget] = 0x534bc0
								selections[widget] = 0
							}
						}
						sources[0] = 0x4794a0
					} else if savedResume && scenarioStage == 12 && introSamples <= 2 && !slices.Contains(os.Args, "saved-load-transition-widget") {
						delete(texts, 0)
						delete(sources, 0)
					}
					if savedResume && scenarioStage == 12 && introSamples <= 2 && !populatedLoadTransition {
						texts[0], sources[0] = "", 0x4794a0
						// A card prompt keeps this widget non-passive: since 046c4ca a plain
						// text widget is a passive load transition that is waited through.
						if slices.Contains(os.Args, "saved-load-transition-widget") {
							texts[0] = "Checkingthememorycard"
						}
						// A plain text widget is passive (waited through); this one never clears.
						if slices.Contains(os.Args, "saved-load-transition-persist") {
							texts[0] = "X"
						}
						if slices.Contains(os.Args, "saved-transition-choice") {
							selections[0] = 0
						}
						if slices.Contains(os.Args, "saved-transition-ready") {
							ready[0] = 1
						}
					}
					if acquisitionRetry && scenarioControl != 0 && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 1 && acquisitionPauses == 1 {
						// R7: cursor0 candidacy drifted to3 with an unsupported canonical Move.
						memory[0x56a808] = 3
					}
					if vmStatus == 0 && scenarioControl == 0 && slices.Contains(os.Args, "move-after-resume") {
						moveWidget := 0
						if a27Board && len(loadedHeaders) != 20 {
							moveWidget = 5
						}
						sources[moveWidget] = 0x534bc4
					}
				}
				if scenarioStage == 1 {
					texts[0] = "InfoListHelpOptsSave"
					selections[0] = tabCursor
				}
				if scenarioStage == 8 {
					texts[0] = "NewGameFreeBattleContinue"
					selections[0] = titleCursor
				}
				if scenarioStage == 2 || scenarioStage == 6 || scenarioStage == 9 {
					texts[1] = "File1File2"
					if scenarioStage == 2 {
						switch choiceVariant {
						case "malformed-list":
							texts[1] = "File1File2File3BROKEN"
						case "occupancy-drift":
							texts[1] = "File111/144:00NewFile"
							if fileCursor == 1 {
								texts[1] = "File111/144:00File211/145:30NewFile"
							}
						}
					}
					if choiceVariant == "target-wrong-menu-text" {
						texts[1] = "Slot1Slot2"
					}
					selections[1] = fileCursor
					if scenarioStage != 9 {
						memory[0x570104] = 1
					}
					if scenarioStage == 2 {
						sources[1] = 0x184f560
					}
					for b := 0; b < 4; b++ {
						memory[0x57011c+uint32(b)] = byte(uint32(1) >> (8 * b))
					}
				}
				if scenarioStage == 3 || scenarioStage == 5 || scenarioStage == 10 || scenarioStage == 26 || scenarioStage == 27 || scenarioStage == 2 && choiceVariant == "target-flags-false" || savedResume && (scenarioStage == 9 && (introSamples == 0 || prematureQuestion) || scenarioStage == 2 && slices.Contains(os.Args, "saved-select-dialog")) {
					texts[2] = "OverwriteFile2andsave?"
					if choiceVariant == "target-wrong-file" {
						texts[2] = "OverwriteFile1andsave?"
					}
					if choiceVariant == "target-save-new" {
						texts[2] = "Savetoanewfile2?"
					}
					if sequenceRun > 0 && scenarioStage == 3 && overwriting {
						texts[2] = "OverwriteFile" + strconv.Itoa(fileCursor+1) + "andsave?"
					}
					if scenarioStage == 26 {
						texts[2] = "Createnewdata"
					}
					if scenarioStage == 27 {
						texts[2] = "Newdatawascreated"
					}
					if scenarioStage == 5 {
						texts[2] = "Savecomplete."
					}
					if scenarioStage == 10 {
						texts[2] = "LoadFile"
						if savedResume {
							texts[2] = "LoadFile1?"
							if slices.Contains(os.Args, "saved-wrong-file") {
								texts[2] = "LoadFile2?"
							}
							if slices.Contains(os.Args, "saved-save-prompt") {
								texts[2] = "OverwriteFile1?"
							}
							if slices.Contains(os.Args, "saved-creating") {
								texts[2] = "Creatingnewdata"
							}
						}
					}
					if savedResume && scenarioStage == 9 {
						texts[2] = "LoadFile1?"
						if introSamples == 0 {
							texts[2] = "Checkingthememorycard(PS2).Donotremovethememorycard(PS2)."
						}
					}
					if savedResume && scenarioStage == 2 && slices.Contains(os.Args, "saved-select-dialog") {
						texts[2] = "OverwriteFile1?"
					}
					ready[2] = 1
					memory[0x570108] = 1
					for b := 0; b < 4; b++ {
						memory[0x57010c+uint32(b)] = byte(uint32(2) >> (8 * b))
					}
				}
				if scenarioStage == 3 && choiceVariant != "" {
					if choiceVariant == "header-yes-widget-no" {
						memory[0x579ba6] = 0
					}
					if choiceVariant == "header-no-widget-yes" {
						memory[0x579ba6] = 1
					}
					if choiceVariant != "missing-widget" && choiceVariant != "delayed-selection" && choiceVariant != "dialog-return" {
						texts[3] = "YesNo"
						selections[3] = int(yesNoCursor)
						if choiceVariant == "invalid-widget" {
							selections[3] = 2
						}
					}
				}
				if startupVariant != "" && !startupAcknowledged && scenarioStage == 8 {
					texts = map[int]string{0: "Checkingthememorycard(PS2)inslot1.Donotremovethememorycard(PS2)."}
					selections = map[int]int{}
					sources[0] = 0x5358a0
					ready[0] = 0
					if startupReady {
						ready[0] = 1
					}
					if startupDrawing {
						// As the Linux step15 boot reads: no board words yet.
						for b := uint32(0); b < 8; b++ {
							memory[0x56a800+b] = 0
						}
					}
					switch startupVariant {
					case "empty":
						if !startupReady {
							texts[0] = ""
						}
					case "drawing-format":
						if startupReady {
							texts[0] = "Formatthememorycard?"
						}
					case "source":
						sources[0] += 4
					case "text":
						texts[0] = "CheckingthememorycardWRONG"
					case "format":
						texts[0] = "Formatthememorycard?"
					case "delete":
						texts[0] = "Deletethedata?"
					case "no-data":
						texts[0] = "Thereisnodataonthememorycard(PS2)."
					case "extra":
						texts[1] = "Unexpectedquestion?"
					case "index":
						texts[1], sources[1], ready[1] = texts[0], sources[0], ready[0]
						delete(texts, 0)
						memory[0x570108] = 1
					case "state":
						memory[0x570114] = 1
					}
				}
				if savedResume && scenarioStage == 9 && (introSamples == 0 || introSamples == 1 && titleFirstCheckingRepeat || introSamples == 2 || introSamples == 4 && postCheckingTitle || introSamples == 5 && postCheckingRepeat) {
					// Source event220: Ready checking is a non-choice dialog, not a File menu.
					texts = map[int]string{0: "", 1: "NODATANODATA", 2: "Checkingthememorycard(PS2).Donotremovethememorycard(PS2).", 3: "MemoryCardSlot1"}
					selections = map[int]int{}
					sources = map[int]uint32{1: 0x5358a0, 3: 0x40424a0}
					ready = map[int]byte{2: 1}
					if introSamples == 0 && slices.Contains(os.Args, "saved-checking-text") || introSamples == 2 && slices.Contains(os.Args, "saved-handoff-text") {
						texts[2] = "Formatthememorycard?"
					}
					if introSamples == 0 && slices.Contains(os.Args, "saved-checking-extra") {
						texts[4] = "YesNo"
						selections[4] = 0
					}
					for address, value := range map[uint32]uint32{0x56b598: 0, 0x56b18c: 0, 0x56b18e: 0, 0x56b192: 0, 0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0, 0x57011c: 0xffffffff, 0x570108: 1, 0x57010c: 2, 0x570114: 0} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
					if introSamples == 4 && slices.Contains(os.Args, "saved-post-checking-title-mixed") {
						memory[0x56b598] = 1
					}
				}
				if savedResume && scenarioStage == 9 && introSamples == 0 && slices.Contains(os.Args, "saved-partial-checking") {
					texts = map[int]string{0: "Checkingthememorycard(PS2)inslot1.Donotremovethememorycard(PS2)."}
					selections = map[int]int{}
					sources = map[int]uint32{0: 0x5358a0}
					if slices.Contains(os.Args, "saved-partial-checking-source") {
						sources[0] += 4
					}
					ready = map[int]byte{0: 1}
					for address, value := range map[uint32]uint32{
						0x56581c: 0x24c, 0x56b598: 0, 0x56b18c: 0, 0x56b18e: 0, 0x56b190: 0, 0x56b192: 0,
						0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0,
						0x570104: 0, 0x570108: 0, 0x57010c: 0, 0x570114: 0, 0x57011c: 0,
					} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				if savedResume && scenarioStage == 9 && introSamples == 1 && slices.Contains(os.Args, "saved-passive-checking") {
					texts = map[int]string{0: ""}
					selections = map[int]int{}
					sources = map[int]uint32{0: 0x5358a0}
					if slices.Contains(os.Args, "saved-passive-checking-source") {
						sources[0] += 4
					}
					ready = map[int]byte{}
					for address, value := range map[uint32]uint32{
						0x56581c: 0x24c, 0x56b598: 0, 0x56b18c: 0, 0x56b18e: 0, 0x56b190: 0, 0x56b192: 0,
						0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0,
						0x570104: 0, 0x570108: 0, 0x57010c: 0, 0x570114: 0, 0x57011c: 0,
					} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				if savedResume && scenarioStage == 9 && introSamples == 2 && slices.Contains(os.Args, "saved-empty-checking") {
					texts = map[int]string{}
					selections = map[int]int{}
					sources = map[int]uint32{}
					ready = map[int]byte{}
					if emptyCheckingSamples >= 4 && slices.Contains(os.Args, "saved-skeleton-checking") {
						texts[0] = ""
						if slices.Contains(os.Args, "saved-skeleton-checking-source") {
							sources[0] = 4
						}
					}
					story := uint32(0)
					if slices.Contains(os.Args, "saved-empty-checking-story") {
						story = 1
					}
					for address, value := range map[uint32]uint32{
						0x56581c: 0x24c, 0x56b598: story, 0x56b18c: 0, 0x56b18e: 0, 0x56b190: 0, 0x56b192: 0,
						0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0,
						0x570104: 0, 0x570108: 0, 0x57010c: 0, 0x570114: 0, 0x57011c: 0,
					} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				if createFile2 && scenarioStage == 5 && completionCircles == 2 && savingSamples > completionSample && len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == 0x56b192 {
					scenarioStage = 6 // The read after the lingering one returns to the File menu.
				}
				showSaveChecking := scenarioStage == 2 && choiceVariant != "target-flags-false" && !slices.Contains(os.Args, "saved-select-dialog") && (savedResume && !saveCheckingAcknowledged || cardSaveChecking && (!saveCheckingAcknowledged || choiceVariant == "card-checking-repeat"))
				showPhaseMenu := (filePhaseTransition || messageFileRows || createFile2) && scenarioStage == 2 && saveCheckingAcknowledged || createFile2 && scenarioStage == 6
				if showSaveChecking || showPhaseMenu {
					texts = map[int]string{0: "InfoListHelpOptsSave", 1: "", 2: "", 3: "", 4: "", 5: "", 6: "NODATANODATA", 7: "Checkingthememorycard(PS2).Donotremovethememorycard(PS2).", 8: "MemoryCardSlot1"}
					selections = map[int]int{0: 4}
					sources = map[int]uint32{0: 0x4070ac0, 6: 0x5358a0, 8: 0x40424a0}
					ready = map[int]byte{7: 1}
					dialog, fileWidget := uint32(1), uint32(0xffffffff)
					phase := uint32(0)
					if showPhaseMenu {
						texts[6], texts[7] = "StorySouthAmericaWeek38", "File111/144:00NewFile"
						if filePhaseTransition {
							texts[7] = "File111/144:00File211/145:30NewFile"
						}
						delete(texts, 8)
						selections[7], sources[7], ready[7] = fileCursor, 0x184f560, 0
						dialog, fileWidget = 0, 7
						sampleAddress := uint32(0x570108)
						if messageFileRows || createFile2 {
							sampleAddress = 0x56b192 // area is the first acquired header, before file_widget and mc_dialog.
						}
						if len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == sampleAddress {
							fileMenuSamples++
						}
						if messageFileRows || createFile2 {
							texts[6] = "StorySouthAmericaWeek38(Tue)'sturn.1stCologneLV.282ndT-BombLV.313rdPuddingLV.334thAAAAAAAALV.28"
							if messageFileRows && (fileMenuSamples <= 2 || choiceVariant == "card-checking-message-rows-static") {
								dialog, fileWidget = 1, 0xffffffff
							}
							if createFile2 && fileMenuSamples >= 2 {
								phase = 3
								if fileCursor == 1 && scenarioStage != 6 {
									texts[6] = "NODATA"
								}
								if fileCursor == 1 && choiceVariant == "create-file2-divergent" {
									texts[7] = "File112/014:00NewFile"
								}
								if scenarioStage == 6 {
									texts[7] = "File111/144:00File211/301:07NewFile"
								}
							}
							if fileMenuSamples == 4 && choiceVariant == "card-checking-message-rows-changed" {
								texts[7] = "File112/144:00NewFile"
							}
						} else if fileMenuSamples >= 2 && (fileMenuSamples <= 3 || filePhaseStatic) {
							phase = 3
						}
						if fileMenuSamples == 4 && choiceVariant == "card-checking-file-phase-changed" || fileMenuSamples == 5 && choiceVariant == "card-checking-file-phase-late-text" {
							texts[7] = "File112/144:00NewFile"
						}
						if fileMenuSamples == 5 && choiceVariant == "card-checking-file-phase-late-dialog" {
							dialog, texts[7], ready[7] = 1, "Createnewdata", 1
						}
					}
					for address, value := range map[uint32]uint32{0x56a800: 0, 0x56a804: 5, 0x56a808: 4, 0x539dec: 0, 0x539df0: 1, 0x570104: 1, 0x570108: dialog, 0x57010c: 7, 0x570114: phase, 0x57011c: fileWidget} {
						if createFile2 && scenarioStage == 6 && address == 0x57010c {
							value = 8
						}
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				if savedResume && scenarioStage == 9 && introSamples >= 3 && !prematureQuestion && !(introSamples == 4 && postCheckingTitle || introSamples == 5 && postCheckingRepeat) {
					previewPending := false
					if slices.Contains(os.Args, "saved-premature") || slices.Contains(os.Args, "saved-preview-dialog") || slices.Contains(os.Args, "saved-preview-foreign") {
						entries, _ := os.ReadDir(filepath.Join(root, "receipts"))
						for _, entry := range entries {
							previewPending = previewPending || strings.Contains(entry.Name(), "-load-saved-02-card-preview.pending.json")
						}
					}
					texts = map[int]string{0: "", 1: "StoryAnyRegionWeek38 Players", 2: "File1File2"}
					selections = map[int]int{2: fileCursor}
					sources = map[int]uint32{1: 0x5358a0, 2: 0x1024ed0}
					ready = map[int]byte{}
					for address, value := range map[uint32]uint32{0x56b598: 0, 0x56b18c: 0, 0x56b18e: 0, 0x56b192: 0, 0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0, 0x570108: 0, 0x57010c: 0, 0x57011c: 2} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
					if introSamples >= 4 {
						memory[0x570114] = 3
					}
					if introSamples == 3 {
						memory[0x570108] = 1
						memory[0x57010c] = 2
						for b := uint32(0); b < 4; b++ {
							memory[0x57011c+b] = 0xff
						}
						if slices.Contains(os.Args, "saved-handoff-choice") {
							texts[3], selections[3], sources[3] = "YesNo", 0, 0x535908
						}
					}
					if previewPending && slices.Contains(os.Args, "saved-preview-dialog") {
						memory[0x570108] = 1
					}
					if previewPending && slices.Contains(os.Args, "saved-preview-foreign") {
						texts[3], selections[3], sources[3] = "YesNo", 0, 0x535908
					}
				}
				if savedResume && scenarioStage == 9 && introSamples == 3 && slices.Contains(os.Args, "saved-quiet-file-message") {
					texts = map[int]string{0: "", 1: "StorySouthAmericaWeek38(Tue)'sturn.1stCologneLV.282ndT-BombLV.313rdPuddingLV.334thAAAAAAAALV.28", 2: "File111/144:00"}
					selections = map[int]int{2: 0}
					sources = map[int]uint32{1: 0x5358a0, 2: 0x1024ed0}
					ready = map[int]byte{}
					memory[0x570108] = 0
				}
				if savedResume && scenarioStage == 9 && introSamples == 3 && slices.Contains(os.Args, "saved-title-skeleton") {
					texts = map[int]string{}
					selections = map[int]int{}
					sources = map[int]uint32{}
					if titleSkeletonSamples <= 1 {
						texts[0] = ""
						if slices.Contains(os.Args, "saved-title-skeleton-source") {
							sources[0] = 4
						}
					}
					ready = map[int]byte{}
					story := uint32(0)
					if titleSkeletonSamples > 1 && slices.Contains(os.Args, "saved-title-empty-story") {
						story = 1
					}
					for address, value := range map[uint32]uint32{
						0x56581c: 0x260, 0x56b598: story, 0x56b18c: 0, 0x56b18e: 0, 0x56b190: 0, 0x56b192: 0,
						0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0,
						0x570104: 0, 0x570108: 0, 0x57010c: 0, 0x570114: 0, 0x57011c: 0,
					} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				if savedResume && scenarioStage == 9 && introSamples == 3 && (postCheckingTitle || slices.Contains(os.Args, "saved-post-checking-title-near") || slices.Contains(os.Args, "saved-post-checking-title-wrong-mode")) {
					texts = map[int]string{0: "", 1: "NewGameFreeBattleContinueSettings"}
					if slices.Contains(os.Args, "saved-post-checking-title-near") {
						texts[1] = "NewGameFreeBattleUnknownSettings"
					}
					selections = map[int]int{1: 2}
					sources = map[int]uint32{}
					ready = map[int]byte{}
					for address, value := range map[uint32]uint32{
						0x56581c: 0x260, 0x56b598: 0, 0x56b18c: 0, 0x56b18e: 0, 0x56b190: 0, 0x56b192: 0,
						0x56a800: 0, 0x56a804: 0, 0x56a808: 0, 0x539dec: 0, 0x539df0: 0,
						0x570104: 0, 0x570108: 0, 0x57010c: 0, 0x570114: 0, 0x57011c: 0,
					} {
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
					if slices.Contains(os.Args, "saved-post-checking-title-wrong-mode") {
						for b := uint32(0); b < 4; b++ {
							memory[0x56581c+b] = byte(uint32(0x24c) >> (8 * b))
						}
					}
				}
				if (terminalSave || createFile2) && scenarioStage == 5 {
					summary, file := "StorySouthAmericaWeek38 first payload", "File111/144:00NewFile"
					if choiceVariant == "terminal-b" {
						summary, file = "StoryEuropeWeek99 second payload", "File112/15:59NewFile"
					}
					message := "Savecomplete.Ifyouwishtostopplaying,pleaseturnoffthepower."
					if choiceVariant == "terminal-wrong-message" {
						message = "Savefailed."
					}
					if createFile2 {
						// After the selecting CIRCLE: one ready Saving read, one Savecomplete read at
						// phase 0 (X178r), then the settled phase 3. Only the last may receive input.
						if len(payload) == 5 && binary.LittleEndian.Uint32(payload[1:]) == 0x56b192 {
							savingSamples++
						}
						if savingSamples == 1 {
							message = "Saving.Donotremovethememorycard(PS2)orturnoffthepower."
						}
					}
					texts = map[int]string{0: "InfoListHelpOptsSave", 1: "", 2: "", 3: "", 4: "", 5: "", 6: summary, 7: file, 8: message, 9: "MemoryCardSlot1"}
					selections = map[int]int{0: 4, 7: 0}
					if createFile2 {
						texts[6], texts[7], selections[7] = "NODATA", "File111/144:00File211/301:07NewFile", 1
						if choiceVariant == "create-file2-missing-row" {
							texts[7] = "File111/144:00NewFile"
						}
					}
					if choiceVariant == "terminal-wrong-selection" {
						selections[7] = 1
					}
					sources = map[int]uint32{0: 0x4070ac0, 6: 0x5358a0, 7: 0x184f560, 9: 0x40424a0}
					if choiceVariant == "terminal-wrong-source" {
						sources[7] = 0x18501e0
					}
					ready = map[int]byte{8: 1}
					for address, value := range map[uint32]uint32{0x539df0: 1, 0x570104: 1, 0x570108: 1, 0x57010c: 8, 0x570114: 0, 0x57011c: 7} {
						if createFile2 {
							memory[0x56a800], memory[0x56a804], memory[0x56a808] = 0, 5, 4
							if address == 0x570114 && savingSamples > 2 {
								value = 3
							}
						}
						if choiceVariant == "terminal-wrong-header" && address == 0x570114 {
							value = 1
						}
						if choiceVariant == "terminal-wrong-focus" && address == 0x539df0 {
							value = 0
						}
						for b := uint32(0); b < 4; b++ {
							memory[address+b] = byte(value >> (8 * b))
						}
					}
				}
				for widget, text := range texts {
					base := uint32(0x5657a0 + 196*widget)
					glyphs := uint32(0x300000 + widget*0x10000)
					nodes := uint32(0x500000 + widget*0x10000)
					if ((terminalSave || createFile2) && scenarioStage == 5 || showSaveChecking || showPhaseMenu) && widget == 7 {
						nodes = 0x780000
					}
					memory[base] = 1
					if widget == 3 && choiceVariant == "hidden-widget" {
						memory[base] = 3
					}
					memory[base+0x48] = ready[widget]
					if (terminalSave || createFile2) && scenarioStage == 5 {
						memory[base], memory[base+4] = 1, 0
						if widget == 0 {
							memory[base], memory[base+4] = 17, 6
						} else if widget == 8 || widget == 9 {
							memory[base], memory[base+4] = 17, 4
						}
					}
					if showSaveChecking || showPhaseMenu {
						memory[base], memory[base+4] = 1, 0
						if widget == 0 {
							memory[base], memory[base+4] = 17, 6
						} else if showSaveChecking && widget >= 7 {
							memory[base], memory[base+4] = 17, 4
						}
					}
					for address, word := range map[uint32]uint32{base + 0x70: sources[widget], base + 0x94: glyphs} {
						for b := 0; b < 4; b++ {
							memory[address+uint32(b)] = byte(word >> (8 * b))
						}
					}
					memory[base+0x58] = byte(len(text))
					memory[base+0x59] = byte(len(text) >> 8)
					if savedResume && scenarioStage == 9 && introSamples == 1 && widget == 0 && slices.Contains(os.Args, "saved-passive-checking") {
						memory[base+0x58] = 1
						for b := uint32(0); b < 4; b++ {
							memory[base+0x94+b] = 0
						}
					}
					if showSaveChecking && widget == 7 {
						memory[base+0x58] = byte(len(text) + 1)
					}
					if showSaveChecking && widget == 6 && choiceVariant == "card-checking-warning" {
						memory[base+0x58] = byte(len(text) + 1)
					}
					if savedResume && scenarioStage == 12 && introSamples <= 2 && (!populatedLoadTransition || widget == 0) {
						memory[base], memory[base+4] = 17, 6
						count := len(text)
						memory[base+0x58] = byte(count + 1)
						node := nodes + uint32(count)*32
						for b := uint32(0); b < 4; b++ {
							memory[glyphs+uint32(count)*96+0x18+b] = byte(node >> (8 * b))
						}
						for b, value := range []byte("icon50") {
							memory[node+0x10+uint32(b)] = value
						}
					}
					if savedResume && scenarioStage == 9 && (introSamples == 0 || introSamples == 1 && titleFirstCheckingRepeat || introSamples == 2 || introSamples >= 3 && !prematureQuestion) && !(introSamples == 0 && slices.Contains(os.Args, "saved-partial-checking")) {
						if widget == 0 {
							memory[base], memory[base+4] = 21, 14
						} else if (introSamples == 0 || introSamples == 1 && titleFirstCheckingRepeat || introSamples == 2 || introSamples == 4 && postCheckingTitle || introSamples == 5 && postCheckingRepeat) && (widget == 2 || widget == 3) {
							memory[base], memory[base+4] = 17, 4
						}
						if widget == 2 && (introSamples == 0 || introSamples == 1 && titleFirstCheckingRepeat || introSamples == 2 || introSamples == 4 && postCheckingTitle || introSamples == 5 && postCheckingRepeat) {
							memory[base+0x58] = byte(len(text) + 1) // one skipped pointer, as the actual Go warning
							_ = os.WriteFile(probeFixtureSidePath(root, "saved-checking-shape.txt"), []byte("source220 sole widget2 pointer warning"), 0600)
						}
					}
					if savedResume && scenarioStage == 9 && introSamples == 0 && widget == 0 && slices.Contains(os.Args, "saved-partial-checking") {
						memory[base+0x58] = byte(len(text) + 1)
						_ = os.WriteFile(probeFixtureSidePath(root, "saved-checking-shape.txt"), []byte("partial Checking sole widget0 pointer warning"), 0600)
					}
					if savedResume && scenarioStage == 9 && introSamples == 2 && emptyCheckingSamples >= 4 && widget == 0 && slices.Contains(os.Args, "saved-skeleton-checking") {
						memory[base], memory[base+4] = 21, 14
					}
					if savedResume && scenarioStage == 9 && introSamples == 3 && titleSkeletonSamples <= 1 && widget == 0 && slices.Contains(os.Args, "saved-title-skeleton") {
						memory[base], memory[base+4] = 21, 14
					}
					if savedResume && scenarioStage == 9 && introSamples == 3 && widget == 1 && (postCheckingTitle || slices.Contains(os.Args, "saved-post-checking-title-near") || slices.Contains(os.Args, "saved-post-checking-title-wrong-mode")) {
						memory[base], memory[base+4] = 21, 14
					}
					if savedResume && scenarioStage == 9 && introSamples >= 3 && !prematureQuestion {
						if widget == 3 && slices.Contains(os.Args, "saved-handoff-choice") {
							memory[base], memory[base+4] = 17, 10
						}
						if (widget == 1 && !slices.Contains(os.Args, "saved-quiet-file-message") || widget == 2 && slices.Contains(os.Args, "saved-handoff-file-warning")) && !postCheckingTitle && !slices.Contains(os.Args, "saved-post-checking-title-near") && !slices.Contains(os.Args, "saved-post-checking-title-wrong-mode") {
							count := len(text)
							memory[base+0x58] = byte(count + 1)
							node := nodes + uint32(count)*32
							for b := uint32(0); b < 4; b++ {
								memory[glyphs+uint32(count)*96+0x18+b] = byte(node >> (8 * b))
							}
							for b, value := range []byte("not-a-char") {
								memory[node+0x10+uint32(b)] = value
							}
						}
					}
					if selection, ok := selections[widget]; ok {
						cursor := uint32(0x700000 + widget*0x100)
						for b := 0; b < 4; b++ {
							memory[base+0xb0+uint32(b)] = byte(cursor >> (8 * b))
						}
						memory[cursor] = 1
						memory[cursor+4] = 8
						if savedResume && (text == "File1File2" || widget == 2 && slices.Contains(os.Args, "saved-quiet-file-message")) || showSaveChecking || showPhaseMenu || slices.Contains(os.Args, "direct-human-file-menu") && scenarioStage == 2 && widget == 1 || (terminalSave || createFile2) && scenarioStage == 5 && (widget == 0 || widget == 7) {
							memory[cursor+4] = 0
						}
						if choiceVariant == "terminal-wrong-rows" && widget == 7 {
							memory[cursor+4] = 8
						}
						memory[cursor+0x18] = byte(selection)
					}
					if startupVariant != "" && !startupAcknowledged && scenarioStage == 8 && sources[widget] != 0 && text != "" {
						count := len(text) + 1
						if startupVariant == "warnings" {
							count++
						}
						if startupDrawing && !startupReady {
							// No skipped pointer mid-draw; a span read sees a count before its glyph array.
							count = len(text)
							if startupVariant == "drawing-span" || startupVariant == "drawing-stuck" {
								count = 1
								for b := uint32(0); b < 4; b++ {
									memory[base+0x94+b] = 0
								}
							}
						}
						memory[base+0x58], memory[base+0x59] = byte(count), byte(count>>8)
						switch startupVariant {
						case "flags":
							memory[base] = 5
						case "kind":
							memory[base+4] = 1
						case "page":
							memory[base+0x4d] = 1
						case "reason":
							node := nodes + uint32(len(text))*32
							for b := 0; b < 4; b++ {
								memory[glyphs+uint32(len(text))*96+0x18+uint32(b)] = byte(node >> (8 * b))
							}
							copyLabel := []byte("not-a-char")
							for b, value := range copyLabel {
								memory[node+0x10+uint32(b)] = value
							}
						}
					}
					// In the A27 flow the unsupported Move appears only after the human
					// handoff resumed, so the acquisition (not the handoff) refuses it.
					_, handoffResumedErr := os.Stat(filepath.Join(root, "receipts", "2-scenario-06-status-running.complete.json"))
					for index, character := range []byte(text) {
						node := nodes + uint32(index)*32
						for b := 0; b < 4; b++ {
							memory[glyphs+uint32(index)*96+0x18+uint32(b)] = byte(node >> (8 * b))
						}
						for b, value := range []byte("char" + strconv.Itoa(int(character))) {
							memory[node+0x10+uint32(b)] = value
						}
						if (widget == 0 && !slices.Contains(os.Args, "scenario-first-save") || widget == 5 && slices.Contains(os.Args, "scenario-first-save")) && index == 0 && (slices.Contains(os.Args, "unsupported-ui") && (handoffResumedErr == nil || !slices.Contains(os.Args, "scenario-first-save")) || acquisitionUnsupported && handoffResumedErr == nil || acquisitionRetry && scenarioControl != 0 && !acquisitionUnexplained && vmStatus == 1 && (acquisitionPauses == 1 || acquisitionPauses == 4)) {
							for b, value := range []byte("char2047\x00") {
								memory[node+0x10+uint32(b)] = value
							}
						}
					}
					if showPhaseMenu && widget == 6 && texts[6] != "NODATA" || savedResume && scenarioStage == 9 && introSamples == 3 && widget == 1 && slices.Contains(os.Args, "saved-quiet-file-message") {
						memory[base+0x58] = byte(len(text) + 5)
						for index, label := range []string{"icon92", "icon92", "icon96", "icon94", "icon90"} {
							offset := len(text) + index
							node := nodes + uint32(offset)*32
							for b := uint32(0); b < 4; b++ {
								memory[glyphs+uint32(offset)*96+0x18+b] = byte(node >> (8 * b))
							}
							for b, value := range []byte(label) {
								memory[node+0x10+uint32(b)] = value
							}
						}
					}
					if terminalSave && scenarioStage == 5 && widget == 6 {
						memory[base+0x58] = byte(len(text) + 1)
						offset := len(text)
						node := nodes + uint32(offset)*32
						for b := uint32(0); b < 4; b++ {
							memory[glyphs+uint32(offset)*96+0x18+b] = byte(node >> (8 * b))
						}
						for offset, value := range []byte("icon92") {
							memory[node+0x10+uint32(offset)] = value
						}
					}
					if terminalSave && scenarioStage == 5 && widget == 8 {
						extra := 2
						if choiceVariant == "terminal-extra-warning" {
							extra++
						}
						memory[base+0x58] = byte(len(text) + extra)
						for index := 0; index < extra; index++ {
							offset := len(text) + index
							for b := uint32(0); b < 4; b++ {
								memory[glyphs+uint32(offset)*96+0x18+b] = 0
							}
						}
					}
				}
				if scenarioStage == 25 {
					base := uint32(0x5657a0)
					memory[base] = 1
					memory[base+4] = 9
					memory[base+0x48] = 1
					if preparationImageSamples < 2 {
						memory[base+0x48] = 0
					}
					for address, word := range map[uint32]uint32{base + 0x94: 0, base + 0x58: 0, base + 0xa0: 0x760000, 0x760008: 0x760100} {
						for b := 0; b < 4; b++ {
							memory[address+uint32(b)] = byte(word >> (8 * b))
						}
					}
					for index, value := range []byte("textures\\help_illust00") {
						memory[0x760110+uint32(index)] = value
					}
				}
				if len(payload) == 6 && payload[0] == 4 {
					if acquisitionRetry && !acquisitionUnsupported && payload[5] == 0 && (acquisitionPauses != 5 || acquisitionPolls < 260 || delayedResume != 0) {
						t.Fatal("takeover before bounded compact wait and checked resume", acquisitionPolls, acquisitionPauses, delayedResume)
					}
					restore := paired && (payload[5] == 1 && !savedResume || payload[5] == 3 && savedResume) && scenarioStage == 1 && vmStatus == 0 && scenarioControl == 0
					bootHandoff := newGame && payload[5] == 1 && scenarioStage == 24 && vmStatus == 0 && scenarioControl == 0
					humanHandoff := scenario && payload[5] == 1 && vmStatus == 1 && scenarioControl == 0
					if binary.LittleEndian.Uint32(payload[1:]) != uint32(0x56bfc1+activeActor*508) || !restore && !bootHandoff && !humanHandoff && (payload[5] != 0 || vmStatus != 1) {
						t.Fatal("unqualified Write8", fmt.Sprintf("%x", payload))
					}
					writeName := "scenario-write.bin"
					if humanHandoff {
						writeName = "human-handoff-write.bin"
					}
					_ = os.WriteFile(probeFixtureSidePath(root, writeName), append(header, payload...), 0600)
					scenarioControl = payload[5]
					if humanHandoff {
						acquisitionPauses = 0
						humanHandoffWrites++
						preemptHandoffPaused = true
						_ = os.WriteFile(probeFixtureSidePath(root, "human-handoff-write-count.txt"), []byte(strconv.Itoa(humanHandoffWrites)), 0600)
					} else if payload[5] == 0 && vmStatus == 1 {
						preemptTakeoverPaused = true
						preemptTookOver = true
					}
					if len(loadedRecords) == 2032 {
						loadedRecords[activeActor*508+241] = payload[5]
					}
					if bootHandoff {
						scenarioStage = 0
						bootHandedOff = true
					}
					if restore {
						preemptTookOver = false
						loadedRecords[activeActor*508+241] = payload[5]
						advanceAtMode = scenarioModeReads + 2
					}
					scenarioWrites++
					if !slices.Contains(os.Args, "frame-no-trace") {
						_ = os.WriteFile(probeFixtureSidePath(root, "scenario-write-count.txt"), []byte(strconv.Itoa(scenarioWrites)), 0600)
					}
					if slices.Contains(os.Args, "lost-ack") && !humanHandoff && humanHandoffWrites > 0 {
						_ = connection.Close()
						break
					}
					reply = []byte{5, 0, 0, 0, 0}
				} else if len(payload) == 5 && payload[0] <= 3 {
					// The persist row holds the load transition (introSamples stays 1: board
					// RAM without its handle, mode 0x260), so its
					// passive widget outlasts the card attempt bound (3 for this row; the
					// profile's 360 would outlast the scenario deadline first).
					if savedResume && scenarioStage == 12 && binary.LittleEndian.Uint32(payload[1:]) == 0x56581c && !(introSamples == 1 && slices.Contains(os.Args, "saved-load-transition-persist")) {
						introSamples++
					}
					if binary.LittleEndian.Uint32(payload[1:]) == 0x56581c {
						if scenarioModeReads == 0 {
							memory[0x56581c] = 0x60
							memory[0x56581d] = 2
						}
						scenarioModeReads++
					}
					width := 1 << payload[0]
					address := binary.LittleEndian.Uint32(payload[1:])
					if slices.Contains(os.Args, "restore-header-race") && humanHandoffWrites > 0 && scenarioWrites == 2 && address == 0x56581c {
						memory[address]++
					}
					if acquisitionRetry && !acquisitionUnexplained && !acquisitionUnsupported && vmStatus == 0 && acquisitionPauses == 0 && len(firstFrame) == 1 && firstFrame[0] == 15 && address == 0x56a800 {
						memory[address] = 0
					}
					if (acquisitionRetry || preemptDriftMode || preemptNoTarget) && bytes.Equal(firstFrame, uiHeaderRequest) && address == 0x56581c && scenarioControl != 0 && vmStatus == 1 {
						heldHeaderReads++
					}
					if preemptBadMenu > 0 && preemptTookOver && bytes.Equal(firstFrame, uiHeaderRequest) && address == 0x56581c && vmStatus == 0 && scenarioControl == 0 && !preemptTakeoverPaused && scenarioStage == 0 && !preemptMenuTouched {
						preemptBadMenuReads++
						if preemptBadMenuReads >= preemptBadMenu {
							preemptMenuTouched = true
						}
					}
					if acquisitionRetry && address == 0x56581c && scenarioControl != 0 && vmStatus == 0 {
						// Sampler tags start with mode, unlike the canonical UI
						// header batch. Only actual UI polls advance this fixture.
						uiBatch := bytes.Equal(firstFrame, uiHeaderRequest)
						if uiBatch {
							acquisitionPolls++
						}
						if (acquisitionPolls < 260 || armedAttempt == 0) && !acquisitionReceiptBound && !acquisitionUnexplained && !acquisitionUnsupported {
							memory[address], memory[address+1] = 0x60, 2
						}
						if acquisitionReceiptBound && uiBatch && acquisitionPolls == 1 {
							// Fill only this unsampled controlled run's owned receipt
							// namespace, to 5 files short of the reserve: the about 4
							// files written before its census still leave it short,
							// while the stop request, checked at its start, still fits.
							margin := probeTestAcquisitionReserve(t) - 5
							fillProbeTestReceipts(t, root, probeLifecycleReceiptCap-margin)
						}
					}
					if acquisitionFacts != "" {
						facts, _ := json.Marshal([]int{acquisitionPolls, acquisitionPauses, delayedResume, pausedGuides, resumedGuides, pausedHealth, prePauseGuides, anchorAttempt, armedAttempt, int(armedElapsed / time.Millisecond), int(candidateReadDelay / time.Millisecond)})
						_ = os.WriteFile(acquisitionFacts, facts, 0600)
					}
					if address == 0x56b190 && slices.Contains(os.Args, "frame-selector-drift") {
						frameCurrentReads++
						if frameCurrentReads >= 2 {
							// Selection saw actor0; both complete capture batches see actor1.
							memory[address] = 1
						}
					}
					raceGlyph := uint32(0)
					if startupVariant == "drawing-tail" {
						raceGlyph = uint32(len("Checkingthememorycard(PS2)inslot1.Donotremovethememorycard(PS2).")) - 1
					}
					// The label pass rereads a glyph pointer the game is still writing.
					// dupe:allow the native 96-byte glyph record stride, as every fake glyph write
					if startupDrawing && !startupReady && startupVariant != "drawing-span" && startupVariant != "drawing-stuck" && address == 0x300000+raceGlyph*96+0x18 {
						startupGlyphReads++
						if startupGlyphReads%2 == 0 {
							for b := uint32(0); b < 4; b++ {
								memory[address+b] = 0
							}
						}
					}
					reply = make([]byte, 5+width)
					binary.LittleEndian.PutUint32(reply, uint32(len(reply)))
					for b := 0; b < width; b++ {
						reply[5+b] = memory[address+uint32(b)]
					}
					if slices.Contains(os.Args, "restore-read-error") && humanHandoffWrites > 0 && scenarioWrites == 2 && address == 0x56581c {
						reply[0]--
					}
				}
			}
			if reply == nil {
				campaignPlayer := -1
				zoneWatched := false
				if len(payload) >= 5 {
					_, zoneWatched = zoneWords[binary.LittleEndian.Uint32(payload[1:5])]
				}
				if watchCampaign != "" && len(payload) >= 5 {
					offset := int64(binary.LittleEndian.Uint32(payload[1:5])) - 0x56bfc1
					if offset >= 0 && offset%508 == 0 && offset/508 < 4 {
						campaignPlayer = int(offset / 508)
					}
				}
				switch {
				case zoneWatched && len(payload) == 5 && payload[0] == 2:
					address := binary.LittleEndian.Uint32(payload[1:])
					guard := address == probeTestZoneGuards[0].Address || address == probeTestZoneGuards[1].Address
					if address == probeTestZoneGuards[0].Address {
						zonePolls++
					}
					word := zoneWords[address]
					switch {
					case guard && (zonePolls == 1 || zoneVariant == "guard-lost" && zonePolls == 3):
						word = 0
					case address == probeTestZoneCounter && zoneHook && strings.HasPrefix(zoneVariant, "counter") && zonePolls == 3:
						word = 1 // below the floor of 14 from poll 2
						if zoneVariant == "counter-journal-break" {
							// One stray byte: the controller's next journal
							// append, the trip event, finds its prefix changed.
							if journal, err := os.OpenFile(filepath.Join(root, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0); err == nil {
								_, _ = journal.Write([]byte{'\n'})
								_ = journal.Close()
							}
						}
					case address == probeTestZoneCounter && zoneHook:
						word = uint32(7 * zonePolls)
					case address == 0x366930 && zoneVariant == "release-site" && zonePolls == 2:
						word = 0x8fa200b1
					}
					reply = make([]byte, 9)
					binary.LittleEndian.PutUint32(reply, 9)
					binary.LittleEndian.PutUint32(reply[5:], word)
					if address == probeTestZoneGuards[0].Address && (zoneVariant == "read-error" && zonePolls == 2 || zoneVariant == "unreadable" && zonePolls >= 2) {
						// A refused read: the controller retries, and the side
						// file tells the test it did. "unreadable" refuses it
						// from poll 2 on, until the PINE window is spent.
						reply[4] = 1
						_ = os.WriteFile(probeFixtureSidePath(root, "zone-read-refused"), nil, 0600)
					}
				case zoneVariant == "vm-stopped" && zonePolls >= 2 && bytes.Equal(payload, statusRequest):
					reply = []byte{9, 0, 0, 0, 0, 1, 0, 0, 0} // the VM stops after two zone polls
				// A campaign poll ends with the player 3 control read, so the
				// script advances there; capture tag reads never move it.
				case watchCampaign != "" && bytes.Equal(payload, []byte{1, 0x1c, 0x58, 0x56, 0}):
					modeReads++
					mode = 0x250
					switch {
					case modeReads == 1:
						mode = 608 // The boot width answers launch verification.
					case watchCampaign == "finale" && watchSample >= 1:
						mode = 0x280
					}
					reply = []byte{7, 0, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint16(reply[5:], mode)
				case watchCampaign != "" && bytes.Equal(payload, []byte{1, 0x98, 0xb5, 0x56, 0}):
					story := uint16(49)
					if watchCampaign == "target" {
						story = uint16(min(3, max(1, watchSample)))
					}
					if _, err := os.Lstat(probeFixtureSidePath(root, "scale-done")); campaignScale && err == nil {
						story = 99
					}
					reply = []byte{7, 0, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint16(reply[5:], story)
				case watchCampaign != "" && campaignPlayer >= 0 && len(payload) == 5 && payload[0] == 0:
					reply = []byte{6, 0, 0, 0, 0, campaignControls[campaignPlayer]}
					if campaignPlayer == 3 {
						watchSample++
						switch {
						case watchCampaign == "target" && watchSample == 2:
							campaignControls[1] = 0
						case watchCampaign == "finale" && watchSample == 1:
							campaignControls[2] = 0
						case watchCampaign == "finale" && watchSample >= 3:
							campaignControls = [4]byte{}
						}
					}
				case watchCampaign != "" && campaignPlayer >= 0 && len(payload) == 6 && payload[0] == 4:
					if campaignControls[campaignPlayer] != 0 || payload[5] != 1 {
						t.Fatal("campaign re-flip of a non-human player or to a non-COM value", fmt.Sprintf("%x", payload))
					}
					campaignControls[campaignPlayer] = 1
					reply = []byte{5, 0, 0, 0, 0}
				case bytes.Equal(payload, statusRequest):
					verifyStatusReads++
					if verifyStatusDelay && verifyStatusReads >= 3 {
						vmStatus = 0
					}
					if verifyStatusExit && verifyStatusReads == 1 {
						time.AfterFunc(5*time.Millisecond, func() { os.Exit(23) })
					}
					events, _ := os.ReadFile(filepath.Join(root, "pad-events.bin"))
					pauses := probeTestPadPresses(events, 317)
					if pauses > seenPause && !toggleTimeout {
						if acquisitionRetry && vmStatus == 1 {
							delayedResume = 3
						} else {
							vmStatus ^= uint32((pauses - seenPause) & 1)
							if vmStatus == 0 {
								preemptHandoffPaused = false
								preemptTakeoverPaused = false
							}
							if vmStatus == 1 && (preemptDriftMode || preemptNoTarget) && (humanHandoffWrites > 0 || newGame) {
								preemptPauses++
								heldHeaderReads = 0
							}
							if acquisitionRetry && vmStatus == 1 {
								acquisitionPauses++
								heldHeaderReads = 0
								journal, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
								heldHealthBefore = bytes.Count(journal, []byte(`"event":"go-frame-health"`))
								if acquisitionPauses == 1 && !acquisitionUnsupported && !acquisitionReceiptBound && !acquisitionUnexplained {
									heldDelayUntil = time.Now().Add(11 * time.Second)
								}
							}
						}
					}
					seenPause = pauses
					if delayedResume > 0 {
						delayedResume--
						if delayedResume == 0 {
							journal, _ := os.ReadFile(filepath.Join(root, "events.jsonl"))
							pausedHealth += bytes.Count(journal, []byte(`"event":"go-frame-health"`)) - heldHealthBefore
							vmStatus = 0
							preemptHandoffPaused = false
							preemptTakeoverPaused = false
						}
					}
					if comTurnFirst && vmStatus == 0 {
						tickTurn()
					}
					reply = []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint32(reply[5:], vmStatus)
				case bytes.Equal(payload, []byte{1, 0x1c, 0x58, 0x56, 0}):
					modeReads++
					if (watchAdvance || watchStall || watchCrash || watchExit) && modeReads > 1 {
						watchSample++
						if watchExit {
							watchExit = false
							marker, err := os.OpenFile(exitMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
							if err == nil {
								_ = marker.Close()
								time.AfterFunc(10*time.Millisecond, func() { os.Exit(23) })
							} else if !os.IsExist(err) {
								t.Fatal(err)
							}
						}
						if watchCrash {
							// Unlink only the listener; accepted-peer EOF must follow the actual crash.
							if err := listener.Close(); err != nil {
								t.Fatal("controlled crash listener", err)
							}
							if err := signalProbeTestSelf(true); err != nil {
								t.Fatal("controlled crash signal", err)
							}
							return
						}
						mode = 0x1b0
						if watchSample%2 == 0 {
							mode = 0x250
						}
					}
					events, _ := os.ReadFile(filepath.Join(root, "pad-events.bin"))
					resets, crosses := probeTestPadPresses(events, 318), probeTestPadPresses(events, 304)
					switch {
					case resets > seenReset && resetIgnored:
						mode, seenReset = 608, resets
					case resets > seenReset:
						mode, seenReset, seenCross, rebootReads = 0, resets, crosses, 3
					case rebootReads > 0:
						if rebootReads--; rebootReads == 0 {
							mode = 608
						}
					case crosses > seenCross && mode == 608:
						mode, seenCross = 588, crosses
					}
					reply = []byte{7, 0, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint16(reply[5:], mode)
				case len(payload) == 5 && payload[0] == 2 && capacityVariant != "":
					address := binary.LittleEndian.Uint32(payload[1:])
					words := map[uint32]uint32{0x399b30: 0x3c05000a, 0x399b34: 0x34a50000, 0x399b94: 0x240e0140, 0x399c0c: 0x240e0140, 0x4db4a0: 0x3c090010, 0x4db4e0: 0x3c090010, 0x2f39d8: 0x00084d02, 0x537418: 0x00084d02, 0x4ad078: 0x00011d02, 0x4ad0a0: 0x00011d02, 0x4ad0c8: 0x00011d02, 0x4ad0f0: 0x00011d02, 0x4ad118: 0x00011d02}
					word, exists := words[address]
					if !exists {
						t.Fatal("unexpected configured code address", address)
					}
					if capacityVariant == "capacity-window" && address == 0x4db4a0 {
						word = 0x3c090001
					}
					if capacityVariant == "capacity-loader" && address == 0x399b94 {
						word = 0x240e0141
					}
					reply = make([]byte, 9)
					binary.LittleEndian.PutUint32(reply, 9)
					binary.LittleEndian.PutUint32(reply[5:], word)
				case len(payload) == 5 && payload[0] <= 3 && gridVariant != "":
					address := binary.LittleEndian.Uint32(payload[1:])
					words := []uint16{76, 51, 60, 43, 79, 43, 62, 43, 69, 70, 71, 0, 0, 0, 0, 0, 82, 47, 66, 62, 70, 43, 45, 53, 72, 47, 54, 0, 0, 0, 0, 0, 83, 79, 0, 0, 0xf800}
					switch gridVariant {
					case "grid-glyph":
						words[0] = 75
					case "grid-padding":
						words[11] = 69
					case "grid-shift":
						for index := 0; index < 4; index++ {
							words[12+index], words[16+index] = words[16+index], words[12+index]
						}
					case "grid-control":
						words[0] = 0xb002
					case "grid-missing-end":
						words[36] = 0
					}
					var field []byte
					for _, word := range words {
						field = binary.LittleEndian.AppendUint16(field, word)
					}
					width := 1 << payload[0]
					if address < 0x47ea90 || uint64(address)+uint64(width) > 0x47eada {
						t.Fatal("unexpected grid storage request", payload)
					}
					reply = make([]byte, 5+width)
					binary.LittleEndian.PutUint32(reply, uint32(len(reply)))
					copy(reply[5:], field[address-0x47ea90:address-0x47ea90+uint32(width)])
				case len(payload) == 5 && payload[0] <= 3 && streamVariant != "":
					address := binary.LittleEndian.Uint32(payload[1:])
					field := []byte{2, 0xb0, 0, 0xa0, 8, 0xb0, 0, 0, 0x41, 0, 0x39, 0, 0x35, 0, 0x2f, 0, 0, 0, 0x3f, 0, 0x3a, 0, 0xb, 0, 0, 0x10, 0, 0xf8}
					switch streamVariant {
					case "stream-mismatch":
						field[8] = 0x39
					case "stream-early-end":
						field[6], field[7] = 0, 0xf8
					case "stream-missing-end":
						field[27] = 0
					case "stream-unknown":
						field[0], field[1] = 1, 0xe0
					}
					width := 1 << payload[0]
					if address < 0x4755f0 || uint64(address)+uint64(width) > 0x47560c {
						t.Fatal("unexpected narrative storage request", payload)
					}
					reply = make([]byte, 5+width)
					binary.LittleEndian.PutUint32(reply, uint32(len(reply)))
					copy(reply[5:], field[address-0x4755f0:address-0x4755f0+uint32(width)])
				case len(payload) == 5 && payload[0] == 3 && (slices.Contains(os.Args, "storage-match") || slices.Contains(os.Args, "storage-mismatch")):
					address := binary.LittleEndian.Uint32(payload[1:])
					field := []byte{0x54, 0, 0x53, 0, 0x53, 0, 0x54, 0, 0, 0, 0x51, 0, 0x45, 0, 0x52, 0}
					if slices.Contains(os.Args, "storage-mismatch") {
						field[0] = 0x53
					}
					if address != 0x457e10 && address != 0x457e18 {
						t.Fatal("unexpected fixed storage address", address)
					}
					reply = []byte{13, 0, 0, 0, 0}
					reply = append(reply, field[address-0x457e10:address-0x457e10+8]...)
				case len(payload) == 5 && payload[0] <= 2:
					address := binary.LittleEndian.Uint32(payload[1:])
					value := uint32(0)
					known := true
					switch address {
					case 0x56b598:
						value = 1
						if watchAdvance && watchSample >= 4 {
							value = 2
						}
					case 0x56b18c, 0x56b190, 0x56a808:
						value = 0
					case 0x56a804:
						value = 5
					case 0x56a800:
						value = 1
					default:
						known = false
						for player := 0; player < 4; player++ {
							name := uint32(0x56bfcc + player*0x1fc)
							if address == name-2 {
								value = uint32(10 + player)
								known = true
							}
							if address == name+0x34 {
								value = uint32(1000 + player)
								known = true
							}
							if address == name-0xb {
								value = 1
								known = true
							}
						}
					}
					if !known {
						t.Errorf("unexpected source read%x", payload)
						break
					}
					width := 1 << payload[0]
					reply = make([]byte, 5+width)
					binary.LittleEndian.PutUint32(reply, uint32(len(reply)))
					var encoded [4]byte
					binary.LittleEndian.PutUint32(encoded[:], value)
					copy(reply[5:], encoded[:width])
				default:
					t.Errorf("unexpected read-only request%x", payload)
				}
			}
			_ = connection.SetDeadline(time.Now().Add(frameDeadline))
			if _, err := connection.Write(reply); err != nil {
				t.Error(err)
				break
			}
			frameIndex++
		}
		_ = connection.Close()
	}
}

// probeTestFirstCreate is base as the seeded (17) first-create story on the
// controlled new-game child (sequence-run1, plus any args), on a fresh private
// root with card and glyphs pinned, requesting operations in order.
// Gotcha: requests carry base.Session, so set it before calling.
func probeTestFirstCreate(t *testing.T, base ProbeLifecycleProfile, card, glyphs RegistryInput, operations []string, args ...string) ProbeLifecycleProfile {
	t.Helper()
	seed := uint64(17)
	run := base
	run.Root = privateProbeTestRoot(t)
	run.ReadyTimeoutMS = 10000
	run.Seed = &seed
	run.ProgramArgs = slices.Concat(base.ProgramArgs, []string{"scenario-newgame", "sequence-run1"}, args)
	run.Inputs = maps.Clone(base.Inputs)
	run.Inputs["card"] = card
	run.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: glyphs, TimeoutMS: 180000, WaitTimeoutMS: 180000, MaxUIReads: 4096, Recipe: "first-create", Calibration: true, NoTutorial: true, FrontEndTimeoutMS: 120000}
	run.Requests = probeTestRequests(base.Session, operations...)
	return run
}

// probeTestRequests is session's requests for operations, in order, each with
// the "<ordinal>-<operation>" nonce the fixtures name receipts by.
func probeTestRequests(session string, operations ...string) []ProbeLifecycleRequest {
	requests := []ProbeLifecycleRequest{}
	for index, operation := range operations {
		requests = append(requests, probeTestRequest(session, index+1, operation))
	}
	return requests
}

// probeTestRequest is session's requested operation at ordinal, with the
// "<ordinal>-<operation>" nonce.
func probeTestRequest(session string, ordinal int, operation string) ProbeLifecycleRequest {
	// dupe:allow the one place test requests take their phase
	return ProbeLifecycleRequest{Session: session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal, operation)}
}

// privateProbeTestRoot creates the root with the production private-directory
// creator (protected DACL and owner on Windows, 0700 on Linux) instead of
// t.TempDir, whose privacy depends on the TEMP setup and elevation.
func privateProbeTestRoot(t *testing.T) string {
	t.Helper()
	parent, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	handle, err := openProbeFileAt(parent, "root", os.O_CREATE|os.O_EXCL, os.ModeDir|0700)
	if err != nil {
		t.Fatal(err)
	}
	_ = handle.Close()
	root := filepath.Join(parent.Name(), "root")
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := probeFileAuthority(root, info, probePrivateDirectory); err != nil {
		t.Fatalf("private probe root %s: %v", root, err)
	}
	return root
}

// TestProbeLifecycle owns child creation/termination and durable side effects,
// unlike saved-record and local memory-peer tables in TestProbeRecords.
func TestProbeLifecycle(t *testing.T) {
	raw, err := os.ReadFile("testdata/probe-lifecycle.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		SourceFormat, Settings, SourceCard, PostColdCard, PostStopCard string
		Requests                                                       []ProbeLifecycleRequest
		ExpectedStatus                                                 []string   `json:"expected_status"`
		ExpectedEpoch                                                  []int      `json:"expected_epoch"`
		ExpectedReasons                                                []string   `json:"expected_reasons"`
		ExpectedEffects                                                [][]string `json:"expected_effects"`
		PadSetupSHA                                                    string     `json:"pad_setup_sha256"`
		PadAxesSHA                                                     string     `json:"pad_axes_sha256"`
		PadEventsSHA                                                   string     `json:"pad_events_sha256"`
		PadHatSHA                                                      string     `json:"pad_hat_sha256"`
		PadTriggerSHA                                                  string     `json:"pad_trigger_sha256"`
	}
	// Underscored source fields are explicit, not guessed by JSON field matching.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fixture) != nil || json.Unmarshal(raw, &fields) != nil {
		t.Fatal("bad literal fixture")
	}
	for key, target := range map[string]*string{"source_format": &fixture.SourceFormat, "source_card": &fixture.SourceCard, "post_cold_card": &fixture.PostColdCard, "post_stop_card": &fixture.PostStopCard} {
		if json.Unmarshal(fields[key], target) != nil {
			t.Fatal(key)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	programBytes, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	root := privateProbeTestRoot(t)
	sources := t.TempDir()
	profile := ProbeLifecycleProfile{Version: 1, SourceFormat: fixture.SourceFormat, Root: root, Session: "offline-lifecycle", Program: RegistryInput{Path: executable, Size: int64(len(programBytes)), SHA256: fmt.Sprintf("%x", sha256.Sum256(programBytes))}, ProgramArgs: []string{"-test.run=^TestProbeLifecycleChild$", "--"}, Inputs: map[string]RegistryInput{}, Requests: fixture.Requests, ReadyTimeoutMS: 2000, StopTimeoutMS: 2000, QuietMS: 20}
	for role, content := range map[string]string{"iso": "synthetic-iso", "bios": "synthetic-bios", "card": fixture.SourceCard, "settings": fixture.Settings} {
		name := role + ".bin"
		path := filepath.Join(sources, name)
		if err := os.WriteFile(path, []byte(content), 0400); err != nil {
			t.Fatal(err)
		}
		profile.Inputs[role] = RegistryInput{Path: path, Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))}
	}
	// Every native case stops at preparation, before any device or child can exist.
	var nativeSettings string
	var nativeCases []struct {
		Name, Backend, From, To, Reason, Error string
		Flatpak, PrivateSettings, CRLF         bool
	}
	if json.Unmarshal(fields["native_settings"], &nativeSettings) != nil || json.Unmarshal(fields["native_settings_cases"], &nativeCases) != nil || len(nativeCases) != 30 {
		t.Fatal("literal native settings oracle")
	}
	// The settings version and native settings rows, a named subtest so a
	// chunked run can skip them.
	t.Run("settings", func(t *testing.T) {
		for _, version := range []string{"missing", "1", "blank", "0", "2", "case", "duplicate", "repeat-ui", "crlf", "prelaunch-cap", "prelaunch-pending-cap", "cache-grants"} {
			row := nativeCases[0]
			row.Name, row.Backend, row.From, row.To, row.Error = "flatpak-version-"+version, "event-sink", "", "", ""
			row.Flatpak, row.PrivateSettings = true, version == "missing" || version == "1" || version == "repeat-ui" || version == "crlf"
			row.Reason = "private settings version is unsupported"
			switch version {
			case "missing", "crlf":
				row.Reason = "pad service failed: "
				row.CRLF = version == "crlf"
			case "1", "0", "2":
				row.From, row.To = "[UI]\n", "[UI]\nSettingsVersion="+version+"\n"
				if version == "1" {
					row.Reason = "pad service failed: "
				}
			case "blank":
				row.From, row.To = "[UI]\n", "[UI]\nSettingsVersion=\n"
			case "case":
				row.From, row.To, row.Reason = "[UI]\n", "[UI]\nsettingsversion=1\n", "private settings version is ambiguous"
			case "duplicate":
				row.From, row.To, row.Reason = "[UI]\n", "[UI]\nSettingsVersion=1\nSettingsVersion=1\n", "private settings version is ambiguous"
			case "repeat-ui":
				row.From, row.To, row.Reason = "[UI]\n", "[UI]\nSettingsVersion=1\n[UI]\n", "pad service failed: "
			case "prelaunch-cap":
				row.PrivateSettings, row.Reason = true, "effect completion publication failed"
			case "prelaunch-pending-cap":
				row.PrivateSettings, row.Reason = true, "pending effect publication failed: artifact ordinary capacity exceeded; only reserved finalization remains available"
			case "cache-grants":
				row.PrivateSettings, row.Reason = true, "artifact ordinary capacity exceeded"
			}
			nativeCases = append(nativeCases, row)
		}
		for _, row := range nativeCases {
			prelaunchCap := row.Name == "flatpak-version-prelaunch-cap"
			prelaunchPendingCap := row.Name == "flatpak-version-prelaunch-pending-cap"
			cacheGrants := row.Name == "flatpak-version-cache-grants"
			candidate := profile
			candidate.PadBackend = row.Backend
			candidate.Root = privateProbeTestRoot(t)
			if !row.Flatpak {
				if err := os.Mkdir(filepath.Join(candidate.Root, "profile"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			settings := nativeSettings
			if row.Flatpak {
				settings += "[UI]\nStartFullscreen=false\nSetupWizardIncomplete=false\n[EmuCore]\nEnableCheats=false\nEnableFastBoot=true\nEnablePINE=true\nPINESlot=28011\n[MemoryCards]\nMultitap1_Slot2_Enable=false\nMultitap1_Slot3_Enable=false\nMultitap1_Slot4_Enable=false\nMultitap2_Slot2_Enable=false\nMultitap2_Slot3_Enable=false\nMultitap2_Slot4_Enable=false\n"
			}
			if row.From != "" {
				if strings.Count(settings, row.From) != 1 {
					t.Fatal(row.Name, "mutation is not unique")
				}
				settings = strings.Replace(settings, row.From, row.To, 1)
			}
			if row.CRLF {
				settings = strings.ReplaceAll(settings, "\n", "\r\n")
			}
			path := filepath.Join(sources, row.Name+".ini")
			if err := os.WriteFile(path, []byte(settings), 0400); err != nil {
				t.Fatal(err)
			}
			candidate.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				candidate.Inputs[role] = input
			}
			candidate.Inputs["settings"] = RegistryInput{Path: path, Size: int64(len(settings)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(settings)))}
			if row.Flatpak {
				project := candidate.Root
				if err := os.MkdirAll(filepath.Join(project, "generated", "work"), 0700); err != nil {
					t.Fatal(err)
				}
				candidate.Root = filepath.Join(project, "generated", strings.Repeat("r", 96))
				if prelaunchCap || prelaunchPendingCap || cacheGrants {
					candidate.Root = filepath.Join(project, "generated", "cap")
				}
				if !prelaunchCap && !prelaunchPendingCap && !cacheGrants && len(filepath.Join(candidate.Root, "pad.sock")) <= 107 {
					t.Fatal("preparation test must refuse before any launcher through the Unix pathname bound")
				}
				if err := os.Mkdir(candidate.Root, 0700); err != nil {
					t.Fatal(err)
				}
				if prelaunchCap || prelaunchPendingCap {
					candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: 60, MaxRetainedFrames: 16, MaxManagedFiles: 64, MaxManagedBytes: 256 << 20, MaxJournalBytes: 1 << 20}
					ownedFiles := 45
					if prelaunchPendingCap {
						ownedFiles--
					}
					for index := 0; index < ownedFiles; index++ {
						if err := os.WriteFile(filepath.Join(candidate.Root, fmt.Sprintf("owned-%02d", index)), []byte("x"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				if cacheGrants {
					// All three actual launch grants exceed this ordinary partition;
					// deleting one leaves enough room to reach the refused launcher.
					candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: 60, MaxRetainedFrames: 16, MaxManagedFiles: 64, MaxManagedBytes: 8*probeFinalizerArtifactBytes + 216<<20, MaxJournalBytes: 1 << 20}
				}
				iso := candidate.Inputs["iso"]
				iso.Path = filepath.Join(project, "generated", "work", "source.iso")
				if err := os.WriteFile(iso.Path, []byte("synthetic-iso"), 0400); err != nil {
					t.Fatal(err)
				}
				candidate.Inputs["iso"] = iso
				candidate.ProgramArgs = []string{}
				candidate.Flatpak = &ProbeFlatpakLaunch{ProjectRoot: project, Launcher: candidate.Inputs["settings"], RuntimeArgv0: "pcsx2-qt"}
			}
			candidate.Requests = []ProbeLifecycleRequest{fixture.Requests[0], fixture.Requests[len(fixture.Requests)-1]}
			input, _ := json.Marshal(candidate)
			result, err := runProbeLifecycle(input, time.Now())
			if row.Error != "" {
				if err == nil || err.Error() != row.Error {
					t.Fatalf("%s early refusal: %v", row.Name, err)
				}
				if entries, _ := os.ReadDir(candidate.Root); len(entries) != 1 {
					t.Fatal(row.Name, "unsupported backend produced effects")
				}
			} else if err != nil || len(result.Steps) != 2 || !strings.HasPrefix(result.Steps[0].Reason, row.Reason) {
				t.Fatalf("%s preparation: %+v %v", row.Name, result, err)
			} else if prelaunchCap && result.Steps[0].Reason == row.Reason {
				t.Fatalf("%s masked the artifact publication cause", row.Name)
			} else if prelaunchPendingCap && result.Steps[0].Reason != row.Reason {
				t.Fatalf("%s pending publication cause differs: %s", row.Name, result.Steps[0].Reason)
			}
			for _, name := range []string{"pad.sock", "pad-events.bin", "pad-device.json", "child-epoch-0.log", "owned.json"} {
				if row.PrivateSettings && (name == "pad-events.bin" || name == "pad-device.json") {
					continue
				}
				if _, err := os.Lstat(filepath.Join(candidate.Root, name)); !os.IsNotExist(err) {
					t.Fatal(row.Name, "preparation reached pad/child", name)
				}
			}
			if row.PrivateSettings {
				expected := settings
				if row.From == "" {
					ending := "\n"
					if row.CRLF {
						ending = "\r\n"
					}
					expected = strings.Replace(expected, "[UI]"+ending, "[UI]"+ending+"SettingsVersion=1"+ending, 1)
				}
				actual, err := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "inis", "PCSX2.ini"))
				expectedEffects := []string{"prepare"}
				if prelaunchCap || prelaunchPendingCap || cacheGrants {
					expectedEffects = append(expectedEffects, "pad")
				}
				proof := result.Steps[0].Evidence
				if proof == nil || proof.Path != filepath.Join(candidate.Root, "profile", "PCSX2", "inis", "PCSX2.ini") || proof.Size != int64(len(expected)) || proof.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(expected))) {
					t.Fatal(row.Name, "prepared settings evidence differs from acknowledged writer bytes", proof)
				}
				if err != nil || string(actual) != expected || !slices.Equal(result.Steps[0].Effects, expectedEffects) {
					t.Fatal(row.Name, "private Flatpak version output differs or reached launch", err, result.Steps[0])
				}
				if prelaunchCap || prelaunchPendingCap {
					if result.Steps[1].Reason != "safe stop requires an established owned child" || result.Status != "INCOMPLETE" {
						t.Fatal("actual prelaunch failure changed its stop refusal", result.Steps[1])
					}
					if prelaunchPendingCap {
						padComplete := filepath.Join(candidate.Root, "receipts", candidate.Requests[0].Nonce+"-01-pad.complete.json")
						launchPending := filepath.Join(candidate.Root, "receipts", candidate.Requests[0].Nonce+"-02-launch.pending.json")
						_, padErr := os.Lstat(padComplete)
						_, launchErr := os.Lstat(launchPending)
						if padErr != nil || !os.IsNotExist(launchErr) {
							t.Fatal("pending capacity fault did not follow durable pad completion", padErr, launchErr)
						}
					}
				}
			} else if row.Flatpak {
				if _, err := os.Lstat(filepath.Join(candidate.Root, "profile")); !os.IsNotExist(err) {
					t.Fatal(row.Name, "invalid version created a private profile", err)
				}
			} else if entries, _ := os.ReadDir(filepath.Join(candidate.Root, "profile")); len(entries) != 0 {
				t.Fatal(row.Name, "preparation copied profile inputs")
			}
			for role, source := range candidate.Inputs {
				readback, err := os.ReadFile(source.Path)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(readback)) != source.SHA256 {
					t.Fatal(row.Name, role, "source input changed", err)
				}
			}
			if row.Flatpak {
				t.Logf("%s actual Flatpak preparation: private_settings=%t source_unchanged=true effects=%v", row.Name, row.PrivateSettings, result.Steps[0].Effects)
			}
		}
	})
	// Exercise effective backend agreement before sequence locks, pending files
	// or runs, in a named subtest so a chunked run can skip it.
	t.Run("backend", func(t *testing.T) {
		for _, variant := range []string{"unsupported", "mixed", "default-equivalent"} {
			spec := ProbeSequenceSpec{Version: 1, SourceFormat: "go-probe-sequence-v1", Root: t.TempDir(), Seed: 17}
			_ = os.Chmod(spec.Root, 0700)
			for index, recipe := range []string{"first-create", "new-game-overwrite", "alternate-slots"} {
				candidate := profile
				candidate.Root = filepath.Join(spec.Root, fmt.Sprintf("run-%d", index))
				_ = os.Mkdir(candidate.Root, 0700)
				candidate.Session = fmt.Sprintf("native-boundary-%d", index)
				candidate.Scenario = &ProbeScenarioSpec{Recipe: recipe}
				seed := spec.Seed + uint64(index)
				candidate.Seed = &seed
				candidate.Requests = []ProbeLifecycleRequest{fixture.Requests[0], fixture.Requests[len(fixture.Requests)-1]}
				candidate.Inputs = map[string]RegistryInput{}
				for role, input := range profile.Inputs {
					candidate.Inputs[role] = input
				}
				if index > 0 {
					candidate.Inputs["card"] = RegistryInput{}
				}
				if index == 1 {
					switch variant {
					case "unsupported":
						candidate.PadBackend = "native"
					case "mixed":
						candidate.PadBackend = "uinput"
					case "default-equivalent":
						candidate.PadBackend = "event-sink"
					}
				}
				spec.Profiles = append(spec.Profiles, candidate)
			}
			// The existing source-lineage guard is the safe next boundary for defaults.
			if variant == "default-equivalent" {
				spec.Profiles[2].Program.SHA256 = strings.Repeat("0", 64)
			}
			input, _ := json.Marshal(spec)
			_, err := runProbeSequence(input, "")
			expected := "unsupported owned pad backend"
			switch variant {
			case "mixed":
				expected = "sequence pad backend differs"
			case "default-equivalent":
				expected = "sequence source/build/input lineage differs"
			}
			if err == nil || err.Error() != expected {
				t.Fatal(variant, "sequence backend boundary", err)
			}
			if entries, _ := os.ReadDir(spec.Root); len(entries) != 3 {
				t.Fatal(variant, "sequence backend check produced effects")
			}
		}
	})
	t.Setenv("DOKAPON_PROBE_LIFECYCLE_CHILD", "1")
	glyphs := map[string]string{}
	for character := 32; character < 127; character++ {
		glyphs[strconv.Itoa(character)] = string(rune(character))
	}
	glyphRaw, _ := json.Marshal(glyphs)
	glyphPath := filepath.Join(sources, "save-dialog-glyphmap.json")
	if err := os.WriteFile(glyphPath, glyphRaw, 0400); err != nil {
		t.Fatal(err)
	}
	card, err := os.ReadFile("testdata/probe-paired-card-initial.bin")
	if err != nil {
		t.Fatal(err)
	}
	cardPath := filepath.Join(sources, "save-dialog-card.bin")
	if err := os.WriteFile(cardPath, card, 0400); err != nil {
		t.Fatal(err)
	}
	// The startup variants, a named subtest so a chunked run can skip them.
	t.Run("startup", func(t *testing.T) {
		// A completing drawing-* variant first shows this mid-draw read: its sole
		// warning and the text decoded so far, as in the Linux step15 newgames.
		checking := "Checkingthememorycard(PS2)inslot1.Donotremovethememorycard(PS2)."
		drawnReads := map[string]struct{ warning, text string }{
			"drawing-span": {"widget0 glyph span unsupported", ""},
			"drawing-head": {"native glyph node outside source bounds", checking[1:]},
			"drawing-tail": {"native glyph node outside source bounds", checking[:len(checking)-1]},
		}
		for index, variant := range []string{"ready", "unready", "empty", "drawing-span", "drawing-head", "drawing-tail", "drawing-stuck", "drawing-format", "busy", "text", "source", "mode", "kind", "flags", "page", "reason", "warnings", "extra", "index", "state", "format", "delete", "no-data"} {
			drawn, drawing := drawnReads[variant]
			candidate := profile
			candidate.Root = filepath.Join(root, fmt.Sprintf("startup-%d", index))
			if err := os.Mkdir(candidate.Root, 0700); err != nil {
				t.Fatal(err)
			}
			candidate.ReadyTimeoutMS = 10000
			candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-newgame", "startup-card-"+variant)
			candidate.Inputs = maps.Clone(profile.Inputs)
			candidate.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
			candidate.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 30000, FrontEndTimeoutMS: 30000, NoTutorial: true, MaxUIReads: 4096}
			if variant == "ready" || variant == "unready" || variant == "empty" || drawing {
				// The aggregate front-end includes wait-board after the acknowledged boot handoff.
				candidate.Scenario.FrontEndTimeoutMS = 120000
			}
			if variant == "busy" || variant == "drawing-stuck" {
				candidate.Scenario.FrontEndTimeoutMS = 1000
			}
			candidate.Requests = nil
			for ordinal, operation := range []string{"initial", "newgame", "stop"} {
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
			}
			input, _ := json.Marshal(candidate)
			result, err := runProbeLifecycle(input, time.Now())
			if err != nil || len(result.Steps) != 3 || result.Steps[0].Status != "COMPLETED" || result.Steps[2].Status != "COMPLETED" {
				t.Fatal("startup fixture lifecycle", variant, result, err)
			}
			positive := variant == "ready" || variant == "unready" || variant == "empty" || drawing
			events, err := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
			if err != nil {
				t.Fatal(err)
			}
			if !positive {
				want := "unrecognized startup card prompt"
				if variant == "busy" || variant == "drawing-stuck" {
					want = "source scenario deadline expired"
				}
				if result.Steps[1].Status != "UNKNOWN" || result.Steps[1].Reason != want || result.Steps[1].PINERetries != 0 || variant == "drawing-format" && (result.Steps[1].UI == nil || len(result.Steps[1].UI.Widgets) != 1 || result.Steps[1].UI.Widgets[0].Text != "Formatthememorycard?") {
					t.Fatal("startup refusal", variant, result.Steps[1])
				}
				for offset := 0; offset+24 <= len(events); offset += 24 {
					if binary.LittleEndian.Uint16(events[offset+16:]) == 1 && binary.LittleEndian.Uint32(events[offset+20:]) == 1 {
						t.Fatal("unsupported startup context emitted a key", variant)
					}
				}
				t.Logf("startup-%s refused without key, reason=%s", variant, want)
				continue
			}
			if result.Steps[1].Status != "COMPLETED" {
				t.Fatal("startup did not reach later supported newgame state", variant, result.Steps[1])
			}
			ackRaw, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "startup-card-ack.json"))
			var ack map[string]int
			if err != nil || json.Unmarshal(ackRaw, &ack) != nil || ack["ui_reads"] < 2 || (variant == "unready" || variant == "empty" || drawing) && ack["ui_reads"] < 3 {
				t.Fatal("startup acknowledgement preceded ready reread", variant, string(ackRaw), err)
			}
			presses, released := 0, false
			for offset := 0; offset+24 <= len(events); offset += 24 {
				kind, code, value := binary.LittleEndian.Uint16(events[offset+16:]), binary.LittleEndian.Uint16(events[offset+18:]), binary.LittleEndian.Uint32(events[offset+20:])
				if kind != 1 {
					continue
				}
				if offset <= ack["press_offset"] && value == 1 {
					if code != 305 {
						t.Fatal("unexpected input before checking acknowledgement", variant, code)
					}
					presses++
				} else if offset > ack["press_offset"] && code == 305 && value == 0 {
					released = true
					break
				} else if offset > ack["press_offset"] && value == 1 {
					t.Fatal("later input preceded checking release", variant)
				}
			}
			if presses != 1 || !released {
				t.Fatal("checking acknowledgement lacks exactly one CIRCLE/release", variant, presses, released)
			}
			entries, err := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
			if err != nil {
				t.Fatal(err)
			}
			warningKept, laterSupported, waited, drawnSeen := false, false, false, false
			for _, entry := range entries {
				if !strings.Contains(entry.Name(), "-select-newgame") || !strings.HasSuffix(entry.Name(), ".complete.json") {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(candidate.Root, "receipts", entry.Name()))
				var effect ProbeLifecycleEffect
				var step ProbeLifecycleStep
				if err != nil || json.Unmarshal(raw, &effect) != nil || json.Unmarshal(effect.Details, &step) != nil || step.UI == nil {
					t.Fatal("startup effect receipt missing UI", variant, err)
				}
				for _, widget := range step.UI.Widgets {
					warningKept = warningKept || widget.Unsupported && len(step.UI.Unsupported) == 1 && step.UI.Unsupported[0] == "widget0 glyph pointer unsupported"
					laterSupported = laterSupported || !widget.Unsupported && strings.HasPrefix(widget.Text, "NewGameFreeBattleContinue")
					waited = waited || widget.Ready == 0
				}
				drawnSeen = drawnSeen || len(step.UI.Widgets) == 1 && step.UI.Widgets[0].Ready == 0 && step.UI.Widgets[0].Text == drawn.text && slices.Equal(step.UI.Unsupported, []string{drawn.warning})
			}
			if !warningKept || !laterSupported || (variant == "unready" || variant == "empty") && !waited || drawing && !drawnSeen {
				t.Fatal("startup warning/wait/later state evidence lost", variant, warningKept, waited, laterSupported, drawnSeen)
			}
			t.Logf("startup-%s one CIRCLE/release after ready, warning retained, supported transition", variant)
		}
		t.Run("pine-retry", func(t *testing.T) {
			// dupe:allow shortened test backoff and default read cap for pine-retry subtests
			const shortBackoff, longBackoff, defaultMaxReads = 50 * time.Millisecond, 500 * time.Millisecond, 4096
			for _, row := range []struct {
				name             string
				args             []string
				uiTimeoutMS      int
				backoff          time.Duration
				frontEndMS       int
				maxUIReads       int
				wantPass         bool
				wantRetries      int
				wantEndReason    string
				wantReasonPrefix string
				wantNoInput      bool
			}{
				{
					name:        "per-phase-timeout-recovers",
					args:        []string{"ui-stall=1"},
					backoff:     shortBackoff,
					frontEndMS:  120000,
					wantPass:    true,
					wantRetries: 1,
				},
				{
					name:        "whole-walk-deadline-recovers",
					args:        []string{"ui-slow=1"},
					uiTimeoutMS: probeTestSlowUITimeoutMS,
					backoff:     shortBackoff,
					frontEndMS:  120000,
					wantPass:    true,
					wantRetries: 1,
				},
				{
					name:             "whole-walk-double-timeout",
					uiTimeoutMS:      1,
					backoff:          shortBackoff,
					frontEndMS:       30000,
					wantRetries:      1,
					wantEndReason:    "pine_unreachable",
					wantReasonPrefix: probeObservationPINEUnreachable + ": UI acquisition deadline exhausted: ",
					wantNoInput:      true,
				},
				{
					name:             "double-timeout",
					args:             []string{"ui-stall=1,2"},
					backoff:          shortBackoff,
					frontEndMS:       30000,
					wantRetries:      1,
					wantEndReason:    "pine_unreachable",
					wantReasonPrefix: probeObservationPINEUnreachable + ": incomplete probe packet: ",
					wantNoInput:      true,
				},
				{
					name:             "timeout-past-step-deadline",
					args:             []string{"ui-stall=1,2"},
					backoff:          longBackoff,
					frontEndMS:       1400,
					wantRetries:      0,
					wantEndReason:    "pine_unreachable",
					wantReasonPrefix: probeObservationPINEUnreachable + ": incomplete probe packet: ",
					wantNoInput:      true,
				},
				{
					name:             "eof-no-retry",
					args:             []string{"ui-eof=1"},
					backoff:          shortBackoff,
					frontEndMS:       30000,
					wantRetries:      0,
					wantEndReason:    "autoplay_failure",
					wantReasonPrefix: "incomplete probe packet: EOF",
					wantNoInput:      true,
				},
				{
					name:             "read-budget-no-retry",
					backoff:          shortBackoff,
					frontEndMS:       30000,
					maxUIReads:       1,
					wantRetries:      0,
					wantEndReason:    "autoplay_failure",
					wantReasonPrefix: "UI acquisition read/deadline budget exhausted",
					wantNoInput:      true,
				},
			} {
				t.Run(row.name, func(t *testing.T) {
					origBackoff := probeUIRetryBackoff
					origUITimeout := probeScenarioUITimeoutMS
					defer func() {
						probeUIRetryBackoff = origBackoff
						probeScenarioUITimeoutMS = origUITimeout
					}()
					if row.backoff > 0 {
						probeUIRetryBackoff = row.backoff
					}
					if row.uiTimeoutMS > 0 {
						probeScenarioUITimeoutMS = row.uiTimeoutMS
					}
					maxReads := defaultMaxReads
					if row.maxUIReads > 0 {
						maxReads = row.maxUIReads
					}
					candidate := profile
					candidate.Root = privateProbeTestRoot(t)
					// dupe:allow 10000, the ready timeout used by startup fixtures
					candidate.ReadyTimeoutMS = 10000
					candidate.ProgramArgs = slices.Concat(profile.ProgramArgs, []string{"scenario-newgame", "startup-card-ready"}, row.args)
					candidate.Inputs = maps.Clone(profile.Inputs)
					candidate.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
					// dupe:allow 30000, the scenario timeout used by startup fixtures
					candidate.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 30000, FrontEndTimeoutMS: row.frontEndMS, NoTutorial: true, MaxUIReads: maxReads}
					// dupe:allow standard campaign policy parameters for end-reason classification
					candidate.Policy = &ProbeLifecyclePolicy{PollMS: 1000, MaxPolls: 50, WarnRepeats: 10, TerminalRepeats: 60, MaxDistinctSkips: 4, UntilStory: 50}
					candidate.Requests = probeTestRequests(profile.Session, "initial", "newgame", "stop")
					input, _ := json.Marshal(candidate)
					result, runErr := runProbeLifecycle(input, time.Now())
					// dupe:allow "COMPLETED", step status checked across every subtest
					if runErr != nil || len(result.Steps) != 3 || result.Steps[0].Status != "COMPLETED" || result.Steps[2].Status != "COMPLETED" {
						t.Fatalf("%s lifecycle: %+v %v", row.name, result, runErr)
					}
					step := result.Steps[1]
					wantStatus := "UNKNOWN"
					if row.wantPass {
						// dupe:allow "COMPLETED", passing step status
						wantStatus = "COMPLETED"
					}
					if step.Status != wantStatus || step.PINERetries != row.wantRetries {
						t.Fatalf("%s step status/retries: status=%s retries=%d reason=%q", row.name, step.Status, step.PINERetries, step.Reason)
					}
					if row.wantReasonPrefix != "" && !strings.HasPrefix(step.Reason, row.wantReasonPrefix) {
						t.Fatalf("%s step reason=%q, want prefix %q", row.name, step.Reason, row.wantReasonPrefix)
					}
					if row.wantEndReason != "" && result.EndReason != row.wantEndReason {
						t.Fatalf("%s end_reason=%q, want %q (reason=%q)", row.name, result.EndReason, row.wantEndReason, step.Reason)
					}
					if row.wantNoInput {
						events, readErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
						if readErr != nil {
							t.Fatal(readErr)
						}
						if probeTestPadPresses(events, 0) != 0 {
							t.Fatalf("%s emitted pad input on refused UI read", row.name)
						}
					}
				})
			}
		})
	})
	// A first-create preparation pauses only on the human's turn with the AI
	// menu producer installed (the child's game clock is at its arguments).
	// com-turn-skipped shows a ready COM turn first, which must cost no pause.
	// brief-human-window shows the human's ready board for two ticks only, after
	// three unready ones: a pause on each unready tick spends the window.
	// tutorial-flip sets the human's tutorial bit while paused, so the paused
	// check refuses the turn once and the second pause takes it. com-only never
	// shows the human, so the wait ends with the last tutorial flags it saw.
	t.Run("acquire-human-turn", func(t *testing.T) {
		cardPin := RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
		glyphs := RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}
		for _, row := range []struct {
			name, reason string
			args, skips  []string
			pauses       int
			waitSeconds  int
		}{
			{name: "com-turn-skipped", args: []string{"acquire-com-turn-first"}, pauses: 1, waitSeconds: 60},
			{name: "brief-human-window", args: []string{"acquire-com-turn-first", "acquire-human-brief"}, pauses: 1, waitSeconds: 60},
			{name: "tutorial-flip", args: []string{"acquire-tutorial-flip"}, skips: []string{probeAcquisitionTurnMiss}, pauses: 2, waitSeconds: 60},
			// dupe:allow a 15 s wait, long enough for many COM-only polls
			{name: "com-only", args: []string{"acquire-com-only"}, reason: probeAcquisitionNoHumanTurn + ": last ready board current 3, tutorial flags [1 1 0 1]", waitSeconds: 15},
			// dupe:allow a 15 s wait, long enough for the skip followed by COM-only polls
			{name: "skip-then-com-only", args: []string{"acquire-com-turn-first", "acquire-tutorial-flip", "acquire-skip-then-com-only"}, skips: []string{probeAcquisitionTurnMiss}, reason: "board acquisition wait deadline expired (prior skips: " + probeAcquisitionTurnMiss + ")", pauses: 1, waitSeconds: 15},
		} {
			t.Run(row.name, func(t *testing.T) {
				candidate := probeTestFirstCreate(t, profile, cardPin, glyphs, []string{"initial", "newgame", "prepare-scenario", "stop"}, row.args...)
				candidate.Scenario.WaitTimeoutMS = row.waitSeconds * 1000
				input, _ := json.Marshal(candidate)
				result, runErr := runProbeLifecycle(input, time.Now())
				for _, step := range result.Steps {
					t.Log(step.Request.Nonce, step.Status, step.Reason, step.Skips)
				}
				if runErr != nil || len(result.Steps) != 4 || result.Steps[2].Reason != row.reason || !slices.Equal(result.Steps[2].Skips, row.skips) {
					t.Fatal("preparation outcome differs", result.Status, runErr)
				}
				pauses, _ := filepath.Glob(probeTestReceiptPath(candidate.Root, "3-prepare-scenario-02-toggle-pause*.pending.json"))
				receipts, _ := filepath.Glob(probeTestReceiptPath(candidate.Root, "3-prepare-scenario-*"))
				t.Logf("prepare-scenario wrote %d receipt files and %d acquisition pauses", len(receipts), len(pauses))
				if len(pauses) != row.pauses {
					t.Fatal("acquisition pauses differ", pauses)
				}
				if row.reason != "" {
					return
				}
				// The step ran past the preparation start on the human's turn.
				raw, err := os.ReadFile(probeTestReceiptPath(candidate.Root, "3-prepare-scenario-05-takeover-control.complete.json"))
				var effect ProbeLifecycleEffect
				var step ProbeLifecycleStep
				if err != nil || json.Unmarshal(raw, &effect) != nil || json.Unmarshal(effect.Details, &step) != nil || step.UI == nil || step.UI.Headers["current"] != 2 || !slices.Contains(result.Steps[2].Effects, probeEffectPreparationStart) {
					t.Fatal("the human's turn must be taken over", err)
				}
			})
		}
	})
	t.Run("preempt", func(t *testing.T) {
		const (
			preemptWaitMS   = 30000
			preemptShortMS  = 3000
			preemptTimeout  = 60000        // dupe:allow test scenario timeout matching sibling tests
			preemptMaxReads = 4096         // dupe:allow standard test UI read cap
			preemptReadyMS  = 10000        // dupe:allow standard test ready timeout
			statusDone      = "COMPLETED"  // dupe:allow lifecycle step status literal
			statusHalf      = "INCOMPLETE" // dupe:allow lifecycle report status literal
			statusCaptured  = "CAPTURED"   // dupe:allow capture receipt status literal
		)
		cardPin := RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
		glyphs := RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}
		for _, tc := range []struct {
			name        string
			ops         []string
			args        []string
			waitMS      int
			wantStatus  string
			wantReason  string
			wantSkips   []string
			wantNoWrite bool
			check       func(t *testing.T, result ProbeLifecycleReport, root string)
		}{
			{
				name:       "happy-no-handle",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-no-handle"},
				waitMS:     preemptWaitMS,
				wantStatus: statusDone,
				check: func(t *testing.T, result ProbeLifecycleReport, _ string) {
					if result.Steps[1].Capture == nil || result.Steps[1].Capture.Status != statusCaptured || !slices.Contains(result.Steps[1].Effects, "wait-human-board") {
						t.Fatalf("preempt happy-no-handle missing wait-human-board or capture: %+v", result.Steps[1])
					}
				},
			},
			{
				name:       "transient-bad-menu-recovers",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-bad-menu=1"},
				waitMS:     preemptWaitMS,
				wantStatus: statusDone,
			},
			{
				name:       "persistent-bad-menu-fails-closed",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-bad-menu=2"},
				waitMS:     preemptWaitMS,
				wantStatus: statusHalf,
				wantReason: "preempted human turn opened non-5-option board menu",
			},
			{
				name:       "wait-human-board-deadline-expires",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-stuck-combat"},
				waitMS:     preemptShortMS,
				wantStatus: statusHalf,
				wantReason: "human board wait deadline expired for player 0 (last mode=0x260",
			},
			{
				name:       "drift-mode-retries",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-drift-mode"},
				waitMS:     preemptWaitMS,
				wantStatus: statusDone,
				wantSkips:  []string{"paused board left mode 0x1b0 or lacked initialized preempt target"},
			},
			{
				name:       "no-target-retries",
				ops:        []string{"initial", "scenario", "stop"},
				args:       []string{"scenario-first-save", "preempt-no-target"},
				waitMS:     preemptWaitMS,
				wantStatus: statusDone,
				wantSkips:  []string{"paused board left mode 0x1b0 or lacked initialized preempt target"},
			},
			{
				name:       "non-recipe-newgame-strips-handoff",
				ops:        []string{"initial", "newgame", "scenario", "stop"},
				args:       []string{"scenario-newgame", "sequence-run3"},
				waitMS:     preemptTimeout,
				wantStatus: statusDone,
				check: func(t *testing.T, result ProbeLifecycleReport, _ string) {
					step := result.Steps[2]
					if step.Request.Operation != "scenario" || step.Status != statusDone || slices.Contains(step.Effects, "handoff-human") || !slices.Contains(step.Effects, "wait-human-board") {
						t.Fatalf("non-recipe newgame->scenario did not strip handoff-human prefix: %+v", step.Effects)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				candidate := profile
				candidate.Root = privateProbeTestRoot(t)
				candidate.ReadyTimeoutMS = preemptReadyMS
				candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), tc.args...)
				candidate.Inputs = maps.Clone(profile.Inputs)
				candidate.Inputs["card"] = cardPin
				candidate.Scenario = &ProbeScenarioSpec{
					ID:                probeTestScenarioID,
					Glyphmap:          glyphs,
					TimeoutMS:         preemptTimeout,
					WaitTimeoutMS:     tc.waitMS,
					FrontEndTimeoutMS: preemptTimeout,
					NoTutorial:        true,
					MaxUIReads:        preemptMaxReads,
				}
				candidate.Requests = probeTestRequests(profile.Session, tc.ops...)
				input, _ := json.Marshal(candidate)
				result, err := runProbeLifecycle(input, time.Now())
				if err != nil {
					t.Fatalf("runProbeLifecycle error: %v", err)
				}
				if result.Status != tc.wantStatus {
					t.Fatalf("status=%s, want %s (steps=%+v)", result.Status, tc.wantStatus, result.Steps)
				}
				scenarioStep := result.Steps[len(tc.ops)-2]
				if tc.wantReason != "" {
					if scenarioStep.Status != "UNKNOWN" || !strings.HasPrefix(scenarioStep.Reason, tc.wantReason) {
						t.Fatalf("step status=%s reason=%q, want UNKNOWN starting with %q", scenarioStep.Status, scenarioStep.Reason, tc.wantReason)
					}
					if result.Steps[len(result.Steps)-1].Status != statusDone {
						t.Fatalf("owned stop did not complete: %+v", result.Steps[len(result.Steps)-1])
					}
				} else if scenarioStep.Status != statusDone {
					t.Fatalf("scenario step failed: status=%s reason=%q skips=%v", scenarioStep.Status, scenarioStep.Reason, scenarioStep.Skips)
				}
				if tc.wantSkips != nil && !slices.Equal(scenarioStep.Skips, tc.wantSkips) {
					t.Fatalf("skips=%v, want %v", scenarioStep.Skips, tc.wantSkips)
				}
				if tc.check != nil {
					tc.check(t, result, candidate.Root)
				}
			})
		}
	})
	// Keep the slow, real polling/resource regression separately selectable.
	// The child rejects takeover until four held misses have resumed successfully.
	t.Run("acquisition", func(t *testing.T) {
		for _, row := range []struct {
			Name, Failure   string
			Elapsed, Gap    time.Duration
			Health, Storage bool
		}{
			{Name: "held overdue capture", Elapsed: 300 * time.Second, Gap: 119 * time.Second},
			{Name: "held exact gap", Elapsed: 300 * time.Second, Gap: 120 * time.Second},
			{Name: "held gap expired", Elapsed: 300 * time.Second, Gap: 120*time.Second + time.Nanosecond, Failure: "frame sampler successful capture gap exceeded120s"},
			{Name: "held run expired", Elapsed: 900 * time.Second, Gap: time.Second, Failure: "frame sampler run-time budget exhausted"},
			{Name: "held health still due", Elapsed: 300 * time.Second, Gap: time.Second, Health: true, Failure: "frame sampler lacks its admitted accounting/journal owner"},
			{Name: "held storage still due", Elapsed: 300 * time.Second, Gap: time.Second, Storage: true, Failure: "frame sampler lacks its admitted accounting/journal owner"},
		} {
			now := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
			policy := ProbeFramePolicy{MaxRunSeconds: 900}
			candidate := profile
			candidate.Frames = &policy
			state := ProbeFrameRun{Policy: policy, Ready: true, OrdinaryCaptureInhibited: true, Started: now.Add(-row.Elapsed), EpochStarted: now.Add(-row.Gap), NextAttempt: now.Add(-time.Second), NextHealth: now.Add(time.Second), NextStorage: now.Add(2 * time.Second)}
			if row.Health {
				state.NextHealth = now
			}
			if row.Storage {
				state.NextStorage = now
			}
			journal := ProbeEventJournal{}
			err := sampleProbeFrame(candidate, &journal, &state, now)
			if row.Failure == "" && err != nil || row.Failure != "" && (err == nil || err.Error() != row.Failure) {
				t.Fatal(row.Name, err)
			}
			if !state.NextAttempt.Equal(now.Add(-time.Second)) || state.Summary.Attempts != 0 || state.Previous != nil || len(journal.Events) != 0 || row.Failure == "" && !state.NextWake.Equal(state.NextHealth) {
				t.Fatal(row.Name, "held tick lost pending capture, spun on its wake, or acquired", state)
			}
		}
		// Each refused variant runs unsampled with its child argument and must
		// refuse the scenario step with reason, before the native write that the
		// named side file would record.
		refusals := map[string]struct{ arg, reason, write string }{
			"handoff-wrong-peer":    {"handoff-wrong-peer", "held board handoff owner changed", "human-handoff-write.bin"},
			"handoff-wrong-current": {"handoff-wrong-current", "held board handoff owner changed", "human-handoff-write.bin"},
			"handoff-wrong-area":    {"handoff-wrong-area", "held board handoff owner changed", "human-handoff-write.bin"},
			"unsupported-move":      {"acquisition-unsupported", "human board wait deadline expired for player 0", "human-handoff-write.bin"},
			"receipt-bound":         {"acquisition-receipt-bound", "board acquisition receipt reserve exhausted", "scenario-write.bin"},
			"unexplained-byte":      {"acquisition-unexplained", "source widget/player owner changed before takeover", "scenario-write.bin"},
		}
		for _, variant := range []string{"retry", "handoff-wrong-peer", "handoff-wrong-current", "handoff-wrong-area", "unsupported-move", "receipt-bound", "receipt-newgame", "unexplained-byte"} {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			factsPath := filepath.Join(sources, "acquisition-facts-"+variant+".json")
			candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-first-save", "acquisition-retry", "frame-no-trace", "acquisition-facts="+factsPath)
			candidate.ReadyTimeoutMS = 10000
			candidate.Inputs = maps.Clone(profile.Inputs)
			candidate.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
			candidate.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 60000, WaitTimeoutMS: 180000, MaxUIReads: 4096}
			candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: 300, MaxRetainedFrames: 64, MaxManagedFiles: 2 * probeLifecycleReceiptCap, MaxManagedBytes: 1 << 30, MaxJournalBytes: 8 << 20}
			refusal, refused := refusals[variant]
			if refused {
				candidate.Frames = nil
				candidate.ProgramArgs = append(candidate.ProgramArgs, refusal.arg)
				candidate.Scenario.WaitTimeoutMS = 5000
			}
			if variant == "receipt-newgame" {
				// A live S0 fresh new game arrives with its receipts; the held
				// acquisition must still complete.
				fillProbeTestReceipts(t, candidate.Root, probeTestNewGameReceipts)
			}
			candidate.Requests = nil
			for ordinal, operation := range []string{"initial", "scenario", "stop"} {
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
			}
			input, _ := json.Marshal(candidate)
			result, err := runProbeLifecycle(input, time.Now())
			if refused {
				_, writeErr := os.Lstat(probeFixtureSidePath(candidate.Root, refusal.write))
				if err != nil || result.Status != "INCOMPLETE" || len(result.Steps) != 3 || result.Steps[2].Status != "COMPLETED" {
					t.Fatal(variant, "must end INCOMPLETE with the owned stop completed", result, err)
				}
				if variant == "unsupported-move" {
					if result.Steps[1].Status != "UNKNOWN" || !strings.HasPrefix(result.Steps[1].Reason, refusal.reason) {
						t.Fatal(variant, "must fail closed with expected reason", result.Steps[1].Status, result.Steps[1].Reason)
					}
				} else if result.Steps[1].Reason != refusal.reason || !os.IsNotExist(writeErr) {
					t.Fatal(variant, "must refuse before its native write", result.Steps[1].Reason, writeErr)
				}
				switch variant {
				case "unsupported-move":
					if len(result.Steps[1].Skips) != 0 {
						t.Fatal("stable unsupported Move must refuse without retry", result.Steps[1].Skips)
					}
				case "receipt-bound":
					entries, readErr := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
					if readErr != nil || len(entries) > probeLifecycleReceiptCap || !slices.Equal(result.Steps[1].Effects, []string{"wait-board", "status-running", "toggle-pause", "status-paused", "handoff-human", "toggle-pause", "status-running", "wait-board", "status-running"}) {
						t.Fatal("receipt exhaustion must refuse before pausing and retain owned stop", result, len(entries), readErr)
					}
				}
				t.Logf("%s refused (%s); owned stop completed", variant, refusal.reason)
				continue
			}
			if err != nil || result.Status != "COMPLETED" || len(result.Steps) != 3 || result.Steps[1].Capture == nil || result.Steps[1].Capture.Status != "CAPTURED" || result.Steps[2].Status != "COMPLETED" {
				failure, marshalErr := json.Marshal(result)
				t.Logf("complete acquisition failure JSON (marshal error=%v): %s", marshalErr, failure)
				facts, factsErr := readInput(factsPath, 64<<10)
				t.Logf("controlled acquisition facts (read error=%v): %s", factsErr, facts)
				var tail []byte
				log, logErr := os.Open(filepath.Join(candidate.Root, "child-epoch-0.log"))
				if logErr == nil {
					var info os.FileInfo
					info, logErr = log.Stat()
					if logErr == nil {
						_, logErr = log.Seek(max(int64(0), info.Size()-8192), io.SeekStart)
					}
					if logErr == nil {
						tail, logErr = io.ReadAll(io.LimitReader(log, 8192))
					}
					_ = log.Close()
				}
				t.Logf("controlled child stderr tail (at most8192 bytes, read error=%v): %s", logErr, tail)
				t.Fatalf("bounded held acquisition: %+v %v", result, err)
			}
			handoffWrites, handoffErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "human-handoff-write-count.txt"))
			if handoffErr != nil || string(handoffWrites) != "1" {
				t.Fatal("forced acquisition retry repeated the human handoff Write8", string(handoffWrites), handoffErr)
			}
			if result.Steps[1].Capture.Checkpoint != 1 || result.Steps[1].Checkpoint == nil || len(result.Steps[1].Checkpoint.Checkpoints) != 1 || result.Steps[1].Checkpoint.Checkpoints[0].Checkpoint != 1 {
				t.Fatal("rejected candidates consumed a checkpoint ordinal", result.Steps[1].Checkpoint)
			}
			factsRaw, err := os.ReadFile(factsPath)
			var facts []int
			if err != nil || json.Unmarshal(factsRaw, &facts) != nil || len(facts) != 11 || facts[0] < 260 || facts[1] != 5 || facts[2] != 0 || facts[3] != 0 || facts[4] == 0 || facts[5] == 0 || facts[6] != 0 || facts[7] == 0 || facts[7] != facts[8] || facts[9] < 4000 || facts[10] <= 0 || facts[10] > 700 {
				t.Fatal("real compact polling/held misses/resume facts", string(factsRaw), err)
			}
			entries, err := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
			// MaxManagedFiles is above the cap, so this is the receipt cap at work.
			if err != nil || len(entries) >= probeLifecycleReceiptCap {
				t.Fatal("receipt reserve exceeded", len(entries), err)
			}
			// The last check must have held back every file this completion wrote after it.
			written := probeTestReceiptsAfterReserveCheck(t, candidate.Root, candidate.Requests, 1)
			if reserve := probeTestAcquisitionReserve(t); written > reserve {
				t.Fatal(variant, "wrote more receipts after the last reserve check than it reserved", written, reserve)
			}
			t.Logf("%s wrote %d receipts after the last reserve check", variant, written)
			handoffBounds := map[int]map[string]map[string]int64{}
			for _, entry := range entries {
				if !strings.HasSuffix(entry.Name(), ".complete.json") {
					continue
				}
				operationReport := false
				for _, request := range candidate.Requests {
					operationReport = operationReport || entry.Name() == request.Nonce+".complete.json"
				}
				if operationReport {
					continue
				}
				data, _ := os.ReadFile(filepath.Join(candidate.Root, "receipts", entry.Name()))
				var receipt ProbeLifecycleEffect
				var details, handoff map[string]json.RawMessage
				if json.Unmarshal(data, &receipt) != nil || receipt.Phase != "complete" || receipt.Action == "" || json.Unmarshal(receipt.Details, &details) != nil || len(details) == 0 {
					t.Fatal("unreadable effect details", entry.Name())
				}
				if len(details["acquisition_handoff"]) == 0 {
					continue
				}
				if slices.Contains([]string{"2-scenario-00-wait-board.complete.json", "2-scenario-01-status-running.complete.json", "2-scenario-02-toggle-pause.complete.json", "2-scenario-03-status-paused.complete.json", "2-scenario-05-toggle-pause.complete.json", "2-scenario-06-status-running.complete.json"}, entry.Name()) {
					continue
				}
				if json.Unmarshal(details["acquisition_handoff"], &handoff) != nil {
					t.Fatal("unreadable handoff", entry.Name())
				}
				var attempt, observedEpoch int
				var phase, scope, clock string
				_ = json.Unmarshal(handoff["candidate_attempt"], &attempt)
				_ = json.Unmarshal(handoff["epoch"], &observedEpoch)
				_ = json.Unmarshal(handoff["phase"], &phase)
				_ = json.Unmarshal(handoff["scope"], &scope)
				_ = json.Unmarshal(handoff["clock"], &clock)
				if attempt < 1 || attempt > 5 || observedEpoch != result.Steps[1].Epoch || receipt.Nonce != "2-scenario" || !strings.Contains(clock, "monotonic") {
					t.Fatal("handoff lost attempt/epoch/clock", entry.Name(), attempt, observedEpoch, clock)
				}
				if handoffBounds[attempt] == nil {
					handoffBounds[attempt] = map[string]map[string]int64{}
				}
				if handoffBounds[attempt][phase] != nil {
					t.Fatal("handoff leaked into another receipt", entry.Name(), attempt, phase)
				}
				names := []string{"read_start_ns", "read_end_ns"}
				if phase == "pause-client" {
					if !strings.Contains(entry.Name(), "-09-toggle-pause") || !strings.Contains(scope, "no XTEST dispatch timestamp") || !strings.Contains(scope, "gap is unobserved") {
						t.Fatal("client interval claims dispatch or wrong scope", entry.Name(), scope)
					}
					names = []string{"submit_start_ns", "submit_end_ns", "ack_start_ns", "ack_end_ns"}
				} else {
					if phase != "status-running" && phase != "status-paused" || phase == "status-running" && !strings.Contains(entry.Name(), "-08-status-running") || phase == "status-paused" && !strings.Contains(entry.Name(), "-10-status-paused") || !strings.Contains(scope, "not whole UI") {
						t.Fatal("header read leaked outside acquisition", entry.Name(), phase, scope)
					}
					var memory ProbeMemoryReport
					if json.Unmarshal(details["memory"], &memory) != nil || !memory.ProcessGuarded || memory.Epoch != observedEpoch || len(memory.Observations) != 3 {
						t.Fatal("handoff lacks scoped guarded reads", entry.Name())
					}
					for index, observation := range memory.Observations {
						id := []string{"current", "board_handle", "board_cursor"}[index]
						opcode := []byte{1, 2, 2}[index]
						address := []uint32{0x56b190, 0x56a800, 0x56a808}[index]
						request, requestErr := hex.DecodeString(observation.RequestHex)
						reply, replyErr := hex.DecodeString(observation.ReplyHex)
						value := uint64(0)
						if index == 0 {
							value = 3
						}
						if index == 1 && !(attempt == 1 || phase == "status-paused" && attempt == 2) {
							value = 1
						}
						if index == 2 && phase == "status-paused" && attempt == 1 {
							value = 3
						}
						if requestErr != nil || replyErr != nil || len(request) != 9 || request[4] != opcode || binary.LittleEndian.Uint32(request[5:]) != address || observation.ID != id || observation.Value != value || len(reply) != 5+1<<opcode {
							t.Fatal("handoff readset/order/value differs", entry.Name(), observation)
						}
					}
				}
				bounds := map[string]int64{}
				for _, name := range names {
					var value int64
					if json.Unmarshal(handoff[name], &value) != nil || value < 0 {
						t.Fatal("missing monotonic interval", entry.Name(), name)
					}
					bounds[name] = value
				}
				handoffBounds[attempt][phase] = bounds
			}
			if len(handoffBounds) != 5 {
				t.Fatal("missing candidate handoffs", handoffBounds)
			}
			for attempt, phases := range handoffBounds {
				running, client, paused := phases["status-running"], phases["pause-client"], phases["status-paused"]
				if len(phases) != 3 || running["read_start_ns"] > running["read_end_ns"] || running["read_end_ns"] > client["submit_start_ns"] || client["submit_start_ns"] > client["submit_end_ns"] || client["submit_end_ns"] != client["ack_start_ns"] || client["ack_start_ns"] > client["ack_end_ns"] || client["ack_end_ns"] > paused["read_start_ns"] || paused["read_start_ns"] > paused["read_end_ns"] {
					t.Fatal("handoff interval order differs", attempt, phases)
				}
				t.Logf("candidate%d observed running-to-submit gap%dns; client ACK is not XTEST dispatch", attempt, client["submit_start_ns"]-running["read_end_ns"])
			}
			waitReceipts, heldReceipts, resumeReceipts := 0, 0, 0
			driftWithUnsupportedMove := false
			taskMissWithUnsupportedMove := false
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "2-scenario-07-wait-board") {
					waitReceipts++
					if strings.HasSuffix(entry.Name(), ".complete.json") {
						data, _ := os.ReadFile(filepath.Join(candidate.Root, "receipts", entry.Name()))
						var effect ProbeLifecycleEffect
						var step ProbeLifecycleStep
						if json.Unmarshal(data, &effect) != nil || json.Unmarshal(effect.Details, &step) != nil || !probeTestBoardTurnUI(step.UI) || !step.UI.BoardAIReady {
							t.Fatal("compact candidacy mislabeled as full held UI", entry.Name())
						}
						for _, key := range []string{"mode", "story", "week", "day", "current", "area", "board_handle", "board_options", "board_cursor"} {
							if _, present := step.UI.Headers[key]; !present {
								t.Fatal("candidate missing canonical header", key)
							}
						}
					}
				}
				if strings.HasPrefix(entry.Name(), "2-scenario-11-acquire-board") {
					heldReceipts++
					if strings.HasSuffix(entry.Name(), ".complete.json") {
						data, _ := os.ReadFile(filepath.Join(candidate.Root, "receipts", entry.Name()))
						var effect ProbeLifecycleEffect
						var held ProbeLifecycleStep
						if json.Unmarshal(data, &effect) != nil || json.Unmarshal(effect.Details, &held) != nil || held.UI == nil {
							t.Fatal("held candidate receipt lost full UI", entry.Name())
						}
						for _, widget := range held.UI.Widgets {
							driftWithUnsupportedMove = driftWithUnsupportedMove || held.UI.Headers["board_cursor"] == 3 && widget.Source == 0x534bc0 && widget.Unsupported
							if !held.UI.BoardAIReady && widget.Source == 0x534bc0 && widget.Unsupported {
								compactPath := strings.Replace(entry.Name(), "11-acquire-board", "07-wait-board", 1)
								compactRaw, err := os.ReadFile(filepath.Join(candidate.Root, "receipts", compactPath))
								var compactEffect ProbeLifecycleEffect
								var compact ProbeLifecycleStep
								if err != nil || json.Unmarshal(compactRaw, &compactEffect) != nil || json.Unmarshal(compactEffect.Details, &compact) != nil || compact.UI == nil {
									t.Fatal("task-miss compact/held evidence", err)
								}
								for _, key := range []string{"story", "week", "day", "current", "area", "board_handle", "board_options", "board_cursor"} {
									if compact.UI.Headers[key] != held.UI.Headers[key] {
										t.Fatal("task miss was hidden by changed header", key)
									}
								}
								if held.UI.Headers["mode"] != 0x260 {
									t.Fatal("preempt task miss fixture expected mode drift to 0x260", held.UI.Headers["mode"])
								}
								taskMissWithUnsupportedMove = true
							}
						}
					}
				}
				if strings.HasPrefix(entry.Name(), "2-scenario-14-status-running") {
					resumeReceipts++
				}
			}
			if !driftWithUnsupportedMove || !taskMissWithUnsupportedMove || waitReceipts != 10 || heldReceipts != 10 || resumeReceipts != 10 || result.Frames == nil || result.Frames.SampleSuccesses < 2 || len(result.Steps[1].Skips) != 2 {
				t.Fatal("polls must share one receipt pair per candidate and service sampler", waitReceipts, heldReceipts, resumeReceipts, result.Frames, result.Steps[1].Skips)
			}
			admission, err := os.ReadFile(filepath.Join(candidate.Root, "go-records-2-scenario.json"))
			if err != nil || result.Steps[1].UI == nil || result.Steps[1].UI.Projection != "" || len(result.Steps[1].UI.PlayerRecords) != 4 || result.Steps[1].UI.AdmissionSHA256 != fmt.Sprintf("%x", sha256.Sum256(admission)) {
				t.Fatal("one nonce admission did not carry into full transaction", err)
			}
			t.Logf("%d compact polls, five held candidates including pre-submission/across-pause loss and stable task miss/unsupported Move, delayed checked resumes, %d receipt files, %d ordinary samples; paused ordinary F8=%d resumed=%d paused health=%d", facts[0], len(entries), result.Frames.SampleSuccesses, facts[3], facts[4], facts[5])
			t.Logf("ordinary attempt%d returned before compact anchor; candidate armed at%dms with%dms bounded read delay; candidate-to-pause ordinary F8=%d", facts[7], facts[9], facts[10], facts[6])
		}
	})
	t.Run("save-dialog", func(t *testing.T) {
		for _, tapMS := range []int{9, 1001} {
			candidate := profile
			candidate.CheckingTapMS = tapMS
			input, _ := json.Marshal(candidate)
			if _, err := runProbeLifecycle(input, time.Now()); err == nil || err.Error() != "Checking tap duration is outside 10..1000ms" {
				t.Fatal("invalid Checking tap duration admitted", tapMS, err)
			}
		}
		for index, row := range []struct {
			Name, Variant, Reason, Source string
			Attempts                      int
			TapMS                         int
			Header, Selection             uint64
			Load                          bool
		}{
			{Name: "header-yes-widget-no", Source: "visible_widget", Attempts: 1, Selection: 1},
			{Name: "header-no-widget-yes", Source: "visible_widget", Attempts: 1, Header: 1},
			{Name: "missing-widget", Source: "header", Attempts: 1},
			{Name: "invalid-widget", Source: "header", Attempts: 1},
			{Name: "hidden-widget", Source: "header", Attempts: 1},
			{Name: "delayed-selection", Attempts: 3, Load: true},
			{Name: "shifted-cursor", Attempts: 1, Reason: "source file selection returned without Save completion"},
			{Name: "retry-bound", Attempts: 6, Reason: "source file selection returned without Save completion"},
			{Name: "dialog-return", Attempts: 1, Reason: "source file selection returned without Save completion"},
			{Name: "unknown-ack-default", Variant: "unknown-ack", Reason: "source input acknowledgement unknown"},
			{Name: "unknown-ack-override", Variant: "unknown-ack", Reason: "source input acknowledgement unknown", TapMS: 500},
		} {
			t.Run(row.Name, func(t *testing.T) {
				candidate := profile
				candidate.Root = filepath.Join(root, fmt.Sprintf("dialog-%d", index))
				if err := os.Mkdir(candidate.Root, 0700); err != nil {
					t.Fatal(err)
				}
				variant := row.Name
				if row.Variant != "" {
					variant = row.Variant
				}
				candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-first-save", "save-dialog-"+variant)
				candidate.CheckingTapMS = row.TapMS
				candidate.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 60000, WaitTimeoutMS: 60000, MaxUIReads: 4096}
				operations := []string{"initial", "scenario", "stop"}
				countFile := "file-selection-attempts.txt"
				if row.Load {
					candidate.ReadyTimeoutMS = 10000
					candidate.ProgramArgs = append(candidate.ProgramArgs, "scenario-paired")
					candidate.Inputs = maps.Clone(profile.Inputs)
					candidate.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
					operations = []string{"initial", "scenario", "warm-load", "load", "stop"}
					countFile = "file-load-attempts.txt"
				}
				candidate.Requests = nil
				for ordinal, operation := range operations {
					candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
				}
				input, _ := json.Marshal(candidate)
				result, err := runProbeLifecycle(input, time.Now())
				status := "COMPLETED"
				if row.Reason != "" {
					status = "INCOMPLETE"
				}
				if err != nil || result.Status != status || len(result.Steps) != len(operations) || result.Steps[1].Reason != row.Reason || result.Steps[len(result.Steps)-1].Status != "COMPLETED" {
					t.Fatalf("save dialog lifecycle: %+v %v", result, err)
				}
				attempts, readErr := os.ReadFile(probeFixtureSidePath(candidate.Root, countFile))
				if row.Attempts == 0 {
					if !os.IsNotExist(readErr) {
						t.Fatal("unknown acknowledgement was retried", string(attempts), readErr)
					}
					command, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "unknown-ack-command.txt"))
					expectedCommand := "tap CIRCLE 0.1"
					if err != nil || string(command) != expectedCommand {
						t.Fatal("uncertain selection did not reach the controlled peer once", string(command), err)
					}
				} else if readErr != nil || string(attempts) != strconv.Itoa(row.Attempts) {
					t.Fatal("selection retry count", string(attempts), readErr)
				}
				if row.Load {
					attempts, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "file-selection-attempts.txt"))
					if err != nil || string(attempts) != "3" {
						t.Fatal("first transaction did not require its two acknowledged retries", string(attempts), err)
					}
				}
				if row.Source != "" {
					entries, err := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
					if err != nil {
						t.Fatal(err)
					}
					observed := false
					for _, entry := range entries {
						if !strings.Contains(entry.Name(), "-card-save") || !strings.HasSuffix(entry.Name(), ".complete.json") {
							continue
						}
						data, _ := os.ReadFile(filepath.Join(candidate.Root, "receipts", entry.Name()))
						var effect ProbeLifecycleEffect
						var step ProbeLifecycleStep
						if json.Unmarshal(data, &effect) != nil || json.Unmarshal(effect.Details, &step) != nil || step.UI == nil {
							t.Fatal("missing actual acquired UI receipt")
						}
						choice := step.UI.YesNo
						if choice != nil && choice.Source == row.Source && choice.Selection != nil && *choice.Selection == row.Selection && step.UI.Headers["yesno"] == row.Header {
							observed = true
						}
					}
					if !observed {
						t.Fatal("same-read effective choice or unchanged raw header missing")
					}
				}
			})
		}
	})
	// Storage has no scenario/UI transaction. Keep it selectable without replaying
	// the long baseline or three-story cohort; child and input setup stay shared.
	t.Run("storage", func(t *testing.T) {
		literal, err := os.ReadFile("testdata/probe-storage.json")
		if err != nil {
			t.Fatal(err)
		}
		var oracle struct {
			Registry       json.RawMessage `json:"registry"`
			ID             string          `json:"id"`
			GlyphmapSHA    string          `json:"glyphmap_sha256"`
			Requests       []string        `json:"requests"`
			StreamRequests []string        `json:"stream_requests"`
			StreamTokens   []TextToken     `json:"stream_tokens"`
			GridRequests   []string        `json:"grid_requests"`
			GridTokens     []TextToken     `json:"grid_tokens"`
			Cases          []struct {
				ID           string      `json:"id"`
				Kind         string      `json:"kind"`
				Name         string      `json:"name"`
				Child        string      `json:"child_argument"`
				Actual       string      `json:"actual_hex"`
				Replies      []string    `json:"replies"`
				Decoded      string      `json:"decoded"`
				RowStatus    string      `json:"row_status"`
				ReportStatus string      `json:"report_status"`
				Reason       string      `json:"reason"`
				Refusal      string      `json:"refusal"`
				Tokens       []TextToken `json:"tokens"`
			} `json:"cases"`
		}
		if json.Unmarshal(literal, &oracle) != nil || len(oracle.Cases) != 13 {
			t.Fatal("pre-output storage oracle")
		}
		glyphs, err := os.ReadFile("testdata/probe-storage-glyphmap.json")
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(glyphs)) != oracle.GlyphmapSHA {
			t.Fatal("fixed source glyphmap", err)
		}
		recipe, err := os.ReadFile("recipes/fixed-fields.json")
		if err != nil {
			t.Fatal(err)
		}
		storage := ProbeStorageSpec{ID: oracle.ID}
		for role, data := range map[string][]byte{"glyphmap": glyphs, "registry": oracle.Registry, "recipe": recipe} {
			path := filepath.Join(sources, "storage-"+role+".json")
			if err := os.WriteFile(path, data, 0400); err != nil {
				t.Fatal(err)
			}
			input := RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
			switch role {
			case "glyphmap":
				storage.Glyphmap = input
			case "registry":
				storage.Registry = input
			case "recipe":
				storage.Recipe = &input
			}
		}
		// This serial test projects only the immutable source ISO guard onto a
		// genuinely hashed tiny fixture, without a product override or private ISO dependency.
		originalFacts := bytes.Clone(probeObservationData)
		originalFactsSHA := sha256.Sum256(originalFacts)
		const currentISO = "88a1faeb885027f249c8bbb841e748666663035576e8deea71e0113607cb6abd"
		if bytes.Count(originalFacts, []byte(currentISO)) != 5 {
			t.Fatal("real source ISO authority differs")
		}
		unsupported := profile
		unsupported.Root = privateProbeTestRoot(t)
		unsupported.Storage = &storage
		unsupportedRaw, _ := json.Marshal(unsupported)
		if _, err := runProbeLifecycle(unsupportedRaw, time.Now()); err == nil || err.Error() != "storage address is unqualified for this ISO input" {
			t.Fatal("real source guard must refuse unsupported ISO before acquisition", err)
		}
		if _, err := os.Lstat(filepath.Join(unsupported.Root, "profile")); !os.IsNotExist(err) {
			t.Fatal("unsupported source must not create an owned profile")
		}
		unsupportedStorage := storage
		unsupportedStorage.ID, unsupportedStorage.Recipe = "0x4755f0", nil
		unsupported.Storage = &unsupportedStorage
		unsupportedRaw, _ = json.Marshal(unsupported)
		if _, err := runProbeLifecycle(unsupportedRaw, time.Now()); err == nil || err.Error() != "storage address is unqualified for this ISO input" {
			t.Fatal("real narrative source guard must refuse unsupported ISO", err)
		}
		unsupportedStorage.ID = "0x47ea90"
		unsupportedRaw, _ = json.Marshal(unsupported)
		if _, err := runProbeLifecycle(unsupportedRaw, time.Now()); err == nil || err.Error() != "storage address is unqualified for this ISO input" {
			t.Fatal("real grid source guard must refuse unsupported ISO", err)
		}
		// Cleanup owns restoration even on Fatal; no other test uses this global concurrently.
		t.Cleanup(func() {
			probeObservationData = originalFacts
			if sha256.Sum256(probeObservationData) != originalFactsSHA || bytes.Count(probeObservationData, []byte(currentISO)) != 5 {
				t.Error("storage source authority was not restored")
			}
		})
		probeObservationData = bytes.ReplaceAll(originalFacts, []byte(currentISO), []byte(profile.Inputs["iso"].SHA256))
		// The registry refusals at spec load, pinned before the expected-text
		// setup moved into probeStorageExpectation.
		for index, refusal := range []struct{ id, registry, want string }{
			{"0x4755f0", `{"entries":5}`, "storage registry/recipe contract differs"},
			{"0x4755f0", `{"entries":[{"id":"0x4755f0","en":"a"},{"id":"0x4755f0","en":"b"}]}`, "storage requires one canonical registry wording row"},
			{"0x47ea90", `{"entries":[{"id":"0x47ea90","en":"A|B"}]}`, "registry cell count differs from source grid"},
			{"0x47ea90", `{"entries":[{"id":"0x47ea90","en":"Hiragana|Kata|ABC||Next|Back|Del||OK"}]}`, "registry label exceeds source cell capacity"},
		} {
			path := filepath.Join(sources, fmt.Sprintf("refused-registry-%d.json", index))
			if err := os.WriteFile(path, []byte(refusal.registry), 0400); err != nil {
				t.Fatal(err)
			}
			refused := storage
			refused.ID, refused.Recipe = refusal.id, nil
			refused.Registry = RegistryInput{Path: path, Size: int64(len(refusal.registry)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(refusal.registry)))}
			selected := profile
			selected.Root = privateProbeTestRoot(t)
			selected.Storage = &refused
			raw, _ := json.Marshal(selected)
			if _, err := runProbeLifecycle(raw, time.Now()); err == nil || err.Error() != refusal.want {
				t.Fatalf("registry refusal %d: got %v, want %q", index, err, refusal.want)
			}
		}
		for _, expected := range oracle.Cases {
			selectedStorage := storage
			requestHex := oracle.Requests
			if expected.Kind == "narrative" || expected.Kind == "positional" {
				selectedStorage.ID, selectedStorage.Recipe = expected.ID, nil
				requestHex = oracle.StreamRequests
				if expected.Kind == "positional" {
					requestHex = oracle.GridRequests
				}
			}
			selected := profile
			selected.Root = privateProbeTestRoot(t)
			selected.Storage = &selectedStorage
			selected.ProgramArgs = append(slices.Clone(profile.ProgramArgs), expected.Child)
			selected.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "observe-storage", Phase: "requested", Nonce: "2-observe-storage"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "3-stop"}}
			input, _ := json.Marshal(selected)
			outcome, err := runProbeLifecycle(input, time.Now())
			wantedStatus, wantedStep := "COMPLETED", "COMPLETED"
			if expected.Refusal != "" {
				wantedStatus, wantedStep = "INCOMPLETE", "UNKNOWN"
			}
			if err != nil || outcome.Status != wantedStatus || len(outcome.Steps) != 3 || outcome.Steps[1].Status != wantedStep || outcome.Steps[2].Status != "COMPLETED" {
				t.Fatalf("%s storage transaction: %+v, %v", expected.Name, outcome, err)
			}
			step := outcome.Steps[1]
			if step.Memory == nil || !step.Memory.ProcessGuarded || step.Memory.Provenance != "owned_go" || len(step.Memory.Observations) != len(requestHex) {
				t.Fatalf("%s missing acquired storage facts: %+v", expected.Name, step)
			}
			for index, observed := range step.Memory.Observations {
				if observed.RequestHex != requestHex[index] || observed.ReplyHex != expected.Replies[index] {
					t.Fatalf("%s independent wire oracle: %+v", expected.Name, observed)
				}
			}
			if expected.Refusal != "" {
				retained, err := os.ReadFile(filepath.Join(selected.Root, "storage-2-observe-storage.memory.json"))
				if err != nil || len(retained) == 0 || step.Reason != expected.Refusal || step.Checkpoint != nil || step.Evidence != nil {
					t.Fatalf("%s unsupported stream must retain raw facts without a comparison: %+v, %v", expected.Name, step, err)
				}
				continue
			}
			if step.Checkpoint == nil || step.Evidence == nil || len(step.Memory.Decoded) != 1 || step.Memory.Decoded[0].Text == nil || *step.Memory.Decoded[0].Text != expected.Decoded {
				t.Fatalf("%s missing qualified storage comparison", expected.Name)
			}
			if expected.Kind == "narrative" {
				tokens := slices.Clone(oracle.StreamTokens)
				if expected.Child == "stream-mismatch" {
					tokens[4].Word = 0x39
				}
				if step.Memory.Decoded[0].Kind != "stream" || !reflect.DeepEqual(tokens, step.Memory.Decoded[0].Tokens) || !strings.Contains(step.Memory.Decoded[0].Reason, "A000 is opaque") {
					t.Fatalf("%s lost literal source control/token facts: %+v", expected.Name, step.Memory.Decoded)
				}
			}
			if expected.Kind == "positional" {
				if step.Memory.Decoded[0].Kind != "stream" || !reflect.DeepEqual(expected.Tokens, step.Memory.Decoded[0].Tokens) {
					t.Fatal("grid must preserve acquired cell/SPACE offsets and storedEND")
				}
				if expected.Child == "grid-shift" {
					var before, after []uint16
					for _, token := range oracle.GridTokens {
						if token.Kind == "glyph" {
							before = append(before, token.Word)
						}
					}
					for _, token := range expected.Tokens {
						if token.Kind == "glyph" {
							after = append(after, token.Word)
						}
					}
					if !slices.Equal(before, after) || reflect.DeepEqual(expected.Tokens, oracle.GridTokens) {
						t.Fatal("grid shift witness must retain flattened glyphs but change positions")
					}
				}
			}
			report := step.Checkpoint
			if report.Status != expected.ReportStatus || len(report.Rows) != 1 || report.Rows[0].Status != expected.RowStatus || report.Rows[0].Reason != expected.Reason || len(report.Checkpoints) != 0 || len(report.CoveredAreas) != 0 || report.LiveOwnership {
				t.Fatalf("%s report scope: %+v", expected.Name, report)
			}
			data, err := os.ReadFile(step.Evidence.Path)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != step.Evidence.SHA256 || int64(len(data)) != step.Evidence.Size {
				t.Fatal("storage evidence identity", err)
			}
			var evidence ProbeEvidenceBundle
			_ = json.Unmarshal(data, &evidence)
			var actual struct {
				Actual   string          `json:"actual_hex"`
				Observed json.RawMessage `json:"actual"`
				Expected json.RawMessage `json:"expected"`
			}
			if len(evidence.Checks) != 1 || json.Unmarshal(evidence.Checks[0].Data, &actual) != nil || evidence.Checks[0].EventID != 1 || len(evidence.Events) != 1 {
				t.Fatal("storage check did not preserve actual acquired bytes")
			}
			switch expected.Kind {
			case "narrative":
				var text string
				if json.Unmarshal(actual.Observed, &text) != nil || text != expected.Decoded {
					t.Fatal("narrative actual must come from acquired decode")
				}
			case "positional":
				var observedTokens, expectedTokens []TextToken
				if json.Unmarshal(actual.Observed, &observedTokens) != nil || json.Unmarshal(actual.Expected, &expectedTokens) != nil || !reflect.DeepEqual(observedTokens, expected.Tokens) || !reflect.DeepEqual(expectedTokens, oracle.GridTokens) {
					t.Fatal("grid expected/actual token ownership differs")
				}
			default:
				if actual.Actual != expected.Actual {
					t.Fatal("fixed actual must come from acquired bytes")
				}
			}
			rederived, err := reportProbeEvidence(data)
			if err != nil || !reflect.DeepEqual(rederived, *report) {
				t.Fatal("saved storage report rederivation", err)
			}
			// The cohort check judges this real storage step by its row: a PASS
			// row passes though its report, which has no checkpoints, stays
			// UNKNOWN; a bad row, a FAIL report or an unavailable capture refuses.
			cohort := func(change func(*ProbeEvidenceReport)) ProbeSegmentVerdict {
				judged := outcome
				judged.Steps = slices.Clone(outcome.Steps)
				changed := *report
				changed.Rows = slices.Clone(report.Rows)
				change(&changed)
				judged.Steps[1].Checkpoint = &changed
				// The fixture child marks its card at stop; a real cohort stop leaves it.
				judged.Steps[2].CardAfter = selected.Inputs["card"].SHA256
				verdict := ProbeSegmentVerdict{Status: "PASS"}
				checkProbeCohort(ProbeSegmentRun{Profile: &selected}, judged, &verdict)
				return verdict
			}
			const refused = "the storage read did not pass its single row"
			verdict := cohort(func(*ProbeEvidenceReport) {})
			passed := verdict.Status == "PASS" && len(verdict.Reasons) == 0
			if expected.RowStatus == "PASS" && !passed || expected.RowStatus != "PASS" && !slices.Contains(verdict.Reasons, refused) {
				t.Fatalf("%s cohort verdict on a %s row in a %s report: %+v", expected.Name, expected.RowStatus, report.Status, verdict)
			}
			if expected.RowStatus != "PASS" {
				continue
			}
			for _, bad := range []struct {
				name, reason string
				change       func(*ProbeEvidenceReport)
			}{
				{"an UNKNOWN row", refused, func(changed *ProbeEvidenceReport) { changed.Rows[0].Status = "UNKNOWN" }},
				{"a missing row", refused, func(changed *ProbeEvidenceReport) { changed.Rows = nil }},
				{"an extra row", refused, func(changed *ProbeEvidenceReport) { changed.Rows = slices.Concat(changed.Rows, changed.Rows) }},
				{"a FAIL report", "the storage report failed", func(changed *ProbeEvidenceReport) { changed.Status = "FAIL" }},
				{"a refused capture", "the storage report has an unavailable capture or frame comparison", func(changed *ProbeEvidenceReport) {
					changed.Captures = []ProbeCaptureLink{{CaptureID: "c1", Status: "REFUSED", Reason: "capture lock timeout"}}
				}},
				{"an unavailable frame comparison", "the storage report has an unavailable capture or frame comparison", func(changed *ProbeEvidenceReport) {
					changed.FrameComparisons = []ProbeFrameComparisonResult{{CaptureID: "c1", Status: "UNKNOWN"}}
				}},
			} {
				if verdict := cohort(bad.change); verdict.Status != "FAIL" || !slices.Contains(verdict.Reasons, bad.reason) {
					t.Fatalf("%s cohort verdict with %s: %+v", expected.Name, bad.name, verdict)
				}
			}
		}
		capacityRaw, err := os.ReadFile("testdata/probe-capacity.json")
		if err != nil {
			t.Fatal(err)
		}
		var capacityOracle struct {
			Code []struct {
				Site string `json:"site"`
				Word uint32 `json:"word"`
			} `json:"code"`
			Seek []struct {
				Site string `json:"site"`
				Word uint32 `json:"word"`
			} `json:"seek"`
			Synthetic struct {
				Size    int    `json:"source_size"`
				SHA     string `json:"source_sha256"`
				ZeroEnd string `json:"zero_end"`
				Offset  int    `json:"blob_offset"`
				Bytes   int    `json:"blob_bytes"`
				SHA256  string `json:"blob_sha256"`
				Used    int    `json:"blob_used"`
				Cursor  int    `json:"blob_cursor"`
			} `json:"synthetic"`
			Cases []struct {
				Name       string  `json:"name"`
				Child      string  `json:"child"`
				Row        string  `json:"row_status"`
				Report     string  `json:"report_status"`
				Configured *uint64 `json:"configured"`
				Reason     string  `json:"reason"`
			} `json:"cases"`
		}
		if json.Unmarshal(capacityRaw, &capacityOracle) != nil || len(capacityOracle.Code) != 13 || len(capacityOracle.Seek) != 2 || len(capacityOracle.Cases) != 3 {
			t.Fatal("capacity pre-output oracle")
		}
		iso := make([]byte, capacityOracle.Synthetic.Size)
		for _, record := range []struct {
			Offset    int
			LBA, Size uint32
		}{{0x82a62, 319, 5087232}, {0x8289c, 2803, 550912}} {
			iso[record.Offset] = 34
			binary.LittleEndian.PutUint32(iso[record.Offset+2:], record.LBA)
			binary.BigEndian.PutUint32(iso[record.Offset+6:], record.LBA)
			binary.LittleEndian.PutUint32(iso[record.Offset+10:], record.Size)
			binary.BigEndian.PutUint32(iso[record.Offset+14:], record.Size)
		}
		// The two loader-seek words are file facts only; the RAM comparison keeps the 13 capacity sites.
		for _, word := range append(slices.Clone(capacityOracle.Code), capacityOracle.Seek...) {
			address, err := number(word.Site)
			if err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint32(iso[int(address)-0xfff80+0x9f800:], word.Word)
		}
		iso[capacityOracle.Synthetic.Offset+capacityOracle.Synthetic.Used-1] = 1
		if fmt.Sprintf("%x", sha256.Sum256(iso)) != capacityOracle.Synthetic.SHA {
			t.Fatal("regular synthetic ISO differs from independent byte oracle")
		}
		isoPath := filepath.Join(sources, "capacity.iso")
		if err := os.WriteFile(isoPath, iso, 0400); err != nil {
			t.Fatal(err)
		}
		registryRaw := []byte(`{"entries":[{"id":"0x47e980","en":"Switch to carrying|this instead?","landing_vma":"0x04000030","ref_type":"code_immediate"}]}`)
		registryPath := filepath.Join(sources, "capacity-registry.json")
		if err := os.WriteFile(registryPath, registryRaw, 0400); err != nil {
			t.Fatal(err)
		}
		var projected ProbeObservationTable
		if json.Unmarshal(probeObservationData, &projected) != nil {
			t.Fatal("capacity test projection")
		}
		definition := projected.Rows["0x47e980"]
		if definition.Capacity == nil || definition.Capacity.Stream.ZeroEnd != "0x204d9800" || definition.Capacity.ArtifactSHA256 != "d0134f6af83b7d2e9476783dc2e4c348e47fe69f31583d5dfd07169985f3cd80" {
			t.Fatal("real capacity authority differs")
		}
		definition.SourceISOSHA256 = capacityOracle.Synthetic.SHA
		definition.Capacity.Stream.ZeroEnd = capacityOracle.Synthetic.ZeroEnd
		definition.Capacity.ArtifactSHA256 = capacityOracle.Synthetic.SHA256
		definition.Capacity.ArtifactUsed = int64(capacityOracle.Synthetic.Used)
		definition.Capacity.ArtifactCursor = int64(capacityOracle.Synthetic.Cursor)
		projected.Rows["0x47e980"] = definition
		probeObservationData, _ = json.Marshal(projected)
		for _, expected := range capacityOracle.Cases {
			selected := profile
			selected.Root = privateProbeTestRoot(t)
			selected.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				selected.Inputs[role] = input
			}
			selected.Inputs["iso"] = RegistryInput{Path: isoPath, Size: int64(len(iso)), SHA256: capacityOracle.Synthetic.SHA}
			selected.Storage = &ProbeStorageSpec{ID: "0x47e980", Registry: RegistryInput{Path: registryPath, Size: int64(len(registryRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(registryRaw))}}
			selected.ProgramArgs = append(slices.Clone(profile.ProgramArgs), expected.Child)
			selected.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "observe-storage", Phase: "requested", Nonce: "2-observe-storage"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "3-stop"}}
			input, _ := json.Marshal(selected)
			outcome, err := runProbeLifecycle(input, time.Now())
			if err != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != 3 || outcome.Steps[1].Checkpoint == nil {
				t.Fatalf("%s capacity acquisition: %+v %v", expected.Name, outcome, err)
			}
			step := outcome.Steps[1]
			if step.Memory == nil || len(step.Memory.Observations) != 13 || len(step.Memory.Decoded) != 13 {
				t.Fatal("missing actual scalar code observations")
			}
			for index, actual := range step.Memory.Observations {
				word := capacityOracle.Code[index]
				want := word.Word
				if expected.Child == "capacity-window" && word.Site == "0x4db4a0" {
					want = 0x3c090001
				}
				if expected.Child == "capacity-loader" && word.Site == "0x399b94" {
					want = 0x240e0141
				}
				request, _ := hex.DecodeString(actual.RequestHex)
				address, _ := number(word.Site)
				if len(request) != 9 || request[4] != 2 || uint64(binary.LittleEndian.Uint32(request[5:])) != address || actual.Value != uint64(want) {
					t.Fatal("capacity scalar site/value differs", index, actual)
				}
			}
			report := step.Checkpoint
			if report.Status != expected.Report || len(report.Rows) != 1 || report.Rows[0].Status != expected.Row || report.Rows[0].Reason != expected.Reason || !reflect.DeepEqual(report.Rows[0].ConfiguredBytes, expected.Configured) || report.Rows[0].RuntimeAllocation != "UNKNOWN" || report.Rows[0].RuntimeUsed != "UNKNOWN" || len(report.Checkpoints) != 0 || len(report.CoveredAreas) != 0 {
				t.Fatalf("%s capacity report: %+v", expected.Name, report)
			}
			if expected.Configured != nil {
				artifact := report.Rows[0].Artifact
				if artifact == nil || artifact.Bytes != int64(capacityOracle.Synthetic.Bytes) || artifact.SHA256 != capacityOracle.Synthetic.SHA256 || artifact.Used != int64(capacityOracle.Synthetic.Used) || artifact.Cursor != int64(capacityOracle.Synthetic.Cursor) {
					t.Fatal("artifact measurement differs from independent regular file")
				}
			}
			if expected.Child == "capacity-match" {
				raw, err := os.ReadFile(step.Evidence.Path)
				if err != nil {
					t.Fatal(err)
				}
				var bundle ProbeEvidenceBundle
				_ = json.Unmarshal(raw, &bundle)
				var observation ProbeCapacityObservation
				_ = json.Unmarshal(bundle.Checks[0].Data, &observation)
				observation.Artifact.SHA256 = strings.Repeat("0", 64)
				bundle.Checks[0].Data, _ = json.Marshal(observation)
				forged, _ := json.Marshal(bundle)
				refused, err := reportProbeEvidence(forged)
				if err != nil || refused.Rows[0].Status != "FAIL" {
					t.Fatal("artifact identity forgery passed", err)
				}
				one := uint64(1)
				observation.RuntimeUsed = &one
				bundle.Checks[0].Data, _ = json.Marshal(observation)
				forged, _ = json.Marshal(bundle)
				if _, err := reportProbeEvidence(forged); err == nil {
					t.Fatal("artifact became claimed runtime usage")
				}
			}
		}
		// The image uses a real curated native member and an independently approved
		// PNG. Only ISO directory placement/source pins are a serial test projection.
		imageLiteral, err := os.ReadFile("testdata/probe-image.json")
		var imageOracle struct {
			ID, Contract            string
			PNG, RGBA, CLUT, Native string
			Cases                   []struct {
				Name                                string
				Acquire                             bool
				Row, Report, Reason, Refusal, Error string
			}
		}
		var imageFields map[string]json.RawMessage
		if err != nil || json.Unmarshal(imageLiteral, &imageFields) != nil || json.Unmarshal(imageLiteral, &imageOracle) != nil || len(imageOracle.Cases) != 12 {
			t.Fatal("pre-output image oracle", err)
		}
		_ = json.Unmarshal(imageFields["png_sha256"], &imageOracle.PNG)
		_ = json.Unmarshal(imageFields["rgba_sha256"], &imageOracle.RGBA)
		_ = json.Unmarshal(imageFields["clut_sha256"], &imageOracle.CLUT)
		_ = json.Unmarshal(imageFields["native_sha256"], &imageOracle.Native)
		archive, err := zip.OpenReader("assets/cmb-members.zip")
		if err != nil {
			t.Fatal(err)
		}
		var native []byte
		for _, entry := range archive.File {
			if entry.Name == "GRAPHIC/EVENT.CMB/event/guide/mini_g02.txd" {
				reader, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				native, err = io.ReadAll(io.LimitReader(reader, 263573))
				_ = reader.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = archive.Close()
		if len(native) != 263572 || fmt.Sprintf("%x", sha256.Sum256(native)) != imageOracle.Native {
			t.Fatal("curated native member differs from independent reference")
		}
		imageStorage := ProbeStorageSpec{ID: imageOracle.ID}
		for _, role := range []string{"png", "clut"} {
			name, digest := "testdata/probe-image.png", imageOracle.PNG
			if role == "clut" {
				name, digest = "testdata/probe-image-clut.bin", imageOracle.CLUT
			}
			data, err := os.ReadFile(name)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
				t.Fatal("approved image fixture", role, err)
			}
			path := filepath.Join(sources, "approved-image-"+role)
			if err := os.WriteFile(path, data, 0400); err != nil {
				t.Fatal(err)
			}
			input := &RegistryInput{Path: path, Size: int64(len(data)), SHA256: digest}
			if role == "png" {
				imageStorage.PNG = input
			} else {
				imageStorage.CLUT = input
			}
		}
		probeObservationData = bytes.Clone(originalFacts)
		imageUnsupported := profile
		imageUnsupported.Storage = &imageStorage
		imageUnsupported.Root = privateProbeTestRoot(t)
		unsupportedImageRaw, _ := json.Marshal(imageUnsupported)
		if _, err := runProbeLifecycle(unsupportedImageRaw, time.Now()); err == nil || err.Error() != "storage address is unqualified for this ISO input" {
			t.Fatal("real image source guard failed", err)
		}
		// Literal ISO9660/CMB envelope: root17, GRAPHIC18, archive19; member
		// starts at39009, deliberately unaligned. No second parser supplies Actual.
		imageISO := make([]byte, 302581)
		copy(imageISO[16*isoSector:], []byte{1, 'C', 'D', '0', '0', '1', 1})
		binary.LittleEndian.PutUint16(imageISO[16*isoSector+128:], 2048)
		binary.BigEndian.PutUint16(imageISO[16*isoSector+130:], 2048)
		for _, record := range []struct {
			At, LBA, Size int
			Name          string
			Flags         byte
		}{
			{16*isoSector + 156, 17, isoSector, "\x00", 2}, {17 * isoSector, 18, isoSector, "GRAPHIC", 2}, {18 * isoSector, 19, 263669, "EVENT.CMB;1", 0},
		} {
			n := 33 + len(record.Name)
			if n%2 != 0 {
				n++
			}
			rec := imageISO[record.At : record.At+n]
			rec[0], rec[25], rec[32] = byte(n), record.Flags, byte(len(record.Name))
			binary.LittleEndian.PutUint32(rec[2:], uint32(record.LBA))
			binary.BigEndian.PutUint32(rec[6:], uint32(record.LBA))
			binary.LittleEndian.PutUint32(rec[10:], uint32(record.Size))
			binary.BigEndian.PutUint32(rec[14:], uint32(record.Size))
			binary.LittleEndian.PutUint16(rec[28:], 1)
			binary.BigEndian.PutUint16(rec[30:], 1)
			copy(rec[33:], record.Name)
		}
		binary.LittleEndian.PutUint32(imageISO[19*isoSector:], 96)
		binary.LittleEndian.PutUint32(imageISO[19*isoSector+4:], 1)
		copy(imageISO[19*isoSector+8:], "event\\guide\\mini_g02.txd")
		binary.LittleEndian.PutUint32(imageISO[19*isoSector+88:], 1)
		binary.LittleEndian.PutUint32(imageISO[19*isoSector+92:], 263572)
		copy(imageISO[39009:], native)
		var imageBase ProbeEvidenceBundle
		for _, expected := range imageOracle.Cases {
			if expected.Acquire {
				carrier := bytes.Clone(imageISO)
				if expected.Name == "clut-mismatch" {
					carrier[39009+262508] ^= 1
				}
				if expected.Name == "index-refusal" {
					carrier[19*isoSector+8] = 'x'
				}
				path := filepath.Join(sources, "image-"+expected.Name+".iso")
				if err := os.WriteFile(path, carrier, 0400); err != nil {
					t.Fatal(err)
				}
				input := RegistryInput{Path: path, Size: int64(len(carrier)), SHA256: fmt.Sprintf("%x", sha256.Sum256(carrier))}
				var table ProbeObservationTable
				_ = json.Unmarshal(originalFacts, &table)
				asset := table.Rows[imageOracle.ID]
				if asset.SourceISOSHA256 != currentISO || asset.Image.IndexSHA256 != "8772c37a59452a579789b9663f075c8f54917699de5235412edf7ebb92be2eee" || asset.ComparisonSourceSHA256 != imageOracle.Contract || asset.Image.Offset != 3223871619 {
					t.Fatal("real image authority differs")
				}
				asset.SourceISOSHA256 = input.SHA256
				asset.Image.Offset = 39009
				asset.Image.IndexSHA256 = fmt.Sprintf("%x", sha256.Sum256(imageISO[19*isoSector:19*isoSector+96]))
				table.Rows[imageOracle.ID] = asset
				probeObservationData, _ = json.Marshal(table)
				selected := profile
				selected.Root = privateProbeTestRoot(t)
				selected.Storage = &imageStorage
				selected.Inputs = map[string]RegistryInput{}
				for role, input := range profile.Inputs {
					selected.Inputs[role] = input
				}
				selected.Inputs["iso"] = input
				selected.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "observe-storage", Phase: "requested", Nonce: "2-observe-storage"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "3-stop"}}
				inputRaw, _ := json.Marshal(selected)
				outcome, err := runProbeLifecycle(inputRaw, time.Now())
				if err != nil || len(outcome.Steps) != 3 || outcome.Steps[2].Status != "COMPLETED" {
					t.Fatalf("%s image lifecycle: %+v %v", expected.Name, outcome, err)
				}
				step := outcome.Steps[1]
				if expected.Refusal != "" {
					if outcome.Status != "INCOMPLETE" || !strings.Contains(step.Reason, expected.Refusal) || step.Checkpoint != nil {
						t.Fatalf("%s image refusal: %+v", expected.Name, step)
					}
					continue
				}
				if outcome.Status != "COMPLETED" || step.Memory != nil || step.Checkpoint == nil || len(step.Checkpoint.Rows) != 1 || step.Checkpoint.Rows[0].Status != expected.Row || step.Checkpoint.Rows[0].Reason != expected.Reason || step.Checkpoint.Status != expected.Report || len(step.Checkpoint.Checkpoints) != 0 || len(step.Checkpoint.CoveredAreas) != 0 {
					t.Fatalf("%s image report: %+v", expected.Name, step)
				}
				retained, err := os.ReadFile(step.Evidence.Path)
				if err != nil || len(retained) >= 4<<20 || fmt.Sprintf("%x", sha256.Sum256(retained)) != step.Evidence.SHA256 {
					t.Fatal("complete image evidence retention/budget", err)
				}
				var bundle ProbeEvidenceBundle
				_ = json.Unmarshal(retained, &bundle)
				var facts struct {
					Actual, Expected         []byte
					ActualCLUT, ExpectedCLUT []byte
				}
				var data map[string]json.RawMessage
				_ = json.Unmarshal(bundle.Checks[0].Data, &data)
				_ = json.Unmarshal(data["actual_rgba"], &facts.Actual)
				_ = json.Unmarshal(data["expected_rgba"], &facts.Expected)
				_ = json.Unmarshal(data["actual_clut"], &facts.ActualCLUT)
				_ = json.Unmarshal(data["expected_clut"], &facts.ExpectedCLUT)
				if len(facts.Actual) != 1048576 || len(facts.Expected) != 1048576 || fmt.Sprintf("%x", sha256.Sum256(facts.Expected)) != imageOracle.RGBA || !bytes.Equal(facts.ActualCLUT, carrier[39009+262508:39009+262508+1024]) {
					t.Fatal("image Actual not complete acquired member/approved independent Expected")
				}
				if expected.Name == "match" {
					if !bytes.Equal(facts.Actual, facts.Expected) || !bytes.Equal(facts.ActualCLUT, facts.ExpectedCLUT) {
						t.Fatal("full image equality")
					}
					imageBase = bundle
				}
				readback, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(readback, carrier) {
					t.Fatal("image source changed", err)
				}
			} else {
				// Restore the matching source context before saved-only boundary checks.
				var table ProbeObservationTable
				_ = json.Unmarshal(probeObservationData, &table)
				asset := table.Rows[imageOracle.ID]
				asset.SourceISOSHA256 = imageBase.ISOSHA256
				table.Rows[imageOracle.ID] = asset
				probeObservationData, _ = json.Marshal(table)
				bundle := imageBase
				bundle.Checks = slices.Clone(imageBase.Checks)
				var data map[string]json.RawMessage
				_ = json.Unmarshal(bundle.Checks[0].Data, &data)
				switch expected.Name {
				case "pixel-mismatch", "known-fail-missing-clut":
					var actual []byte
					_ = json.Unmarshal(data["actual_rgba"], &actual)
					actual[3] ^= 1
					data["actual_rgba"], _ = json.Marshal(actual)
					if expected.Name == "known-fail-missing-clut" {
						delete(data, "actual_clut")
					}
				case "geometry-mismatch":
					data["actual_width"] = json.RawMessage(`511`)
				case "missing-actual":
					delete(data, "actual_rgba")
				case "short-actual":
					data["actual_rgba"] = json.RawMessage(`"AA=="`)
				case "mixed-empty-hex":
					data["actual_rgba_hex"] = json.RawMessage(`""`)
				case "mixed-uppercase-hex":
					data["ACTUAL_RGBA_HEX"] = json.RawMessage(`""`)
				case "malformed-base64":
					data["actual_rgba"] = json.RawMessage(`"!"`)
				}
				bundle.Checks[0].Data, _ = json.Marshal(data)
				input, _ := json.Marshal(bundle)
				if expected.Name == "bundle-budget" {
					input = append(input, bytes.Repeat([]byte(" "), 4<<20)...)
				}
				got, err := reportProbeEvidence(input)
				if expected.Error != "" {
					if err == nil || err.Error() != expected.Error {
						t.Fatalf("%s expected refusal %q got %v", expected.Name, expected.Error, err)
					}
				} else if err != nil || got.Status != expected.Report || len(got.Rows) != 1 || got.Rows[0].Status != expected.Row || got.Rows[0].Reason != expected.Reason {
					t.Fatalf("%s image comparison: %+v %v", expected.Name, got, err)
				}
			}
		}
	})
	// Reuse this existing owner independently of the unrelated baseline.
	var policyFixture struct {
		Policy ProbeLifecyclePolicy `json:"go_policy"`
	}
	policyRaw, err := os.ReadFile("testdata/probe-lifecycle-policy.json")
	if err != nil || json.Unmarshal(policyRaw, &policyFixture) != nil {
		t.Fatal("resume policy fixture", err)
	}
	resumeRaw, err := os.ReadFile("testdata/probe-lifecycle-resume.json")
	if err != nil {
		t.Fatal(err)
	}
	var resumeNames struct{ Refusals []string }
	if json.Unmarshal(resumeRaw, &resumeNames) != nil {
		t.Fatal("resume fixture")
	}
	resumeNames.Refusals = append([]string{"direct-human-save-dialog-target-wrong-menu-text"}, resumeNames.Refusals...)
	resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-loaded-file2", "direct-human-loaded-file2-wrong-dialog", "direct-human-loaded-file2-skipped-dialog", "direct-human-loaded-file2-lost-after-up")
	resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-loaded-file2-malformed-list", "direct-human-loaded-file2-occupancy-drift")
	for _, suffix := range []string{"", "-stuck", "-divergent", "-missing-row"} {
		resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-loaded-file2-create"+suffix)
	}
	resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-save-dialog-card-checking-file-phase", "direct-human-save-dialog-card-checking-file-phase-static", "direct-human-save-dialog-card-checking-file-phase-changed")
	resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-save-dialog-card-checking-file-phase-late-text", "direct-human-save-dialog-card-checking-file-phase-late-dialog")
	resumeNames.Refusals = append(resumeNames.Refusals, "direct-human-save-dialog-card-checking-message-rows", "direct-human-save-dialog-card-checking-message-rows-static", "direct-human-save-dialog-card-checking-message-rows-changed")
	resumeNames.Refusals = append([]string{"direct-human-save-dialog-target-wrong-file", "direct-human-save-dialog-target-flags-false", "direct-human-save-dialog-target-save-new", "direct-human-save-dialog-terminal-a", "direct-human-save-dialog-terminal-b", "direct-human-save-dialog-terminal-repeat", "direct-human-save-dialog-terminal-wrong-message", "direct-human-save-dialog-terminal-wrong-selection", "direct-human-save-dialog-terminal-wrong-source", "direct-human-save-dialog-terminal-wrong-rows", "direct-human-save-dialog-terminal-wrong-header", "direct-human-save-dialog-terminal-wrong-focus", "direct-human-save-dialog-terminal-extra-warning", "direct-human-save-dialog-card-checking", "direct-human-save-dialog-card-checking-repeat", "direct-human-save-dialog-card-checking-warning"}, resumeNames.Refusals...)
	for _, variant := range append([]string{"valid", "direct-human", "direct-human-handoff-wrong-area", "direct-human-handoff-wrong-current", "direct-human-handoff-wrong-peer", "direct-human-move-after-resume", "boot", "boot-recover", "direct-human-loaded-file2-create-recover", "boot-quiet-file-message", "boot-quiet-file-message-stale", "boot-post-checking-title", "boot-post-checking-title-repeat", "boot-post-checking-title-mixed", "boot-post-checking-title-near", "boot-post-checking-title-wrong-mode", "boot-title-first-checking-repeat", "boot-title-skeleton-source", "boot-title-empty-story", "boot-skeleton-checking-source", "boot-empty-checking-story", "boot-partial-checking-source", "boot-populated-load-transition", "boot-checking-text", "boot-checking-extra", "boot-handoff-text", "boot-handoff-choice", "boot-handoff-file-warning", "boot-preview-dialog", "boot-preview-foreign", "boot-load-transition-widget", "boot-load-transition-persist", "boot-transition-choice", "boot-transition-ready", "boot-wrong-file", "boot-save-prompt", "boot-creating", "boot-premature", "boot-early-board", "boot-fingerprint", "boot-navigation-stale", "boot-select-dialog"}, resumeNames.Refusals...) {
		t.Run("resume/"+variant, func(t *testing.T) {
			var source struct {
				Bundle   ProbeEvidenceBundle
				Receipt  ProbeResumeFacts
				Run      map[string]any
				Expected struct {
					Epoch     int   `json:"new_epoch"`
					Next      int   `json:"next_interval"`
					Intervals []int `json:"watch_intervals"`
				}
			}
			if json.Unmarshal(resumeRaw, &source) != nil {
				t.Fatal("source resume fixture")
			}
			var savedCard []byte
			directAfterLoad := strings.HasPrefix(variant, "direct-human-loaded-file2")
			creation := strings.HasPrefix(variant, "direct-human-loaded-file2-create")
			// The File2 creation changes the card; a stalled watch then earns the
			// one recovery, whose relaunch is no longer at the resume card.
			recoverAfterSave := variant == "direct-human-loaded-file2-create-recover"
			if strings.HasPrefix(variant, "boot") || directAfterLoad {
				// The independent paired oracle owns both complete raw records
				// and decoded payload. Only its synthetic native file is relocated.
				pairedRaw, err := os.ReadFile("testdata/probe-paired.json")
				var pairedFacts struct{ States map[string]ProbeSavedState }
				if err != nil || json.Unmarshal(pairedRaw, &pairedFacts) != nil {
					t.Fatal("saved lifecycle paired oracle", err)
				}
				expected := pairedFacts.States["saved"]
				expected.Story, expected.Week, expected.Day, expected.Current, expected.Area = source.Receipt.Expected.Story, source.Receipt.Expected.Week, source.Receipt.Expected.Day, source.Receipt.Expected.Current, source.Receipt.Expected.Area
				source.Receipt.Expected = &expected
				slot, control := 0, uint32(3)
				source.Receipt.Slot, source.Receipt.OriginalControl = &slot, &control
				savedCard, err = os.ReadFile("testdata/probe-paired-card-saved.bin")
				if err != nil || len(savedCard) != 4112 {
					t.Fatal("saved lifecycle card oracle", err)
				}
				copy(savedCard[8:2060], savedCard[2060:4112])
				if directAfterLoad {
					if creation {
						clear(savedCard[2060:]) // Only the controlled 4112-byte test card has this layout.
					}
					// Put the admitted human board in File1, leaving File2 independently addressable.
					*expected.Story, *expected.Week, *expected.Day, *expected.Area = 26, 37, 1, 5
					for i, control := range []byte{0, 1, 3, 3} {
						record := savedCard[28+i*508 : 28+(i+1)*508]
						record[241] = control
						player := &expected.Players[i]
						*player.Control = uint32(control)
						player.RecordSHA256 = fmt.Sprintf("%x", sha256.Sum256(record))
						player.TutorialInitializedSHA256 = player.RecordSHA256 // The paired records already have bit 0 set.
					}
				}
				for index, value := range []*uint32{expected.Story, expected.Week, expected.Day, expected.Current, expected.Area} {
					binary.LittleEndian.PutUint32(savedCard[8+index*4:], *value)
				}
				for index, event := range source.Bundle.Events {
					var facts map[string]json.RawMessage
					_ = json.Unmarshal(event.Data, &facts)
					var id int
					_ = json.Unmarshal(facts["event_id"], &id)
					if id == source.Receipt.SaveEvent || id == source.Receipt.ColdLoadEvent {
						facts["state"], _ = json.Marshal(expected)
						facts["slot"], _ = json.Marshal(slot)
					}
					if id == source.Receipt.ControlEvent {
						facts["original_control"], _ = json.Marshal(control)
					}
					source.Bundle.Events[index].Data, _ = json.Marshal(facts)
				}
			}
			priorRoot := privateProbeTestRoot(t)
			if err := os.MkdirAll(filepath.Join(priorRoot, "checkpoints", "screenshots"), 0700); err != nil {
				t.Fatal(err)
			}
			if variant == "native-slot" {
				value := 3
				source.Receipt.Slot = &value
			}
			if variant == "control" {
				value := uint32(2)
				source.Receipt.OriginalControl = &value
			}
			if variant == "cleanup" {
				source.Run["cleanup_complete"] = false
			}
			if variant == "event-order" {
				source.Bundle.Events[17], source.Bundle.Events[18] = source.Bundle.Events[18], source.Bundle.Events[17]
			}
			if variant == "seeded-prefix" {
				source.Receipt.ScheduledIntervals[0]++
				var event map[string]any
				_ = json.Unmarshal(source.Bundle.Events[0].Data, &event)
				event["interval_seconds"] = 5327
				source.Bundle.Events[0].Data, _ = json.Marshal(event)
			}
			if variant == "fingerprint" {
				var event map[string]any
				_ = json.Unmarshal(source.Bundle.Events[18].Data, &event)
				state := event["state"].(map[string]any)
				state["players"].([]any)[0].(map[string]any)["money"] = 101
				source.Bundle.Events[18].Data, _ = json.Marshal(event)
			}
			if variant == "already-resumed" {
				event, _ := json.Marshal(map[string]any{"event": "resumed", "event_id": 22, "checkpoint": 2, "time": "2026-11-13T00:01:06+0000", "slot": 2, "expected": source.Receipt.Expected})
				source.Bundle.Events = append(source.Bundle.Events, ProbeEvidenceEvent{Data: event})
			}
			var pngBytes bytes.Buffer
			if err := png.Encode(&pngBytes, image.NewNRGBA(image.Rect(0, 0, 1, 1))); err != nil {
				t.Fatal(err)
			}
			var eventBytes bytes.Buffer
			for _, saved := range source.Bundle.Events {
				var compact bytes.Buffer
				if err := json.Compact(&compact, saved.Data); err != nil {
					t.Fatal(err)
				}
				eventBytes.Write(compact.Bytes())
				eventBytes.WriteByte('\n')
				var event struct {
					Checkpoint int
					Screenshot string
				}
				_ = json.Unmarshal(saved.Data, &event)
				if event.Checkpoint == 1 && event.Screenshot != "" {
					if err := os.WriteFile(filepath.Join(priorRoot, "checkpoints", event.Screenshot), pngBytes.Bytes(), 0400); err != nil {
						t.Fatal(err)
					}
				}
			}
			card := []byte(fixture.PostColdCard)
			if savedCard != nil {
				card = savedCard
			}
			cardSHA := fmt.Sprintf("%x", sha256.Sum256(card))
			source.Run["private_card_final_sha256"] = cardSHA
			runData, _ := json.Marshal(source.Run)
			sequenceData, _ := json.Marshal(map[string]any{"status": "failed", "iso_sha256": source.Receipt.ISOSHA256, "runs": []any{map[string]any{"run": source.Receipt.SourceFrameRoot, "result": source.Run}}})
			source.Receipt.Artifacts = map[string]RegistryInput{}
			for role, data := range map[string][]byte{"run": runData, "sequence": sequenceData, "events": eventBytes.Bytes(), "card": card} {
				path := filepath.Join(priorRoot, role+".json")
				if role == "events" {
					path = filepath.Join(priorRoot, "checkpoints", "events.jsonl")
				}
				if role == "card" {
					path = filepath.Join(priorRoot, "card.ps2")
				}
				if err := os.WriteFile(path, data, 0400); err != nil {
					t.Fatal(err)
				}
				source.Receipt.Artifacts[role] = RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
			}
			receiptData, _ := json.Marshal(source.Receipt)
			source.Bundle.Events = nil // The actual pinned JSONL is the sole event authority.
			evidenceData, _ := json.Marshal(source.Bundle)
			metadata := map[string]RegistryInput{}
			for role, data := range map[string][]byte{"receipt": receiptData, "evidence": evidenceData} {
				path := filepath.Join(priorRoot, role+".json")
				if err := os.WriteFile(path, data, 0400); err != nil {
					t.Fatal(err)
				}
				metadata[role] = RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
			}
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			candidate.Session = "new-resume-session"
			candidate.Seed = source.Receipt.Seed
			candidate.Policy = &policyFixture.Policy
			candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "watch-advance")
			candidate.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				candidate.Inputs[role] = input
			}
			candidate.Inputs["card"] = source.Receipt.Artifacts["card"]
			candidate.Resume = &ProbeLifecycleResume{Root: priorRoot, Receipt: metadata["receipt"], Evidence: metadata["evidence"]}
			if variant == "artifact-hash" {
				candidate.Resume.Evidence.SHA256 = strings.Repeat("0", 64)
			}
			candidate.Requests = []ProbeLifecycleRequest{{Session: candidate.Session, Operation: "resume", Phase: "requested", Nonce: "1-resume"}, {Session: candidate.Session, Operation: "watch", Phase: "requested", Nonce: "2-watch"}, {Session: candidate.Session, Operation: "stop", Phase: "requested", Nonce: "3-stop"}}
			if strings.HasPrefix(variant, "boot") || strings.HasPrefix(variant, "direct-human") {
				candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-saved-resume")
				if strings.HasPrefix(variant, "direct-human") {
					if directAfterLoad {
						dialog := "save-dialog-card-checking-file-phase"
						if creation {
							dialog = "save-dialog-create-file2" + strings.TrimSuffix(strings.TrimPrefix(variant, "direct-human-loaded-file2-create"), "-recover")
						}
						switch variant {
						case "direct-human-loaded-file2-wrong-dialog":
							dialog = "save-dialog-target-wrong-file"
						case "direct-human-loaded-file2-skipped-dialog":
							dialog = "save-dialog-target-skipped-dialog"
						case "direct-human-loaded-file2-lost-after-up":
							dialog = "save-dialog-target-lost-after-up"
						case "direct-human-loaded-file2-malformed-list", "direct-human-loaded-file2-occupancy-drift":
							dialog = "save-dialog-" + strings.TrimPrefix(variant, "direct-human-loaded-file2-")
						}
						candidate.ProgramArgs = append(candidate.ProgramArgs, dialog)
					} else {
						candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-first-save")
						if flag := strings.TrimPrefix(variant, "direct-human-"); flag != "direct-human" {
							candidate.ProgramArgs = append(candidate.ProgramArgs, flag)
						}
					}
					candidate.ProgramArgs = append(candidate.ProgramArgs, "frame-no-trace", "direct-human-file-menu")
				}
				if variant != "boot" && variant != "boot-recover" && !strings.HasPrefix(variant, "direct-human") {
					candidate.ProgramArgs = append(candidate.ProgramArgs, "saved-"+strings.TrimPrefix(variant, "boot-"))
				}
				if variant == "boot-quiet-file-message-stale" {
					candidate.ProgramArgs = append(candidate.ProgramArgs, "saved-quiet-file-message")
				}
				if variant == "boot" || variant == "boot-recover" || variant == "boot-post-checking-title" || variant == "boot-post-checking-title-repeat" || variant == "boot-post-checking-title-mixed" || variant == "boot-post-checking-title-near" || variant == "boot-post-checking-title-wrong-mode" || variant == "boot-title-first-checking-repeat" || variant == "boot-title-skeleton-source" || variant == "boot-title-empty-story" || variant == "boot-skeleton-checking-source" || variant == "boot-partial-checking-source" || variant == "boot-empty-checking-story" {
					candidate.ProgramArgs = append(candidate.ProgramArgs, "saved-partial-checking", "saved-passive-checking", "saved-empty-checking", "saved-skeleton-checking", "saved-title-skeleton")
				}
				glyphs := map[string]string{}
				for character := 32; character < 127; character++ {
					glyphs[strconv.Itoa(character)] = string(rune(character))
				}
				glyphRaw, _ := json.Marshal(glyphs)
				glyphPath := filepath.Join(sources, "saved-resume-glyphmap-"+variant+".json")
				if err := os.WriteFile(glyphPath, glyphRaw, 0400); err != nil {
					t.Fatal(err)
				}
				candidate.ReadyTimeoutMS = 10000
				candidate.QuietMS = 20
				candidate.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 60000, WaitTimeoutMS: 60000, MaxUIReads: 4096}
				if strings.HasPrefix(variant, "direct-human") {
					candidate.Scenario.Route = "direct-human-save"
					candidate.CheckingTapMS = 500
					candidate.Frames = nil
					if variant == "direct-human-save-dialog-card-checking-repeat" || variant == "direct-human-save-dialog-card-checking-file-phase-static" || variant == "direct-human-save-dialog-terminal-repeat" {
						candidate.Scenario.TimeoutMS = 15000
					}
				}
				if variant == "boot" || variant == "boot-recover" {
					candidate.CheckingTapMS = 500
				}
				if variant == "boot" || variant == "boot-recover" || variant == "boot-populated-load-transition" {
					// Match the real saved-load allowance; independent refusal clocks stay shorter.
					candidate.Scenario.TimeoutMS = 180000
				}
				if variant == "boot-quiet-file-message-stale" {
					candidate.Scenario.TimeoutMS = 15000
				}
				candidate.Requests = nil
				operations := []string{"resume", "pause", "unpause", "load-saved", "select-saved-file", "warm", "load-saved", "cold", "load-saved", "restore-saved", "stop"}
				if variant == "boot-recover" {
					// A stalled watch earns the one recovery; its relaunch is a boot Load.
					operations = []string{"resume", "load-saved", "watch", "stop", "recover", "load-saved", "stop"}
				} else if recoverAfterSave {
					operations = []string{"resume", "load-saved", "scenario", "watch", "stop", "recover", "load-saved", "stop"}
				} else if directAfterLoad {
					operations = []string{"resume", "load-saved", "scenario", "stop"}
				} else if strings.HasPrefix(variant, "direct-human") {
					operations = []string{"resume", "scenario", "stop"}
				}
				for ordinal, operation := range operations {
					candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
				}
			}
			if strings.HasPrefix(variant, "boot-") && variant != "boot-recover" && variant != "boot-populated-load-transition" && variant != "boot-post-checking-title" && variant != "boot-quiet-file-message" {
				last := 4
				if variant == "boot-navigation-stale" || variant == "boot-select-dialog" {
					last = 5
				}
				candidate.Requests = append(candidate.Requests[:last:last], candidate.Requests[len(candidate.Requests)-1])
			}
			if variant == "boot-populated-load-transition" {
				candidate.Requests = append(candidate.Requests[:4:4], candidate.Requests[len(candidate.Requests)-1])
			}
			if variant == "boot-quiet-file-message-stale" || variant == "boot-load-transition-persist" || strings.HasSuffix(variant, "-message-rows-static") {
				original := probeScenarioData
				probeScenarioData = bytes.Replace(original, []byte(`"card_attempts": 360`), []byte(`"card_attempts": 3`), 1)
				if bytes.Equal(original, probeScenarioData) {
					t.Fatal("scenario card-attempt fixture differs")
				}
				defer func() { probeScenarioData = original }()
			}
			input, _ := json.Marshal(candidate)
			outcome, runErr := runProbeLifecycle(input, time.Now())
			for _, step := range outcome.Steps {
				if step.Owned != nil {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, candidate.Program.SHA256); err == nil {
						reapProbeTestProcess(step.Owned.PID)
					}
				}
			}
			if recoverAfterSave {
				statuses := []string{}
				for _, step := range outcome.Steps {
					statuses = append(statuses, step.Status)
				}
				if runErr != nil || !slices.Equal(statuses, []string{"COMPLETED", "COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED"}) {
					for _, step := range outcome.Steps {
						t.Log(step.Request.Nonce, step.Status, step.Reason)
					}
					t.Fatalf("recover after a save: %v %v", statuses, runErr)
				}
				stopped, recovered, load := outcome.Steps[4], outcome.Steps[5], outcome.Steps[6]
				if stopped.CardAfter == cardSHA || recovered.CardAfter != stopped.CardAfter || load.Reason != "saved lifecycle private card differs from qualified copied bytes" || len(load.Effects) != 0 || outcome.Steps[7].CardAfter != stopped.CardAfter {
					t.Fatalf("load-saved after a recover on a changed card: %q effects %v, cards %s %s %s", load.Reason, load.Effects, stopped.CardAfter, recovered.CardAfter, outcome.Steps[7].CardAfter)
				}
				return
			}
			if strings.HasPrefix(variant, "direct-human") {
				if directAfterLoad {
					if runErr != nil || len(outcome.Steps) != 4 || outcome.Steps[1].Status != "COMPLETED" || outcome.Steps[1].Evidence == nil || outcome.Steps[3].Status != "COMPLETED" {
						for _, step := range outcome.Steps {
							t.Log(step.Request.Operation, step.Status, step.Reason)
						}
						t.Fatalf("composed File1 load or STOP failed: %v", runErr)
					}
					loadReceipt, err := os.ReadFile(outcome.Steps[1].Evidence.Path)
					var load struct {
						Slot *int `json:"native_file_index"`
					}
					loaded, loadErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-loaded-slot.txt"))
					selected, selectErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "selected-save-slot.txt"))
					if strings.HasSuffix(variant, "-malformed-list") || strings.HasSuffix(variant, "-occupancy-drift") {
						scenario, stop := outcome.Steps[2], outcome.Steps[3]
						if err != nil || json.Unmarshal(loadReceipt, &load) != nil || load.Slot == nil || *load.Slot != 0 || string(loaded) != "0" || !os.IsNotExist(selectErr) || scenario.Status != "UNKNOWN" || scenario.Reason != "source file menu owner changed" || scenario.Capture != nil || scenario.Checkpoint != nil || stop.CardAfter != cardSHA {
							t.Fatal("ambiguous or changed list crossed File2 selection", loaded, selected, scenario.Status, scenario.Reason)
						}
						if strings.HasSuffix(variant, "-occupancy-drift") {
							navigation, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "occupancy-navigation.txt"))
							if err != nil || string(navigation) != "DOWN" {
								t.Fatal("fixture never changed from empty to occupied after DOWN", err)
							}
						}
						return
					}
					if creation {
						scenario, stop := outcome.Steps[2], outcome.Steps[3]
						picksRow := variant == "direct-human-loaded-file2-create" || strings.HasSuffix(variant, "-missing-row")
						down, downErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "create-downs.txt"))
						private, privateErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
						source, sourceErr := os.ReadFile(candidate.Inputs["card"].Path)
						if err != nil || json.Unmarshal(loadReceipt, &load) != nil || load.Slot == nil || *load.Slot != 0 || loadErr != nil || string(loaded) != "0" || downErr != nil || string(down) != "1" || picksRow && (selectErr != nil || string(selected) != "1") || !picksRow && !os.IsNotExist(selectErr) {
							t.Fatalf("creation navigation: loaded=%q down=%q selected=%q: %s", loaded, down, selected, scenario.Reason)
						}
						if privateErr != nil || sourceErr != nil || !bytes.Equal(source, savedCard) || len(private) != len(source) || !bytes.Equal(private[:2060], source[:2060]) || bytes.Equal(private[2060:], source[2060:]) == picksRow || fmt.Sprintf("%x", sha256.Sum256(private)) != stop.CardAfter {
							t.Fatal("creation altered the wrong controlled card or File1", privateErr, sourceErr, scenario.Reason)
						}
						paths, _ := filepath.Glob(filepath.Join(candidate.Root, "receipts", "3-scenario-*-card-save*.complete.json"))
						// The first receipt has no repeat suffix. Equal-length suffixes are already lexical.
						slices.SortStableFunc(paths, func(a, b string) int { return len(a) - len(b) })
						var buttons []string
						for _, path := range paths {
							data, err := os.ReadFile(path)
							var receipt struct {
								Details struct {
									ACK struct {
										Button string `json:"button"`
									} `json:"input_acknowledgement"`
									UI ProbeUIState `json:"ui"`
								}
							}
							if err != nil || json.Unmarshal(data, &receipt) != nil {
								t.Fatal("creation effect receipt", path, err)
							}
							if button := receipt.Details.ACK.Button; button != "" {
								buttons = append(buttons, button)
								if button == "DOWN" {
									// X176's stable FILE read differs from X174's mixed read only in these card headers and effective choice.
									raw, err := os.ReadFile("testdata/probe-save-file-handoff.json")
									var native ProbeUIState
									if err != nil || json.Unmarshal(raw, &native) != nil {
										t.Fatal("native File menu fixture", err)
									}
									native.Headers["mc_dialog"], native.Headers["mc_phase"], native.Headers["file_widget"] = 0, 3, 7
									ui := receipt.Details.UI
									if !reflect.DeepEqual(native.Headers, ui.Headers) || !reflect.DeepEqual(native.Widgets, ui.Widgets) || !reflect.DeepEqual(native.Unsupported, ui.Unsupported) || ui.YesNo != nil {
										t.Fatal("DOWN differs from full X176 File menu", ui.Headers)
									}
								}
							}
						}
						wantButtons := []string{"CIRCLE", "DOWN"}
						if picksRow {
							wantButtons = append(wantButtons, "CIRCLE")
						}
						if variant == "direct-human-loaded-file2-create" {
							wantButtons = append(wantButtons, "CIRCLE", "CIRCLE")
						}
						if !slices.Equal(buttons, wantButtons) {
							t.Fatal("creation pad acknowledgements", buttons, wantButtons)
						}
						if variant != "direct-human-loaded-file2-create" {
							if outcome.Status != "INCOMPLETE" || scenario.Status != "UNKNOWN" || scenario.Reason != "File2 creation screen or target changed" || scenario.Capture != nil || scenario.Checkpoint != nil {
								t.Fatal("unproved creation earned evidence", scenario.Status, scenario.Reason)
							}
							return
						}
						if scenario.CardBefore != cardSHA || stop.CardAfter == cardSHA || scenario.UI == nil || len(scenario.UI.Widgets) != 8 || scenario.UI.Widgets[7].Text != "File111/144:00File211/301:07NewFile" {
							t.Fatal("missing File2 creation or flush evidence", scenario.Reason)
						}
					}
					if err != nil || json.Unmarshal(loadReceipt, &load) != nil || load.Slot == nil || *load.Slot != 0 || loadErr != nil || string(loaded) != "0" || selectErr != nil || string(selected) != "1" {
						t.Fatalf("File1 load then File2 selection: loaded=%q selected=%q errors=%v/%v/%v scenario=%s", loaded, selected, err, loadErr, selectErr, outcome.Steps[2].Reason)
					}
					if variant != "direct-human-loaded-file2" && !creation {
						_, err := os.Lstat(probeFixtureSidePath(candidate.Root, "wrong-dialog-input.txt"))
						if !os.IsNotExist(err) || outcome.Steps[3].CardAfter != cardSHA || outcome.Steps[2].Capture != nil || outcome.Steps[2].Checkpoint != nil {
							t.Fatal("unconfirmed Save received input, changed the private card or earned capture credit", err)
						}
						if variant == "direct-human-loaded-file2-lost-after-up" {
							up, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "target-no-up.txt"))
							if err != nil || string(up) != "UP" {
								t.Fatal("File2 dialog did not disappear after the No cursor moved", err)
							}
						}
					} else {
						checkpoint := outcome.Steps[2].Checkpoint
						if checkpoint == nil || len(checkpoint.Events) != 1 || len(checkpoint.Checkpoints) != 1 || checkpoint.Checkpoints[0].Slot == nil || *checkpoint.Checkpoints[0].Slot != 1 {
							t.Fatalf("missing File2 checkpoint: %s", outcome.Steps[2].Reason)
						}
						var saved struct {
							Event   string
							Slot    *int
							Display int `json:"display_file"`
						}
						if json.Unmarshal(checkpoint.Events[0].Data, &saved) != nil || saved.Event != "save-complete" || saved.Slot == nil || *saved.Slot != 1 || saved.Display != 2 {
							t.Fatalf("File2 Save receipt differs: %s", checkpoint.Events[0].Data)
						}
					}
				}
				_, handoffErr := os.Lstat(probeFixtureSidePath(candidate.Root, "human-handoff-write.bin"))
				_, takeoverErr := os.Lstat(probeFixtureSidePath(candidate.Root, "scenario-write.bin"))
				scenario := outcome.Steps[len(outcome.Steps)-2]
				if strings.HasPrefix(variant, "direct-human-save-dialog-target-") || directAfterLoad && !creation && variant != "direct-human-loaded-file2" {
					_, confirmationErr := os.Lstat(probeFixtureSidePath(candidate.Root, "destructive-confirmation-circle.txt"))
					_, selectionErr := os.Lstat(probeFixtureSidePath(candidate.Root, "file-selection-attempts.txt"))
					stopped := outcome.Steps[len(outcome.Steps)-1]
					reason := "source card mutation prompt target is unproved"
					if variant == "direct-human-save-dialog-target-wrong-menu-text" {
						reason = "source file menu owner changed"
					}
					if runErr != nil || outcome.Status != "INCOMPLETE" || scenario.Status != "UNKNOWN" || scenario.Reason != reason || !os.IsNotExist(confirmationErr) || variant == "direct-human-save-dialog-target-wrong-menu-text" && !os.IsNotExist(selectionErr) || stopped.Status != "COMPLETED" {
						full, _ := json.Marshal(outcome)
						t.Fatalf("unproved Save target crossed the destructive boundary: %s marker=%v run=%v", full, confirmationErr, runErr)
					}
					return
				}
				if strings.HasPrefix(variant, "direct-human-save-dialog-terminal-") {
					circle, circleErr := os.ReadFile(filepath.Join(candidate.Root, "terminal-savecomplete-circle.txt"))
					positive := variant == "direct-human-save-dialog-terminal-a" || variant == "direct-human-save-dialog-terminal-b"
					repeat := variant == "direct-human-save-dialog-terminal-repeat"
					expectedStatus, expectedReason := "INCOMPLETE", "unrecognized source card prompt"
					if positive {
						expectedStatus, expectedReason = "COMPLETED", ""
					} else if repeat {
						expectedReason = "source scenario deadline expired"
					}
					circleMatches := (positive || repeat) && string(circle) == "CIRCLE" && circleErr == nil || !positive && !repeat && os.IsNotExist(circleErr)
					if runErr != nil || outcome.Status != expectedStatus || scenario.Status == "COMPLETED" != positive || scenario.Reason != expectedReason || !circleMatches || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || !os.IsNotExist(handoffErr) || !os.IsNotExist(takeoverErr) || positive && !slices.Contains(scenario.Effects, "report-save") {
						full, _ := json.Marshal(outcome)
						t.Fatalf("direct-human terminal Savecomplete contract differs: %s circle=%q/%v run=%v", full, circle, circleErr, runErr)
					}
					return
				}
				if strings.HasPrefix(variant, "direct-human-save-dialog-card-checking") {
					ack, ackErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "save-checking-ack.txt"))
					_, secondErr := os.Lstat(probeFixtureSidePath(candidate.Root, "save-checking-second-circle.txt"))
					attempts, attemptsErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "file-selection-attempts.txt"))
					expectedStatus, expectedReason, expectedAck, expectedAttempts := "COMPLETED", "", "CIRCLE", "1"
					if variant == "direct-human-save-dialog-card-checking-repeat" || variant == "direct-human-save-dialog-card-checking-file-phase-static" {
						expectedStatus, expectedReason, expectedAttempts = "INCOMPLETE", "source scenario deadline expired", ""
					}
					if variant == "direct-human-save-dialog-card-checking-file-phase-changed" || strings.Contains(variant, "-file-phase-late-") {
						expectedStatus, expectedReason, expectedAttempts = "INCOMPLETE", "source file menu owner changed", ""
					}
					if variant == "direct-human-save-dialog-card-checking-warning" {
						expectedStatus, expectedReason, expectedAck, expectedAttempts = "INCOMPLETE", "unrecognized source card prompt", "", ""
					}
					if strings.Contains(variant, "-message-rows") {
						if variant == "direct-human-save-dialog-card-checking-message-rows" {
							// This handoff-only fixture lacks the File1 load for empty File2 creation.
							expectedStatus, expectedReason, expectedAttempts = "INCOMPLETE", "File2 creation screen or target changed", ""
						}
						// Independent X174 projection, retaining only its card UI fields.
						raw, err := os.ReadFile("testdata/probe-save-file-handoff.json")
						var witness ProbeUIState
						if err != nil || json.Unmarshal(raw, &witness) != nil {
							t.Fatal("X174 handoff fixture", err)
						}
						samples := 4
						switch {
						case strings.HasSuffix(variant, "-static"):
							samples, expectedStatus, expectedReason, expectedAttempts = 2, "INCOMPLETE", "source File menu transition timed out", ""
						case strings.HasSuffix(variant, "-changed"):
							samples, expectedStatus, expectedReason, expectedAttempts = 3, "INCOMPLETE", "source file menu owner changed", ""
						}
						for sample := 1; sample <= samples; sample++ {
							if sample == 3 {
								witness.Headers["mc_dialog"], witness.Headers["file_widget"], witness.YesNo = 0, 7, nil
							}
							name := fmt.Sprintf("2-scenario-10-card-save-repeat%d.complete.json", sample)
							data, err := os.ReadFile(filepath.Join(candidate.Root, "receipts", name))
							var receipt ProbeLifecycleEffect
							var observed ProbeLifecycleStep
							if err != nil || json.Unmarshal(data, &receipt) != nil || json.Unmarshal(receipt.Details, &observed) != nil || observed.UI == nil || !reflect.DeepEqual(observed.UI.Headers, witness.Headers) || !reflect.DeepEqual(observed.UI.Widgets, witness.Widgets) || !reflect.DeepEqual(observed.UI.YesNo, witness.YesNo) || !slices.Equal(observed.UI.Unsupported, witness.Unsupported) {
								t.Fatalf("X174 handoff sample %d mismatch in %s: %v, scenario reason %q", sample, name, err, scenario.Reason)
							}
						}
						if code, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "early-file-input.txt")); !os.IsNotExist(err) {
							t.Fatal("input before stable quiet File rows", string(code), err)
						}
						if expectedStatus == "INCOMPLETE" && (scenario.Capture != nil || scenario.Checkpoint != nil || slices.Contains(scenario.Effects, "card-save")) {
							t.Fatal("unsettled File rows earned Save credit")
						}
					}
					if strings.Contains(variant, "-file-phase") {
						phases := []uint64{0, 3, 3}
						if expectedStatus == "COMPLETED" {
							phases = append(phases, 0, 0)
						} else if strings.Contains(variant, "-file-phase-late-") {
							phases = append(phases, 0)
						}
						for index, phase := range phases {
							name := fmt.Sprintf("2-scenario-10-card-save-repeat%d.complete.json", index+1)
							data, err := os.ReadFile(filepath.Join(candidate.Root, "receipts", name))
							var receipt ProbeLifecycleEffect
							var observed ProbeLifecycleStep
							if err != nil || json.Unmarshal(data, &receipt) != nil || json.Unmarshal(receipt.Details, &observed) != nil || observed.UI == nil || observed.UI.Headers["mc_phase"] != phase || observed.UI.Headers["file_widget"] != 7 {
								t.Fatalf("expected File menu phase %d in %s: %v", phase, name, err)
							}
						}
						if code, err := os.ReadFile(probeFixtureSidePath(candidate.Root, "early-file-input.txt")); !os.IsNotExist(err) {
							t.Fatal("pad input during passive File menu wait", string(code), err)
						}
						if expectedStatus == "INCOMPLETE" && (scenario.Status != "UNKNOWN" || scenario.Checkpoint != nil || slices.Contains(scenario.Effects, "card-save")) {
							t.Fatal("unproved File target credited", scenario.Status, scenario.Effects)
						}
					}
					ackMatches := expectedAck == "" && os.IsNotExist(ackErr) || string(ack) == expectedAck && ackErr == nil
					attemptsMatch := expectedAttempts == "" && os.IsNotExist(attemptsErr) || string(attempts) == expectedAttempts && attemptsErr == nil
					if runErr != nil || outcome.Status != expectedStatus || scenario.Status == "COMPLETED" != (expectedStatus == "COMPLETED") || scenario.Reason != expectedReason || !ackMatches || !attemptsMatch || !os.IsNotExist(secondErr) || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || !os.IsNotExist(handoffErr) || !os.IsNotExist(takeoverErr) {
						full, _ := json.Marshal(outcome)
						t.Fatalf("direct-human card-save Checking contract differs: %s ack=%q/%v attempts=%q/%v second=%v run=%v", full, ack, ackErr, attempts, attemptsErr, secondErr, runErr)
					}
					return
				}
				if variant != "direct-human" && !directAfterLoad {
					reason := "held board handoff owner changed"
					if variant == "direct-human-move-after-resume" {
						reason = "source Move owner changed after resume"
					}
					if runErr != nil || outcome.Status != "INCOMPLETE" || scenario.Request.Operation != "scenario" || scenario.Status != "UNKNOWN" || scenario.Reason != reason || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || !os.IsNotExist(handoffErr) || !os.IsNotExist(takeoverErr) || slices.Contains(scenario.Effects, "select-data") || slices.Contains(scenario.Effects, "card-save") || slices.Contains(scenario.Effects, "capture-save") || slices.Contains(scenario.Effects, "report-save") {
						full, _ := json.Marshal(outcome)
						t.Fatalf("direct human refusal lost its zero-write pre-Save boundary: %s %v", full, runErr)
					}
					return
				}
				confirmation, confirmationErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "destructive-confirmation-circle.txt"))
				if runErr != nil || outcome.Status != "COMPLETED" || scenario.Request.Operation != "scenario" || scenario.Status != "COMPLETED" || scenario.Checkpoint == nil || scenario.Checkpoint.Status != "UNKNOWN" || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || string(confirmation) != "CIRCLE" || confirmationErr != nil || !os.IsNotExist(handoffErr) || !os.IsNotExist(takeoverErr) || !slices.Equal(scenario.Effects, []string{"wait-board", "status-running", "toggle-pause", "status-paused", "admit-human", "toggle-pause", "status-running", "verify-human", "select-data", "select-save", "card-save", "capture-save", "report-save"}) {
					full, _ := json.Marshal(outcome)
					t.Fatalf("direct human Save did not preserve its zero-write provenance and stop: %s %v", full, runErr)
				}
				return
			}
			if variant == "boot-post-checking-title-repeat" || variant == "boot-post-checking-title-mixed" {
				failure := outcome.Steps[len(outcome.Steps)-2]
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				confirmations := probeTestPadPresses(events, 305)
				expectedReason, expectedCircles := "source scenario deadline expired", 4
				if variant == "boot-post-checking-title-mixed" {
					expectedReason, expectedCircles = "unrecognized startup card prompt", 3
				}
				postTitleCheckingCircles, circleErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-post-title-checking-circle.txt"))
				expectedPostTitle := ""
				if variant == "boot-post-checking-title-repeat" {
					expectedPostTitle = "1"
					circleErr = nil
				}
				if runErr != nil || outcome.Status == "COMPLETED" || failure.Request.Operation != "load-saved" || failure.Status == "COMPLETED" || failure.Reason != expectedReason || eventErr != nil || confirmations != expectedCircles || string(postTitleCheckingCircles) != expectedPostTitle || circleErr != nil && !os.IsNotExist(circleErr) || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" {
					t.Fatalf("%s admitted an extra post-title Checking CIRCLE: outcome=%s failure=%s reason=%q CIRCLE=%d stop=%s event=%v run=%v", variant, outcome.Status, failure.Status, failure.Reason, confirmations, outcome.Steps[len(outcome.Steps)-1].Status, eventErr, runErr)
				}
				return
			}
			if variant == "boot-title-first-checking-repeat" {
				failure := outcome.Steps[len(outcome.Steps)-2]
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				confirmations := probeTestPadPresses(events, 305)
				_, checkingErr := os.Stat(probeFixtureSidePath(candidate.Root, "saved-checking-ack.txt"))
				_, repeatErr := os.Stat(probeFixtureSidePath(candidate.Root, "saved-title-first-repeat-circle.txt"))
				if runErr != nil || outcome.Status != "INCOMPLETE" || failure.Request.Operation != "load-saved" || failure.Status != "UNKNOWN" || failure.Reason != "unrecognized startup card prompt" || eventErr != nil || checkingErr != nil || !os.IsNotExist(repeatErr) || confirmations != 2 || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" {
					t.Fatalf("title-first Checking repeat consumed stale continuation: outcome=%s failure=%s reason=%q CIRCLE=%d initial-checking=%v repeat-circle=%v stop=%s event=%v run=%v", outcome.Status, failure.Status, failure.Reason, confirmations, checkingErr, repeatErr, outcome.Steps[len(outcome.Steps)-1].Status, eventErr, runErr)
				}
				return
			}
			if variant == "boot-post-checking-title" {
				if runErr != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != len(candidate.Requests) || outcome.Steps[3].Status != "COMPLETED" || outcome.Steps[4].UI == nil {
					t.Fatalf("post-Checking title did not complete saved lifecycle: outcome=%s load=%s reason=%q stop=%s run=%v", outcome.Status, outcome.Steps[3].Status, outcome.Steps[3].Reason, outcome.Steps[len(outcome.Steps)-1].Status, runErr)
				}
				titleCircles, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-post-checking-title-circle.txt"))
				postTitleCheckingCircles, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-post-title-checking-circle.txt"))
				file1 := false
				for _, widget := range outcome.Steps[4].UI.Widgets {
					file1 = file1 || widget.Text == "File1File2" && widget.Selection != nil && *widget.Selection == 0
				}
				if string(titleCircles) != "3" || string(postTitleCheckingCircles) != "3" || !file1 {
					t.Fatal("post-Checking title did not CIRCLE through second Checking into existing File1 path", titleCircles, postTitleCheckingCircles, file1)
				}
				return
			}
			if variant == "boot-quiet-file-message" {
				trace, traceErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-handoff-observations.txt"))
				_, quietInput := os.Lstat(probeFixtureSidePath(candidate.Root, "saved-quiet-file-input.txt"))
				if runErr != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != len(candidate.Requests) || outcome.Steps[3].Status != "COMPLETED" || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || traceErr != nil || !bytes.Contains(trace, []byte(":4\n")) || !os.IsNotExist(quietInput) {
					t.Fatalf("message-owned File1 transition did not reach existing saved lifecycle: status=%s load=%s reason=%q ui=%v stop=%s trace=%q run=%v", outcome.Status, outcome.Steps[3].Status, outcome.Steps[3].Reason, outcome.Steps[3].UI, outcome.Steps[len(outcome.Steps)-1].Status, trace, runErr)
				}
				return
			}
			if variant == "boot-quiet-file-message-stale" {
				failure := outcome.Steps[len(outcome.Steps)-2]
				trace, traceErr := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-handoff-observations.txt"))
				_, forbidden := os.Lstat(probeFixtureSidePath(candidate.Root, "saved-forbidden-confirm.txt"))
				_, quietInput := os.Lstat(probeFixtureSidePath(candidate.Root, "saved-quiet-file-input.txt"))
				written, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "scenario-write-count.txt"))
				if runErr != nil || outcome.Status != "INCOMPLETE" || failure.Request.Operation != "load-saved" || failure.Status != "UNKNOWN" || failure.Reason != "source File menu transition timed out" || failure.UI == nil || failure.UI.Headers["mode"] != 0x260 || failure.UI.Headers["file_widget"] != 0xffffffff || failure.UI.Headers["message_widget"] != 2 || len(failure.UI.Widgets) != 3 || failure.UI.Widgets[2].Text != "File111/144:00" || failure.UI.Widgets[2].Selection == nil || *failure.UI.Widgets[2].Selection != 0 || traceErr != nil || !bytes.Contains(trace, []byte(":3\n")) || !os.IsNotExist(forbidden) || !os.IsNotExist(quietInput) || len(written) != 0 && string(written) != "0" || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" {
					t.Fatalf("static message-owned File1 emitted input or escaped its bound: status=%s failure=%s reason=%q ui=%v trace=%q stop=%s run=%v", outcome.Status, failure.Status, failure.Reason, failure.UI, trace, outcome.Steps[len(outcome.Steps)-1].Status, runErr)
				}
				return
			}
			if variant == "boot-recover" {
				var loaded struct {
					Method string `json:"method"`
				}
				raw, err := os.ReadFile(filepath.Join(candidate.Root, "receipts", "6-load-saved.saved-lifecycle.json"))
				statuses := []string{}
				for _, step := range outcome.Steps {
					statuses = append(statuses, step.Status)
				}
				if runErr != nil || !slices.Equal(statuses, []string{"COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "COMPLETED", "COMPLETED"}) || err != nil || json.Unmarshal(raw, &loaded) != nil || loaded.Method != "boot" {
					for _, step := range outcome.Steps {
						t.Log(step.Request.Nonce, step.Status, step.Reason)
						if data, err := os.ReadFile(filepath.Join(candidate.Root, fmt.Sprintf("child-epoch-%d.log", step.Epoch))); err == nil {
							t.Logf("child log tail epoch%d: %s", step.Epoch, data[max(0, len(data)-2048):])
						}
					}
					t.Fatalf("load-saved after recover: method %q %v %v", loaded.Method, err, runErr)
				}
				return
			}
			if strings.HasPrefix(variant, "boot-") && variant != "boot-populated-load-transition" {
				failure := outcome.Steps[len(outcome.Steps)-2]
				written, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "scenario-write-count.txt"))
				expectedReason := map[string]string{"boot-post-checking-title-near": "unrecognized startup card prompt", "boot-skeleton-checking-source": "unrecognized startup card prompt", "boot-empty-checking-story": "unrecognized startup card prompt", "boot-partial-checking-source": "unrecognized startup card prompt", "boot-handoff-text": "unrecognized startup card prompt", "boot-handoff-choice": "unrecognized startup card prompt", "boot-handoff-file-warning": "unrecognized startup card prompt", "boot-preview-dialog": "source file menu unavailable", "boot-preview-foreign": "source file menu unavailable", "boot-load-transition-widget": "source file menu unavailable", "boot-load-transition-persist": "source card UI unavailable or timed out", "boot-transition-choice": "source file menu unavailable", "boot-transition-ready": "source file menu unavailable", "boot-checking-text": "unrecognized startup card prompt", "boot-checking-extra": "unrecognized startup card prompt", "boot-wrong-file": "Load refuses nonmatching or mutating card prompt", "boot-save-prompt": "Load refuses a mutating card prompt", "boot-creating": "Load refuses a mutating card prompt", "boot-premature": "source file menu unavailable", "boot-early-board": "saved Load lacks its acknowledged file selection and confirmation", "boot-fingerprint": "loaded source fingerprint or complete preview dwell differs", "boot-navigation-stale": "saved file navigation lacks its fresh restored human payload", "boot-select-dialog": "saved file navigation refuses card dialogs"}[variant]
				if variant == "boot-title-skeleton-source" || variant == "boot-title-empty-story" {
					expectedReason = "unrecognized startup card prompt"
				}
				expectedOperation := "load-saved"
				if variant == "boot-navigation-stale" || variant == "boot-select-dialog" {
					expectedOperation = "select-saved-file"
				}
				_, forbidden := os.Lstat(probeFixtureSidePath(candidate.Root, "saved-forbidden-confirm.txt"))
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				confirmations, starts := probeTestPadPresses(events, 305), probeTestPadPresses(events, 315)
				if variant == "boot-post-checking-title-wrong-mode" {
					if runErr != nil || outcome.Status == "COMPLETED" || failure.Request.Operation != "load-saved" || failure.Status == "COMPLETED" || failure.Reason != "unrecognized startup card prompt" || len(failure.Effects) != 1 || !os.IsNotExist(forbidden) || eventErr != nil || confirmations != 2 || starts != 5 || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || string(written) != "" && string(written) != "0" {
						t.Fatalf("wrong-mode post-Checking title emitted input or crossed refusal boundary: status=%s failure=%s reason=%q effects=%v CIRCLE=%d START=%d stop=%s writes=%q run=%v", outcome.Status, failure.Status, failure.Reason, failure.Effects, confirmations, starts, outcome.Steps[len(outcome.Steps)-1].Status, written, runErr)
					}
					return
				}
				if variant == "boot-skeleton-checking-source" || variant == "boot-title-skeleton-source" || variant == "boot-title-empty-story" {
					if runErr != nil || outcome.Status == "COMPLETED" || failure.Request.Operation != "load-saved" || failure.Status == "COMPLETED" || failure.Reason != expectedReason || len(failure.Effects) != 1 || !os.IsNotExist(forbidden) || eventErr != nil || confirmations != 2 || starts != map[string]int{"boot-skeleton-checking-source": 4, "boot-title-skeleton-source": 5, "boot-title-empty-story": 5}[variant] || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || string(written) != "" && string(written) != "0" {
						t.Fatalf("%s refusal boundary differs: status=%s operation=%s failure=%s reason=%q effects=%v forbidden=%v event=%v CIRCLE=%d START=%d stop=%s writes=%q run=%v", variant, outcome.Status, failure.Request.Operation, failure.Status, failure.Reason, failure.Effects, forbidden, eventErr, confirmations, starts, outcome.Steps[len(outcome.Steps)-1].Status, written, runErr)
					}
					return
				}
				if variant == "boot-empty-checking-story" && starts != 0 {
					t.Fatal("invalid empty-transition header emitted START", starts)
				}
				if runErr != nil || outcome.Status == "COMPLETED" || failure.Request.Operation != expectedOperation || failure.Status == "COMPLETED" || failure.Reason != expectedReason || len(failure.Effects) != map[string]int{"boot-post-checking-title-near": 1, "boot-empty-checking-story": 1, "boot-partial-checking-source": 1, "boot-handoff-text": 1, "boot-handoff-choice": 1, "boot-handoff-file-warning": 1, "boot-preview-dialog": 2, "boot-preview-foreign": 2, "boot-load-transition-widget": 4, "boot-load-transition-persist": 4, "boot-transition-choice": 4, "boot-transition-ready": 4, "boot-checking-text": 1, "boot-checking-extra": 1, "boot-wrong-file": 4, "boot-save-prompt": 4, "boot-creating": 4, "boot-premature": 2, "boot-early-board": 4, "boot-fingerprint": 4, "boot-navigation-stale": 0, "boot-select-dialog": 3}[variant] || !os.IsNotExist(forbidden) || eventErr != nil || confirmations != map[string]int{"boot-post-checking-title-near": 2, "boot-empty-checking-story": 2, "boot-partial-checking-source": 1, "boot-handoff-text": 2, "boot-handoff-choice": 2, "boot-handoff-file-warning": 2, "boot-preview-dialog": 2, "boot-preview-foreign": 2, "boot-load-transition-widget": 4, "boot-load-transition-persist": 4, "boot-transition-choice": 4, "boot-transition-ready": 4, "boot-checking-text": 1, "boot-checking-extra": 1, "boot-wrong-file": 3, "boot-save-prompt": 3, "boot-creating": 3, "boot-premature": 2, "boot-early-board": 2, "boot-fingerprint": 4, "boot-navigation-stale": 4, "boot-select-dialog": 6}[variant] || outcome.Steps[len(outcome.Steps)-1].Status != "COMPLETED" || string(written) != "" && string(written) != "0" {
					full, _ := json.Marshal(outcome)
					t.Fatalf("%s did not refuse before control writes with owned stop: %s %v", variant, full, runErr)
				}
				t.Logf("%s live refusal: %s; acknowledged effects=%v Circle presses=%d, no control write, stop completed", variant, failure.Reason, failure.Effects, confirmations)
			} else if variant == "boot-populated-load-transition" {
				loaded := outcome.Steps[3]
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				confirmations := probeTestPadPresses(events, 305)
				if runErr != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != 5 || loaded.Status != "COMPLETED" || loaded.PreviewSamples != 40 || loaded.UI == nil || loaded.UI.Headers["board_handle"] != 1 || loaded.UI.Headers["board_options"] != 5 || confirmations != 4 || eventErr != nil {
					full, _ := json.Marshal(outcome)
					t.Fatalf("populated passive load transition did not reach authoritative board without extra input: %s %v", full, runErr)
				}
			} else if variant == "boot" {
				if runErr != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != len(candidate.Requests) {
					full, _ := json.Marshal(outcome)
					for _, step := range outcome.Steps {
						path := filepath.Join(candidate.Root, fmt.Sprintf("child-epoch-%d.log", step.Epoch))
						if data, err := os.ReadFile(path); err == nil {
							t.Logf("bounded child log tail epoch%d: %s", step.Epoch, data[max(0, len(data)-4096):])
						}
					}
					t.Fatalf("saved lifecycle boot/full transition: %s %v", full, runErr)
				}
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				starts := probeTestPadPresses(events, 315)
				if eventErr != nil || starts != 15 {
					t.Fatal("each exact empty/skeleton transition must receive one checked START", starts, eventErr)
				}
				selectReceipts, _ := filepath.Glob(filepath.Join(candidate.Root, "receipts", "*-select-saved-file-*-select-file*.complete.json"))
				type inputTiming struct {
					Button           string `json:"button"`
					Ordinal          int    `json:"ordinal"`
					TapDurationMS    int    `json:"tap_duration_ms"`
					SubmitStartedAt  string `json:"submit_started_at"`
					SubmitDurationNS int64  `json:"submit_duration_ns"`
					AckEndedAt       string `json:"ack_ended_at"`
					AckWaitNS        int64  `json:"ack_wait_ns"`
					Scope            string `json:"scope"`
				}
				startReceipts, _ := filepath.Glob(filepath.Join(candidate.Root, "receipts", "*-load-saved-*-select-continue*.complete.json"))
				startOrdinals := map[string]int{}
				startAcknowledgedAt := map[string]time.Time{}
				for _, path := range startReceipts {
					raw, _ := os.ReadFile(path)
					var receipt ProbeLifecycleEffect
					var details map[string]json.RawMessage
					_ = json.Unmarshal(raw, &receipt)
					_ = json.Unmarshal(receipt.Details, &details)
					var timing inputTiming
					if json.Unmarshal(details["input_acknowledgement"], &timing) != nil || timing.Button != "START" {
						continue
					}
					started, startErr := time.Parse(time.RFC3339Nano, timing.SubmitStartedAt)
					ended, endErr := time.Parse(time.RFC3339Nano, timing.AckEndedAt)
					startOrdinals[receipt.Nonce]++
					if startErr != nil || endErr != nil || timing.Ordinal != startOrdinals[receipt.Nonce] || timing.TapDurationMS != 100 || timing.SubmitDurationNS < 0 || timing.AckWaitNS < int64(100*time.Millisecond) || timing.AckWaitNS >= int64(2*time.Second) || started.Before(startAcknowledgedAt[receipt.Nonce]) || ended.Before(started) || timing.Scope != "private input-server submission and ACK only; game consumption is not implied" {
						t.Fatal("invalid ordered START acknowledgement", receipt.Nonce, timing)
					}
					startAcknowledgedAt[receipt.Nonce] = ended
				}
				if !reflect.DeepEqual(startOrdinals, map[string]int{"4-load-saved": 5, "7-load-saved": 5, "9-load-saved": 5}) {
					t.Fatal("START acknowledgements do not preserve each load ordinal", startOrdinals)
				}
				type acquisitionTiming struct {
					StartedAt       string `json:"started_at"`
					AfterInputAckNS int64  `json:"after_input_ack_ns"`
					SyncReturnedAt  string `json:"receipt_sync_returned_at"`
					ScheduledAt     string `json:"ui_read_scheduled_at"`
					ReadStartedAt   string `json:"read_started_at"`
					ReturnedAt      string `json:"returned_at"`
					ReadDurationNS  int64  `json:"read_duration_ns"`
				}
				ackCount := 0
				var ackEnded time.Time
				var selectedState ProbeLifecycleStep
				for _, path := range selectReceipts {
					raw, _ := os.ReadFile(path)
					var effect ProbeLifecycleEffect
					var details map[string]json.RawMessage
					_ = json.Unmarshal(raw, &effect)
					_ = json.Unmarshal(effect.Details, &details)
					if rawTiming := details["input_acknowledgement"]; len(rawTiming) != 0 {
						var timing inputTiming
						_ = json.Unmarshal(rawTiming, &timing)
						started, startErr := time.Parse(time.RFC3339Nano, timing.SubmitStartedAt)
						ended, endErr := time.Parse(time.RFC3339Nano, timing.AckEndedAt)
						if startErr != nil || endErr != nil || timing.Button != "CIRCLE" || timing.TapDurationMS != 500 || timing.SubmitDurationNS < 0 || timing.AckWaitNS < int64(500*time.Millisecond) || timing.AckWaitNS >= int64(2*time.Second) || ended.Before(started) || timing.Scope != "private input-server submission and ACK only; game consumption is not implied" {
							t.Fatal("invalid Checking input ACK timing", timing)
						}
						ackCount++
						ackEnded = ended
					}
					var candidateState ProbeLifecycleStep
					_ = json.Unmarshal(effect.Details, &candidateState)
					if candidateState.UI != nil {
						for _, widget := range candidateState.UI.Widgets {
							if uint64(widget.Index) == candidateState.UI.Headers["file_widget"] && widget.Text == "File1File2" && widget.Rows != nil && *widget.Rows == 0 && widget.Selection != nil && *widget.Selection == 0 {
								selectedState = candidateState
							}
						}
					}
				}
				if ackCount != 1 {
					t.Fatal("Checking handoff must carry exactly one input ACK timing", ackCount)
				}
				acquiringReceipts, _ := filepath.Glob(filepath.Join(candidate.Root, "receipts", "*-select-saved-file-*-select-file*.acquiring.json"))
				if len(acquiringReceipts) == 0 {
					t.Fatal("Checking handoff lacks a durable post-fence UI acquisition marker")
				}
				for _, path := range acquiringReceipts {
					base := strings.TrimSuffix(path, ".acquiring.json")
					var pending, acquiring, complete ProbeLifecycleEffect
					for target, destination := range map[string]*ProbeLifecycleEffect{base + ".pending.json": &pending, path: &acquiring, base + ".complete.json": &complete} {
						raw, err := os.ReadFile(target)
						if err != nil || json.Unmarshal(raw, destination) != nil {
							t.Fatal("Checking timing visit lacks matching receipt", target, err)
						}
					}
					if pending.Phase != "pending" || acquiring.Phase != "acquiring" || complete.Phase != "complete" || pending.Action != "select-file" || acquiring.Action != pending.Action || complete.Action != pending.Action || acquiring.Session != pending.Session || complete.Session != pending.Session || acquiring.Nonce != pending.Nonce || complete.Nonce != pending.Nonce || acquiring.RequestSHA256 != pending.RequestSHA256 || complete.RequestSHA256 != pending.RequestSHA256 {
						t.Fatal("Checking timing visit receipt identity differs", base)
					}
					var pendingDetails, completeDetails map[string]json.RawMessage
					_ = json.Unmarshal(pending.Details, &pendingDetails)
					_ = json.Unmarshal(complete.Details, &completeDetails)
					var pendingTiming, markerTiming, completeTiming acquisitionTiming
					_ = json.Unmarshal(pendingDetails["ui_acquisition"], &pendingTiming)
					_ = json.Unmarshal(acquiring.Details, &markerTiming)
					_ = json.Unmarshal(completeDetails["ui_acquisition"], &completeTiming)
					pendingAt, pendingErr := time.Parse(time.RFC3339Nano, pendingTiming.StartedAt)
					syncAt, syncErr := time.Parse(time.RFC3339Nano, markerTiming.SyncReturnedAt)
					scheduledAt, scheduledErr := time.Parse(time.RFC3339Nano, markerTiming.ScheduledAt)
					readAt, readErr := time.Parse(time.RFC3339Nano, completeTiming.ReadStartedAt)
					returnedAt, returnedErr := time.Parse(time.RFC3339Nano, completeTiming.ReturnedAt)
					if pendingErr != nil || syncErr != nil || scheduledErr != nil || readErr != nil || returnedErr != nil || pendingTiming.AfterInputAckNS < 0 || pendingTiming.AfterInputAckNS != pendingAt.Sub(ackEnded).Nanoseconds() || pendingAt.Before(ackEnded) || syncAt.Before(pendingAt) || scheduledAt.Before(syncAt) || readAt.Before(scheduledAt) || returnedAt.Before(readAt) || completeTiming.ReadDurationNS != returnedAt.Sub(readAt).Nanoseconds() {
						t.Fatal("Checking UI acquisition timing is unordered", base, pendingTiming, markerTiming, completeTiming)
					}
				}
				if selectedState.UI == nil || !reflect.DeepEqual(selectedState.UI, outcome.Steps[4].UI) {
					t.Fatal("actual saved File1 receipt must retain rows0/selection0", selectedState.UI)
				}
				t.Log("actual select-file complete receipt: native File1 selection0 rows0, no Save confirmation")
				for _, index := range []int{3, 4, 6, 8, 9} {
					step := outcome.Steps[index]
					if step.Status != "COMPLETED" || step.Evidence == nil || step.Checkpoint != nil || step.CardBefore != cardSHA || step.CardAfter != cardSHA {
						t.Fatal("saved lifecycle lacks separate current evidence/card preservation", index, step)
					}
				}
				if outcome.Steps[5].Owned.PID != outcome.Steps[3].Owned.PID || outcome.Steps[5].Epoch != outcome.Steps[3].Epoch || outcome.Steps[7].Owned.PID == outcome.Steps[5].Owned.PID || outcome.Steps[7].Epoch != outcome.Steps[5].Epoch+1 || outcome.Steps[10].CardAfter != cardSHA {
					t.Fatal("saved lifecycle reset/relaunch/stop identity differs", outcome)
				}
				written, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "scenario-write-count.txt"))
				checking, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-checking-ack.txt"))
				handoff, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-handoff-observations.txt"))
				if string(handoff) != "4:1\n4:2\n4:2\n4:2\n4:2\n4:2\n4:3\n4:3\n4:3\n4:4\n7:1\n7:2\n7:2\n7:2\n7:2\n7:2\n7:3\n7:3\n7:3\n7:4\n9:1\n9:2\n9:2\n9:2\n9:2\n9:2\n9:3\n9:3\n9:3\n9:4\n" {
					t.Fatal("each load must reread repeated Checking and mixed header before coherent File", string(handoff))
				}
				shape, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-checking-shape.txt"))
				loaded, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "saved-loaded-slot.txt"))
				if len(checking) == 0 || len(shape) == 0 || string(written) != "1" || string(loaded) != "0" || outcome.Steps[9].UI == nil || *outcome.Steps[9].UI.Saved.Players[0].Control != 3 {
					t.Fatal("saved resume did not use declared File1 and one guarded COM restore", string(written), string(loaded), outcome.Steps[9])
				}
				t.Log("qualified resume -> real File1 boot Load -> pause/unpause -> selected file/warm Load -> fresh cold Load -> one COM restore/advance/owned stop, no new Save")
			} else if variant == "valid" {
				if runErr != nil || outcome.Status != "COMPLETED" || len(outcome.Steps) != 3 {
					t.Fatalf("valid bound resume: %+v %v", outcome, runErr)
				}
				if outcome.Steps[0].Epoch != source.Expected.Epoch || outcome.Steps[0].ResumeEvidenceSHA256 == "" || !reflect.DeepEqual(outcome.Steps[1].ScheduledIntervals, source.Expected.Intervals) || outcome.Steps[2].CardAfter != fmt.Sprintf("%x", sha256.Sum256([]byte(fixture.PostStopCard))) {
					t.Errorf("resume preservation/draw prefix: %+v", outcome)
				}
			} else {
				if runErr == nil && (len(outcome.Steps) == 0 || outcome.Steps[0].Status != "REFUSED") {
					t.Errorf("%s invalid resume admitted: %+v", variant, outcome)
				}
				if _, err := os.Lstat(filepath.Join(candidate.Root, "profile")); !os.IsNotExist(err) {
					t.Errorf("%s invalid resume mutated profile", variant)
				}
				entries, _ := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
				if len(entries) != 0 {
					t.Errorf("%s invalid resume emitted effect receipts", variant)
				}
			}
			for role, artifact := range source.Receipt.Artifacts {
				contents, err := os.ReadFile(artifact.Path)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(contents)) != artifact.SHA256 {
					t.Errorf("%s resume source%s changed", variant, role)
				}
			}
		})
	}
	// A Go story run is its own saved-facts source. One first-create run on the
	// controlled VM is assembled the way the native S0b step assembles it, with
	// the accepting restore's schedule replaced by the production draws a native
	// (uncalibrated) run records.
	t.Run("resume-go", func(t *testing.T) {
		initialCard, err := os.ReadFile("testdata/probe-sequence-card-H0.bin")
		if err != nil {
			t.Fatal(err)
		}
		glyphs := map[string]string{}
		for character := 32; character < 127; character++ {
			glyphs[strconv.Itoa(character)] = string(rune(character))
		}
		glyphRaw, _ := json.Marshal(glyphs)
		staged := map[string][]byte{"go-resume-card-H0.bin": initialCard, "go-resume-glyphmap.json": glyphRaw}
		pins := map[string]RegistryInput{}
		for name, data := range staged {
			path := filepath.Join(sources, name)
			if err := os.WriteFile(path, data, 0400); err != nil {
				t.Fatal(err)
			}
			pins[name] = RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		}
		sourceProfile := profile
		sourceProfile.Session = "go-resume-source"
		producer := probeTestFirstCreate(t, sourceProfile, pins["go-resume-card-H0.bin"], pins["go-resume-glyphmap.json"], []string{"initial", "newgame", "prepare-scenario", "warm-load", "prepare-load", "resave", "warm-load", "load", "cold-load", "load", "restore", "stop"})
		seed := *producer.Seed
		stopOwned := func(steps []ProbeLifecycleStep) {
			for _, step := range steps {
				if step.Owned != nil {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, profile.Program.SHA256); err == nil {
						reapProbeTestProcess(step.Owned.PID)
					}
				}
			}
		}
		input, _ := json.Marshal(producer)
		source, err := runProbeLifecycle(input, time.Now())
		stopOwned(source.Steps)
		if err != nil || source.Status != "COMPLETED" || len(source.Steps) != 12 || source.Steps[10].Evidence == nil {
			for _, step := range source.Steps {
				t.Log(step.Request.Nonce, step.Status, step.Reason)
			}
			t.Fatalf("Go story source: %s %v", source.Status, err)
		}
		calibrated := slices.Clone(source.Steps[10].ScheduledIntervals)
		draws, err := probeCheckpointIntervals(seed, len(calibrated)+1)
		if err != nil || len(calibrated) != 2 {
			t.Fatal("production draws", calibrated, err)
		}
		source.Steps[10].ScheduledIntervals = draws[:len(calibrated)]
		evidenceRaw, err := os.ReadFile(source.Steps[10].Evidence.Path)
		finalCard, cardErr := os.ReadFile(filepath.Join(producer.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
		var evidence ProbeEvidenceBundle
		if err != nil || cardErr != nil || json.Unmarshal(evidenceRaw, &evidence) != nil {
			t.Fatal("Go story source outputs", err, cardErr)
		}
		var saved, preparationSave struct {
			State           *ProbeSavedState `json:"state"`
			Slot            *int             `json:"slot"`
			Actor           *uint32          `json:"actor"`
			OriginalControl *uint32          `json:"original_control"`
		}
		firstSave, lastSave := -1, -1
		for index, event := range evidence.Events {
			if strings.Contains(string(event.Data), `"event":"save-complete"`) {
				if firstSave < 0 {
					firstSave = index
				}
				lastSave = index
			}
		}
		if lastSave < 0 || json.Unmarshal(evidence.Events[lastSave].Data, &saved) != nil || saved.State == nil || saved.Actor == nil {
			t.Fatal("Go story source lacks its checkpoint save")
		}
		// First-create saves checkpoint 1 twice: the tutorial preparation's save,
		// then the resave the reloads verify.
		if firstSave == lastSave || json.Unmarshal(evidence.Events[firstSave].Data, &preparationSave) != nil || preparationSave.State == nil || reflect.DeepEqual(preparationSave.State, saved.State) {
			t.Fatal("Go story source lacks a distinct preparation save")
		}

		// assemble writes one S0b source root. Rows change the run report, the
		// receipt or the evidence before it is written. A row that sets the
		// receipt's loaded run gives the bytes of the run file instead.
		type assembled struct {
			resume    ProbeLifecycleResume
			card      RegistryInput
			qualifier []byte
		}
		assemble := func(change func(run *ProbeLifecycleReport, receipt *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool) assembled {
			run, bundle := source, evidence
			run.Steps = slices.Clone(source.Steps)
			bundle.Events = slices.Clone(evidence.Events)
			state := *saved.State
			receipt := ProbeResumeFacts{ISOSHA256: profile.Inputs["iso"].SHA256, Seed: &seed, AcceptedCheckpoints: []int{1}, Slot: saved.Slot, Actor: saved.Actor, OriginalControl: saved.OriginalControl, Expected: &state, Coverage: source.Steps[10].Checkpoint.CoveredAreas, ScheduledIntervals: draws[:len(calibrated)], Artifacts: map[string]RegistryInput{}}
			rewritten := change != nil && change(&run, &receipt, &bundle)
			root := privateProbeTestRoot(t)
			runRaw, _ := json.Marshal(run)
			if receipt.Run != nil {
				runRaw, receipt.Run = receipt.Run, nil
			}
			bundleRaw := evidenceRaw
			if rewritten {
				bundleRaw, _ = json.Marshal(bundle)
			}
			for name, data := range map[string][]byte{"run.json": runRaw, "card.ps2": finalCard} {
				path := filepath.Join(root, name)
				if err := os.WriteFile(path, data, 0400); err != nil {
					t.Fatal(err)
				}
				receipt.Artifacts[strings.TrimSuffix(strings.TrimSuffix(name, ".json"), ".ps2")] = RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
			}
			receiptRaw, _ := json.Marshal(receipt)
			result := assembled{resume: ProbeLifecycleResume{Root: root}, card: receipt.Artifacts["card"]}
			for name, data := range map[string][]byte{"resume-receipt.json": receiptRaw, "resume-evidence.json": bundleRaw} {
				path := filepath.Join(root, name)
				if err := os.WriteFile(path, data, 0400); err != nil {
					t.Fatal(err)
				}
				pin := RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
				if name == "resume-receipt.json" {
					result.resume.Receipt = pin
				} else {
					result.resume.Evidence = pin
				}
			}
			// The qualifier sees what the loader builds: the evidence plus the
			// receipt with the run report loaded.
			receipt.Run = runRaw
			bundle.Resume = &receipt
			result.qualifier, _ = json.Marshal(bundle)
			return result
		}
		consume := func(source assembled) (ProbeLifecycleReport, error) {
			consumer := profile
			consumer.Root = privateProbeTestRoot(t)
			consumer.Session = "go-resume-consumer"
			consumer.Seed = &seed
			consumer.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				consumer.Inputs[role] = input
			}
			consumer.Inputs["card"] = source.card
			consumer.Resume = &source.resume
			consumer.Requests = []ProbeLifecycleRequest{{Session: consumer.Session, Operation: "resume", Phase: "requested", Nonce: "1-resume"}, {Session: consumer.Session, Operation: "stop", Phase: "requested", Nonce: "2-stop"}}
			input, _ := json.Marshal(consumer)
			outcome, err := runProbeLifecycle(input, time.Now())
			stopOwned(outcome.Steps)
			return outcome, err
		}

		t.Run("qualifies", func(t *testing.T) {
			source := assemble(nil)
			qualified, err := reportProbeEvidence(source.qualifier)
			if err != nil || qualified.ResumeStatus != "QUALIFIED_SAVED_FACTS" || qualified.ResumeNextInterval == nil || *qualified.ResumeNextInterval != draws[len(calibrated)] {
				t.Fatalf("Go provenance: %+v %v", qualified.ResumeNextInterval, err)
			}
			// The loader accepts it with no sequence, events or screenshot facts.
			outcome, err := consume(source)
			if err != nil || len(outcome.Steps) != 2 || outcome.Steps[0].Status != "COMPLETED" || outcome.Steps[0].ResumeEvidenceSHA256 == "" || outcome.Steps[0].Epoch != qualified.Epoch+1 {
				t.Fatalf("Go provenance resume: %+v %v", outcome.Steps, err)
			}
		})
		// The loader refuses these sources before the qualifier sees them.
		for _, row := range []struct {
			name, refusal string
			change        func(run *ProbeLifecycleReport, receipt *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool
		}{
			{"evidence-not-the-restore-record", "resume evidence differs from the accepting restore step's record", func(_ *ProbeLifecycleReport, _ *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool {
				evidence.Cohort += " "
				return true
			}},
			{"loader-unsupported-schema", "unsupported resume source schema", func(_ *ProbeLifecycleReport, _ *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool {
				evidence.SourceSchema = "probe-evidence-go-v2"
				return true
			}},
			{"run-not-a-lifecycle-report", "resume source run is not a lifecycle report", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.Run = []byte(`{"steps":"none"}`)
				return false
			}},
		} {
			t.Run(row.name, func(t *testing.T) {
				if outcome, err := consume(assemble(row.change)); err == nil || err.Error() != row.refusal || len(outcome.Steps) != 0 {
					t.Fatalf("want %q, got %v with %d steps", row.refusal, err, len(outcome.Steps))
				}
			})
		}
		// A save of checkpoint N after its cold load: the checkpoint rules fail
		// it as a duplicate final save, so the source is no passing run. The
		// rewritten event is the last one (resumed), which no capture is bound to.
		t.Run("save-after-cold-load", func(t *testing.T) {
			source := assemble(func(_ *ProbeLifecycleReport, _ *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool {
				last := len(evidence.Events) - 1
				var fields map[string]any
				if lastSave >= last || json.Unmarshal(evidence.Events[last].Data, &fields) != nil || fields["event"] != "resumed" {
					t.Fatal("Go story source does not end with its resumed event")
				}
				fields["event"], fields["state"] = "save-complete", saved.State
				evidence.Events[last].Data, _ = json.Marshal(fields)
				return true
			})
			report, err := reportProbeEvidence(source.qualifier)
			if err == nil || err.Error() != "Go resume source must be a passing story checkpoint run" || len(report.Checkpoints) != 1 || report.Checkpoints[0].Status != "FAIL" || report.Checkpoints[0].Reason != "duplicate final save" {
				t.Fatalf("late save: %v %+v", err, report.Checkpoints)
			}
		})
		for _, row := range []struct {
			name, refusal string
			change        func(run *ProbeLifecycleReport, receipt *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool
		}{
			{"first-step-resume", "Go resume source must start from a fresh initial launch", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[0].Request.Operation = "resume"
				return false
			}},
			{"resumed-lineage", "Go resume source must not descend from a resume", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[3].ResumeEvidenceSHA256 = strings.Repeat("4", 64)
				return false
			}},
			{"stop-card-differs", "Go resume card differs from the checkpoint cold load or the final stop", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[11].CardAfter = strings.Repeat("5", 64)
				return false
			}},
			{"step-after-restore", "Go resume source must end with its accepting restore and the final stop", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps = slices.Insert(run.Steps, 11, run.Steps[9])
				return false
			}},
			{"calibrated-schedule", "resume seeded schedule differs from full source draw prefix", func(run *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[10].ScheduledIntervals, receipt.ScheduledIntervals = calibrated, calibrated
				return false
			}},
			{"run-incomplete", "Go resume source run is incomplete", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Status = "INCOMPLETE"
				return false
			}},
			{"iso-differs", "Go resume source run names another ISO", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.SourceSHA256 = map[string]string{"iso": strings.Repeat("6", 64)}
				return false
			}},
			{"wrong-cohort", "Go resume source must be a passing story checkpoint run", func(_ *ProbeLifecycleReport, _ *ProbeResumeFacts, evidence *ProbeEvidenceBundle) bool {
				evidence.Cohort, evidence.Story = "go-checkpoint-only-v1", nil
				return true
			}},
			{"legacy-field", "Go resume receipt carries legacy-only source fields", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.SaveEvent = 1
				return false
			}},
			{"extra-artifact", "Go resume receipt names artifacts other than run and card", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.Artifacts["events"] = RegistryInput{Path: "/events.jsonl"}
				return false
			}},
			{"replayed-step", "Go resume source steps must all complete without replay", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[2].Replayed = true
				return false
			}},
			{"unknown-step", "Go resume source steps must all complete without replay", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[2].Status = "UNKNOWN"
				return false
			}},
			{"forced-end-step", "Go resume source step had a forced end ([PCSX2.ini playtime.dat] unknown)", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[2].ForcedEndUnknown = []string{"PCSX2.ini", probePlaytimeFile}
				return false
			}},
			{"forced-end-run", "Go resume source run had a forced end ([PCSX2.ini playtime.dat] unknown)", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.ForcedEndUnknown = []string{"PCSX2.ini", probePlaytimeFile}
				return false
			}},
			{"session-differs", "Go resume source run names another session", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Session = "other-session"
				return false
			}},
			{"stop-epoch-differs", "Go resume source must end with its accepting restore and the final stop", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[11].Epoch++
				return false
			}},
			{"accepted-differs", "Go resume accepted checkpoints differ from the evidence", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.AcceptedCheckpoints = []int{1, 2}
				return false
			}},
			{"schedule-not-n-plus-1", "Go resume schedule must hold the accepting restore's N+1 draws", func(run *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[10].ScheduledIntervals, receipt.ScheduledIntervals = draws[:1], draws[:1]
				return false
			}},
			// The rows from here to cold-load-before-the-save were added with the
			// cold-load order rule. no-accepted-checkpoints,
			// restore-without-checkpoint-record, seed-differs,
			// receipt-schedule-differs and expected-state-of-the-preparation-save
			// pin checks that existed before it, as save-after-cold-load does
			// above; no-save-step and cold-load-before-the-save prove the rule.
			// The fixture run has one checkpoint, so step layouts with N of 2 or
			// more are not exercised.
			{"no-accepted-checkpoints", "resume requires bounded complete source receipt facts", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.AcceptedCheckpoints = nil
				return false
			}},
			{"restore-without-checkpoint-record", "Go resume accepted checkpoints differ from the evidence", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				run.Steps[10].Checkpoint = nil
				return false
			}},
			{"seed-differs", "resume seeded schedule differs from full source draw prefix", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				other := seed + 1
				receipt.Seed = &other
				return false
			}},
			{"receipt-schedule-differs", "resume seeded schedule differs from full source draw prefix", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				receipt.ScheduledIntervals = []int{draws[0], draws[1] + 1}
				return false
			}},
			// The resave rule: checkpoint 1 has two saves and only the last one,
			// which the reloads verified, gives the resume state.
			{"expected-state-of-the-preparation-save", "Go resume slot, owner or state differs from the last save of checkpoint N", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				state := *preparationSave.State
				receipt.Expected = &state
				return false
			}},
			// No step carries the card-save effect, so no step is a save.
			{"no-save-step", "Go resume source has no save step", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				for index, step := range run.Steps {
					run.Steps[index].Effects = slices.DeleteFunc(slices.Clone(step.Effects), func(effect string) bool { return effect == "card-save" })
				}
				return false
			}},
			// The only cold load runs before the run's last save step, where a
			// cold load of an earlier checkpoint would be. Its card still equals
			// the final stop's, and it is not checkpoint N's cold load.
			{"cold-load-before-the-save", "Go resume source has no cold load between checkpoint N's save and its accepting restore", func(run *ProbeLifecycleReport, _ *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				cold := run.Steps[8]
				if cold.Request.Operation != "cold-load" || run.Steps[5].Request.Operation != "resave" || cold.CardAfter != run.Steps[11].CardAfter {
					t.Fatal("Go story source steps differ from the first-create recipe")
				}
				run.Steps = slices.Insert(slices.Delete(run.Steps, 8, 9), 5, cold)
				return false
			}},
			// Every save event is bound to its capture log, so a saved state whose
			// current player is not the actor is refused against that save.
			{"saved-player-not-actor", "Go resume slot, owner or state differs from the last save of checkpoint N", func(_ *ProbeLifecycleReport, receipt *ProbeResumeFacts, _ *ProbeEvidenceBundle) bool {
				other := (*receipt.Actor + 1) % 4
				receipt.Expected.Current = &other
				return false
			}},
		} {
			t.Run(row.name, func(t *testing.T) {
				if _, err := reportProbeEvidence(assemble(row.change).qualifier); err == nil || err.Error() != row.refusal {
					t.Fatalf("want %q, got %v", row.refusal, err)
				}
			})
		}
	})
	t.Run("launch-verify", func(t *testing.T) {
		for _, row := range []struct {
			name      string
			timeoutMS int
			args      []string
		}{
			{"delay", 1000, []string{"verify-status-delay"}},
			{"stuck", 250, []string{"verify-status-stuck"}},
			{"exit", 1000, []string{"verify-status-exit"}},
			{"pine-disappear", 1000, []string{"verify-status-stuck", "remove-peer"}},
			// Status reads that time out, on the 10 s non-native ready deadline:
			// 2 retries (after 2 and 4 s) outlast 2 timeouts; a window shortened
			// to 1 s refuses the second timeout, and a 1.5 s deadline the first,
			// before its 2 s backoff would pass the deadline. Good polls between
			// two timeouts reset a 2 s window, so the second gets it in full.
			{"stall-within-window", 10000, []string{"status-stall=1,2"}},
			{"stall-past-window", 10000, []string{"status-stall=1,2,3,4"}},
			{"stall-past-deadline", 1500, []string{"status-stall=1,2,3,4"}},
			{"stall-after-good-polls", 10000, []string{"verify-status-delay", "status-stall=1,4"}},
		} {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), row.args...)
			candidate.Requests = []ProbeLifecycleRequest{fixture.Requests[0], fixture.Requests[len(fixture.Requests)-1]}
			candidate.ReadyTimeoutMS = row.timeoutMS
			input, _ := json.Marshal(candidate)
			original := probeObservationPINEWindow
			if window, shortened := map[string]time.Duration{"stall-past-window": time.Second, "stall-after-good-polls": 2 * time.Second}[row.name]; shortened {
				probeObservationPINEWindow = window
			}
			result, runErr := runProbeLifecycle(input, time.Now())
			probeObservationPINEWindow = original
			if runErr != nil || len(result.Steps) != 2 {
				t.Fatalf("launch verify %s lifecycle: %+v %v", row.name, result, runErr)
			}
			initial, stop := result.Steps[0], result.Steps[1]
			if stop.Status != "COMPLETED" {
				t.Fatalf("launch verify %s lost owned stop: %+v", row.name, stop)
			}
			switch row.name {
			case "delay":
				if initial.Status != "COMPLETED" || initial.LaunchVerifyAttempts != 3 || initial.LaunchVerifyStatus == nil || *initial.LaunchVerifyStatus != 0 || initial.LaunchVerifyElapsedMS < 2*50 {
					t.Fatalf("launch verify did not poll nonzero status into running: %+v", initial)
				}
			case "stuck":
				if initial.Status != "UNKNOWN" || initial.Reason != "owned VM status did not reach running before launch ready deadline" || initial.LaunchVerifyAttempts < 2 || initial.LaunchVerifyStatus == nil || *initial.LaunchVerifyStatus != 1 || initial.LaunchVerifyElapsedMS < 50 || initial.LaunchVerifyElapsedMS >= int64(row.timeoutMS) {
					t.Fatalf("launch verify nonzero timeout differs: %+v", initial)
				}
			case "exit":
				if initial.Status != "UNKNOWN" || initial.Reason == "owned VM status did not reach running before launch ready deadline" || initial.LaunchVerifyAttempts != 1 || initial.LaunchVerifyStatus == nil || *initial.LaunchVerifyStatus != 1 || initial.LaunchVerifyElapsedMS >= int64(row.timeoutMS) {
					t.Fatalf("launch verify identity drift was not immediate: %+v", initial)
				}
			case "pine-disappear":
				if initial.Status != "UNKNOWN" || initial.Reason != "owned PINE endpoint identity unavailable after launch status" || initial.LaunchVerifyAttempts != 1 || initial.LaunchVerifyStatus == nil || *initial.LaunchVerifyStatus != 1 || initial.LaunchVerifyElapsedMS >= int64(row.timeoutMS) {
					t.Fatalf("launch verify PINE disappearance was not immediate: %+v", initial)
				}
			case "stall-within-window", "stall-after-good-polls":
				attempts := 1
				if row.name == "stall-after-good-polls" {
					attempts = 3 // Two status 1 answers between the timeouts, then running.
				}
				// dupe:allow "COMPLETED", the step status literal the delay row above also compares
				if initial.Status != "COMPLETED" || initial.PINERetries != 2 || initial.LaunchVerifyAttempts != attempts {
					t.Fatalf("launch verify %s did not outlast its timed-out status reads: %+v", row.name, initial)
				}
			case "stall-past-window", "stall-past-deadline":
				retries := 1
				if row.name == "stall-past-deadline" {
					retries = 0
				}
				timedOut := strings.HasPrefix(initial.Reason, probeObservationPINEUnreachable+": incomplete probe packet: ") && strings.HasSuffix(initial.Reason, "i/o timeout")
				if initial.Status != "UNKNOWN" || !timedOut || initial.PINERetries != retries || initial.LaunchVerifyAttempts != 0 {
					t.Fatalf("launch verify %s refusal differs: %+v", row.name, initial)
				}
			}
		}
	})
	t.Run("baseline", func(t *testing.T) {
		// Exercise split ownership with only our known fixture PID, never host enumeration.
		for _, controllerLoss := range []bool{false, true} {
			fixtureProject := t.TempDir()
			fixtureRoot := filepath.Join(fixtureProject, "generated", "s")
			xdg := filepath.Join(fixtureRoot, "xdg")
			dataRoot := filepath.Join(fixtureRoot, "profile", "PCSX2")
			cardPath := filepath.Join(dataRoot, "memcards", "probe-slot1.ps2")
			isoPath := filepath.Join(fixtureProject, "generated", "work", "fixture.iso")
			for _, directory := range []string{xdg, filepath.Join(fixtureRoot, "receipts"), filepath.Dir(cardPath), filepath.Join(dataRoot, "bios"), filepath.Join(dataRoot, "snaps"), filepath.Dir(isoPath)} {
				if err := os.MkdirAll(directory, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(cardPath, []byte(fixture.SourceCard), 0600); err != nil {
				t.Fatal(err)
			}
			iso, err := os.ReadFile(profile.Inputs["iso"].Path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(isoPath, iso, 0400); err != nil {
				t.Fatal(err)
			}
			controllerRead, controllerWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer controllerRead.Close()
			defer controllerWrite.Close()
			launcher := exec.Command(executable, profile.ProgramArgs...)
			launcher.Args[0] = "controlled-launcher"
			launcher.Args = append(launcher.Args, "-batch", "-datapath", filepath.Join(fixtureRoot, "profile"), "-logfile", filepath.Join(fixtureRoot, "profile", "emulog.txt"), isoPath)
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "DOKAPON_PROBE_SESSION_ROOT=") && !strings.HasPrefix(entry, "DOKAPON_PROBE_FIXTURE_ROLE=") && !strings.HasPrefix(entry, "XDG_RUNTIME_DIR=") {
					launcher.Env = append(launcher.Env, entry)
				}
			}
			launcher.Env = append(launcher.Env, "DOKAPON_PROBE_SESSION_ROOT="+fixtureRoot, "DOKAPON_PROBE_FIXTURE_ROLE=launcher", "XDG_RUNTIME_DIR="+xdg)
			launcher.ExtraFiles = []*os.File{controllerRead}
			launcher.Stdout, launcher.Stderr = os.Stdout, os.Stderr
			if err := launcher.Start(); err != nil {
				t.Fatal(err)
			}
			defer launcher.Wait()
			defer launcher.Process.Kill()
			_ = controllerRead.Close()
			var witness struct {
				LauncherPID int      `json:"launcher_pid"`
				NativePID   int      `json:"native_pid"`
				NativeArgs  []string `json:"native_args"`
			}
			var launcherIdentity ProbeProcessRecord
			var candidates, uncertain []ProbeProcessRecord
			var selectionErr error
			ready := false
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				launcherIdentity, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_launcher"}, launcher.Process.Pid, nil, profile.Program.SHA256)
				data, readErr := os.ReadFile(probeFixtureSidePath(fixtureRoot, "launcher-native.json"))
				if err == nil && slices.Equal(launcherIdentity.Cmdline, launcher.Args) && readErr == nil && json.Unmarshal(data, &witness) == nil && witness.NativePID > 0 {
					candidates, uncertain, selectionErr = selectProbeProcesses(ProbeMemoryRuntime{Provenance: "owned_flatpak", Root: fixtureRoot}, []int{witness.NativePID}, profile.Program.SHA256, witness.NativeArgs, launcherIdentity.Starttime)
					if selectionErr == nil && len(candidates) == 1 && len(uncertain) == 0 && candidates[0].PINESocket == filepath.Join(xdg, "pcsx2.sock") {
						childData, readErr := os.ReadFile(probeFixtureSidePath(fixtureRoot, fmt.Sprintf("child-evidence-%d.json", witness.NativePID)))
						socket, socketErr := os.Lstat(candidates[0].PINESocket)
						if readErr == nil && json.Valid(childData) && socketErr == nil && socket.Mode()&os.ModeSocket != 0 {
							ready = true
							break
						}
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !ready || err != nil || selectionErr != nil || len(candidates) != 1 || len(uncertain) != 0 || witness.LauncherPID != launcher.Process.Pid || witness.NativePID == witness.LauncherPID || !slices.Equal(launcherIdentity.Cmdline, launcher.Args) {
				t.Fatalf("controlled split ownership ready=%t launcher=%+v expected=%q witness=%+v candidates=%+v uncertain=%+v %v %v", ready, launcherIdentity, launcher.Args, witness, candidates, uncertain, err, selectionErr)
			}
			native := candidates[0]
			expectedArgs := append([]string{"pcsx2-fixture"}, profile.ProgramArgs...)
			expectedArgs = append(expectedArgs, "-batch", "-datapath", filepath.Join(fixtureRoot, "profile"), "-logfile", filepath.Join(fixtureRoot, "profile", "emulog.txt"), isoPath)
			if native.PINESocket != filepath.Join(xdg, "pcsx2.sock") || len(native.EnvironmentSHA256) != 64 || !slices.Equal(native.Cmdline, expectedArgs) {
				t.Fatal("native endpoint/argv did not come from the private process", native)
			}
			for _, mismatch := range []string{"argv", "starttime"} {
				args, notBefore := expectedArgs, launcherIdentity.Starttime
				if mismatch == "argv" {
					args = launcher.Args
				} else {
					notBefore = native.Starttime + 1
				}
				matched, refused, err := selectProbeProcesses(ProbeMemoryRuntime{Provenance: "owned_flatpak", Root: fixtureRoot}, []int{native.PID}, profile.Program.SHA256, args, notBefore)
				if err == nil || len(matched) != 0 || len(refused) != 1 || refused[0].PID != native.PID {
					t.Fatal("native identity mismatch accepted", mismatch, matched, refused, err)
				}
			}
			synthetic := ProbeLifecycleProcesses{Launched: true, Native: &native}
			if _, err := terminateProbeProcesses(&synthetic, ProbeMemoryRuntime{Provenance: "synthetic_flatpak", Root: fixtureRoot}, profile.Program.SHA256, time.Second, nil); err == nil || synthetic.CleanupAttempts != 0 {
				t.Fatal("synthetic facts reached signaling", err)
			}
			childData, err := os.ReadFile(probeFixtureSidePath(fixtureRoot, fmt.Sprintf("child-evidence-%d.json", native.PID)))
			var nativeWitness struct {
				PID         int
				Argv        []string
				LauncherPID int `json:"launcher_pid"`
			}
			if err != nil || json.Unmarshal(childData, &nativeWitness) != nil || nativeWitness.PID != native.PID || nativeWitness.LauncherPID != launcherIdentity.PID || !slices.Equal(nativeWitness.Argv, expectedArgs) {
				t.Fatal("independent native child witness differs", string(childData), err)
			}
			if err := os.WriteFile(filepath.Join(fixtureRoot, "release-launcher"), []byte("release"), 0600); err != nil {
				t.Fatal(err)
			}
			deadline = time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				_, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_launcher"}, launcherIdentity.PID, &launcherIdentity, profile.Program.SHA256)
				if errors.Is(err, os.ErrProcessDone) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !errors.Is(err, os.ErrProcessDone) {
				t.Fatal("launcher did not exit independently", err)
			}
			if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_flatpak"}, native.PID, &native, profile.Program.SHA256); err != nil {
				t.Fatal("native did not survive launcher exit", err)
			}
			fixtureProfile := profile
			fixtureProfile.Root = fixtureRoot
			fixtureProfile.Flatpak = &ProbeFlatpakLaunch{Launcher: profile.Program, LauncherArgs: profile.ProgramArgs, ProjectRoot: fixtureProject, RuntimeArgv0: expectedArgs[0]}
			fixtureProfile.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				fixtureProfile.Inputs[role] = input
			}
			fixtureProfile.Inputs["iso"] = RegistryInput{Path: isoPath, Size: int64(len(iso)), SHA256: fmt.Sprintf("%x", sha256.Sum256(iso))}
			epoch := 0
			native.Session, native.Profile, native.ISO, native.ISOSHA256, native.Epoch = fixtureProfile.Session, filepath.Join(fixtureRoot, "profile"), isoPath, fixtureProfile.Inputs["iso"].SHA256, &epoch
			view := ProbeProfileRecord{Datapath: native.Profile, DataRoot: dataRoot, SourceSettings: profile.Inputs["settings"].Path, SourceSettingsSHA256: profile.Inputs["settings"].SHA256, SourceCard: profile.Inputs["card"].Path, SourceCardSHA256: profile.Inputs["card"].SHA256, Card: cardPath, CardInitialSHA256: profile.Inputs["card"].SHA256, BIOS: filepath.Join(dataRoot, "bios", filepath.Base(profile.Inputs["bios"].Path))}
			// Literal startup scaffolding admits this reader test, not a Flatpak boot.
			directories := map[string]string{"DataRoot": dataRoot, "BIOS": filepath.Join(dataRoot, "bios"), "Snapshots": filepath.Join(dataRoot, "snaps"), "MemoryCards": filepath.Join(dataRoot, "memcards")}
			var startupLog strings.Builder
			for _, label := range []string{"DataRoot", "BIOS", "Snapshots", "MemoryCards"} {
				fmt.Fprintf(&startupLog, "%s Directory: %s\n", label, directories[label])
			}
			log := RegistryInput{Path: filepath.Join(fixtureRoot, "startup-epoch-0.log"), Size: int64(startupLog.Len()), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(startupLog.String())))}
			if err := os.WriteFile(log.Path, []byte(startupLog.String()), 0400); err != nil {
				t.Fatal(err)
			}
			startup, _ := json.Marshal(map[string]any{"epoch": epoch, "native": native, "launcher": launcherIdentity, "directories": directories, "log": log})
			startupInput := RegistryInput{Path: filepath.Join(fixtureRoot, "startup-epoch-0.json"), Size: int64(len(startup)), SHA256: fmt.Sprintf("%x", sha256.Sum256(startup))}
			if err := os.WriteFile(startupInput.Path, startup, 0400); err != nil {
				t.Fatal(err)
			}
			facts := fixtureProfile
			facts.Requests = nil
			factsRaw, _ := json.Marshal(facts)
			step := ProbeLifecycleStep{ProfileSHA256: fmt.Sprintf("%x", sha256.Sum256(factsRaw)), Request: fixtureProfile.Requests[0], Status: "COMPLETED", Epoch: epoch, Owned: &native, Launcher: &launcherIdentity, Startup: &startupInput, Effects: fixture.ExpectedEffects[0]}
			viewRaw, _ := json.Marshal(view)
			ownedRaw, _ := json.Marshal(native)
			observed, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_flatpak"}, native.PID, &native, profile.Program.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			admission, _ := json.Marshal(ProbeRecordBundle{Version: 1, SourceSchema: "go-probe-records-v1", SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", ProjectRoot: fixtureRoot, WorkingDirectory: fixtureRoot, RunRoot: fixtureRoot, Context: "owned_go", Records: []ProbeRecord{{Role: "profile", Data: viewRaw}, {Role: "owned", Data: ownedRaw}}, AfterProcess: &observed, GoOwner: &ProbeGoOwner{Profile: fixtureProfile, Step: step, CardSHA256: profile.Inputs["card"].SHA256}})
			evidence := RegistryInput{Path: filepath.Join(fixtureRoot, "records.json"), Size: int64(len(admission)), SHA256: fmt.Sprintf("%x", sha256.Sum256(admission))}
			if err := os.WriteFile(evidence.Path, admission, 0600); err != nil {
				t.Fatal(err)
			}
			opcode, address := uint8(2), uint32(0x56a800)
			memoryPlan, _ := json.Marshal(ProbeMemoryBundle{Version: 1, SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", Admission: admission, BuildSHA256: profile.Program.SHA256, Requests: []ProbeMemoryRequest{{ID: "story", Opcode: &opcode, Address: &address}}, Decoders: []ProbeMemoryDecoder{{ID: "story", Kind: "scalar", Requests: []string{"story"}}}})
			memoryRuntime, _ := json.Marshal(ProbeMemoryRuntime{Provenance: "owned_go", Root: fixtureRoot, TimeoutMS: 1000, Evidence: &evidence})
			read, err := readProbeMemory(memoryPlan, memoryRuntime)
			if err != nil || !read.ProcessGuarded || read.Provenance != "owned_go" || len(read.Observations) != 1 || read.Observations[0].Value != 1 {
				t.Fatal("owned namespace reader failed after launcher exit", read, err)
			}
			heldSocket := native.PINESocket + ".held"
			if err := os.Rename(native.PINESocket, heldSocket); err != nil {
				t.Fatal(err)
			}
			wrongPeer, err := net.ListenUnix("unix", &net.UnixAddr{Name: native.PINESocket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			_, peerErr := readProbeMemory(memoryPlan, memoryRuntime)
			_ = wrongPeer.Close()
			restoreErr := os.Rename(heldSocket, native.PINESocket)
			if peerErr == nil || peerErr.Error() != "probe socket peer is not the exact owned process" || restoreErr != nil {
				t.Fatal("owned namespace peer mismatch accepted", peerErr, restoreErr)
			}
			state := ProbeLifecycleProcesses{Command: launcher, Launcher: &launcherIdentity, Native: &native, Candidates: candidates, Launched: true}
			if state.NativeExited || state.LauncherReaped {
				t.Fatal("launcher exit prematurely granted cleanup completion")
			}
			if controllerLoss {
				_ = controllerWrite.Close()
				deadline = time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					_, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_flatpak"}, native.PID, &native, profile.Program.SHA256)
					if errors.Is(err, os.ErrProcessDone) {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if !errors.Is(err, os.ErrProcessDone) {
					t.Fatal("native ignored original controller loss", err)
				}
				// Recovery may retain only the unreaped launcher after native exit is proved.
				state.Native, state.Candidates, state.NativeExited = nil, nil, true
				if state.Command == nil || state.LauncherReaped {
					t.Fatal("partial cleanup lost the remaining launcher")
				}
			}
			exitedBefore, err := terminateProbeProcesses(&state, ProbeMemoryRuntime{Provenance: "owned_flatpak", Root: fixtureRoot}, profile.Program.SHA256, 5*time.Second, nil)
			if err != nil || exitedBefore || !state.NativeExited || !state.LauncherReaped || state.Command != nil || state.Native != nil || len(state.Candidates) != 0 {
				t.Fatalf("split cleanup incomplete: %+v before=%t %v", state, exitedBefore, err)
			}
			expectedCard := []byte(fixture.SourceCard)
			if !controllerLoss {
				expectedCard[0]++
			}
			card, err := os.ReadFile(cardPath)
			if err != nil || !bytes.Equal(card, expectedCard) {
				t.Fatal("card readback before confirmed native exit/launcher disposal differs", string(card), err)
			}
			if _, err := terminateProbeProcesses(&state, ProbeMemoryRuntime{Provenance: "owned_flatpak", Root: fixtureRoot}, profile.Program.SHA256, time.Second, nil); err != nil || state.CleanupAttempts != 1 {
				t.Fatal("confirmed cleanup was not idempotent", err)
			}
			_ = controllerWrite.Close()
			t.Logf("split fixture controller_loss=%t launcher=%d native=%d native_exited=%t launcher_reaped=%t card_sha256=%x", controllerLoss, launcherIdentity.PID, native.PID, state.NativeExited, state.LauncherReaped, sha256.Sum256(card))
		}
		// The fixture requests are the smoke's notice, warm and cold, so the run
		// is a smoke segment (the warm-from-a-boot-screen rules).
		smokeTag := &ProbeSegmentTag{ID: "L-1", Kind: "smoke", Platform: probeHostOS}
		// The tag stays on this subtest's run only: later subtests copy profile.
		profile.Segment = smokeTag
		defer func() { profile.Segment = nil }()
		requestRaw, _ := json.Marshal(profile)
		report, err := runProbeLifecycle(requestRaw, time.Now())
		var failedExpected struct {
			InitialStatus string `json:"initial_status"`
			InitialReason string `json:"initial_reason"`
			StopStatus    string `json:"stop_status"`
			PostStopCard  string `json:"post_stop_card"`
		}
		if json.Unmarshal(fields["failed_ready"], &failedExpected) != nil {
			t.Fatal("failed-ready pre-output oracle")
		}
		failedProfile := profile
		failedProfile.Root = privateProbeTestRoot(t)
		failedProfile.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "failed-ready")
		failedProfile.Requests = []ProbeLifecycleRequest{fixture.Requests[0], fixture.Requests[len(fixture.Requests)-1]}
		failedProfile.ReadyTimeoutMS = 200
		failedRaw, _ := json.Marshal(failedProfile)
		failedReport, failedErr := runProbeLifecycle(failedRaw, time.Now())
		for _, outcome := range []ProbeLifecycleReport{report, failedReport} {
			for _, step := range outcome.Steps {
				if strings.HasPrefix(step.Reason, "launched child identity differs") {
					for _, childRoot := range []string{root, failedProfile.Root} {
						log, _ := os.ReadFile(filepath.Join(childRoot, "child-epoch-0.log"))
						t.Logf("controlled child startup log: %s", log)
					}
				}
			}
		}
		// Cleanup only our controlled test executable if a regression left it alive.
		// It never targets a shared emulator or adopts another process.
		for _, step := range append(slices.Clone(report.Steps), failedReport.Steps...) {
			if step.Owned != nil {
				if _, observeErr := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, profile.Program.SHA256); observeErr == nil {
					reapProbeTestProcess(step.Owned.PID)
				}
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		if failedErr != nil || failedReport.Status != "INCOMPLETE" || len(failedReport.Steps) != 2 {
			t.Fatalf("failed-ready outcome: %+v %v", failedReport, failedErr)
		}
		if failedReport.Steps[0].Status != failedExpected.InitialStatus || failedReport.Steps[0].Reason != failedExpected.InitialReason || failedReport.Steps[1].Status != failedExpected.StopStatus || !reflect.DeepEqual(failedReport.Steps[1].Effects, []string{"terminate", "flush"}) || failedReport.Steps[1].CardAfter != fmt.Sprintf("%x", sha256.Sum256([]byte(failedExpected.PostStopCard))) {
			t.Errorf("safe stop after failed-ready: %+v", failedReport)
		}
		// The smoke's warm and notice rules on the notice child. A reset from the
		// notice (608) is proved by the reboot's cleared mode word; a reset tap
		// that does not reset while the movie moves on to the title is refused, as
		// is a notice tap with no notice up (and no Cross is sent). A session that
		// is not a smoke, with or without a scenario, keeps the saved-card UI rule.
		timedOut, savedCard := "owned boot/quiescence observation timed out", "warm reset requires the saved-card UI"
		for _, row := range []struct {
			name, reason string
			segment      *ProbeSegmentTag
			scenario     *ProbeScenarioSpec
			args         []string
			operations   []string
		}{
			{name: "reset from the notice", segment: smokeTag, operations: []string{"initial", "warm", "stop"}},
			{name: "ignored reset", reason: timedOut, segment: smokeTag, args: []string{"reset-ignored"}, operations: []string{"initial", "dismiss-notice", "warm", "stop"}},
			{name: "no notice to dismiss", reason: timedOut, segment: smokeTag, args: []string{"boot-movie"}, operations: []string{"initial", "dismiss-notice", "stop"}},
			{name: "not a smoke", reason: savedCard, operations: []string{"initial", "warm", "stop"}},
			{name: "scenario at the notice", reason: savedCard, scenario: &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 1000, MaxUIReads: 64}, operations: []string{"initial", "warm", "stop"}},
		} {
			bare := profile
			bare.Root, bare.Segment, bare.Scenario = privateProbeTestRoot(t), row.segment, row.scenario
			bare.ProgramArgs = append(slices.Clone(profile.ProgramArgs), row.args...)
			bare.Requests = probeTestRequests(profile.Session, row.operations...)
			bareRaw, _ := json.Marshal(bare)
			bareReport, bareErr := runProbeLifecycle(bareRaw, time.Now())
			last := len(row.operations) - 1
			// dupe:allow the lifecycle step status, as every report check names it
			if bareErr != nil || len(bareReport.Steps) != len(row.operations) || bareReport.Steps[last].Status != "COMPLETED" {
				t.Fatalf("%s: %+v %v", row.name, bareReport, bareErr)
			}
			tested := bareReport.Steps[last-1]
			switch {
			case row.reason != "" && tested.Reason != row.reason:
				t.Errorf("%s: %s must be refused with %q: %+v", row.name, tested.Request.Operation, row.reason, tested)
			case row.reason == "" && (tested.Reason != "" || tested.WidthBefore == nil || *tested.WidthBefore != 608 || tested.WidthAfter == nil || *tested.WidthAfter != 608):
				t.Errorf("%s: the reset from the notice was not proved: %+v", row.name, tested)
			}
			events, _ := os.ReadFile(filepath.Join(bare.Root, "pad-events.bin"))
			if row.name == "no notice to dismiss" && probeTestPadPresses(events, 304) != 0 {
				t.Errorf("%s: Cross was sent with no notice up", row.name)
			}
		}
		if len(report.Steps) != len(fixture.ExpectedStatus) {
			t.Fatalf("steps: %+v", report)
		}
		for index, step := range report.Steps {
			if step.Status != fixture.ExpectedStatus[index] || step.Epoch != fixture.ExpectedEpoch[index] || step.Reason != fixture.ExpectedReasons[index] || !reflect.DeepEqual(step.Effects, fixture.ExpectedEffects[index]) {
				t.Errorf("step%d: %+v", index, step)
			}
		}
		if report.Status != "INCOMPLETE" || !report.Steps[1].Replayed {
			t.Errorf("explicit refusals/replay lost: %+v", report)
		}
		first, notice, warm, cold, stop := report.Steps[0], report.Steps[2], report.Steps[3], report.Steps[4], report.Steps[7]
		if first.Owned == nil || warm.Owned == nil || cold.Owned == nil {
			t.Fatalf("missing actual ownership: %+v", report)
		}
		if first.Owned.PID != warm.Owned.PID || first.Owned.Starttime != warm.Owned.Starttime || first.Owned.PID == cold.Owned.PID {
			t.Error("warm/cold process distinction")
		}
		if first.WidthAfter == nil || *first.WidthAfter != 608 || notice.WidthAfter == nil || *notice.WidthAfter != 588 || warm.WidthBefore == nil || *warm.WidthBefore != 588 || warm.WidthAfter == nil || *warm.WidthAfter != 608 {
			t.Error("boot/saved/reset width observations")
		}
		if cold.CardBefore != fmt.Sprintf("%x", sha256.Sum256([]byte(fixture.SourceCard))) || cold.CardAfter != fmt.Sprintf("%x", sha256.Sum256([]byte(fixture.PostColdCard))) || stop.CardBefore != cold.CardAfter || stop.CardAfter != fmt.Sprintf("%x", sha256.Sum256([]byte(fixture.PostStopCard))) {
			t.Errorf("changed postflush hashes: cold%+v stop%+v", cold, stop)
		}
		for role, input := range profile.Inputs {
			data, err := os.ReadFile(input.Path)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != input.SHA256 {
				t.Errorf("source%s changed", role)
			}
		}
		for _, owned := range []*ProbeProcessRecord{first.Owned, cold.Owned} {
			data, err := os.ReadFile(probeFixtureSidePath(root, fmt.Sprintf("child-evidence-%d.json", owned.PID)))
			if err != nil {
				t.Fatal(err)
			}
			var child struct {
				PID           int
				Argv, Pending []string
			}
			if json.Unmarshal(data, &child) != nil || child.PID != owned.PID || !reflect.DeepEqual(child.Argv, owned.Cmdline) || !slices.Contains(child.Pending, map[bool]string{false: "1-initial-02-launch.pending.json", true: "4-cold-03-launch.pending.json"}[owned.PID == cold.Owned.PID]) {
				t.Errorf("pre-effect child witness: %s", data)
			}
		}
		entries, err := os.ReadDir(filepath.Join(root, "receipts"))
		if err != nil {
			t.Fatal(err)
		}
		// dupe:allow the fixture's durable receipt count
		if len(entries) != 40 {
			t.Errorf("durable receipt count%d want40", len(entries))
		}
		var completeCount, pendingCount int
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".pending.json") {
				pendingCount++
				paired := strings.TrimSuffix(entry.Name(), ".pending.json") + ".complete.json"
				if _, err := os.Stat(filepath.Join(root, "receipts", paired)); err != nil {
					t.Error(err)
				}
			}
			if strings.HasSuffix(entry.Name(), ".complete.json") {
				completeCount++
			}
		}
		// dupe:allow the fixture's durable effect counts
		if pendingCount != 17 || completeCount != 22 {
			t.Errorf("durable effects%d/%d", pendingCount, completeCount)
		}
		beforeEntries := len(entries)
		replay, err := runProbeLifecycle(requestRaw, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for index, step := range replay.Steps {
			if fixture.ExpectedStatus[index] == "COMPLETED" && !step.Replayed {
				t.Errorf("not replay%d: %+v", index, step)
			}
		}
		entries, _ = os.ReadDir(filepath.Join(root, "receipts"))
		if len(entries) != beforeEntries {
			t.Error("replay created effects")
		}
		// A continuation carries every durable nonce (the root rebuild), so the
		// warm whose effect crashed follows the whole replayed list, and a
		// bounded slice still ends with a stop. The stop after the ambiguous
		// warm must neither complete nor run an effect.
		pendingRequest := probeTestRequest(profile.Session, 6, "warm")
		pendingRequestRaw, _ := json.Marshal(pendingRequest)
		pendingEffect, _ := json.Marshal(ProbeLifecycleEffect{Version: 1, Session: profile.Session, Segment: profile.Segment, Nonce: "6-warm", RequestSHA256: fmt.Sprintf("%x", sha256.Sum256(pendingRequestRaw)), Action: "quiescent", Phase: "pending"})
		// dupe:allow the private file mode every receipt uses
		if err := os.WriteFile(probeTestReceiptPath(root, "6-warm-00-quiescent.pending.json"), pendingEffect, 0600); err != nil {
			t.Fatal(err)
		}
		profile.Requests = append(slices.Clone(fixture.Requests), pendingRequest, probeTestRequest(profile.Session, 7, "stop"))
		pendingRaw, _ := json.Marshal(profile)
		pendingReport, err := runProbeLifecycle(pendingRaw, time.Now())
		pendingIndex := len(fixture.Requests)
		if err != nil || len(pendingReport.Steps) != pendingIndex+2 || pendingReport.Steps[pendingIndex].Status != "UNKNOWN" || pendingReport.Steps[pendingIndex].Reason != "durable pending effect prevents replay" || !pendingReport.Steps[1].Replayed {
			t.Fatalf("pending cannot retry: %+v %v", pendingReport, err)
		}
		stopEffects, _ := filepath.Glob(probeTestReceiptPath(root, "7-stop*"))
		if stop := pendingReport.Steps[pendingIndex+1]; stop.Status == "COMPLETED" || len(stopEffects) != 0 {
			t.Errorf("stop after an ambiguous warm ran: %s %q effects=%v", stop.Status, stop.Reason, stopEffects)
		}
		// C-global source/header oracle comparisons use only an owned event file.
		for _, row := range []struct {
			Extent      int64
			SocketFault string
		}{{}, {Extent: 48}, {Extent: 96}, {SocketFault: "removed"}, {SocketFault: "replaced"}} {
			extent := row.Extent
			padRoot := privateProbeTestRoot(t)
			ctx, cancel := context.WithCancel(context.Background())
			ready, done := make(chan error, 1), make(chan error, 1)
			var removed ProbeArtifactClaim
			go serveProbePad(ctx, ProbePadSpec{Root: padRoot, Backend: "event-sink", MaxEventBytes: extent}, ready, done, &removed)
			if err := <-ready; err != nil {
				cancel()
				t.Fatal(err)
			}
			socketPath := filepath.Join(padRoot, "pad.sock")
			socketInfo, err := os.Lstat(socketPath)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			commands := []string{"tap CROSS 0.01", "tap UP 0.01", "tap L2 0.01", "tap CROSS NaN"}
			if extent != 0 {
				commands = []string{"tap GUIDE 0.01"}
			}
			for index, command := range commands {
				connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(padRoot, "pad.sock"), Net: "unix"})
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				_, err = io.WriteString(connection, command)
				if err == nil {
					err = connection.CloseWrite()
				}
				ack, readErr := io.ReadAll(io.LimitReader(connection, 257))
				_ = connection.Close()
				expected := "ok\n"
				if index == 3 {
					expected = "err invalid owned pad command\n"
				}
				if extent == 48 {
					expected = "err input extent refused\n"
				}
				if err != nil || readErr != nil || string(ack) != expected {
					t.Errorf("pad command%s %q %v %v", command, ack, err, readErr)
				}
			}
			if row.SocketFault != "" {
				if err := os.Remove(socketPath); err != nil {
					cancel()
					t.Fatal(err)
				}
				if row.SocketFault == "replaced" {
					if err := os.WriteFile(socketPath, []byte("foreign"), 0600); err != nil {
						cancel()
						t.Fatal(err)
					}
				}
			}
			cancel()
			padErr := <-done
			if row.SocketFault != "" {
				if padErr == nil || removed.ExpectedInfo != nil {
					t.Fatal("foreign/missing socket produced an owned unlink witness", row.SocketFault, padErr)
				}
			} else if removed.ExpectedInfo == nil || !os.SameFile(socketInfo, removed.ExpectedInfo) || removed.Path != socketPath || removed.ID != "native:"+socketPath || removed.Class != probeArtifactNative {
				t.Fatal("actual pad cleanup did not bind its removed inode", padErr, removed)
			} else if extent == 48 {
				if padErr == nil || padErr.Error() != "owned pad command and release headroom exceed its reservation" {
					t.Fatal("insufficient GUIDE down/up extent did not refuse before input", padErr)
				}
			} else if padErr != nil {
				t.Fatal(padErr)
			}
			events, err := os.ReadFile(filepath.Join(padRoot, "pad-events.bin"))
			if err != nil {
				t.Fatal(err)
			}
			if extent == 0 && len(events) != 288 {
				t.Fatalf("event bytes%d", len(events))
			}
			if extent == 0 {
				for index, expected := range []string{fixture.PadEventsSHA, fixture.PadHatSHA, fixture.PadTriggerSHA} {
					if fmt.Sprintf("%x", sha256.Sum256(events[index*96:(index+1)*96])) != expected {
						t.Errorf("independent ABI event%d mismatch", index)
					}
				}
			} else if extent == 48 {
				if len(events) != 0 {
					t.Fatal("48-byte extent emitted GUIDE down or cleanup input before refusal", len(events))
				}
			} else if len(events) != 96 || binary.LittleEndian.Uint16(events[16:]) != 1 || binary.LittleEndian.Uint16(events[18:]) != 316 || binary.LittleEndian.Uint32(events[20:]) != 1 || binary.LittleEndian.Uint16(events[64:]) != 1 || binary.LittleEndian.Uint16(events[66:]) != 316 || binary.LittleEndian.Uint32(events[68:]) != 0 {
				t.Fatal("96-byte extent did not complete GUIDE down/up and clear held state within cap", len(events))
			}
			metadata, err := os.ReadFile(filepath.Join(padRoot, "pad-device.json"))
			if err != nil {
				t.Fatal(err)
			}
			var device struct {
				Setup string `json:"setup_hex"`
				Axes  string `json:"axes_hex"`
			}
			if json.Unmarshal(metadata, &device) != nil {
				t.Fatal("pad metadata")
			}
			for encoded, expected := range map[string]string{device.Setup: fixture.PadSetupSHA, device.Axes: fixture.PadAxesSHA} {
				data, err := hex.DecodeString(encoded)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != expected {
					t.Error("primary-header setup/axis oracle mismatch")
				}
			}
			if row.SocketFault == "replaced" {
				data, err := os.ReadFile(socketPath)
				if err != nil || string(data) != "foreign" {
					t.Fatal("foreign replacement was changed by cleanup", err)
				}
			} else if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
				t.Error("owned pad socket survived cleanup")
			}
		}
		var cadence struct {
			Prefixes []struct {
				Seed      string `json:"seed_uint64_decimal"`
				Count     int
				Intervals []int
				Next      int
			}
			Long struct {
				Seed      string `json:"seed_uint64_decimal"`
				Count     int
				Intervals []int
				Next      int
				SHA       string `json:"uint32_le_sha256"`
			} `json:"long_stream"`
		}
		cadenceRaw, err := os.ReadFile("testdata/probe-checkpoint-intervals.json")
		if err != nil || json.Unmarshal(cadenceRaw, &cadence) != nil {
			t.Fatal("independent cadence fixture", err)
		}
		for _, sample := range cadence.Prefixes {
			seed, err := strconv.ParseUint(sample.Seed, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			got, err := probeCheckpointIntervals(seed, sample.Count+1)
			if err != nil || len(got) != sample.Count+1 || !reflect.DeepEqual(got[:sample.Count], sample.Intervals) || got[sample.Count] != sample.Next {
				t.Fatalf("CPython prefix%s: %v %v", sample.Seed, got, err)
			}
		}
		longSeed, err := strconv.ParseUint(cadence.Long.Seed, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		long, err := probeCheckpointIntervals(longSeed, cadence.Long.Count+1)
		if err != nil || len(long) != 701 {
			t.Fatal("long cadence", err)
		}
		encodedIntervals := make([]byte, cadence.Long.Count*4)
		for index, value := range long[:cadence.Long.Count] {
			binary.LittleEndian.PutUint32(encodedIntervals[index*4:], uint32(value))
		}
		if !reflect.DeepEqual(long[:cadence.Long.Count], cadence.Long.Intervals) || long[cadence.Long.Count] != cadence.Long.Next || fmt.Sprintf("%x", sha256.Sum256(encodedIntervals)) != cadence.Long.SHA {
			t.Fatal("independent twist/rejection/continuation cadence")
		}
		for _, count := range []int{-1, 4097} {
			if _, err := probeCheckpointIntervals(0, count); err == nil {
				t.Error("unbounded cadence count admitted")
			}
		}
		var policyFixture struct {
			Policy ProbeLifecyclePolicy `json:"go_policy"`
			Cases  []struct {
				ID, Child            string
				Operations, Statuses []string
				Samples              int    `json:"watch_samples"`
				Repeated             int    `json:"watch_repeated"`
				Warning              bool   `json:"watch_warning"`
				Outcome              string `json:"watch_outcome"`
				Skips                []string
				Taps                 int  `json:"l3_taps"`
				Replay               bool `json:"last_stop_replay"`
				Recoveries           int  `json:"recovery_attempts"`
				MaxRecoveries        int  `json:"max_recoveries"`
			}
		}
		policyRaw, err := os.ReadFile("testdata/probe-lifecycle-policy.json")
		if err != nil || json.Unmarshal(policyRaw, &policyFixture) != nil {
			t.Fatal("source policy fixture", err)
		}
		var actionFacts struct {
			Source struct {
				PollMS   int `json:"poll_ms"`
				Warn     int `json:"warn_repeats"`
				Terminal int `json:"terminal_repeats"`
			} `json:"watch_source_policy"`
			Pause  string `json:"pause_command"`
			Settle int    `json:"pause_settle_ms"`
			Polls  int    `json:"status_polls"`
			PollMS int    `json:"status_poll_ms"`
		}
		// dupe:allow the action table's pinned watch and pause values
		if json.Unmarshal(probeLifecycleActions, &actionFacts) != nil || actionFacts.Source.PollMS != 1000 || actionFacts.Source.Warn != 200 || actionFacts.Source.Terminal != 1200 || actionFacts.Pause != "tap L3 0.05" || actionFacts.Settle != 50 || actionFacts.Polls != 20 || actionFacts.PollMS != 50 {
			t.Fatal("canonical source policy changed")
		}
		for _, sample := range policyFixture.Cases {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			policy := policyFixture.Policy
			if sample.MaxRecoveries > 0 {
				policy.MaxRecoveries = sample.MaxRecoveries
			}
			candidate.Policy = &policy
			childArg := sample.Child
			if childArg == "watch-exit" {
				childArg += "=" + filepath.Join(t.TempDir(), "exited")
			}
			candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), childArg)
			candidate.Requests = nil
			lastStop := ""
			for index, operation := range sample.Operations {
				nonce := fmt.Sprintf("%d-%s", index+1, operation)
				if operation == "stop" {
					if sample.Replay && index == len(sample.Operations)-1 {
						nonce = lastStop
					} else {
						lastStop = nonce
					}
				}
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: nonce})
			}
			input, _ := json.Marshal(candidate)
			outcome, err := runProbeLifecycle(input, time.Now())
			for _, step := range outcome.Steps {
				if step.Owned != nil {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, candidate.Program.SHA256); err == nil {
						reapProbeTestProcess(step.Owned.PID)
					}
				}
			}
			if err != nil || len(outcome.Steps) != len(sample.Statuses) {
				t.Fatalf("%s: %+v %v", sample.ID, outcome, err)
			}
			for index, step := range outcome.Steps {
				if step.Status != sample.Statuses[index] {
					t.Errorf("%s step%d: %+v", sample.ID, index, step)
				}
				if step.Status == "UNKNOWN" && step.Reason == "" {
					t.Error("unknown reason lost")
				}
			}
			if sample.Replay && !outcome.Steps[len(outcome.Steps)-1].Replayed {
				t.Error("completed safe stop repeated")
			}
			if sample.Samples > 0 {
				for _, step := range outcome.Steps {
					if step.Request.Operation == "watch" {
						if step.Samples != sample.Samples || step.Repeated != sample.Repeated || step.Warning != sample.Warning || step.WatchOutcome != sample.Outcome || !reflect.DeepEqual(step.Skips, sample.Skips) {
							t.Errorf("%s typed watch %+v", sample.ID, step)
						}
					}
				}
			}
			if sample.ID == "advance" {
				paused, resumed := outcome.Steps[1], outcome.Steps[2]
				if paused.VMStatusBefore == nil || *paused.VMStatusBefore != 0 || paused.VMStatusAfter == nil || *paused.VMStatusAfter != 1 || resumed.VMStatusBefore == nil || *resumed.VMStatusBefore != 1 || resumed.VMStatusAfter == nil || *resumed.VMStatusAfter != 0 || paused.Owned.PID != resumed.Owned.PID {
					t.Error("guarded same-owner pause/unpause")
				}
			}
			if sample.Recoveries > 0 && sample.ID != "process-exit-recovery-budget" {
				if !outcome.Steps[2].ExitedBeforeStop || !outcome.Steps[5].ExitedBeforeStop || outcome.Steps[3].RecoveryAttempts != 1 || outcome.Steps[3].Epoch != 1 {
					t.Errorf("crash disposal/recovery budget: %+v", outcome)
				}
				if sample.ID == "crash-recovery-budget" && outcome.Steps[6].Reason != "explicit Go recovery budget exhausted" {
					t.Errorf("recovery budget bypass: %+v", outcome)
				}
				if sample.ID == "per-epoch-recovery" && (outcome.Steps[6].RecoveryAttempts != 2 || outcome.Steps[6].Epoch != 2 || outcome.Steps[8].Reason != "recovery requires proved disposal after a read-only failure") {
					t.Errorf("prior failure reused by later epoch: %+v", outcome)
				}
			}
			if sample.ID == "process-exit-recovery-budget" {
				if !outcome.Steps[2].ExitedBeforeStop || outcome.Steps[3].RecoveryAttempts != 1 || outcome.Steps[3].Epoch != 1 || outcome.Steps[0].Owned.PID == outcome.Steps[3].Owned.PID {
					t.Errorf("process-exit disposal/recovery budget: %+v", outcome)
				}
			}
			if sample.ID == "peer-socket-substitution" {
				if data, err := os.ReadFile(filepath.Join(candidate.Root, "peer.sock")); err != nil || string(data) != "foreign replacement" {
					t.Errorf("replacement peer socket was not preserved: %q %v", data, err)
				}
			}
			events, err := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
			if err != nil {
				t.Fatal(err)
			}
			taps := probeTestPadPresses(events, 317)
			if taps != sample.Taps {
				t.Errorf("%s L3 effects%d want%d", sample.ID, taps, sample.Taps)
			}
			for role, input := range candidate.Inputs {
				content, err := os.ReadFile(input.Path)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(content)) != input.SHA256 {
					t.Errorf("%s source%s changed", sample.ID, role)
				}
			}
		}
		// Source-literal player bytes and full semantic report expectations are frozen
		// independently of this producer. IDs, epochs and PNG bytes remain real facts.
		scenarioRaw, err := os.ReadFile("testdata/probe-scenario.json")
		if err != nil {
			t.Fatal(err)
		}
		var scenarioFixture struct {
			Players []struct {
				SHA string `json:"sha256"`
			} `json:"players_before"`
			Takeover struct {
				SHA string `json:"actor0_after_sha256"`
			} `json:"takeover"`
			Handoff struct {
				Write8 string `json:"write8_hex"`
			} `json:"human_handoff"`
			InputOrder []string `json:"expected_input_order"`
			Report     struct {
				Status      string                  `json:"status"`
				Rows        []ProbeEvidenceResult   `json:"rows"`
				Checkpoints []ProbeCheckpointResult `json:"checkpoints"`
			} `json:"expected_report"`
			Refusals []struct {
				ID        string `json:"id"`
				Reason    string `json:"reason_prefix"`
				Writes    int    `json:"writes"`
				Continues bool   `json:"continues_after_acquisition"`
			} `json:"refusal_cases"`
		}
		if json.Unmarshal(scenarioRaw, &scenarioFixture) != nil || len(scenarioFixture.Players) != 4 {
			t.Fatal("source scenario oracle")
		}
		scenarioProfile := profile
		scenarioProfile.Root = privateProbeTestRoot(t)
		scenarioProfile.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-first-save")
		scenarioProfile.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "scenario", Phase: "requested", Nonce: "2-scenario"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "3-stop"}}
		glyphs := map[string]string{}
		for _, character := range "MoveInfoListHelpOptsSavFile12toanewfcm.pxrd?" {
			glyphs[strconv.Itoa(int(character))] = string(character)
		}
		glyphRaw, _ := json.Marshal(glyphs)
		glyphPath := filepath.Join(sources, "scenario-glyphmap.json")
		if err := os.WriteFile(glyphPath, glyphRaw, 0400); err != nil {
			t.Fatal(err)
		}
		scenarioProfile.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 60000, WaitTimeoutMS: 60000, MaxUIReads: 4096}
		scenarioInput, _ := json.Marshal(scenarioProfile)
		scenarioResult, scenarioErr := runProbeLifecycle(scenarioInput, time.Now())
		for _, step := range scenarioResult.Steps {
			if step.Owned != nil {
				if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, profile.Program.SHA256); err == nil {
					reapProbeTestProcess(step.Owned.PID)
				}
			}
		}
		if scenarioErr != nil || scenarioResult.Status != "COMPLETED" || len(scenarioResult.Steps) != 3 {
			t.Fatalf("first producer: %+v %v", scenarioResult, scenarioErr)
		}
		produced := scenarioResult.Steps[1]
		if produced.Status != "COMPLETED" || produced.Capture == nil || produced.Checkpoint == nil {
			t.Fatalf("first producer facts: %+v", produced)
		}
		if produced.Checkpoint.Status != scenarioFixture.Report.Status || !reflect.DeepEqual(produced.Checkpoint.Rows, scenarioFixture.Report.Rows) || !reflect.DeepEqual(produced.Checkpoint.Checkpoints, scenarioFixture.Report.Checkpoints) || len(produced.Checkpoint.CoveredAreas) != 0 || produced.Checkpoint.LiveOwnership {
			t.Errorf("save-only actual report: %+v", produced.Checkpoint)
		}
		if produced.Capture.Status != "CAPTURED" || produced.Capture.Provenance != "owned_go" || produced.Capture.MemoryBefore == nil || !produced.Capture.MemoryBefore.ProcessGuarded || len(produced.Checkpoint.Captures) != 1 || produced.Checkpoint.Captures[0].Status != "ACCEPTED" {
			t.Errorf("source capture linkage: %+v", produced.Capture)
		}
		for player, record := range produced.UI.Saved.Players {
			expected := scenarioFixture.Players[player].SHA
			if player == 0 {
				expected = scenarioFixture.Takeover.SHA
			}
			if record.RecordSHA256 != expected || record.TutorialInitializedSHA256 != expected {
				t.Errorf("player%d full source hash: %+v", player, record)
			}
		}
		longWidget := false
		for _, widget := range produced.UI.Widgets {
			if widget.Index == 19 && !widget.Unsupported && widget.Text == strings.Repeat("x", 129) {
				longWidget = true
			}
		}
		if !longWidget {
			t.Error("129-glyph source widget did not survive bounded decoder chunks")
		}
		admissionRaw, _ := os.ReadFile(filepath.Join(scenarioProfile.Root, "go-records-2-scenario.json"))
		if _, err := readProbeUI(ProbeUIPlan{Admission: admissionRaw, BuildSHA256: profile.Program.SHA256, Glyphmap: glyphRaw, TimeoutMS: 1000, MaxReads: 1}, ProbeMemoryRuntime{Provenance: "owned_go"}); err == nil || !strings.Contains(err.Error(), "budget") {
			t.Errorf("UI explicit budget refusal: %v", err)
		}
		remainingReads := 0
		if _, err := readProbeUI(ProbeUIPlan{Admission: admissionRaw, BuildSHA256: profile.Program.SHA256, Glyphmap: glyphRaw, TimeoutMS: 1000, MaxReads: 4096, RemainingReads: &remainingReads}, ProbeMemoryRuntime{Provenance: "owned_go"}); err == nil || !strings.Contains(err.Error(), "budget") || remainingReads != 0 {
			t.Errorf("UI shared budget pre-submission refusal: remaining=%d err=%v", remainingReads, err)
		}
		remainingReads = 4096
		if _, err := readProbeUI(ProbeUIPlan{Admission: admissionRaw, BuildSHA256: profile.Program.SHA256, Glyphmap: glyphRaw, TimeoutMS: 1000, MaxReads: 4096, RemainingReads: &remainingReads}, ProbeMemoryRuntime{Provenance: "owned_go"}); err == nil || remainingReads >= 4096 || remainingReads <= 0 {
			t.Errorf("UI shared budget did not consume its submitted failed phase: remaining=%d err=%v", remainingReads, err)
		}
		var inputOrder []string
		inputTrace, _ := os.ReadFile(probeFixtureSidePath(scenarioProfile.Root, "scenario-inputs.json"))
		_ = json.Unmarshal(inputTrace, &inputOrder)
		if !reflect.DeepEqual(inputOrder, scenarioFixture.InputOrder) {
			t.Errorf("source input order: %v", inputOrder)
		}
		written, _ := os.ReadFile(probeFixtureSidePath(scenarioProfile.Root, "scenario-write-count.txt"))
		guides := 0
		for _, input := range inputOrder {
			if input == "GUIDE" {
				guides++
			}
		}
		// One human handoff Write8 (actor0 0 to 1), then the one takeover.
		if string(written) != "2" || guides != 1 {
			t.Errorf("restore repeated its write or GUIDE: writes=%q inputs=%v", written, inputOrder)
		}
		handoffPacket, _ := os.ReadFile(probeFixtureSidePath(scenarioProfile.Root, "human-handoff-write.bin"))
		if hex.EncodeToString(handoffPacket) != scenarioFixture.Handoff.Write8 {
			t.Errorf("human handoff Write8 packet: %x", handoffPacket)
		}
		writePacket, _ := os.ReadFile(probeFixtureSidePath(scenarioProfile.Root, "scenario-write.bin"))
		if hex.EncodeToString(writePacket) != "0a00000004c1bf560000" {
			t.Errorf("named Write8 packet: %x", writePacket)
		}
		var captureFixture struct {
			ImageHex string `json:"image_hex"`
		}
		captureFixtureRaw, _ := os.ReadFile("testdata/probe-capture.json")
		_ = json.Unmarshal(captureFixtureRaw, &captureFixture)
		pngBytes, _ := hex.DecodeString(captureFixture.ImageHex)
		published, _ := os.ReadFile(filepath.Join(scenarioProfile.Root, "captures", produced.Capture.ImagePath))
		snapshot, _ := os.ReadFile(filepath.Join(scenarioProfile.Root, "profile", "PCSX2", "snaps", "first-save.png"))
		if !bytes.Equal(published, pngBytes) || !bytes.Equal(snapshot, pngBytes) {
			t.Error("original PNG identity/preservation")
		}
		for _, row := range []struct {
			Name, Fault, Segment        string
			Interleave, Recover, Refuse bool
		}{
			{Name: "ordinary first directory"},
			{Name: "ordinary before and after save", Interleave: true},
			{Name: "ordinary stable selector mismatch", Fault: "frame-selector-drift"},
			{Name: "ordinary unavailable then explicit recovery", Fault: "frame-no-image", Recover: true},
			{Name: "ordinary frame in a tagged segment", Segment: "cohort"},
			{Name: "refused capture (plan 1.7a)", Refuse: true},
		} {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			candidate.Scenario = nil
			candidate.ProgramArgs = slices.Clone(scenarioProfile.ProgramArgs)
			if row.Fault != "" {
				candidate.ProgramArgs = append(candidate.ProgramArgs, row.Fault)
			}
			operations := []string{"initial", "observe-frame", "stop"}
			if row.Segment != "" {
				candidate.Segment = &ProbeSegmentTag{ID: "L-CO", Kind: row.Segment, Platform: "linux"}
			}
			if row.Interleave {
				candidate.Scenario = scenarioProfile.Scenario
				operations = []string{"initial", "observe-frame", "scenario", "observe-frame", "stop"}
			}
			if row.Recover {
				candidate.Policy = &ProbeLifecyclePolicy{PollMS: 1, WarnRepeats: 1, TerminalRepeats: 2, MaxPolls: 1, MaxRecoveries: 1, MaxDistinctSkips: 1}
				operations = []string{"initial", "observe-frame", "stop", "recover", "stop"}
			}
			if row.Refuse {
				candidate.Segment = &ProbeSegmentTag{ID: "L-RC", Kind: "refused-capture", Platform: "linux"}
				operations = []string{"initial", "refuse-capture", "stop"}
			}
			candidate.Requests = nil
			for i, operation := range operations {
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", i+1, operation)})
			}
			input, _ := json.Marshal(candidate)
			result, err := runProbeLifecycle(input, time.Now())
			wantStatus := "COMPLETED"
			if row.Fault != "" || row.Refuse {
				wantStatus = "INCOMPLETE"
			}
			if err != nil || result.Status != wantStatus || len(result.Steps) != len(operations) {
				t.Fatalf("%s lifecycle: %+v %v", row.Name, result, err)
			}
			journal, err := os.ReadFile(filepath.Join(candidate.Root, "events.jsonl"))
			if err != nil {
				t.Fatal(row.Name, "journal", err)
			}
			journalRows := bytes.Split(bytes.TrimSpace(journal), []byte{'\n'})
			for i, raw := range journalRows {
				var event ProbeCaptureEvent
				if json.Unmarshal(raw, &event) != nil || event.EventID != i+1 {
					t.Fatal(row.Name, "journal ordinal", i)
				}
			}
			ordinaryCount := 0
			for i, step := range result.Steps {
				if step.Request.Operation == "refuse-capture" {
					// The capture was not taken, the snaps folder is private
					// again, and both restriction states are journaled.
					snaps := filepath.Join(candidate.Root, "profile", "PCSX2", "snaps")
					info, statErr := os.Lstat(snaps)
					_, _, _, authErr := probeFileAuthority(snaps, info, probePrivateDirectory)
					states := []string{}
					for _, raw := range journalRows {
						var event struct{ Event, State, Folder, Nonce string }
						if json.Unmarshal(raw, &event) == nil && event.Event == "go-capture-restriction" && event.Folder == snaps && event.Nonce == step.Request.Nonce {
							states = append(states, event.State)
						}
					}
					if step.Status != "UNKNOWN" || !strings.HasPrefix(step.Reason, "ordinary frame is unavailable:") || step.Capture == nil || step.Capture.Status == "CAPTURED" || statErr != nil || authErr != nil || !slices.Equal(states, []string{"open", "applied", "restored"}) {
						t.Fatal(row.Name, "refused capture outcome", step, step.Capture, info, statErr, states)
					}
					continue
				}
				if step.Request.Operation != "observe-frame" {
					if step.Status != "COMPLETED" {
						t.Fatal(row.Name, "nonframe action failed", step)
					}
					continue
				}
				ordinaryCount++
				if step.Capture == nil || step.Checkpoint != nil || step.Evidence == nil || step.Evidence.Path != filepath.Join(candidate.Root, step.Request.Nonce+"-evidence.json") {
					t.Fatal(row.Name, "ordinary result roles", step)
				}
				capture := step.Capture
				ack, ackErr := hex.DecodeString(capture.GuideAckHex)
				if capture.Checkpoint != 0 || capture.CaptureID == "" || capture.GuideCommand != "tap GUIDE 0.05" || ackErr != nil || !bytes.Equal(bytes.TrimSpace(ack), []byte("ok")) || capture.MemoryBefore == nil || !capture.MemoryBefore.ProcessGuarded || capture.Provenance != "owned_go" {
					t.Fatal(row.Name, "ordinary guarded acquisition", capture)
				}
				log, err := hex.DecodeString(capture.LogHex)
				if err != nil || capture.LogOffset < 0 || capture.LogOffset > int64(len(journal)-len(log)) || !bytes.Equal(journal[capture.LogOffset:capture.LogOffset+int64(len(log))], log) {
					t.Fatal(row.Name, "actual ordinary journal slice", err)
				}
				var event ProbeCaptureEvent
				if json.Unmarshal(log, &event) != nil || event.Event != "go-frame-capture" || event.Checkpoint == nil || *event.Checkpoint != 0 || event.CaptureID != capture.CaptureID || event.EventID != capture.EventID {
					t.Fatal(row.Name, "ordinary source event binding", event)
				}
				if i == 1 && (capture.EventID != 1 || capture.LogOffset != 0) {
					t.Fatal(row.Name, "ordinary was not first journal/directory owner")
				}
				info, err := os.Stat(step.Evidence.Path)
				evidence, readErr := os.ReadFile(step.Evidence.Path)
				var bundle ProbeEvidenceBundle
				if err != nil || readErr != nil || info.Mode().Perm() != 0400 || int64(len(evidence)) != step.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(evidence)) != step.Evidence.SHA256 || json.Unmarshal(evidence, &bundle) != nil || bundle.Cohort != "go-frame-only-v1" || len(bundle.Events) != 1 || len(bundle.Captures) != 1 || bundle.Captures[0].Admission != nil || len(bundle.Members) != 0 || len(bundle.Checks) != 0 || bundle.Story != nil || bundle.Resume != nil || bundle.Events[0].Offset != capture.LogOffset {
					t.Fatal(row.Name, "immutable ordinary input bundle", err, readErr)
				}
				// The bundle carries the journaled bytes, segment tags included
				// (json.Marshal compacts the RawMessage, dropping the line's newline).
				if !bytes.Equal(bundle.Events[0].Data, bytes.TrimSuffix(log, []byte("\n"))) || row.Segment != "" && !bytes.Contains(log, []byte(`,"segment":`)) {
					t.Fatal(row.Name, "ordinary bundle event is not the journal slice", string(bundle.Events[0].Data))
				}
				var persisted ProbeCaptureReceipt
				receiptBytes, receiptErr := os.ReadFile(filepath.Join(candidate.Root, "captures", capture.CaptureID+".json"))
				if receiptErr != nil || json.Unmarshal(receiptBytes, &persisted) != nil || !reflect.DeepEqual(persisted, *capture) {
					t.Fatal(row.Name, "persisted ordinary receipt", receiptErr)
				}
				var report ProbeEvidenceReport
				reportBytes, reportErr := os.ReadFile(filepath.Join(candidate.Root, step.Request.Nonce+"-report.json"))
				if reportErr != nil || json.Unmarshal(reportBytes, &report) != nil || len(report.Captures) != 1 || len(report.Checkpoints) != 0 || len(report.CoveredAreas) != 0 || report.LiveOwnership || !strings.Contains(report.Limits, "not checkpoint, native or retention coverage") {
					t.Fatal(row.Name, "ordinary persisted report scope", reportErr)
				}
				if row.Fault == "frame-no-image" {
					if step.Status != "UNKNOWN" || !strings.HasPrefix(step.Reason, "ordinary frame is unavailable:") || capture.Status != "UNKNOWN" || bundle.Captures[0].ImageHex != "" || report.Status != "UNKNOWN" || report.Captures[0].Status != "UNKNOWN" {
						t.Fatal(row.Name, "unavailable source evidence lost", step, report)
					}
				} else {
					image, imageErr := os.ReadFile(filepath.Join(candidate.Root, "captures", capture.ImagePath))
					snapshot, snapshotErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "snaps", capture.Snapshot))
					if imageErr != nil || snapshotErr != nil || !bytes.Equal(image, pngBytes) || !bytes.Equal(snapshot, pngBytes) || bundle.Captures[0].ImageHex != hex.EncodeToString(pngBytes) || capture.Status != "CAPTURED" || report.Status != "PASS" || report.Captures[0].Status != "ACCEPTED" {
						t.Fatal(row.Name, "actual ordinary image/receipt/report", imageErr, snapshotErr)
					}
					if row.Fault == "frame-selector-drift" {
						if step.Status != "UNKNOWN" || step.Reason != "ordinary frame selected player changed before capture" || capture.MemoryAfter == nil || capture.MemoryBefore.Decoded[0].Value == nil || *capture.MemoryBefore.Decoded[0].Value != 1 || !reflect.DeepEqual(capture.MemoryBefore.Decoded, capture.MemoryAfter.Decoded) {
							t.Fatal(row.Name, "new selector guard was not isolated from capture DeepEqual", step)
						}
					} else if step.Status != "COMPLETED" {
						t.Fatal(row.Name, "valid ordinary action failed", step)
					}
				}
			}
			wantOrdinary := 1
			switch {
			case row.Interleave:
				wantOrdinary = 2
			case row.Refuse:
				// The refused capture has no observe-frame step.
				wantOrdinary = 0
			}
			if ordinaryCount != wantOrdinary {
				t.Fatal(row.Name, "ordinary count", ordinaryCount)
			}
			if row.Interleave {
				save := result.Steps[2]
				if save.Capture == nil || save.Capture.Checkpoint != 1 || save.Capture.LogOffset <= 0 || save.Checkpoint == nil || save.Checkpoint.Status != "UNKNOWN" || len(save.Checkpoint.Captures) != 1 || save.Checkpoint.Captures[0].CaptureID != save.Capture.CaptureID || len(save.Checkpoint.Checkpoints) != 1 || len(save.Checkpoint.CoveredAreas) != 0 {
					t.Fatal(row.Name, "ordinary changed required save capture/report", save)
				}
				for _, saved := range save.Checkpoint.Events {
					var event ProbeCaptureEvent
					if json.Unmarshal(saved.Data, &event) != nil || event.Event == "go-frame-capture" || event.EventID <= 1 || saved.Offset <= 0 {
						t.Fatal(row.Name, "checkpoint projection relabeled ordinary events", event)
					}
				}
				if result.Steps[3].Capture.EventID <= save.Capture.EventID || result.Steps[3].Capture.LogOffset <= save.Capture.LogOffset {
					t.Fatal(row.Name, "after-save ordinary order")
				}
			}
			if row.Recover && (result.Steps[3].RecoveryAttempts != 1 || result.Steps[3].Epoch != 1 || result.Steps[3].Owned == nil || result.Steps[3].Owned.PID == result.Steps[0].Owned.PID) {
				t.Fatal(row.Name, "explicit recovery did not retain ownership/epoch rules", result.Steps[3])
			}
			last := result.Steps[len(result.Steps)-1]
			card, cardErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
			if last.Status != "COMPLETED" || last.ExitedBeforeStop || cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != last.CardAfter {
				t.Fatal(row.Name, "guarded stop/postflush hash", last, cardErr)
			}
			for _, step := range result.Steps {
				if (step.Request.Operation == "initial" || step.Request.Operation == "recover") && step.Owned != nil {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child", Root: candidate.Root}, step.Owned.PID, step.Owned, candidate.Program.SHA256); !errors.Is(err, os.ErrProcessDone) {
						t.Fatal(row.Name, "owned fixture did not exit", err)
					}
				}
			}
			if _, err := os.Lstat(filepath.Join(candidate.Root, "pad.sock")); !os.IsNotExist(err) {
				t.Fatal(row.Name, "owned pad endpoint survived", err)
			}
		}
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
			policy := ProbeFramePolicy{MaxRunSeconds: 900}
			candidate := profile
			candidate.Frames = &policy
			state := ProbeFrameRun{Policy: policy, Ready: true, Started: now.Add(-300 * time.Second), EpochStarted: now.Add(-120 * time.Second), NextAttempt: now.Add(time.Second), NextStorage: now.Add(time.Second), NextHealth: now.Add(time.Second)}
			journal := ProbeEventJournal{}
			err := sampleProbeFrame(candidate, &journal, &state, now.Add(offset))
			if offset > 0 {
				if err == nil || err.Error() != "frame sampler successful capture gap exceeded120s" || state.Summary.Status != "UNKNOWN" {
					t.Fatal("strict capture gap boundary", offset, err)
				}
			} else if err != nil {
				t.Fatal("not-due tick at/before exact gap boundary", offset, err)
			}
			if state.Summary.Attempts != 0 || state.Summary.SampleSuccesses != 0 || state.Previous != nil || journal.log.size != 0 || len(journal.Events) != 0 {
				t.Fatal("clock-only tick caused acquisition/publication effects", offset)
			}
		}
		freshFinalGap, staleFinalGap, negativeFinalGap := 120.0, 120.001, -1.0
		for _, row := range []struct {
			Name, PriorFailure, WantFailure string
			EpochCaptures                   uint64
			Gap                             time.Duration
			Replay                          bool
			RecordedGap                     *float64
		}{
			{Name: "healthy final epoch", EpochCaptures: 1, Gap: 120 * time.Second},
			{Name: "earlier epoch success cannot satisfy final epoch", Gap: time.Second, WantFailure: "frame sampler lacks a successful capture in the final epoch"},
			{Name: "final stale capture", EpochCaptures: 1, Gap: 120*time.Second + time.Nanosecond, WantFailure: "frame sampler successful capture gap exceeded120s"},
			{Name: "primary failure survives final health check", PriorFailure: "controlled primary failure", Gap: 300 * time.Second, WantFailure: "controlled primary failure"},
			{Name: "replayed healthy final gap", EpochCaptures: 1, Replay: true, RecordedGap: &freshFinalGap},
			{Name: "replayed stale final gap", EpochCaptures: 1, Replay: true, RecordedGap: &staleFinalGap, WantFailure: "frame sampler successful capture gap exceeded120s"},
			{Name: "replayed final gap lacks observation", EpochCaptures: 1, Replay: true, WantFailure: "frame sampler final capture gap is unavailable"},
			{Name: "replayed negative final gap", EpochCaptures: 1, Replay: true, RecordedGap: &negativeFinalGap, WantFailure: "frame sampler final capture gap is unavailable"},
		} {
			now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
			policy := ProbeFramePolicy{MaxRunSeconds: 900}
			candidate := profile
			candidate.Frames = &policy
			state := ProbeFrameRun{Policy: policy, Finalizing: true, Started: now.Add(-600 * time.Second), EpochStarted: now.Add(-400 * time.Second), LastSample: now.Add(-row.Gap)}
			state.Summary.SampleSuccesses, state.Summary.SelectedCommits, state.Summary.EpochCaptures = 2, 1, row.EpochCaptures
			state.Summary.Failure = row.PriorFailure
			state.Summary.FinalCaptureGapSeconds = row.RecordedGap
			if row.Replay {
				state.Started, state.EpochStarted, state.LastSample = time.Time{}, time.Time{}, time.Time{}
			}
			journal := ProbeEventJournal{}
			err := sampleProbeFrame(candidate, &journal, &state, now)
			if (err != nil) != (row.WantFailure != "") || state.Summary.Failure != row.WantFailure {
				t.Fatal(row.Name, "final capture health", err, state.Summary)
			}
			if state.Summary.Attempts != 0 || state.Summary.SampleSuccesses != 2 || state.Summary.SelectedCommits != 1 || state.Previous != nil || journal.log.size != 0 || len(journal.Events) != 0 {
				t.Fatal(row.Name, "final health check caused acquisition/publication effects")
			}
		}
		for _, row := range []struct {
			Name, Fault                                   string
			InnerWait, Reset, Checkpoint, FinalEpochEmpty bool
			FrameCap                                      uint64 // max_retained_frames, reached before the checkpoint
		}{
			{Name: "sampler stable capture health"},
			{Name: "sampler cold epoch predecessor reset", Reset: true},
			{Name: "sampler final cold epoch has no capture", Reset: true, FinalEpochEmpty: true},
			{Name: "sampler services real acquire-board wait", InnerWait: true},
			{Name: "sampler CSV acknowledgement gates selected baseline", Fault: "frame-csv-conflict"},
			{Name: "sampler refuses missing image and preserves late first birth", Fault: "frame-late-on-stop"},
			{Name: "sampler checkpoint derivative preserves ordinary baseline", Checkpoint: true},
			{Name: "checkpoint after the frame cap is captured, not retained", Checkpoint: true, FrameCap: 1},
		} {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			candidate.ProgramArgs = append(slices.Clone(scenarioProfile.ProgramArgs), "frame-no-trace")
			if row.Fault != "" {
				candidate.ProgramArgs = append(candidate.ProgramArgs, row.Fault)
			}
			candidate.Scenario = nil
			candidate.Policy = &ProbeLifecyclePolicy{PollMS: 1000, WarnRepeats: 12, TerminalRepeats: 14, MaxPolls: 11, MaxRecoveries: 1, MaxDistinctSkips: 4}
			candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: 90, MaxRetainedFrames: 32, MaxManagedFiles: 4096, MaxManagedBytes: 512 << 20, MaxJournalBytes: 8 << 20}
			operations := []string{"initial", "watch", "stop"}
			if row.Fault == "frame-late-on-stop" {
				candidate.StopTimeoutMS = 10000 // The controlled writer may finish its delayed first screenshot during stop.
				operations = []string{"initial", "watch", "observe-frame", "cold", "watch", "stop"}
			}
			if row.Reset {
				candidate.Policy.MaxPolls = 6
				operations = []string{"initial", "watch", "cold", "watch", "stop"}
				if row.FinalEpochEmpty {
					operations = []string{"initial", "watch", "cold", "stop"}
				}
			}
			if row.InnerWait {
				// Two 20s capture bounds, two 10s UI reads and two 4s waits, plus 2s bookkeeping.
				candidate.Frames.MaxRunSeconds = 70
				seed := uint64(17)
				candidate.Seed = &seed
				spec := *scenarioProfile.Scenario
				spec.Recipe, spec.WaitTimeoutMS = "first-create", 86400000
				candidate.Scenario = &spec
				operations = []string{"initial", "scenario", "stop"}
			}
			if row.Checkpoint {
				candidate.Policy.MaxPolls = 6
				if row.FrameCap > 0 {
					frames := *candidate.Frames
					frames.MaxRetainedFrames = row.FrameCap
					candidate.Frames = &frames
				}
				candidate.Scenario = scenarioProfile.Scenario
				candidate.ProgramArgs = append(candidate.ProgramArgs, "frame-checkpoint-contrast")
				operations = []string{"initial", "watch", "scenario", "watch", "stop"}
			}
			candidate.Requests = nil
			for ordinal, operation := range operations {
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
			}
			input, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			result, err := runProbeLifecycle(input, time.Now())
			wantStatus := "COMPLETED"
			if row.InnerWait || row.Fault != "" || row.FinalEpochEmpty {
				wantStatus = "INCOMPLETE"
			}
			frames := result.Frames
			csv, csvErr := os.ReadFile(filepath.Join(candidate.Root, "frames.csv"))
			missingFrameFacts := frames != nil && row.Fault == "" && !row.FinalEpochEmpty && (frames.SampleSuccesses < 2 && row.FrameCap == 0 || frames.EpochCaptures < 1 || frames.LastSampleSeconds == nil || frames.LastSelectedSeconds == nil || frames.PreviousComparisonHash == "" || frames.LastJPEG == "" || frames.LastJPEGSHA256 == "" || csvErr != nil || !bytes.HasPrefix(csv, []byte("frame,t,mode,story,week\n")))
			if err != nil || result.Status != wantStatus || len(result.Steps) != len(operations) || frames == nil || frames.CodecQualification != "go-image-jpeg-unqualified" || missingFrameFacts {
				encoded, encodeErr := json.Marshal(result)
				t.Logf("%s full lifecycle report: %s (marshal=%v)", row.Name, encoded, encodeErr)
				if frames != nil && frames.LastSelectedSeconds != nil {
					t.Logf("%s timing: run_limit=%ds selected_ack=%.9fs next_attempt_not_before=%.9fs final_observed=%s", row.Name, candidate.Frames.MaxRunSeconds, *frames.LastSelectedSeconds, *frames.LastSelectedSeconds+4, time.Now().UTC().Format(time.RFC3339Nano))
				}
				for _, name := range []string{"events.jsonl", "pad-events.bin", "child-epoch-0.log"} {
					path := filepath.Join(candidate.Root, name)
					info, statErr := os.Lstat(path)
					if statErr != nil || !info.Mode().IsRegular() {
						t.Logf("%s diagnostic %s unavailable: %v", row.Name, name, statErr)
						continue
					}
					file, openErr := os.Open(path)
					if openErr != nil {
						t.Logf("%s diagnostic %s open: %v", row.Name, name, openErr)
						continue
					}
					data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
					closeErr := file.Close()
					truncated := len(data) > 1<<20
					if truncated {
						data = data[:1<<20]
					}
					if name == "pad-events.bin" {
						t.Logf("%s diagnostic %s truncated=%t read=%v close=%v hex=%x", row.Name, name, truncated, readErr, closeErr, data)
					} else {
						t.Logf("%s diagnostic %s truncated=%t read=%v close=%v bytes=%q", row.Name, name, truncated, readErr, closeErr, data)
					}
				}
				t.Fatalf("%s lifecycle/codec/frame facts status=%s want=%s missing_frame_facts=%t: %v", row.Name, result.Status, wantStatus, missingFrameFacts, err)
			}
			if row.FinalEpochEmpty {
				before, cold := result.Steps[1].Frames, result.Steps[2]
				if frames.Status != "UNKNOWN" || frames.Failure != "frame sampler lacks a successful capture in the final epoch" || frames.Epoch != 1 || frames.EpochCaptures != 0 || frames.SampleSuccesses == 0 || frames.SelectedCommits != 1 || frames.PreviousComparisonHash != "" || before == nil || before.EpochCaptures == 0 || cold.Status != "COMPLETED" || cold.Epoch != 1 {
					t.Fatal(row.Name, "earlier epoch capture concealed missing final epoch", frames, cold)
				}
			} else if row.Fault == "frame-late-on-stop" {
				if frames.Status != "UNKNOWN" || frames.Attempts != 1 || frames.CaptureErrors != 1 || frames.SampleSuccesses != 0 || frames.Epoch != 0 || frames.EpochCaptures != 0 || frames.SelectedCommits != 0 || frames.CheckpointCommits != 0 || frames.LastSampleSeconds != nil || frames.LastSelectedSeconds != nil || frames.LastJPEG != "" || frames.PreviousComparisonHash != "" || frames.Failure != "frame sampler capture authority: capture deadline expired without a complete stable PNG: <nil>" || csvErr != nil || string(csv) != "frame,t,mode,story,week\n" {
					t.Fatal(row.Name, "expired or late first attempt gained frame health/selection", frames, csvErr)
				}
				for _, rejected := range result.Steps[2:5] {
					if rejected.Status != "REFUSED" || rejected.Reason != "frame sampler failed; only explicit stop remains admitted" || rejected.Epoch != 0 || len(rejected.Effects) != 0 || rejected.Capture != nil || rejected.Checkpoint != nil {
						t.Fatal(row.Name, "failed sampler admitted a new capture or epoch", rejected)
					}
				}
				late, lateErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "snaps", "late.png"))
				events, eventErr := os.ReadFile(filepath.Join(candidate.Root, "pad-events.bin"))
				guides := probeTestPadPresses(events, 316)
				if lateErr != nil || !bytes.Equal(late, pngBytes) || eventErr != nil || guides != 1 {
					t.Fatal(row.Name, "late first-trigger bytes lost or GUIDE retriggered", lateErr, eventErr, guides)
				}
			} else if row.Fault != "" {
				if frames.SampleSuccesses != 1 || frames.SelectedCommits != 0 || frames.PreviousComparisonHash != "" || frames.LastSelectedSeconds != nil || frames.LastJPEG != "" || frames.Failure == "" || csvErr != nil || string(csv) != "controlled CSV conflict\n" {
					t.Fatal(row.Name, "unacknowledged publication advanced selected baseline", frames, csvErr)
				}
			} else {
				selected := uint64(1)
				if row.Reset {
					selected = 2
				}
				if frames.SelectedCommits != selected || len(bytes.Split(bytes.TrimSpace(csv), []byte{'\n'})) != int(selected)+1 {
					t.Fatal(row.Name, "stable sampling changed selected count/CSV", frames, string(csv))
				}
				jpegBytes, imageErr := os.ReadFile(filepath.Join(candidate.Root, frames.LastJPEG))
				decoded, decodeErr := jpeg.DecodeConfig(bytes.NewReader(jpegBytes))
				if imageErr != nil || decodeErr != nil || decoded.Width != 640 || decoded.Height != 480 || fmt.Sprintf("%x", sha256.Sum256(jpegBytes)) != frames.LastJPEGSHA256 {
					t.Fatal(row.Name, "selected JPEG geometry/hash", imageErr, decodeErr)
				}
				// A capped row (FrameCap) ends sampling at its only selected frame, so no
				// later below-threshold sample refreshes health; only uncapped rows check it.
				if row.Reset {
					before, after := result.Steps[1].Frames, result.Steps[3].Frames
					if before == nil || after == nil || before.LastMean == nil || after.LastMean == nil || *before.LastMean != 999 || *after.LastMean != 999 || before.SelectedCommits != 1 || after.SelectedCommits != 2 || before.Epoch != 0 || after.Epoch != 1 || after.EpochCaptures != 1 || before.PreviousComparisonHash != after.PreviousComparisonHash {
						t.Fatal(row.Name, "cold epoch did not reset only its comparison baseline", before, after)
					}
					cold := result.Steps[2]
					if cold.Request.Operation != "cold" || cold.Status != "COMPLETED" || cold.Epoch != 1 || cold.Owned == nil || result.Steps[0].Owned == nil || cold.Owned.PID == result.Steps[0].Owned.PID || cold.CardBefore == "" || cold.CardAfter == "" {
						t.Fatal(row.Name, "epoch reset lacked the healthy stop/flush/backup/fresh-launch transition", cold)
					}
				} else if row.FrameCap == 0 && (frames.LastMean == nil || *frames.LastMean != 0 || *frames.LastSampleSeconds <= *frames.LastSelectedSeconds) {
					t.Fatal(row.Name, "stable below-threshold sample did not refresh capture health only", frames)
				}
			}
			if row.InnerWait {
				waiting := result.Steps[1]
				// The independent probe-sequence cadence oracle binds seed17 to
				// 7876s. Compact gameplay starts that once-only watch schedule, so the
				// wait never reaches acquisition. Since d02a054 the controller reserves
				// min(30s, limit/20) = 3.5s of the 70s limit for STOP, so its work cutoff
				// (66.5s) ends the wait, before the 70s sampler bound would.
				if waiting.Status != "UNKNOWN" || waiting.Frames == nil || waiting.Frames.SampleSuccesses < 2 || len(waiting.Effects) != 0 || waiting.Reason != probeControllerCutoff || !slices.Equal(waiting.ScheduledIntervals, []int{7876}) || waiting.UI == nil || waiting.UI.Projection != "headers-only" || len(waiting.UI.PlayerRecords) != 0 || len(waiting.UI.Widgets) != 0 || len(waiting.UI.Saved.Players) != 0 {
					t.Fatal(row.Name, "did not fail within actual long acquire-board wait", waiting)
				}
				entries, err := os.ReadDir(filepath.Join(candidate.Root, "receipts"))
				if err != nil {
					t.Fatal(err)
				}
				scenarioReceipts := 0
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), "2-scenario") {
						scenarioReceipts++
						if entry.Name() != "2-scenario-00-wait-board.pending.json" {
							t.Fatal(row.Name, "frame tick emitted a lifecycle effect artifact", entry.Name())
						}
					}
				}
				if scenarioReceipts != 1 {
					t.Fatal(row.Name, "compact watch lost its single pending effect", scenarioReceipts)
				}
			}
			if row.Checkpoint {
				checkpoint := result.Steps[2]
				if row.FrameCap > 0 {
					// Owner decision: the cap ends sampling cleanly, checkpoints included.
					if frames.CheckpointCommits != 0 || frames.SelectedCommits != row.FrameCap || frames.SamplingEnded == "" || frames.Failure != "" || checkpoint.Status != "COMPLETED" || checkpoint.Capture == nil {
						t.Fatalf("%s: checkpoint after the cap failed or was retained: %+v %q", row.Name, frames, checkpoint.Reason)
					}
					if _, err := os.Lstat(filepath.Join(candidate.Root, "checkpoint-frames")); !os.IsNotExist(err) {
						t.Fatal(row.Name, "checkpoint frame retained after the cap", err)
					}
					continue
				}
				if frames.CheckpointCommits != 1 || checkpoint.Capture == nil || checkpoint.Checkpoint == nil || checkpoint.Checkpoint.Status != "UNKNOWN" || result.Steps[1].Frames.PreviousComparisonHash != frames.PreviousComparisonHash {
					t.Fatal(row.Name, "checkpoint derivative changed ordinary predecessor or coverage", frames, checkpoint)
				}
				derivative, err := os.ReadFile(filepath.Join(candidate.Root, "checkpoint-frames", checkpoint.Capture.CaptureID+".jpg"))
				geometry, format, decodeErr := image.DecodeConfig(bytes.NewReader(derivative))
				if err != nil || decodeErr != nil || format != "jpeg" || geometry.Width != 640 || geometry.Height != 480 {
					t.Fatal(row.Name, "checkpoint JPEG derivative", err, decodeErr)
				}
				ordinaryBytes, ordinaryErr := os.ReadFile(filepath.Join(candidate.Root, frames.LastJPEG))
				checkpointImage, checkpointErr := jpeg.Decode(bytes.NewReader(derivative))
				ordinaryImage, ordinaryDecodeErr := jpeg.Decode(bytes.NewReader(ordinaryBytes))
				if ordinaryErr != nil || checkpointErr != nil || ordinaryDecodeErr != nil || checkpoint.Capture.ImageSHA256 == fmt.Sprintf("%x", sha256.Sum256(pngBytes)) {
					t.Fatal(row.Name, "checkpoint contrast source/decoding", ordinaryErr, checkpointErr, ordinaryDecodeErr)
				}
				checkpointRed, _, _, _ := checkpointImage.At(320, 240).RGBA()
				ordinaryRed, _, _, _ := ordinaryImage.At(320, 240).RGBA()
				if checkpointRed < 240*257 || ordinaryRed >= 200*257 {
					t.Fatal(row.Name, "checkpoint contrast did not survive separate JPEG derivatives", checkpointRed, ordinaryRed)
				}
			}
			last := result.Steps[len(result.Steps)-1]
			card, cardErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
			stopStatus := "COMPLETED"
			if row.Fault == "frame-csv-conflict" {
				// Since B3 the rewritten CSV is a queued artifact refusal: it fails the
				// sampler with the file's facts, and STOP still completes and writes
				// its timing receipt.
				if !strings.HasPrefix(frames.Failure, "artifact refusal: ") || !strings.Contains(frames.Failure, filepath.Join(candidate.Root, "frames.csv")) || result.TimingReceiptError != "" {
					t.Fatal(row.Name, "CSV authority refusal lost its facts or its stop timing", frames.Failure, result.TimingReceiptError)
				}
			}
			if last.Request.Operation != "stop" || last.Status != stopStatus || !slices.Equal(last.Effects, []string{"terminate", "flush"}) || last.ExitedBeforeStop || cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != last.CardAfter {
				t.Fatal(row.Name, "sampler failure blocked explicit stop/final card flush", last, cardErr)
			}
			for _, step := range result.Steps {
				if step.Owned != nil && (step.Request.Operation == "initial" || step.Request.Operation == "cold") {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child", Root: candidate.Root}, step.Owned.PID, step.Owned, candidate.Program.SHA256); !errors.Is(err, os.ErrProcessDone) {
						t.Fatal(row.Name, "sampler retained its owned fixture process", err)
					}
				}
			}
			if _, err := os.Lstat(filepath.Join(candidate.Root, "pad.sock")); !os.IsNotExist(err) {
				t.Fatal(row.Name, "sampler retained its owned pad endpoint", err)
			}
			if !row.InnerWait && !row.Checkpoint && row.Fault == "" {
				var inventories [2]map[string]string
				for pass := range inventories {
					if pass == 1 {
						replayed, err := runProbeLifecycle(input, time.Now())
						if result.Status == "COMPLETED" && (result.DisposalTiming == nil || result.DisposalTiming.Overrun || result.Timing == nil || result.Timing.Overrun) {
							t.Fatal(row.Name, "expected a live timely disposal and controller return")
						}
						if err != nil || replayed.Status != "INCOMPLETE" || !replayed.OriginalReturnTimingUnknown || !reflect.DeepEqual(replayed.DisposalTiming, result.DisposalTiming) || !reflect.DeepEqual(replayed.Frames, result.Frames) || len(replayed.Steps) != len(result.Steps) {
							t.Fatal(row.Name, "completed sampled replay changed final facts", replayed, err)
						}
						for index, step := range replayed.Steps {
							if !step.Replayed || step.Status != result.Steps[index].Status || !reflect.DeepEqual(step.Frames, result.Steps[index].Frames) {
								t.Fatal(row.Name, "completed sampled replay changed saved per-step facts", index, step)
							}
						}
					}
					inventories[pass] = map[string]string{}
					rootInfo, err := os.Lstat(candidate.Root)
					if err != nil {
						t.Fatal(row.Name, "completed replay root identity", err)
					}
					rootID, _, _, err := probeFileAuthority(candidate.Root, rootInfo, probeLinkCount)
					if err != nil {
						t.Fatal(row.Name, "completed replay root identity unavailable", err)
					}
					inventories[pass][candidate.Root] = fmt.Sprintf("%d:%d:%o:%d", rootID[0], rootID[1], rootInfo.Mode(), rootInfo.ModTime().UnixNano())
					pending := []string{candidate.Root}
					for len(pending) > 0 {
						directory := pending[0]
						pending = pending[1:]
						entries, err := os.ReadDir(directory)
						if err != nil {
							t.Fatal(row.Name, "completed replay inventory", err)
						}
						for _, entry := range entries {
							path := filepath.Join(directory, entry.Name())
							info, err := os.Lstat(path)
							if err != nil || len(inventories[pass]) >= 4096 {
								t.Fatal(row.Name, "completed replay bounded artifact inventory", err)
							}
							fileID, _, _, err := probeFileAuthority(path, info, probeLinkCount)
							if err != nil {
								t.Fatal(row.Name, "completed replay artifact identity unavailable", err)
							}
							pin := fmt.Sprintf("%d:%d:%o:%d", fileID[0], fileID[1], info.Mode(), info.ModTime().UnixNano())
							if info.IsDir() {
								pending = append(pending, path)
							} else {
								if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 16<<20 {
									t.Fatal(row.Name, "completed replay artifact is not a bounded regular file")
								}
								file, err := os.Open(path)
								if err != nil {
									t.Fatal(row.Name, "completed replay artifact unavailable", err)
								}
								data, readErr := io.ReadAll(io.LimitReader(file, (16<<20)+1))
								opened, statErr := file.Stat()
								closeErr := file.Close()
								if readErr != nil || statErr != nil || closeErr != nil || !os.SameFile(info, opened) || int64(len(data)) != info.Size() || opened.Size() != info.Size() || opened.ModTime() != info.ModTime() {
									t.Fatal(row.Name, "completed replay artifact bytes changed or unavailable", readErr, statErr, closeErr)
								}
								pin += fmt.Sprintf(":%d:%x", len(data), sha256.Sum256(data))
							}
							inventories[pass][path] = pin
						}
					}
				}
				if !reflect.DeepEqual(inventories[0], inventories[1]) {
					t.Fatal(row.Name, "completed sampled replay changed GUIDE/journal/effect or other owned artifacts")
				}
			}
		}
		for _, variant := range []string{"blank-nonce", "wrong-operation", "unlinked-request", "unsupported-backend", "changed-backend-hash"} {
			admissionRaw, _ := os.ReadFile(filepath.Join(scenarioProfile.Root, "go-records-2-scenario.json"))
			var bundle ProbeRecordBundle
			_ = json.Unmarshal(admissionRaw, &bundle)
			switch variant {
			case "blank-nonce":
				bundle.GoOwner.Step.Request.Nonce = ""
			case "wrong-operation":
				bundle.GoOwner.Step.Request.Operation = "warm"
			case "unsupported-backend":
				bundle.GoOwner.Profile.PadBackend = "native"
			case "changed-backend-hash":
				bundle.GoOwner.Profile.PadBackend = "event-sink"
			case "unlinked-request":
				bundle.GoOwner.Profile.Requests = nil
			}
			bad, _ := json.Marshal(bundle)
			if _, err := admitProbeRecords(bad, probeRecordsCurrent); err == nil {
				t.Error(variant, "admitted")
			} else if variant == "unsupported-backend" && err.Error() != "unsupported owned pad backend" {
				t.Error(variant, "did not reach declared backend guard", err)
			}
		}
		for _, refusal := range scenarioFixture.Refusals {
			candidate := scenarioProfile
			candidate.Root = privateProbeTestRoot(t)
			candidate.ProgramArgs = append(slices.Clone(scenarioProfile.ProgramArgs), refusal.ID)
			if refusal.ID == "read-budget" {
				spec := *candidate.Scenario
				spec.MaxUIReads = 1
				candidate.Scenario = &spec
			}
			if refusal.ID == "pre-acquisition-delay" {
				spec := *candidate.Scenario
				// The budget must outlast the first wait and the human handoff, which
				// resets it; the delayed reads after the handoff then expire it.
				spec.TimeoutMS = 15000
				candidate.Scenario = &spec
			}
			input, _ := json.Marshal(candidate)
			outcome, runErr := runProbeLifecycle(input, time.Now())
			for _, step := range outcome.Steps {
				if step.Owned != nil {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, candidate.Program.SHA256); err == nil {
						reapProbeTestProcess(step.Owned.PID)
					}
				}
			}
			continued := refusal.Continues && len(outcome.Steps) == 3 && outcome.Steps[1].Status == "COMPLETED" && outcome.Steps[1].Reason == ""
			if runErr != nil || len(outcome.Steps) != 3 || !continued && (outcome.Status != "INCOMPLETE" || outcome.Steps[1].Status != "UNKNOWN" || !strings.HasPrefix(outcome.Steps[1].Reason, refusal.Reason)) || outcome.Steps[2].Status != "COMPLETED" {
				t.Fatalf("%s bounded source refusal: %+v %v", refusal.ID, outcome, runErr)
			}
			if refusal.ID == "read-budget" && (outcome.Steps[1].PINERetries != 0 || outcome.Steps[1].Reason != "UI acquisition read/deadline budget exhausted") {
				t.Fatalf("read-budget retried or changed reason: %+v", outcome.Steps[1])
			}
			if !continued && (outcome.Steps[1].Capture != nil || outcome.Steps[1].Checkpoint != nil) {
				t.Error(refusal.ID, "unsafe source became checkpoint")
			}
			if refusal.ID == "pre-acquisition-delay" && !slices.Contains(outcome.Steps[1].Effects, "verify-human") {
				t.Fatal("expired pre-acquisition budget consumed the fresh transaction budget")
			}
			if refusal.Continues {
				// The handoff resets the budget inside its step, so the witness starts at
				// its pending receipt (written before the reset).
				before, _ := os.Stat(filepath.Join(candidate.Root, "receipts", "2-scenario-04-handoff-human.pending.json"))
				after, _ := os.Stat(filepath.Join(candidate.Root, "receipts", "2-scenario-11-acquire-board.complete.json"))
				if before == nil || after == nil || after.ModTime().Sub(before.ModTime()) <= time.Duration(candidate.Scenario.TimeoutMS)*time.Millisecond {
					t.Fatal("witness did not expire pre-acquisition budget")
				}
			}
			written, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "scenario-write-count.txt"))
			count := 0
			if len(written) > 0 {
				count, _ = strconv.Atoi(string(written))
			}
			if count != refusal.Writes {
				t.Errorf("%s transaction repeated or omitted: %d", refusal.ID, count)
			}
			if slices.Contains([]string{"owner-race", "restore-header-race", "restore-read-error", "move-after-resume"}, refusal.ID) {
				var inputs []string
				trace, _ := os.ReadFile(probeFixtureSidePath(candidate.Root, "scenario-inputs.json"))
				_ = json.Unmarshal(trace, &inputs)
				if slices.Contains(inputs, "GUIDE") {
					t.Errorf("%s emitted GUIDE during terminal restore refusal: inputs=%v", refusal.ID, inputs)
				}
			}
			for _, source := range candidate.Inputs {
				data, err := os.ReadFile(source.Path)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != source.SHA256 {
					t.Error(refusal.ID, "original source changed")
				}
			}
		}
	})
	// The independent paired oracle predates any producer output. A real Load in
	// this controlled VM restores RAM from its private File2 bytes, not a PASS flag.
	type cohortRun struct {
		Profile     ProbeLifecycleProfile
		Result      ProbeLifecycleReport
		Oracle      json.RawMessage
		CardFixture string
	}
	for _, cohort := range []string{"sequence", "newgame", "paired"} {
		t.Run(cohort, func(t *testing.T) {
			pairedOracleRaw, err := os.ReadFile("testdata/probe-" + cohort + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var pairedOracle struct {
				States         map[string]ProbeSavedState `json:"states"`
				ExpectedReport json.RawMessage            `json:"full_normalized_report"`
				Runs           []json.RawMessage          `json:"runs"`
				Outer          json.RawMessage            `json:"outer_projection"`
			}
			if json.Unmarshal(pairedOracleRaw, &pairedOracle) != nil {
				t.Fatal("paired oracle")
			}
			pairedProfile := profile
			// Full source UI reads bracket quiescence; this cohort uses the existing
			// bounded10s readiness policy, while the small legacy child retains2s.
			pairedProfile.ReadyTimeoutMS = 10000
			pairedProfile.Root = privateProbeTestRoot(t)
			pairedProfile.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-"+cohort)
			pairedProfile.Inputs = map[string]RegistryInput{}
			for role, input := range profile.Inputs {
				pairedProfile.Inputs[role] = input
			}
			initialCardPath := "testdata/probe-paired-card-initial.bin"
			if cohort == "sequence" {
				initialCardPath = "testdata/probe-sequence-card-H0.bin"
			}
			initialCard, err := os.ReadFile(initialCardPath)
			if err != nil {
				t.Fatal(err)
			}
			pairedCardPath := filepath.Join(sources, cohort+"-card.bin")
			if err := os.WriteFile(pairedCardPath, initialCard, 0400); err != nil {
				t.Fatal(err)
			}
			pairedProfile.Inputs["card"] = RegistryInput{Path: pairedCardPath, Size: int64(len(initialCard)), SHA256: fmt.Sprintf("%x", sha256.Sum256(initialCard))}
			pairedGlyphs := map[string]string{}
			for character := 32; character < 127; character++ {
				pairedGlyphs[strconv.Itoa(character)] = string(rune(character))
			}
			pairedGlyphRaw, _ := json.Marshal(pairedGlyphs)
			pairedGlyphPath := filepath.Join(sources, cohort+"-glyphmap.json")
			if err := os.WriteFile(pairedGlyphPath, pairedGlyphRaw, 0400); err != nil {
				t.Fatal(err)
			}
			pairedProfile.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: pairedGlyphPath, Size: int64(len(pairedGlyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(pairedGlyphRaw))}, TimeoutMS: 180000, WaitTimeoutMS: 180000, MaxUIReads: 4096}
			pairedProfile.Requests = nil
			operations := []string{"initial", "scenario", "warm-load", "load", "cold-load", "load", "restore", "stop"}
			warmIndex, coldIndex, coldLoadIndex, finalIndex := 3, 4, 5, 6
			if cohort == "newgame" {
				pairedProfile.Scenario.NoTutorial = true
				pairedProfile.Scenario.FrontEndTimeoutMS = 120000
				operations = []string{"initial", "newgame", "prepare-scenario", "warm-load", "prepare-load", "resave", "warm-load", "load", "cold-load", "load", "restore", "stop"}
				warmIndex, coldIndex, coldLoadIndex, finalIndex = 7, 8, 9, 10
			}
			for index, operation := range operations {
				pairedProfile.Requests = append(pairedProfile.Requests, ProbeLifecycleRequest{Session: profile.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			var records []cohortRun
			var sequenceSpec ProbeSequenceSpec
			var sequenceResult ProbeSequenceReport
			var pairedErr error
			if cohort == "sequence" {
				sequenceSpec = ProbeSequenceSpec{Version: 1, SourceFormat: "go-probe-sequence-v1", Root: pairedProfile.Root, Seed: 17}
				for index, recipe := range []string{"first-create", "new-game-overwrite", "alternate-slots"} {
					candidate := pairedProfile
					candidate.Root = filepath.Join(sequenceSpec.Root, fmt.Sprintf("run-%d", index+1))
					_ = os.Mkdir(candidate.Root, 0700)
					candidate.Session = fmt.Sprintf("sequence-test-run-%d", index+1)
					candidate.ProgramArgs = append(slices.Clone(profile.ProgramArgs), "scenario-newgame", fmt.Sprintf("sequence-run%d", index+1))
					candidate.Inputs = map[string]RegistryInput{}
					for role, input := range pairedProfile.Inputs {
						candidate.Inputs[role] = input
					}
					if index > 0 {
						candidate.Inputs["card"] = RegistryInput{}
					}
					seed := uint64(17 + index)
					candidate.Seed = &seed
					spec := *pairedProfile.Scenario
					spec.Recipe = recipe
					spec.Calibration = true
					spec.WaitTimeoutMS = 180000
					spec.NoTutorial = true
					spec.FrontEndTimeoutMS = 120000
					candidate.Scenario = &spec
					ops := []string{"initial", "newgame", "scenario", "warm-load", "load", "cold-load", "load", "restore", "finish", "stop"}
					if index == 0 {
						ops = []string{"initial", "newgame", "prepare-scenario", "warm-load", "prepare-load", "resave", "warm-load", "load", "cold-load", "load", "restore", "finish", "stop"}
					}
					if index == 2 {
						ops = []string{"initial", "newgame", "scenario", "warm-load", "load", "cold-load", "load", "restore", "scenario", "warm-load", "load", "cold-load", "load", "restore", "finish", "stop"}
					}
					candidate.Requests = nil
					for ordinal, operation := range ops {
						candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", ordinal+1, operation)})
					}
					sequenceSpec.Profiles = append(sequenceSpec.Profiles, candidate)
				}
				input, _ := json.Marshal(sequenceSpec)
				sequenceResult, pairedErr = runProbeSequence(input, "")
				for index, row := range sequenceResult.Runs {
					profileRaw, _ := os.ReadFile(row.Profile.Path)
					var actualProfile ProbeLifecycleProfile
					_ = json.Unmarshal(profileRaw, &actualProfile)
					if int64(len(profileRaw)) != row.Profile.Size || fmt.Sprintf("%x", sha256.Sum256(profileRaw)) != row.Profile.SHA256 {
						t.Fatal("sequence frozen profile hash")
					}
					expectedProfile := sequenceSpec.Profiles[index]
					expectedProfile.Inputs = map[string]RegistryInput{}
					for role, input := range sequenceSpec.Profiles[index].Inputs {
						expectedProfile.Inputs[role] = input
					}
					if index > 0 {
						expectedProfile.Inputs["card"] = *sequenceResult.Runs[index-1].Carry
					}
					if !reflect.DeepEqual(actualProfile, expectedProfile) {
						t.Fatal("sequence immutable profile/card succession")
					}
					records = append(records, cohortRun{Profile: actualProfile, Result: row.Lifecycle, Oracle: pairedOracle.Runs[index], CardFixture: fmt.Sprintf("testdata/probe-sequence-card-H%d.bin", index+1)})
				}
				if pairedErr != nil || sequenceResult.Status != "PASS" || len(records) != 3 {
					for index, row := range sequenceResult.Runs {
						t.Logf("recipe %s initial-card %s carry %+v", row.Recipe, row.InitialCardSHA256, row.Carry)
						for _, step := range row.Lifecycle.Steps {
							t.Logf("%s %s reason=%s effects=%v epoch=%d exited_before_stop=%t", step.Request.Nonce, step.Status, step.Reason, step.Effects, step.Epoch, step.ExitedBeforeStop)
						}
						// Roots were decoded and hash-checked from row.Profile.Path above.
						// Three known epochs, at most4096 bytes each, survive TempDir cleanup.
						for epoch := 0; epoch <= 2; epoch++ {
							path := filepath.Join(records[index].Profile.Root, fmt.Sprintf("child-epoch-%d.log", epoch))
							file, err := openProbeTestLog(path)
							if err != nil {
								t.Logf("%s open_error=%v", path, err)
								continue
							}
							info, err := file.Stat()
							if err != nil || !info.Mode().IsRegular() {
								t.Logf("%s not_regular_or_stat_error=%v close_error=%v", path, err, file.Close())
								continue
							}
							data, readErr := io.ReadAll(io.LimitReader(file, 4096))
							closeErr := file.Close()
							t.Logf("%s size=%d truncated=%t read_error=%v close_error=%v: %q", path, info.Size(), info.Size() > int64(len(data)), readErr, closeErr, data)
						}
					}
					t.Fatalf("source sequence: %s %s %v", sequenceResult.Status, sequenceResult.Reason, pairedErr)
				}
				projection := map[string]any{"version": sequenceResult.Version, "source_format": sequenceResult.SourceFormat, "status": sequenceResult.Status, "limits": sequenceResult.Limits}
				for _, key := range []string{"recipes", "initial_card_sha256", "carry_sha256", "request_counts", "terminal_epochs", "checkpoint_slots", "checkpoint_counts", "event_counts", "capture_counts", "accepted_selected_interval_prefixes"} {
					projection[key] = []any{}
				}
				for _, row := range sequenceResult.Runs {
					last := row.Lifecycle.Steps[len(row.Lifecycle.Steps)-2]
					slots := []int{}
					for _, checkpoint := range last.Checkpoint.Checkpoints {
						slots = append(slots, *checkpoint.Slot)
					}
					prefix := []int{}
					for _, step := range row.Lifecycle.Steps {
						if step.Request.Operation == "restore" {
							prefix = step.ScheduledIntervals
						}
					}
					for key, value := range map[string]any{"recipes": row.Recipe, "initial_card_sha256": row.InitialCardSHA256, "carry_sha256": row.Carry.SHA256, "request_counts": len(row.Lifecycle.Steps), "terminal_epochs": last.Epoch, "checkpoint_slots": slots, "checkpoint_counts": len(slots), "event_counts": len(last.Checkpoint.Events), "capture_counts": len(last.Checkpoint.Captures), "accepted_selected_interval_prefixes": prefix} {
						projection[key] = append(projection[key].([]any), value)
					}
				}
				projectionRaw, _ := json.Marshal(projection)
				var actualOuter, expectedOuter map[string]any
				_ = json.Unmarshal(projectionRaw, &actualOuter)
				_ = json.Unmarshal(pairedOracle.Outer, &expectedOuter)
				if !reflect.DeepEqual(actualOuter, expectedOuter) {
					t.Fatalf("source sequence outer projection differs: %s", projectionRaw)
				}
			} else {
				pairedInput, _ := json.Marshal(pairedProfile)
				result, err := runProbeLifecycle(pairedInput, time.Now())
				pairedErr = err
				cardFixture := "testdata/probe-paired-card-saved.bin"
				if cohort == "newgame" {
					cardFixture = "testdata/probe-newgame-card-final.bin"
				}
				records = []cohortRun{{Profile: pairedProfile, Result: result, Oracle: pairedOracleRaw, CardFixture: cardFixture}}
			}
			for runIndex, record := range records {
				pairedProfile, pairedResult := record.Profile, record.Result
				pairedOracle.States = nil
				_ = json.Unmarshal(record.Oracle, &pairedOracle)
				operations := pairedProfile.Requests
				for _, step := range pairedResult.Steps {
					if step.Owned != nil {
						if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, pairedProfile.Program.SHA256); err == nil {
							reapProbeTestProcess(step.Owned.PID)
						}
					}
				}
				if pairedErr != nil || pairedResult.Status != "COMPLETED" || len(pairedResult.Steps) != len(operations) {
					for _, step := range pairedResult.Steps {
						t.Logf("paired %s %s: %s effects=%v", step.Request.Nonce, step.Status, step.Reason, step.Effects)
					}
					for _, name := range []string{"child-epoch-0.log", "child-epoch-1.log"} {
						log, _ := os.ReadFile(filepath.Join(pairedProfile.Root, name))
						t.Logf("%s: %s", name, log)
					}
					t.Fatalf("paired producer %s %v", pairedResult.Status, pairedErr)
				}
				if cohort != "sequence" && (pairedResult.Steps[warmIndex].PreviewSamples != 40 || pairedResult.Steps[coldLoadIndex].PreviewSamples != 40 || pairedResult.Steps[0].Owned.PID == pairedResult.Steps[coldIndex].Owned.PID || pairedResult.Steps[coldIndex].Epoch != 1) {
					t.Fatal("paired preview or cold ownership")
				}
				if cohort == "sequence" {
					finalIndex = len(pairedResult.Steps) - 2
					if runIndex == 2 {
						second := pairedResult.Steps[8]
						acquisition := []string{"wait-board", "status-running", "toggle-pause", "status-paused", "acquire-board"}
						if second.Request.Operation != "scenario" || len(second.Effects) < len(acquisition) || !slices.Equal(second.Effects[:len(acquisition)], acquisition) || slices.Contains(second.Effects, "handoff-human") {
							t.Fatal("run3 resumed story did not reacquire its owned board")
						}
					}
					for _, step := range pairedResult.Steps {
						if (step.Request.Operation == "load" || step.Request.Operation == "prepare-load") && step.PreviewSamples != 40 {
							t.Fatal("sequence Load without40samples")
						}
					}
				}
				for _, step := range pairedResult.Steps {
					if step.Request.Operation != "restore" {
						continue
					}
					if step.ControlWrites != 1 || !step.ControlReadback || step.ControlUIBefore == nil || step.ControlUIAfter == nil || step.ControlUIBefore.Session != step.ControlUIAfter.Session || step.ControlUIBefore.Epoch != step.ControlUIAfter.Epoch || step.ControlUIBefore.PID != step.ControlUIAfter.PID || step.ControlUIBefore.AdmissionSHA256 != step.ControlUIAfter.AdmissionSHA256 || step.ControlUIBefore.Headers["mode"] != 0x2e0 || step.OrdinaryCaptureAttempts == nil || *step.OrdinaryCaptureAttempts != 0 || len(step.UIAttempts) != 1 || step.UIAttempts[0].Reason != "" || step.UIAttempts[0].Reads < 1 || step.UIAttempts[0].RemainingReads+step.UIAttempts[0].Reads != pairedProfile.Scenario.MaxUIReads || step.UIAttempts[0].TimeoutMS > step.UIAttempts[0].ScenarioRemainingMS {
						t.Fatalf("paired restore receipt evidence: %+v", step)
					}
					differences := 0
					for player := range step.ControlUIBefore.PlayerRecords {
						before, after := step.ControlUIBefore.PlayerRecords[player], step.ControlUIAfter.PlayerRecords[player]
						if len(before) != len(after) {
							t.Fatal("paired restore player record length differs")
						}
						for offset := range before {
							if before[offset] != after[offset] {
								if offset != 241 {
									t.Fatal("paired restore changed a non-control player byte")
								}
								differences++
							}
						}
					}
					if differences != 1 {
						t.Fatalf("paired restore control byte differences: %d", differences)
					}
				}
				finalStep := pairedResult.Steps[finalIndex]
				if finalStep.Checkpoint == nil || finalStep.Evidence == nil {
					t.Fatal("paired report/evidence missing")
				}
				evidenceRaw, err := os.ReadFile(finalStep.Evidence.Path)
				if err != nil || int64(len(evidenceRaw)) != finalStep.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(evidenceRaw)) != finalStep.Evidence.SHA256 {
					t.Fatal("paired immutable evidence binding")
				}
				var evidence ProbeEvidenceBundle
				if json.Unmarshal(evidenceRaw, &evidence) != nil {
					t.Fatal("paired saved evidence")
				}
				logBytes, err := os.ReadFile(filepath.Join(pairedProfile.Root, "events.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				for _, event := range evidence.Events {
					end := event.Offset + int64(len(event.Data))
					if event.Offset < 0 || end > int64(len(logBytes)) || !bytes.Equal(logBytes[event.Offset:end], event.Data) {
						t.Fatal("paired source journal prefix/offset differs")
					}
				}
				for index, capture := range evidence.Captures {
					admission, err := admitProbeRecords(capture.Admission, probeRecordsCurrent)
					if err != nil {
						t.Fatal(err)
					}
					receiptRaw, _ := json.Marshal(capture.Receipt)
					if capture.Receipt.PID != admission.PID || capture.Receipt.Epoch != admission.Epoch || capture.Receipt.MemoryBefore.SessionEvidenceSHA256 != fmt.Sprintf("%x", sha256.Sum256(capture.Admission)) || fmt.Sprintf("%x", sha256.Sum256(receiptRaw)) != finalStep.Checkpoint.Captures[index].ReceiptSHA256 {
						t.Fatal("paired actual owner/hash linkage")
					}
					image, _ := hex.DecodeString(capture.ImageHex)
					published, _ := os.ReadFile(filepath.Join(pairedProfile.Root, "captures", capture.Receipt.ImagePath))
					if !bytes.Equal(image, published) || fmt.Sprintf("%x", sha256.Sum256(image)) != capture.Receipt.ImageSHA256 {
						t.Fatal("paired PNG source identity")
					}
				}
				actualRaw, _ := json.Marshal(finalStep.Checkpoint)
				var normalized map[string]any
				_ = json.Unmarshal(actualRaw, &normalized)
				if normalized["bundle_sha256"] != fmt.Sprintf("%x", sha256.Sum256(evidenceRaw)) {
					t.Fatal("paired full report bundle hash")
				}
				normalized["bundle_sha256"] = "NORMALIZED_BUNDLE_SHA256"
				overwriteSeen := false
				for _, value := range normalized["events"].([]any) {
					row := value.(map[string]any)
					row["offset"] = float64(0)
					data := row["data"].(map[string]any)
					data["time"] = "NORMALIZED_TIME"
					if cohort == "sequence" && runIndex == 1 && data["event"] == "overwrite-confirmed" {
						overwriteSeen = data["slot"] == float64(0) && data["display_file"] == float64(1)
					}
					if data["event"] == "card-data-created" || data["event"] == "overwrite-confirmed" {
						choice, ok := data["prompt_yesno"].(map[string]any)
						if !ok || choice["source"] != "header" || choice["selection"] != data["prompt_headers"].(map[string]any)["yesno"] || choice["widget"] != nil {
							t.Fatal("current header-source prompt observation differs", data)
						}
						// The frozen oracle predates the additive source observation.
						delete(data, "prompt_yesno")
					}
					if cohort == "sequence" && data["event"] == "overwrite-confirmed" {
						prompt, ok := data["prompt"].(map[string]any)
						display, numbered := data["display_file"].(float64)
						prefix := "OverwriteFile" + strconv.Itoa(int(display))
						if !ok || !numbered || prompt["text"] != prefix+"andsave?" {
							t.Fatal("current overwrite prompt differs from exact selected file", data)
						}
						prompt["text"] = prefix // The frozen oracle stores the historical short label.
					}
				}
				if cohort == "sequence" && runIndex == 1 && !overwriteSeen {
					t.Fatal("run2 lacks observed File1 overwrite witness")
				}
				for _, value := range normalized["captures"].([]any) {
					value.(map[string]any)["receipt_sha256"] = "NORMALIZED_RECEIPT_SHA256"
				}
				var expected map[string]any
				_ = json.Unmarshal(pairedOracle.ExpectedReport, &expected)
				if !reflect.DeepEqual(normalized, expected) {
					actual, _ := json.Marshal(normalized)
					t.Fatalf("paired full normalized report differs: %s", actual)
				}
				cardFixture := record.CardFixture
				savedCard, _ := os.ReadFile(cardFixture)
				actualCard, _ := os.ReadFile(filepath.Join(pairedProfile.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
				if !bytes.Equal(actualCard, savedCard) {
					t.Fatal("paired exact File2 persistence/original File1 sentinel")
				}
				stateKey := "advanced"
				if cohort == "sequence" {
					stateKey = "terminal"
				}
				if !reflect.DeepEqual(finalStep.UI.Saved, pairedOracle.States[stateKey]) {
					t.Fatal("paired actual advancement footprint")
				}
				if cohort == "sequence" {
					row := sequenceResult.Runs[runIndex]
					carry, _ := os.ReadFile(row.Carry.Path)
					if !bytes.Equal(carry, savedCard) || row.Carry.SHA256 != fmt.Sprintf("%x", sha256.Sum256(carry)) || row.InitialCardSHA256 != pairedProfile.Inputs["card"].SHA256 {
						t.Fatal("actual postflush carry binding")
					}
					// The story check binds the qualifying report to the run's
					// session and ISO: another session or ISO hash is refused.
					otherSession, otherISO := pairedProfile, pairedProfile
					otherSession.Session += "-other"
					otherISO.Inputs = maps.Clone(pairedProfile.Inputs)
					otherISO.Inputs["iso"] = RegistryInput{Path: pairedProfile.Inputs["iso"].Path, Size: pairedProfile.Inputs["iso"].Size, SHA256: strings.Repeat("0", 64)}
					for _, bound := range []struct {
						profile ProbeLifecycleProfile
						reason  string
					}{{pairedProfile, ""}, {otherSession, "final source report is not bound to the session and ISO"}, {otherISO, "final source report is not bound to the session and ISO"}} {
						if _, _, reason := checkProbeStory(bound.profile, pairedProfile.Scenario.Recipe, pairedResult, nil, false); reason != bound.reason {
							t.Fatalf("story %d session and ISO binding: %q, want %q", runIndex+1, reason, bound.reason)
						}
					}
					for _, variant := range []string{"wrong-recipe", "wrong-slot", "missing-terminal", "out-of-order", "unproved-prompt"} {
						if variant == "unproved-prompt" && runIndex == 2 {
							continue
						}
						var mutant ProbeEvidenceBundle
						_ = json.Unmarshal(evidenceRaw, &mutant)
						switch variant {
						case "wrong-recipe":
							mutant.Story.Recipe = "alternate-slots"
							if runIndex == 2 {
								mutant.Story.Recipe = "first-create"
							}
						case "wrong-slot":
							var row map[string]any
							_ = json.Unmarshal(mutant.Events[0].Data, &row)
							row["slot"] = float64(1)
							if runIndex == 2 {
								row["slot"] = float64(0)
							}
							mutant.Events[0].Data, _ = json.Marshal(row)
						case "missing-terminal":
							mutant.Story.TerminalEventID = 0
						case "out-of-order":
							mutant.Events[0], mutant.Events[1] = mutant.Events[1], mutant.Events[0]
						case "unproved-prompt":
							for index, event := range mutant.Events {
								var row map[string]any
								_ = json.Unmarshal(event.Data, &row)
								if row["event"] == "card-data-created" || row["event"] == "overwrite-confirmed" {
									delete(row, "prompt")
									mutant.Events[index].Data, _ = json.Marshal(row)
								}
							}
						}
						mutantRaw, _ := json.Marshal(mutant)
						outcome, err := reportProbeEvidence(mutantRaw)
						if err == nil && outcome.Status == "PASS" {
							t.Error(variant, "promoted incomplete source story")
						}
					}
					continue
				}
				if cohort == "newgame" {
					acks, _ := os.ReadFile(probeFixtureSidePath(pairedProfile.Root, "preparation-acks.txt"))
					if string(acks) != "1" {
						t.Fatal("preparation must acknowledge exactly once")
					}
					for _, variant := range []string{"missing-preparation-image", "ack-before-image", "uninitialized-image", "missing-final-resave"} {
						var mutant ProbeEvidenceBundle
						_ = json.Unmarshal(evidenceRaw, &mutant)
						switch variant {
						case "missing-preparation-image":
							mutant.Captures = append(mutant.Captures[:2], mutant.Captures[3:]...)
						case "ack-before-image":
							mutant.Events[4], mutant.Events[5] = mutant.Events[5], mutant.Events[4]
						case "uninitialized-image":
							var row map[string]any
							_ = json.Unmarshal(mutant.Events[4].Data, &row)
							row["state"] = pairedOracle.States["initial"]
							mutant.Events[4].Data, _ = json.Marshal(row)
						case "missing-final-resave":
							mutant.Events = append(mutant.Events[:7], mutant.Events[8:]...)
						}
						mutantRaw, _ := json.Marshal(mutant)
						result, err := reportProbeEvidence(mutantRaw)
						if err == nil && result.Status == "PASS" {
							t.Error(variant, "unsafe preparation evidence accepted")
						}
					}
					return
				}
				for _, variant := range []string{"wrong-slot", "changed-fingerprint", "incomplete-pair", "missing-capture", "out-of-order", "stale-epoch"} {
					var mutant ProbeEvidenceBundle
					_ = json.Unmarshal(evidenceRaw, &mutant)
					switch variant {
					case "wrong-slot", "changed-fingerprint":
						var row map[string]any
						_ = json.Unmarshal(mutant.Events[3].Data, &row)
						if variant == "wrong-slot" {
							row["slot"] = float64(0)
						} else {
							row["state"].(map[string]any)["players"].([]any)[3].(map[string]any)["record_sha256"] = strings.Repeat("f", 64)
						}
						mutant.Events[3].Data, _ = json.Marshal(row)
					case "incomplete-pair":
						mutant.Events = append(mutant.Events[:6], mutant.Events[7:]...)
						mutant.Captures = append(mutant.Captures[:4], mutant.Captures[5:]...)
					case "missing-capture":
						mutant.Captures = mutant.Captures[1:]
					case "out-of-order":
						mutant.Events[7], mutant.Events[8] = mutant.Events[8], mutant.Events[7]
					case "stale-epoch":
						mutant.Captures[3].Admission = mutant.Captures[1].Admission
					}
					mutantRaw, _ := json.Marshal(mutant)
					result, err := reportProbeEvidence(mutantRaw)
					if err == nil && result.Status == "PASS" {
						t.Error(variant, "unsafe paired evidence accepted")
					}
				}
				prefixProfile := pairedProfile
				prefixProfile.Root = privateProbeTestRoot(t)
				prefixProfile.ProgramArgs = append(slices.Clone(pairedProfile.ProgramArgs), "tampered-prefix")
				prefixProfile.Requests = append(slices.Clone(pairedProfile.Requests[:3]), ProbeLifecycleRequest{Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "4-stop"})
				prefixRaw, _ := json.Marshal(prefixProfile)
				prefixResult, prefixErr := runProbeLifecycle(prefixRaw, time.Now())
				for _, step := range prefixResult.Steps {
					if step.Owned != nil {
						if _, err := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, prefixProfile.Program.SHA256); err == nil {
							reapProbeTestProcess(step.Owned.PID)
						}
					}
				}
				if prefixErr != nil || len(prefixResult.Steps) != 4 || prefixResult.Status != "INCOMPLETE" || prefixResult.Steps[2].Status != "UNKNOWN" || !strings.HasPrefix(prefixResult.Steps[2].Reason, "owned event prefix or identity changed: ") || !reflect.DeepEqual(prefixResult.Steps[2].Effects, []string{"quiescent"}) || prefixResult.Steps[3].Status != "COMPLETED" {
					t.Fatalf("tampered prefix refusal: %+v %v", prefixResult, prefixErr)
				}
				traceRaw, _ := os.ReadFile(probeFixtureSidePath(prefixProfile.Root, "scenario-inputs.json"))
				var prefixTrace []string
				_ = json.Unmarshal(traceRaw, &prefixTrace)
				if slices.Contains(prefixTrace, "R3") {
					t.Fatal("tampered journal reached reset effect")
				}
				originalCard, _ := os.ReadFile(pairedCardPath)
				if !bytes.Equal(originalCard, initialCard) {
					t.Fatal("paired original card changed")
				}
			}
			if cohort == "sequence" {
				original, _ := os.ReadFile(pairedCardPath)
				if !bytes.Equal(original, initialCard) {
					t.Fatal("sequence original H0 mutated")
				}
				input, _ := json.Marshal(sequenceSpec)
				if _, err := runProbeSequence(input, ""); err == nil {
					t.Fatal("pending/source prefix replay admitted")
				}
				for _, variant := range []string{"wrong-carry-claim", "failed-first-run"} {
					var mutant ProbeSequenceSpec
					_ = json.Unmarshal(input, &mutant)
					mutant.Root = privateProbeTestRoot(t)
					for index := range mutant.Profiles {
						mutant.Profiles[index].Root = filepath.Join(mutant.Root, fmt.Sprintf("run-%d", index+1))
						_ = os.Mkdir(mutant.Profiles[index].Root, 0700)
					}
					if variant == "wrong-carry-claim" {
						mutant.Profiles[1].Inputs["card"] = mutant.Profiles[0].Inputs["card"]
					} else {
						mutant.Profiles[0].Scenario.MaxUIReads = 1
					}
					mutantRaw, _ := json.Marshal(mutant)
					outcome, err := runProbeSequence(mutantRaw, "")
					if variant == "wrong-carry-claim" {
						if err == nil || len(outcome.Runs) != 0 {
							t.Fatal("unqualified carry claim reached execution")
						}
					} else if err != nil || outcome.Status != "INCOMPLETE" || len(outcome.Runs) != 1 || outcome.Runs[0].Carry != nil {
						t.Fatal("failed source run promoted carry/next profile")
					}
					for _, name := range []string{"carry-1.ps2", "run-2-profile.json"} {
						if _, err := os.Lstat(filepath.Join(mutant.Root, name)); !os.IsNotExist(err) {
							t.Fatal("failed source run published", name)
						}
					}
				}
			}
		})
	}
}

// probeLifecycleTestProfile builds the controlled-child profile shared by the
// standalone lifecycle tests: this test binary as the program, the scaled Go
// policy fixture and synthetic source inputs. It returns the source card bytes
// so a test can prove the original card unchanged.
func probeLifecycleTestProfile(t *testing.T, session string, childArgs ...string) (ProbeLifecycleProfile, string) {
	t.Helper()
	t.Setenv("DOKAPON_PROBE_LIFECYCLE_CHILD", "1")
	var source struct {
		SourceFormat string `json:"source_format"`
		Settings     string `json:"settings"`
		SourceCard   string `json:"source_card"`
	}
	raw, err := os.ReadFile("testdata/probe-lifecycle.json")
	if err != nil || json.Unmarshal(raw, &source) != nil {
		t.Fatal("lifecycle source fixture", err)
	}
	var policyFixture struct {
		Policy ProbeLifecyclePolicy `json:"go_policy"`
	}
	raw, err = os.ReadFile("testdata/probe-lifecycle-policy.json")
	if err != nil || json.Unmarshal(raw, &policyFixture) != nil || policyFixture.Policy.MaxRecoveries != 1 {
		t.Fatal("bounded recovery policy fixture", err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	profile := ProbeLifecycleProfile{
		Version: 1, SourceFormat: source.SourceFormat, Session: session,
		Program:     RegistryInput{Path: executable, Size: int64(len(program)), SHA256: fmt.Sprintf("%x", sha256.Sum256(program))},
		ProgramArgs: append([]string{"-test.run=^TestProbeLifecycleChild$", "--"}, childArgs...),
		Inputs:      map[string]RegistryInput{}, Policy: &policyFixture.Policy,
		ReadyTimeoutMS: 2000, StopTimeoutMS: 2000, QuietMS: 20,
	}
	sources := t.TempDir()
	for role, content := range map[string]string{"iso": "synthetic-iso", "bios": "synthetic-bios", "card": source.SourceCard, "settings": source.Settings} {
		path := filepath.Join(sources, role+".bin")
		if err := os.WriteFile(path, []byte(content), 0400); err != nil {
			t.Fatal(err)
		}
		profile.Inputs[role] = RegistryInput{Path: path, Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))}
	}
	if !slices.Contains(childArgs, "scenario-newgame") {
		return profile, source.SourceCard
	}
	// The new-game front end starts from the paired initial card and reads
	// the screen through a printable-ASCII glyph map.
	glyphs := map[string]string{}
	for character := 32; character < 127; character++ {
		glyphs[strconv.Itoa(character)] = string(rune(character))
	}
	glyphRaw, _ := json.Marshal(glyphs)
	glyphPath := filepath.Join(sources, "glyphmap.json")
	card, err := os.ReadFile("testdata/probe-paired-card-initial.bin")
	cardPath := filepath.Join(sources, "card-initial.bin")
	if err != nil || os.WriteFile(glyphPath, glyphRaw, 0400) != nil || os.WriteFile(cardPath, card, 0400) != nil {
		t.Fatal("new-game fixture", err)
	}
	profile.ProgramArgs = append(profile.ProgramArgs, "startup-card-ready")
	profile.Inputs["card"] = RegistryInput{Path: cardPath, Size: int64(len(card)), SHA256: fmt.Sprintf("%x", sha256.Sum256(card))}
	profile.Scenario = &ProbeScenarioSpec{ID: probeTestScenarioID, Glyphmap: RegistryInput{Path: glyphPath, Size: int64(len(glyphRaw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(glyphRaw))}, TimeoutMS: 30000, FrontEndTimeoutMS: 120000, NoTutorial: true, MaxUIReads: 4096}
	return profile, string(card)
}

// TestProbeLifecycleInputRefusals pins the prepare step's refusal of its
// pinned source inputs: the exact reason strings and the role order that
// picks the first refusal. The preflight shares this check, so these bytes
// must not move when it does. Rows that rely on POSIX modes run on Linux only.
func TestProbeLifecycleInputRefusals(t *testing.T) {
	profile, _ := probeLifecycleTestProfile(t, "offline-input-refusals")
	profile.Requests = []ProbeLifecycleRequest{{Session: profile.Session, Operation: "initial", Phase: "requested", Nonce: "1-initial"}, {Session: profile.Session, Operation: "stop", Phase: "requested", Nonce: "2-stop"}}
	otherHash := strings.Repeat("0", 64)
	for _, row := range []struct {
		name, reason string
		posix        bool
		late         bool // the controller started 3 s ago
		breakInputs  func(t *testing.T, candidate *ProbeLifecycleProfile)
	}{
		{name: "iso missing", reason: "lifecycle input role identity differs: iso", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			candidate.Inputs["iso"] = RegistryInput{Path: candidate.Inputs["iso"].Path + ".absent", Size: candidate.Inputs["iso"].Size, SHA256: candidate.Inputs["iso"].SHA256}
		}},
		{name: "settings size", reason: "lifecycle input role identity differs: settings", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			settings := candidate.Inputs["settings"]
			settings.Size++
			candidate.Inputs["settings"] = settings
		}},
		{name: "bios writable", reason: "lifecycle input role identity differs: bios", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			if err := os.Chmod(candidate.Inputs["bios"].Path, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "card linked", reason: "source card is not exclusive", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			if err := os.Link(candidate.Inputs["card"].Path, candidate.Inputs["card"].Path+".link"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "iso unreadable", reason: "lifecycle input unavailable: iso", posix: true, breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			if err := os.Chmod(candidate.Inputs["iso"].Path, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "card hash", reason: "lifecycle input hash differs: card", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			card := candidate.Inputs["card"]
			card.SHA256 = otherHash
			candidate.Inputs["card"] = card
		}},
		{name: "program hash", reason: "lifecycle input hash differs: program", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			candidate.Program.SHA256 = otherHash
		}},
		// Order: the first broken role in iso, settings, bios, card, program wins.
		{name: "card and settings", reason: "lifecycle input role identity differs: settings", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			card, settings := candidate.Inputs["card"], candidate.Inputs["settings"]
			card.SHA256, settings.SHA256 = otherHash, otherHash
			settings.Size++
			candidate.Inputs["card"], candidate.Inputs["settings"] = card, settings
		}},
		{name: "program and bios", reason: "lifecycle input hash differs: bios", breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			bios := candidate.Inputs["bios"]
			bios.SHA256 = otherHash
			candidate.Inputs["bios"], candidate.Program.SHA256 = bios, otherHash
		}},
		// The work deadline: the prepare step's own cutoff reason, not an input refusal.
		{name: "deadline cutoff", reason: probeControllerCutoff, late: true, breakInputs: func(t *testing.T, candidate *ProbeLifecycleProfile) {
			candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: 2, MaxRetainedFrames: 16, MaxManagedFiles: 256, MaxManagedBytes: 512 << 20, MaxJournalBytes: 1 << 20}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.posix && runtime.GOOS == "windows" {
				t.Skip("relies on POSIX file modes")
			}
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			candidate.Inputs = map[string]RegistryInput{}
			sources := t.TempDir()
			for role, input := range profile.Inputs {
				data, err := os.ReadFile(input.Path)
				path := filepath.Join(sources, filepath.Base(input.Path))
				if err != nil || os.WriteFile(path, data, 0400) != nil {
					t.Fatal("input copy", role, err)
				}
				input.Path = path
				candidate.Inputs[role] = input
			}
			row.breakInputs(t, &candidate)
			raw, _ := json.Marshal(candidate)
			started := time.Now()
			if row.late {
				started = started.Add(-3 * time.Second)
			}
			outcome, err := runProbeLifecycle(raw, started)
			if err != nil || len(outcome.Steps) == 0 || outcome.Steps[0].Reason != row.reason || outcome.Status != "INCOMPLETE" || outcome.Steps[0].Owned != nil {
				t.Fatalf("prepare refusal: want %q, got %+v %v", row.reason, outcome.Steps, err)
			}
		})
	}

	// The native roles: the Flatpak launcher, the BIOS companions and the
	// portal ISO alias follow the five base roles in this order, through the
	// same check and reasons. A Flatpak profile cannot run offline, so these
	// rows call the shared role builder and check directly.
	sources := t.TempDir()
	native := ProbeLifecycleProfile{Inputs: map[string]RegistryInput{}}
	for _, name := range []string{"iso.bin", "settings.ini", "bios.bin", "card.ps2", "program", "launcher", "bios.nvm", "alias.iso"} {
		path := filepath.Join(sources, name)
		if err := os.WriteFile(path, []byte(name), 0400); err != nil {
			t.Fatal(err)
		}
		input := RegistryInput{Path: path, Size: int64(len(name)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(name)))}
		switch name {
		case "program":
			native.Program = input
		case "launcher":
			native.Flatpak = &ProbeFlatpakLaunch{Launcher: input, BIOSCompanions: map[string]RegistryInput{}}
		case "bios.nvm":
			native.Flatpak.BIOSCompanions[name] = input
		case "alias.iso":
			native.Flatpak.ISOAlias = path
		default:
			native.Inputs[strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".bin"), ".ini"), ".ps2"), ".iso")] = input
		}
	}
	// The alias names the image's own bytes under the portal spelling.
	if err := os.Remove(native.Flatpak.ISOAlias); err != nil || os.Link(native.Inputs["iso"].Path, native.Flatpak.ISOAlias) != nil {
		t.Fatal("portal alias", err)
	}
	inputs, order, err := probeLifecycleSourceRoles(native)
	if err != nil || !slices.Equal(order, []string{"iso", "settings", "bios", "card", "program", "launcher", "bios:bios.nvm", "portal-iso"}) {
		t.Fatal("native role order", order, err)
	}
	for _, role := range order {
		if refusal := checkProbeLifecycleInput(role, inputs[role], nil); refusal != probeInputAccepted {
			t.Fatal("native role refused", role, refusal.reason(role))
		}
	}
	for role, want := range map[string]string{"launcher": "lifecycle input hash differs: launcher", "bios:bios.nvm": "lifecycle input hash differs: bios:bios.nvm", "portal-iso": "lifecycle input role identity differs: portal-iso"} {
		input := inputs[role]
		if role == "portal-iso" {
			input.Path += ".absent"
		} else {
			input.SHA256 = otherHash
		}
		if got := checkProbeLifecycleInput(role, input, nil).reason(role); got != want {
			t.Errorf("%s: want %q, got %q", role, want, got)
		}
	}
	// The launcher, like the program, may be writable; a companion may not.
	if err := os.Chmod(inputs["launcher"].Path, 0700); err != nil || checkProbeLifecycleInput("launcher", inputs["launcher"], nil) != probeInputAccepted {
		t.Fatal("writable launcher", err)
	}
	if err := os.Chmod(inputs["bios:bios.nvm"].Path, 0600); err != nil || checkProbeLifecycleInput("bios:bios.nvm", inputs["bios:bios.nvm"], nil) != probeInputIdentity {
		t.Fatal("writable BIOS companion", err)
	}
	native.Flatpak.BIOSCompanions = map[string]RegistryInput{"other.nvm": {Path: filepath.Join(sources, "other.nvm")}}
	if _, _, err := probeLifecycleSourceRoles(native); err == nil || err.Error() != "BIOS companion is outside the pinned source stem" {
		t.Fatal("companion outside the BIOS stem", err)
	}
	// A deadline that passes while hashing reads as a hash refusal; the
	// prepare step then records its own cutoff (the row above).
	expired := &ProbeLifecycleTiming{workDeadline: time.Now().Add(-time.Second)}
	if refusal := checkProbeLifecycleInput("iso", inputs["iso"], expired); refusal != probeInputHash {
		t.Fatal("expired hashing", refusal.reason("iso"))
	}
}

func TestProbeLifecycleRecoveryBudget(t *testing.T) {
	profile, sourceCard := probeLifecycleTestProfile(t, "offline-recovery-budget", "watch-stall")
	for _, row := range []struct {
		name, reason string
		operations   []string
		statuses     []string
		noPolicy     bool
		attempts     int
		budget       uint64
		elapsed      time.Duration
		wall         time.Duration // outer wall deadline relative to controller start
		forced       bool          // STOP records a forced end (probeTestForcedEnd)
	}{
		{name: "deadline-during-cold-terminate", operations: []string{"initial", "cold", "stop"}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED"}, budget: 2},
		{name: "deadline-during-stop", operations: []string{"initial", "stop"}, statuses: []string{"COMPLETED", "COMPLETED"}, budget: 2},
		{name: "deadline-during-settle-exhausted", operations: []string{"initial", "pause", "stop", "recover", "stop"}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, budget: 2},
		{name: "deadline-during-settle", operations: []string{"initial", "pause", "stop", "recover", "stop"}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, budget: 2},
		{name: "deadline-before-launch", operations: []string{"initial", "stop"}, statuses: []string{"REFUSED", "REFUSED"}, budget: 2, elapsed: 3 * time.Second},
		{name: "deadline-during-owned-startup", operations: []string{"initial", "watch", "stop"}, statuses: []string{"UNKNOWN", "REFUSED", "COMPLETED"}, budget: 2},
		// A wall-bound run keeps the full 30s STOP reserve, so 31s leaves 1s of work.
		{name: "wall-deadline-passed-at-entry", operations: []string{"initial", "stop"}, statuses: []string{"REFUSED", "REFUSED"}, wall: -time.Second},
		{name: "wall-deadline-during-owned-startup", operations: []string{"initial", "watch", "stop"}, statuses: []string{"UNKNOWN", "REFUSED", "COMPLETED"}, wall: 31 * time.Second},
		{name: "wall-deadline-replay", operations: []string{"initial", "stop"}, statuses: []string{"COMPLETED", "COMPLETED"}, wall: 31 * time.Second},
		// Any forced end ends the run with an UNKNOWN step (owner rule: never wrong).
		{name: "forced-stop", operations: []string{"initial", "stop"}, statuses: []string{"COMPLETED", "UNKNOWN"}, wall: 31 * time.Second, forced: true},
		{name: "forced-cold", operations: []string{"initial", "cold", "stop"}, statuses: []string{"COMPLETED", "UNKNOWN"}, wall: 31 * time.Second, forced: true},
		{name: "non-stop-tail", operations: []string{"initial", "stop", "watch"}},
		{name: "recover-without-stop", operations: []string{"initial", "recover"}},
		{name: "recover-without-budget", operations: []string{"initial", "stop", "recover"}, noPolicy: true},
		{name: "unspent-budget", operations: []string{"initial", "stop", "recover"}, statuses: []string{"COMPLETED", "COMPLETED", "REFUSED"}, reason: "terminal recovery requires exhausted budget"},
		{name: "exhausted-budget", operations: []string{"initial", "watch", "stop", "recover", "watch", "stop", "recover"}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED"}, reason: "explicit Go recovery budget exhausted", attempts: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			started := time.Now().Add(-row.elapsed)
			if row.wall != 0 {
				wall := started.Add(row.wall).Round(0)
				candidate.WallDeadline = &wall
				if row.name == "wall-deadline-during-owned-startup" {
					candidate.ProgramArgs = append(slices.Clone(candidate.ProgramArgs), "verify-status-stuck")
				}
				candidate.ReadyTimeoutMS, candidate.StopTimeoutMS = 8000, 5000
			}
			if row.budget != 0 {
				candidate.Frames = &ProbeFramePolicy{MaxRunSeconds: row.budget, MaxRetainedFrames: 16, MaxManagedFiles: 256, MaxManagedBytes: 512 << 20, MaxJournalBytes: 1 << 20}
				switch row.name {
				case "deadline-during-settle", "deadline-during-settle-exhausted":
					if row.name == "deadline-during-settle-exhausted" {
						candidate.ProgramArgs = append(slices.Clone(candidate.ProgramArgs), "exhaust-after-pause")
					}
					// Widen only the controlled settling window so CPU scheduling cannot miss it.
					original := probeLifecycleActions
					probeLifecycleActions = bytes.Replace(original, []byte(`"pause_settle_ms": 50,`), []byte(`"pause_settle_ms": 5000,`), 1)
					t.Cleanup(func() { probeLifecycleActions = original })
				case "deadline-during-stop", "deadline-during-cold-terminate":
					candidate.ProgramArgs = append(slices.Clone(candidate.ProgramArgs), "delayed-final-flush")
				default:
					candidate.ProgramArgs = append(slices.Clone(candidate.ProgramArgs), "verify-status-stuck")
				}
				candidate.ReadyTimeoutMS, candidate.StopTimeoutMS = 8000, 5000
			}
			if row.noPolicy {
				candidate.Policy = nil
			}
			if row.forced {
				probeTestForcedEnd = func(ProbeProcessRecord) bool { return true }
				t.Cleanup(func() { probeTestForcedEnd = nil })
			}
			for index, operation := range row.operations {
				candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+1, operation)})
			}
			input, _ := json.Marshal(candidate)
			outcome, err := runProbeLifecycle(input, started)
			for _, step := range outcome.Steps {
				if step.Owned != nil {
					if _, observed := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, candidate.Program.SHA256); observed == nil {
						reapProbeTestProcess(step.Owned.PID)
					}
				}
			}
			if row.statuses == nil {
				entries, _ := os.ReadDir(candidate.Root)
				if err == nil || err.Error() != "bounded lifecycle slice must end with an explicit stop request" || len(entries) != 0 {
					t.Fatalf("invalid terminal request reached effects: %v %v", err, entries)
				}
				return
			}
			if err != nil || len(outcome.Steps) != len(row.statuses) {
				t.Fatalf("terminal recovery steps: %+v %v", outcome, err)
			}
			for index, step := range outcome.Steps {
				if step.Status != row.statuses[index] {
					t.Errorf("step %d status: %+v", index, step)
				}
			}
			last := outcome.Steps[len(outcome.Steps)-1]
			if row.forced {
				// The forced step is UNKNOWN, lists what it leaves unknown, and is
				// the last step: a cold run never relaunches or stops again. The
				// timing receipt is still published; a stop also publishes every
				// effect receipt. The last safe card is internal and unused once
				// the run has ended, so it is not observable here.
				unknown := last.ForcedEndUnknown
				if outcome.Status != "INCOMPLETE" || len(unknown) < 2 || !slices.Equal(unknown[:2], []string{"PCSX2.ini", probePlaytimeFile}) || !slices.Equal(outcome.ForcedEndUnknown, unknown) || last.Reason != "forced end leaves "+strings.Join(unknown, ", ")+" unknown" {
					t.Fatalf("forced end step: %+v", outcome)
				}
				if _, err := os.Stat(filepath.Join(candidate.Root, "receipts", "controller-timing.json")); err != nil || outcome.DisposalTiming == nil {
					t.Fatal("forced end lost its timing receipt", err)
				}
				effects, _ := filepath.Glob(filepath.Join(candidate.Root, "receipts", last.Request.Nonce+"-*.complete.json"))
				switch row.name {
				case "forced-stop":
					if len(last.Effects) < 2 || last.Effects[0] != "terminate" || last.Effects[1] != "flush" || len(effects) != len(last.Effects) {
						t.Fatalf("forced stop effects and receipts: %v %v", last.Effects, effects)
					}
					// A later invocation on the same root reads the forced end from
					// its cleanup record and never relaunches: recover refuses.
					probeTestForcedEnd = nil
					wall := time.Now().Add(time.Minute).Round(0)
					candidate.WallDeadline = &wall
					for index, operation := range []string{"recover", "stop"} {
						candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: fmt.Sprintf("%d-%s", index+3, operation)})
					}
					again, _ := json.Marshal(candidate)
					continued, continueErr := runProbeLifecycle(again, time.Now())
					if len(continued.Steps) < 3 || continued.Steps[2].Status != "REFUSED" || !strings.HasPrefix(continued.Steps[2].Reason, "an earlier forced end (cleanup-epoch-") || len(continued.Steps[2].Effects) != 0 {
						t.Fatalf("continuation after a forced stop: %v %+v", continueErr, continued.Steps)
					}
				case "forced-cold":
					if !slices.Equal(last.Effects, []string{"terminate"}) {
						t.Fatalf("forced cold went past its flush: %v", last.Effects)
					}
				}
				return
			}
			if row.wall != 0 {
				timing := outcome.Timing
				switch row.name {
				case "wall-deadline-passed-at-entry":
					// Admitted with no work window: nothing launches, nothing stops.
					if outcome.Status != "INCOMPLETE" || timing == nil || timing.LimitSeconds != 0 || timing.StopReserveNS != 0 || !timing.WorkExpired || !timing.Overrun || outcome.Steps[0].Reason != probeControllerCutoff || len(outcome.Steps[0].Effects) != 0 || last.Owned != nil {
						t.Fatalf("passed wall deadline: %+v %+v", timing, outcome.Steps)
					}
				case "wall-deadline-during-owned-startup":
					if outcome.Status != "INCOMPLETE" || timing == nil || timing.LimitSeconds != 31 || timing.StopReserveNS != int64(30*time.Second) || !timing.WorkExpired || timing.Overrun || outcome.Steps[0].Reason != probeControllerCutoff || !slices.Equal(last.Effects, []string{"terminate", "flush"}) {
						t.Fatalf("frameless wall cutoff during startup: %+v %+v", timing, outcome.Steps)
					}
				case "wall-deadline-replay":
					// A later invocation with a deadline already past replays the
					// completed steps and keeps the recorded limits.
					passed := time.Now().Add(-time.Second).Round(0)
					candidate.WallDeadline = &passed
					again, _ := json.Marshal(candidate)
					replay, err := runProbeLifecycle(again, time.Now())
					if err != nil || outcome.Status != "COMPLETED" || len(replay.Steps) != 2 || !replay.Steps[0].Replayed || !replay.Steps[1].Replayed || replay.DisposalTiming == nil || outcome.DisposalTiming == nil || *replay.DisposalTiming != *outcome.DisposalTiming || replay.DisposalTiming.LimitSeconds != 31 {
						t.Fatalf("wall deadline replay: %+v %+v %v", outcome, replay, err)
					}
				}
				return
			}
			if row.budget != 0 {
				timing := outcome.Timing
				if row.name == "deadline-during-cold-terminate" {
					cold := outcome.Steps[1]
					before := candidate.Inputs["card"].SHA256
					card, cardErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
					original, sourceErr := os.ReadFile(candidate.Inputs["card"].Path)
					logs, logErr := filepath.Glob(filepath.Join(candidate.Root, "child-epoch-*.log"))
					if outcome.Status != "INCOMPLETE" || timing == nil || !timing.WorkExpired || !timing.Overrun || cold.Reason != probeControllerCutoff || !slices.Equal(cold.Effects, []string{"terminate"}) || cold.CardBefore != before || cold.CardAfter != "" {
						t.Fatalf("interrupted cold termination: %+v", outcome)
					}
					if !slices.Equal(last.Effects, []string{"terminate", "flush"}) || last.CardAfter == before || cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != last.CardAfter || sourceErr != nil || string(original) != sourceCard || logErr != nil || len(logs) != 1 {
						t.Fatalf("cold relaunch or missing stable flush: %+v %v %v %v %v", last, logs, cardErr, sourceErr, logErr)
					}
					return
				}
				if strings.HasPrefix(row.name, "deadline-during-settle") {
					exhausted := row.name == "deadline-during-settle-exhausted"
					pause, stopped := outcome.Steps[1], outcome.Steps[2]
					if timing == nil || !timing.WorkExpired || !slices.Equal(pause.Effects, []string{"status-running"}) || !strings.HasPrefix(pause.Reason, probeControllerCutoff) || stopped.CardAfter == "" || outcome.Steps[3].Reason != probeControllerCutoff || last.Reason != "safe stop requires an established owned child" || len(last.Effects) != 0 {
						t.Fatalf("expired settle, recovery or redundant STOP: %+v", outcome)
					}
					path := filepath.Join(candidate.Root, "receipts", "2-pause-01-toggle-pause")
					var ack struct {
						ProbeLifecycleEffect
						Inputs []ProbeInputAcknowledgement `json:"acknowledged_unsettled_inputs"`
					}
					data, readErr := os.ReadFile(path + ".acknowledged.json")
					if len(pause.UnsettledInputs) != 1 || pause.UnsettledInputs[0].EffectID != filepath.Base(path) || pause.UnsettledInputs[0].Command != "tap L3 0.05" || pause.UnsettledInputs[0].At.IsZero() {
						t.Fatal("returned report lost the acknowledged command", pause.UnsettledInputs)
					}
					if exhausted {
						if !os.IsNotExist(readErr) || !strings.Contains(pause.Reason, "input acknowledgement publication failed: artifact ordinary capacity exceeded") {
							t.Fatalf("unacknowledged publication result: %v %s", readErr, pause.Reason)
						}
					} else if readErr != nil || json.Unmarshal(data, &ack) != nil || ack.Phase != "acknowledged" || !reflect.DeepEqual(ack.Inputs, pause.UnsettledInputs) {
						t.Fatalf("lost independently acknowledged tap: %s %v", data, readErr)
					}
					if _, err := os.Lstat(path + ".complete.json"); !os.IsNotExist(err) {
						t.Fatal("interrupted settle credited a completed effect", err)
					}
					return
				}
				expiredWork := row.name != "deadline-during-stop"
				if outcome.Status != "INCOMPLETE" || timing == nil || timing.WorkExpired != expiredWork || !timing.Overrun || timing.StopReserveNS != int64(100*time.Millisecond) || timing.ElapsedNS < int64(2*time.Second) || timing.CleanupNS <= 0 || timing.CleanupNS > timing.ElapsedNS || expiredWork && outcome.Steps[0].Reason != probeControllerCutoff {
					t.Fatalf("deadline timing or refusal: %+v %+v", timing, outcome.Steps)
				}
				if outcome.DisposalTiming == nil || !outcome.DisposalTiming.Overrun || outcome.DisposalTiming.ElapsedNS > timing.ElapsedNS {
					t.Fatal("missing disposal timing", outcome.DisposalTiming, timing)
				}
				if row.elapsed != 0 {
					if len(outcome.Steps[0].Effects) != 0 || last.Owned != nil || last.CardAfter != "" {
						t.Fatalf("expired before launch: %+v", outcome)
					}
					if _, err := os.Stat(filepath.Join(candidate.Root, "child-epoch-0.log")); !os.IsNotExist(err) {
						t.Fatalf("expired launch created a child log: %v", err)
					}
				} else {
					if last.Owned == nil || !slices.Equal(last.Effects, []string{"terminate", "flush"}) || last.CardBefore == "" || last.CardAfter == "" || last.CardBefore == last.CardAfter || expiredWork && (outcome.Steps[1].Reason != probeControllerCutoff || len(outcome.Steps[1].Effects) != 0) {
						t.Fatalf("expired startup failed orderly stop: %+v", outcome)
					}
					card, err := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
					if err != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != last.CardAfter || timing.CleanupNS < int64(250*time.Millisecond) {
						t.Fatalf("stable post-exit card or cleanup measurement missing: %v %+v", err, timing)
					}
				}
				if !expiredWork {
					replay, err := runProbeLifecycle(input, time.Now())
					if err != nil || replay.Status != "INCOMPLETE" || !replay.OriginalReturnTimingUnknown || replay.Timing == nil || replay.Timing.Overrun || replay.DisposalTiming == nil || *replay.DisposalTiming != *outcome.DisposalTiming {
						t.Fatalf("replay lost original overrun: %+v %v", replay, err)
					}
				}
				if data, err := os.ReadFile(candidate.Inputs["card"].Path); err != nil || string(data) != sourceCard {
					t.Fatal("deadline changed the original card", err)
				}
				return
			}
			stopped := outcome.Steps[len(outcome.Steps)-2]
			card, cardErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
			if last.Reason != row.reason || last.RecoveryAttempts != row.attempts || last.RecoveryAttempts != stopped.RecoveryAttempts || last.Epoch != stopped.Epoch || last.Owned != nil || len(last.Effects) != 0 || cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != stopped.CardAfter {
				t.Errorf("terminal recovery changed stopped state/card: %+v %v", last, cardErr)
			}
			sourceCard, sourceErr := os.ReadFile(candidate.Inputs["card"].Path)
			if sourceErr != nil || fmt.Sprintf("%x", sha256.Sum256(sourceCard)) != candidate.Inputs["card"].SHA256 {
				t.Errorf("terminal recovery changed source card: %v", sourceErr)
			}
		})
	}
	// A continuation is a later invocation on the same root (plan 1.3, R2):
	// the completed steps replay, the unfinished failed step is UNKNOWN, and
	// recover is admitted only from the read-only failure rebuilt from the
	// durable receipts, with the last safe card from the replayed stop.
	// An operation written as a nonce ("6-stop") keeps that nonce, so a row can
	// leave a durable nonce out. A continuation that leaves one out or
	// reorders them is refused as a whole (refusal).
	// The tamper rows delete receipts by ordinal prefix or rewrite one field.
	removeReceipts := func(t *testing.T, receipts string, prefixes ...string) {
		for _, prefix := range prefixes {
			paths, _ := filepath.Glob(filepath.Join(receipts, prefix+"*"))
			for _, path := range paths {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	rewriteReceipt := func(t *testing.T, path, key string, value any) {
		var fields map[string]any
		data, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(data, &fields)
		}
		if err != nil {
			t.Fatal(err)
		}
		fields[key] = value
		data, _ = json.Marshal(fields)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct {
		name          string
		first         []string
		continuations [][]string                          // operations, nonce ordinal is position + 1
		statuses      []string                            // of the last continuation
		reason        string                              // of its recover step
		ambiguous     string                              // a pending effect receipt a crash left behind
		keep          bool                                // keep the receipts already at the ambiguous ordinal
		forge         string                              // "empty" or "renamed": the ambiguous receipt is forged
		tamper        func(t *testing.T, receipts string) // before the last continuation
		refusal       string                              // the error refusing the last continuation
	}{
		{name: "continuation recovers after a read-only failure", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "COMPLETED"}},
		{name: "continuation without a failure is refused", first: []string{"initial", "stop"}, continuations: [][]string{{"initial", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "COMPLETED", "REFUSED", "REFUSED"}, reason: "recovery requires proved disposal after a read-only failure"},
		{name: "continuation after an unfinished write is refused", first: []string{"initial", "watch", "stop"}, ambiguous: "2-cold-00-terminate.pending.json", continuations: [][]string{{"initial", "cold", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, reason: "recovery requires proved disposal after a read-only failure"},
		{name: "a second failure is refused", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"initial", "watch", "stop", "recover", "watch", "stop"}, {"initial", "watch", "stop", "recover", "watch", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, reason: "explicit Go recovery budget exhausted"},
		// The reviewer's two cases: a continuation that leaves out a spent recover
		// would see an unspent budget, and one that leaves out an unfinished
		// write would see only the read-only failure.
		{name: "a second recovery past the budget is refused", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"initial", "watch", "stop", "recover", "watch", "stop"}, {"initial", "watch", "stop", "7-recover", "8-stop"}}, refusal: "lifecycle continuation leaves out durable nonce 4-recover"},
		{name: "an ambiguous pending receipt is never ignored", first: []string{"initial", "watch", "stop"}, ambiguous: "4-cold-00-terminate.pending.json", continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, refusal: "lifecycle continuation leaves out durable nonce 4-cold"},
		{name: "a reordered continuation is refused", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"initial", "3-stop", "2-watch", "recover", "stop"}}, refusal: "lifecycle continuation reorders durable nonce 2-watch"},
		// A repeated durable nonce is a replay and keeps its first place, so a
		// repeat is accepted wherever it falls but cannot hide a reorder.
		{name: "a continuation that repeats a durable nonce is accepted", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"1-initial", "1-initial", "2-watch", "3-stop", "4-recover", "5-stop"}}, statuses: []string{"COMPLETED", "COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "COMPLETED"}},
		{name: "a non-adjacent repeat of a durable nonce is accepted", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"1-initial", "2-watch", "1-initial", "3-stop", "4-recover", "5-stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "COMPLETED", "COMPLETED", "COMPLETED"}},
		// The run refuses a request whose operation its nonce does not name, so
		// the pending receipt is checked against the valid 2-cold after it.
		{name: "a mismatched request ahead of a pending nonce is not its request", first: []string{"initial", "watch", "stop"}, ambiguous: "2-cold-00-terminate.pending.json", continuations: [][]string{{"1-initial", "2-cold:stop", "2-cold", "3-stop", "4-recover", "5-stop"}}, statuses: []string{"COMPLETED", "REFUSED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, reason: "recovery requires proved disposal after a read-only failure"},
		{name: "a repeat does not hide a reorder", first: []string{"initial", "watch", "stop"}, continuations: [][]string{{"1-initial", "3-stop", "2-watch", "3-stop", "4-recover", "5-stop"}}, refusal: "lifecycle continuation reorders durable nonce 2-watch"},
		// A crash inside recover leaves its launch unknown: the phase is
		// unknown and this invocation owns no process, so the stop and the second
		// recover both refuse and nothing launches.
		{name: "a crash during recover launches nothing", first: []string{"initial", "watch", "stop"}, ambiguous: "4-recover-01-launch.pending.json", continuations: [][]string{{"initial", "watch", "stop", "recover", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "UNKNOWN", "REFUSED", "REFUSED", "REFUSED"}, reason: "lifecycle operation not valid in current state"},
		// Tampering on the root (review R1 to R4): every receipt is checked,
		// none is trusted by its name.
		{name: "two durable nonces at one ordinal are refused", first: []string{"initial", "watch", "stop"}, ambiguous: "2-cold-00-terminate.pending.json", keep: true, continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, refusal: "durable lifecycle nonces 2-cold and 2-watch share an ordinal"},
		{name: "a completion of another profile is refused", first: []string{"initial", "watch", "stop"}, tamper: func(t *testing.T, receipts string) {
			rewriteReceipt(t, filepath.Join(receipts, "1-initial.complete.json"), "profile_sha256", strings.Repeat("0", 64))
		}, continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, refusal: "completed lifecycle receipt 1-initial is unreadable or belongs to another profile"},
		{name: "deleting a spent recover does not refund it", first: []string{"initial", "watch", "stop"}, tamper: func(t *testing.T, receipts string) {
			removeReceipts(t, receipts, "4-")
		}, continuations: [][]string{{"initial", "watch", "stop", "recover", "watch", "stop"}, {"initial", "watch", "stop", "5-watch", "6-stop", "7-recover", "8-stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, reason: "explicit Go recovery budget exhausted"},
		// The same refund attempt with the recover behind another new request:
		// the watch is refused on the stopped root and spends nothing, and the
		// recover after it is still past the budget.
		{name: "a recover behind another request is not refunded either", first: []string{"initial", "watch", "stop"}, tamper: func(t *testing.T, receipts string) {
			removeReceipts(t, receipts, "4-")
		}, continuations: [][]string{{"initial", "watch", "stop", "recover", "watch", "stop"}, {"initial", "watch", "stop", "5-watch", "6-stop", "7-watch", "8-recover", "9-stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED", "REFUSED"}, reason: "explicit Go recovery budget exhausted"},
		{name: "deleting everything after a recover leaves a newer startup", first: []string{"initial", "watch", "stop"}, tamper: func(t *testing.T, receipts string) {
			removeReceipts(t, receipts, "4-", "5-", "6-")
			// The offline harness writes no native startup receipt; this one stands
			// in for the one the deleted recover's launch would have left.
			if err := os.WriteFile(filepath.Join(filepath.Dir(receipts), "startup-epoch-1.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}, continuations: [][]string{{"initial", "watch", "stop", "recover", "watch", "stop"}, {"initial", "watch", "stop", "recover", "stop"}}, refusal: "startup receipt startup-epoch-1.json is newer than the rebuilt epoch 0"},
		{name: "an empty pending receipt is refused", first: []string{"initial", "watch", "stop"}, ambiguous: "2-watch-00-watch-progress.pending.json", forge: "empty", continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, refusal: "pending lifecycle receipt 2-watch-00-watch-progress.pending.json is not this session's effect for its request"},
		{name: "a renamed write receipt is refused", first: []string{"initial", "watch", "stop"}, ambiguous: "2-watch-00-watch-progress.pending.json", forge: "renamed", continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, refusal: "pending lifecycle receipt 2-watch-00-watch-progress.pending.json is not this session's effect for its request"},
		{name: "a forced end in a completed stop refuses recovery", first: []string{"initial", "watch", "stop"}, tamper: func(t *testing.T, receipts string) {
			rewriteReceipt(t, filepath.Join(receipts, "3-stop.complete.json"), "forced_end_unknown", []string{"PCSX2.ini"})
		}, continuations: [][]string{{"initial", "watch", "stop", "recover", "stop"}}, statuses: []string{"COMPLETED", "UNKNOWN", "COMPLETED", "REFUSED", "REFUSED"}, reason: "an earlier forced end (3-stop) left PCSX2.ini unknown; this root never relaunches"},
	} {
		t.Run(row.name, func(t *testing.T) {
			candidate := profile
			candidate.Root = privateProbeTestRoot(t)
			run := func(operations []string) (ProbeLifecycleReport, error) {
				candidate.Requests = nil
				for index, operation := range operations {
					nonce := fmt.Sprintf("%d-%s", index+1, operation)
					if named, sent, mismatched := strings.Cut(operation, ":"); mismatched {
						// "nonce:operation" sends an operation its nonce does not name.
						nonce, operation = named, sent
					} else if probeLifecycleNonce.MatchString(operation) {
						nonce = operation
						_, operation, _ = strings.Cut(operation, "-")
					}
					candidate.Requests = append(candidate.Requests, ProbeLifecycleRequest{Session: candidate.Session, Operation: operation, Phase: "requested", Nonce: nonce})
				}
				input, _ := json.Marshal(candidate)
				outcome, err := runProbeLifecycle(input, time.Now())
				for _, step := range outcome.Steps {
					if step.Owned != nil && !step.Replayed {
						if _, observed := observeProbeProcess(ProbeMemoryRuntime{}, step.Owned.PID, step.Owned, candidate.Program.SHA256); observed == nil {
							reapProbeTestProcess(step.Owned.PID)
						}
					}
				}
				return outcome, err
			}
			first, err := run(row.first)
			if err != nil {
				t.Fatal(err)
			}
			receipts := filepath.Join(candidate.Root, "receipts")
			if row.ambiguous != "" {
				// The crash replaces whatever the first run left at that ordinal,
				// with the receipt the controller writes before the effect.
				parts := probeLifecycleEffectRecord.FindStringSubmatch(row.ambiguous)
				if !row.keep {
					removeReceipts(t, receipts, parts[2]+"-")
				}
				request, _ := json.Marshal(ProbeLifecycleRequest{Session: candidate.Session, Operation: parts[3], Phase: "requested", Nonce: parts[1]})
				effect := ProbeLifecycleEffect{Version: 1, Session: candidate.Session, Segment: candidate.Segment, Nonce: parts[1], RequestSHA256: fmt.Sprintf("%x", sha256.Sum256(request)), Action: parts[4], Phase: "pending"}
				data, _ := json.Marshal(effect)
				switch row.forge {
				case "empty":
					data = []byte("{}")
				case "renamed":
					effect.Action = "terminate"
					data, _ = json.Marshal(effect)
				}
				if err := os.WriteFile(filepath.Join(receipts, row.ambiguous), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var outcome ProbeLifecycleReport
			for index, operations := range row.continuations {
				if index == len(row.continuations)-1 && row.tamper != nil {
					row.tamper(t, receipts)
				}
				outcome, err = run(operations)
				if index == len(row.continuations)-1 && row.refusal != "" {
					if err == nil || err.Error() != row.refusal || len(outcome.Steps) != 0 {
						t.Fatalf("continuation %v: %v %+v, want %q", operations, err, outcome.Steps, row.refusal)
					}
					return
				}
				if err != nil {
					t.Fatalf("%v: %v", operations, err)
				}
			}
			statuses := []string{}
			for _, step := range outcome.Steps {
				statuses = append(statuses, step.Status)
			}
			if !slices.Equal(statuses, row.statuses) {
				for _, step := range outcome.Steps {
					t.Log(step.Request.Nonce, step.Status, step.Reason, step.Replayed)
				}
				t.Fatalf("continuation statuses %v, want %v", statuses, row.statuses)
			}
			// The step under test is the next to last; the card it must keep is the
			// one the last completed stop before it flushed.
			recover, stopped := outcome.Steps[len(outcome.Steps)-2], ProbeLifecycleStep{}
			for _, step := range outcome.Steps[:len(outcome.Steps)-2] {
				if step.Request.Operation == "stop" && step.Status == "COMPLETED" {
					stopped = step
				}
			}
			card, cardErr := os.ReadFile(filepath.Join(candidate.Root, "profile", "PCSX2", "memcards", "probe-slot1.ps2"))
			if row.reason != "" {
				// Refused with zero effects and the stopped card preserved.
				if recover.Reason != row.reason || len(recover.Effects) != 0 || recover.Owned != nil || cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != stopped.CardAfter {
					t.Fatalf("refused continuation recover: %+v %v", recover, cardErr)
				}
				return
			}
			launched := first.Steps[0]
			if recover.Reason != "" || recover.RecoveryAttempts != 1 || recover.Epoch != stopped.Epoch+1 || recover.Owned == nil || launched.Owned == nil || recover.Owned.PID == launched.Owned.PID || recover.CardAfter != stopped.CardAfter || !outcome.Steps[0].Replayed || !stopped.Replayed {
				t.Fatalf("continuation recover: %+v after %+v", recover, stopped)
			}
		})
	}
}

func TestProbeRendererTransitionGatesOrdinaryCapture(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	policy := ProbeFramePolicy{MaxRunSeconds: 90}
	profile := ProbeLifecycleProfile{Frames: &policy}
	state := ProbeFrameRun{
		Policy:       policy,
		Ready:        true,
		Started:      now.Add(-time.Second),
		EpochStarted: now.Add(-time.Second),
		NextAttempt:  now.Add(-time.Millisecond),
		NextHealth:   now.Add(time.Second),
		NextStorage:  now.Add(time.Second),
	}

	state.OrdinaryCaptureInhibited = true
	if err := sampleProbeFrame(profile, nil, &state, now); err != nil || !state.OrdinaryCaptureInhibited || state.Summary.Attempts != 0 {
		t.Fatal("reset transition admitted ordinary capture", err, state.Summary)
	}

	state.OrdinaryCaptureInhibited = false
	err := sampleProbeFrame(profile, nil, &state, now)
	if err == nil || err.Error() != "frame sampler lacks its admitted accounting/journal owner" || state.OrdinaryCaptureInhibited {
		t.Fatal("verified warm transition did not resume overdue ordinary capture", err, state.Summary)
	}
}

func TestProbeRestoreSettleWait(t *testing.T) {
	dwell := probeTestScenarioRow(t).IdlePollMS
	now := time.Now()
	frames := ProbeFrameRun{Policy: ProbeFramePolicy{MaxRunSeconds: 90}, Ready: true, OrdinaryCaptureInhibited: true, Started: now, EpochStarted: now, NextAttempt: now.Add(-time.Second), NextHealth: now.Add(time.Second), NextStorage: now.Add(time.Second)}
	profile := ProbeLifecycleProfile{Frames: &frames.Policy}
	started := time.Now()
	if err := waitProbeFrame(profile, nil, &frames, time.Duration(dwell)*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	if dwell < 1 || dwell > 1000 || elapsed < time.Duration(dwell)*time.Millisecond || elapsed > time.Duration(dwell+1000)*time.Millisecond || frames.Summary.Attempts != 0 || !frames.OrdinaryCaptureInhibited {
		t.Fatal("restore settle wait escaped its existing bounded no-capture recipe", dwell, elapsed, frames.Summary)
	}
}

func TestProbeRestoreContextTransition(t *testing.T) {
	var data struct {
		Restore struct {
			Context ProbeRestoreContextTransition `json:"context_transition"`
		} `json:"restore"`
	}
	if err := json.Unmarshal(probeScenarioData, &data); err != nil {
		t.Fatal(err)
	}
	facts := data.Restore.Context
	if len(facts.BeforeWidgets) != 6 || !slices.Equal(facts.BeforeWidgets[4].UnsupportedGlyphLabelHex, []string{"69636f6e3530"}) {
		t.Fatal("restore transition recipe differs from the native unsupported glyph label")
	}
	before := ProbeUIState{Headers: map[string]uint64{"area": 5, "board_cursor": 4, "board_handle": 0, "board_options": 5, "current": 0, "data_context": 0, "data_focus": 0, "day": 1, "file_widget": 0xffffffff, "mc_dialog": 0, "mc_phase": 0, "message_widget": 3, "mode": 0x2e0, "save_kind": 0, "story": 26, "week": 37, "yesno": 0}, Widgets: slices.Clone(facts.BeforeWidgets)}
	after := ProbeUIState{Headers: maps.Clone(before.Headers), Widgets: []ProbeUIWidget{}}
	after.Headers["mode"], after.Headers["board_cursor"] = 0x206, 1

	for _, test := range []struct {
		name, change string
		want         bool
	}{
		{"native transition", "", true},
		{"legacy exact context", "exact", true},
		{"unrelated header drift", "header", false},
		{"post choice", "choice", false},
		{"wrong pre widget", "widget", false},
		{"wrong pre label", "label", false},
		{"wrong mode cursor", "mode", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidateBefore := before
			candidateBefore.Headers, candidateBefore.Widgets = maps.Clone(before.Headers), slices.Clone(before.Widgets)
			candidateBefore.Widgets[4].UnsupportedGlyphLabelHex = slices.Clone(before.Widgets[4].UnsupportedGlyphLabelHex)
			candidateAfter := after
			candidateAfter.Headers, candidateAfter.Widgets = maps.Clone(after.Headers), slices.Clone(after.Widgets)
			switch test.change {
			case "exact":
				candidateAfter = candidateBefore
			case "header":
				candidateAfter.Headers["area"]++
			case "choice":
				selection := uint64(0)
				candidateAfter.Widgets = []ProbeUIWidget{{Text: "Move", Selection: &selection}}
			case "widget":
				candidateBefore.Widgets = candidateBefore.Widgets[:5]
			case "label":
				candidateBefore.Widgets[4].UnsupportedGlyphLabelHex[0] = "69636f6e3531"
			case "mode":
				candidateAfter.Headers["board_cursor"] = 2
			}
			got := reflect.DeepEqual(candidateBefore.Headers, candidateAfter.Headers) && reflect.DeepEqual(candidateBefore.Widgets, candidateAfter.Widgets) || facts.Matches(candidateBefore, candidateAfter)
			if got != test.want {
				t.Fatalf("context match = %v, want %v", got, test.want)
			}
		})
	}
}

// probeTestScenarioID is the built-in save scenario row every scenario fixture uses.
const probeTestScenarioID = "first-save-nondefault"

// probeTestNewGameReceipts is the receipts a live S0 fresh new game (tutorial
// unseen) holds before its held acquisition: about 130 front-end inputs at 2
// files each and about 10 acquisition misses at about 20 files each.
const probeTestNewGameReceipts = 130*2 + 10*20

// TestProbeAcquisitionReceiptReserve pins the reserve's worst case, counted by
// hand from the scenario row: a poll that checks success before "repeats >=
// bound" gets bound+1 full visits; card-save completes only below its bound, but
// a witness visit can land on it before a pending-only refusal.
func TestProbeAcquisitionReceiptReserve(t *testing.T) {
	row := probeTestScenarioRow(t)
	for effect, want := range map[string]int{
		"select-data":  2 * (row.DataAttempts + 1), // repeats 0..DataAttempts
		"select-save":  2 * (row.SaveAttempts + 2), // repeats 0..SaveAttempts+1
		"card-save":    2*row.CardAttempts + 2 + 1, // repeats 0..CardAttempts-1, a witness, a refusal
		"verify-human": 2,                          // a single visit
	} {
		if got := row.heldEffectReceipts(effect); got != want {
			t.Errorf("%s may write %d receipt files in one pass, counted %d", effect, want, got)
		}
	}
	// After the scenario pause (index 9 of 22) with one stop: the pause's complete
	// file, 9 single effects (including wait-human-board), the three polls, the
	// request report, controller-timing.json, then the stop's two effects and its report.
	polls := 2*(row.DataAttempts+1) + 2*(row.SaveAttempts+2) + 2*(row.CardAttempts+1) + 1
	want := 1 + 9*2 + polls + 1 + 1 + 2*2 + 1
	if got := probeTestAcquisitionReserve(t); got != want || want != 785 {
		t.Fatal("held acquisition reserve", got, "want", want, "(785 for the built-in row)")
	}
}

func TestPreemptTarget(t *testing.T) {
	flags := func(values ...uint32) ProbeSavedState {
		players := make([]ProbeSavedPlayer, len(values))
		for i, v := range values {
			value := v
			players[i].TutorialFlags = &value
		}
		return ProbeSavedState{Players: players}
	}
	for _, tc := range []struct {
		name    string
		state   ProbeSavedState
		current uint64
		want    int
	}{
		{"clockwise next initialized", flags(1, 1, 1, 1), 0, 1},
		{"wraparound from player 3", flags(1, 1, 1, 1), 3, 0},
		{"skips uninitialized player", flags(1, 0, 1, 0), 0, 2},
		{"wraparound skipping uninitialized", flags(0, 1, 0, 1), 3, 1},
		{"none when only current initialized", flags(1, 0, 0, 0), 0, -1},
		{"none when all uninitialized", flags(0, 0, 0, 0), 2, -1},
		{"nil flags skipped", func() ProbeSavedState {
			state := flags(0, 0, 1, 0)
			state.Players[1].TutorialFlags = nil
			return state
		}(), 0, 2},
		{"current out of range", flags(1, 1, 1, 1), 4, -1},
		{"fewer than four players", flags(1, 1, 1), 0, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := preemptTarget(tc.state, tc.current); got != tc.want {
				t.Fatalf("preemptTarget(current=%d) = %d, want %d", tc.current, got, tc.want)
			}
		})
	}
}

// probeTestAcquisitionPause is the built-in scenario and stop effects and the
// index of the scenario's pausing toggle-pause, the effect that checks the reserve.
func probeTestAcquisitionPause(t *testing.T) (effects, stopEffects []string, pause int) {
	t.Helper()
	var table probeLifecycleTable
	if err := json.Unmarshal(probeLifecycleActions, &table); err != nil {
		t.Fatal(err)
	}
	// dupe:allow the built-in action name, as in every scenario request
	effects = table.Actions["scenario"].Effects
	return effects, table.Actions["stop"].Effects, slices.Index(effects, "acquire-board") - 2
}

// probeTestScenarioRow is the built-in scenario row every scenario fixture uses.
func probeTestScenarioRow(t *testing.T) probeScenarioRow {
	t.Helper()
	var scenarios struct {
		Rows map[string]probeScenarioRow `json:"rows"`
	}
	if err := json.Unmarshal(probeScenarioData, &scenarios); err != nil {
		t.Fatal(err)
	}
	return scenarios.Rows[probeTestScenarioID]
}

// probeTestAcquisitionReserve is the board-acquisition reserve that the
// scenario's pausing toggle-pause checks with one later stop, computed from the
// built-in action and scenario tables by the production formula.
func probeTestAcquisitionReserve(t *testing.T) int {
	t.Helper()
	effects, stopEffects, pause := probeTestAcquisitionPause(t)
	later := []ProbeLifecycleRequest{{Operation: "stop"}}
	needed, held := probeAcquisitionReceiptReserve(effects, stopEffects, pause, later, probeTestScenarioRow(t))
	if !held {
		t.Fatal("the scenario action has no held board acquisition")
	}
	return needed
}

// probeTestReceiptStamps maps each file in root's receipts folder to its pending
// stamp ("at"); fixtures, request reports and controller-timing.json have none
// and map to the zero time.
func probeTestReceiptStamps(t *testing.T, root string) map[string]time.Time {
	t.Helper()
	receipts := probeTestReceiptPath(root, "")
	entries, err := os.ReadDir(receipts)
	if err != nil {
		t.Fatal(err)
	}
	stamps := map[string]time.Time{}
	for _, entry := range entries {
		var receipt struct {
			At time.Time `json:"at"`
		}
		data, readErr := os.ReadFile(filepath.Join(receipts, entry.Name()))
		if readErr != nil || json.Unmarshal(data, &receipt) != nil {
			t.Fatal("unreadable receipt", entry.Name(), readErr)
		}
		stamps[entry.Name()] = receipt.At
	}
	return stamps
}

// probeTestReceiptsAfterReserveCheck counts root's receipt files written after
// the last reserve census, which runs just after the latest pending file of the
// pausing toggle-pause of requests[scenario]. Effect receipts are placed by their
// stamp (that pending is before, its complete after); request reports by request
// order; controller-timing.json is after and fixture files are before.
func probeTestReceiptsAfterReserveCheck(t *testing.T, root string, requests []ProbeLifecycleRequest, scenario int) int {
	t.Helper()
	_, _, pause := probeTestAcquisitionPause(t)
	check := fmt.Sprintf("%s-%02d-toggle-pause", requests[scenario].Nonce, pause)
	stamps := probeTestReceiptStamps(t, root)
	var census time.Time
	for name, stamp := range stamps {
		if strings.HasPrefix(name, check) && strings.HasSuffix(name, ".pending.json") && stamp.After(census) {
			census = stamp
		}
	}
	if census.IsZero() {
		t.Fatal("no reserve check pending receipt", check)
	}
	after := 0
	for name, stamp := range stamps {
		report := slices.IndexFunc(requests, func(request ProbeLifecycleRequest) bool { return name == request.Nonce+".complete.json" })
		switch {
		case !stamp.IsZero():
			if stamp.After(census) || stamp.Equal(census) && strings.HasSuffix(name, ".complete.json") {
				after++
			}
		case name == "controller-timing.json" || report >= scenario:
			after++
		case report < 0 && !strings.HasPrefix(name, "fixture-"):
			t.Fatal("unplaced receipt", name)
		}
	}
	return after
}

// fillProbeTestReceipts tops root's receipts folder (created if missing) up to
// total files with fixture-NNN.json stand-ins, numbered on from the current
// count. The names match no lifecycle receipt, so replay ignores them; a
// running sampler refuses them unless they exist before its first inventory walk.
func fillProbeTestReceipts(t *testing.T, root string, total int) {
	t.Helper()
	receipts := probeTestReceiptPath(root, "")
	// dupe:allow the private folder mode every fixture folder uses
	if err := os.MkdirAll(receipts, 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(receipts)
	if err != nil {
		t.Fatal(err)
	}
	for index := len(entries); index < total; index++ {
		if err := os.WriteFile(filepath.Join(receipts, fmt.Sprintf("fixture-%03d.json", index)), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// probeFixtureSidePath is where the fixture child leaves its test side-channel
// files: a sibling folder of the run root, because every name under the run
// root needs a claim (the real emulator writes only in its profile tree).
func probeFixtureSidePath(root, name string) string {
	return filepath.Join(root+"-fixture", name)
}

// probeTestReceiptPath is name in root's receipts folder, or the folder itself
// for an empty name; name may be a filepath.Glob pattern.
func probeTestReceiptPath(root, name string) string {
	return filepath.Join(root, "receipts", name)
}

// probeTestBoardTurnUI reports whether ui is the board-turn candidate
// projection a held acquisition wait records: headers, the AI queue verdict and
// each player's tutorial flags only, with no records, other player fields or
// widgets.
func probeTestBoardTurnUI(ui *ProbeUIState) bool {
	if ui == nil || ui.Projection != probeUIBoardTurn || len(ui.PlayerRecords) != 0 || len(ui.Widgets) != 0 || len(ui.Saved.Players) != 4 {
		return false
	}
	return !slices.ContainsFunc(ui.Saved.Players, func(player ProbeSavedPlayer) bool {
		return player.TutorialFlags == nil || player.Control != nil || player.Square != nil || player.Money != nil || player.RecordSHA256 != ""
	})
}

// probeTestPadPresses counts the presses of code (EV_KEY 1 with value 1) in
// events, the 24-byte input_event records the owned pad appends to
// pad-events.bin (type at offset 16, code at 18, value at 20). Passing code 0
// counts presses of any key code.
func probeTestPadPresses(events []byte, code uint16) int {
	presses := 0
	// dupe:allow the Linux input_event record size every pad-event scan steps by
	for offset := 0; offset+24 <= len(events); offset += 24 {
		// dupe:allow the input_event type, code and value offsets
		if binary.LittleEndian.Uint16(events[offset+16:]) == 1 && (code == 0 || binary.LittleEndian.Uint16(events[offset+18:]) == code) && binary.LittleEndian.Uint32(events[offset+20:]) == 1 {
			presses++
		}
	}
	return presses
}
