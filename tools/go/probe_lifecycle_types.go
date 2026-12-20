package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ProbeEventJournal is serialized lifecycle-owned publication state. Projection
// into checkpoint or managed frame evidence belongs to its caller.
type ProbeEventJournal struct {
	timing *ProbeLifecycleTiming
	log    probeAppendFile
	// Events indexes the acknowledged events; their bytes stay on disk.
	Events     []probeJournalEntry
	MaxBytes   uint64
	Budget     *ProbeArtifactBudget
	Finalizing bool
	// Segment and Criteria tag every published event of a campaign segment run.
	// stamp sets them once when the journal is created; untagged runs keep nil.
	Segment  *ProbeSegmentTag
	Criteria []string
	// tags holds the spliced segment and criteria bytes per event kind, built
	// once by stamp. The "" entry serves event kinds missing from the map.
	tags map[string][]byte
}

// probeJournalEntry locates one acknowledged event in events.jsonl.
type probeJournalEntry struct {
	Offset, Length int64
}

//go:embed profiles/probe/lifecycle-actions.json
var probeLifecycleActions []byte

//go:embed profiles/probe/pad-layout.json
var probePadLayout []byte

//go:embed profiles/probe/observations.json
var probeObservationData []byte

// ProbeLifecycleProfile declares one pinned program and owned input roles.
// The initial slice is a bounded direct-child transaction, not production handover.
type ProbeLifecycleProfile struct {
	Version        int                      `json:"version"`
	SourceFormat   string                   `json:"source_format"`
	Root           string                   `json:"root"`
	Session        string                   `json:"session"`
	PadBackend     string                   `json:"pad_backend,omitempty"`
	PrivateX11     *ProbeX11Spec            `json:"private_x11,omitempty"`
	Flatpak        *ProbeFlatpakLaunch      `json:"flatpak,omitempty"`
	Windows        *ProbeWindowsLaunch      `json:"windows,omitempty"`
	Program        RegistryInput            `json:"program"`
	ProgramArgs    []string                 `json:"program_args"`
	Inputs         map[string]RegistryInput `json:"inputs"`
	Requests       []ProbeLifecycleRequest  `json:"requests"`
	ReadyTimeoutMS int                      `json:"ready_timeout_ms"`
	StopTimeoutMS  int                      `json:"stop_timeout_ms"`
	QuietMS        int                      `json:"quiet_ms"`
	CheckingTapMS  int                      `json:"checking_tap_ms,omitempty"`
	Policy         *ProbeLifecyclePolicy    `json:"go_policy,omitempty"`
	Frames         *ProbeFramePolicy        `json:"frame_sampling,omitempty"`
	Seed           *uint64                  `json:"checkpoint_seed,omitempty"`
	Resume         *ProbeLifecycleResume    `json:"resume,omitempty"`
	Scenario       *ProbeScenarioSpec       `json:"scenario,omitempty"`
	Storage        *ProbeStorageSpec        `json:"storage_observation,omitempty"`
	// Segment tags every event, effect receipt and step with the campaign
	// segment and its criteria (profiles/probe/criteria.json). The scheduler
	// sets it in the run-time profile; it is part of the facts hash.
	Segment *ProbeSegmentTag `json:"segment,omitempty"`
	// WallDeadline is the outer wall-clock deadline for this session. It shares
	// the frame-sampling cutoff: ordinary work stops at the earlier limit minus the
	// STOP reserve, STOP and disposal still finish, and lateness is reported. A
	// passed deadline admits only STOP and replay. It is excluded from the facts
	// hash so a later invocation may replay with a new deadline.
	WallDeadline *time.Time `json:"wall_deadline,omitempty"`
}

// ProbeFlatpakLaunch separates the submitted launcher from the emulator artifact.
// ISOAlias is only the source portal spelling; the ordinary host ISO is unchanged.
type ProbeFlatpakLaunch struct {
	PINESlot       int                      `json:"pine_slot,omitempty"` // Omitted preserves the stock default and unsuffixed socket.
	Launcher       RegistryInput            `json:"launcher"`
	LauncherArgs   []string                 `json:"launcher_args,omitempty"`
	ProjectRoot    string                   `json:"project_root"`
	ISOAlias       string                   `json:"iso_alias,omitempty"`
	RuntimeArgv0   string                   `json:"runtime_argv0"`
	BIOSCompanions map[string]RegistryInput `json:"bios_companions,omitempty"`
}

// ProbeWindowsLaunch declares a native Windows PCSX2 run, exclusive with
// Flatpak. The program is started directly; WindowClass is the pinned Qt class
// of its main window, which STOP asks to close. One emulator runs per machine,
// so there is no PINE slot: the stock port is used. ViGEmClient pins the
// client DLL the vigem-x360 pad loads.
type ProbeWindowsLaunch struct {
	WindowClass    string                   `json:"window_class"`
	BIOSCompanions map[string]RegistryInput `json:"bios_companions,omitempty"`
	ViGEmClient    *RegistryInput           `json:"vigem_client,omitempty"`
}

// nativePCSX2 reports whether the profile runs a real PCSX2 (the Linux
// Flatpak or the native Windows program) and returns the facts both forms
// share: the pinned BIOS companions and the PINE slot (0, the stock slot, on
// Windows). A profile with neither runs the test fixture as a direct child.
func (profile ProbeLifecycleProfile) nativePCSX2() (companions map[string]RegistryInput, pineSlot int, ok bool) {
	switch {
	case profile.Flatpak != nil:
		return profile.Flatpak.BIOSCompanions, profile.Flatpak.PINESlot, true
	case profile.Windows != nil:
		return profile.Windows.BIOSCompanions, 0, true
	}
	return nil, 0, false
}

// probeEmulogName is the emulator log a native launch names with -logfile
// in <root>/profile; probeEmulogArchive is the name epoch rotation gives the
// log of each earlier epoch beside it.
const (
	probeEmulogName    = "emulog.txt"
	probeEmulogArchive = "emulog-epoch-%d.txt"
)

// probeEmulogFiles lists exactly the emulator logs the lifecycle writes under
// <root>/profile (the launch's -logfile, the startup wait, epoch rotation):
// the live log when it exists, then every archive by epoch. An archive counts
// only when its name rebuilds from a decimal epoch of at least 0, so
// emulog-epoch-01.txt and emulog-epoch--1.txt are not taken; a gap in the
// epochs does not end the list. root is the run root as the caller reads it.
func probeEmulogFiles(root string) []string {
	folder := filepath.Join(root, "profile")
	files := []string{}
	if _, err := os.Lstat(filepath.Join(folder, probeEmulogName)); err == nil {
		files = append(files, filepath.Join(folder, probeEmulogName))
	}
	archives, _ := filepath.Glob(filepath.Join(folder, "emulog-epoch-*.txt"))
	epochs := []int{}
	for _, path := range archives {
		var epoch int
		name := filepath.Base(path)
		if _, err := fmt.Sscanf(name, probeEmulogArchive, &epoch); err == nil && epoch >= 0 && fmt.Sprintf(probeEmulogArchive, epoch) == name {
			epochs = append(epochs, epoch)
		}
	}
	slices.Sort(epochs)
	for _, epoch := range epochs {
		files = append(files, filepath.Join(folder, fmt.Sprintf(probeEmulogArchive, epoch)))
	}
	return files
}

// ProbeFaultRequest asks for one abnormal exit of the owned emulator in a
// running lifecycle session. Profile pins the exact profile the controller runs,
// and Epoch names the startup receipt whose native process is the only target.
type ProbeFaultRequest struct {
	Version int           `json:"version"`
	Profile RegistryInput `json:"profile"`
	Epoch   int           `json:"epoch"`
}

// ProbeFaultReport records the identity proved before the single SIGKILL and
// the observed exit. It is evidence only; the controller owns disposal.
type ProbeFaultReport struct {
	Version           int                `json:"version"`
	Session           string             `json:"session"`
	Epoch             int                `json:"epoch"`
	Native            ProbeProcessRecord `json:"native"`
	CardSHA256Before  string             `json:"card_sha256_before"`
	Signal            string             `json:"signal,omitempty"`
	RequestedAt       time.Time          `json:"requested_at"`
	ExitConfirmedAt   *time.Time         `json:"exit_confirmed_at,omitempty"`
	ObservationErrors []string           `json:"post_signal_observation_errors,omitempty"`
}

// ProbeStartupFacts freezes current-epoch evidence emitted by the owned runtime.
type ProbeStartupFacts struct {
	Epoch       int                 `json:"epoch"`
	Native      ProbeProcessRecord  `json:"native"`
	Launcher    *ProbeProcessRecord `json:"launcher"`
	Directories map[string]string   `json:"directories"`
	Log         RegistryInput       `json:"log"`
}

// ProbeStorageSpec selects expected-only source facts. Actual bytes are read
// from the identity-guarded owned peer, never supplied in this profile.
type ProbeStorageSpec struct {
	ID       string         `json:"id"`
	Glyphmap RegistryInput  `json:"glyphmap"`
	Registry RegistryInput  `json:"registry"`
	Recipe   *RegistryInput `json:"recipe,omitempty"`
	PNG      *RegistryInput `json:"png,omitempty"`
	CLUT     *RegistryInput `json:"clut,omitempty"`
}

type ProbeLifecycleResume struct {
	Root     string        `json:"root"`
	Receipt  RegistryInput `json:"receipt"`
	Evidence RegistryInput `json:"evidence"`
}

// ProbeLifecyclePolicy is explicit bounded Go policy, not an owner agreement
// or an attributed historical automatic-restart/default retention policy.
// UntilStory, when set, ends a watch TARGET once the story counter reaches it
// and turns on the in-watch COM re-flip; zero keeps the poll-limited watch.
type ProbeLifecyclePolicy struct {
	PollMS           int `json:"poll_ms"`
	WarnRepeats      int `json:"warn_repeats"`
	TerminalRepeats  int `json:"terminal_repeats"`
	MaxPolls         int `json:"max_polls"`
	MaxRecoveries    int `json:"max_recoveries"`
	MaxDistinctSkips int `json:"max_distinct_skips"`
	UntilStory       int `json:"until_story,omitempty"`
	// Zone, when set, turns on the .03 zone tripwire for every watch poll.
	Zone *ProbeZoneWatch `json:"zone,omitempty"`
}

// ProbeZoneWatch is the .03 zone tripwire (zone credit plan 3c, 3d). The
// campaign spec declares it in a segment's go_policy and spec load checks it
// against the hook recipe, so the run-time value is the declared one.
//
// Guards are two file-backed code words: Guards[0] lies below and Guards[1]
// above every watched word. A poll is compared only when both guards hold
// their image words in that same poll: a loader copying in either direction
// writes both guards only after every watched word, so a half-loaded or not
// yet loaded ELF is never judged. Spec load refuses Rises on a guard and a
// zone with no words (such a zone would be compared and could never trip).
//
// A word marked Rises (the hook image's counter) may only grow within a
// watch step; every other word must equal its image word on every compared
// poll. StopOnTrip (the hook image only) ends the watch TRIPPED on the first
// broken word; otherwise the trip is journaled and the watch goes on.
type ProbeZoneWatch struct {
	Guards     [2]ProbeZoneWord `json:"guards"`
	Words      []ProbeZoneWord  `json:"words"`
	StopOnTrip bool             `json:"stop_on_trip"`
}

// ProbeZoneWord is one 4-byte word at Address and its value in the pinned
// image. Rises marks a word that may only grow within a watch step.
type ProbeZoneWord struct {
	Address uint32 `json:"address"`
	Word    uint32 `json:"word"`
	Rises   bool   `json:"rises,omitempty"`
}

// ProbeHexWord is a 32-bit memory word or address that marshals as a
// fixed-width hex string ("0x00537434"), so zone tripwire journals and
// reports compare directly with readelf and disassembly output. It is the
// one JSON form of every zone word the tripwire writes.
type ProbeHexWord uint32

// MarshalJSON writes the word as "0x" and eight lowercase hex digits.
func (word ProbeHexWord) MarshalJSON() ([]byte, error) {
	return fmt.Appendf(nil, `"0x%08x"`, uint32(word)), nil
}

// UnmarshalJSON reads the form MarshalJSON writes back, so every report
// reader that decodes a lifecycle report accepts its zone words. It refuses
// anything else, a JSON number included.
func (word *ProbeHexWord) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil || len(text) != 10 || !strings.HasPrefix(text, "0x") {
		return fmt.Errorf("zone word %s is not a 0x and eight hex digits string", data)
	}
	value, err := strconv.ParseUint(text[2:], 16, 32)
	if err != nil {
		return fmt.Errorf("zone word %s is not a 0x and eight hex digits string", data)
	}
	*word = ProbeHexWord(value)
	return nil
}

// ProbeZoneRisingRead is one rising word's raw read in a compared poll, as
// a go-watch-progress journal event lists it under zone_rising. The watch
// loop writes it and checkProbeDiagnostic03 reads it back.
type ProbeZoneRisingRead struct {
	Address ProbeHexWord `json:"address"`
	Read    ProbeHexWord `json:"read"`
}

// ProbeZoneTrip is one watched word that broke its rule in a compared poll:
// Expected is the image word, or a rising word's floor, and Read the value
// read. It is a type of its own: its words differ in meaning from a
// ProbeZoneWord's image word.
type ProbeZoneTrip struct {
	Address  ProbeHexWord `json:"address"`
	Expected ProbeHexWord `json:"expected"`
	Read     ProbeHexWord `json:"read"`
}

// ProbeZoneStep is a watch step's zone tripwire summary, written only when
// the policy declares a zone (zone credit plan 3c). The journal holds every
// poll; this keeps the step's poll counts, its result and the last zone
// reads. Result, which only settle sets, is the field a verdict reads:
//   - "tripped": at least one poll broke a word's rule;
//   - "unknown": otherwise, when the zone reads were invalid, the guards
//     were lost after a compared poll, or no poll was compared, with
//     Reason saying which, so a step that never compared reads as
//     unprotected, never as clean;
//   - "clean": compared at least once, and nothing above.
//
// Unguarded counts polls before the first compared poll and polls without
// zone reads; GuardLost counts polls that lost the guards after one.
type ProbeZoneStep struct {
	Result    string         `json:"result"`
	Reason    string         `json:"reason,omitempty"`
	Compared  int            `json:"compared_polls"`
	GuardLost int            `json:"guard_lost_polls"`
	Unguarded int            `json:"unguarded_polls"`
	Tripped   int            `json:"tripped_polls"`
	Invalid   int            `json:"invalid_polls"`
	Guards    []ProbeHexWord `json:"last_guards,omitempty"`
	Words     []ProbeHexWord `json:"last_words,omitempty"`
}

// ProbeWatchSample is one watch poll. Progress follows progress_order (week
// is 1-based); Controls are the four control bytes as read, before any re-flip.
type ProbeWatchSample struct {
	At       time.Time
	Story    uint64
	Mode     uint64
	Controls []uint64
	Progress []uint64
	// ZoneGuards and Zone are the guard and watched words read in this poll,
	// in the zone policy's order, each one aligned 4-byte read.
	// Zone is nil when the poll carries no zone reads (judgeProbeZone).
	ZoneGuards [2]ProbeHexWord
	Zone       []ProbeHexWord
}

// ProbeWatchState carries the stall counter, the finale hold and the zone
// tripwire between the polls of one watch step.
type ProbeWatchState struct {
	Previous     []uint64
	Repeated     int
	ClearedSince time.Time
	// ZoneFloor is nil until the step's first compared poll; after it, per
	// zone word, the least value the word may read: the image word, raised
	// for a rising word to the highest value read so far.
	ZoneFloor []ProbeHexWord
}

// ProbeWatchFinale is the campaign post-clear rule from lifecycle-actions.json.
// On the post-clear prompt the game resets every controller to human. When the
// run targets UntilStory, that state (Story, Mode, all controls 0) held for
// HoldMS completes the run instead of being re-flipped.
type ProbeWatchFinale struct {
	UntilStory int    `json:"until_story"`
	Story      uint64 `json:"story"`
	Mode       uint64 `json:"mode"`
	HoldMS     int    `json:"hold_ms"`
}

// ProbeWatchVerdict is the decision for one poll. Outcome is empty to keep
// watching, else TRIPPED, TARGET, FINALE or STALLED. Holding marks a
// finale-hold poll, which neither counts toward a stall nor re-flips anyone.
//
// The zone fields are this poll's answer from judgeProbeZone, at most one of
// the three flags set: ZoneChecked, the words were compared; ZoneGuardLost,
// a step compared before lost its guards (not itself a trip, and the step's
// result is unknown; on the hook image the next compared poll trips if the
// counter restarted, since the floor is kept); ZoneInvalid, the sample carried a zone slice of the wrong length,
// a caller error the read loop turns into a failed step. Trips lists the
// words that broke their rule in a compared poll.
type ProbeWatchVerdict struct {
	State         ProbeWatchState
	Outcome       string
	Warning       bool
	Holding       bool
	Reflip        []int
	ZoneChecked   bool
	ZoneGuardLost bool
	ZoneInvalid   bool
	Trips         []ProbeZoneTrip
}

type ProbeLifecycleRequest struct {
	Session   string `json:"session"`
	Operation string `json:"operation"`
	Phase     string `json:"phase"`
	Nonce     string `json:"nonce"`
}

type ProbeUIAttempt struct {
	Reason              string `json:"reason,omitempty"`
	Reads               int    `json:"reads"`
	RemainingReads      int    `json:"remaining_reads"`
	TimeoutMS           int    `json:"timeout_ms"`
	ScenarioRemainingMS int    `json:"scenario_remaining_ms"`
}

type ProbeInputAcknowledgement struct {
	EffectID string    `json:"effect_id"`
	Command  string    `json:"command"`
	At       time.Time `json:"ack_at"`
}

type ProbeLifecycleStep struct {
	UnsettledInputs []ProbeInputAcknowledgement `json:"acknowledged_unsettled_inputs,omitempty"`

	TimingReceipt           bool                  `json:"requires_controller_timing,omitempty"`
	Frames                  *ProbeFrameSummary    `json:"frame_sampling,omitempty"`
	ProfileSHA256           string                `json:"profile_sha256"`
	Segment                 *ProbeSegmentTag      `json:"segment,omitempty"`
	Criteria                []string              `json:"criteria,omitempty"`
	Request                 ProbeLifecycleRequest `json:"request"`
	Status                  string                `json:"status"`
	Reason                  string                `json:"reason,omitempty"`
	Replayed                bool                  `json:"replayed,omitempty"`
	Epoch                   int                   `json:"epoch"`
	Owned                   *ProbeProcessRecord   `json:"owned,omitempty"`
	Launcher                *ProbeProcessRecord   `json:"launcher,omitempty"`
	Startup                 *RegistryInput        `json:"startup,omitempty"`
	CardBefore              string                `json:"card_sha256_before,omitempty"`
	CardAfter               string                `json:"card_sha256_after,omitempty"`
	WidthBefore             *uint64               `json:"window_width_before,omitempty"`
	WidthAfter              *uint64               `json:"window_width_after,omitempty"`
	Effects                 []string              `json:"effects"`
	VMStatusBefore          *uint32               `json:"vm_status_before,omitempty"`
	VMStatusAfter           *uint32               `json:"vm_status_after,omitempty"`
	LaunchVerifyAttempts    int                   `json:"launch_verify_attempts,omitempty"`
	LaunchVerifyStatus      *uint32               `json:"launch_verify_status,omitempty"`
	LaunchVerifyElapsedMS   int64                 `json:"launch_verify_elapsed_ms,omitempty"`
	PINERetries             int                   `json:"pine_retries,omitempty"` // bounded PINE retries of a watch, status, verify or UI read
	Memory                  *ProbeMemoryReport    `json:"memory,omitempty"`
	Zone                    *ProbeZoneStep        `json:"zone,omitempty"`
	Samples                 int                   `json:"samples,omitempty"`
	Repeated                int                   `json:"repeated,omitempty"`
	Warning                 bool                  `json:"warning,omitempty"`
	Skips                   []string              `json:"reported_skips,omitempty"`
	WatchOutcome            string                `json:"watch_outcome,omitempty"`
	Reflips                 int                   `json:"reflips,omitempty"`
	RecoveryAttempts        int                   `json:"recovery_attempts,omitempty"`
	ExitedBeforeStop        bool                  `json:"exited_before_stop,omitempty"`
	ForcedEndUnknown        []string              `json:"forced_end_unknown,omitempty"` // only after a Windows forced end
	ScheduledIntervals      []int                 `json:"scheduled_intervals,omitempty"`
	ResumeEvidenceSHA256    string                `json:"resume_evidence_sha256,omitempty"`
	UI                      *ProbeUIState         `json:"ui,omitempty"`
	ControlUIBefore         *ProbeUIState         `json:"control_ui_before,omitempty"`
	ControlUIAfter          *ProbeUIState         `json:"control_ui_after,omitempty"`
	UIAttempts              []ProbeUIAttempt      `json:"ui_attempts,omitempty"`
	ControlWrites           int                   `json:"control_writes,omitempty"`
	ControlReadback         bool                  `json:"control_readback,omitempty"`
	OrdinaryCaptureAttempts *int                  `json:"ordinary_capture_attempts_during_control,omitempty"`
	Capture                 *ProbeCaptureReceipt  `json:"capture,omitempty"`
	Checkpoint              *ProbeEvidenceReport  `json:"checkpoint,omitempty"`
	PreviewSamples          int                   `json:"preview_samples,omitempty"`
	Evidence                *RegistryInput        `json:"evidence,omitempty"`
}

// ProbeLifecycleTiming measures this controller invocation through owned cleanup.
type ProbeLifecycleTiming struct {
	LimitSeconds  uint64 `json:"limit_seconds"`
	StopReserveNS int64  `json:"stop_reserve_ns"`
	ElapsedNS     int64  `json:"elapsed_ns"`
	CleanupNS     int64  `json:"cleanup_ns"`
	WorkExpired   bool   `json:"work_cutoff_reached"`
	Overrun       bool   `json:"overall_deadline_reached"`
	workDeadline  time.Time
	wallCutoff    time.Time // zero unless wall_deadline is set
	// interruption is set once by the controller's SIGTERM/SIGINT handler; a
	// pointer so snapshots copy the timing without copying the atomic.
	interruption *atomic.Pointer[ProbeInterruption]
}

// ProbeInterruption records the signal that stopped ordinary work. STOP and
// disposal still ran after it.
type ProbeInterruption struct {
	Signal string    `json:"signal"`
	At     time.Time `json:"at"`
}

// ProbeExitStatus is one observed process exit. A direct-child exit is the wait
// status of Go's own child: the Flatpak launcher, or the emulator itself when
// it runs unwrapped. A native exit is read from /proc while the emulator was
// still a zombie. Code is -1 when a signal ended the process.
type ProbeExitStatus struct {
	Process string `json:"process"`
	PID     int    `json:"pid"`
	Code    int    `json:"code"`
	Signal  int    `json:"signal,omitempty"`
}

type ProbeLifecycleReport struct {
	TimingReceiptError          string                `json:"controller_timing_publication_error,omitempty"`
	ForcedEndUnknown            []string              `json:"forced_end_unknown,omitempty"` // latest forced end, cleanup included
	OriginalReturnTimingUnknown bool                  `json:"original_return_timing_unknown,omitempty"`
	DisposalTiming              *ProbeLifecycleTiming `json:"recorded_disposal_timing,omitempty"`
	Timing                      *ProbeLifecycleTiming `json:"controller_timing,omitempty"`
	Frames                      *ProbeFrameSummary    `json:"frame_sampling,omitempty"`
	Version                     int                   `json:"version"`
	SourceFormat                string                `json:"source_format"`
	Session                     string                `json:"session"`
	Status                      string                `json:"status"`
	EndReason                   string                `json:"end_reason,omitempty"`
	Interruption                *ProbeInterruption    `json:"interruption,omitempty"`
	Exits                       []ProbeExitStatus     `json:"exits,omitempty"`
	Steps                       []ProbeLifecycleStep  `json:"steps"`
	SourceSHA256                map[string]string     `json:"source_sha256"`
	PadLayoutSHA256             string                `json:"pad_layout_sha256"`
	Limits                      string                `json:"limits"`
}

type ProbeLifecycleEffect struct {
	Version       int              `json:"version"`
	Session       string           `json:"session"`
	Segment       *ProbeSegmentTag `json:"segment,omitempty"`
	Criteria      []string         `json:"criteria,omitempty"`
	Nonce         string           `json:"nonce"`
	RequestSHA256 string           `json:"request_sha256"`
	Action        string           `json:"action"`
	Phase         string           `json:"phase"`
	// At is when the pending receipt was written; a later phase keeps it.
	At      *time.Time      `json:"at,omitempty"`
	Details json.RawMessage `json:"details,omitempty"`
}

type ProbePadSpec struct {
	// ViGEmClient is the pinned client DLL of the vigem-x360 backend.
	ViGEmClient         RegistryInput
	DeviceParent        *os.File
	Published           *ProbeArtifactClaim
	MaxEventBytes       int64
	Root                string
	Backend             string
	PrivateX11          *ProbeX11Spec
	Native              *atomic.Pointer[ProbeProcessRecord]
	BuildSHA256         string
	CleanupMS           int
	WarmKeyboardBinding string
}

// ProbeX11Spec pins one private server and its credential file, not the host desktop.
type ProbeX11Spec struct {
	Display       string             `json:"display"`
	Authority     RegistryInput      `json:"authority"`
	ServerProgram RegistryInput      `json:"server_program"`
	Server        ProbeProcessRecord `json:"server"`
}

// ProbeX11Effect records a checked server-local effect; it is not a PNG completion ack.
type ProbeX11Effect struct {
	CaptureID     string             `json:"capture_id,omitempty"`
	Display       string             `json:"display"`
	AuthoritySHA  string             `json:"authority_sha256"`
	Server        ProbeProcessRecord `json:"server"`
	Window        uint32             `json:"window"`
	Target        ProbeProcessRecord `json:"target"`
	ClientPID     int                `json:"client_pid"`
	ForwardersOff bool               `json:"forwarders_disabled"`
	Keys          []string           `json:"keys"`
	Pressed       bool               `json:"pressed"`
}

// ProbePadLayout shares the fixed native settings contract and emitted input ABI.
type ProbePadLayout struct {
	Version              int
	Name                 string
	Phys                 string
	Bus, Vendor, Product uint16
	DeviceVersion        uint16 `json:"device_version"`
	MaxEffects           uint32 `json:"max_effects"`
	Buttons              map[string]struct {
		Type, Code      uint16
		SettingsKey     string `json:"settings_key"`
		SDLBinding      string `json:"sdl_binding"`
		KeyboardBinding string `json:"keyboard_binding,omitempty"`
		Down            int32
	}
	Axes []struct {
		Code                 uint16
		Min, Max, Fuzz, Flat int32
	}
}
