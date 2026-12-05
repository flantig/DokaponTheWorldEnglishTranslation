package main

import (
	"encoding/json"
	"runtime"
	"time"
)

// ProbeFramePolicy is an explicit cooperative-run budget, not owner acceptance
// or a kernel quota. No finite capture-count default substitutes for a full run.
type ProbeFramePolicy struct {
	MaxRunSeconds         uint64            `json:"max_run_seconds"`
	MaxRetainedFrames     uint64            `json:"max_retained_frames"`
	MaxManagedFiles       uint64            `json:"max_managed_files"`
	MaxManagedBytes       uint64            `json:"max_managed_bytes"`
	MaxJournalBytes       uint64            `json:"max_journal_bytes"`
	RetainFirstRawWitness bool              `json:"retain_first_raw_witness,omitempty"`
	JPEGEncoder           *ProbeJPEGEncoder `json:"jpeg_encoder,omitempty"`
	// CaptureIntervalMS is the wait after each ordinary capture attempt; zero
	// keeps 4s. MinChange is the mean pixel change a frame needs to be kept;
	// unset keeps 2, so an explicit 0 keeps every frame. FramesPerPart > 0
	// files frames as part-NNN/fNNNN.jpg with that many per folder.
	CaptureIntervalMS int      `json:"capture_interval_ms,omitempty"`
	MinChange         *float64 `json:"min_change,omitempty"`
	FramesPerPart     uint64   `json:"frames_per_part,omitempty"`
}

// captureInterval is the wait after each ordinary capture attempt.
func (policy ProbeFramePolicy) captureInterval() time.Duration {
	if policy.CaptureIntervalMS == 0 {
		return 4 * time.Second
	}
	return time.Duration(policy.CaptureIntervalMS) * time.Millisecond
}

// ProbeFrameSummary distinguishes successful sampling from retained publication.
// Codec qualification remains explicit even when the nominal source settings match.
type ProbeFrameSummary struct {
	Status                 string           `json:"status"`
	CodecQualification     string           `json:"codec_qualification"`
	Policy                 ProbeFramePolicy `json:"policy"`
	Epoch                  int              `json:"epoch"`
	Attempts               uint64           `json:"attempts"`
	SampleSuccesses        uint64           `json:"sample_successes"`
	EpochCaptures          uint64           `json:"epoch_captures"`
	SelectedCommits        uint64           `json:"selected_commits"`
	CheckpointCommits      uint64           `json:"checkpoint_commits"`
	PineErrors             uint64           `json:"pine_errors"`
	CaptureErrors          uint64           `json:"capture_errors"`
	PreReadTimeouts        uint64           `json:"pre_read_timeouts,omitempty"`           // transient pre-read deadline misses
	TimeoutGapSeconds      float64          `json:"longest_timeout_gap_seconds,omitempty"` // longest capture gap holding one
	LastPineSeconds        *float64         `json:"last_pine_seconds,omitempty"`
	LastSampleSeconds      *float64         `json:"last_sample_seconds,omitempty"`
	FinalCaptureGapSeconds *float64         `json:"final_capture_gap_seconds,omitempty"`
	LastVisualSeconds      *float64         `json:"last_visual_seconds,omitempty"`
	LastSelectedSeconds    *float64         `json:"last_selected_seconds,omitempty"`
	LastMean               *float64         `json:"last_mean,omitempty"`
	PreviousComparisonHash string           `json:"previous_comparison_hash,omitempty"`
	LastJPEG               string           `json:"last_jpeg,omitempty"`
	LastJPEGSHA256         string           `json:"last_jpeg_sha256,omitempty"`
	PendingJPEG            string           `json:"pending_jpeg,omitempty"`
	PendingJPEGSHA256      string           `json:"pending_jpeg_sha256,omitempty"`
	PendingCSV             bool             `json:"pending_csv,omitempty"`
	// SamplingEnded records a clean end of sampling (the retained-frame cap);
	// the lifecycle continues and the run can still pass.
	SamplingEnded string `json:"sampling_ended,omitempty"`
	HealthEvents  uint64 `json:"health_events"`
	Failure       string `json:"failure,omitempty"`
	Limits        string `json:"limits"`
}

// ProbeFrameRun belongs to one serialized lifecycle. A cold owned-ready epoch
// resets only epoch/sample baselines; run time and retained ordinals continue.
type ProbeFrameRun struct {
	Policy    ProbeFramePolicy
	Budget    *ProbeArtifactBudget
	Runtime   ProbeCaptureRuntime
	Admission json.RawMessage
	CardPath  string
	Ready     bool
	// Unresolved owned renderer/control transitions inhibit ordinary F8 only, not epoch health or deadlines.
	OrdinaryCaptureInhibited bool
	Finalizing               bool
	Started                  time.Time
	EpochStarted             time.Time
	NextAttempt              time.Time
	NextHealth               time.Time
	NextStorage              time.Time
	NextWake                 time.Time
	LastPine                 time.Time
	LastSample               time.Time
	LastVisual               time.Time
	LastSelected             time.Time
	TimeoutGap               time.Time // start of an open gap holding a pre-read timeout
	Previous                 []byte
	csv                      probeAppendFile // frames.csv, held open for the run
	Summary                  ProbeFrameSummary
	NativeSlot               *ProbeArtifactClaim
	FinalizerClaims          []ProbeArtifactClaim
}

// Windows frame runs stop at the owner campaign limits (2026-12-06: 30 h and
// 60,000 retained frames, the same as the Linux campaign; the 300 MB peak RSS
// bound is gate 2). The gate 2 scale test on the PC qualifies them, including
// that NTFS moves the change time on every write the incremental audit uses.
// probeHostOS is a variable only so tests can exercise the Windows refusal.
var probeHostOS = runtime.GOOS

const (
	probeWindowsMaxRunSeconds = 30 * 3600
	probeWindowsMaxFrames     = 60000
)

// probeArtifactAuditPeriod spaces the full artifact walks of a frame run;
// scoped accounting serves the calls in between.
const probeArtifactAuditPeriod = 10 * time.Second
