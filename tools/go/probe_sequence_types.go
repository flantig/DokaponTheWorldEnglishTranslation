package main

// ProbeSequenceSpec fixes three fresh single-profile runs (version 1) or a
// campaign of segments (version 2). Later card roles are empty placeholders,
// filled only from a verified successful postflush carry.
type ProbeSequenceSpec struct {
	Version      int                     `json:"version"`
	SourceFormat string                  `json:"source_format"`
	Root         string                  `json:"root"`
	Seed         uint64                  `json:"seed"`
	Profiles     []ProbeLifecycleProfile `json:"profiles,omitempty"` // version 1 only
	// Version 2 (go-probe-sequence-v2) runs campaign segments instead of
	// the three story profiles, on one platform, against a pinned criteria map.
	Platform       string             `json:"platform,omitempty"`
	CriteriaSHA256 string             `json:"criteria_sha256,omitempty"`
	Segments       []ProbeSegmentSpec `json:"segments,omitempty"`
	// R1: only diagnostic-03 segments may pin the hook image; every other
	// lifecycle segment pins the release image, rechecked before it runs.
	// Purpose is "final" for credit or "rehearsal"; the verdict gives a
	// rehearsal root no credit.
	Purpose string `json:"purpose,omitempty"`
	// ProgramSHA256 pins the emulator every lifecycle segment runs.
	ProgramSHA256      string `json:"program_sha256,omitempty"`
	ReleaseImageSHA256 string `json:"release_image_sha256,omitempty"`
	HookImageSHA256    string `json:"hook_image_sha256,omitempty"`
	// ZoneBattery pins the zone battery report for the release image (plan
	// section 5, option B), a file under the campaign root written at
	// campaign prep; a spec with a diagnostic-03 segment needs it.
	ZoneBattery *RegistryInput `json:"zone_battery,omitempty"`
	// Guarded files (for example the global emulator settings) must keep
	// their hash across every segment; a change halts the campaign.
	Guarded []string `json:"guarded,omitempty"`
}

type ProbeSequenceRun struct {
	Recipe            string               `json:"recipe"`
	Profile           RegistryInput        `json:"profile"`
	InitialCardSHA256 string               `json:"initial_card_sha256"`
	Lifecycle         ProbeLifecycleReport `json:"lifecycle"`
	Evidence          *RegistryInput       `json:"evidence,omitempty"`
	Carry             *RegistryInput       `json:"carry,omitempty"`
}

type ProbeSequenceReport struct {
	Version      int                   `json:"version"`
	SourceFormat string                `json:"source_format"`
	Status       string                `json:"status"`
	Reason       string                `json:"reason,omitempty"`
	Runs         []ProbeSequenceRun    `json:"runs"`
	Segments     []ProbeSegmentOutcome `json:"segments,omitempty"`
	Limits       string                `json:"limits"`
}

// ProbeSegmentSpec is one campaign segment of a go-probe-sequence-v2 spec. The
// spec names the kind; the criteria come from profiles/probe/criteria.json.
// Expect lists one entry per profile request and is read only by the
// scheduler and the segment checks, never by the lifecycle; when it is empty,
// every step is expected COMPLETED.
type ProbeSegmentSpec struct {
	ID        string                 `json:"id"`
	Kind      string                 `json:"kind"`
	Profile   *ProbeLifecycleProfile `json:"profile,omitempty"`
	DependsOn []string               `json:"depends_on,omitempty"`
	Expect    []ProbeStepExpect      `json:"expect,omitempty"`
	Display   *ProbeSegmentDisplay   `json:"display,omitempty"`
	// TestBinary pins the bundle's native test binary that a Windows rig
	// (W-0) checks against the test run it pins.
	TestBinary *RegistryInput `json:"test_binary,omitempty"`
}

// ProbeStepExpect is one step's expected status and reason prefix.
type ProbeStepExpect struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ProbeSegmentRun is what one segment left behind: the facts the scheduler
// saw and the verdict reloads from the campaign index. Fields a segment kind
// does not produce stay empty.
type ProbeSegmentRun struct {
	Profile       *ProbeLifecycleProfile `json:"-"`
	Report        *ProbeLifecycleReport  `json:"-"`
	Error         string                 `json:"error,omitempty"`
	Fault         *ProbeFaultReport      `json:"-"`
	Qualifier     *ProbeEvidenceReport   `json:"-"`
	Preflight     *ProbePreflightReport  `json:"-"`
	ZoneBattery   *ZoneBatteryReport     `json:"-"` // diagnostic-03: the spec's pinned battery report
	NativeTests   []byte                 `json:"-"` // -test.v=test2json output
	ScaleTest     []byte                 `json:"-"` // -test.v=test2json output
	SourcesBefore map[string]string      `json:"sources_before,omitempty"`
	SourcesAfter  map[string]string      `json:"sources_after,omitempty"`
	Residual      []string               `json:"residual"`
	// FaultError says why the scheduled lifecycle-c fault was not sent.
	FaultError string `json:"fault_error,omitempty"`
	// Blocked names a dependency that did not PASS; the segment was skipped.
	Blocked string `json:"blocked,omitempty"`
	// Halt is the scheduler failure that stopped the campaign after this
	// segment (residue, changed source, refused image, display teardown).
	Halt      string `json:"halt,omitempty"`
	FreeBytes uint64 `json:"free_bytes,omitempty"`
	// HaltBeforeRun marks a halt found before the segment ran (disk floor,
	// display start, refused image): the segment is UNKNOWN, not FAIL.
	HaltBeforeRun bool `json:"halt_before_run,omitempty"`
	// StopAfter marks the segment -stop-after named: the run ended cleanly
	// after this line. Only a rehearsal root may carry it, and it never
	// changes the segment's verdict.
	StopAfter bool `json:"stop_after,omitempty"`
	// TestBinarySHA256 is the native test binary hash the Windows rig read.
	TestBinarySHA256 string `json:"test_binary_sha256,omitempty"`
	// OwnerConfirmed lists the preflight owner_confirm items the owner named
	// in owner-confirm.json in the campaign root (the Windows rig pins the
	// file among its evidence). Nil when the owner wrote no such file.
	OwnerConfirmed []string `json:"owner_confirmed,omitempty"`
	// TestRunNotes records what the Windows rig noticed about its test runs
	// that does not change their outcome, such as a leftover child process
	// that kept the output pipe open after a clean exit.
	TestRunNotes []string `json:"test_run_notes,omitempty"`
	// recordedRoot and localRoot rebase recorded paths when the verdict
	// reads a campaign root copied from where it ran.
	recordedRoot, localRoot string
	// evidence maps each pinned evidence output, by its local path, to its
	// pin: filled by the scheduler and by the verdict, read by the soak
	// check, never serialized.
	evidence map[string]RegistryInput
}

// ProbeSegmentVerdict is one segment's outcome. FAIL beats UNKNOWN beats PASS.
type ProbeSegmentVerdict struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons,omitempty"`
}

// ProbeCampaignIndexEntry is one append-only line of campaign-index.jsonl:
// the run-time profile, the outputs and the recorded facts of one segment,
// each output pinned by hash so the verdict reloads and re-checks exactly
// what the scheduler saw.
type ProbeCampaignIndexEntry struct {
	Version int             `json:"version"`
	Segment ProbeSegmentTag `json:"segment"`
	// SpecSHA256 binds the entry to the sequence.pending.json it ran, so a
	// rehearsal index cannot be relabelled final.
	SpecSHA256 string              `json:"spec_sha256"`
	Verdict    ProbeSegmentVerdict `json:"verdict"`
	Profile    *RegistryInput      `json:"profile,omitempty"`
	Report     *RegistryInput      `json:"report,omitempty"`
	Journal    *RegistryInput      `json:"journal,omitempty"`
	Receipts   []RegistryInput     `json:"receipts,omitempty"`
	Fault      *RegistryInput      `json:"fault,omitempty"`
	Qualifier  *RegistryInput      `json:"qualifier,omitempty"`
	// Preflight, NativeTests and ScaleTest are the Windows rig's (W-0)
	// preflight report and the outputs of the scheduler's own runs of the
	// pinned native test binary: the native tests and the gate 2 scale test
	// (<id>.native-tests.txt, <id>.scale-test.txt).
	Preflight   *RegistryInput `json:"preflight,omitempty"`
	NativeTests *RegistryInput `json:"native_tests,omitempty"`
	ScaleTest   *RegistryInput `json:"scale_test,omitempty"`
	// Evidence pins the startup receipts and evidence bundles the checks read.
	Evidence []RegistryInput `json:"evidence,omitempty"`
	// Carry pins the card a passing story hands to the story after it.
	Carry *RegistryInput `json:"carry,omitempty"`
	// Controller names the binary that ran the segment. The verdict requires
	// one controller per root and, across roots, one clean source revision.
	Controller ProbeCampaignController `json:"controller"`
	Run        ProbeSegmentRun         `json:"run"`
}

// ProbeCampaignController is the running controller: its executable hash and
// the source revision it was built from ("" when the build carries none).
type ProbeCampaignController struct {
	SHA256   string `json:"sha256"`
	Revision string `json:"revision"`
	Modified bool   `json:"modified,omitempty"`
}

// ProbeCriteriaVerdict is the -probe-criteria-verdict report over one
// campaign root per platform.
type ProbeCriteriaVerdict struct {
	Version        int      `json:"version"`
	CriteriaSHA256 string   `json:"criteria_sha256"`
	Roots          []string `json:"roots"`
	// Event is campaign for final roots and rehearsal-1h for rehearsal
	// roots, which credit only the criteria a 1 h run can serve.
	Event string `json:"event"`
	// Status is the worst criterion status: PASS only when every criterion
	// passes.
	Status string `json:"status"`
	// Inputs pins each root's spec and index by hash.
	Inputs   []ProbeVerdictInput     `json:"inputs"`
	Segments []ProbeSegmentOutcome   `json:"segments"`
	Criteria []ProbeCriterionOutcome `json:"criteria"`
	Limits   string                  `json:"limits"`
}

// ProbeSegmentOutcome is one spec segment as the verdict re-checked it.
// FailingEvents lists journal event ids whose tags differ from the map;
// Recoveries lists the nonces of the segment's recover steps.
type ProbeSegmentOutcome struct {
	Root          string          `json:"root"`
	Segment       ProbeSegmentTag `json:"segment"`
	Status        string          `json:"status"`
	Reasons       []string        `json:"reasons,omitempty"`
	FailingEvents []int           `json:"failing_events,omitempty"`
	Recoveries    []string        `json:"recoveries,omitempty"`
	// ZoneTripEvents lists the event ids of the segment's go-zone-tripwire
	// events; ZoneSteps judges each watch step of a segment with a zone
	// policy for the .03 tripwire leg (zone credit plan 3b, N7). Neither
	// changes the segment's own status.
	ZoneTripEvents []int               `json:"zone_trip_events,omitempty"`
	ZoneSteps      []ProbeZoneCoverage `json:"zone_steps,omitempty"`
	// ZoneBatteryCounts counts the pinned battery report's findings for a
	// diagnostic-03 segment, the numbers the .03 credit quotes.
	ZoneBatteryCounts *ProbeZoneBatteryCounts `json:"zone_battery_counts,omitempty"`
	// NonCredit marks a segment that serves no criterion: every segment of a
	// rehearsal root that failed its gate, and a passing rehearsal's soak and
	// story segments. The tripwire leg still reads it.
	NonCredit bool `json:"non_credit,omitempty"`
}

// ProbeVerdictInput is one campaign root the verdict read: its platform and
// purpose and the sha256 of its sequence.pending.json and
// campaign-index.jsonl as read.
type ProbeVerdictInput struct {
	Root        string `json:"root"`
	Platform    string `json:"platform"`
	Purpose     string `json:"purpose"`
	SpecSHA256  string `json:"spec_sha256"`
	IndexSHA256 string `json:"index_sha256"`
	// The game images the root's spec pins; two roots must pin the same
	// (plan 5.3).
	ReleaseImageSHA256 string `json:"release_image_sha256,omitempty"`
	HookImageSHA256    string `json:"hook_image_sha256,omitempty"`
	// Credit is campaign for a final root, rehearsal-1h for a rehearsal
	// root that passed its gate, or "none: " and the first gate reason.
	Credit string `json:"credit"`
}

// ProbeCriterionOutcome is one roadmap criterion and the segments it takes
// evidence from.
type ProbeCriterionOutcome struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Segments []string `json:"segments"`
	Reason   string   `json:"reason,omitempty"`
}

// ProbeSegmentDisplay is the private Xephyr a private-x11 segment needs. The
// scheduler starts it under a supervisor whose lease bounds its life, shares
// it with the following segments that name the same display, and tears it
// down after the last of them.
type ProbeSegmentDisplay struct {
	Display       string        `json:"display"`
	LeaseSeconds  int           `json:"lease_seconds"`
	Authority     RegistryInput `json:"authority"`
	ServerProgram RegistryInput `json:"server_program"`
}

// ProbeZoneCoverage is one watch step as the .03 tripwire leg reads it:
// PASS when its zone result is clean and its segment passed (so the step
// ended the way the segment expects), FAIL when it tripped, and UNKNOWN
// otherwise. ComparedPolls is the step's compared_polls, so a reader can
// see how much of the step the tripwire actually covered. Step is 1-based,
// the step's place in the run's requests; the leg assumes the report has one
// step per declared request, in order.
type ProbeZoneCoverage struct {
	Step          int    `json:"step"`
	Status        string `json:"status"`
	ComparedPolls int    `json:"compared_polls"`
	Reason        string `json:"reason,omitempty"`
}

// ProbeZoneBatteryCounts are the numbers the .03 credit wording quotes from
// the pinned zone battery report (plan sections 5 and 6). The stub's
// findings are the strict walk's unbounded ones, cleared by a record or
// remaining, and each lands in exactly one group: a loop finding ("a loop
// changes it", A1), cleared by a record, listed as not cleared, or never
// reviewed. The counter zone's findings are accepted under A3 and only
// counted. The pinned report's hash fixes them all.
type ProbeZoneBatteryCounts struct {
	StubFindings    int `json:"stub_findings"`
	Loop            int `json:"loop"`
	Cleared         int `json:"cleared"`
	NotCleared      int `json:"not_cleared"`
	NeverReviewed   int `json:"never_reviewed"`
	CounterFindings int `json:"counter_findings"`
}
