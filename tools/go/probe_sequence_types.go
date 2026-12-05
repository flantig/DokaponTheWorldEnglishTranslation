package main

// ProbeSequenceSpec fixes three fresh single-profile runs (version 1) or a
// campaign of segments (version 2). Later card roles are empty placeholders,
// filled only from a verified successful postflush carry.
type ProbeSequenceSpec struct {
	Version      int                     `json:"version"`
	SourceFormat string                  `json:"source_format"`
	Root         string                  `json:"root"`
	Seed         uint64                  `json:"seed"`
	Profiles     []ProbeLifecycleProfile `json:"profiles"`
	// Version 2 (go-probe-sequence-v2) runs campaign segments instead of
	// the three story profiles, on one platform, against a pinned criteria map.
	Platform       string             `json:"platform,omitempty"`
	CriteriaSHA256 string             `json:"criteria_sha256,omitempty"`
	Segments       []ProbeSegmentSpec `json:"segments,omitempty"`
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
	Version      int                `json:"version"`
	SourceFormat string             `json:"source_format"`
	Status       string             `json:"status"`
	Reason       string             `json:"reason,omitempty"`
	Runs         []ProbeSequenceRun `json:"runs"`
	Limits       string             `json:"limits"`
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
	SourcesBefore map[string]string      `json:"sources_before,omitempty"`
	SourcesAfter  map[string]string      `json:"sources_after,omitempty"`
	Residual      []string               `json:"residual"`
	FreeBytes     uint64                 `json:"free_bytes,omitempty"`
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
	Version   int                 `json:"version"`
	Segment   ProbeSegmentTag     `json:"segment"`
	Verdict   ProbeSegmentVerdict `json:"verdict"`
	Profile   *RegistryInput      `json:"profile,omitempty"`
	Report    *RegistryInput      `json:"report,omitempty"`
	Journal   *RegistryInput      `json:"journal,omitempty"`
	Receipts  []RegistryInput     `json:"receipts,omitempty"`
	Fault     *RegistryInput      `json:"fault,omitempty"`
	Qualifier *RegistryInput      `json:"qualifier,omitempty"`
	Run       ProbeSegmentRun     `json:"run"`
}

// ProbeCriteriaVerdict is the -probe-criteria-verdict report over one
// campaign root per platform.
type ProbeCriteriaVerdict struct {
	Version        int                     `json:"version"`
	CriteriaSHA256 string                  `json:"criteria_sha256"`
	Roots          []string                `json:"roots"`
	Segments       []ProbeSegmentOutcome   `json:"segments"`
	Criteria       []ProbeCriterionOutcome `json:"criteria"`
	Limits         string                  `json:"limits"`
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
}

// ProbeCriterionOutcome is one roadmap criterion and the segments it takes
// evidence from.
type ProbeCriterionOutcome struct {
	ID       string   `json:"id"`
	Status   string   `json:"status"`
	Segments []string `json:"segments"`
	Reason   string   `json:"reason,omitempty"`
}
