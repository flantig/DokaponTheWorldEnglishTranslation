package main

// ProbeRebindProfile is the -probe-rebind input (go-probe-rebind-v1). The
// embedded hook recipe picks the mode: it pins bound_image in rebind mode
// and frozen_image in verify mode. bound_image belongs to rebind mode;
// freeze_decision, previous_report and the optional hook_image to verify.
type ProbeRebindProfile struct {
	SourceFormat   string         `json:"source_format"`
	FrozenImage    RegistryInput  `json:"frozen_image"`
	BoundImage     *RegistryInput `json:"bound_image,omitempty"`
	Glyphmap       RegistryInput  `json:"glyphmap"`
	Registry       RegistryInput  `json:"registry"`
	FreezeDecision *RegistryInput `json:"freeze_decision,omitempty"`
	PreviousReport *RegistryInput `json:"previous_report,omitempty"`
	HookImage      *RegistryInput `json:"hook_image,omitempty"`
}

// ProbeRebindReport is the check-only rebind result. In rebind mode it
// proposes every pin (status READY or REVIEW); in verify mode it is the
// rebind record (status BOUND). Its fields are ordered and carry no times,
// so two runs on the same inputs are byte-equal.
type ProbeRebindReport struct {
	Version              int                 `json:"version"`
	SourceFormat         string              `json:"source_format"`
	Mode                 string              `json:"mode"`
	Status               string              `json:"status"`
	ToolRevision         string              `json:"tool_revision,omitempty"`
	UnpinnableReason     string              `json:"unpinnable_reason,omitempty"`
	FrozenImageSHA256    string              `json:"frozen_image_sha256"`
	BoundImageSHA256     string              `json:"bound_image_sha256,omitempty"`
	FrozenELFSHA256      string              `json:"frozen_elf_sha256"`
	BoundELFSHA256       string              `json:"bound_elf_sha256,omitempty"`
	GP                   string              `json:"gp"`
	ChangedWords         int                 `json:"changed_words"`
	NearWords            []ProbeRebindWord   `json:"near_words"`
	SiteFunction         ProbeRebindFunction `json:"site_function"`
	HookStates           map[string]string   `json:"hook_states"`
	ProposedRecipe       string              `json:"proposed_recipe,omitempty"`
	ProposedRecipeSHA256 string              `json:"proposed_recipe_sha256,omitempty"`
	GoldenSourceLine     string              `json:"golden_source_line,omitempty"`
	ExpectedHookSHA256   string              `json:"expected_hook_sha256"`
	Battery              ProbeRebindBattery  `json:"battery"`
	Rows                 []ProbeRebindRow    `json:"rows"`
	ScenarioFacts        []ProbeRebindFact   `json:"scenario_facts"`
	PinSheet             map[string]string   `json:"pin_sheet,omitempty"`
	Review               []string            `json:"review"`
	Unbound              []string            `json:"unbound,omitempty"`
	Limits               string              `json:"limits"`
}

// ProbeRebindWord is one changed ELF word near the hook: inside the site's
// function or within 0x40 bytes of a recipe entry.
type ProbeRebindWord struct {
	VMA   string `json:"vma"`
	Bound string `json:"bound"`
	New   string `json:"frozen"`
	Near  string `json:"near"`
}

// ProbeRebindFunction is the hook site's function on both images.
type ProbeRebindFunction struct {
	Start      string `json:"start"`
	End        string `json:"end"`
	BoundHash  string `json:"bound_hash,omitempty"`
	FrozenHash string `json:"frozen_hash"`
}

// ProbeRebindBattery is the zone battery on both images and its delta.
type ProbeRebindBattery struct {
	Bound  *ProbeRebindBatteryRun `json:"bound,omitempty"`
	Frozen ProbeRebindBatteryRun  `json:"frozen"`
	Delta  []string               `json:"delta"`
}

// ProbeRebindBatteryRun is one battery run's outcome.
type ProbeRebindBatteryRun struct {
	Status       string                 `json:"status"`
	ReportSHA256 string                 `json:"report_sha256"`
	Counts       ProbeZoneBatteryCounts `json:"counts"`
	Checks       map[string]string      `json:"checks"`
}

// ProbeRebindRow is one observation row's own comparison on the frozen
// image, with the values a rebind proposes for it.
type ProbeRebindRow struct {
	ID         string                 `json:"id"`
	Kind       string                 `json:"kind"`
	Status     string                 `json:"status"`
	Reason     string                 `json:"reason,omitempty"`
	Text       string                 `json:"text,omitempty"`
	EndOffset  *int                   `json:"end_offset,omitempty"`
	SpanBytes  int                    `json:"span_bytes,omitempty"`
	SpanSHA256 string                 `json:"span_sha256,omitempty"`
	Artifact   *ProbeCapacityArtifact `json:"artifact,omitempty"`
}

// ProbeRebindFact is one file-backed scenario fact: the words from its
// address to and including the first END, capped at 512 bytes.
type ProbeRebindFact struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	BoundHex string `json:"bound_hex,omitempty"`
	Hex      string `json:"frozen_hex"`
	Status   string `json:"status"`
}
