package main

import (
	_ "embed"
	"reflect"
)

//go:embed profiles/probe/scenarios.json
var probeScenarioData []byte

// probeScenarioRow is one save scenario's source facts and UI repeat bounds.
type probeScenarioRow struct {
	FileIndex      int    `json:"file_index"`
	DisplayFile    int    `json:"display_file"`
	SaveFileSource uint64 `json:"save_file_source"`
	CardSlot       int    `json:"hardware_card_slot"`
	DataCursor     uint64 `json:"data_cursor"`
	DataAttempts   int    `json:"data_attempts"`
	SaveTab        uint64 `json:"save_tab"`
	SaveAttempts   int    `json:"save_attempts"`
	CardAttempts   int    `json:"card_attempts"`
	PollMS         int    `json:"poll_ms"`
	IdlePollMS     int    `json:"idle_poll_ms"`
	SettleMS       int    `json:"settle_ms"`
}

// heldCompletionVisits is the most visits a completing pass of a held-acquisition
// action (scenario, prepare-scenario) makes to effect. Each UI poll repeats at one
// index and refuses once its repeat count reaches the row's attempts (select-save
// allows one more for its final CIRCLE); every other effect there runs once.
// Gotcha: card-save's bound holds only off the direct-human-save route, which uses
// an action with no held acquisition; other actions' repeating effects are not covered.
func (row probeScenarioRow) heldCompletionVisits(effect string) int {
	switch effect {
	case "select-data":
		return row.DataAttempts
	case "select-save":
		return row.SaveAttempts + 1
	// dupe:allow the built-in effect name, as in the action table
	case "card-save":
		return row.CardAttempts
	}
	return 1
}

// ProbeStoryRecipe is shared source data for execution, final reporting and carry.
type ProbeStoryRecipe struct {
	StartFile int    `json:"start_file"`
	Alternate bool   `json:"alternate"`
	Required  string `json:"required"`
}

// ProbeRestoreContextTransition is the one observed UI transition allowed while
// returning player control after a native save.
type ProbeRestoreContextTransition struct {
	BeforeMode    uint64          `json:"before_mode"`
	BeforeCursor  uint64          `json:"before_cursor"`
	AfterMode     uint64          `json:"after_mode"`
	AfterCursor   uint64          `json:"after_cursor"`
	BeforeWidgets []ProbeUIWidget `json:"before_widgets"`
}

func (transition ProbeRestoreContextTransition) Matches(before, after ProbeUIState) bool {
	if before.Headers["mode"] != transition.BeforeMode || before.Headers["board_cursor"] != transition.BeforeCursor || after.Headers["mode"] != transition.AfterMode || after.Headers["board_cursor"] != transition.AfterCursor || !reflect.DeepEqual(before.Widgets, transition.BeforeWidgets) || len(after.Widgets) != 0 || len(after.Headers) != len(before.Headers) {
		return false
	}
	for key, value := range before.Headers {
		if key != "mode" && key != "board_cursor" && after.Headers[key] != value {
			return false
		}
	}
	return true
}

// ProbeScenarioSpec selects source-owned facts, never arbitrary RAM writes or predicates.
type ProbeScenarioSpec struct {
	ID                string        `json:"id"`
	Glyphmap          RegistryInput `json:"glyphmap"`
	TimeoutMS         int           `json:"timeout_ms"`
	MaxUIReads        int           `json:"max_ui_reads"`
	NoTutorial        bool          `json:"no_tutorial,omitempty"`
	FrontEndTimeoutMS int           `json:"front_end_timeout_ms,omitempty"`
	Recipe            string        `json:"recipe,omitempty"`
	Route             string        `json:"route,omitempty"`
	Calibration       bool          `json:"calibration,omitempty"`
	WaitTimeoutMS     int           `json:"wait_timeout_ms,omitempty"`
}
