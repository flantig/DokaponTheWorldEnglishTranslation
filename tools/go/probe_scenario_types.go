package main

import (
	_ "embed"
	"reflect"
)

//go:embed profiles/probe/scenarios.json
var probeScenarioData []byte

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
