package main

import (
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

const probeFileStamp = `(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12][0-9]|3[01])(?:[01]?[0-9]|2[0-3]):[0-5][0-9]`

var (
	probeOnlyFile1        = regexp.MustCompile("^File1" + probeFileStamp + "NewFile$")
	probeAddedFile2       = regexp.MustCompile("^File2" + probeFileStamp + "NewFile$")
	probeOccupiedFile2    = regexp.MustCompile("^(?:File1File2|File1" + probeFileStamp + "File2" + probeFileStamp + "(?:NewFile)?)$")
	probeSaveSummaryIcons = []string{"69636f6e3932", "69636f6e3932", "69636f6e3936", "69636f6e3934", "69636f6e3930"}
)

// matchesFile2Creation reports whether ui is exactly the screen expected at one
// stage of creating File 2 from the single-empty-row Save menu. The expectation
// is the acknowledged Checking screen (checked) with only the witnessed
// transitions applied, so any other header, widget or warning change refuses.
//
// Stages, in route order:
//   - "source": File 1 highlighted above New File, with the loaded story summary
//     and its icon warnings.
//   - "selected": the one acknowledged DOWN moved the cursor to New File. The
//     summary reads NODATA and the icon warnings are gone.
//   - "complete": the Savecomplete prompt is the message widget, the summary is
//     still NODATA, and File 2 is added after the same File 1 row. Here alone
//     mc_phase may be 0 or 3: on this screen it is a settle indicator, read as 0
//     natively by X178r just after the save and as 3 by A51 and the legacy
//     evidence. The caller decides what each phase permits.
//   - "returned": the prompt is dismissed but stays the message widget, the story
//     summary and its icon warnings are back, and the rows equal createdRows.
//
// previewPrefix, summarySource and menuSource are the scenario recipe's facts.
// Callers pass originalRows as first observed, and createdRows as first populated.
// Dialogs between "selected" and "complete" are not matched here: the caller
// only waits on them and sends no input.
//
// It fails closed: a nil checked screen or one without headers or nine widgets,
// rows other than one File 1 plus New File, an unknown stage, or any inequality
// all return false, and the caller then sends no input for that screen.
//
// This is a separate method because both call sites in runProbeLifecycle need the
// same expectation for four stages, and that function is already very large.
// ProbeRestoreContextTransition.Matches cannot own it: that matcher compares a
// fixed before/after pair read from the static recipe, while these screens are
// derived from a per-run Checking screen and carry run-specific file stamps and
// summary text that a static widget table cannot express.
func (ui ProbeUIState) matchesFile2Creation(checked *ProbeUIState, stage, originalRows, createdRows, previewPrefix string, summarySource, menuSource uint64) bool {
	if checked == nil || checked.Headers == nil || len(checked.Widgets) != 9 || len(ui.Widgets) < 8 || !probeOnlyFile1.MatchString(originalRows) {
		return false
	}
	expected := *checked
	expected.Reads = ui.Reads // The glyph walk length changes with the visible text.
	expected.Headers = maps.Clone(checked.Headers)
	expected.Headers["mc_phase"], expected.Headers["file_widget"], expected.Headers["mc_dialog"] = 3, 7, 0
	expected.YesNo = nil
	expected.Unsupported = []string{}
	expected.Widgets = slices.Clone(checked.Widgets[:6])
	slot, zero := uint64(1), uint64(0)
	summary := ProbeUIWidget{Index: 6, Flags: 1, Source: summarySource, Text: "NODATA"}
	menu := ProbeUIWidget{Index: 7, Flags: 1, Source: menuSource, Text: originalRows, Selection: &slot, Rows: &zero}
	if stage == "source" || stage == "returned" {
		summary.Text = ui.Widgets[6].Text
		if !strings.HasPrefix(summary.Text, previewPrefix) || !strings.Contains(summary.Text, "'sturn.") || strings.Count(summary.Text, "LV.") != 4 {
			return false
		}
		summary.Unsupported, summary.UnsupportedGlyphLabelHex = true, probeSaveSummaryIcons
		for range probeSaveSummaryIcons {
			expected.Unsupported = append(expected.Unsupported, "native glyph label is not charN")
		}
	}
	if stage == "complete" || stage == "returned" {
		expected.Headers["message_widget"] = 8
		menu.Text = ui.Widgets[7].Text
		first := strings.TrimSuffix(originalRows, "NewFile")
		if !strings.HasPrefix(menu.Text, first) || !probeAddedFile2.MatchString(strings.TrimPrefix(menu.Text, first)) {
			return false
		}
	}
	expected.Widgets = append(expected.Widgets, summary, menu)
	switch stage {
	case "source":
		slot = 0
	case "selected":
	case "complete":
		if len(ui.Widgets) != 10 {
			return false
		}
		expected.Headers["mc_dialog"], expected.YesNo = 1, checked.YesNo
		if ui.Headers["mc_phase"] == 0 {
			expected.Headers["mc_phase"] = 0
		}
		prompt := ProbeUIWidget{Index: 8, Flags: 17, Kind: 4, Ready: 1, Text: "Savecomplete.Ifyouwishtostopplaying,pleaseturnoffthepower."}
		if ui.Widgets[8].Unsupported {
			prompt.Unsupported = true
			expected.Unsupported = []string{"widget8 glyph pointer unsupported", "widget8 glyph pointer unsupported"}
		}
		card := checked.Widgets[8]
		card.Index = 9
		expected.Widgets = append(expected.Widgets, prompt, card)
	case "returned":
		if createdRows != menu.Text {
			return false
		}
	default:
		return false
	}
	return reflect.DeepEqual(expected, ui)
}
