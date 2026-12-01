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

// matchesFile2Creation binds each observed menu to the acknowledged Checking
// screen. Only the transitions witnessed in the single-empty-row Save route vary.
func (ui ProbeUIState) matchesFile2Creation(checked *ProbeUIState, stage, originalRows, createdRows string, menuSource uint64) bool {
	if checked == nil || len(checked.Widgets) != 9 || len(ui.Widgets) < 8 || !probeOnlyFile1.MatchString(originalRows) {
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
	summary := ProbeUIWidget{Index: 6, Flags: 1, Source: checked.Widgets[6].Source, Text: "NODATA"}
	menu := ProbeUIWidget{Index: 7, Flags: 1, Source: menuSource, Text: originalRows, Selection: &slot, Rows: &zero}
	if stage == "source" || stage == "returned" {
		summary.Text = ui.Widgets[6].Text
		if !strings.HasPrefix(summary.Text, "Story") || !strings.Contains(summary.Text, "'sturn.") || strings.Count(summary.Text, "LV.") != 4 {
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
