package main

import (
	"reflect"
	"slices"
	"strings"
)

// drawingBootChecking reports whether ui shows only the boot "Checking the memory
// card" message (widget 0 at source, Ready 0) while its glyphs are still being
// drawn: an unsupported glyph span with no text, or glyph nodes outside source
// bounds around a contiguous piece of message. Callers wait such a read out and
// never acknowledge it; the headers and mode are the caller's to check.
func (ui ProbeUIState) drawingBootChecking(source uint64, message string) bool {
	if len(ui.Widgets) != 1 || ui.YesNo != nil || len(ui.Unsupported) == 0 {
		return false
	}
	widget := ui.Widgets[0]
	text := widget.Text
	widget.Text = ""
	if !reflect.DeepEqual(widget, ProbeUIWidget{Index: 0, Flags: 1, Source: source, Unsupported: true}) {
		return false
	}

	if slices.Equal(ui.Unsupported, []string{"widget0 glyph span unsupported"}) {
		return text == ""
	}
	for _, reason := range ui.Unsupported {
		if reason != "native glyph node outside source bounds" {
			return false
		}
	}
	return strings.Contains(message, text)
}
