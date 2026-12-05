package main

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

// TestProbeCriterionFrame checks the windows.06 frame criterion: a 640x480
// JPEG with visible content passes, a uniform, wrongly sized or non-JPEG
// frame fails, and a still pair passes only within the per-channel limit.
func TestProbeCriterionFrame(t *testing.T) {
	scene := func(width, height int, shade func(x, y int) uint8) *image.NRGBA {
		raster := image.NewNRGBA(image.Rect(0, 0, width, height))
		for y := range height {
			for x := range width {
				value := shade(x, y)
				raster.SetNRGBA(x, y, color.NRGBA{value, value / 2, 255 - value, 255})
			}
		}
		return raster
	}
	encode := func(raster image.Image, quality int) []byte {
		var out bytes.Buffer
		if err := jpeg.Encode(&out, raster, &jpeg.Options{Quality: quality}); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	board := scene(640, 480, func(x, y int) uint8 { return uint8((x/40 + y/40) % 2 * 200) })
	var pngFrame bytes.Buffer
	if err := png.Encode(&pngFrame, board); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		raw    []byte
		reason string
	}{
		{"board", encode(board, 82), ""},
		{"black", encode(scene(640, 480, func(int, int) uint8 { return 0 }), 82), "frame is uniform"},
		{"faint noise", encode(scene(640, 480, func(x, y int) uint8 { return uint8(120 + (x+y)%3) }), 82), "frame is uniform"},
		{"small", encode(scene(320, 240, func(x, y int) uint8 { return uint8(x ^ y) }), 82), "frame is 320x240, not 640x480"},
		{"png", pngFrame.Bytes(), "frame is not a decodable JPEG"},
		{"cut", encode(board, 82)[:600], "frame is not a decodable JPEG"},
	} {
		_, deviation, err := checkProbeCriterionFrame(row.raw)
		if row.reason == "" && err != nil || row.reason != "" && (err == nil || !strings.HasPrefix(err.Error(), row.reason)) {
			t.Errorf("%s: deviation %.2f: %v", row.name, deviation, err)
		}
	}
	// The same screen through two encoders stays within the limit; another
	// screen does not.
	linux, _, err := checkProbeCriterionFrame(encode(board, 82))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name  string
		other image.Image
		pass  bool
	}{
		{"same screen, other quality", board, true},
		{"inverted screen", scene(640, 480, func(x, y int) uint8 { return uint8((x/40 + y/40 + 1) % 2 * 200) }), false},
	} {
		windows, _, err := checkProbeCriterionFrame(encode(row.other, 75))
		if err != nil {
			t.Fatal(row.name, err)
		}
		difference, err := probeStillPairDifference(linux, windows)
		if (err == nil) != row.pass {
			t.Errorf("%s: difference %.2f: %v", row.name, difference, err)
		}
	}
}
