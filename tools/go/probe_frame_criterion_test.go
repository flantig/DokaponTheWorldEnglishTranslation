package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProbeCriterionFrame checks the windows.06 frame criterion: a 640x480
// JPEG with visible content passes (a dark two-shade scene too), a uniform,
// wrongly sized or non-JPEG frame fails, a black frame with a small
// notification is still blank, a still pair passes only within the per-channel limit, and a
// Windows soak fails only on a uniform run longer than the capture gap.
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
		{"black with a small notification", encode(scene(640, 480, func(x, y int) uint8 { return map[bool]uint8{true: 255}[x < 160 && y < 24] }), 82), "frame is uniform: 98.8 percent"},
		{"dark scene", encode(scene(640, 480, func(x, y int) uint8 { return uint8((x/40+y/40)%2*30 + 10) }), 82), ""},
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
	// A Windows soak: a short uniform run is a fade and passes; a uniform run
	// held past the capture gap, up to the next usable frame or the end of
	// the soak, fails. The count and the longest run are always reported.
	black := encode(scene(640, 480, func(int, int) uint8 { return 0 }), 82)
	type soakFrame struct {
		seconds string
		uniform bool
	}
	for _, row := range []struct {
		name   string
		frames []soakFrame
		info   string
		fail   bool
	}{
		{"fade", []soakFrame{{"0.00", false}, {"10.00", true}, {"12.00", true}, {"20.00", false}}, "2 uniform frames, longest uniform run 10.0 s", false},
		{"held blank screen", []soakFrame{{"0.00", false}, {"10.00", true}, {"200.00", false}}, "1 uniform frames, longest uniform run 190.0 s", true},
		{"blank to the end", []soakFrame{{"0.00", false}, {"10.00", true}, {"140.50", true}}, "2 uniform frames, longest uniform run 130.5 s", true},
	} {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "part-001"), 0700); err != nil {
			t.Fatal(err)
		}
		csv := "frame,t,mode,story,week\n"
		for index, frame := range row.frames {
			name := fmt.Sprintf("part-001/f%04d.jpg", index+1)
			raw := encode(board, 82)
			if frame.uniform {
				raw = black
			}
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), raw, 0600); err != nil {
				t.Fatal(err)
			}
			csv += name + "," + frame.seconds + ",0x1b0,1,1\n"
		}
		if err := os.WriteFile(filepath.Join(root, "frames.csv"), []byte(csv), 0600); err != nil {
			t.Fatal(err)
		}
		profile := ProbeLifecycleProfile{Root: root, Frames: &ProbeFramePolicy{FramesPerPart: 1000, MaxRetainedFrames: 60000}}
		verdict := ProbeSegmentVerdict{Status: "PASS"}
		checkProbeSoak("windows", ProbeSegmentRun{Profile: &profile}, ProbeLifecycleReport{}, &verdict)
		reasons := strings.Join(verdict.Reasons, "; ")
		if !strings.Contains(reasons, "windows.06 information: "+row.info) || strings.Contains(reasons, "more than the 120 s capture gap") != row.fail || strings.Contains(reasons, "fails the windows.06 criterion") {
			t.Errorf("%s: %s", row.name, reasons)
		}
	}
}
