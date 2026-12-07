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
	"slices"
	"strings"
	"testing"
)

// TestProbeCriterionFrame checks the windows.06 frame criterion: a 640x480
// JPEG with visible content passes (a dark two-shade scene too), a uniform,
// wrongly sized or non-JPEG frame fails, a black frame with a small
// notification is still blank, a still pair passes only within the
// per-channel limit, and the soak frame rules hold on both platforms.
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
		{"black with a 5 percent banner", encode(scene(640, 480, func(x, y int) uint8 { return map[bool]uint8{true: 255}[y >= 456] }), 82), "frame is uniform: 95.0 percent"},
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
	// A Windows soak: a short blank span is a fade and passes; a blank
	// screen held past the capture gap fails. A span runs from the last frame
	// that showed something to the next one, or to the end of the soak. The
	// count and the longest span are always reported. On Linux only each
	// frame's header is read: a PNG or a missing frame fails. On both systems
	// a time column that goes back fails, and gate 4 rule 5 fails a soak
	// below its frame floor and has no reason against the full soak.
	content, black := encode(board, 82), encode(scene(640, 480, func(int, int) uint8 { return 0 }), 82)
	type soakFrame struct {
		seconds string
		raw     []byte // nil: listed but not written; empty: a link to a valid frame
	}
	// fullSoak is the smallest soak inside the rule 5 bounds: 43,000 frames
	// after the COM handoff, 2 s apart.
	fullSoak := make([]soakFrame, 43000)
	for index := range fullSoak {
		fullSoak[index] = soakFrame{fmt.Sprintf("%d.00", 2*index), content}
	}
	for _, row := range []struct {
		name     string
		platform string
		frames   []soakFrame
		info     string
		fail     string
		linked   bool // part-001 is a link to a folder elsewhere
	}{
		{"fade", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"12.00", black}, {"20.00", content}}, "2 uniform frames, longest blank span 20.0 s", "", false},
		{"held blank screen", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"200.00", content}}, "1 uniform frames, longest blank span 200.0 s", "longer than the 120 s capture gap", false},
		{"blank from long before its first uniform frame", "windows", []soakFrame{{"0.00", content}, {"100.00", black}, {"210.00", content}}, "1 uniform frames, longest blank span 210.0 s", "longer than the 120 s capture gap", false},
		{"blank to the end", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"140.50", black}}, "2 uniform frames, longest blank span 140.5 s", "longer than the 120 s capture gap", false},
		{"time goes back", "windows", []soakFrame{{"0.00", content}, {"20.00", content}, {"10.00", content}}, "", "the frames.csv time column goes back at part-001/f0003.jpg", false},
		{"linux time goes back", "linux", []soakFrame{{"0.00", content}, {"20.00", content}, {"10.00", content}}, "", "the frames.csv time column goes back at part-001/f0003.jpg", false},
		{"linux frames", "linux", []soakFrame{{"0.00", content}, {"10.00", black}}, "", "", false},
		{"linux full soak", "linux", fullSoak, "", "", false},
		{"linux png frame", "linux", []soakFrame{{"0.00", content}, {"10.00", pngFrame.Bytes()}}, "", "a frame is not a 640x480 JPEG: part-001/f0002.jpg", false},
		{"linux missing frame", "linux", []soakFrame{{"0.00", content}, {"10.00", nil}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false},
		{"linux frame that is a link", "linux", []soakFrame{{"0.00", content}, {"10.00", []byte{}}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false},
		{"windows frame that is a link", "windows", []soakFrame{{"0.00", content}, {"10.00", []byte{}}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false},
		{"linux part folder that is a link", "linux", []soakFrame{{"0.00", content}}, "", "a frame part is not a plain folder: part-001", true},
		{"windows part folder that is a link", "windows", []soakFrame{{"0.00", content}}, "", "a frame part is not a plain folder: part-001", true},
	} {
		root := t.TempDir()
		part := filepath.Join(root, "part-001")
		if row.linked {
			part = filepath.Join(root, "elsewhere")
		}
		if err := os.Mkdir(part, 0700); err != nil {
			t.Fatal(err)
		}
		if row.linked {
			if err := os.Symlink(part, filepath.Join(root, "part-001")); err != nil {
				t.Fatal("link part folder: ", err)
			}
		}
		var csv strings.Builder
		csv.WriteString("frame,t,mode,story,week\n")
		previousPath := ""
		for index, frame := range row.frames {
			// Parts of 1,000 frames, as the profile below declares.
			name := fmt.Sprintf("part-%03d/f%04d.jpg", index/1000+1, index+1)
			path := filepath.Join(root, filepath.FromSlash(name))
			if index > 0 && index%1000 == 0 {
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch {
			case frame.raw == nil:
			case len(frame.raw) == 0:
				target := filepath.Join(root, "outside.jpg")
				if err := os.WriteFile(target, content, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal("link frame: ", err)
				}
			case index > 0 && bytes.Equal(frame.raw, row.frames[index-1].raw):
				// The same picture again is a hard link (still a regular
				// file), which keeps the full soak small on disk.
				if err := os.Link(previousPath, path); err != nil {
					t.Fatal("repeat frame: ", err)
				}
			default:
				if err := os.WriteFile(path, frame.raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			previousPath = path
			csv.WriteString(name + "," + frame.seconds + ",0x1b0,1,1\n")
		}
		if err := os.WriteFile(filepath.Join(root, "frames.csv"), []byte(csv.String()), 0600); err != nil {
			t.Fatal(err)
		}
		profile := ProbeLifecycleProfile{Root: root, Frames: &ProbeFramePolicy{FramesPerPart: 1000, MaxRetainedFrames: 60000}}
		verdict := ProbeSegmentVerdict{Status: "PASS"}
		checkProbeSoak(row.platform, ProbeSegmentRun{Profile: &profile}, ProbeLifecycleReport{}, &verdict)
		reasons := strings.Join(verdict.Reasons, "; ")
		// The empty report fails the other soak rules, so only the frame
		// reasons are read.
		frameReason := func(reason string) bool { return strings.Contains(reasons, reason) }
		belowFloor := fmt.Sprintf("gate 4 rule 5: %d frames after the COM handoff, outside 43000 to 60000", len(row.frames))
		switch {
		case row.info != "" && !frameReason("windows.06 information: "+row.info):
			t.Errorf("%s: no information row: %s", row.name, reasons)
		case row.fail != "" && !frameReason(row.fail):
			t.Errorf("%s: expected %q: %s", row.name, row.fail, reasons)
		case row.fail == "" && slices.ContainsFunc([]string{"wrong form", "a frame part is not", "a frame is not", "a listed frame", "goes back", "capture gap", "frames per part"}, frameReason):
			t.Errorf("%s: unexpected frame reason: %s", row.name, reasons)
		case row.fail == "" && len(row.frames) < 43000 && !frameReason(belowFloor):
			t.Errorf("%s: rule 5 fails a soak below the frame floor on both systems: %s", row.name, reasons)
		case row.fail == "" && len(row.frames) >= 43000 && frameReason("gate 4 rule 5"):
			t.Errorf("%s: rule 5 has a reason against a soak inside its bounds: %s", row.name, reasons)
		}
	}
}
