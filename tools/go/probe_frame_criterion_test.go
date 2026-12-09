package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestProbeCriterionFrame checks the windows.06 frame criterion: a 640x480
// JPEG with visible content passes (a dark two-shade scene too), a uniform,
// wrongly sized or non-JPEG frame fails, a black frame with a small
// notification is still blank, a still pair passes only within the
// per-channel limit, the soak frame rules hold on both platforms, and gate 4
// rule 6 judges the pinned emulator logs.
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
	// count and the longest span are always reported. On Linux each frame's
	// header is decoded: a PNG or a missing frame fails. On both systems a
	// time column that goes back fails, every row is bound to its journal
	// event and every frame to the event's hash, the counts to the frame
	// summary, and gate 4 rule 5 fails a soak below its frame floor and has
	// no reason against the full soak.
	content, black := encode(board, 82), encode(scene(640, 480, func(int, int) uint8 { return 0 }), 82)
	type soakFrame struct {
		seconds string
		raw     []byte // nil: listed but not written; empty: a link to a valid frame
	}
	// writeSoak writes a soak root as the frame publisher leaves it: the
	// frames in parts of 1,000, frames.csv with its pin, one go-frame-retained
	// event per row carrying the hash of the bytes written (of content for a
	// frame not written), and a report whose frame summary counts them.
	writeSoak := func(t *testing.T, frames []soakFrame, linked bool) (ProbeSegmentRun, *ProbeLifecycleReport) {
		root := t.TempDir()
		part := filepath.Join(root, "part-001")
		if linked {
			part = filepath.Join(root, "elsewhere")
		}
		if err := os.Mkdir(part, 0700); err != nil {
			t.Fatal(err)
		}
		if linked {
			if err := os.Symlink(part, filepath.Join(root, "part-001")); err != nil {
				t.Fatal("link part folder: ", err)
			}
		}
		var csv, journal strings.Builder
		csv.WriteString("frame,t,mode,story,week\n")
		previousPath := ""
		for index, frame := range frames {
			name := fmt.Sprintf("part-%03d/f%04d.jpg", index/1000+1, index+1)
			path := filepath.Join(root, filepath.FromSlash(name))
			if index > 0 && index%1000 == 0 {
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
			}
			written := frame.raw
			switch {
			case frame.raw == nil:
				written = content
			case len(frame.raw) == 0:
				written = content
				target := filepath.Join(root, "outside.jpg")
				if err := os.WriteFile(target, content, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal("link frame: ", err)
				}
			case index > 0 && bytes.Equal(frame.raw, frames[index-1].raw):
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
			seconds, _ := strconv.ParseFloat(frame.seconds, 64)
			event, _ := json.Marshal(map[string]any{"event": "go-frame-retained", "event_id": index + 1, "checkpoint": 0, "t": seconds, "jpeg": name, "jpeg_sha256": fmt.Sprintf("%x", sha256.Sum256(written)), "mode": 0x1b0, "story": 1, "week": 1})
			journal.WriteString(string(event) + "\n")
		}
		csvPath := filepath.Join(root, "frames.csv")
		if os.WriteFile(csvPath, []byte(csv.String()), 0600) != nil || os.WriteFile(filepath.Join(root, "events.jsonl"), []byte(journal.String()), 0600) != nil {
			t.Fatal("soak fixture")
		}
		csvPin, err := pinProbeOutput(csvPath)
		if err != nil {
			t.Fatal(err)
		}
		profile := ProbeLifecycleProfile{Root: root, Frames: &ProbeFramePolicy{FramesPerPart: 1000, MaxRetainedFrames: 60000}}
		run := ProbeSegmentRun{Profile: &profile}
		run.evidence = map[string]RegistryInput{csvPath: *csvPin}
		return run, &ProbeLifecycleReport{Frames: &ProbeFrameSummary{SelectedCommits: uint64(len(frames))}}
	}
	// edit changes the first occurrence of old in a file of the soak root.
	edit := func(t *testing.T, run ProbeSegmentRun, name, old, new string) {
		path := filepath.Join(run.Profile.Root, name)
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(raw, []byte(old)) {
			t.Fatalf("%s lacks %q: %v", name, old, err)
		}
		if err := os.WriteFile(path, bytes.Replace(raw, []byte(old), []byte(new), 1), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// fullSoak is the smallest soak inside the rule 5 bounds: 43,000 frames
	// after the COM handoff, 2 s apart.
	fullSoak := make([]soakFrame, 43000)
	for index := range fullSoak {
		fullSoak[index] = soakFrame{fmt.Sprintf("%d.00", 2*index), content}
	}
	pair := []soakFrame{{"0.00", content}, {"10.00", black}}
	for _, row := range []struct {
		name     string
		platform string
		frames   []soakFrame
		info     string
		fail     string
		linked   bool // part-001 is a link to a folder elsewhere
		change   func(*testing.T, ProbeSegmentRun, *ProbeLifecycleReport)
	}{
		{"fade", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"12.00", black}, {"20.00", content}}, "2 uniform frames, longest blank span 20.0 s", "", false, nil},
		{"held blank screen", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"200.00", content}}, "1 uniform frames, longest blank span 200.0 s", "longer than the 120 s capture gap", false, nil},
		{"blank from long before its first uniform frame", "windows", []soakFrame{{"0.00", content}, {"100.00", black}, {"210.00", content}}, "1 uniform frames, longest blank span 210.0 s", "longer than the 120 s capture gap", false, nil},
		{"blank to the end", "windows", []soakFrame{{"0.00", content}, {"10.00", black}, {"140.50", black}}, "2 uniform frames, longest blank span 140.5 s", "longer than the 120 s capture gap", false, nil},
		{"time goes back", "windows", []soakFrame{{"0.00", content}, {"20.00", content}, {"10.00", content}}, "", "the frames.csv time column goes back at part-001/f0003.jpg", false, nil},
		{"linux time goes back", "linux", []soakFrame{{"0.00", content}, {"20.00", content}, {"10.00", content}}, "", "the frames.csv time column goes back at part-001/f0003.jpg", false, nil},
		{"linux frames", "linux", pair, "", "", false, nil},
		{"linux full soak", "linux", fullSoak, "", "", false, nil},
		{"linux png frame", "linux", []soakFrame{{"0.00", content}, {"10.00", pngFrame.Bytes()}}, "", "a frame is not a 640x480 JPEG: part-001/f0002.jpg", false, nil},
		{"linux missing frame", "linux", []soakFrame{{"0.00", content}, {"10.00", nil}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false, nil},
		{"linux frame that is a link", "linux", []soakFrame{{"0.00", content}, {"10.00", []byte{}}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false, nil},
		{"windows frame that is a link", "windows", []soakFrame{{"0.00", content}, {"10.00", []byte{}}}, "", "a listed frame is missing or not a bounded regular file: part-001/f0002.jpg", false, nil},
		{"linux part folder that is a link", "linux", []soakFrame{{"0.00", content}}, "", "a frame part is not a plain folder: part-001", true, nil},
		{"windows part folder that is a link", "windows", []soakFrame{{"0.00", content}}, "", "a frame part is not a plain folder: part-001", true, nil},
		// The binding of rows, frames and counts to the journal (A3).
		{"a frame whose bytes differ from its journaled hash", "linux", pair, "", "a frame differs from its journaled hash: part-001/f0002.jpg", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "part-001", "f0002.jpg"), content, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a windows frame whose bytes differ from its journaled hash", "windows", pair, "", "a frame differs from its journaled hash: part-001/f0002.jpg", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			if err := os.WriteFile(filepath.Join(run.Profile.Root, "part-001", "f0002.jpg"), content, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a row with no event", "linux", pair, "", "frames.csv has 2 rows and the journal 1 retained frames", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			path := filepath.Join(run.Profile.Root, "events.jsonl")
			raw, _ := os.ReadFile(path)
			if err := os.WriteFile(path, raw[:bytes.IndexByte(raw, '\n')+1], 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"an event with no row", "linux", pair, "", "frames.csv has 2 rows and the journal 3 retained frames", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			path := filepath.Join(run.Profile.Root, "events.jsonl")
			raw, _ := os.ReadFile(path)
			if err := os.WriteFile(path, append(raw, raw[:bytes.IndexByte(raw, '\n')+1]...), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a row whose time differs from its event", "linux", pair, "", "frames.csv row part-001/f0001.jpg differs from its journal event", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "events.jsonl", `"t":0,`, `"t":0.5,`)
		}},
		{"a row whose mode differs from its event", "linux", pair, "", "frames.csv row part-001/f0001.jpg differs from its journal event", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "events.jsonl", `"mode":432`, `"mode":433`)
		}},
		{"a row whose story differs from its event", "linux", pair, "", "frames.csv row part-001/f0001.jpg differs from its journal event", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "events.jsonl", `"story":1`, `"story":2`)
		}},
		{"a row whose week differs from its event", "linux", pair, "", "frames.csv row part-001/f0001.jpg differs from its journal event", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "events.jsonl", `"week":1`, `"week":2`)
		}},
		{"an undecodable journal line", "linux", pair, "", "the journal is unreadable", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "events.jsonl", `"mode":432`, `"mode":"0x1b0"`)
		}},
		{"a retained event with no hash", "linux", pair, "", "the journal has a retained frame event with no hash", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			path := filepath.Join(run.Profile.Root, "events.jsonl")
			raw, _ := os.ReadFile(path)
			emptied := regexp.MustCompile(`"jpeg_sha256":"[0-9a-f]{64}"`).ReplaceAll(raw, []byte(`"jpeg_sha256":""`))
			if bytes.Equal(raw, emptied) || os.WriteFile(path, emptied, 0600) != nil {
				t.Fatal("no hash to empty")
			}
		}},
		{"no frames.csv", "linux", pair, "", "no frames.csv", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			if err := os.Remove(filepath.Join(run.Profile.Root, "frames.csv")); err != nil {
				t.Fatal(err)
			}
		}},
		{"selected frames that differ from the summary", "linux", pair, "", "the frame counts differ from the verified frames", false, func(_ *testing.T, _ ProbeSegmentRun, report *ProbeLifecycleReport) {
			report.Frames.SelectedCommits++
		}},
		{"checkpoint frames that differ from the summary", "linux", pair, "", "the frame counts differ from the verified frames", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			path := filepath.Join(run.Profile.Root, "events.jsonl")
			raw, _ := os.ReadFile(path)
			if err := os.WriteFile(path, append(raw, `{"event":"go-checkpoint-jpeg","event_id":3,"checkpoint":1}`+"\n"...), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a soak report without a frame summary", "linux", pair, "", "the soak report has no frame summary", false, func(_ *testing.T, _ ProbeSegmentRun, report *ProbeLifecycleReport) {
			report.Frames = nil
		}},
		{"frames.csv changed after its pin", "linux", pair, "", "frames.csv differs from its pin", false, func(t *testing.T, run ProbeSegmentRun, _ *ProbeLifecycleReport) {
			edit(t, run, "frames.csv", "10.00", "11.00")
		}},
	} {
		run, report := writeSoak(t, row.frames, row.linked)
		if row.change != nil {
			row.change(t, run, report)
		}
		verdict := ProbeSegmentVerdict{Status: "PASS"}
		checkProbeSoak(row.platform, run, *report, &verdict)
		reasons := strings.Join(verdict.Reasons, "; ")
		// The report fails the other soak rules, so only the frame reasons
		// are read.
		frameReason := func(reason string) bool { return strings.Contains(reasons, reason) }
		belowFloor := fmt.Sprintf("gate 4 rule 5: %d frames after the COM handoff, outside 43000 to 60000", len(row.frames))
		switch {
		case row.info != "" && !frameReason("windows.06 information: "+row.info):
			t.Errorf("%s: no information row: %s", row.name, reasons)
		case row.fail != "" && !frameReason(row.fail):
			t.Errorf("%s: expected %q: %s", row.name, row.fail, reasons)
		case row.fail == "" && slices.ContainsFunc([]string{"wrong form", "a frame part is not", "a frame is not", "a listed frame", "goes back", "capture gap", "frames per part", "frames.csv", "journal", "frame counts", "frame summary"}, frameReason):
			t.Errorf("%s: unexpected frame reason: %s", row.name, reasons)
		case row.fail == "" && len(row.frames) < 43000 && !frameReason(belowFloor):
			t.Errorf("%s: rule 5 fails a soak below the frame floor on both systems: %s", row.name, reasons)
		case row.fail == "" && len(row.frames) >= 43000 && frameReason("gate 4 rule 5"):
			t.Errorf("%s: rule 5 has a reason against a soak inside its bounds: %s", row.name, reasons)
		}
	}
	// Gate 4 rule 6 over the logs where the lifecycle writes them
	// (probeEmulogFiles), each pinned. The real lines are PCSX2 v2.8.2 output
	// copied as literals: the clean excerpt from the first R5900 lines of
	// /home/franklinl/Documents/Dokapon World Mod/generated/text-probe/83cb765a/20261113-025622/run-1/profile/emulog.txt
	// and lines 3 and 34 of the human-play log, and the TLB miss from line
	// 109 of /home/franklinl/.var/app/net.pcsx2.PCSX2/data/human-play/PCSX2/logs/emulog.txt.
	// The rows marked synthetic are built from the binary's format strings.
	clean := "[    0.1996] PCSX2 v2.8.2\n[    0.2311]   R5900 Recompiler Cache           @ 0x00007FD618F00000 -> 0x00007FD61CF00000 [64mb]\n[    0.3220]   Serial: SLPM-65750\n[    0.3496] EE/iR5900 Recompiler Reset\n"
	untimed := regexp.MustCompile(`(?m)^\[ *[0-9]+\.[0-9]+\] `).ReplaceAllString(clean, "")
	miss := "[   44.5364] TLB Miss, pc=0x1070c4 addr=0x8 [load]"
	// longLine is over the scanner's 1 MiB line bound; filler is the same
	// size in short lines, so a log can be swapped for one of its pinned size.
	longLine := clean + strings.Repeat("x", 1<<20+1) + "\n"
	filler := clean + strings.Repeat(".\n", 1<<19+1)
	for _, row := range []struct {
		name   string
		logs   map[string]string // file name under <root>/profile to its text
		pinned []string          // the pinned logs, every log when nil
		after  string            // text appended to the live log after its pin
		swap   string            // text written over the live log after its pin
		status string            // the log verdict alone: PASS, FAIL or UNKNOWN
		reason string            // "" for no log reason
	}{
		{name: "the real clean excerpt passes", logs: map[string]string{"emulog.txt": clean}, status: "PASS"},
		{name: "the real TLB miss fails", logs: map[string]string{"emulog.txt": clean + miss + "\n"}, status: "FAIL", reason: "the emulator log emulog.txt has 1 fault lines, the first: " + miss},
		{name: "a synthetic EE address error fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] Address Error, addr=0x8 [load]\n"}, status: "FAIL", reason: "has 1 fault lines, the first: [   50.0000] Address Error"},
		{name: "a synthetic EE bus error fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] Bus Error, addr=0x1f801000 [store]\n"}, status: "FAIL", reason: "the first: [   50.0000] Bus Error"},
		{name: "a synthetic unmapped recLUT jump fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] Jump to unmapped recLUT page (PC: 0x00100000)\n"}, status: "FAIL", reason: "the first: [   50.0000] Jump to unmapped recLUT page"},
		{name: "a synthetic cpuTlbMiss trace fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] cpuTlbMiss pc:1070c4, cycl:1a2b, addr: 8, status=40000000, code=8\n"}, status: "FAIL", reason: "the first: [   50.0000] cpuTlbMiss pc:1070c4"},
		{name: "a synthetic EXL exception trace fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] cpuException: Status.EXL = 1 cause 8\n"}, status: "FAIL", reason: "the first: [   50.0000] cpuException: Status.EXL = 1 cause 8"},
		{name: "a synthetic nested exception fails", logs: map[string]string{"emulog.txt": clean + "[   50.0000] *PCSX2* FIX ME: Level 2 cpuException\n"}, status: "FAIL", reason: "the first: [   50.0000] *PCSX2* FIX ME: Level 2 cpuException"},
		{name: "the clean excerpt without timestamps passes", logs: map[string]string{"emulog.txt": untimed}, status: "PASS"},
		{name: "the TLB miss without its timestamp fails", logs: map[string]string{"emulog.txt": untimed + strings.TrimPrefix(miss, "[   44.5364] ") + "\n"}, status: "FAIL", reason: "the first: TLB Miss, pc=0x1070c4"},
		{name: "an indented TLB miss fails", logs: map[string]string{"emulog.txt": clean + "[   44.5364]    TLB Miss, pc=0x1070c4 addr=0x8 [load]\n"}, status: "FAIL", reason: "has 1 fault lines"},
		{name: "a fault in an archived epoch log fails", logs: map[string]string{"emulog.txt": clean, "emulog-epoch-0.txt": clean + miss + "\n"}, status: "FAIL", reason: "the emulator log emulog-epoch-0.txt has 1 fault lines"},
		{name: "archives that are not an epoch's are ignored", logs: map[string]string{"emulog.txt": clean, "emulog-epoch-01.txt": miss + "\n", "emulog-epoch--1.txt": miss + "\n"}, pinned: []string{"emulog.txt"}, status: "PASS"},
		{name: "a log appended after its pin fails", logs: map[string]string{"emulog.txt": clean}, after: miss + "\n", status: "FAIL", reason: "the emulator log changed after it was pinned: emulog.txt"},
		{name: "an unpinned log is UNKNOWN", logs: map[string]string{"emulog.txt": clean}, pinned: []string{}, status: "UNKNOWN", reason: "the emulator log emulog.txt is not pinned"},
		{name: "no live log is UNKNOWN", logs: map[string]string{"emulog-epoch-0.txt": clean}, status: "UNKNOWN", reason: "the soak left no emulator log"},
		{name: "a line over 1 MiB is UNKNOWN", logs: map[string]string{"emulog.txt": longLine}, status: "UNKNOWN", reason: "the emulator log is unreadable: emulog.txt"},
		{name: "a log swapped after its pin for one with a line over 1 MiB fails", logs: map[string]string{"emulog.txt": filler}, swap: longLine, status: "FAIL", reason: "the emulator log changed after it was pinned: emulog.txt"},
	} {
		run, _ := writeSoak(t, pair, false)
		folder := filepath.Join(run.Profile.Root, "profile")
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		for name, text := range row.logs {
			path := filepath.Join(folder, name)
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			if row.pinned != nil && !slices.Contains(row.pinned, name) {
				continue
			}
			pin, err := pinProbeOutput(path)
			if err != nil {
				t.Fatal(err)
			}
			run.evidence[path] = *pin
		}
		if row.after != "" {
			edit(t, run, filepath.Join("profile", "emulog.txt"), clean, clean+row.after)
		}
		if row.swap != "" {
			if len(row.swap) != len(row.logs["emulog.txt"]) || os.WriteFile(filepath.Join(folder, "emulog.txt"), []byte(row.swap), 0600) != nil {
				t.Fatal("swap the live log for one of its pinned size")
			}
		}
		// The logs are judged alone, on a fresh verdict, so the status read
		// is theirs and not the rest of the fixture's.
		verdict := ProbeSegmentVerdict{Status: "PASS"}
		checkProbeSoakLogs(run.Profile.Root, run, &verdict)
		switch {
		case verdict.Status != row.status:
			t.Errorf("%s: want %s, got %s %q", row.name, row.status, verdict.Status, verdict.Reasons)
		case row.reason == "" && len(verdict.Reasons) != 0:
			t.Errorf("%s: unexpected log reason: %q", row.name, verdict.Reasons)
		case row.reason != "" && (len(verdict.Reasons) != 1 || !strings.Contains(verdict.Reasons[0], row.reason)):
			t.Errorf("%s: want %q, got %q", row.name, row.reason, verdict.Reasons)
		}
	}
}
