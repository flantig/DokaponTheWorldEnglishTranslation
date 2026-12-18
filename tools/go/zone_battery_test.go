package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestZoneBattery checks each ported scan on hand-made words, then (when
// DOKAPON_ZONE_BATTERY_ELF names the dfb9ffa2 ELF) the verdicts recorded by
// the Python battery in the .03 landing-zone research of 2026-12-04, the
// D2 hook golden (DOKAPON_ZONE_BATTERY_HOOK_ELF) on the recipe's frozen
// 88a1faeb ELF, and (when DOKAPON_ZONE_BATTERY_CONTROL_ELF names
// the 886237d6 ELF) the battery's own historical controls.
func TestZoneBattery(t *testing.T) {
	type expect struct {
		start, end              uint32
		u32, chains, branches   int
		class4                  int      // -1: not checked
		strides                 []string // threat VMAs, in order
		chainSites, branchSites []string
		clean, reachable        bool
		remaining               []string // the strict findings' kinds; nil: not checked
	}
	vmas := func(refs []ZoneBatteryRef) []string {
		out := []string{}
		for _, ref := range refs {
			out = append(out, ref.VMA)
		}
		return out
	}
	check := func(t *testing.T, image zoneImage, want expect) ZoneBatteryZone {
		t.Helper()
		zone, err := image.scanZone("zone", want.start, want.end, nil)
		if err != nil {
			t.Fatal(err)
		}
		strides := []string{}
		for _, threat := range zone.StrideThreats {
			strides = append(strides, threat.VMA)
		}
		remaining := []string{}
		for _, finding := range zone.Remaining {
			remaining = append(remaining, finding.Kind)
		}
		switch {
		case want.u32 >= 0 && len(zone.U32Refs) != want.u32,
			want.chainSites == nil && len(zone.ChainRefs) != want.chains,
			want.chainSites != nil && !slices.Equal(vmas(zone.ChainRefs), want.chainSites),
			want.branchSites == nil && len(zone.BranchTargets) != want.branches,
			want.branchSites != nil && !slices.Equal(vmas(zone.BranchTargets), want.branchSites),
			want.class4 >= 0 && len(zone.Class4Hits) != want.class4,
			want.strides != nil && !slices.Equal(strides, want.strides),
			want.remaining != nil && !slices.Equal(remaining, want.remaining),
			zone.Clean != want.clean,
			zone.FallthroughReachable != want.reachable:
			out, _ := json.Marshal(zone)
			t.Fatalf("zone 0x%x..0x%x: %s", want.start, want.end, out)
		}
		return zone
	}
	// handMade maps words at VMA 0x100000 in a small ELF with $gp far away.
	handMade := func(words []uint32) zoneImage {
		image, err := newZoneImage(zoneTestELF(words, 0x108000))
		if err != nil {
			t.Fatal(err)
		}
		return image
	}

	// The observe-diagnostic readback: the embedded recipe plans with no
	// source image, given the glyph map it pins (the project glyph map,
	// a662eb2f, as testdata holds it), and inspect reads every edit back. A
	// synthetic image holds only the bytes at the edits' offsets; patchCopy
	// cannot build one, since it needs the release image.
	t.Run("hook recipe readback without the source image", func(t *testing.T) {
		recipes, err := probeHookRecipe()
		if err != nil {
			t.Fatal(err)
		}
		glyphs, err := os.ReadFile("testdata/probe-storage-glyphmap.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := plan([]Recipes{recipes}, Registry{}, []byte(`{"1":"A"}`), nil); err == nil || err.Error() != "glyphmap hash mismatch" {
			t.Fatalf("another glyph map planned the hook recipe: %v", err)
		}
		edits, err := plan([]Recipes{recipes}, Registry{}, glyphs, nil)
		if err != nil {
			t.Fatal("plan without the source image:", err)
		}
		for _, row := range []struct {
			name   string
			hook   bool
			states []string // by edit offset: 0x100008, 0x1234a4, 0x1234ac, 0x1234c0, 0x366930, 0x53742c, 0x537434, 0x5374f0
		}{
			{"the hook image reads back every recipe word", true, []string{"already patched", "already patched", "already patched", "already patched", "already patched", "already patched", "already patched", "already patched"}},
			{"the release image is pending at the stub and the site", false, []string{"already patched", "already patched", "pending", "already patched", "pending", "already patched", "already patched", "already patched"}},
		} {
			image := make([]byte, 0x4d6d80)
			for _, edit := range edits {
				words := edit.Old
				if row.hook {
					words = edit.New
				}
				copy(image[edit.Offset:], words)
			}
			inspection, err := inspect(bytes.NewReader(image), edits, nil)
			if err != nil || !slices.Equal(inspection.States, row.states) {
				t.Fatalf("%s: %v %v", row.name, inspection.States, err)
			}
		}
		// The lifecycle readback (readBackProbeHookImage) relies on plan
		// emitting one edit per guarded_words entry: the shipped recipe has
		// eight entries and plans eight edits.
		if len(recipes.Entries) != 8 || len(edits) != 8 {
			t.Fatalf("the shipped hook recipe has %d entries and plans %d edits, not 8 and 8", len(recipes.Entries), len(edits))
		}
		hookImage, releaseImage := make([]byte, 0x4d6d80), make([]byte, 0x4d6d80)
		for _, edit := range edits {
			copy(hookImage[edit.Offset:], edit.New)
			copy(releaseImage[edit.Offset:], edit.Old)
		}
		// The release image ends right after the first pending edit (the stub
		// at 0x1234ac), so a readback that went on would fail on a short
		// read at the next edit instead of naming the pending one.
		for _, row := range []struct {
			name  string
			image []byte
			edits []Edit
			want  string
		}{
			{"the hook image reads back", hookImage, edits, ""},
			{"the release image stops at its first pending edit", releaseImage[:edits[2].Offset+int64(len(edits[2].Old))], edits, "0x1234ac: pending"},
			{"a plan with fewer edits than entries is refused before any read", nil, edits[:7], "the recipe planned 7 edits for its 8 entries"},
			{"an empty plan is refused", nil, nil, "the recipe planned 0 edits for its 8 entries"},
		} {
			var image io.ReaderAt
			if row.image != nil {
				image = bytes.NewReader(row.image)
			}
			err := readBackProbeHookImage(image, row.edits, len(recipes.Entries))
			if row.want == "" && err != nil || row.want != "" && (err == nil || err.Error() != row.want) {
				t.Fatalf("%s: got %v, want %q", row.name, err, row.want)
			}
		}
	})

	t.Run("hand-made words", func(t *testing.T) {
		words := make([]uint32, 32)
		words[0] = 0x3c080010  // lui $t0,0x10
		words[1] = 0x25080040  // addiu $t0,$t0,0x40: chain and stride base 0x100040
		words[2] = 0x8d020004  // lw $v0,4($t0): reaches 0x100044
		words[3] = 0x1000000d  // beq $zero,$zero,0x100044
		words[5] = 0x00100044  // a data word pointing into the zone
		words[14] = 0x03e00008 // jr $ra, then its delay slot
		words[18] = 0x24020001 // addiu $v0,$zero,1: straight-line code
		words[22] = 0x08040000 // j 0x100000, then its delay slot
		words[30] = 0x03e00008 // jr $ra: the walks end before the image does
		image := handMade(words)
		check(t, image, expect{start: 0x100040, end: 0x100048, u32: 1, class4: -1, chainSites: []string{"0x100004"}, branchSites: []string{"0x10000c"}, strides: []string{"0x100008"}})
		zone := check(t, image, expect{start: 0x10004c, end: 0x100050, u32: 0, strides: []string{}, clean: true, reachable: true})
		if zone.Status != "PASS" {
			t.Fatalf("a clean zone is %s: %v", zone.Status, zone.Reasons)
		}
		zone = check(t, image, expect{start: 0x100060, end: 0x100068, u32: 0, strides: []string{}, clean: true})
		if zone.Status != "PASS" {
			t.Fatalf("a clean zone is %s: %v", zone.Status, zone.Reasons)
		}
		if _, err := image.scanZone("outside", 0x100078, 0x100088, nil); err == nil {
			t.Fatal("a zone past the segment was scanned")
		}
	})

	t.Run("class-4 pointer slot", func(t *testing.T) {
		// The slot at 0x100040 holds 0x100060; code builds the slot address,
		// loads the struct pointer and clears its field 0x3c, 0x10009c.
		words := make([]uint32, 64)
		words[0] = 0x3c080010 // lui $t0,0x10
		words[1] = 0x25080040 // addiu $t0,$t0,0x40
		words[2] = 0x8d090000 // lw $t1,0($t0)
		words[3] = 0xad20003c // sw $zero,0x3c($t1)
		words[4] = 0x03e00008 // jr $ra
		words[16] = 0x00100060
		zone := check(t, handMade(words), expect{start: 0x10009c, end: 0x1000a0, u32: 0, class4: 1, strides: []string{}, reachable: true})
		if hit := zone.Class4Hits[0]; hit.Slot != "0x100040" || hit.Value != "0x100060" || len(hit.Touched) != 1 || hit.Touched[0] != [2]string{"0x10009c", "0x10009f"} || zone.Status != "FAIL" {
			t.Fatalf("class-4 hit: %+v", zone)
		}
		// The same struct field reached in a callee through $a0.
		words[3] = 0x0c040020  // jal 0x100080
		words[4] = 0x0120202d  // daddu $a0,$t1,$zero (delay slot)
		words[5] = 0x03e00008  // jr $ra
		words[32] = 0xac80003c // sw $zero,0x3c($a0)
		check(t, handMade(words), expect{start: 0x10009c, end: 0x1000a0, u32: 0, class4: 1, strides: []string{}, reachable: true})
	})

	t.Run("meets", func(t *testing.T) {
		// zoneSpan.meets on hand-built spans; folded spans count every RAM
		// window, the historical stride walk's do not.
		zone := zoneSpan{0x100040, 0x100044, true}
		for _, row := range []struct {
			name   string
			span   zoneSpan
			lo, hi int64
			meets  bool
		}{
			{"the zone itself", zone, 0x100040, 0x100040, true},
			{"the kseg1 copy", zone, 0xa0100043, 0xa0100043, true},
			{"beside the kseg1 copy", zone, 0xa010003c, 0xa010003f, false},
			{"the historical walk does not fold", zoneSpan{0x100040, 0x100044, false}, 0xa0100040, 0xa0100040, false},
			{"kseg2 is not folded", zone, 0xc0100040, 0xc0100040, false},
			{"0x40000000 is not folded", zone, 0x40100040, 0x40100040, false},
			{"the scratchpad is not folded", zone, 0x70100040, 0x70100040, false},
			{"an empty interval", zone, 0x100044, 0x100040, false},
			{"an interval past 2^32 that wraps onto the zone", zone, 0xfff00000, 1<<32 + 0x100040, true},
			{"an interval past 2^32 that wraps short of the zone", zone, 0xffffffff, 1<<32 + 2, false},
			{"a negative interval short of the zone", zone, -0x100, 0x3f, false},
			{"32 MiB inside one window", zone, 0x80200000, 0x821fffff, true},
			{"just under 32 MiB that misses every copy", zone, 0x80100044, 0x8210003f, false},
			{"2^32 wide", zone, 0x200000, 1<<32 + 0x1fffff, true},
			{"across a window boundary onto the uncached copy", zoneSpan{0x80, 0x84, true}, 0x1fffff00, 0x20000100, true},
			{"across a window boundary, short of the copies", zone, 0x1fffff00, 0x20000100, false},
			{"a zone crossing 32 MiB, its low bytes through kseg1", zoneSpan{0x1fffffe, 0x2000002, true}, 0xa0000001, 0xa0000001, true},
			{"a zone crossing 32 MiB, past its end through kseg1", zoneSpan{0x1fffffe, 0x2000002, true}, 0xa0000002, 0xa0000002, false},
		} {
			if got := row.span.meets(row.lo, row.hi); got != row.meets {
				t.Errorf("%s: meets(0x%x, 0x%x) = %v", row.name, row.lo, row.hi, got)
			}
		}
	})

	t.Run("references through RAM windows", func(t *testing.T) {
		// Each row's words start at word 0 of a 64-word image with jr $ra at
		// word 14 (so the word before 0x100040 is a delay slot). The zone is
		// 0x100040..0x100048 unless the row's want says otherwise. A data word
		// or class-4 slot that meets the zone only through an alias is an
		// UNKNOWN finding for review; a numeric one and an alias chain FAIL.
		classFour := []uint32{0x3c080010, 0x25080040, 0x8d090000, 0xad20003c, 0x03e00008}
		alias := []string{"u32 (alias)"}
		for _, row := range []struct {
			name    string
			words   []uint32
			slot    uint32 // a word at 0x100040 (the class-4 slot)
			allowed map[zoneAllowanceKey]zoneAllowance
			want    expect
			status  string
		}{
			{name: "a numeric word", words: []uint32{0x00100040}, want: expect{u32: 1, class4: -1, remaining: []string{}}, status: "FAIL"},
			// Pure data: the word is also a class-4 slot value, but no code goes
			// through it, so it is listed once.
			{name: "a kseg0 word", words: []uint32{0x80100040}, want: expect{class4: -1, clean: true, remaining: alias}, status: "UNKNOWN"},
			// The slot 0x100050 holds 0x80100040 and code stores through it: the
			// class-4 finding stays next to the u32 one, so allowlisting the word
			// as data does not hide the store.
			{name: "a store through an alias-valued slot is listed twice", words: []uint32{0x3c080010, 0x25080050, 0x8d090000, 0xad200000, 0x03e00008, 16: 0, 20: 0x80100040}, want: expect{clean: true, remaining: []string{"u32 (alias)", "class-4 (alias)"}}, status: "UNKNOWN"},
			{name: "a kseg1 word", words: []uint32{0xa0100040}, want: expect{class4: -1, clean: true, remaining: alias}, status: "UNKNOWN"},
			{name: "an uncached word", words: []uint32{0x20100040}, want: expect{class4: -1, clean: true, remaining: alias}, status: "UNKNOWN"},
			{name: "an uncached accelerated word", words: []uint32{0x30100040}, want: expect{class4: -1, clean: true, remaining: alias}, status: "UNKNOWN"},
			{name: "a word 32 MiB up in kuseg (the superset fold)", words: []uint32{0x02100040}, want: expect{class4: -1, clean: true, remaining: alias}, status: "UNKNOWN"},
			{name: "an allowlisted kseg0 word", words: []uint32{0x80100040}, allowed: map[zoneAllowanceKey]zoneAllowance{{0x100000, "u32 (alias)", 0x80100040}: {word: 0x80100040, verdict: zoneVerdict{zoneCleared, "superset only"}, reason: "a colour word"}}, want: expect{class4: -1, clean: true, remaining: alias}, status: "PASS"},
			{name: "a kseg2 word", words: []uint32{0xc0100040}, want: expect{class4: -1, clean: true, remaining: []string{}}, status: "PASS"},
			{name: "a lui chain to the kseg1 copy", words: []uint32{0x3c08a010, 0x25080040}, want: expect{chainSites: []string{"0x100004"}, class4: -1}, status: "FAIL"},
			{name: "a j to the zone's 32 MiB repeat", words: []uint32{0x08840010}, want: expect{branchSites: []string{"0x100000"}, class4: -1}, status: "FAIL"},
			{name: "a class-4 field through a kseg0 struct pointer", words: classFour, slot: 0x80100060, want: expect{start: 0x10009c, end: 0x1000a0, clean: true, reachable: true, remaining: []string{"class-4 (alias)"}}, status: "UNKNOWN"},
			{name: "an allowlisted class-4 slot", words: classFour, slot: 0x80100060, allowed: map[zoneAllowanceKey]zoneAllowance{{0x100040, "class-4 (alias)", 0x80100060}: {word: 0x80100060, verdict: zoneVerdict{zoneCleared, "load only"}, reason: "a checked struct pointer"}}, want: expect{start: 0x10009c, end: 0x1000a0, clean: true, reachable: true, remaining: []string{"class-4 (alias)"}}, status: "PASS"},
		} {
			words := make([]uint32, 64)
			copy(words, row.words)
			if row.slot == 0 {
				words[14] = 0x03e00008
			}
			words[16] = row.slot
			want := row.want
			if want.start == 0 {
				want.start, want.end = 0x100040, 0x100048
			}
			t.Run(row.name, func(t *testing.T) {
				image := handMade(words)
				zone := check(t, image, want)
				if row.allowed != nil {
					// No call target splits the image, so the site's function
					// is all of it, hashed here without the battery's bounds.
					// A record with a wrong hash is stale: its finding stays
					// remaining and the zone fails. A not-cleared record
					// keeps its finding remaining, marked reviewed and counted.
					sum := sha256.Sum256(image.code)
					stale, open := map[zoneAllowanceKey]zoneAllowance{}, map[zoneAllowanceKey]zoneAllowance{}
					var verdict zoneVerdict
					for key, allowance := range row.allowed {
						allowance.function = zoneCodeHash{0x100000, "0123456789abcdef"}
						stale[key] = allowance
						allowance.function.hash = hex.EncodeToString(sum[:8])
						row.allowed[key], verdict = allowance, allowance.verdict
						allowance.verdict = zoneVerdict{zoneNotCleared, zoneOpenPath}
						open[key] = allowance
					}
					if zone, err := image.scanZone("zone", want.start, want.end, stale); err != nil || len(zone.Allowlisted) != 0 || len(zone.Remaining) != 1 || zone.Status != "FAIL" {
						t.Fatalf("stale: %v %+v", err, zone)
					}
					if zone, err := image.scanZone("zone", want.start, want.end, open); err != nil || len(zone.Allowlisted) != 0 || len(zone.Remaining) != 1 || zone.Review.NotCleared != 1 || !strings.HasPrefix(zone.Remaining[0].Review, "not cleared (open path): ") || zone.Status != "UNKNOWN" {
						t.Fatalf("not cleared: %v %+v", err, zone)
					}
					var err error
					if zone, err = image.scanZone("zone", want.start, want.end, row.allowed); err != nil || len(zone.Allowlisted) != 1 || len(zone.Remaining) != 0 || zone.Review.NotCleared != 0 || !strings.HasPrefix(zone.Allowlisted[0].Reason, verdict.String()+": ") {
						t.Fatalf("allowlisted: %v %+v", err, zone)
					}
				}
				if zone.Status != row.status {
					t.Fatalf("status %s, want %s: %v", zone.Status, row.status, zone.Reasons)
				}
			})
		}
	})

	t.Run("strict pass", func(t *testing.T) {
		// Each row puts one access shape at word 0, and a callee at word 100
		// (0x100190, beyond the 80-word walk), in a 128-word image with $gp
		// at 0x108000 unless gp is set, and scans the zone 0x100040..0x100043.
		// strict lists the kinds of the FAIL findings in order; remaining the
		// UNKNOWN findings as "kind: reason".
		for _, row := range []struct {
			name       string
			words      []uint32
			callee     []uint32
			gp         uint32
			strict     []string
			cleared    int
			summarized int
			remaining  []string
			gpHits     int
		}{
			{name: "lui then a store, no addiu (Z1)", words: []uint32{0x3c010010, 0xac220040}, strict: []string{"exact"}},
			{name: "sd counted with its width (Z3)", words: []uint32{0x3c010010, 0xfc22003c}, strict: []string{"exact"}},
			{name: "addiu into another register (Z4)", words: []uint32{0x3c080010, 0x25090040, 0x8d220000}, strict: []string{"exact"}},
			{name: "or copies the base (Z4)", words: []uint32{0x3c080010, 0x01004825, 0x8d220040}, strict: []string{"exact"}},
			{name: "a load from $ra does not end the walk (Z4)", words: []uint32{0x3c080010, 0x25080000, 0x8fe90008, 0xad020040}, strict: []string{"exact"}},
			{name: "andi does not add, as the historical walk did (Z4)", words: []uint32{0x3c080010, 0x25080000, 0x31080040, 0x8d020000}},
			{name: "a $gp-relative load (Z2)", words: []uint32{0x8f82ff40}, gp: 0x100100, strict: []string{"exact"}, gpHits: 1},
			{name: "a base passed to a call that runs off the image (Z4)", words: []uint32{0x3c040010, 0x0c04005a, 0x24840080}, remaining: []string{"escape ($a0): out_of_scope_direct_target"}},
			{name: "a base read by an MMI word (Z4)", words: []uint32{0x3c080010, 0x25080080, 0x71001008}, remaining: []string{"escape (MMI operand $a4)"}},
			{name: "andi bounds the index before each sll, so the scale stays 8", words: []uint32{0x3c0e0010, 0x25cef000, 0x304200ff, 0x000210c0, 0x004e1021, 0xdc430000, 0x304200ff, 0x000210c0, 0x004e1021, 0xdc430000}},
			{name: "an index table above the zone is cleared", words: []uint32{0x3c020010, 0x00451021, 0x8c430080}, cleared: 1},
			{name: "an index table below the zone is UNKNOWN", words: []uint32{0x3c020010, 0x00451021, 0x8c430020}, remaining: []string{"index"}},
			// Call summaries. The base 0x100000 reaches the callee in $a0 as
			// 0x100080 unless the row says otherwise.
			{name: "a callee that reads 0($a0) clears the escape", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 1},
			{name: "a callee access that meets the zone fails", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x8c82ffc0, 0x03e00008, 0}, strict: []string{"summary"}},
			{name: "$a0=p and $a1=p+4 keep their own values (M3)", words: []uint32{0x3c040010, 0x2484003c, 0x24850004, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x8ca30000, 0x03e00008, 0}, strict: []string{"summary"}, summarized: 1},
			{name: "a branch around an add leaves the value inexact (H1)", words: []uint32{0x3c040010, 0x11000002, 0, 0x24840080, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a value range"}},
			{name: "a loop that leaves the argument alone keeps it exact over the flow graph (H1-CFG)", words: []uint32{0x3c040010, 0x2508ffff, 0x1500fffe, 0, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 1},
			{name: "two paths that build the same argument are exact over the flow graph (H1-CFG)", words: []uint32{0x11000003, 0x3c040010, 0x10000002, 0x24840020, 0x24840020, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 1},
			{name: "two paths that build different arguments stay inexact (H1-CFG)", words: []uint32{0x11000003, 0x3c040010, 0x10000002, 0x24840040, 0x24840020, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a value range"}},
			{name: "a $gp argument past a branch target is exact over the flow graph (H1-CFG)", words: []uint32{0x27848080, 0x11000001, 0, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 1},
			// Calls consume their arguments, so the census keeps $a0 for the
			// second call, which gets the value the first call's summary
			// returns in it (review F-H1).
			{name: "a second call gets the argument the first call's summary returns", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 2},
			{name: "a second callee that writes the zone fails (F-H1)", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c04006e, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0xac80ffc0, 0x03e00008, 0},
				strict: []string{"summary"}, summarized: 1},
			{name: "a tail jump to a second callee that writes the zone fails (F-H1)", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0804006e, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0xac80ffc0, 0x03e00008, 0},
				strict: []string{"summary"}, summarized: 1},
			{name: "a second callee that writes the zone through $a4 fails (F-H1)", words: []uint32{0x3c080010, 0x0c040064, 0x25080080, 0x0c04006e, 0}, callee: []uint32{0x8d020000, 0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0xad00ffc0, 0x03e00008, 0},
				strict: []string{"summary"}, summarized: 1},
			{name: "a read of $a0 after a call keeps it for the next call", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x8c890000, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 2},
			{name: "a callee that writes $a0 ends its tracking", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c040064, 0}, callee: []uint32{0x8c820000, 0x03e00008, 0x0000202d}, summarized: 1},
			{name: "a callee with an incomplete summary leaves $a0 shaken for the next call", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c04006e, 0}, callee: []uint32{0x0000000c, 0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0x8c820000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): unsupported_instruction", "escape ($a0): a call between the base and the transfer"}},
			{name: "a shaken $a0 is cleared by a callee that never uses it", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c04006e, 0}, callee: []uint32{0x0000000c, 0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0x03e00008, 0},
				summarized: 1, remaining: []string{"escape ($a0): unsupported_instruction"}},
			{name: "an inexact value is cleared by a callee that never uses it", words: []uint32{0x3c040010, 0x11000002, 0, 0x24840080, 0x0c040064, 0}, callee: []uint32{0x8c020000, 0x03e00008, 0}, summarized: 1},
			// $v0 is not dropped after a call without the census (F-H2).
			{name: "a base kept in $v0 across a call is still followed (F-H2)", words: []uint32{0x3c020010, 0x0c040064, 0, 0xac400040, 0x03e00008, 0}, callee: []uint32{0x03e00008, 0},
				strict: []string{"exact"}, summarized: 1, remaining: []string{"escape ($v0): returned to the caller"}},
			{name: "a base kept in $v1 across a call is still followed (F-H2)", words: []uint32{0x3c030010, 0x0c040064, 0, 0xac600040, 0x03e00008, 0}, callee: []uint32{0x03e00008, 0},
				strict: []string{"exact"}, summarized: 1, remaining: []string{"escape ($v1): returned to the caller"}},
			// Every tracked register but $gp, $sp and $ra reaches the callee (F-H3).
			{name: "a callee that writes the zone through $s0 fails (F-H3)", words: []uint32{0x3c100010, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xae000040, 0x03e00008, 0}, strict: []string{"summary"},
				remaining: []string{"escape ($s0): returned to the caller"}},
			{name: "a callee that writes the zone through $t4 fails (F-H3)", words: []uint32{0x3c0c0010, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xad800040, 0x03e00008, 0}, strict: []string{"summary"}},
			{name: "a callee that writes the zone through $v0 fails (F-H3)", words: []uint32{0x3c020010, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac400040, 0x03e00008, 0},
				strict: []string{"summary"}, remaining: []string{"escape ($v0): returned to the caller"}},
			{name: "a callee that writes the zone through $t9 fails (F-H3)", words: []uint32{0x3c190010, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xaf200040, 0x03e00008, 0}, strict: []string{"summary"}},
			// A word that reads a tracked register into something the walk
			// does not follow is UNKNOWN, never dropped (F-M3).
			{name: "a dsll32 and dsrl32 round trip is an unmodelled operand (F-M3)", words: []uint32{0x3c040010, 0x0004203c, 0x0004203e, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				remaining: []string{"escape (unmodelled operand $a0)"}},
			{name: "an MTC1 and MFC1 round trip is an unmodelled operand (F-M3)", words: []uint32{0x3c080010, 0x44880000, 0x44040000, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				summarized: 1, remaining: []string{"escape (unmodelled operand $a4)"}},
			{name: "an sll by 0 copies the base", words: []uint32{0x3c080010, 0x00084800, 0xad200040}, strict: []string{"exact"}},
			{name: "a subu of the base is an unmodelled operand", words: []uint32{0x3c080010, 0x01094823, 0xad200040}, remaining: []string{"escape (unmodelled operand $a4)"}},
			{name: "a slt of the base is no escape", words: []uint32{0x3c080010, 0x0109482a, 0xad200040}},
			// A stored base leaves the registers the walk follows; a reload
			// is not followed, so the store itself is UNKNOWN.
			{name: "a spill reloaded into the argument of a zone-writing callee is a stored escape", words: []uint32{0x3c100010, 0xafb00000, 0x8fa40000, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				summarized: 1, remaining: []string{"escape (stored $s0)", "escape ($s0): returned to the caller"}},
			{name: "a base stored through another pointer is a stored escape", words: []uint32{0x3c100010, 0x3c080020, 0xad100000}, remaining: []string{"escape (stored $s0)"}},
			{name: "an SC of the base is a stored escape", words: []uint32{0x3c100010, 0x3c080020, 0xe1100000}, remaining: []string{"escape (stored $s0)"}},
			// A merge load keeps part of a tracked register (L1).
			{name: "an LWR into the base is an unmodelled operand (L1)", words: []uint32{0x3c040010, 0x99040003, 0xac800000, 0x03e00008, 0}, remaining: []string{"escape (unmodelled operand $a0)"}},
			// The walk is linear: a forward branch skips the words that end
			// or change a value, which reaches its target unchanged (J1).
			{name: "a lui a forward branch skips ends the argument (J1)", words: []uint32{0x3c040010, 0x11000002, 0, 0x3c040020, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a forward branch skips the word that ends it"}},
			{name: "a move a forward branch skips ends the argument (J1)", words: []uint32{0x3c040010, 0x11000002, 0, 0x01002021, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a forward branch skips the word that ends it"}},
			{name: "a load a forward branch skips ends the argument (J1)", words: []uint32{0x3c040010, 0x11000002, 0, 0x8d040000, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a forward branch skips the word that ends it"}},
			{name: "a lui a forward branch skips ends $s0 (J1)", words: []uint32{0x3c100010, 0x11000002, 0, 0x3c100020, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xae000040, 0x03e00008, 0},
				remaining: []string{"escape ($s0): a forward branch skips the word that ends it"}},
			{name: "a likely branch skips its delay slot when not taken (J1)", words: []uint32{0x3c040010, 0x51000002, 0x3c040020, 0, 0x0c040064, 0, 0x03e00008, 0}, callee: []uint32{0xac800040, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a forward branch skips the word that ends it"}},
			{name: "an addiu a forward branch skips widens the base to both values (J1)", words: []uint32{0x3c040010, 0x11000002, 0, 0x24841000, 0xac800040}, strict: []string{"exact"}},
			// One finding per register and per base, so one allow line covers one.
			{name: "an xor of two tracked registers is two findings", words: []uint32{0x3c080010, 0x01004821, 0x01095026},
				remaining: []string{"escape (unmodelled operand $a4)", "escape (unmodelled operand $a5)"}},
			{name: "one register holding two bases is two findings", words: []uint32{0x3c0a0010, 0x3c090011, 0x01494021, 0x01005826},
				remaining: []string{"escape (unmodelled operand $a4)", "escape (unmodelled operand $a4)"}},
			// A word only a computed pointer reaches, falling into the call
			// with another value, makes the argument inexact (E-M2); the lui the
			// jump skips also ends the value the jump carries to the call.
			{name: "a word no entry reaches that falls into the call keeps the argument inexact (E-M2)", words: []uint32{0x3c040010, 0x10000003, 0x24840020, 0x3c040010, 0x24840040, 0x0c040064, 0}, callee: []uint32{0xac800000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a forward branch skips the word that ends it", "escape ($a0): control flow between the base and the transfer"}},
			{name: "a loop head that advances the argument (H1)", words: []uint32{0x3c040010, 0x24840004, 0x1500fffe, 0, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a loop changes it", "escape ($a0): control flow between the base and the transfer"}},
			// A loop runs its words again with what they left: a value it changes
			// escapes at the backward branch, as later passes reach further.
			{name: "a loop that advances a pointer it loads through escapes", words: []uint32{0x3c040010, 0x8c820000, 0x24840004, 0x1440fffd, 0, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a loop changes it"}},
			{name: "a loop that advances a pointer it stores through escapes", words: []uint32{0x3c040010, 0xac800000, 0x24840004, 0x1500fffd, 0, 0x03e00008, 0},
				remaining: []string{"escape ($a0): a loop changes it"}},
			{name: "a loop that leaves the base alone passes", words: []uint32{0x3c040010, 0x8c820000, 0x2508ffff, 0x1500fffd, 0, 0x03e00008, 0}},
			{name: "a loop whose only write to the base is the identity passes", words: []uint32{0x3c040010, 0x8c820000, 0x00802021, 0x1500fffd, 0, 0x03e00008, 0}},
			// The walk reads 80 words from the base; what it still tracks then
			// goes on to words it never reads.
			{name: "a base used past the walk window escapes where the window ends", words: append(append([]uint32{0x3c040010}, make([]uint32, 80)...), 0xac800040, 0x03e00008, 0),
				remaining: []string{"escape ($a0): the walk window ends"}},
			{name: "a base that dies before the walk window ends passes", words: append(append([]uint32{0x3c040010, 0x24040001}, make([]uint32, 80)...), 0xac800040, 0x03e00008, 0)},
			// A return on one arm of a forward branch ends that path only: the
			// walk goes on to the branch target with the base.
			{name: "a return a forward branch skips does not end the walk", words: []uint32{0x3c040010, 0x11000003, 0, 0x03e00008, 0, 0xac800040, 0x03e00008, 0}, strict: []string{"exact"}},
			{name: "an eret ends the walk and the base escapes", words: []uint32{0x3c040010, 0x42000018, 0x03e00008, 0}, remaining: []string{"escape ($a0): the walk cannot follow 0x42000018"}},
			// A loop may stride from any base into the zone, so what it changes
			// escapes even from a base too far for a 16-bit displacement (F1, F3).
			{name: "a loop advancing a far base escapes (F1)", words: []uint32{0x3c04000f, 0xac800000, 0x24840004, 0x1485fffd, 0, 0x03e00008, 0}, remaining: []string{"escape ($a0): a loop changes it"}},
			{name: "a loop advancing a far base by 0x7000 escapes (F3)", words: []uint32{0x3c04000f, 0xac800000, 0x24847000, 0x1485fffd, 0, 0x03e00008, 0}, remaining: []string{"escape ($a0): a loop changes it"}},
			{name: "a base left in $s0 at a return reaches the caller (L-1)", words: []uint32{0x3c100010, 0x03e00008, 0}, remaining: []string{"escape ($s0): returned to the caller"}},
			{name: "an LL through the base is a load", words: []uint32{0x3c040010, 0xc0820040}, strict: []string{"exact"}},
			{name: "an LLD through the base is a load", words: []uint32{0x3c040010, 0xd0820040}, strict: []string{"exact"}},
			// Every RAM window reaches the zone's physical bytes (meets).
			{name: "a store through the uncached window meets the zone", words: []uint32{0x3c012010, 0xac200040}, strict: []string{"exact"}},
			{name: "a store through the uncached accelerated window meets the zone", words: []uint32{0x3c013010, 0xac200040}, strict: []string{"exact"}},
			{name: "a store through kseg0 meets the zone", words: []uint32{0x3c018010, 0xac200040}, strict: []string{"exact"}},
			{name: "a store through kseg1 meets the zone", words: []uint32{0x3c01a010, 0xac200040}, strict: []string{"exact"}},
			{name: "a store 32 MiB up in kuseg meets the zone (the superset fold)", words: []uint32{0x3c010210, 0xac200040}, strict: []string{"exact"}},
			{name: "a store beside the zone through kseg1 passes", words: []uint32{0x3c01a010, 0xac20003c}},
			{name: "a store through the scratchpad passes", words: []uint32{0x3c017010, 0xac200040}},
			// lw at 0xffffffff wraps to physical 0 to 2, not to the zone.
			{name: "a load that wraps past 2^32 is no threat", words: []uint32{0x3c01ffff, 0x3421ffff, 0x8c220000}},
			{name: "a store through kseg2 passes (TLB-mapped, not folded)", words: []uint32{0x3c01c010, 0xac200040}},
			{name: "a $gp-relative load through kseg0 (Z2)", words: []uint32{0x8f82ff40}, gp: 0x80100100, strict: []string{"exact"}, gpHits: 1},
			// An index table clears only above the zone's copy in its own window.
			{name: "an index table below the zone's kseg0 copy is UNKNOWN", words: []uint32{0x3c028010, 0x00451021, 0x8c430020}, remaining: []string{"index"}},
			{name: "an index table below the zone's kseg1 copy is UNKNOWN", words: []uint32{0x3c02a010, 0x00451021, 0x8c430020}, remaining: []string{"index"}},
			{name: "an index table below the zone's uncached copy is UNKNOWN", words: []uint32{0x3c022010, 0x00451021, 0x8c430020}, remaining: []string{"index"}},
			{name: "an index table at a negative offset below the kseg0 copy is UNKNOWN", words: []uint32{0x3c028010, 0x00451021, 0x8c43ffe0}, remaining: []string{"index"}},
			{name: "an index table below the zone's 32 MiB repeat is UNKNOWN (the superset fold)", words: []uint32{0x3c020210, 0x00451021, 0x8c430020}, remaining: []string{"index"}},
			{name: "an index table above the zone's kseg0 copy is cleared", words: []uint32{0x3c028010, 0x00451021, 0x8c430080}, cleared: 1},
			{name: "an index table outside RAM never meets a RAM zone", words: []uint32{0x3c027010, 0x00451021, 0x8c430020}},
			{name: "a walk that runs off the image escapes there", words: append(make([]uint32, 100), 0x3c040010), remaining: []string{"escape ($a0): the walk window ends"}},
			{name: "a call between the base and the call keeps the value its summary returns (H1)", words: []uint32{0x3c040010, 0x0c040064, 0, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 2},
			{name: "an ordinary branch that leaves the walked words keeps the value exact", words: []uint32{0x3c040010, 0x11000058, 0, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 2},
			{name: "an addiu of the pointer in the callee (M4)", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x24840004, 0x8c820000, 0x03e00008, 0},
				remaining: []string{"escape ($a0): pointer_arithmetic"}},
			{name: "a pointer-advancing loop in the callee (M4)", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x8c820000, 0x24840004, 0x1440fffd, 0, 0x03e00008, 0},
				remaining: []string{"escape ($a0): pointer_arithmetic"}},
			{name: "an unaligned LQ reads its aligned quadword (H3)", words: []uint32{0x3c040010, 0x0c040064, 0x24840044}, callee: []uint32{0x78820004, 0x03e00008, 0}, strict: []string{"summary"}},
			{name: "an LWL touches only its aligned word (H3)", words: []uint32{0x3c040010, 0x0c040064, 0x2484003d}, callee: []uint32{0x88820000, 0x03e00008, 0}, summarized: 1},
			{name: "a pointer returned in $v0 is followed in the caller", words: []uint32{0x3c040010, 0x0c040064, 0x24840040, 0x8c490000}, callee: []uint32{0x03e00008, 0x00801021}, strict: []string{"exact"}, summarized: 1},
			{name: "a pointer spilled with SQ and reloaded with LQ", words: []uint32{0x3c040010, 0x0c040064, 0x24840080},
				callee:     []uint32{0x27bdffe0, 0x7fa40000, 0x0000202d, 0x7ba40000, 0x8c820000, 0x03e00008, 0x27bd0020},
				summarized: 1},
			{name: "a load through a pointer that is no frame address cannot read the spill", words: []uint32{0x3c040010, 0x0c040064, 0x24840080},
				callee:     []uint32{0x27bdffe0, 0x7fa40000, 0x8c690000, 0x7ba40000, 0x8c820000, 0x03e00008, 0x27bd0020},
				summarized: 1},
			{name: "a load through untracked arithmetic on $sp may read the spill", words: []uint32{0x3c040010, 0x0c040064, 0x24840080},
				callee:    []uint32{0x27bdffe0, 0x7fa40000, 0x03a34021, 0x8d090000, 0x7ba40000, 0x8c820000, 0x03e00008, 0x27bd0020},
				remaining: []string{"escape ($a0): stack_alias_unknown"}},
			{name: "a callee that saves $ra and calls on keeps the summary", words: []uint32{0x3c040010, 0x0c040064, 0x24840080},
				callee:     []uint32{0x27bdfff0, 0xffbf0000, 0x0c04006c, 0, 0xdfbf0000, 0x03e00008, 0x27bd0010, 0, 0x8c820000, 0x03e00008, 0},
				summarized: 1},
			{name: "a callee that returns through a rewritten $ra", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x0c04006c, 0, 0x03e00008, 0, 0, 0, 0, 0, 0x03e00008, 0},
				remaining: []string{"escape ($a0): ra_written"}},
			{name: "a tail jump to a known entry is a call (M1)", words: []uint32{0x3c040010, 0x08040064, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0, 0x0c040064}, summarized: 1},
			{name: "a linking branch is a call (M1)", words: []uint32{0x3c040010, 0x04110062, 0x24840080}, callee: []uint32{0x8c820000, 0x03e00008, 0}, summarized: 1},
			{name: "$a4 to $a7 are arguments too (M1)", words: []uint32{0x3c080010, 0x0c040064, 0x25080080}, callee: []uint32{0x8d020000, 0x03e00008, 0}, summarized: 1},
			{name: "a syscall with a tracked argument", words: []uint32{0x3c040010, 0x0000000c}, remaining: []string{"escape ($a0): syscall"}},
			{name: "an indirect jump with a tracked argument", words: []uint32{0x3c040010, 0x03200008, 0}, remaining: []string{"escape ($a0): indirect transfer"}},
			{name: "a base returned to the caller", words: []uint32{0x3c020010, 0x03e00008, 0x24420040}, remaining: []string{"escape ($v0): returned to the caller"}},
			{name: "a callee syscall leaves the summary incomplete", words: []uint32{0x3c040010, 0x0c040064, 0x24840080}, callee: []uint32{0x0000000c, 0x03e00008, 0},
				remaining: []string{"escape ($a0): unsupported_instruction"}},
		} {
			words := make([]uint32, 128)
			copy(words, row.words)
			if len(row.words) <= 66 {
				// The caller returns nothing before the walk window ends, so a
				// row tests only its own words (the window rows are longer).
				copy(words[66:], zoneTestReturn)
			}
			copy(words[100:], row.callee)
			if row.gp == 0 {
				row.gp = 0x108000
			}
			image, err := newZoneImage(zoneTestELF(words, row.gp))
			if err != nil {
				t.Fatal(err)
			}
			zone, err := image.scanZone("zone", 0x100040, 0x100044, nil)
			var strict, remaining []string
			for _, threat := range zone.StrictStrideThreats {
				strict = append(strict, threat.Kind)
			}
			for _, finding := range zone.Remaining {
				remaining = append(remaining, strings.TrimSuffix(finding.Kind+": "+finding.Reason, ": "))
			}
			status := "PASS"
			switch {
			case !zone.Clean || len(strict) != 0 || row.gpHits != 0:
				status = "FAIL"
			case len(remaining) != 0:
				status = "UNKNOWN"
			}
			if err != nil || !slices.Equal(strict, row.strict) || len(zone.Cleared) != row.cleared || len(zone.Summarized) != row.summarized || !slices.Equal(remaining, row.remaining) || len(zone.GPAccesses) != row.gpHits || zone.Status != status {
				out, _ := json.Marshal(zone)
				t.Fatalf("%s: %v %s", row.name, err, out)
			}
		}
		// The census of the function at word 0, with a callee at word 100 that
		// only returns: the registers a call's return reads before writing,
		// and whether every query was complete.
		for _, row := range []struct {
			name     string
			words    []uint32
			reads    []uint32
			complete bool
			stray    bool // a call word at word 60 into word 6 ends the span there
		}{
			{name: "a call reads its arguments (F-H1)", words: []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x0c040064, 0, 0x03e00008, 0}, reads: []uint32{4, 5, 6, 7, 8, 9, 10, 11}, complete: true},
			{name: "a delay slot write before the next call is no read", words: []uint32{0x0c040064, 0, 0x0c040064, 0x0000202d, 0x03e00008, 0}, reads: []uint32{5, 6, 7, 8, 9, 10, 11}, complete: true},
			{name: "a tail jump out of the span reads the arguments and leaves it (F-H1)", words: []uint32{0x0c040064, 0, 0x0804006e, 0}, reads: []uint32{4, 5, 6, 7, 8, 9, 10, 11}},
			{name: "a jalr reads the arguments and its target (F-H1)", words: []uint32{0x0c040064, 0, 0x0320f809, 0, 0x03e00008, 0}, reads: []uint32{4, 5, 6, 7, 8, 9, 10, 11, 25}, complete: true},
			{name: "a complementary LWL/LWR pair writes its register", words: []uint32{0x0c040064, 0, 0x8a040003, 0x9a040000, 0x03e00008, 0}, complete: true},
			{name: "a complementary LWR/LWL pair writes its register", words: []uint32{0x0c040064, 0, 0x9a040000, 0x8a040003, 0x03e00008, 0}, complete: true},
			{name: "a complementary LDL/LDR pair writes its register", words: []uint32{0x0c040064, 0, 0x6a040007, 0x6e040000, 0x03e00008, 0}, complete: true},
			{name: "a swapped LWL/LWR pair reads its register (F-M2, E-H2)", words: []uint32{0x0c040064, 0, 0x8a040000, 0x9a040003, 0x03e00008, 0}, reads: []uint32{4}, complete: true},
			{name: "a swapped LWL/LWR pair on $a1 reads it (E-H2)", words: []uint32{0x0c040064, 0, 0x8a050000, 0x9a050003, 0x03e00008, 0}, reads: []uint32{5}, complete: true},
			{name: "a pair offset by more than the width reads its register", words: []uint32{0x0c040064, 0, 0x8a040003, 0x9a040004, 0x03e00008, 0}, reads: []uint32{4}, complete: true},
			{name: "a syscall after a call leaves it incomplete", words: []uint32{0x0c040064, 0, 0x0000000c, 0x03e00008, 0}},
			{name: "a jr other than $ra leaves it incomplete", words: []uint32{0x0c040064, 0, 0x03200008, 0}, reads: []uint32{25}},
			{name: "a fall-through off the span leaves it incomplete", words: []uint32{0x0c040064, 0, 0x0c040064, 0x0000202d}, reads: []uint32{5, 6, 7, 8, 9, 10, 11}, stray: true},
		} {
			words := make([]uint32, 128)
			copy(words, row.words)
			copy(words[100:], []uint32{0x03e00008, 0})
			if row.stray {
				words[60] = 0x0c040006
			}
			image, err := newZoneImage(zoneTestELF(words, 0x108000))
			if err != nil {
				t.Fatal(err)
			}
			census := image.reaches.census(0)
			var reads []uint32
			for _, violation := range census.violations {
				var register uint32
				fmt.Sscanf(violation[strings.Index(violation, "reads $"):], "reads $%d", &register)
				reads = append(reads, register)
			}
			slices.Sort(reads)
			if reads = slices.Compact(reads); !slices.Equal(reads, row.reads) || census.complete != row.complete {
				t.Fatalf("census, %s: %v complete %v", row.name, census.violations, census.complete)
			}
		}
		// A stray word that decodes as a call into the function ends its span
		// at that word; the call before it then has no return in the span, so
		// the census keeps $a0 and the store after the call is still found
		// (F-M1).
		for _, stray := range []int{0, 60, 120} {
			words := make([]uint32, 128)
			copy(words, []uint32{0x3c040010, 0x0c040064, 0x24840080, 0xac80ffc0, 0})
			copy(words[100:], []uint32{0x03e00008, 0})
			if stray != 0 {
				words[stray] = 0x0c040003
			}
			image, err := newZoneImage(zoneTestELF(words, 0x108000))
			if err != nil {
				t.Fatal(err)
			}
			zone, err := image.scanZone("zone", 0x100040, 0x100044, nil)
			if err != nil || len(zone.StrictStrideThreats) != 1 || zone.StrictStrideThreats[0].VMA != "0x10000c" || zone.Status != "FAIL" {
				t.Fatalf("stray call word at %d: %v %+v", stray, err, zone)
			}
		}
		// The same stray word with a read of $a0 and a second call into a
		// callee that writes the zone is not a PASS (F-M1 with F-H1).
		words := make([]uint32, 128)
		copy(words, []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x8c890000, 0x0c04006e, 0})
		copy(words[100:], []uint32{0x03e00008, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xac80ffc0, 0x03e00008, 0})
		words[60] = 0x0c040003
		image, err := newZoneImage(zoneTestELF(words, 0x108000))
		if err != nil {
			t.Fatal(err)
		}
		if zone, err := image.scanZone("zone", 0x100040, 0x100044, nil); err != nil || zone.Status == "PASS" {
			t.Fatalf("stray call word with a second call: %v %+v", err, zone)
		}
		// Every load or store opcode the address forms do not model leaves a
		// callee summary incomplete rather than reading as no access (H3).
		for op := uint32(0x20); op <= 0x3f; op++ {
			if _, modelled := instructionAddressForms[op]; modelled {
				continue
			}
			words := make([]uint32, 128)
			copy(words, []uint32{0x3c040010, 0x0c040064, 0x24840080, 0x03e00008, 0})
			copy(words[100:], []uint32{op<<26 | 4<<21 | 2<<16, 0x03e00008, 0})
			image, err := newZoneImage(zoneTestELF(words, 0x108000))
			if err != nil {
				t.Fatal(err)
			}
			if zone, err := image.scanZone("zone", 0x100040, 0x100044, nil); err != nil || len(zone.Summarized) != 0 || len(zone.Remaining) != 1 || zone.Remaining[0].Reason == "" {
				t.Fatalf("opcode 0x%02x in a callee: %v %+v", op, err, zone.Remaining)
			}
		}
		// A LOAD segment that reaches the flow rows' sentinel VMAs is refused.
		high := zoneTestELF(make([]uint32, 128), 0x108000)
		for _, at := range []int{24, 52 + 8, 52 + 12} { // entry, p_vaddr, p_paddr
			binary.LittleEndian.PutUint32(high[at:], 0xfffffe00)
		}
		if _, err := newZoneImage(high); err == nil || !strings.Contains(err.Error(), "flow sentinels") {
			t.Fatalf("a segment up to 0x100000000 is not refused at the sentinels: %v", err)
		}
		// Summaries do not depend on the order they are asked for (M2): F at
		// word 100 calls G at word 110 with the pointer, G calls F back (a
		// cycle, never memoized), and H at word 120 reads 4($a0).
		words = make([]uint32, 128)
		copy(words[100:], []uint32{0x0c04006e, 0, 0x8c820000, 0x03e00008, 0})
		copy(words[110:], []uint32{0x0c040064, 0, 0x03e00008, 0})
		copy(words[120:], []uint32{0x8c820004, 0x03e00008, 0})
		requests := [][2]uint32{{0x100190, 4}, {0x1001b8, 4}, {0x1001e0, 4}, {0x100190, 5}, {0x1001e0, 5}}
		var orders [2]map[[2]uint32]pointerReach
		for i := range orders {
			image, err := newZoneImage(zoneTestELF(words, 0x108000))
			if err != nil {
				t.Fatal(err)
			}
			orders[i] = map[[2]uint32]pointerReach{}
			for _, request := range requests {
				orders[i][request] = image.reaches.reach(request[0], uint32(1)<<request[1])
			}
			slices.Reverse(requests)
		}
		if !reflect.DeepEqual(orders[0], orders[1]) || !slices.Contains(orders[0][[2]uint32{0x100190, 4}].reasons, "call_cycle") || len(orders[0][[2]uint32{0x1001e0, 4}].events) != 1 {
			t.Fatalf("summaries depend on query order: %+v %+v", orders[0], orders[1])
		}
		// The review's exact Z1 shape at its real address: lui $at,0x53;
		// sw $v0,0x7434($at) writes 0x537434.
		words = make([]uint32, 272)
		words[0], words[1] = 0x3c010053, 0xac227434
		image = zoneImage{base: 0x537000, code: make([]byte, 4*len(words)), words: words}
		for i, word := range words {
			binary.LittleEndian.PutUint32(image.code[4*i:], word)
		}
		if zone, err := image.scanZone("counter", 0x537434, 0x537438, nil); err != nil || len(zone.StrictStrideThreats) != 1 || zone.StrictStrideThreats[0].VMA != "0x537004" {
			t.Fatalf("lui $at,0x53; sw $v0,0x7434($at): %v %+v", err, zone.StrictStrideThreats)
		}
	})

	// Two walks can escape one base at one word for different reasons (on
	// 3f79, 0x133490 escape ($s3) base 0x536bf0 from "a call between" and
	// "control flow between"). Whatever order the walks found them in, the
	// escape kept is the one that asks the most of a review: not summarized,
	// not the loop reason, with a callee; then the reason text decides.
	t.Run("escape compaction", func(t *testing.T) {
		at := func(reason, callee string, summarized bool) ZoneBatteryRef {
			return ZoneBatteryRef{VMA: "0x100010", Kind: "escape ($a0)", Target: "0x100000", Reason: reason, Callee: callee, Summarized: summarized}
		}
		for _, row := range []struct {
			name    string
			escapes []ZoneBatteryRef
			reason  string
			callee  string
			summary bool
		}{
			{"a summarized escape and an open one", []ZoneBatteryRef{at("", "0x2000", true), at("", "0x2000", false)}, "", "0x2000", false},
			{"every walk's escape summarized", []ZoneBatteryRef{at("", "0x2000", true), at("", "0x2000", true)}, "", "0x2000", true},
			{"a loop escape and a window end", []ZoneBatteryRef{at(zoneLoopReason, "", false), at("the walk window ends", "", false)}, "the walk window ends", "", false},
			{"a loop escape and a call", []ZoneBatteryRef{at(zoneLoopReason, "", false), at("a call between the base and the transfer", "0x2000", false)}, "a call between the base and the transfer", "0x2000", false},
			{"a call and a window end at the call", []ZoneBatteryRef{at("the walk window ends", "", false), at("a call between the base and the transfer", "0x2000", false)}, "a call between the base and the transfer", "0x2000", false},
			{"a callee over an earlier reason without one", []ZoneBatteryRef{at("a forward branch skips the word that ends it", "", false), at("control flow between the base and the transfer", "0x2000", false)}, "control flow between the base and the transfer", "0x2000", false},
			{"two reasons, both with the callee", []ZoneBatteryRef{at("control flow between the base and the transfer", "0x2000", false), at("a call between the base and the transfer", "0x2000", false)}, "a call between the base and the transfer", "0x2000", false},
		} {
			// Every order of the escapes keeps the same one.
			for turn := range row.escapes {
				escapes := slices.Concat(row.escapes[turn:], row.escapes[:turn])
				kept := compactZoneEscapes(slices.Clone(escapes))
				if len(kept) != 1 || kept[0].Reason != row.reason || kept[0].Callee != row.callee || kept[0].Summarized != row.summary {
					t.Fatalf("%s, order %d: kept %+v", row.name, turn, kept)
				}
				slices.Reverse(escapes)
				if again := compactZoneEscapes(escapes); !slices.Equal(again, kept) {
					t.Fatalf("%s, reversed: kept %+v, not %+v", row.name, again, kept)
				}
			}
		}
		// Another base at the same site stays its own finding.
		other := at("", "", false)
		other.Target = "0x100004"
		if kept := compactZoneEscapes([]ZoneBatteryRef{at("", "", false), other}); len(kept) != 2 {
			t.Fatalf("two bases at one site: %+v", kept)
		}
	})

	t.Run("hook checks", func(t *testing.T) {
		// statuses runs the hook checks with an allowlist file and keeps
		// each check's detail in details.
		details := map[string]string{}
		statuses := func(words []uint32, recipes Recipes, allowlist []byte) (map[string]string, error) {
			image, err := newZoneImage(zoneTestELF(words, 0x100100))
			if err != nil {
				t.Fatal(err)
			}
			_, checks, err := checkZoneHook(image, recipes, allowlist)
			found := map[string]string{}
			for _, result := range checks {
				found[result.Name], details[result.Name] = result.Status, result.Detail
			}
			return found, err
		}
		words, recipes := zoneTestHook()
		found, err := statuses(words, recipes, nil)
		if err != nil || len(found) != 13 {
			t.Fatal("hook checks", err, found)
		}
		for name, status := range found {
			if status != "PASS" {
				t.Fatalf("hook check %s is %s", name, status)
			}
		}
		// rec writes one allowlist line for a counter-zone finding; callees
		// come as address and hash pairs.
		rec := func(kind, site, word, base, function, hash, verdict, verdictType, reason string, callees ...string) string {
			record := ZoneAllowlistRecord{Zone: "counter", Kind: kind, Site: site, Word: word, Base: base, Function: ZoneAllowlistCode{function, hash}, Verdict: verdict, Type: verdictType,
				Reviewed: ZoneAllowlistReviewed{Commit: "1234567", ELF: strings.Repeat("ab", 32), Date: "2026-12-06", By: "tester"}, Reason: reason}
			for i := 0; i+1 < len(callees); i += 2 {
				record.Callees = append(record.Callees, ZoneAllowlistCode{callees[i], callees[i+1]})
			}
			line, _ := json.Marshal(record)
			return string(line) + "\n"
		}
		indexRecord := rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "cleared", "no reach", "test table of 4 entries, bounded by an sltiu guard")
		// allowlist is the file a row's change sets; the runner clears it.
		allowlist := ""
		for _, row := range []struct {
			name, check, status, refusal string
			change                       func([]uint32, Recipes)
		}{
			{"the site sits in a delay slot", "site", "FAIL", "", func(words []uint32, _ Recipes) {
				words[0] = 0x10000003 // beq $zero,$zero
			}},
			{"the kept delay word transfers control", "site", "FAIL", "", func(words []uint32, recipes Recipes) {
				words[2] = 0x0c040010 // jal 0x100040
				recipes.Entries["0x100004"] = Recipe{ExpectedHex: "0000a28f1000040c", Words: []Word{{Hex: "0x08040006"}, {Hex: "0x0c040010"}}}
			}},
			{"the counter is not word aligned", "counter", "FAIL", "", func(_ []uint32, recipes Recipes) {
				stub := recipes.Entries["0x100018"]
				stub.Words = []Word{{Hex: "0x8fa20000"}, {Hex: "0x8f88ff42"}, {Hex: "0x25080001"}, {Hex: "0x08040003"}, {Hex: "0xaf88ff42"}}
				recipes.Entries["0x100018"] = stub
				recipes.Entries["0x100042"] = recipes.Entries["0x100040"]
				delete(recipes.Entries, "0x100040")
			}},
			{"text runs up to the counter", "counter neighbours", "FAIL", "", func(words []uint32, _ Recipes) {
				words[14], words[15] = 0x00410042, 0x00430044
			}},
			{"$gp is redefined before the site", "gp unchanged at site", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[0] = 0x279c0000 // addiu $gp,$gp,0
			}},
			{"an unmodelled word before the site leaves $gp unknown", "gp unchanged at site", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[0] = 0x00c84022 // sub $t0,$a2,$t0, which the index does not model
			}},
			{"an index access below the counter is UNKNOWN", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030 // table 0x100030: above the stub, below the counter
			}},
			// An allowlist record names the finding (zone, kind, site, word,
			// base) and the code it was reviewed against: the site's function
			// and any callee followed, each with its hash. The runner replaces
			// {image}, {image from 0x100004}, {caller} and {callee} with the
			// hashes of words 0 to 63, 1 to 63, 0 to 43 and 44 to 63. An empty
			// allowlist (every other row) is valid.
			{"an allowlisted index access passes", "counter zone", "PASS", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = indexRecord
			}},
			// A finding reviewed and not cleared (an open path, or the two
			// reviewers disagreed) keeps its record but stays UNKNOWN.
			{"a not-cleared record leaves its finding UNKNOWN", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "not cleared", "open path", "the index is read from a caller's table, not followed")
			}},
			{"a disagreement is a not-cleared record", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "not cleared", "disagreed", "one reviewer cleared it, the other did not")
			}},
			// A callee must be a function start: its hash would cover only
			// the rest of the function it sits in.
			{"a record naming a callee inside a function fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "cleared", "no reach", "test table", "0x100004", "{image from 0x100004}")
			}},
			{"a not-cleared record whose finding is gone fails", "counter zone", "FAIL", "", func(_ []uint32, _ Recipes) {
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "not cleared", "open path", "test table")
			}},
			// Strict reading: each refusal names the line and the field.
			{"a cleared record with a not-cleared type is refused", "", "", "line 1: field type", func(words []uint32, _ Recipes) {
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "cleared", "open path", "test table")
			}},
			{"a not-cleared record with a cleared type is refused", "", "", "line 1: field type", func(words []uint32, _ Recipes) {
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "not cleared", "no reach", "test table")
			}},
			{"a verdict outside the grammar is refused", "", "", "line 1: field verdict", func(words []uint32, _ Recipes) {
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "maybe", "no reach", "test table")
			}},
			{"an unknown field is refused", "", "", `line 1: json: unknown field "note"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `{"zone"`, `{"note":"x","zone"`, 1)
			}},
			{"a missing field is refused", "", "", "line 1: field reason", func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `,"reason":"test table of 4 entries, bounded by an sltiu guard"`, "", 1)
			}},
			{"a hex field in the wrong form is refused", "", "", "line 2: field word", func(words []uint32, _ Recipes) {
				allowlist = indexRecord + strings.Replace(indexRecord, "0x8c430030", "0x8C430030", 1)
			}},
			{"a blank line is refused", "", "", "line 2", func(words []uint32, _ Recipes) {
				allowlist = indexRecord + "\n" + indexRecord
			}},
			{"two objects on one line are refused", "", "", "line 1: one JSON object per line", func(words []uint32, _ Recipes) {
				allowlist = strings.TrimSuffix(indexRecord, "\n") + indexRecord
			}},
			// The decoder alone would let the last of two equal keys win and
			// accept a name in another case.
			{"a repeated key is refused", "", "", `line 1: duplicate registry object key "verdict"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `{"zone"`, `{"verdict":"not cleared","zone"`, 1)
			}},
			{"a repeated key in a nested object is refused", "", "", `line 1: duplicate registry object key "by"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `"by":"tester"`, `"by":"tester","by":"other"`, 1)
			}},
			{"a key in another case is refused", "", "", `line 1: unexpected object key "Verdict"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `"verdict":`, `"Verdict":`, 1)
			}},
			{"a nested key in another case is refused", "", "", `line 1: unexpected object key "AT"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(indexRecord, `"at":"0x100000"`, `"AT":"0x100000"`, 1)
			}},
			{"a callee key in another case is refused", "", "", `line 1: unexpected object key "Hash"`, func(words []uint32, _ Recipes) {
				allowlist = strings.Replace(rec("index", "0x100068", "0x8c430030", "0x100030", "0x100000", "{image}", "cleared", "no reach", "test table", "0x1000b0", "{callee}"), `"hash":"{callee}"`, `"Hash":"{callee}"`, 1)
			}},
			{"a record left in the recipe evidence is refused", "", "", "records live in the allowlist file", func(words []uint32, recipes Recipes) {
				counter := recipes.Entries["0x100040"]
				counter.Evidence = "Rising counter: allow index 0x100068 0x8c430030: test table of 4 entries, bounded by an sltiu guard"
				recipes.Entries["0x100040"] = counter
			}},
			// Stale one way: the record's finding is gone, or is in the other
			// zone.
			{"a record that matches no finding fails", "counter zone", "FAIL", "", func(_ []uint32, _ Recipes) {
				allowlist = indexRecord
			}},
			{"a record for the other zone is stale there", "stub zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = strings.Replace(indexRecord, `"zone":"counter"`, `"zone":"stub"`, 1)
			}},
			// Stale the other way: the finding is there, its code changed.
			{"a record whose word changed fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430034
				allowlist = indexRecord
			}},
			{"a record whose function hash changed fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = strings.Replace(indexRecord, "{image}", "0123456789abcdef", 1)
			}},
			{"a record naming another function start fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
				allowlist = rec("index", "0x100068", "0x8c430030", "0x100030", "0x100004", "{image from 0x100004}", "cleared", "no reach", "test table of 4 entries")
			}},
			// $a0 escapes at the call at 0x100064 to 0x1000b0, a jr $t9 the
			// summary cannot follow, and again at that jr; the call splits the
			// image there, so the jr is in the callee's function.
			{"a record with its followed callee passes", "counter zone", "PASS", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[44] = 0x3c040010, 0x0c04002c, 0x03200008
				allowlist = rec("escape ($a0)", "0x100064", "0x0c04002c", "0x100000", "0x100000", "{caller}", "cleared", "no reach", "test callee read to its jr", "0x1000b0", "{callee}") +
					rec("escape ($a0)", "0x1000b0", "0x03200008", "0x100000", "0x1000b0", "{callee}", "cleared", "no reach", "test jr target checked")
			}},
			{"a record whose callee hash changed fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[44] = 0x3c040010, 0x0c04002c, 0x03200008
				allowlist = rec("escape ($a0)", "0x100064", "0x0c04002c", "0x100000", "0x100000", "{caller}", "cleared", "no reach", "test callee read to its jr", "0x1000b0", "0123456789abcdef")
			}},
			{"a record omitting the finding's own callee is refused", "", "", "omits the finding's callee 0x1000b0", func(words []uint32, _ Recipes) {
				words[24], words[25], words[44] = 0x3c040010, 0x0c04002c, 0x03200008
				allowlist = rec("escape ($a0)", "0x100064", "0x0c04002c", "0x100000", "0x100000", "{caller}", "cleared", "no reach", "test callee not listed") +
					rec("escape ($a0)", "0x1000b0", "0x03200008", "0x100000", "0x1000b0", "{callee}", "cleared", "no reach", "test jr target checked")
			}},
			{"a callee outside the segment is refused", "", "", "line 1: field callees[0].at", func(words []uint32, _ Recipes) {
				words[24], words[25], words[44] = 0x3c040010, 0x0c04002c, 0x03200008
				allowlist = rec("escape ($a0)", "0x100064", "0x0c04002c", "0x100000", "0x100000", "{caller}", "cleared", "no reach", "test callee", "0x200000", "{callee}")
			}},
			// $a0 and $s0 both escape at the call at 0x100068 to code off the
			// image; a record covers one exact kind.
			{"an $a0 record does not cover an $s0 escape at the same site", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c040010, 0x3c100010, 0x0c0400f0
				allowlist = rec("escape ($a0)", "0x100068", "0x0c0400f0", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test callee checked for $a0 only")
			}},
			{"two kinds at one site each need their own record", "counter zone", "PASS", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c040010, 0x3c100010, 0x0c0400f0
				allowlist = rec("escape ($a0)", "0x100068", "0x0c0400f0", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test callee checked for $a0") +
					rec("escape ($s0)", "0x100068", "0x0c0400f0", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test callee checked for $s0")
			}},
			// $a4 holds 0x100000 plus an index on one walk and 0x110000 plus
			// an index on the other when the xor reads it: two findings, and a
			// record covers the one of its base.
			{"a record for one base leaves the other base's finding", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26], words[27] = 0x3c0a0010, 0x3c090011, 0x01494021, 0x01005826
				allowlist = rec("escape (unmodelled operand $a4)", "0x10006c", "0x01005826", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test xor checked for one base")
			}},
			{"a record for each base covers both findings", "counter zone", "PASS", "", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26], words[27] = 0x3c0a0010, 0x3c090011, 0x01494021, 0x01005826
				allowlist = rec("escape (unmodelled operand $a4)", "0x10006c", "0x01005826", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test xor checked for one base") +
					rec("escape (unmodelled operand $a4)", "0x10006c", "0x01005826", "0x110000", "0x100000", "{image}", "cleared", "no reach", "test xor checked for the other")
			}},
			// Bytes 0x1000a1..0x1000a4 hold 0x80100040, the counter through kseg0.
			{"an alias-only data word is UNKNOWN", "counter zone", "UNKNOWN", "", func(words []uint32, _ Recipes) {
				words[40], words[41] = 0x10004000, 0x00000080
			}},
			{"an allowlisted unaligned alias-only data word passes", "counter zone", "PASS", "", func(words []uint32, _ Recipes) {
				words[40], words[41] = 0x10004000, 0x00000080
				allowlist = rec("u32 (alias)", "0x1000a1", "0x80100040", "0x80100040", "0x100000", "{image}", "cleared", "superset only", "test colour word")
			}},
			{"a repeated alias record is refused", "", "", "is repeated", func(words []uint32, _ Recipes) {
				words[40], words[41] = 0x10004000, 0x00000080
				allowlist = strings.Repeat(rec("u32 (alias)", "0x1000a1", "0x80100040", "0x80100040", "0x100000", "{image}", "cleared", "superset only", "test colour word"), 2)
			}},
			{"an alias record whose word changed fails", "counter zone", "FAIL", "", func(words []uint32, _ Recipes) {
				words[40], words[41] = 0x10004000, 0x00000080
				allowlist = rec("u32 (alias)", "0x1000a1", "0x80100041", "0x80100040", "0x100000", "{image}", "cleared", "superset only", "test colour word")
			}},
			// Only the two alias kinds are found at any byte alignment.
			{"an unaligned escape (alias) record is refused", "", "", "line 1: field site", func(_ []uint32, _ Recipes) {
				allowlist = rec("escape (alias)", "0x1000a1", "0x80100040", "0x80100040", "0x100000", "{image}", "cleared", "no reach", "test hand-written kind")
			}},
			{"a bare escape kind is refused", "", "", "line 1: field kind", func(words []uint32, _ Recipes) {
				words[24], words[25], words[26] = 0x3c040010, 0x3c100010, 0x0c0400f0
				allowlist = rec("escape", "0x100068", "0x0c0400f0", "0x100000", "0x100000", "{image}", "cleared", "no reach", "test callee")
			}},
			// Watch-only entries guard words for the zone tripwire and write
			// them unchanged; the counter is then the stub's $gp target.
			{"a watch-only entry that writes its own word passes", "watch entries", "PASS", "", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x100000"] = Recipe{ExpectedHex: "f0ffbd27", Words: []Word{{Hex: "0x27bdfff0"}}}
			}},
			{"a watch-only entry that changes its word fails", "watch entries", "FAIL", "", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x100000"] = Recipe{ExpectedHex: "f0ffbd27", Words: []Word{{Hex: "0x27bdfff4"}}}
			}},
			{"the counter is the entry at the stub's $gp offset, never another one", "", "", "no counter entry", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x100000"] = Recipe{ExpectedHex: "f0ffbd27", Words: []Word{{Hex: "0x27bdfff0"}}}
				recipes.Entries["0x100044"] = recipes.Entries["0x100040"]
				delete(recipes.Entries, "0x100040")
			}},
			{"the counter overlaps the stub", "", "", "overlap", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x10002a"] = recipes.Entries["0x100040"]
				delete(recipes.Entries, "0x100040")
			}},
			// The recipe marks its counter for spec load; the marked entry
			// must be the one the stub's $gp offset names, and only one.
			{"the marked counter is not the stub's $gp target", "counter", "FAIL", "", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x100000"] = Recipe{ExpectedHex: "f0ffbd27", Words: []Word{{Hex: "0x27bdfff0"}}, Evidence: zoneCounterMarker + "a guard word"}
				counter := recipes.Entries["0x100040"]
				counter.Evidence = "Counter, unmarked."
				recipes.Entries["0x100040"] = counter
			}},
			{"no entry is the marked counter", "", "", "marks 0 entries as the counter", func(_ []uint32, recipes Recipes) {
				counter := recipes.Entries["0x100040"]
				counter.Evidence = "Counter, unmarked."
				recipes.Entries["0x100040"] = counter
			}},
			{"two entries are the marked counter", "", "", "marks 2 entries as the counter", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x100000"] = Recipe{ExpectedHex: "f0ffbd27", Words: []Word{{Hex: "0x27bdfff0"}}, Evidence: zoneCounterMarker + "a guard word"}
			}},
			{"two keys name one address", "", "", "repeats the address 0x100040", func(_ []uint32, recipes Recipes) {
				recipes.Entries["0x0100040"] = recipes.Entries["0x100040"]
			}},
		} {
			allowlist = ""
			words, recipes := zoneTestHook()
			row.change(words, recipes)
			code := make([]byte, 4*len(words))
			for i, word := range words {
				binary.LittleEndian.PutUint32(code[4*i:], word)
			}
			var hashes []string
			for _, span := range []struct {
				name     string
				from, to int
			}{{"{image}", 0, 64}, {"{image from 0x100004}", 1, 64}, {"{caller}", 0, 44}, {"{callee}", 44, 64}} {
				sum := sha256.Sum256(code[4*span.from : 4*span.to])
				hashes = append(hashes, span.name, hex.EncodeToString(sum[:8]))
			}
			found, err := statuses(words, recipes, []byte(strings.NewReplacer(hashes...).Replace(allowlist)))
			switch {
			case row.refusal != "" && (err == nil || !strings.Contains(err.Error(), row.refusal)):
				t.Fatalf("%s: refusal %v", row.name, err)
			case row.refusal == "" && (err != nil || found[row.check] != row.status):
				t.Fatalf("%s: %s is %q, %v", row.name, row.check, found[row.check], err)
			}
		}
		// A stale record's reason gives the image's value in the record's
		// form, ready to paste after a recheck.
		{
			words, recipes := zoneTestHook()
			words[24], words[25], words[26] = 0x3c020010, 0x00451021, 0x8c430030
			code := make([]byte, 4*len(words))
			for i, word := range words {
				binary.LittleEndian.PutUint32(code[4*i:], word)
			}
			sum := sha256.Sum256(code)
			stale := strings.Replace(indexRecord, "{image}", "0123456789abcdef", 1)
			if _, err := statuses(words, recipes, []byte(stale)); err != nil || !strings.Contains(details["counter zone"], `the image has {"at": "0x100000", "hash": "`+hex.EncodeToString(sum[:8])+`"}`) {
				t.Fatalf("stale reason: %s %v", details["counter zone"], err)
			}
			// The .03 verdict FAILs on that report as the battery wrote it:
			// the zone carries the stale reason and its FAIL status.
			image, err := newZoneImage(zoneTestELF(words, 0x100100))
			if err != nil {
				t.Fatal(err)
			}
			// Without a record the zone is UNKNOWN for its remaining finding
			// alone, which the battery marks; a stale record unmarks it.
			if zones, _, err := checkZoneHook(image, recipes, nil); err != nil || zones[1].Status != "UNKNOWN" || !zones[1].RemainingOnly {
				t.Fatalf("a zone UNKNOWN for its remaining finding: %+v %v", zones, err)
			}
			// A zone UNKNOWN for another reason as well is not marked: here
			// an image without its ELF, so no $gp-relative index.
			unindexed := image
			unindexed.elf = nil
			if zone, err := unindexed.scanZone(zoneCounter, 0x100040, 0x100044, nil); err != nil || zone.Status != "UNKNOWN" || zone.RemainingOnly || len(zone.Remaining) == 0 {
				t.Fatalf("a zone UNKNOWN for its remaining finding and no ELF: %+v %v", zone, err)
			}
			zones, checks, err := checkZoneHook(image, recipes, []byte(stale))
			verdict := ProbeSegmentVerdict{Status: "PASS"}
			judgeProbeZoneBattery(&ZoneBatteryReport{Zones: zones, Checks: checks}, &verdict)
			if err != nil || zones[1].RemainingOnly || verdict.Status != "FAIL" || !slices.ContainsFunc(verdict.Reasons, func(reason string) bool {
				return strings.HasPrefix(reason, "the pinned zone battery's counter zone is FAIL: ") && strings.Contains(reason, "recheck it")
			}) {
				t.Fatalf("the .03 rule on a stale record: %s %q %v", verdict.Status, verdict.Reasons, err)
			}
		}

		// The whole command on an ISO whose directory holds the ELF at LBA 18.
		words, recipes = zoneTestHook()
		elfData := zoneTestELF(words, 0x100100)
		iso := zoneTestISO(elfData)
		isoPath := filepath.Join(t.TempDir(), "hook.iso")
		if err := os.WriteFile(isoPath, iso, 0o600); err != nil {
			t.Fatal(err)
		}
		recipes.SourceSize, recipes.SourceSHA256, recipes.ELFVMADelta = int64(len(iso)), fmt.Sprintf("%x", sha256.Sum256(iso)), "0xfff00"
		for _, offset := range []string{"0x9000", "0x9800"} {
			recipes.ISOELFOffset = offset
			recipeData, _ := json.Marshal(recipes)
			source, err := os.Open(isoPath)
			if err != nil {
				t.Fatal(err)
			}
			report, err := runZoneBattery(recipeData, nil, source)
			source.Close()
			if offset == "0x9000" && (err != nil || report.Status != "PASS") || offset != "0x9000" && (err == nil || !strings.Contains(err.Error(), "is not the SLPM_657.50 extent")) {
				t.Fatalf("ISO offset %s: %s %v", offset, report.Status, err)
			}
			// The report names its recipe and allowlist; a test binary carries no
			// source revision, so the report is marked unpinnable.
			if offset == "0x9000" && (report.RecipeSHA256 != fmt.Sprintf("%x", sha256.Sum256(recipeData)) || report.AllowlistSHA256 != fmt.Sprintf("%x", sha256.Sum256(nil)) || report.BatteryRevision != "" || report.UnpinnableReason == "") {
				t.Fatalf("report provenance: %q %q %q", report.RecipeSHA256, report.BatteryRevision, report.UnpinnableReason)
			}
		}
	})

	// The hook recipe pins the v1.0.1-pre-3 image 88a1 (step15), rebound on
	// 2026-12-18 from 020f, itself rebound on 2026-12-09 from 3f79 (the hook
	// zone is byte-equal on all three; -probe-rebind).
	// The research verdicts recorded on dfb9 run there only, and the hook
	// golden runs on the frozen ELF only: reviewed allowlist records bind
	// the frozen image's function hashes and would read as stale on dfb9.
	for _, pinned := range []struct {
		name, env, sha256 string
		research          bool
	}{
		{"dfb9ffa2 research verdicts", "DOKAPON_ZONE_BATTERY_ELF", "6fd1074668ee66cfd2834b0dec9d7044d6bd952ca9c3f6ac156811099026a582", true},
		{"88a1faeb D2 hook (the recipe's image)", "DOKAPON_ZONE_BATTERY_HOOK_ELF", "5fa806f5e3cad748ac26c72563735a4aa11970dcca451be6aef8685f43f7c38b", false},
	} {
		t.Run(pinned.name, func(t *testing.T) {
			path := os.Getenv(pinned.env)
			if path == "" {
				t.Skipf("%s names no ELF (SHA-256 %s...)", pinned.env, pinned.sha256[:8])
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != pinned.sha256 {
				t.Fatalf("%s has SHA-256 %s, not the pinned %s", path, sum, pinned.sha256)
			}
			image, err := newZoneImage(data)
			if err != nil {
				t.Fatal(err)
			}
			if pinned.research {
				shipped := []string{"0x12303c", "0x123044", "0x1320a4", "0x1321d4", "0x13788c", "0x13d460", "0x13d47c"}
				for _, want := range []expect{
					{start: 0x1234ac, end: 0x1234c0, strides: []string{}, clean: true},                                                    // row 6, the D2 stub
					{start: 0x537434, end: 0x537440, strides: []string{}, clean: true},                                                    // row 13, the D2 counter tail
					{start: 0x5373f0, end: 0x537410, class4: -1, strides: []string{}, branchSites: []string{"0x521ab0"}, reachable: true}, // row 14: "UVA_" read as a branch
					{start: 0x39a390, end: 0x39a3b8, class4: -1, strides: shipped},                                                        // row 5, the historical D tail
					{start: 0x399e7c, end: 0x399e80, class4: -1, strides: shipped},                                                        // row 8
					{start: 0x539650, end: 0x539680, class4: -1, strides: []string{"0x131dd0", "0x131e2c"}, reachable: true},              // row 12
					{start: 0x399d80, end: 0x399dc0, u32: -1, class4: -1, chainSites: []string{"0x116094"}, strides: shipped},             // row 9
				} {
					check(t, image, want)
				}
				return
			}
			recipeData, err := os.ReadFile("recipes/diagnostic/probe03-d2-hook.json")
			if err != nil {
				t.Fatal(err)
			}
			var recipes Recipes
			if err := json.Unmarshal(recipeData, &recipes); err != nil {
				t.Fatal(err)
			}
			zones, checks, err := checkZoneHook(image, recipes, probeHookAllowlistData)
			if err != nil || len(checks) != 13 {
				t.Fatal("hook checks", err, checks)
			}
			// Until the hand-checked allowlist is in the recipe, the zones keep
			// unbounded index accesses and escapes (UNKNOWN), but nothing fails.
			for _, result := range checks {
				if result.Status != "PASS" && !(strings.HasSuffix(result.Name, " zone") && result.Status == "UNKNOWN") {
					t.Fatalf("hook check %s is %s: %s", result.Name, result.Status, result.Detail)
				}
			}
			for _, zone := range zones {
				if !zone.Clean || len(zone.StrictStrideThreats) != 0 || len(zone.GPAccesses) != 0 || len(zone.Class4Hits) != 0 {
					t.Fatalf("zone %s has an exact finding: %+v", zone.Name, zone)
				}
				// No two findings share a key (scanZone's matching guard
				// relies on it only to fail safe).
				keys := map[string]bool{}
				for _, finding := range slices.Concat(zone.Remaining, zone.Allowlisted) {
					key := finding.VMA + " " + finding.Kind + " " + finding.Target
					if keys[key] {
						t.Fatalf("zone %s lists finding %s twice", zone.Name, key)
					}
					keys[key] = true
				}
			}
		})
	}

	// The Python battery ran its controls on 886237d6, which it called the
	// original ELF. It is not retail (the pristine SLPM_657.50 of the retail
	// ISO is b75ce889): it is an earlier mod build with part of the consumer
	// bootstrap applied and string pointers already in the sentinel region.
	// The controls and chain guards below were recorded on it, so the test
	// pins it rather than retail.
	t.Run("886237d6 mod build controls", func(t *testing.T) {
		const controlSHA256 = "886237d63f2e7a3f9198b6f22962fee3faa99ed3502a2e1f9502879eb02d92ce"
		path := os.Getenv("DOKAPON_ZONE_BATTERY_CONTROL_ELF")
		if path == "" {
			t.Skip("DOKAPON_ZONE_BATTERY_CONTROL_ELF names no control ELF (SHA-256 886237d6..., a mod build, not retail)")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != controlSHA256 {
			t.Fatalf("%s has SHA-256 %s, not the pinned control %s", path, sum, controlSHA256)
		}
		// The control ELF ends before its section headers, so the segment
		// is mapped by hand: file 0x80, VMA 0x100000, 0x439680 bytes.
		if len(data) < 0x80+0x439680 {
			t.Fatal("control ELF is shorter than its LOAD segment")
		}
		image := zoneImage{base: 0x100000, code: data[0x80 : 0x80+0x439680]}
		for at := 0; at < len(image.code); at += 4 {
			image.words = append(image.words, binary.LittleEndian.Uint32(image.code[at:]))
		}
		// The historical controls, in VMA: the class-3 dispatch gap and the
		// patch-1 lookup table are unclean; the _reent.__cleanup slot is a
		// class-4 field write; the stream1 pad span keeps its 7 disproved
		// stride candidates and no class-4 hit; the iter-4 cluster near the
		// stream2 zone has stride threats; the B1 dead cluster has none.
		for _, control := range []struct {
			start, end uint32
			unclean    bool // the control must not pass
			strides    int  // exact count; -1 at least one; -2 not checked
			class4     int  // exact count; -1 a hit with a touched field; -2 not checked
		}{
			{0x4d9604, 0x4d9808, true, -2, -2},
			{0x397bbc, 0x397c10, true, -2, -1},
			{0x514038, 0x514138, true, -2, -2},
			{0x39ada4, 0x39ae00, false, 7, 0},
			{0x4554b8, 0x455508, true, -1, -2},
			{0x207e60, 0x209c88, false, 0, -2},
		} {
			zone, err := image.scanZone("control", control.start, control.end, nil)
			if err != nil {
				t.Fatal(err)
			}
			strides := len(zone.StrideThreats)
			touched := slices.ContainsFunc(zone.Class4Hits, func(hit ZoneBatteryClass4) bool { return len(hit.Touched) != 0 })
			if control.strides >= 0 && strides != control.strides || control.strides == -1 && strides == 0 || control.unclean && zone.Clean ||
				control.class4 >= 0 && len(zone.Class4Hits) != control.class4 || control.class4 == -1 && !touched {
				out, _ := json.Marshal(zone)
				t.Fatalf("control 0x%x..0x%x: %s", control.start, control.end, out)
			}
		}
		// Chain regression guards: a jal between lui and addiu (0x367508), and
		// one lui shared by both arms of a branch (0x367d20), must still be
		// followed. Since the guards were written their strings moved into the
		// stream blob, so the targets are now sentinel addresses past the
		// segment; the sites and the instruction shapes are unchanged.
		built := map[uint32]uint32{}
		var chains luiChains
		for i, word := range image.words {
			if target, _, ok := chains.step(uint64(image.vma(i)), word, word>>26, word>>21&31, word>>16&31); ok {
				built[image.vma(i)] = target
			}
		}
		if built[0x36750c] != 0x4031ec0 || built[0x367d28] != 0x40125bc || built[0x367d2c] != 0x40123cc {
			t.Fatalf("chain guards: 0x%x 0x%x 0x%x", built[0x36750c], built[0x367d28], built[0x367d2c])
		}
	})
}

// zoneTestReturn ends a test caller: it clears $v0, $v1, $s0 to $s7 and
// $fp and returns, so a row's bases do not reach the caller from its end
// and the walks end before the window or the image does.
var zoneTestReturn = func() []uint32 {
	words := []uint32{0x24020000, 0x24030000}
	for register := uint32(16); register <= 23; register++ {
		words = append(words, 0x24000000|register<<16)
	}
	return append(words, 0x241e0000, 0x03e00008, 0)
}()

// zoneTestELF wraps words at VMA 0x100000 (file offset 0x100) in an ELF32
// MIPS executable whose .reginfo sets $gp. TestZoneBattery and
// TestZoneReview share it.
func zoneTestELF(words []uint32, gp uint32) []byte {
	code := 0x100
	reginfo := code + 4*len(words)
	names := reginfo + 24
	headers := names + 20
	data := make([]byte, headers+3*40)
	le := binary.LittleEndian
	copy(data, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	for _, field := range []struct {
		at    int
		value uint32
		wide  bool
	}{{16, 2, false}, {18, 8, false}, {20, 1, true}, {24, 0x100000, true}, {28, 52, true}, {32, uint32(headers), true}, {40, 52, false}, {42, 32, false}, {44, 1, false}, {46, 40, false}, {48, 3, false}, {50, 2, false}} {
		if field.wide {
			le.PutUint32(data[field.at:], field.value)
		} else {
			le.PutUint16(data[field.at:], uint16(field.value))
		}
	}
	size := uint32(4 * len(words))
	for i, value := range []uint32{1, uint32(code), 0x100000, 0x100000, size, size, 5, 0} {
		le.PutUint32(data[52+4*i:], value)
	}
	for i, word := range words {
		le.PutUint32(data[code+4*i:], word)
	}
	le.PutUint32(data[reginfo+20:], gp)
	copy(data[names:], "\x00.reginfo\x00.shstrtab\x00")
	for i, value := range []uint32{1, 0x70000006, 2, 0, uint32(reginfo), 24, 0, 0, 4, 24} {
		le.PutUint32(data[headers+40+4*i:], value)
	}
	for i, value := range []uint32{10, 3, 0, 0, uint32(names), 20, 0, 0, 1, 0} {
		le.PutUint32(data[headers+80+4*i:], value)
	}
	return data
}

// zoneTestHook is a function whose first load moves into a stub in the
// dead words after its jr $ra; $gp 0x100100 puts the counter at 0x100040.
// It returns the words and the hook recipe; TestZoneBattery and
// TestZoneReview share it.
func zoneTestHook() ([]uint32, Recipes) {
	words := make([]uint32, 64)
	words[0] = 0x27bdfff0 // addiu $sp,$sp,-16
	words[1] = 0x8fa20000 // lw $v0,0($sp): the site, displaced into the stub
	words[2] = 0x0000b82d // daddu $s7,$zero,$zero: kept as the delay slot
	words[3] = 0x24080001 // addiu $t0,$zero,1: $t0 is dead at the return
	words[4] = 0x03e00008 // jr $ra; the stub 0x100018..0x10002b follows its delay slot
	// The walks end before the image does.
	copy(words[51:], zoneTestReturn)
	return words, Recipes{Operation: "guarded_words", Entries: map[string]Recipe{
		"0x100004": {ExpectedHex: "0000a28f2db80000", Words: []Word{{Hex: "0x08040006"}, {Hex: "0x0000b82d"}}},
		"0x100018": {ExpectedHex: strings.Repeat("00", 20), Words: []Word{{Hex: "0x8fa20000"}, {Hex: "0x8f88ff40"}, {Hex: "0x25080001"}, {Hex: "0x08040003"}, {Hex: "0xaf88ff40"}}},
		"0x100040": {ExpectedHex: "00000000", Words: []Word{{Hex: "0x0"}}, Evidence: "Rising counter: the test counter."},
	}}
}

// zoneTestISO wraps elfData in a minimal ISO whose root directory holds it
// as zoneBootELF at LBA 18, as the battery and the rebind read an image.
func zoneTestISO(elfData []byte) []byte {
	iso := make([]byte, 18*isoSector+len(elfData))
	copy(iso[18*isoSector:], elfData)
	copy(iso[16*isoSector:], []byte{1, 'C', 'D', '0', '0', '1', 1})
	binary.LittleEndian.PutUint16(iso[16*isoSector+128:], isoSector)
	binary.BigEndian.PutUint16(iso[16*isoSector+130:], isoSector)
	for _, record := range []struct {
		at, lba, size int
		name          string
		flags         byte
	}{{16*isoSector + 156, 17, isoSector, "\x00", 2}, {17 * isoSector, 18, len(elfData), zoneBootELF + ";1", 0}} {
		n := 33 + len(record.name) + 1 - len(record.name)%2
		rec := iso[record.at : record.at+n]
		rec[0], rec[25], rec[32] = byte(n), record.flags, byte(len(record.name))
		binary.LittleEndian.PutUint32(rec[2:], uint32(record.lba))
		binary.BigEndian.PutUint32(rec[6:], uint32(record.lba))
		binary.LittleEndian.PutUint32(rec[10:], uint32(record.size))
		binary.BigEndian.PutUint32(rec[14:], uint32(record.size))
		binary.LittleEndian.PutUint16(rec[28:], 1)
		binary.BigEndian.PutUint16(rec[30:], 1)
		copy(rec[33:], record.name)
	}
	return iso
}

// TestReadBootELFRefusals pins both refusal texts of readBootELF: an offset
// off the directory's extent, and a header whose length leaves the extent.
func TestReadBootELFRefusals(t *testing.T) {
	words, _ := zoneTestHook()
	elf := zoneTestELF(words, 0x100100)
	oversized := bytes.Clone(elf)
	binary.LittleEndian.PutUint32(oversized[32:], 0x7ffffff0)
	for _, test := range []struct {
		name   string
		elf    []byte
		offset uint64
		want   string
	}{
		{"offset", elf, 0x9800, "recipe ISO ELF offset 0x9800 is not the SLPM_657.50 extent at 0x9000"},
		{"length", oversized, 0x9000, "ELF at the recipe offset does not fit the SLPM_657.50 extent"},
	} {
		iso := zoneTestISO(test.elf)
		if _, err := readBootELF(bytes.NewReader(iso), int64(len(iso)), test.offset); err == nil || err.Error() != test.want {
			t.Fatalf("%s: %v", test.name, err)
		}
	}
}
