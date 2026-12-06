package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// TestZoneBattery checks each ported scan on hand-made words, then (when
// DOKAPON_ZONE_BATTERY_ELF names the dfb9ffa2 ELF) the verdicts recorded by
// the Python battery in the .03 landing-zone research of 2026-12-04, and
// (when DOKAPON_ZONE_BATTERY_ORIGINAL_ELF names the original ELF) the
// battery's own historical controls.
func TestZoneBattery(t *testing.T) {
	type expect struct {
		start, end              uint32
		u32, chains, branches   int
		class4                  int      // -1: not checked
		strides                 []string // threat VMAs, in order
		chainSites, branchSites []string
		clean, reachable        bool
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
		zone, err := image.scanZone("zone", want.start, want.end)
		if err != nil {
			t.Fatal(err)
		}
		strides := []string{}
		for _, threat := range zone.StrideThreats {
			strides = append(strides, threat.VMA)
		}
		switch {
		case want.u32 >= 0 && len(zone.U32Refs) != want.u32,
			want.chainSites == nil && len(zone.ChainRefs) != want.chains,
			want.chainSites != nil && !slices.Equal(vmas(zone.ChainRefs), want.chainSites),
			want.branchSites == nil && len(zone.BranchTargets) != want.branches,
			want.branchSites != nil && !slices.Equal(vmas(zone.BranchTargets), want.branchSites),
			want.class4 >= 0 && len(zone.Class4Hits) != want.class4,
			want.strides != nil && !slices.Equal(strides, want.strides),
			zone.Clean != want.clean,
			zone.FallthroughReachable != want.reachable:
			out, _ := json.Marshal(zone)
			t.Fatalf("zone 0x%x..0x%x: %s", want.start, want.end, out)
		}
		return zone
	}
	// handMade maps words at VMA 0x100000 without an ELF around them.
	handMade := func(words []uint32) zoneImage {
		image := zoneImage{base: 0x100000, code: make([]byte, 4*len(words)), words: words}
		for i, word := range words {
			binary.LittleEndian.PutUint32(image.code[4*i:], word)
		}
		return image
	}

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
		if _, err := image.scanZone("outside", 0x100078, 0x100088); err == nil {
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

	t.Run("dfb9ffa2 research verdicts and the D2 hook", func(t *testing.T) {
		path := os.Getenv("DOKAPON_ZONE_BATTERY_ELF")
		if path == "" {
			t.Skip("DOKAPON_ZONE_BATTERY_ELF names no dfb9ffa2 ELF (SHA-256 6fd10746...)")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		image, err := newZoneImage(data)
		if err != nil {
			t.Fatal(err)
		}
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
		recipeData, err := os.ReadFile("recipes/diagnostic/probe03-d2-hook.json")
		if err != nil {
			t.Fatal(err)
		}
		var recipes Recipes
		if err := json.Unmarshal(recipeData, &recipes); err != nil {
			t.Fatal(err)
		}
		_, checks, err := checkZoneHook(image, recipes)
		if err != nil || len(checks) != 9 {
			t.Fatal("hook checks", err, checks)
		}
		for _, result := range checks {
			if result.Status != "PASS" {
				t.Fatalf("hook check %s is %s: %s", result.Name, result.Status, result.Detail)
			}
		}
	})

	t.Run("original ELF controls", func(t *testing.T) {
		path := os.Getenv("DOKAPON_ZONE_BATTERY_ORIGINAL_ELF")
		if path == "" {
			t.Skip("DOKAPON_ZONE_BATTERY_ORIGINAL_ELF names no original ELF (SHA-256 886237d6...)")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// The extracted original ends before its section headers, so the
		// segment is mapped by hand: file 0x80, VMA 0x100000, 0x439680 bytes.
		if len(data) < 0x80+0x439680 {
			t.Fatal("original ELF is shorter than its LOAD segment")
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
			zone, err := image.scanZone("control", control.start, control.end)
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
