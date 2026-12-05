package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
)

// The zone battery is the Go port of the landing-zone checks the mod
// workspace ran as tools/zone_safety.py: (a) zero content, (b) u32 words
// pointing into the zone at any alignment, (c) lui/addiu chains building an
// address in it, (d2) instruction-level stride reach, (h) branch and jump
// targets, and (i) fall-through from the word before it. The class-4
// pointer-slot walk and the informational table and density scans are not
// ported. On top of the zones it checks the .03 counter hook itself: the
// site, the displaced instruction, the stub words, the counter word, $t0
// liveness and the stub's register writes. It reads one image and changes
// nothing.

const (
	zoneMaxStride    = 512     // largest S in base+idx*S
	zoneIndexRange   = 256     // conservative largest index
	zoneStrideWindow = 80      // words walked after a base is built
	zoneOffsetCap    = 1 << 40 // offsets saturate here; reach is clamped far below it
)

type ZoneBatteryReport struct {
	SourceSHA256 string             `json:"source_sha256"`
	ELFSHA256    string             `json:"elf_sha256"`
	GP           string             `json:"gp"`
	Zones        []ZoneBatteryZone  `json:"zones"`
	Checks       []ZoneBatteryCheck `json:"checks"`
	Status       string             `json:"status"`
	Limits       string             `json:"limits"`
}

type ZoneBatteryZone struct {
	Name                 string              `json:"name"`
	Start                string              `json:"start"`
	End                  string              `json:"end"`
	AllZero              bool                `json:"all_zero"`
	GlyphLikeQuads       int                 `json:"glyph_like_quads"`
	U32Refs              []ZoneBatteryRef    `json:"u32_refs"`
	ChainRefs            []ZoneBatteryRef    `json:"chain_refs"`
	StrideThreats        []ZoneBatteryStride `json:"stride_threats"`
	BranchTargets        []ZoneBatteryRef    `json:"branch_targets"`
	FallthroughReachable bool                `json:"fallthrough_reachable"`
	FallthroughReason    string              `json:"fallthrough_reason"`
	// Clean is checks (a) to (h) as ported; fall-through is separate, as in
	// the original battery, because a data zone may follow code.
	Clean bool `json:"clean"`
}

type ZoneBatteryRef struct {
	VMA    string `json:"vma"`
	Target string `json:"target"`
	Kind   string `json:"kind,omitempty"`
}

type ZoneBatteryStride struct {
	VMA   string    `json:"vma"`
	Base  string    `json:"base"`
	Reach [2]string `json:"reach"`
}

type ZoneBatteryCheck struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// zoneImage is the one file-backed LOAD segment of an ELF, as words.
type zoneImage struct {
	elf      []byte
	code     []byte
	base     uint32 // VMA of code[0]
	fileBase uint64 // ELF offset of code[0]
	gp       uint32
	words    []uint32
}

// newZoneImage maps the segment and reads $gp through the shared ELF layout
// reader.
func newZoneImage(data []byte) (zoneImage, error) {
	layout, err := inspect(bytes.NewReader(data), nil, &Recipes{Operation: "elf_layout", SourceSize: int64(len(data)), SourceSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Evidence: "zone battery"})
	if err != nil {
		return zoneImage{}, err
	}
	var loads []elf.ProgHeader
	for _, segment := range layout.ELFSegments {
		if segment.Type == elf.PT_LOAD && segment.Filesz != 0 {
			loads = append(loads, segment)
		}
	}
	switch {
	case len(loads) != 1 || loads[0].Filesz%4 != 0:
		return zoneImage{}, fmt.Errorf("zone battery requires one file-backed LOAD segment of whole words")
	case layout.RegisterInfo == nil || layout.RegisterInfo.GlobalPointer == nil:
		return zoneImage{}, fmt.Errorf("zone battery requires the ELF register-info $gp")
	}
	load := loads[0]
	image := zoneImage{elf: data, code: data[load.Off : load.Off+load.Filesz], base: uint32(load.Vaddr), fileBase: load.Off, gp: *layout.RegisterInfo.GlobalPointer}
	image.words = make([]uint32, len(image.code)/4)
	for i := range image.words {
		image.words[i] = binary.LittleEndian.Uint32(image.code[i*4:])
	}
	return image, nil
}

func (image zoneImage) vma(index int) uint32 { return image.base + uint32(index*4) }

// word reads the little-endian word at vma, which must lie in the segment.
func (image zoneImage) word(vma uint32) uint32 {
	return binary.LittleEndian.Uint32(image.code[vma-image.base:])
}

// scanZone runs checks (a) to (i) on the VMA range [z0, z1).
func (image zoneImage) scanZone(name string, z0, z1 uint32) (ZoneBatteryZone, error) {
	if z0 < image.base || z0 >= z1 || uint64(z1-image.base) > uint64(len(image.code)) {
		return ZoneBatteryZone{}, fmt.Errorf("zone %s 0x%x..0x%x is not inside the loaded segment", name, z0, z1)
	}
	zone := ZoneBatteryZone{Name: name, Start: fmt.Sprintf("0x%x", z0), End: fmt.Sprintf("0x%x", z1), U32Refs: []ZoneBatteryRef{}, ChainRefs: []ZoneBatteryRef{}, StrideThreats: []ZoneBatteryStride{}, BranchTargets: []ZoneBatteryRef{}}
	content := image.code[z0-image.base : z1-image.base]
	zone.AllZero = !slices.ContainsFunc(content, func(b byte) bool { return b != 0 })
	// (a) four consecutive u16 in the glyph ranges suggest a live text stream.
	for at := 0; at < len(content)-8; at += 2 {
		glyph := func(i int) bool {
			code := binary.LittleEndian.Uint16(content[at+2*i:])
			return code >= 1 && code < 0x800 || code == 0xd012
		}
		if glyph(0) && glyph(1) && glyph(2) && glyph(3) {
			zone.GlyphLikeQuads++
		}
	}
	// (b) any word at any byte alignment whose value points into the zone.
	for at := 0; at+4 <= len(image.code); at++ {
		if value := binary.LittleEndian.Uint32(image.code[at:]); value >= z0 && value < z1 {
			zone.U32Refs = append(zone.U32Refs, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.base+uint32(at)), Target: fmt.Sprintf("0x%x", value)})
		}
	}
	// (c) lui chains completing inside the zone.
	var chains probeLUIChains
	for i, word := range image.words {
		if target, _, ok := chains.step(uint64(image.vma(i)), word, word>>26, word>>21&31, word>>16&31); ok && target >= z0 && target < z1 {
			zone.ChainRefs = append(zone.ChainRefs, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.vma(i)), Target: fmt.Sprintf("0x%x", target)})
		}
	}
	zone.StrideThreats = image.strideThreats(z0, z1)
	// (h) direct jumps and branches (including likely, REGIMM and coprocessor
	// branches) landing inside the zone; indirect jumps are (c) and (d2).
	for i, word := range image.words {
		op, va, kind := word>>26, image.vma(i), "branch"
		var target uint32
		switch {
		case op == 0x02 || op == 0x03:
			target, kind = (word&0x3ffffff)<<2|(va+4)&0xf0000000, "j"
		case op >= 0x04 && op <= 0x07 || op >= 0x14 && op <= 0x17,
			op == 0x01 && slices.Contains([]uint32{0, 1, 2, 3, 16, 17, 18, 19}, word>>16&31),
			(op == 0x10 || op == 0x11 || op == 0x12) && word>>21&31 == 8:
			target = va + 4 + uint32(int32(int16(word))*4)
		default:
			continue
		}
		if target >= z0 && target < z1 {
			zone.BranchTargets = append(zone.BranchTargets, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", va), Target: fmt.Sprintf("0x%x", target), Kind: kind})
		}
	}
	zone.FallthroughReachable, zone.FallthroughReason = image.fallthroughReachable(z0)
	zone.Clean = zone.AllZero && zone.GlyphLikeQuads == 0 && len(zone.U32Refs) == 0 && len(zone.ChainRefs) == 0 && len(zone.StrideThreats) == 0 && len(zone.BranchTargets) == 0
	return zone, nil
}

// fallthroughReachable is check (i): the zone is dead only when the word
// two before it is an unconditional transfer (jr, j, or beq/beql with equal
// registers) whose delay slot is the word just before it. A call returns
// and a conditional branch falls through, so either leaves it reachable.
func (image zoneImage) fallthroughReachable(z0 uint32) (bool, string) {
	if z0 < image.base+8 {
		return true, "too close to the segment start to check; treated as reachable"
	}
	transfer := image.word(z0 - 8)
	op, rs, rt, function := transfer>>26, transfer>>21&31, transfer>>16&31, transfer&0x3f
	at := fmt.Sprintf("word 0x%08x at 0x%x", transfer, z0-8)
	switch {
	case op == 0x00 && function == 0x08:
		return false, "after an unconditional jr (" + at + ") and its delay slot"
	case op == 0x02:
		return false, "after an unconditional j (" + at + ") and its delay slot"
	case (op == 0x04 || op == 0x14) && rs == rt:
		return false, "after an always-taken branch (" + at + ") and its delay slot"
	case op == 0x03 || op == 0x00 && function == 0x09:
		return true, "after a call (" + at + "), which returns into the zone"
	case slices.Contains([]uint32{0x01, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17}, op):
		return true, "after a conditional branch (" + at + "), whose not-taken path falls through"
	}
	return true, "after an ordinary instruction (" + at + "), so straight-line code reaches the zone"
}

// zoneOffsets is the [lo, hi] offset interval of a register derived from a
// stride base.
type zoneOffsets struct{ lo, hi int64 }

// strideThreats is check (d2). For every base B a lui with an addiu or ori
// on the same register builds within 8 words, with B inside the reach
// window [z0-0x8000-S*N, z1+0x8000), it walks the next 80 words tracking
// registers derived from B as offset intervals: addiu shifts an interval,
// addu with an index register makes an indexed access of stride S from a
// traced sll (unknown stride reaches 0x8000 either way), and every load or
// store through a tracked register reaches B plus its offset. Any reach
// that meets the zone is a threat. jr $ra ends the walk. The decode is the
// original's, including its quirks (the jr test reads only the function
// field and rs), so verdicts match the recorded battery runs.
func (image zoneImage) strideThreats(z0, z1 uint32) []ZoneBatteryStride {
	threats := []ZoneBatteryStride{}
	reachLo, reachHi := z0-0x8000-zoneMaxStride*zoneIndexRange, z1+0x8000
	const limit = 0x8000 + zoneIndexRange*zoneMaxStride
	words := image.words
	for i, word := range words {
		if word>>26 != 0x0f {
			continue
		}
		rt := word >> 16 & 31
		for j := i + 1; j < min(i+9, len(words)); j++ {
			pair := words[j]
			if op := pair >> 26; op != 0x09 && op != 0x0d || pair>>21&31 != rt || pair>>16&31 != rt {
				continue
			}
			base := (word&0xffff)<<16 + uint32(int32(int16(pair)))
			if pair>>26 == 0x0d {
				base = (word&0xffff)<<16 | pair&0xffff
			}
			if base < reachLo || base >= reachHi {
				continue
			}
			b := int64(base)
			derived := map[uint32]zoneOffsets{rt: {}}
			indexed := map[uint32]int64{} // stride from a traced sll; 0 when unknown
			shift := map[uint32]int64{}
		walk:
			for k := j + 1; k < min(j+zoneStrideWindow, len(words)); k++ {
				w := words[k]
				op, rs, rtp := w>>26, w>>21&31, w>>16&31
				imm := int64(int16(w))
				if w&0x3f == 0x08 && rs == 31 {
					break walk
				}
				_, rsDerived := derived[rs]
				_, rtDerived := derived[rtp]
				switch {
				case op == 0x00:
					function, rd, sa := w&0x3f, w>>11&31, w>>6&31
					switch {
					case function == 0x20 || function == 0x21 || function == 0x2d:
						switch {
						case rsDerived && rtDerived && rs != rd && rtp != rd:
							sum := zoneOffsets{derived[rs].lo + derived[rtp].lo, derived[rs].hi + derived[rtp].hi}
							derived[rd] = zoneOffsets{max(-zoneOffsetCap, min(sum.lo, zoneOffsetCap)), max(-zoneOffsetCap, min(sum.hi, zoneOffsetCap))}
						case rs == 0 && !rtDerived, rtp == 0 && !rsDerived:
							delete(derived, rd)
							delete(indexed, rd)
						case rsDerived && rtp == 0:
							if rd != rs {
								derived[rd] = derived[rs]
							}
						case rtDerived && rs == 0:
							if rd != rtp {
								derived[rd] = derived[rtp]
							}
						case rsDerived || rtDerived:
							// Base plus an index register, in either order.
							candidates := []uint32{rd}
							if !rsDerived || !rtDerived {
								other := rs
								if !rtDerived {
									other = rtp
								}
								candidates = []uint32{other, rd}
							}
							stride := int64(0)
							for _, candidate := range candidates {
								if scale, ok := shift[candidate]; ok {
									stride = scale
									break
								}
							}
							delete(derived, rd)
							indexed[rd] = stride
						default:
							delete(derived, rd)
							delete(indexed, rd)
						}
					case function == 0x00: // sll
						_, rdDerived := derived[rd]
						switch {
						case rdDerived && rtDerived:
							derived[rd] = zoneOffsets{max(-zoneOffsetCap, min(derived[rtp].lo<<sa, zoneOffsetCap)), max(-zoneOffsetCap, min(derived[rtp].hi<<sa, zoneOffsetCap))}
						case rdDerived:
							delete(derived, rd)
						case !rtDerived:
							scale, ok := shift[rtp]
							if !ok {
								scale = 1
							}
							shift[rd] = min(scale<<sa, zoneOffsetCap)
						}
					default:
						delete(derived, rd)
						delete(indexed, rd)
					}
				case (op == 0x09 || op == 0x0c) && rtDerived && rs == rtp:
					derived[rtp] = zoneOffsets{derived[rtp].lo + imm, derived[rtp].hi + imm}
				case op == 0x09 || op == 0x0c:
					delete(derived, rtp)
					delete(indexed, rtp)
				case op == 0x1a || op == 0x1b || op >= 0x20 && op <= 0x2b || op == 0x2e:
					var reach *[2]int64
					if offsets, ok := derived[rs]; ok {
						reach = &[2]int64{max(b+imm+offsets.lo, b-limit), min(b+imm+offsets.hi, b+limit)}
					} else if stride, ok := indexed[rs]; ok && stride != 0 {
						reach = &[2]int64{b + imm, b + imm + zoneIndexRange*stride}
					} else if ok {
						reach = &[2]int64{max(b+imm-0x8000, b-0x8000), min(b+imm+0x8000, b+0x8000)}
					}
					if reach != nil && reach[0] <= int64(z1)-1 && reach[1] >= int64(z0) {
						threats = append(threats, ZoneBatteryStride{VMA: fmt.Sprintf("0x%x", image.vma(k)), Base: fmt.Sprintf("0x%x", base), Reach: [2]string{fmt.Sprintf("0x%x", reach[0]), fmt.Sprintf("0x%x", reach[1])}})
					}
				}
				// Any other write to a tracked register ends its tracking.
				if _, ok := derived[rtp]; op != 0 && ok && !((op == 0x09 || op == 0x0c) && rs == rtp) {
					delete(derived, rtp)
					delete(indexed, rtp)
				}
			}
			break
		}
	}
	return threats
}

// zoneInstructions decodes the words [first, last) of an ELF with the
// shared instruction index, for register effects and control facts.
func (image zoneImage) zoneInstructions(data []byte, first, last uint32) ([]InstructionObservation, error) {
	first, last = max(first, image.base), min(last, image.base+uint32(len(image.code)))
	start, end := image.fileBase+uint64(first-image.base), image.fileBase+uint64(last-image.base)
	report, err := indexInstructions(data, Recipes{Operation: "instruction_index", SourceSize: int64(len(data)), SourceSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Evidence: "zone battery",
		References: &ReferenceScan{FileRange: AddressRange{Start: fmt.Sprintf("0x%x", start), End: fmt.Sprintf("0x%x", end)}}})
	if err != nil {
		return nil, err
	}
	return report.InstructionIndex.Instructions, nil
}

// checkZoneHook checks a guarded_words .03 counter hook against the image
// it pins. The recipe has three entries: the site, whose first new word
// jumps to the stub entry, and the counter. The stub replays the displaced
// site word, loads, increments and stores the counter through $t0 at a
// $gp offset, and jumps back to the word after the site's delay slot.
func checkZoneHook(image zoneImage, recipes Recipes) ([]ZoneBatteryZone, []ZoneBatteryCheck, error) {
	type hookEntry struct {
		vma      uint32
		expected []byte
		words    []uint32
	}
	entries := map[uint32]hookEntry{}
	checks := []ZoneBatteryCheck{}
	add := func(name string, pass bool, detail string) {
		checks = append(checks, ZoneBatteryCheck{Name: name, Pass: pass, Detail: detail})
	}
	expectedOK := true
	for key, recipe := range recipes.Entries {
		vma, err := number(key)
		expected, hexErr := hex.DecodeString(recipe.ExpectedHex)
		if err != nil || hexErr != nil || vma > 0xffffffff || len(expected) != 4*len(recipe.Words) || len(expected) == 0 {
			return nil, nil, fmt.Errorf("hook entry %s needs expected bytes for exactly its words", key)
		}
		entry := hookEntry{vma: uint32(vma), expected: expected}
		for _, word := range recipe.Words {
			value, err := number(word.Hex)
			if err != nil || value > 0xffffffff {
				return nil, nil, fmt.Errorf("hook entry %s has an invalid word %q", key, word.Hex)
			}
			entry.words = append(entry.words, uint32(value))
		}
		if entry.vma < image.base || uint64(entry.vma-image.base)+uint64(len(expected)) > uint64(len(image.code)) {
			return nil, nil, fmt.Errorf("hook entry %s is outside the loaded segment", key)
		}
		if !bytes.Equal(image.code[entry.vma-image.base:entry.vma-image.base+uint32(len(expected))], expected) {
			expectedOK = false
		}
		entries[entry.vma] = entry
	}
	add("expected bytes", expectedOK, "every entry's expected bytes equal the image")
	var site, stub, counter hookEntry
	for _, entry := range entries {
		jump := entry.words[0]
		if _, target := entries[(jump&0x3ffffff)<<2|(entry.vma+4)&0xf0000000]; jump>>26 == 0x02 && target {
			if site.words != nil {
				return nil, nil, fmt.Errorf("hook recipe has more than one jumping site")
			}
			site = entry
		}
	}
	if len(entries) != 3 || site.words == nil {
		return nil, nil, fmt.Errorf("hook recipe needs exactly a site, a stub and a counter")
	}
	stub = entries[(site.words[0]&0x3ffffff)<<2|(site.vma+4)&0xf0000000]
	for vma, entry := range entries {
		if vma != site.vma && vma != stub.vma {
			counter = entry
		}
	}
	original := image.word(site.vma)
	add("site", len(site.words) == 2 && site.words[1] == image.word(site.vma+4),
		fmt.Sprintf("0x%x jumps to the stub at 0x%x and keeps its delay slot 0x%08x", site.vma, stub.vma, image.word(site.vma+4)))

	// The stub: displaced word, lw $t0,off($gp), addiu $t0,$t0,1, j back,
	// sw $t0,off($gp) in the delay slot, with $gp+off the counter.
	stubShape := len(stub.words) == 5
	offset := uint32(0)
	if stubShape {
		load, store, back := stub.words[1], stub.words[4], stub.words[3]
		offset = load & 0xffff
		stubShape = load>>16 == 0x8f88 && stub.words[2] == 0x25080001 && back>>26 == 0x02 && (back&0x3ffffff)<<2|(stub.vma+16)&0xf0000000 == site.vma+8 && store == 0xaf880000|offset
	}
	add("stub", stubShape && image.gp+uint32(int32(int16(offset))) == counter.vma,
		fmt.Sprintf("lw/addiu/sw $t0 at $gp 0x%x + 0x%x = 0x%x, counter 0x%x; returns to 0x%x", image.gp, offset, image.gp+uint32(int32(int16(offset))), counter.vma, site.vma+8))
	add("counter", len(counter.words) == 1 && counter.words[0] == 0 && !slices.ContainsFunc(counter.expected, func(b byte) bool { return b != 0 }),
		fmt.Sprintf("0x%x is guarded zero and written zero", counter.vma))

	// The displaced word now runs after the delay slot word: it must not
	// transfer control, and the two must not touch each other's registers or
	// both reach memory.
	rows, err := image.zoneInstructions(image.elf, site.vma, site.vma+8)
	if err != nil {
		return nil, nil, err
	}
	displaced, delay := rows[0].Operands, rows[1].Operands
	overlaps := func(a, b []uint32) bool {
		return slices.ContainsFunc(a, func(r uint32) bool { return slices.Contains(b, r) })
	}
	independent := rows[0].Control == nil && displaced.Status != "unsupported_or_not_modelled" && delay.Status != "unsupported_or_not_modelled" &&
		!overlaps(displaced.GPRMayWrite, slices.Concat(delay.GPRReads, delay.GPRMayWrite)) && !overlaps(delay.GPRMayWrite, displaced.GPRReads) && (rows[0].memory == nil || rows[1].memory == nil)
	add("displaced instruction", stub.words[0] == original && independent,
		fmt.Sprintf("stub replays 0x%08x; writes %v, delay slot 0x%08x reads %v writes %v", original, displaced.GPRMayWrite, image.word(site.vma+4), delay.GPRReads, delay.GPRMayWrite))

	// $t0 must be dead where the stub returns: every path from there writes
	// it before any read, inside the decoded window around the site.
	window, err := image.zoneInstructions(image.elf, site.vma-0x10000, site.vma+0x10000)
	if err != nil {
		return nil, nil, err
	}
	back := fmt.Sprintf("0x%x", site.vma+8)
	flow, err := queryRegisterFlow(window, RegisterFlowSpec{EntryVMAs: []string{back}, Queries: map[string]RegisterFlowQuery{"t0": {Kind: "reads_before_kill", Register: 8, VMA: back, Context: "normal", MaxVisitedStates: 100000}}})
	if err != nil {
		return nil, nil, err
	}
	liveness := flow.Queries["t0"]
	add("t0 dead at return", liveness.CompleteWithinAssertedScope && len(liveness.KnownFactSites) == 0,
		fmt.Sprintf("reads before a write at %v; incomplete: %v", liveness.KnownFactSites, liveness.IncompleteReasons))

	// The stub writes only $t0 and the displaced word's own destination.
	hooked := slices.Clone(image.elf)
	for _, entry := range entries {
		for i, word := range entry.words {
			binary.LittleEndian.PutUint32(hooked[image.fileBase+uint64(entry.vma-image.base)+uint64(4*i):], word)
		}
	}
	stubRows, err := image.zoneInstructions(hooked, stub.vma, stub.vma+uint32(4*len(stub.words)))
	if err != nil {
		return nil, nil, err
	}
	allowed := append([]uint32{8}, displaced.GPRMayWrite...)
	var written []uint32
	for _, row := range stubRows {
		written = append(written, row.Operands.GPRMayWrite...)
	}
	slices.Sort(written)
	written = slices.Compact(written)
	add("stub writes", !slices.ContainsFunc(written, func(r uint32) bool { return !slices.Contains(allowed, r) }),
		fmt.Sprintf("stub writes %v; allowed %v", written, allowed))

	var zones []ZoneBatteryZone
	for _, zone := range []struct {
		name  string
		entry hookEntry
		dead  bool
	}{{"stub", stub, true}, {"counter", counter, false}} {
		scanned, err := image.scanZone(zone.name, zone.entry.vma, zone.entry.vma+uint32(len(zone.entry.expected)))
		if err != nil {
			return nil, nil, err
		}
		zones = append(zones, scanned)
		add(zone.name+" zone", scanned.Clean && (!zone.dead || !scanned.FallthroughReachable), fmt.Sprintf("%d u32, %d chain, %d stride, %d branch; %s", len(scanned.U32Refs), len(scanned.ChainRefs), len(scanned.StrideThreats), len(scanned.BranchTargets), scanned.FallthroughReason))
	}
	return zones, checks, nil
}

// runZoneBattery checks a guarded_words hook recipe on the source image it
// pins: the ISO must match the recipe's size and hash, and its ELF is read
// at the recipe's ISO offset.
func runZoneBattery(recipeData []byte, source *os.File) (ZoneBatteryReport, error) {
	report := ZoneBatteryReport{Limits: "Ported checks (a), (b), (c), (d2), (h) and (i) of the historical battery; class-4 pointer slots and the informational table and density scans are not ported. Liveness holds inside the decoded window of 32768 words around the site."}
	var recipes Recipes
	decoder := json.NewDecoder(bytes.NewReader(recipeData))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&recipes); err != nil {
		return report, err
	}
	elfOffset, offsetErr := number(recipes.ISOELFOffset)
	delta, deltaErr := number(recipes.ELFVMADelta)
	if recipes.Operation != "guarded_words" || offsetErr != nil || deltaErr != nil {
		return report, fmt.Errorf("zone battery takes a guarded_words hook recipe with its ISO ELF offset and VMA delta")
	}
	info, err := source.Stat()
	if err != nil || info.Size() != recipes.SourceSize {
		return report, fmt.Errorf("source size differs from the recipe")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, source); err != nil {
		return report, err
	}
	if report.SourceSHA256 = fmt.Sprintf("%x", hash.Sum(nil)); report.SourceSHA256 != recipes.SourceSHA256 {
		return report, fmt.Errorf("source hash differs from the recipe")
	}
	// The ELF ends with its section headers.
	var header [52]byte
	if _, err := source.ReadAt(header[:], int64(elfOffset)); err != nil {
		return report, err
	}
	size := int64(binary.LittleEndian.Uint32(header[32:])) + int64(binary.LittleEndian.Uint16(header[46:]))*int64(binary.LittleEndian.Uint16(header[48:]))
	if size < 52 || size > 64<<20 {
		return report, fmt.Errorf("ELF at the recipe offset has an implausible size")
	}
	data := make([]byte, size)
	if _, err := source.ReadAt(data, int64(elfOffset)); err != nil {
		return report, err
	}
	report.ELFSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	image, err := newZoneImage(data)
	if err != nil {
		return report, err
	}
	if uint64(image.base)-image.fileBase != delta {
		return report, fmt.Errorf("ELF VMA delta differs from the recipe")
	}
	report.GP = fmt.Sprintf("0x%x", image.gp)
	if report.Zones, report.Checks, err = checkZoneHook(image, recipes); err != nil {
		return report, err
	}
	report.Status = "PASS"
	for _, check := range report.Checks {
		if !check.Pass {
			report.Status = "FAIL"
		}
	}
	return report, nil
}
