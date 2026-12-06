package main

import (
	"fmt"
	"slices"
	"strings"
)

// zoneReachDepth bounds nested summaries; zoneReachWindow is the words decoded
// around a callee entry (a quarter before it), which bounds the callee and the
// tail jumps it can follow in place.
const (
	zoneReachDepth  = 16
	zoneReachWindow = 8192
	zoneReachChunk  = 8192
)

// zoneReaches holds the strict pass's call summaries for one image. A summary
// traces one register from a callee entry with tracePointerConsumers in
// summary mode, with reach itself as the provider, so summaries compose
// bottom-up. The decoded words are filled a chunk at a time, as windows need
// them. entered marks every word another word may transfer to: a direct
// branch, jump or call target, or a 4-aligned image word whose value is a
// segment address (jump tables, function pointers). called marks the jal and
// link-branch targets, the known function entries.
type zoneReaches struct {
	image   zoneImage
	rows    []InstructionObservation
	filled  []bool
	entered []bool
	called  []bool
	memo    map[[2]uint32]pointerReach
	active  map[[2]uint32]bool
	traces  int // summaries computed, memoized or not
}

// reach is the pointerReachProvider: the union of the summaries of target
// for each register in aliases. A summary cut short by a call cycle or the
// depth limit is not memoized, so a memoized summary never depends on which
// caller asked first, and the battery's results do not depend on query order.
func (reaches *zoneReaches) reach(target, aliases uint32) pointerReach {
	image := reaches.image
	var total pointerReach
	for register := uint32(1); register < 32; register++ {
		key := [2]uint32{target, register}
		if aliases&(uint32(1)<<register) == 0 {
			continue
		}
		summary, cached := reaches.memo[key]
		entry := int(target-image.base) / 4
		switch {
		case cached:
		case reaches.active[key]:
			summary.reasons = []string{"call_cycle"}
		case len(reaches.active) == zoneReachDepth:
			summary.reasons = []string{"call_depth"}
		case target < image.base || target%4 != 0 || entry >= len(image.words):
			summary.reasons = []string{"out_of_scope_direct_target"}
		default:
			first := max(entry-zoneReachWindow/4, 0)
			last := min(first+zoneReachWindow, len(image.words))
			for chunk := first / zoneReachChunk; chunk*zoneReachChunk < last; chunk++ {
				if reaches.filled[chunk] {
					continue
				}
				start := image.vma(chunk * zoneReachChunk)
				rows, err := image.zoneInstructions(image.elf, start, start+4*zoneReachChunk)
				if err != nil || len(rows) == 0 || rows[0].VMA != uint64(start) {
					summary.reasons = []string{"summary_index_error"}
					break
				}
				copy(reaches.rows[chunk*zoneReachChunk:], rows)
				reaches.filled[chunk] = true
			}
			if summary.reasons != nil {
				break
			}
			vma := fmt.Sprintf("0x%x", target)
			reaches.active[key] = true
			reaches.traces++
			report, err := queryRegisterFlow(reaches.rows[first:last], RegisterFlowSpec{EntryVMAs: []string{vma}, Queries: map[string]RegisterFlowQuery{
				"p": {Kind: "pointer_consumers", SeedPhase: "before", Register: register, VMA: vma, Context: "normal", MaxVisitedStates: 100000}}}, reaches.reach)
			delete(reaches.active, key)
			if err != nil {
				summary.reasons = []string{"summary_index_error"}
				break
			}
			result := report.Queries["p"]
			summary.reasons = result.IncompleteReasons
			for _, event := range result.Consumer.Events {
				switch event.Kind {
				case "pointee_read", "pointee_write":
					summary.events = append(summary.events, event)
				case "return_escape":
					summary.atReturn |= uint32(1) << event.Register
				}
			}
			if !slices.Contains(summary.reasons, "call_cycle") && !slices.Contains(summary.reasons, "call_depth") {
				reaches.memo[key] = summary
			}
		}
		total.events = append(total.events, summary.events...)
		total.atReturn |= summary.atReturn
		total.reasons = append(total.reasons, summary.reasons...)
	}
	slices.Sort(total.reasons)
	total.reasons = slices.Compact(total.reasons)
	return total
}

// resolveEscape decides a strict-pass escape: register holds value (exact
// unless inexact says why: see strideThreats) as
// control passes to target, or to code the walk cannot name (blocked says
// why). An accessed interval of the callee's summary that meets the zone is
// a FAIL threat; a complete summary that misses it clears the escape;
// anything else leaves it UNKNOWN with the reason. The mask says which
// registers may hold the value after a cleared call.
func (reaches *zoneReaches) resolveEscape(ref ZoneBatteryRef, target uint32, blocked, inexact string, value int64, register uint32, meets func(lo, hi int64) bool) (ZoneBatteryRef, []ZoneBatteryStride, uint32) {
	switch {
	case reaches == nil:
		return ref, nil, 0
	case blocked != "":
		ref.Reason = blocked
		return ref, nil, 0
	case inexact != "":
		ref.Reason = inexact
		return ref, nil, 0
	}
	summary := reaches.reach(target, uint32(1)<<register)
	var threats []ZoneBatteryStride
	for _, event := range summary.events {
		// Merging loads and stores touch the aligned unit; LQ, SQ, LQC2 and
		// SQC2 ignore the low four address bits.
		lo, width := value+int64(event.Displacement), int64(max(event.Width, 1))
		if form := instructionAddressForms[reaches.image.word(event.VMA)>>26]; form.Merge || form.Width == 16 {
			lo &^= width - 1
		}
		if meets(lo, lo+width-1) {
			threats = append(threats, ZoneBatteryStride{VMA: fmt.Sprintf("0x%x", event.VMA), Base: ref.Target, Reach: [2]string{fmt.Sprintf("0x%x", lo), fmt.Sprintf("0x%x", lo+width-1)},
				Word: fmt.Sprintf("0x%08x", reaches.image.word(event.VMA)), Kind: "summary"})
		}
	}
	switch {
	case len(threats) != 0:
		ref.Reason = "a summarized access meets the zone"
	case len(summary.reasons) != 0:
		ref.Reason = strings.Join(summary.reasons, ", ")
	default:
		ref.Summarized = true
	}
	return ref, threats, summary.atReturn
}
