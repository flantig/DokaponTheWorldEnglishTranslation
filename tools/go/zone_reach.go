package main

import (
	"fmt"
	"maps"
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
// them. The census, built once in newZoneImage, records for every word
// whether another word may transfer to it (entered): pointed when a
// 4-aligned image word's value is its address (jump tables, function
// pointers), and the lowest and highest index of a direct branch, jump or
// call to it (-1 when none). called marks the jal and link-branch targets,
// the known function entries. functions, constants and censuses memoize
// the flow queries of function, constant and census.
type zoneReaches struct {
	image              zoneImage
	rows               []InstructionObservation
	filled             []bool
	entered, pointed   []bool
	sourceLo, sourceHi []int32
	called             []bool
	memo               map[[2]uint32]pointerReach
	active             map[[2]uint32]bool
	traces             int // summaries computed, memoized or not
	functions          map[int]zoneFunction
	constants          map[[3]int]zoneConstant
	censuses           map[int]*zoneCensus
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
			rows, ok := reaches.rowsFor(first, min(first+zoneReachWindow, len(image.words)))
			if !ok {
				summary.reasons = []string{"summary_index_error"}
				break
			}
			vma := fmt.Sprintf("0x%x", target)
			reaches.active[key] = true
			reaches.traces++
			report, err := queryRegisterFlow(rows, RegisterFlowSpec{EntryVMAs: []string{vma}, Queries: map[string]RegisterFlowQuery{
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

// rowsFor returns the decoded rows of the words [first, last), decoding each
// chunk of the segment once.
func (reaches *zoneReaches) rowsFor(first, last int) ([]InstructionObservation, bool) {
	image := reaches.image
	for chunk := first / zoneReachChunk; chunk*zoneReachChunk < last; chunk++ {
		if reaches.filled[chunk] {
			continue
		}
		start := image.vma(chunk * zoneReachChunk)
		rows, err := image.zoneInstructions(image.elf, start, start+4*zoneReachChunk)
		if err != nil || len(rows) == 0 || rows[0].VMA != uint64(start) {
			return nil, false
		}
		copy(reaches.rows[chunk*zoneReachChunk:], rows)
		reaches.filled[chunk] = true
	}
	return reaches.rows[first:last], true
}

// zoneFunction is the span of words [first, last) the flow engine queries
// for the function holding a word, and the words code may enter it at.
// returnsOnly says every register jump in the span is jr $ra or a linking
// jalr, so the engine's unresolved_indirect_exit frontiers there only leave
// the function (a return, or a call whose return is an entry). rows are the
// span's decoded words as the queries see them (see function).
type zoneFunction struct {
	first, last int
	entries     []string
	returnsOnly bool
	rows        []InstructionObservation
}

// zoneFunctionReach bounds how far before a word its function's known entry
// is looked for.
const zoneFunctionReach = 8192

// function bounds the function holding word index: from the nearest known
// function entry at or before it (else zoneFunctionReach words back) to the
// next one after it, at most the engine's 32768 words. Its entries are the
// span's first word, the word after each call's delay slot (the engine does
// not model a call's return) and every word a transfer from outside the span
// or an image pointer may reach. Words no entry reaches are not part of the
// queried graph, so a span that runs long is safe; one that ends early is
// covered by the outside-transfer entries.
//
// The rows are a copy the queries alone use, changed in two ways, both sound
// for the queries run on them (reaching_defs and reads_before_kill):
//
//   - A call's taken path leaves the rows (to VMA 0, outside every image).
//     What the callee reads is its own business, not a read by the caller,
//     and the caller resumes at the word after the delay slot, which is an
//     entry: a value live there counts as entering from outside, so no
//     definition or read of the caller is lost. Without this, a call to the
//     span's own first word would run the callee's argument reads as the
//     caller's.
//   - An LWL/LWR or LDL/LDR pair on one register, with another base and
//     offsets width-1 apart (either order), loads one whole unaligned word or
//     doubleword: between them the halves write every byte, and the upper
//     bits come from the sign extension of the half that holds the top byte.
//     The result does not depend on the register's old value, so the first
//     half kills it, as a plain load does (the engine keeps a merge load's
//     read). Not when the second half is a transfer target or the first is a
//     delay slot, where a path can run one half alone.
func (reaches *zoneReaches) function(index int) (zoneFunction, bool) {
	words := reaches.image.words
	first := index
	for first > max(index-zoneFunctionReach, 0) && !reaches.called[first] {
		first--
	}
	if function, ok := reaches.functions[first]; ok && index < function.last {
		return function, function.rows != nil
	}
	last := index + 1
	for last < min(first+32768, len(words)) && !reaches.called[last] {
		last++
	}
	function := zoneFunction{first: first, last: last, returnsOnly: true}
	entered := map[int]bool{}
	for j := first; j < last; j++ {
		word := words[j]
		if _, _, links := reaches.image.branchTarget(j); (links || word>>26 == 0 && word&0x3f == 0x09) && j+2 < last {
			entered[j+2] = true
		}
		if reaches.pointed[j] || reaches.sourceLo[j] >= 0 && (int(reaches.sourceLo[j]) < first || int(reaches.sourceHi[j]) >= last) {
			entered[j] = true
		}
		if word>>26 == 0 && word&0x3f == 0x08 && word>>21&31 != 31 {
			function.returnsOnly = false
		}
	}
	entered[first] = true
	for _, j := range slices.Sorted(maps.Keys(entered)) {
		function.entries = append(function.entries, fmt.Sprintf("0x%x", reaches.image.vma(j)))
	}
	if rows, ok := reaches.rowsFor(first, last); ok && len(function.entries) <= 256 {
		function.rows = slices.Clone(rows)
	}
	pairs := map[uint32]uint32{0x22: 0x26, 0x26: 0x22, 0x1a: 0x1b, 0x1b: 0x1a}
	for j := range function.rows {
		row := &function.rows[j]
		if control := row.Control; control != nil && control.LinkRegister != nil && control.Kind != "register_jump" {
			leave := *control
			leave.PossiblePaths = slices.Clone(leave.PossiblePaths)
			for path := range leave.PossiblePaths {
				if leave.Kind != "conditional_branch" || leave.PossiblePaths[path].ConditionTaken {
					leave.PossiblePaths[path].NextAfterDelay = 0
				}
			}
			row.Control = &leave
		}
		word, next := words[first+j], words[min(first+j+1, len(words)-1)]
		rt, gap := word>>16&31, int32(int16(word))-int32(int16(next))
		width := int32(3)
		if word>>26 == 0x1a || word>>26 == 0x1b {
			width = 7
		}
		if j == 0 || j+1 == len(function.rows) || pairs[word>>26] != next>>26 || next>>16&0x3ff != word>>16&0x3ff || rt == word>>21&31 ||
			reaches.entered[first+j+1] || function.rows[j-1].Control != nil || gap != width && gap != -width {
			continue
		}
		row.Operands.GPRReads = slices.DeleteFunc(slices.Clone(row.Operands.GPRReads), func(register uint32) bool { return register == rt })
		row.Operands.IncomingPreservation = slices.DeleteFunc(slices.Clone(row.Operands.IncomingPreservation), func(register uint32) bool { return register == rt })
	}
	reaches.functions[first] = function
	return function, function.rows != nil
}

// query runs register-flow queries over the rows of function and returns
// their results, complete apart from frontiers that only leave the function.
func (reaches *zoneReaches) query(function zoneFunction, queries map[string]RegisterFlowQuery) map[string]RegisterFlowResult {
	report, err := queryRegisterFlow(function.rows, RegisterFlowSpec{EntryVMAs: function.entries, Queries: queries}, nil)
	if err != nil {
		return nil
	}
	for label, result := range report.Queries {
		result.IncompleteReasons = slices.DeleteFunc(result.IncompleteReasons, func(reason string) bool {
			return reason == "out_of_scope_direct_target" || function.returnsOnly && reason == "unresolved_indirect_exit"
		})
		report.Queries[label] = result
	}
	return report.Queries
}

// zoneConstant is a memoized constant: the value, whether it is one, and
// whether the depth limit cut it (then it is not memoized).
type zoneConstant struct {
	value   uint32
	ok, cut bool
}

// constant returns the value register holds before the word at index runs
// (or, when index is the delay slot of the call delayOf rather than -1, the
// value the call hands on, after the delay slot runs) when every
// reaching definition over the function's flow graph yields the same
// constant: lui, addi(u), daddi(u) and ori chains, add(u), dadd(u) and or of
// constants, and $gp entering the function as the image's constant $gp. A
// definition outside those forms, any other value entering at a function
// entry or call return, or an incomplete query gives no constant.
func (reaches *zoneReaches) constant(index, delayOf int, register uint32, depth int) zoneConstant {
	key := [3]int{index, delayOf, int(register)}
	switch cached, ok := reaches.constants[key]; {
	case register == 0:
		return zoneConstant{ok: true}
	case ok:
		return cached
	case depth == 8:
		return zoneConstant{cut: true}
	}
	image := reaches.image
	query := RegisterFlowQuery{Kind: "reaching_defs", Register: register, VMA: fmt.Sprintf("0x%x", image.vma(index)), Context: "any_reachable", MaxVisitedStates: 100000}
	if delayOf >= 0 {
		controller := fmt.Sprintf("0x%x", image.vma(delayOf))
		query.Context, query.DelayOf = "delay", &controller
	}
	var results map[string]RegisterFlowResult
	switch function, ok := reaches.function(index); {
	case !ok:
	case delayOf >= 0 && slices.Contains(function.rows[index-function.first].Operands.GPRMayWrite, register):
		answer := reaches.definition(index, register, depth+1)
		if !answer.cut {
			reaches.constants[key] = answer
		}
		return answer
	default:
		results = reaches.query(function, map[string]RegisterFlowQuery{"r": query})
	}
	result, ok := results["r"]
	var values []uint32
	if ok && len(result.IncompleteReasons) == 0 && (len(result.IncomingEntrySites) == 0 || register == 28) {
		if len(result.IncomingEntrySites) != 0 {
			values = append(values, image.gp)
		}
		for _, site := range result.KnownFactSites {
			definition := reaches.definition(int(site-image.base)/4, register, depth+1)
			if !definition.ok {
				values = nil
				if definition.cut {
					return definition
				}
				break
			}
			values = append(values, definition.value)
		}
	}
	answer := zoneConstant{}
	if len(values) != 0 && !slices.ContainsFunc(values, func(value uint32) bool { return value != values[0] }) {
		answer = zoneConstant{value: values[0], ok: true}
	}
	reaches.constants[key] = answer
	return answer
}

// definition evaluates the word at index as a definition of register, from
// the constants its sources hold there (see constant).
func (reaches *zoneReaches) definition(index int, register uint32, depth int) zoneConstant {
	word, row := reaches.image.words[index], reaches.rows[index]
	if !slices.Contains(row.Operands.GPRMustWrite, register) || slices.Contains(row.Operands.IncomingPreservation, register) {
		return zoneConstant{}
	}
	op, rs, rt, rd := word>>26, word>>21&31, word>>16&31, word>>11&31
	immediate := uint32(int32(int16(word)))
	source := func(register uint32) zoneConstant { return reaches.constant(index, -1, register, depth) }
	switch {
	case op == 0x0f && rt == register:
		return zoneConstant{value: word << 16, ok: true}
	case (op == 0x08 || op == 0x09 || op == 0x18 || op == 0x19) && rt == register:
		base := source(rs)
		base.value += immediate
		return base
	case op == 0x0d && rt == register:
		base := source(rs)
		base.value |= word & 0xffff
		return base
	case op == 0x00 && word>>6&31 == 0 && rd == register && slices.Contains([]uint32{0x20, 0x21, 0x25, 0x2c, 0x2d}, word&0x3f):
		left, right := source(rs), source(rt)
		switch {
		case !left.ok || !right.ok:
			return zoneConstant{cut: left.cut || right.cut}
		case word&0x3f == 0x25:
			return zoneConstant{value: left.value | right.value, ok: true}
		}
		return zoneConstant{value: left.value + right.value, ok: true}
	}
	return zoneConstant{}
}

// zoneCensus is one function's caller-saved census: the calls whose return
// reads a caller-saved register before writing it (with the register and
// the reading sites), and whether every query was complete.
type zoneCensus struct {
	violations []string
	complete   bool
}

// zoneCallerSaved are the EABI caller-saved registers the census checks:
// $at, $a0 to $a7 and $t4 to $t9. $v0 and $v1 carry return values.
var zoneCallerSaved = []uint32{1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25}

// census runs, once per function, the caller-saved census for the function
// holding word index (nil when it is oversized). The strict walk takes the
// caller-saved registers ($at, $v0, $v1, $a0 to $a7, $t4 to $t9) as dead
// after a call only when its function's census is complete and clean. That
// is a census fact, not an assumption: on every path in the function from
// the return of each of its calls, up to the next call or return, no
// register of zoneCallerSaved is read before it is written
// (reads_before_kill from the return). A function with a call that breaks
// this, or whose queries are incomplete, keeps every register across its
// calls.
func (reaches *zoneReaches) census(index int) *zoneCensus {
	function, ok := reaches.function(index)
	if !ok {
		return nil
	}
	if census, ok := reaches.censuses[function.first]; ok {
		return census
	}
	image := reaches.image
	census := &zoneCensus{complete: true}
	var returns []int
	for j := function.first; j < function.last; j++ {
		word := image.words[j]
		if _, _, links := image.branchTarget(j); (links || word>>26 == 0 && word&0x3f == 0x09) && j+2 < function.last {
			returns = append(returns, j+2)
		}
	}
	// Four returns of fifteen registers stay within the engine's 64 queries.
	for start := 0; start < len(returns); start += 4 {
		queries := map[string]RegisterFlowQuery{}
		for _, back := range returns[start:min(start+4, len(returns))] {
			for _, register := range zoneCallerSaved {
				queries[fmt.Sprintf("%d/%d", back, register)] = RegisterFlowQuery{Kind: "reads_before_kill", Register: register, VMA: fmt.Sprintf("0x%x", image.vma(back)), Context: "normal", MaxVisitedStates: 100000}
			}
		}
		results := reaches.query(function, queries)
		if results == nil {
			census.complete = false
			continue
		}
		for _, label := range slices.Sorted(maps.Keys(results)) {
			result := results[label]
			var back int
			var register uint32
			fmt.Sscanf(label, "%d/%d", &back, &register)
			if len(result.IncompleteReasons) != 0 {
				census.complete = false
			}
			if len(result.KnownFactSites) != 0 {
				census.violations = append(census.violations, fmt.Sprintf("call 0x%x (0x%08x) reads $%d at %v", image.vma(back-2), image.words[back-2], register, result.KnownFactSites))
			}
		}
	}
	reaches.censuses[function.first] = census
	return census
}
