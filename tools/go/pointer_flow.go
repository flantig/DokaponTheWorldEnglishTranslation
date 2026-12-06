package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// tracePointerConsumers follows one asserted low32 origin on the shared graph.
// MAY aliases join by union; exact frame addresses survive only equal inputs.
// Corrupted or escaped spill provenance stays incomplete. Linked transfers stop
// after the real delay instruction: neither a return edge nor ABI clobbers exist.
// Stack-container witnesses require converged frame facts; interrupted work
// retains legacy events but cannot publish provisional container observations.
//
// A non-nil reach provider selects summary mode, which the graph must match
// (queryRegisterFlow's return edges). A taken direct call then adds the
// callee's events and continues with the registers its summary says may hold
// the origin at return; no register is assumed callee-saved. A jr $ra
// return reports every alias as a return_escape. Summary mode refuses what a
// displacement-relative summary cannot express: pointer arithmetic, a
// rewritten $ra or $gp, a stored stack address while spills are live, and
// spills below $sp at a call or above the frame at return. It assumes the
// callee writes the caller's frame only through an address the caller passed
// (stack_escape_unknown) or stored, and that no frame address leaked before
// the trace's root.
func tracePointerConsumers(rows []InstructionObservation, graph []registerFlowNode, roots []int, query RegisterFlowQuery, origin string, remainingWork int, reach pointerReachProvider) ([]PointerConsumerEvent, []string, int) {
	type point struct {
		node  int
		after bool
	}
	type valueState struct {
		aliases    uint32
		frameKnown uint32
		frame      [32]int32
		spills     map[int32]bool
		// Summary mode only: whether $ra holds the entry return address,
		// the frame slot it was saved to, whether a frame address was
		// stored or passed on, and the registers that may hold a frame
		// address the frame facts lost (only those, or any register once a
		// frame address leaked, can reach a spill through an unknown address).
		returnLive, returnSaved, leaked bool
		returnSlot                      int32
		tainted                         uint32
	}
	facts := make(map[point]valueState)
	queued := make(map[point]bool)
	pending := []point{}
	events := make(map[string]PointerConsumerEvent)
	containers := make(map[point][]PointerConsumerEvent)
	reasons := []string{}
	work := 0
	if query.Register == 0 {
		return []PointerConsumerEvent{}, reasons, work
	}
	for _, root := range roots {
		key := point{node: root, after: query.SeedPhase == "after"}
		facts[key] = valueState{aliases: uint32(1) << query.Register, frameKnown: uint32(1) << 29, spills: map[int32]bool{}, returnLive: reach != nil}
		queued[key] = true
		pending = append(pending, key)
	}
	// adopt takes in a callee summary's events and reasons, and returns the
	// registers that may hold the origin after it.
	adopt := func(summary pointerReach) uint32 {
		for _, event := range summary.events {
			wire, _ := json.Marshal(event)
			events[fmt.Sprintf("%08x/%s/%02d/%s", event.VMA, event.Kind, event.Register, wire)] = event
		}
		reasons = append(reasons, summary.reasons...)
		return summary.atReturn &^ 1
	}
	for first := 0; first < len(pending); first++ {
		if work == query.MaxVisitedStates {
			reasons = append(reasons, "work_limit")
			break
		}
		if work == remainingWork {
			reasons = append(reasons, "batch_work_limit")
			break
		}
		work++
		key := pending[first]
		queued[key] = false
		delete(containers, key)
		state := facts[key]
		state.spills = maps.Clone(state.spills)
		node := graph[key.node]
		row := rows[node.row]
		var emitted []PointerConsumerEvent
		stop := false
		before := state.aliases
		if !key.after {
			if row.Operands.Status == "unsupported_or_not_modelled" {
				reasons = append(reasons, "unsupported_instruction")
				stop = true
			} else {
				if row.Control != nil && row.Control.Kind == "register_jump" && before&(uint32(1)<<row.RS) != 0 {
					emitted = append(emitted, PointerConsumerEvent{Kind: "pointer_jump", Register: row.RS})
					reasons = append(reasons, "unresolved_indirect_exit")
				}
				memory := row.memory
				var loadedOrigin, reloadsReturn bool
				if memory != nil {
					baseOrigin := before&(uint32(1)<<memory.base) != 0
					valueOrigin := memory.bank == "GPR" && before&(uint32(1)<<memory.value) != 0
					addressKnown := state.frameKnown&(uint32(1)<<memory.base) != 0
					address := state.frame[memory.base] + memory.displacement
					reachesFrame := reach == nil || state.leaked || (state.frameKnown|state.tainted)&(uint32(1)<<memory.base) != 0
					if address < -8192 || address > 8192-int32(memory.width) {
						addressKnown = false
						if state.frameKnown&(uint32(1)<<memory.base) != 0 && (len(state.spills) != 0 || valueOrigin) {
							reasons = append(reasons, "stack_offset_limit")
						}
					}
					switch memory.kind {
					case "load", "store":
						if baseOrigin {
							kind := "pointee_read"
							if memory.kind == "store" {
								kind = "pointee_write"
							}
							emitted = append(emitted, PointerConsumerEvent{Kind: kind, Register: memory.base, Width: memory.width, Displacement: memory.displacement})
						}
						if !addressKnown && reachesFrame && len(state.spills) != 0 && (memory.kind == "store" || memory.kind == "load" && memory.bank == "GPR" && memory.width == 4 && !memory.merge) {
							reasons = append(reasons, "stack_alias_unknown")
						}
						// Summary mode also spills a pointer with an aligned SD or SQ,
						// whose low word holds it, and reloads it from that address.
						spillWidth := memory.width == 4 || reach != nil && memory.bank == "GPR" && (memory.width == 8 || memory.width == 16)
						spillable := addressKnown && spillWidth && !memory.merge && address%int32(max(memory.width, 1)) == 0
						start, end := address, address+int32(memory.width)
						if memory.merge && memory.width != 0 {
							start = address &^ int32(memory.width-1)
							end = start + int32(memory.width)
						}
						if memory.kind == "load" {
							loadedOrigin = spillable && memory.bank == "GPR" && state.spills[address]
							// Unsupported reloads can move origin bits out of this
							// domain; later clearing the slot cannot close that loss.
							// A wide reload must not carry another slot in its upper lanes.
							if len(state.spills) != 0 {
								for slot := range state.spills {
									// A less precise address cannot erase possible origin-bit loss.
									mayOverlap := !addressKnown && reachesFrame || addressKnown && start < slot+4 && slot < end
									supported := memory.bank == "GPR" && (memory.width == 4 && !memory.merge && (!addressKnown || address%4 == 0) || spillable && slot == address)
									if mayOverlap && !supported {
										reasons = append(reasons, "unsupported_spill_reload")
									}
								}
							}
							// Losing an exact address must not erase an earlier MAY load.
							if !addressKnown && reachesFrame && len(state.spills) != 0 && memory.bank == "GPR" && memory.width == 4 && !memory.merge {
								loadedOrigin = true
								reasons = append(reasons, "stack_alias_unknown")
							}
							// A summary takes a merging load through the origin as the read
							// of its aligned unit (the battery widens it).
							if memory.merge && (valueOrigin || baseOrigin && reach == nil) {
								reasons = append(reasons, "unsupported_origin_transfer")
								stop = true
							}
						} else {
							for slot := range state.spills {
								if addressKnown && start < slot+4 && slot < end {
									if memory.merge || address > slot || address+int32(memory.width) < slot+4 {
										reasons = append(reasons, "stack_partial_overwrite")
									} else if !valueOrigin || spillable {
										delete(state.spills, slot)
									} else {
										reasons = append(reasons, "unsupported_pointer_spill_width")
									}
								}
							}
							if valueOrigin {
								switch {
								case spillable:
									state.spills[address] = true
								case addressKnown:
									reasons = append(reasons, "unsupported_pointer_spill_width")
								default:
									emitted = append(emitted, PointerConsumerEvent{Kind: "pointer_store_escape", Register: memory.value, Width: memory.width, Displacement: memory.displacement})
									reasons = append(reasons, "pointer_store_escape")
								}
							}
						}
					default:
						if baseOrigin || len(state.spills) != 0 {
							reasons = append(reasons, "unsupported_memory_effect")
							stop = true
						}
					}
					if reach != nil && memory.kind == "store" && addressKnown {
						// The entry $ra is saved once to a frame slot; any other
						// store that may cover the slot (sq ignores the low four
						// address bits) spoils the saved copy.
						switch slot := state.returnSlot; {
						case memory.bank == "GPR" && memory.value == 31 && state.returnLive && memory.width >= 4 && !memory.merge:
							state.returnSaved, state.returnSlot = true, address
						case address&^15 < slot+4 && slot < address+int32(max(memory.width, 16)):
							state.returnSaved = false
						}
					}
					if reach != nil && memory.kind == "store" && memory.bank == "GPR" && (state.frameKnown|state.tainted)&(uint32(1)<<memory.value) != 0 {
						state.leaked = true
					}
					reloadsReturn = memory.kind == "load" && memory.bank == "GPR" && memory.value == 31 && addressKnown && state.returnSaved && address == state.returnSlot && memory.width >= 4 && !memory.merge
				}
				// A known overwrite kills only that register, never another alias.
				previousFrames, previousKnown := state.frame, state.frameKnown
				for _, destination := range row.Operands.GPRMustWrite {
					if !slices.Contains(row.Operands.IncomingPreservation, destination) {
						state.aliases &^= uint32(1) << destination
						state.frameKnown &^= uint32(1) << destination
						state.frame[destination] = 0
					}
				}
				if loadedOrigin {
					state.aliases |= uint32(1) << memory.value
				}
				if transfer := row.transfer; transfer != nil && transfer.destination != 0 {
					destination, source := uint32(1)<<transfer.destination, uint32(1)<<transfer.source
					if transfer.kind != "keep" {
						arithmetic := transfer.kind == "conditional" || transfer.kind == "offset" && transfer.displacement != 0
						switch {
						case before&source == 0:
						case reach != nil && arithmetic:
							// A summary keeps displacements from the origin itself.
							reasons = append(reasons, "pointer_arithmetic")
						default:
							state.aliases |= destination
						}
						frameKnown := previousKnown&source != 0
						frame := previousFrames[transfer.source] + transfer.displacement
						if frame < -8192 || frame >= 8192 {
							frameKnown = false
						}
						if transfer.kind == "conditional" && (previousKnown&destination == 0 || previousFrames[transfer.destination] != frame) {
							frameKnown = false
						}
						state.frameKnown &^= destination
						state.frame[transfer.destination] = 0
						if frameKnown {
							state.frameKnown |= destination
							state.frame[transfer.destination] = frame
						}
					}
				} else if memory == nil && row.Control == nil && row.transfer == nil {
					for _, register := range row.Operands.GPRReads {
						if before&(uint32(1)<<register) != 0 {
							emitted = append(emitted, PointerConsumerEvent{Kind: "provenance_loss", Register: register})
							reasons = append(reasons, "unsupported_origin_transfer")
							stop = true
						}
					}
				}
				if reach != nil {
					switch {
					case row.Control != nil && row.Control.LinkRegister != nil:
						state.returnLive = false
					case reloadsReturn:
						state.returnLive = true
					case slices.Contains(row.Operands.GPRMayWrite, 31):
						reasons = append(reasons, "ra_written")
					}
					if slices.Contains(row.Operands.GPRMayWrite, 28) {
						reasons = append(reasons, "gp_written")
					}
					if state.leaked && len(state.spills) != 0 {
						reasons = append(reasons, "stack_address_escape")
					}
					// Untracked arithmetic on a frame address may still address the
					// frame; a loaded value does not (a stored one leaked instead).
					framed := previousKnown | state.tainted
					fromFrame := slices.ContainsFunc(row.Operands.GPRReads, func(register uint32) bool {
						return framed&(uint32(1)<<register) != 0 && (memory == nil || register != memory.base)
					})
					for _, register := range row.Operands.GPRMayWrite {
						if fromFrame {
							state.tainted |= uint32(1) << register
						} else if slices.Contains(row.Operands.GPRMustWrite, register) {
							state.tainted &^= uint32(1) << register
						}
					}
					state.tainted &^= state.frameKnown | 1
				}
				state.aliases &^= 1
				state.frameKnown &^= 1
			}
		}
		live := state.aliases != 0 || len(state.spills) != 0
		if !stop && node.controller >= 0 {
			controller := rows[node.controller]
			control := controller.Control
			actualCall := control.LinkRegister != nil && (control.Kind != "conditional_branch" || node.path >= 0 && control.PossiblePaths[node.path].ConditionTaken)
			if actualCall {
				for register := uint32(4); register <= 11; register++ {
					if state.aliases&(uint32(1)<<register) != 0 {
						emitted = append(emitted, PointerConsumerEvent{Kind: "call_argument", Register: register, Target: control.Target})
					}
					if len(state.spills) != 0 && state.frameKnown&(uint32(1)<<register) != 0 {
						reasons = append(reasons, "stack_escape_unknown")
						// The historical 64-byte window bounds spill starts, not an object.
						minimum := int32(64)
						for slot := range state.spills {
							if displacement := slot - state.frame[register]; displacement >= 0 && displacement < minimum {
								minimum = displacement
							}
						}
						if minimum < 64 {
							emitted = append(emitted, PointerConsumerEvent{Kind: "stack_container_argument", Register: register, Width: 4, Displacement: minimum, Target: control.Target})
						}
					}
				}
				switch {
				case reach == nil || control.Target == nil:
					if live {
						reasons = append(reasons, "call_continuation_unmodelled")
						if control.Target == nil {
							reasons = append(reasons, "unresolved_indirect_exit")
						}
					}
					stop = true
				case live:
					// The callee's summary stands for the call. Only $sp keeps
					// its frame fact across it (the ABI restores it); spills
					// survive when they lie at or above $sp.
					if (state.frameKnown|state.tainted)&0xff0 != 0 {
						state.leaked = true // a frame address passed in $a0 to $t3
					}
					sp := state.frame[29]
					if len(state.spills) != 0 && (state.frameKnown&(1<<29) == 0 || slices.ContainsFunc(slices.Collect(maps.Keys(state.spills)), func(slot int32) bool { return slot < sp })) {
						reasons = append(reasons, "spill_below_sp")
						stop = true
					}
					if state.aliases&(1<<29) != 0 {
						reasons = append(reasons, "pointer_in_sp")
						stop = true
					}
					state.aliases = adopt(reach(*control.Target, state.aliases&^(1<<29)))
					state.tainted |= state.frameKnown &^ (1 << 29) // preserved or not, as far as we know
					state.frameKnown &= 1 << 29
					state.frame = [32]int32{}
					state.frame[29] = sp
					live = state.aliases != 0 || len(state.spills) != 0
				}
			} else if tail := control.Kind == "direct_jump" && slices.Contains(node.unknown, "out_of_scope_direct_target"); reach != nil && (tail || control.Kind == "register_jump" && controller.RS == 31) {
				// A summary's return: every alias may reach the caller, and
				// spills must lie in the frame the return releases. A jump out
				// of the window with the frame released is a tail call, whose
				// summary's return is this one.
				returned := state.aliases
				switch {
				case !tail || !live:
				case state.frameKnown&(1<<29) == 0 || state.frame[29] != 0:
					reasons = append(reasons, "out_of_scope_direct_target")
				default:
					returned = adopt(reach(*control.Target, state.aliases&^(1<<29)))
				}
				for register := uint32(1); register < 32; register++ {
					if returned&(uint32(1)<<register) != 0 {
						emitted = append(emitted, PointerConsumerEvent{Kind: "return_escape", Register: register})
					}
				}
				if live && !state.returnLive {
					reasons = append(reasons, "ra_written")
				}
				if len(state.spills) != 0 && (state.frameKnown&(1<<29) == 0 || state.frame[29] != 0 || slices.ContainsFunc(slices.Collect(maps.Keys(state.spills)), func(slot int32) bool { return slot > -4 })) {
					reasons = append(reasons, "spill_at_return")
				}
				stop = true
			} else if control.Kind == "register_jump" {
				if controller.RS == 31 {
					for _, register := range []uint32{2, 3} {
						if state.aliases&(uint32(1)<<register) != 0 {
							emitted = append(emitted, PointerConsumerEvent{Kind: "return_escape", Register: register})
						}
					}
				}
				if live {
					reasons = append(reasons, "unresolved_indirect_exit")
				}
				stop = true
			}
		}
		for _, event := range emitted {
			event.Origin, event.VMA = origin, uint32(row.VMA)
			if node.controller >= 0 {
				controller := uint32(rows[node.controller].VMA)
				event.DelayOf = &controller
				if rows[node.controller].Control.Kind == "conditional_branch" && node.path >= 0 {
					taken := rows[node.controller].Control.PossiblePaths[node.path].ConditionTaken
					event.Taken = &taken
				}
			}
			if event.Kind == "stack_container_argument" {
				containers[key] = append(containers[key], event)
				continue
			}
			wire, _ := json.Marshal(event)
			events[fmt.Sprintf("%08x/%s/%02d/%s", event.VMA, event.Kind, event.Register, wire)] = event
		}
		if len(state.spills) > 64 {
			reasons = append(reasons, "spill_slot_limit")
			stop = true
		}
		if stop || !live {
			continue
		}
		reasons = append(reasons, node.unknown...)
		for _, successor := range node.successors {
			next := point{node: successor}
			joined := state
			joined.spills = maps.Clone(state.spills)
			if old, exists := facts[next]; exists {
				joined.aliases |= old.aliases
				joined.returnLive = joined.returnLive && old.returnLive
				joined.returnSaved = joined.returnSaved && old.returnSaved && joined.returnSlot == old.returnSlot
				joined.leaked = joined.leaked || old.leaked
				joined.tainted |= old.tainted
				either := old.frameKnown | joined.frameKnown
				for register := uint32(0); register < 32; register++ {
					bit := uint32(1) << register
					if old.frameKnown&bit == 0 || joined.frameKnown&bit == 0 || old.frame[register] != joined.frame[register] {
						joined.frameKnown &^= bit
						joined.frame[register] = 0
					}
				}
				if reach != nil {
					joined.tainted |= either &^ joined.frameKnown // a frame address of unknown offset
				}
				for slot := range old.spills {
					joined.spills[slot] = true
				}
				if joined.aliases == old.aliases && joined.frameKnown == old.frameKnown && joined.frame == old.frame && maps.Equal(joined.spills, old.spills) &&
					joined.returnLive == old.returnLive && joined.returnSaved == old.returnSaved && joined.leaked == old.leaked && joined.tainted == old.tainted {
					continue
				}
			}
			if len(joined.spills) > 64 {
				reasons = append(reasons, "spill_slot_limit")
				continue
			}
			facts[next] = joined
			if !queued[next] {
				queued[next] = true
				pending = append(pending, next)
			}
		}
	}
	if !slices.Contains(reasons, "work_limit") && !slices.Contains(reasons, "batch_work_limit") && !slices.Contains(reasons, "spill_slot_limit") {
		for _, candidates := range containers {
			for _, event := range candidates {
				identity := event
				identity.Displacement, identity.Target = 0, nil
				wire, _ := json.Marshal(identity)
				key := fmt.Sprintf("%08x/%s/%02d/%s", event.VMA, event.Kind, event.Register, wire)
				if old, exists := events[key]; !exists || event.Displacement < old.Displacement {
					events[key] = event
				}
			}
		}
	}
	keys := make([]string, 0, len(events))
	for key := range events {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	ordered := make([]PointerConsumerEvent, 0, len(keys))
	for _, key := range keys {
		ordered = append(ordered, events[key])
	}
	return ordered, reasons, work
}
