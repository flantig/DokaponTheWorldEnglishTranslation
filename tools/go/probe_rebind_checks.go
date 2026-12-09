package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// probeRebindImage is one admitted ISO with its boot ELF as the battery
// reads it, and the stream capacity inspection of the observation table's
// code row (which also locates the stream blob for the scenario facts).
type probeRebindImage struct {
	file        *os.File
	size        int64
	sha256      string
	delta       uint32
	elf         []byte
	elfSHA256   string
	zone        zoneImage
	capacity    Inspection
	capacityErr error
}

// probeRebindBlobBase is the logical base of the stream blob: a scenario
// source at or above it lies in the blob, at the same offset from its start.
const probeRebindBlobBase = 0x4000000

// loadRebindImage reads the boot ELF at the recipe's ISO offset, maps it
// and checks the recipe's VMA delta (R7), then runs the capacity inspection.
// Gotcha: the inspection hashes the whole ISO again; its error is kept for
// the code row and the blob facts rather than refusing the image.
func loadRebindImage(file *os.File, input RegistryInput, recipe Recipes) (probeRebindImage, error) {
	image := probeRebindImage{file: file, size: input.Size, sha256: input.SHA256}
	offset, offsetErr := number(recipe.ISOELFOffset)
	delta, deltaErr := number(recipe.ELFVMADelta)
	if offsetErr != nil || deltaErr != nil {
		return image, fmt.Errorf("the hook recipe needs its ISO ELF offset and VMA delta")
	}
	var err error
	if image.elf, err = readBootELF(file, input.Size, offset); err != nil {
		return image, fmt.Errorf("the frozen image moves the executable layout (%v); the hook needs new zone research", err)
	}
	if image.zone, err = newZoneImage(image.elf); err != nil {
		return image, err
	}
	if uint64(image.zone.base)-image.zone.fileBase != delta {
		return image, fmt.Errorf("the frozen image moves the executable layout (VMA delta); the hook needs new zone research")
	}
	image.delta, image.elfSHA256 = uint32(delta), fmt.Sprintf("%x", sha256.Sum256(image.elf))
	facts := probeRebindCapacityFacts()
	image.capacity, image.capacityErr = inspect(file, nil, &Recipes{Operation: "stream_capacity_observation", SourceSize: input.Size, SourceSHA256: input.SHA256, Evidence: "rebind", ISOELFOffset: facts.ISOELFOffset, ELFVMADelta: facts.ELFVMADelta, Stream: &facts.Stream})
	return image, nil
}

// elfAt is n bytes of the ELF at a VMA, or nil outside it.
func (image probeRebindImage) elfAt(vma uint32, n int) []byte {
	at := int64(vma) - int64(image.delta)
	if at < 0 || n < 0 || at+int64(n) > int64(len(image.elf)) {
		return nil
	}
	return image.elf[at : at+int64(n)]
}

// compareRebindLayout refuses any layout move between the images (R7): the
// ISO size, the ELF header, the program headers and $gp.
func compareRebindLayout(bound, frozen probeRebindImage) error {
	headers := func(elf []byte) []byte {
		at := int(binary.LittleEndian.Uint32(elf[28:]))
		end := at + int(binary.LittleEndian.Uint16(elf[42:]))*int(binary.LittleEndian.Uint16(elf[44:]))
		return elf[min(at, len(elf)):min(end, len(elf))]
	}
	switch {
	case bound.size != frozen.size:
		return fmt.Errorf("the frozen image moves the executable layout (ISO size); the hook needs new zone research")
	case !bytes.Equal(bound.elf[:52], frozen.elf[:52]):
		return fmt.Errorf("the frozen image moves the executable layout (ELF header); the hook needs new zone research")
	case !bytes.Equal(headers(bound.elf), headers(frozen.elf)):
		return fmt.Errorf("the frozen image moves the executable layout (program headers); the hook needs new zone research")
	case bound.zone.gp != frozen.zone.gp:
		return fmt.Errorf("the frozen image moves the executable layout ($gp); the hook needs new zone research")
	}
	return nil
}

// rebindSite is the hook site: the entry whose first new word is a j.
func rebindSite(recipe Recipes) uint32 {
	entries, err := parseZoneHookEntries(recipe)
	if err != nil {
		return 0
	}
	for _, vma := range slices.Sorted(maps.Keys(entries)) {
		entry := entries[vma]
		if entry.words[0]>>26 == 2 && binary.LittleEndian.Uint32(entry.expected) != entry.words[0] {
			return vma
		}
	}
	return 0
}

// siteRebindFunction bounds the site's function on the frozen image and
// hashes it on both (codeHash); bound may be nil.
func siteRebindFunction(frozen probeRebindImage, bound *probeRebindImage, recipe Recipes) ProbeRebindFunction {
	site := rebindSite(recipe)
	start, ok := frozen.zone.functionStart(site)
	if !ok {
		return ProbeRebindFunction{}
	}
	function, _ := frozen.zone.reaches.function(int(site-frozen.zone.base) / 4)
	result := ProbeRebindFunction{Start: fmt.Sprintf("0x%x", start), End: fmt.Sprintf("0x%x", frozen.zone.vma(function.last)), FrozenHash: frozen.zone.codeHash(start)}
	if bound != nil {
		result.BoundHash = bound.zone.codeHash(start)
	}
	return result
}

// nearRebindWords counts the differing ELF words and lists each one inside
// the site's function or within 0x40 bytes of a recipe entry.
func nearRebindWords(bound, frozen probeRebindImage, recipe Recipes) (int, []ProbeRebindWord, ProbeRebindFunction) {
	function := siteRebindFunction(frozen, &bound, recipe)
	start, _ := number(function.Start)
	end, _ := number(function.End)
	entries, _ := parseZoneHookEntries(recipe)
	count, near := 0, []ProbeRebindWord{}
	for at := 0; at+4 <= min(len(bound.elf), len(frozen.elf)); at += 4 {
		old, frozenWord := binary.LittleEndian.Uint32(bound.elf[at:]), binary.LittleEndian.Uint32(frozen.elf[at:])
		if old == frozenWord {
			continue
		}
		count++
		vma := uint32(at) + frozen.delta
		reason := ""
		if uint64(vma) >= start && uint64(vma) < end {
			reason = "inside the site function " + function.Start
		}
		for _, entry := range slices.Sorted(maps.Keys(entries)) {
			if reason == "" && int64(vma) >= int64(entry)-0x40 && int64(vma) < int64(entry)+int64(len(entries[entry].expected))+0x40 {
				reason = fmt.Sprintf("within 0x40 of entry 0x%x", entry)
			}
		}
		if reason != "" {
			near = append(near, ProbeRebindWord{VMA: fmt.Sprintf("0x%x", vma), Bound: fmt.Sprintf("0x%08x", old), New: fmt.Sprintf("0x%08x", frozenWord), Near: reason})
		}
	}
	return count, near, function
}

// checkRebindHook checks every recipe entry's bytes on the image (R8), plans
// the recipe, reads each edit's state (pending exactly where the entry writes
// new bytes) and streams the would-be hook image hash. Nothing is written.
func checkRebindHook(image probeRebindImage, recipeData []byte, glyphmap []byte) (map[string]string, string, error) {
	var recipe Recipes
	if err := json.Unmarshal(recipeData, &recipe); err != nil {
		return nil, "", err
	}
	entries, err := parseZoneHookEntries(recipe)
	if err != nil {
		return nil, "", err
	}
	for _, vma := range slices.Sorted(maps.Keys(entries)) {
		if found := image.elfAt(vma, len(entries[vma].expected)); !bytes.Equal(found, entries[vma].expected) {
			return nil, "", fmt.Errorf("hook entry 0x%x differs on the frozen image: %x to %x; the ownership record forbids it; owner first", vma, entries[vma].expected, found)
		}
	}
	edits, err := plan([]Recipes{recipe}, Registry{}, glyphmap, nil)
	if err != nil {
		return nil, "", err
	}
	inspection, err := inspect(image.file, edits, nil)
	if err != nil {
		return nil, "", fmt.Errorf("hook edits differ on the frozen image: %v; the ownership record forbids it; owner first", err)
	}
	states := map[string]string{}
	for i, edit := range edits {
		want := "already patched"
		if !bytes.Equal(edit.Old, edit.New) {
			want = "pending"
		}
		if inspection.States[i] != want {
			return nil, "", fmt.Errorf("hook entry %s is %s on the frozen image; the ownership record forbids it; owner first", edit.ID, inspection.States[i])
		}
		states[edit.ID] = inspection.States[i]
	}
	digest, err := streamRebindHash(image.file, image.size, edits)
	return states, digest, err
}

// streamRebindHash is the sha256 of the image with the edits laid over it,
// streamed in 4 MiB chunks; it equals what patchCopy writes for them.
func streamRebindHash(file *os.File, size int64, edits []Edit) (string, error) {
	hasher := sha256.New()
	chunk := make([]byte, 4<<20)
	for at := int64(0); at < size; at += int64(len(chunk)) {
		data := chunk[:min(int64(len(chunk)), size-at)]
		if _, err := file.ReadAt(data, at); err != nil {
			return "", err
		}
		for _, edit := range edits {
			lo, hi := max(edit.Offset, at), min(edit.Offset+int64(len(edit.New)), at+int64(len(data)))
			if lo < hi {
				copy(data[lo-at:hi-at], edit.New[lo-edit.Offset:hi-edit.Offset])
			}
		}
		hasher.Write(data)
	}
	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}

// runRebindBattery runs the zone battery with the embedded allowlist from
// the start of the file, and sums the run as the verdict counts it.
func runRebindBattery(recipeData []byte, file *os.File) (ZoneBatteryReport, ProbeRebindBatteryRun, error) {
	if _, err := file.Seek(0, 0); err != nil {
		return ZoneBatteryReport{}, ProbeRebindBatteryRun{}, err
	}
	report, err := runZoneBattery(recipeData, probeHookAllowlistData, file)
	if err != nil {
		return report, ProbeRebindBatteryRun{}, err
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return report, ProbeRebindBatteryRun{}, err
	}
	run := ProbeRebindBatteryRun{Status: report.Status, ReportSHA256: fmt.Sprintf("%x", sha256.Sum256(append(encoded, '\n'))), Counts: countProbeZoneBattery(report), Checks: map[string]string{}}
	for _, check := range report.Checks {
		run.Checks[check.Name] = check.Status
	}
	return report, run, nil
}

// failingZoneChecks names the battery's FAIL checks.
func failingZoneChecks(report ZoneBatteryReport) string {
	var names []string
	for _, check := range report.Checks {
		if check.Status == "FAIL" {
			names = append(names, check.Name)
		}
	}
	return strings.Join(names, ", ")
}

// rebindBatteryDelta lists check status changes, findings new or gone (by
// zone, list, site, kind and base) and function hash moves of a finding
// kept, sorted. Only "function hash" lines are not review items.
func rebindBatteryDelta(bound, frozen ZoneBatteryReport) []string {
	delta := []string{}
	checks := map[string]string{}
	for _, check := range bound.Checks {
		checks[check.Name] = check.Status
	}
	for _, check := range frozen.Checks {
		if checks[check.Name] != check.Status {
			delta = append(delta, fmt.Sprintf("check %s %s to %s", check.Name, checks[check.Name], check.Status))
		}
	}
	old, current := zoneFindingKeys(bound), zoneFindingKeys(frozen)
	for key, hash := range current {
		switch previous, kept := old[key]; {
		case !kept:
			delta = append(delta, "finding new "+key)
		case previous != hash:
			delta = append(delta, fmt.Sprintf("function hash %s %s to %s", key, previous, hash))
		}
	}
	for key := range old {
		if _, kept := current[key]; !kept {
			delta = append(delta, "finding gone "+key)
		}
	}
	slices.Sort(delta)
	return delta
}

// zoneFindingKeys maps each finding of every zone to its function hash.
func zoneFindingKeys(report ZoneBatteryReport) map[string]string {
	keys := map[string]string{}
	for _, zone := range report.Zones {
		refs := map[string][]ZoneBatteryRef{"u32": zone.U32Refs, "chain": zone.ChainRefs, "summarized": zone.Summarized, "allowlisted": zone.Allowlisted, "remaining": zone.Remaining, "gp": zone.GPAccesses, "branch": zone.BranchTargets}
		for list, found := range refs {
			for _, ref := range found {
				keys[fmt.Sprintf("%s %s %s %s %s", zone.Name, list, ref.VMA, ref.Kind, ref.Target)] = ref.FunctionHash
			}
		}
		strides := map[string][]ZoneBatteryStride{"stride": zone.StrideThreats, "strict": zone.StrictStrideThreats, "cleared": zone.Cleared}
		for list, found := range strides {
			for _, stride := range found {
				keys[fmt.Sprintf("%s %s %s %s %s", zone.Name, list, stride.VMA, stride.Kind, stride.Base)] = ""
			}
		}
		for _, hit := range zone.Class4Hits {
			keys[fmt.Sprintf("%s class4 %s %s", zone.Name, hit.Slot, hit.Value)] = ""
		}
	}
	return keys
}
