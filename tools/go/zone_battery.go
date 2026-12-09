package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
)

// The zone battery is the Go port of the landing-zone checks the mod
// workspace ran as tools/zone_safety.py: (a) zero content, (b) u32 words
// pointing into the zone at any alignment, (c) lui/addiu chains building an
// address in it, (d2) instruction-level stride reach, (h) branch and jump
// targets, (g) class-4 pointer slots, and (i) fall-through from the word
// before it. The informational table and density scans are not ported. On
// top of the zones it checks the .03 counter hook itself: the site, the
// displaced instruction, the stub words, the counter word, $t0 liveness and
// the stub's register writes. Every check and zone is PASS, FAIL or UNKNOWN;
// the report takes the worst. It reads one image and changes nothing.

const (
	zoneMaxStride    = 512     // largest S in base+idx*S
	zoneIndexRange   = 256     // conservative largest index
	zoneStrideWindow = 80      // words walked after a base is built
	zoneOffsetCap    = 1 << 40 // offsets saturate here; reach is clamped far below it
	zoneClass4Near   = 0x800   // pointer slots valued this close to the zone are walked
	zoneClass4Window = 4000    // words walked from each slot materialisation
	zoneBootELF      = "SLPM_657.50"
)

// ZoneBatteryReport is the battery's output. The .03 verdict pins one per
// frozen release image (ProbeSequenceSpec.ZoneBattery) and accepts it only
// for the embedded hook recipe and allowlist (RecipeSHA256,
// AllowlistSHA256), the spec's release image
// (SourceSHA256) and the campaign controller's clean source revision
// (BatteryRevision); UnpinnableReason says why a report may not be pinned.
type ZoneBatteryReport struct {
	SourceSHA256     string             `json:"source_sha256"`
	RecipeSHA256     string             `json:"recipe_sha256"`
	AllowlistSHA256  string             `json:"allowlist_sha256"`
	BatteryRevision  string             `json:"battery_revision"`
	UnpinnableReason string             `json:"unpinnable_reason,omitempty"`
	ELFSHA256        string             `json:"elf_sha256"`
	GP               string             `json:"gp"`
	Zones            []ZoneBatteryZone  `json:"zones"`
	Checks           []ZoneBatteryCheck `json:"checks"`
	Status           string             `json:"status"`
	Limits           string             `json:"limits"`
}

type ZoneBatteryZone struct {
	Name           string              `json:"name"`
	Start          string              `json:"start"`
	End            string              `json:"end"`
	AllZero        bool                `json:"all_zero"`
	GlyphLikeQuads int                 `json:"glyph_like_quads"`
	U32Refs        []ZoneBatteryRef    `json:"u32_refs"`
	ChainRefs      []ZoneBatteryRef    `json:"chain_refs"`
	StrideThreats  []ZoneBatteryStride `json:"stride_threats"` // the historical walk
	// The strict walk's findings (see strideThreats). Exact and known-stride
	// accesses are StrictStrideThreats (FAIL). An index access of unknown
	// stride whose table starts above the zone is Cleared, assuming indexes
	// are not negative. An escape whose callee summary is complete and misses
	// the zone is Summarized (see resolveEscape). Every other index access and
	// escape needs a hand-checked allowlist entry (Allowlisted); the rest are
	// Remaining (UNKNOWN), each with the reason it was not summarized. A u32
	// word or class-4 slot that meets the zone only through a RAM window alias
	// joins them as kind "u32 (alias)" or "class-4 (alias)".
	StrictStrideThreats  []ZoneBatteryStride `json:"strict_stride_threats"`
	Cleared              []ZoneBatteryStride `json:"cleared"`
	Summarized           []ZoneBatteryRef    `json:"summarized"`
	Allowlisted          []ZoneBatteryRef    `json:"allowlisted"`
	Remaining            []ZoneBatteryRef    `json:"remaining"`
	Review               ZoneBatteryReview   `json:"review"`
	GPAccesses           []ZoneBatteryRef    `json:"gp_accesses"`
	BranchTargets        []ZoneBatteryRef    `json:"branch_targets"`
	Class4Hits           []ZoneBatteryClass4 `json:"class4_hits"`
	FallthroughReachable bool                `json:"fallthrough_reachable"`
	FallthroughReason    string              `json:"fallthrough_reason"`
	// Clean is the historical verdict, checks (a) to (h) with (g), as the
	// Python battery's "safe"; fall-through is separate, as there, because
	// a data zone may follow code.
	// Clean can be true while alias findings leave the zone UNKNOWN: it does
	// not mean "no findings".
	Clean bool `json:"clean"`
	// Status is PASS only when the zone is clean and every added pass finds
	// nothing; Reasons say why it is not.
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
	// RemainingOnly is set when the zone is UNKNOWN for its remaining
	// findings alone, its one reason being theirs (zoneRemainingReason):
	// the .03 verdict accepts such a zone and judges any other by its
	// status and reasons.
	RemainingOnly bool `json:"remaining_only"`
}

// ZoneBatteryReview counts the strict walk's unbounded findings.
type ZoneBatteryReview struct {
	Cleared     int `json:"cleared"`
	Summarized  int `json:"summarized"`
	Allowlisted int `json:"allowlisted"`
	Remaining   int `json:"remaining"`
	// NotCleared counts the remaining findings a record lists as reviewed
	// and not cleared; they stay in Remaining.
	NotCleared int `json:"not_cleared"`
}

// ZoneAllowlistRecord is one reviewed finding in a hook recipe's allowlist
// file (recipes/diagnostic/probe03-d2-allowlist.jsonl beside the hook
// recipe): one JSON object per line, read strictly by parseZoneAllowlist.
// It names the finding (its zone, kind, site, word and base, the base being
// the finding's target) and the code it was reviewed against: the function
// holding the site and each callee the reviewer followed (plan 4b), each
// with its hash (zoneImage.codeHash). The finding's own callee, the call or
// tail-jump target its escape names (ZoneBatteryRef.Callee), must be one of
// them when it is in the segment. A hash covers only the words from its
// address to the next call target, so code reached from there by a tail
// jump or a branch out of that range is covered only when its address is
// listed as a callee too. The verdict is "cleared" with the
// type no reach, superset only or load only, or "not cleared" with open
// path or disagreed (plan 4a, 4d). A not-cleared record says in its reason
// which path stayed open or how the reviewers disagreed, and its finding
// stays remaining, marked reviewed (ZoneBatteryRef.Review). The reviewed
// fields are provenance: their form is checked, their values are not
// compared with anything.
type ZoneAllowlistRecord struct {
	Zone     string                `json:"zone"`
	Kind     string                `json:"kind"`
	Site     string                `json:"site"`
	Word     string                `json:"word"`
	Base     string                `json:"base"`
	Function ZoneAllowlistCode     `json:"function"`
	Callees  []ZoneAllowlistCode   `json:"callees,omitempty"`
	Verdict  string                `json:"verdict"`
	Type     string                `json:"type"`
	Reviewed ZoneAllowlistReviewed `json:"reviewed"`
	Reason   string                `json:"reason"`
}

// ZoneAllowlistCode is a code address and the hash of its words a record
// was reviewed against.
type ZoneAllowlistCode struct {
	At   string `json:"at"`
	Hash string `json:"hash"`
}

// ZoneAllowlistReviewed is a record's provenance: the battery commit and
// ELF the finding was listed at, the review date and the reviewer.
type ZoneAllowlistReviewed struct {
	Commit string `json:"commit"`
	ELF    string `json:"elf"`
	Date   string `json:"date"`
	By     string `json:"by"`
}

// zoneAllowlistTypes are the verdicts a record may give and the types each
// allows, and zoneAllowlistForms the form of every other field with what a
// refusal says it must be: the one definition the battery, the review merge
// and the tests share.
var zoneAllowlistTypes = map[string][]string{zoneCleared: {"no reach", "superset only", "load only"}, zoneNotCleared: {zoneOpenPath, zoneDisagreed}}

// The verdicts and the two not-cleared types: a path that stayed open, and
// the merge's own type for two reviews that did not agree.
const (
	zoneCleared    = "cleared"
	zoneNotCleared = "not cleared"
	zoneOpenPath   = "open path"
	zoneDisagreed  = "disagreed"
)

// zoneVerdict is a record's verdict with its type. String gives the one
// written form, "cleared (no reach)", which a finding's reason or review
// and the review files show.
type zoneVerdict struct {
	Verdict, Type string
}

func (verdict zoneVerdict) String() string {
	return verdict.Verdict + " (" + verdict.Type + ")"
}

// zoneAllowlistField is one field of a record as parseZoneAllowlist checks
// its form: its name in refusals, its value and its zoneAllowlistForms key.
type zoneAllowlistField struct {
	name, value, form string
}

// zoneAllowlistKeys are the JSON names of a record's fields by nesting
// depth, as checkJSON counts it (an array is a level too): the record
// (ZoneAllowlistRecord), then its function and reviewed objects
// (ZoneAllowlistCode, ZoneAllowlistReviewed), then each callee. A record
// must name each field exactly so and once.
var zoneAllowlistKeys = map[int][]string{
	1: {"zone", "kind", "site", "word", "base", "function", "callees", "verdict", "type", "reviewed", "reason"},
	2: {"at", "hash", "commit", "elf", "date", "by"},
	3: {"at", "hash"},
}

var zoneAllowlistForms = map[string]struct {
	pattern *regexp.Regexp
	says    string
}{
	"zone":    {regexp.MustCompile(`^(?:stub|counter)$`), "stub or counter"},
	"kind":    {regexp.MustCompile(`^(?:index|u32 \(alias\)|class-4 \(alias\)|escape \([^()]+\))$`), "index, u32 (alias), class-4 (alias) or the escape's exact kind, as in escape ($a0)"},
	"address": {regexp.MustCompile(`^0x[0-9a-f]{1,8}$`), "0x and 1 to 8 lowercase hex digits"},
	"word":    {regexp.MustCompile(`^0x[0-9a-f]{8}$`), "0x and 8 lowercase hex digits"},
	"hash":    {regexp.MustCompile(`^[0-9a-f]{16}$`), "16 lowercase hex digits"},
	"commit":  {regexp.MustCompile(`^[0-9a-f]{7,40}$`), "7 to 40 lowercase hex digits"},
	"elf":     {regexp.MustCompile(`^[0-9a-f]{64}$`), "64 lowercase hex digits"},
	"date":    {regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`), "a YYYY-MM-DD date"},
	"text":    {regexp.MustCompile(`^[^\n]*\S[^\n]*$`), "text on one line"},
}

// zoneAllowanceHead finds an allowlist record left in a recipe's evidence
// in the older one-line form, which is refused: records live in the
// allowlist file.
var zoneAllowanceHead = regexp.MustCompile(`\ballow (?:index|u32|class-4|escape)\b`)

// zoneAllowanceKey is what an allowlist record matches: a finding's site,
// its exact kind ("index", "escape ($a0)", "escape (MMI operand)" and so
// on) and its base, so a record checked for one register or one base never
// covers another one escaping at the same site.
type zoneAllowanceKey struct {
	vma  uint32
	kind string
	base uint32
}

// zoneAllowance is one record as the battery compares it: the code it was
// reviewed against (the word at the site, the function holding it and the
// callees followed, each with its hash), the verdict with its type and the
// reason. allowanceStale compares the code
// with the image.
type zoneAllowance struct {
	word     uint32
	function zoneCodeHash
	callees  []zoneCodeHash
	verdict  zoneVerdict
	reason   string
}

// zoneCodeHash is a code address and the hash of its words a record was
// reviewed against.
type zoneCodeHash struct {
	vma  uint32
	hash string
}

// parseZoneAllowlist reads an allowlist file: one ZoneAllowlistRecord per
// line and no blank line; an empty file holds no records. It returns each
// zone's records by finding key. It refuses a key that is repeated or not
// exactly a field's name (zoneAllowlistKeys), and, naming the line and the
// field, an unknown or missing field, a field out of form, a verdict or a type
// outside zoneAllowlistTypes (so "cleared" with "open path" is refused), a
// record repeated in its zone, and a site or hashed address that is
// unaligned or outside the image's segment (u32 and class-4 alias findings
// may sit at any byte).
func parseZoneAllowlist(data []byte, image zoneImage) (map[string]map[zoneAllowanceKey]zoneAllowance, error) {
	allowed := map[string]map[zoneAllowanceKey]zoneAllowance{}
	if len(data) == 0 {
		return allowed, nil
	}
	outside := func(vma uint32) bool { return vma < image.base || uint64(vma-image.base)+4 > uint64(len(image.code)) }
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		refuse := func(field, format string, args ...any) error {
			return fmt.Errorf("allowlist line %d: field %s: %s", i+1, field, fmt.Sprintf(format, args...))
		}
		var record ZoneAllowlistRecord
		decoder := json.NewDecoder(strings.NewReader(line))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			return nil, fmt.Errorf("allowlist line %d: %w", i+1, err)
		}
		if _, err := decoder.Token(); err != io.EOF {
			return nil, fmt.Errorf("allowlist line %d: one JSON object per line", i+1)
		}
		// The decoder lets the last of two equal keys win and matches names
		// in any case, so a line could say "not cleared" and still read as
		// cleared; checkJSON refuses a repeated key and a key that is not
		// exactly a declared name, at every depth.
		if err := checkJSON(checkedJSON{raw: []byte(line), allObjects: true, fieldsByDepth: zoneAllowlistKeys}); err != nil {
			return nil, fmt.Errorf("allowlist line %d: %w", i+1, err)
		}
		fields := []zoneAllowlistField{
			{"zone", record.Zone, "zone"}, {"kind", record.Kind, "kind"}, {"site", record.Site, "address"}, {"word", record.Word, "word"}, {"base", record.Base, "address"},
			{"function.at", record.Function.At, "address"}, {"function.hash", record.Function.Hash, "hash"}, {"reviewed.commit", record.Reviewed.Commit, "commit"},
			{"reviewed.elf", record.Reviewed.ELF, "elf"}, {"reviewed.date", record.Reviewed.Date, "date"}, {"reviewed.by", record.Reviewed.By, "text"}, {"reason", record.Reason, "text"},
		}
		for j, callee := range record.Callees {
			fields = append(fields, zoneAllowlistField{fmt.Sprintf("callees[%d].at", j), callee.At, "address"}, zoneAllowlistField{fmt.Sprintf("callees[%d].hash", j), callee.Hash, "hash"})
		}
		for _, field := range fields {
			if form := zoneAllowlistForms[field.form]; !form.pattern.MatchString(field.value) {
				return nil, refuse(field.name, "%q is not %s", field.value, form.says)
			}
		}
		switch types, known := zoneAllowlistTypes[record.Verdict]; {
		case !known:
			return nil, refuse("verdict", "%q is not \"cleared\" or \"not cleared\"", record.Verdict)
		case !slices.Contains(types, record.Type):
			return nil, refuse("type", "%q is not a type of %s (%s)", record.Type, record.Verdict, strings.Join(types, ", "))
		}
		address := func(text string) uint32 {
			value, _ := number(text) // the form is checked above
			return uint32(value)
		}
		key := zoneAllowanceKey{address(record.Site), record.Kind, address(record.Base)}
		allowance := zoneAllowance{word: address(record.Word), function: zoneCodeHash{address(record.Function.At), record.Function.Hash},
			verdict: zoneVerdict{record.Verdict, record.Type}, reason: record.Reason}
		if outside(key.vma) || key.vma%4 != 0 && record.Kind != "u32 (alias)" && record.Kind != "class-4 (alias)" {
			return nil, refuse("site", "%s is unaligned or outside the segment", record.Site)
		}
		codes := append([]ZoneAllowlistCode{record.Function}, record.Callees...)
		for j, code := range codes {
			name := "function.at"
			if j > 0 {
				name = fmt.Sprintf("callees[%d].at", j-1)
			}
			if vma := address(code.At); outside(vma) || vma%4 != 0 {
				return nil, refuse(name, "%s is unaligned or outside the segment", code.At)
			}
			if j > 0 {
				allowance.callees = append(allowance.callees, zoneCodeHash{address(code.At), code.Hash})
			}
		}
		if allowed[record.Zone] == nil {
			allowed[record.Zone] = map[zoneAllowanceKey]zoneAllowance{}
		}
		if _, repeated := allowed[record.Zone][key]; repeated {
			return nil, refuse("site", "the %s record for %s %s base %s is repeated", record.Zone, record.Kind, record.Site, record.Base)
		}
		allowed[record.Zone][key] = allowance
	}
	return allowed, nil
}

// ZoneBatteryClass4 is a pointer slot whose value is in or near the zone,
// with the field ranges code reached through it that meet the zone.
type ZoneBatteryClass4 struct {
	Slot    string      `json:"slot"`
	Value   string      `json:"value"`
	Touched [][2]string `json:"touched_in_zone"`
}

type ZoneBatteryRef struct {
	VMA    string `json:"vma"`
	Word   string `json:"word,omitempty"`
	Target string `json:"target"`
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Summarized marks a strict-pass escape that a complete callee summary
	// clears.
	Summarized bool `json:"summarized,omitempty"`
	// Review is set on a remaining finding whose record lists it as
	// reviewed and not cleared: the record's verdict and reason.
	Review string `json:"review,omitempty"`
	// Callee is the call or tail-jump target an escape hands the zone's
	// base to (escapeAt); a record for the finding must list it. On a
	// remaining finding the battery also names the function holding the
	// site and the hashes a record carries (codeHash), so the review
	// tooling copies them from the report (zone_review.go).
	Callee       string `json:"callee,omitempty"`
	CalleeHash   string `json:"callee_hash,omitempty"`
	Function     string `json:"function,omitempty"`
	FunctionHash string `json:"function_hash,omitempty"`
}

type ZoneBatteryStride struct {
	VMA   string    `json:"vma"`
	Base  string    `json:"base"`
	Reach [2]string `json:"reach"`
	// The strict walk also records the word, the kind (exact, stride or
	// index, an index of unknown stride) and an index access's table start.
	Word  string `json:"word,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Table string `json:"table,omitempty"`
}

type ZoneBatteryCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, FAIL or UNKNOWN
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
	reaches  *zoneReaches // call summaries; nil leaves every escape UNKNOWN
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
	case loads[0].Vaddr+loads[0].Filesz > uint64(zoneCallSentinel):
		// The flow rows put their call and exit sentinels at these VMAs.
		return zoneImage{}, fmt.Errorf("zone battery requires the LOAD segment to end below the flow sentinels at 0x%x", zoneCallSentinel)
	}
	load := loads[0]
	image := zoneImage{elf: data, code: data[load.Off : load.Off+load.Filesz], base: uint32(load.Vaddr), fileBase: load.Off, gp: *layout.RegisterInfo.GlobalPointer}
	image.words = make([]uint32, len(image.code)/4)
	for i := range image.words {
		image.words[i] = binary.LittleEndian.Uint32(image.code[i*4:])
	}
	reaches := &zoneReaches{rows: make([]InstructionObservation, len(image.words)), filled: make([]bool, (len(image.words)+zoneReachChunk-1)/zoneReachChunk),
		entered: make([]bool, len(image.words)), pointed: make([]bool, len(image.words)), sourceLo: make([]int32, len(image.words)), sourceHi: make([]int32, len(image.words)),
		called: make([]bool, len(image.words)), memo: map[[2]uint32]pointerReach{}, active: map[[2]uint32]bool{},
		functions: map[int]zoneFunction{}, constants: map[[3]int]zoneConstant{}, censuses: map[int]*zoneCensus{}}
	for i := range reaches.sourceLo {
		reaches.sourceLo[i], reaches.sourceHi[i] = -1, -1
	}
	for i, word := range image.words {
		if word >= image.base && word%4 == 0 && int(word-image.base)/4 < len(image.words) {
			reaches.entered[(word-image.base)/4] = true
			reaches.pointed[(word-image.base)/4] = true
		}
		target, kind, links := image.branchTarget(i)
		if kind == "" || target < image.base || int(target-image.base)/4 >= len(image.words) {
			continue
		}
		reaches.entered[(target-image.base)/4] = true
		if at := (target - image.base) / 4; reaches.sourceLo[at] < 0 {
			reaches.sourceLo[at] = int32(i)
		}
		reaches.sourceHi[(target-image.base)/4] = int32(i)
		if links {
			reaches.called[(target-image.base)/4] = true
		}
	}
	image.reaches = reaches
	reaches.image = image
	return image, nil
}

func (image zoneImage) vma(index int) uint32 { return image.base + uint32(index*4) }

// branchTarget decodes the word at index as a direct transfer: its target,
// its kind ("j" for j and jal, "branch" for the others, including likely,
// REGIMM and coprocessor branches, or "" for any other word) and whether it
// links (jal and the linking REGIMM branches).
func (image zoneImage) branchTarget(index int) (uint32, string, bool) {
	word, va := image.words[index], image.vma(index)
	switch op, rt := word>>26, word>>16&31; {
	case op == 0x02 || op == 0x03:
		return (word&0x3ffffff)<<2 | (va+4)&0xf0000000, "j", op == 0x03
	case op >= 0x04 && op <= 0x07 || op >= 0x14 && op <= 0x17,
		op == 0x01 && (rt <= 3 || rt >= 16 && rt <= 19),
		(op == 0x10 || op == 0x11 || op == 0x12) && word>>21&31 == 8:
		return va + 4 + uint32(int32(int16(word))*4), "branch", op == 0x01 && rt >= 16
	}
	return 0, "", false
}

// word reads the little-endian word at vma, which must lie in the segment.
func (image zoneImage) word(vma uint32) uint32 {
	return binary.LittleEndian.Uint32(image.code[vma-image.base:])
}

// scanZone runs checks (a) to (i) on the VMA range [z0, z1).
func (image zoneImage) scanZone(name string, z0, z1 uint32, allowed map[zoneAllowanceKey]zoneAllowance) (ZoneBatteryZone, error) {
	if z0 < image.base || z0 >= z1 || uint64(z1-image.base) > uint64(len(image.code)) {
		return ZoneBatteryZone{}, fmt.Errorf("zone %s 0x%x..0x%x is not inside the loaded segment", name, z0, z1)
	}
	zone := ZoneBatteryZone{Name: name, Start: fmt.Sprintf("0x%x", z0), End: fmt.Sprintf("0x%x", z1), U32Refs: []ZoneBatteryRef{}, ChainRefs: []ZoneBatteryRef{}, GPAccesses: []ZoneBatteryRef{}, BranchTargets: []ZoneBatteryRef{}, Reasons: []string{}}
	content := image.code[z0-image.base : z1-image.base]
	zone.AllZero = !slices.ContainsFunc(content, func(b byte) bool { return b != 0 })
	zone.GlyphLikeQuads = glyphQuads(content)
	// The reference checks count the zone through every RAM window (meets).
	span := zoneSpan{z0, z1, true}
	// (b) any word at any byte alignment whose value points into the zone. A
	// word that meets it only through a RAM window alias is listed for review
	// (UNKNOWN, kind "u32 (alias)") instead: data such as a colour word cannot
	// be told apart from a pointer, and fold-only hits are common (README).
	numeric := zoneSpan{z0, z1, false}
	aliasRefs := []ZoneBatteryRef{}
	for at := 0; at+4 <= len(image.code); at++ {
		value := binary.LittleEndian.Uint32(image.code[at:])
		switch {
		case numeric.meets(int64(value), int64(value)):
			zone.U32Refs = append(zone.U32Refs, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.base+uint32(at)), Target: fmt.Sprintf("0x%x", value)})
		case span.meets(int64(value), int64(value)):
			aliasRefs = append(aliasRefs, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.base+uint32(at)), Word: fmt.Sprintf("0x%08x", value), Target: fmt.Sprintf("0x%x", value), Kind: "u32 (alias)"})
		}
	}
	// (c) lui chains completing inside the zone.
	var chains luiChains
	for i, word := range image.words {
		if target, _, ok := chains.step(uint64(image.vma(i)), word, word>>26, word>>21&31, word>>16&31); ok && span.meets(int64(target), int64(target)) {
			zone.ChainRefs = append(zone.ChainRefs, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.vma(i)), Target: fmt.Sprintf("0x%x", target)})
		}
	}
	// (g) class-4 pointer slots; one that meets the zone only through an alias
	// is listed for review like an alias-only u32 word. A slot whose value
	// itself meets the zone and that no code stores or loads through is that
	// u32 finding already; with touched fields it is listed as well, so
	// allowlisting the word as data cannot hide code that writes through it.
	var aliasSlots []ZoneBatteryClass4
	zone.Class4Hits, aliasSlots = image.class4(span)
	for _, slot := range aliasSlots {
		value, _ := number(slot.Value)
		if len(slot.Touched) == 0 && span.meets(int64(value), int64(value)) {
			continue
		}
		aliasRefs = append(aliasRefs, ZoneBatteryRef{VMA: slot.Slot, Word: fmt.Sprintf("0x%08x", value), Target: slot.Value, Kind: "class-4 (alias)"})
	}
	zone.StrideThreats, _ = image.strideThreats(z0, z1, false)
	strict, escapes := image.strideThreats(z0, z1, true)
	zone.StrictStrideThreats, zone.Cleared, zone.Summarized, zone.Allowlisted, zone.Remaining = []ZoneBatteryStride{}, []ZoneBatteryStride{}, []ZoneBatteryRef{}, []ZoneBatteryRef{}, []ZoneBatteryRef{}
	unbounded := []ZoneBatteryRef{}
	for _, escape := range escapes {
		if escape.Summarized {
			zone.Summarized = append(zone.Summarized, escape)
		} else {
			unbounded = append(unbounded, escape)
		}
	}
	// An index access whose table starts above the zone is cleared, assuming
	// indexes are not negative. Through the RAM windows "above" means above
	// the zone's copy in the table's own window and 32 MiB period, so a table
	// at 0x80100020 is not cleared for a zone at 0x100040. It also assumes an
	// index never carries a table past the end of that period into the next
	// copy, which a table near the end could reach when the zone's offset is
	// small. A table outside the RAM segments is compared numerically.
	zoneOffset, zoneRAM := zoneRAMOffset(int64(z0))
	for _, threat := range strict {
		table, _ := number(threat.Table)
		above := table > uint64(z1)-1
		if offset, ram := zoneRAMOffset(int64(table)); ram && zoneRAM {
			above = offset > zoneOffset+int64(z1-z0)-1
		}
		switch {
		case threat.Kind != "index":
			zone.StrictStrideThreats = append(zone.StrictStrideThreats, threat)
		case above:
			zone.Cleared = append(zone.Cleared, threat)
		default:
			unbounded = append(unbounded, ZoneBatteryRef{VMA: threat.VMA, Word: threat.Word, Target: threat.Table, Kind: "index"})
		}
	}
	unbounded = append(unbounded, aliasRefs...)
	// One allowlist record covers one finding, and it fails both ways when
	// it is stale. The two stale paths are a record that matches no finding
	// (the loop after this one) and a record whose finding is still there
	// but whose code changed (allowanceStale: the site word, the function
	// start, the function hash or a callee hash); each is a FAIL, and that
	// finding stays remaining. A finding with no record stays remaining
	// (UNKNOWN). A record must list the finding's own callee (the call or
	// tail-jump target the walk named) when it is in the segment, or it is
	// refused: the function hash alone stops at the next call target.
	//
	// No two findings share a key today: compactZoneEscapes lists each
	// escape once by site, kind and base, the strict threats are reported
	// once per site (the reported map), and an alias finding is one per byte
	// or slot. The guard below (a record matching more than one finding
	// covers none) only fails safe if a later change to the walk breaks that.
	matched := map[zoneAllowanceKey]int{}
	keys := make([]zoneAllowanceKey, len(unbounded))
	for i, finding := range unbounded {
		vma, _ := number(finding.VMA)
		base, _ := number(finding.Target)
		keys[i] = zoneAllowanceKey{uint32(vma), finding.Kind, uint32(base)}
		matched[keys[i]]++
	}
	var stale []string
	notCleared := 0
	for i, finding := range unbounded {
		key := keys[i]
		allowance, ok := allowed[key]
		if !ok || matched[key] != 1 {
			zone.Remaining = append(zone.Remaining, finding)
			continue
		}
		if reason := image.allowanceStale(key.vma, allowance); reason != "" {
			stale = append(stale, fmt.Sprintf("allowlist record %s 0x%x base 0x%x is stale: %s", key.kind, key.vma, key.base, reason))
			zone.Remaining = append(zone.Remaining, finding)
			continue
		}
		if callee, err := number(finding.Callee); err == nil && image.codeHash(uint32(callee)) != "" &&
			!slices.ContainsFunc(allowance.callees, func(code zoneCodeHash) bool { return code.vma == uint32(callee) }) {
			return zone, fmt.Errorf("allowlist record %s 0x%x base 0x%x omits the finding's callee %s: list it with its hash", key.kind, key.vma, key.base, finding.Callee)
		}
		if allowance.verdict.Verdict == zoneNotCleared {
			finding.Review = allowance.verdict.String() + ": " + allowance.reason
			zone.Remaining = append(zone.Remaining, finding)
			notCleared++
			continue
		}
		finding.Reason = allowance.verdict.String() + ": " + allowance.reason
		zone.Allowlisted = append(zone.Allowlisted, finding)
	}
	if image.reaches != nil {
		for i := range zone.Remaining {
			finding := &zone.Remaining[i]
			site, _ := number(finding.VMA)
			start, _ := image.functionStart(uint32(site) &^ 3)
			finding.Function = fmt.Sprintf("0x%x", start)
			finding.FunctionHash = image.codeHash(start)
			if callee, err := number(finding.Callee); err == nil {
				finding.CalleeHash = image.codeHash(uint32(callee))
			}
		}
	}
	zone.Review = ZoneBatteryReview{Cleared: len(zone.Cleared), Summarized: len(zone.Summarized), Allowlisted: len(zone.Allowlisted), Remaining: len(zone.Remaining), NotCleared: notCleared}
	for _, key := range slices.SortedFunc(maps.Keys(allowed), func(a, b zoneAllowanceKey) int {
		return cmp.Or(cmp.Compare(a.vma, b.vma), strings.Compare(a.kind, b.kind), cmp.Compare(a.base, b.base))
	}) {
		switch {
		case matched[key] == 0:
			stale = append(stale, fmt.Sprintf("allowlist record %s 0x%x base 0x%x matches no finding, so it is stale", key.kind, key.vma, key.base))
		case matched[key] > 1:
			zone.Reasons = append(zone.Reasons, fmt.Sprintf("allowlist record %s 0x%x base 0x%x matches %d findings, so it covers none", key.kind, key.vma, key.base, matched[key]))
		}
	}
	// The $gp-relative accesses and addresses, through the shared GP index.
	// Every row carries its computed address ($gp plus the displacement),
	// which meets folds like the other references; the access width decides.
	if image.elf != nil {
		sha := fmt.Sprintf("%x", sha256.Sum256(image.elf))
		for first := uint64(0); first < uint64(len(image.code)); first += 4 << 20 {
			last := min(first+4<<20, uint64(len(image.code)))
			report, err := indexInstructions(image.elf, Recipes{Operation: "reference_gp_index", SourceSize: int64(len(image.elf)), SourceSHA256: sha, Evidence: "zone battery",
				References: &ReferenceScan{FileRange: AddressRange{Start: fmt.Sprintf("0x%x", image.fileBase+first), End: fmt.Sprintf("0x%x", image.fileBase+last)}}})
			if err != nil {
				return zone, err
			}
			if report.GPIndex.MetadataError != "" {
				return zone, fmt.Errorf("zone %s: %s", name, report.GPIndex.MetadataError)
			}
			for _, row := range report.GPIndex.Instructions {
				if row.ComputedAddress == nil {
					continue
				}
				if address, width := *row.ComputedAddress, int64(max(instructionAddressForms[row.Opcode].Width, 1)); span.meets(int64(address), int64(address)+width-1) {
					zone.GPAccesses = append(zone.GPAccesses, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", row.VMA), Target: fmt.Sprintf("0x%x", address), Kind: row.Kind})
				}
			}
		}
	}
	// (h) direct jumps and branches (including likely, REGIMM and coprocessor
	// branches) landing inside the zone; indirect jumps are (c) and (d2). A j
	// or jal target keeps the top four bits of its own address, so from kuseg
	// code only the zone and its 32 MiB repeats in kuseg are reachable.
	for i := range image.words {
		if target, kind, _ := image.branchTarget(i); kind != "" && span.meets(int64(target), int64(target)) {
			zone.BranchTargets = append(zone.BranchTargets, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.vma(i)), Target: fmt.Sprintf("0x%x", target), Kind: kind})
		}
	}
	zone.FallthroughReachable, zone.FallthroughReason = image.fallthroughReachable(z0)
	zone.Clean = zone.AllZero && zone.GlyphLikeQuads == 0 && len(zone.U32Refs) == 0 && len(zone.ChainRefs) == 0 && len(zone.StrideThreats) == 0 && len(zone.BranchTargets) == 0 && len(zone.Class4Hits) == 0
	verdict := ProbeSegmentVerdict{Status: "PASS"}
	if !zone.Clean {
		verdict.add("FAIL", "the historical checks (a) to (h) find content or a reference")
	}
	if len(zone.StrictStrideThreats) != 0 {
		verdict.add("FAIL", "the strict stride pass reaches the zone")
	}
	if len(zone.GPAccesses) != 0 {
		verdict.add("FAIL", "a $gp-relative access or address meets the zone")
	}
	for _, reason := range stale {
		verdict.add("FAIL", reason)
	}
	if len(zone.Remaining) != 0 {
		verdict.add("UNKNOWN", fmt.Sprintf("%d %s", len(zone.Remaining), zoneRemainingReason))
	}
	if image.elf == nil {
		verdict.add("UNKNOWN", "no ELF to index the $gp-relative accesses")
	}
	zone.Status, zone.Reasons = verdict.Status, append(zone.Reasons, verdict.Reasons...)
	zone.RemainingOnly = zone.Status == "UNKNOWN" && len(zone.Reasons) == 1 && len(zone.Remaining) != 0
	return zone, nil
}

// allowanceStale says why an allowlist record no longer describes the code
// it was reviewed against, or "" when it still does: the word at its site,
// the start of the function holding the site, and the hash of that function
// and of each callee it names. Each reason ends with the image's value in
// the record's JSON form, ready to paste into a record after a recheck.
// parseZoneAllowlist has already checked that every address is inside the
// segment. Function bounds come from the image's call targets, so a new call
// into a hashed function splits it and makes the record stale, which only
// asks for a recheck. An image without flow summaries has no bounds, so its
// records are all stale.
func (image zoneImage) allowanceStale(site uint32, allowance zoneAllowance) string {
	if actual := image.word(site); actual != allowance.word {
		return fmt.Sprintf(`it names word 0x%08x but the image has "word": "0x%08x": recheck it`, allowance.word, actual)
	}
	if image.reaches == nil {
		return "the image has no function bounds to hash"
	}
	if start, _ := image.functionStart(site &^ 3); start != allowance.function.vma {
		return fmt.Sprintf(`it names function 0x%x but the site is in "function": {"at": "0x%x", "hash": "%s"}: recheck it`, allowance.function.vma, start, image.codeHash(start))
	}
	for _, callee := range allowance.callees {
		if start, _ := image.functionStart(callee.vma); start != callee.vma {
			return fmt.Sprintf(`it names callee 0x%x, not a function start; the function holding it is {"at": "0x%x", "hash": "%s"}: recheck it`, callee.vma, start, image.codeHash(start))
		}
	}
	for _, code := range append([]zoneCodeHash{allowance.function}, allowance.callees...) {
		if hash := image.codeHash(code.vma); hash != code.hash {
			return fmt.Sprintf(`it hashes 0x%x as %s but the image has {"at": "0x%x", "hash": "%s"}: recheck it`, code.vma, code.hash, code.vma, hash)
		}
	}
	return ""
}

// codeHash is the hash a record carries for the code at vma: the first 8
// bytes of the SHA-256, in hex, of the words from vma to the end of the
// function holding it, as zoneReaches.function bounds functions (up to the
// next call target). It is "" for an address that is unaligned or outside
// the segment, or without flow summaries (image.reaches). An address inside
// a function hashes too, from there to the function's end: a caller that
// needs a function start checks it with functionStart.
func (image zoneImage) codeHash(vma uint32) string {
	if image.reaches == nil || vma%4 != 0 || vma < image.base || uint64(vma-image.base)+4 > uint64(len(image.code)) {
		return ""
	}
	index := int(vma-image.base) / 4
	function, _ := image.reaches.function(index)
	sum := sha256.Sum256(image.code[4*index : 4*function.last])
	return hex.EncodeToString(sum[:8])
}

// functionStart is the start of the function holding vma, as
// zoneReaches.function bounds functions, or false for an address that is
// unaligned or outside the segment, or without flow summaries. A record's
// function and callees, and a reviewer's followed callees, must each be
// one.
func (image zoneImage) functionStart(vma uint32) (uint32, bool) {
	if image.reaches == nil || vma%4 != 0 || vma < image.base || uint64(vma-image.base)+4 > uint64(len(image.code)) {
		return 0, false
	}
	function, _ := image.reaches.function(int(vma-image.base) / 4)
	return image.vma(function.first), true
}

// glyphQuads is check (a)'s text test: the count of 2-byte steps where four
// consecutive u16 fall in the glyph ranges, the sign of a live text stream.
// As in the original, the last full quad of content is not tested.
func glyphQuads(content []byte) int {
	count := 0
	for at := 0; at < len(content)-8; at += 2 {
		glyph := func(i int) bool {
			code := binary.LittleEndian.Uint16(content[at+2*i:])
			return code >= 1 && code < 0x800 || code == 0xd012
		}
		if glyph(0) && glyph(1) && glyph(2) && glyph(3) {
			count++
		}
	}
	return count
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
// stride base. shaken says a call since the base may have changed the
// register: the call's summary did not show the value coming back in it.
type zoneOffsets struct {
	lo, hi int64
	shaken bool
}

// zoneIndex is a base plus an index register: the index's stride (0 when
// unknown) and the base's offsets.
type zoneIndex struct {
	stride  int64
	offsets zoneOffsets
}

// zoneSeed is a register holding base at word start. A $gp seed (once)
// tracks $gp for that one word only, so only what the word derives from it
// is followed.
type zoneSeed struct {
	start    int
	register uint32
	base     uint32
	once     bool
}

// zoneWalk is one walk of strideThreats from a seed: the registers derived
// from the base as offset intervals, those holding the base plus an index,
// and the scales a traced sll gives untracked registers. Every walk of one
// strideThreats call adds to the same findings. Its zoneSpan has aliases
// set in the strict pass.
type zoneWalk struct {
	zoneSpan
	image    zoneImage
	seed     zoneSeed
	base     int64
	derived  map[uint32]zoneOffsets
	indexed  map[uint32]zoneIndex
	shift    map[uint32]int64
	findings *zoneFindings
}

// zoneFindings are strideThreats' results: the threats, the escapes, and
// the access sites already listed.
type zoneFindings struct {
	threats  []ZoneBatteryStride
	escapes  []ZoneBatteryRef
	reported map[uint32]bool
}

// zoneRegisterNames are the EABI register names escape kinds use.
var zoneRegisterNames = [32]string{"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"}

// zoneValuelessSpecials are the SPECIAL functions whose register reads put
// no value anywhere the walk loses it: jr and jalr (transfers, see escapeAt),
// syscall, break, sync, slt and sltu (a 0 or 1), and the traps.
var zoneValuelessSpecials = []uint32{0x08, 0x09, 0x0c, 0x0d, 0x0f, 0x2a, 0x2b, 0x30, 0x31, 0x32, 0x33, 0x34, 0x36}

// zoneRAMSize is the EE's main RAM, and zoneRAMSegments are the 512 MiB
// segments whose windows reach it: kuseg 0x00000000 (cached), 0x20000000
// (uncached at 0x20000000, uncached accelerated at 0x30000000), kseg0
// 0x80000000 and kseg1 0xa0000000. The scratchpad at 0x70000000 is not RAM,
// and 0x40000000 to 0x7fffffff and kseg2 and kseg3 (0xc0000000 up) are
// TLB-mapped, assumed not to map onto RAM, so they are left out on purpose.
const zoneRAMSize = 32 << 20

var zoneRAMSegments = []int64{0x00000000, 0x20000000, 0x80000000, 0xa0000000}

// zoneSpan is a zone [z0, z1) as the checks test it. aliases says meets
// counts the zone through every RAM window; the historical stride walk
// leaves it off, as the recorded runs did.
type zoneSpan struct {
	z0, z1  uint32
	aliases bool
}

// zoneRAMOffset folds an address, taken mod 2^32, onto main RAM: its offset
// mod 32 MiB in the zoneRAMSegments segment holding it. ram is false
// outside those segments. It is the one fold meets and the index clearing
// rule share.
func zoneRAMOffset(address int64) (offset int64, ram bool) {
	address &= 1<<32 - 1
	segment := address &^ (1<<29 - 1)
	return (address - segment) % zoneRAMSize, slices.Contains(zoneRAMSegments, segment)
}

// meets reports whether code touching the addresses [lo, hi] may touch the
// zone. With aliases it also counts the zone's physical bytes through every
// RAM window: an address meets when, taken mod 2^32, it lies in one of
// zoneRAMSegments at an offset that is the zone's offset mod 32 MiB. So
// lui 0x2010 and lui 0xa010 reach a zone at 0x100040 as lui 0x0010 does.
//
// The fold is a sound superset: each segment folds mod 32 MiB as a whole, so
// it also counts the I/O space below 0x20000000 and any repeat of RAM past
// 32 MiB inside a window, which retail hardware and PCSX2 may or may not
// map (not settled). The wrap is exact: an interval past 2^32 is split at
// the wrap rather than counted as meeting, so a load at 0xffffffff that
// reaches physical 0 to 2 is no threat; only an interval spanning 2^32 or
// more meets by width. A zone outside the RAM segments meets numerically
// only.
func (span zoneSpan) meets(lo, hi int64) bool {
	z0, z1 := int64(span.z0), int64(span.z1)
	if lo <= z1-1 && hi >= z0 {
		return true
	}
	first, ram := zoneRAMOffset(z0)
	switch {
	// An empty interval (hi < lo, an empty reach) meets nothing. The fold
	// below would also find nothing for it; the guard says so up front.
	case !span.aliases || hi < lo || !ram:
		return false
	case hi-lo >= 1<<32:
		return true
	}
	size := z1 - z0
	start := lo & (1<<32 - 1)
	end := start + hi - lo
	// The second part is empty unless the interval wraps past 2^32.
	parts := [2][2]int64{{start, min(end, 1<<32-1)}, {0, end - 1<<32}}
	for _, part := range parts {
		for _, window := range zoneRAMSegments {
			from, to := max(part[0], window), min(part[1], window+1<<29-1)
			if from > to {
				continue
			}
			if to-from+1 >= zoneRAMSize {
				return true
			}
			// The offsets mod 32 MiB run from at to at+(to-from), below 64
			// MiB, and a zone that crosses a 32 MiB boundary also has a copy
			// one period down, so three copies cover every meeting.
			at, _ := zoneRAMOffset(from)
			for _, zone := range [3]int64{first - zoneRAMSize, first, first + zoneRAMSize} {
				if at <= zone+size-1 && at+to-from >= zone {
					return true
				}
			}
		}
	}
	return false
}

// escaping reports whether code the walk cannot follow could reach the zone
// through register: at any 16-bit displacement from a tracked value, and
// across the index range from an indexed one.
func (walk *zoneWalk) escaping(register uint32) bool {
	const limit = 0x8000 + zoneIndexRange*zoneMaxStride
	b := walk.base
	if register == 0 {
		return false
	}
	if offsets, ok := walk.derived[register]; ok {
		return walk.meets(b+offsets.lo-0x8000, b+offsets.hi+0x7fff)
	}
	index, ok := walk.indexed[register]
	switch {
	case !ok:
		return false
	case index.stride > 0:
		return walk.meets(b+index.offsets.lo-0x8000, b+index.offsets.hi+0x7fff+zoneIndexRange*index.stride)
	}
	return walk.meets(b+index.offsets.lo-0x8000-limit, b+index.offsets.hi+0x7fff+limit)
}

// escapeOperands lists the word at k as an escape of kind for each of
// registers that could reach the zone: the word reads it into something the
// walk does not follow.
func (walk *zoneWalk) escapeOperands(k int, kind string, registers ...uint32) {
	for _, register := range registers {
		if walk.escaping(register) {
			walk.escape(k, "escape ("+kind+" $"+zoneRegisterNames[register]+")", "")
		}
	}
}

// escapeTracked lists the word at site as an escape, for reason, of every
// register escapes accepts (usually walk.escaping, the registers that could
// reach the zone): the walk stops following what they hold there.
func (walk *zoneWalk) escapeTracked(site int, reason string, escapes func(register uint32) bool) {
	for register := uint32(1); register < 32; register++ {
		if escapes(register) {
			walk.escape(site, "escape ($"+zoneRegisterNames[register]+")", reason)
		}
	}
}

// escape lists the word at site as an escape of kind from the walk's base.
func (walk *zoneWalk) escape(site int, kind, reason string) {
	walk.findings.escapes = append(walk.findings.escapes, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", walk.image.vma(site)), Word: fmt.Sprintf("0x%08x", walk.image.words[site]),
		Target: fmt.Sprintf("0x%x", walk.seed.base), Kind: kind, Reason: reason})
}

// escapeAt hands the tracked registers on to the code the transfer at site
// reaches (after its delay slot; a syscall's at once). Each register but
// $gp, $sp and $ra that could reach the zone escapes, unless the target's
// summary clears it (resolveEscape); $gp holds the image's constant $gp,
// whose accesses the strict pass seeds everywhere, and $sp and $ra hold no
// base. After a call that returns, a cleared register keeps its exact value
// where the summary shows it coming back, and is dropped where it shows it
// gone; any other tracked register may have changed (shaken). Where the
// census shows the caller-saved registers dead after the call, the walk
// drops them.
func (walk *zoneWalk) escapeAt(site int, syscall bool) {
	image, words, from := walk.image, walk.image.words, walk.seed
	target, kind, links := image.branchTarget(site)
	returns := links || words[site]&0xfc00003f == 0x09
	blocked := ""
	switch {
	case syscall:
		blocked = "syscall"
	case kind == "":
		blocked = "indirect transfer"
	}
	// straight: no other path can join the walked words before the site.
	// The walked value is exact when every path reaching the site runs the
	// walked words from the base in order. A path can only join them at a
	// word another word may transfer to, so none may follow the base.
	// Between the base and the site there may be no jump, syscall or
	// exception return (the word after a jump starts a new path), no
	// always-taken branch and no likely branch (its delay slot is skipped
	// when not taken). A call that returns is allowed, as its return comes
	// back to the next word: what the callee may change is marked shaken.
	// An ordinary conditional branch is allowed: its taken path leaves the
	// walked words, and a path can come back into them only at a transfer
	// target, which is refused above, so every path that reaches the site
	// still ran the walked words in order. When the walk cannot say, the
	// value may still be one constant on every path over the function's flow
	// graph (zoneReaches.constant).
	straight := image.reaches != nil
	start := from.start
	if from.once {
		start++ // $gp is the same on every path into its word
	}
	for j := start; straight && j <= min(site+1, len(words)-1); j++ {
		word := words[j]
		op, rs, rt := word>>26, word>>21&31, word>>16&31
		_, kind, links := image.branchTarget(j)
		conditional := kind == "branch" && !links && (op == 0x04 && rs != rt || op == 0x05 || op == 0x06 && rs != 0 || op == 0x07 ||
			op == 0x01 && (rt == 0 || rt == 1 && rs != 0) || op >= 0x10 && op <= 0x12 && rt <= 1)
		call := links || op == 0 && word&0x3f == 0x09
		transfers := kind != "" && !conditional && !call || op == 0 && slices.Contains([]uint32{0x08, 0x0c, 0x0d}, word&0x3f) || word == 0x42000018
		straight = !(j < site && transfers) && !image.reaches.entered[j]
	}
	shake := func(register uint32) {
		if offsets, ok := walk.derived[register]; ok && returns {
			offsets.shaken = true
			walk.derived[register] = offsets
		}
	}
	type returned struct {
		register uint32
		offsets  zoneOffsets
	}
	var back []returned
	for register := uint32(1); register < 32; register++ {
		offsets, tracked := walk.derived[register]
		if _, indexed := walk.indexed[register]; register == 28 || register == 29 || register == 31 || !tracked && !indexed {
			continue
		}
		if !walk.escaping(register) {
			shake(register)
			continue
		}
		inexact := ""
		switch {
		case !tracked:
			inexact = "an index value"
		case offsets.lo != offsets.hi || offsets.lo <= -zoneOffsetCap || offsets.lo >= zoneOffsetCap:
			inexact = "a value range"
		case offsets.shaken:
			inexact = zoneCallBetweenReason
		case !straight:
			inexact = zoneControlFlowReason
		}
		ref := ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", image.vma(site)), Word: fmt.Sprintf("0x%08x", words[site]), Target: fmt.Sprintf("0x%x", from.base), Kind: "escape ($" + zoneRegisterNames[register] + ")"}
		if kind == "j" || links {
			ref.Callee = fmt.Sprintf("0x%x", target)
		}
		value := walk.base + offsets.lo
		if inexact != "" && blocked == "" && image.reaches != nil {
			if argument := image.reaches.constant(site+1, site, register, 0); argument.ok {
				inexact, value = "", int64(argument.value)
			}
		}
		ref, hits, mask := image.reaches.resolveEscape(ref, target, blocked, inexact, value, register, walk.meets)
		for _, hit := range hits {
			if vma, _ := number(hit.VMA); !walk.findings.reported[uint32(vma)] {
				walk.findings.reported[uint32(vma)] = true
				walk.findings.threats = append(walk.findings.threats, hit)
			}
		}
		if len(hits) != 0 {
			continue
		}
		// A cleared value comes back where its summary says; the walk then
		// follows it there: exact when the escape was, else as the range or
		// shaken value it was. An index value is followed only in place.
		carried := offsets
		if inexact == "" {
			carried = zoneOffsets{lo: value - walk.base, hi: value - walk.base}
		}
		for other := uint32(1); ref.Summarized && other < 32; other++ {
			if mask&(uint32(1)<<other) == 0 || other == register {
				continue
			}
			if _, ok := walk.indexed[other]; ok || !tracked {
				ref.Summarized, ref.Reason = false, "the value returns in another register with an index"
				break
			}
			back = append(back, returned{other, carried})
		}
		switch {
		case !returns:
		case ref.Summarized && mask&(uint32(1)<<register) != 0 && tracked:
			walk.derived[register] = carried
		case ref.Summarized && mask&(uint32(1)<<register) == 0:
			delete(walk.derived, register)
			delete(walk.indexed, register)
		default:
			shake(register)
		}
		walk.findings.escapes = append(walk.findings.escapes, ref)
	}
	if returns && image.reaches != nil {
		if census := image.reaches.census(site); census != nil && census.complete && len(census.violations) == 0 {
			for _, register := range zoneCallerSaved {
				delete(walk.derived, register)
				delete(walk.indexed, register)
			}
			back = slices.DeleteFunc(back, func(value returned) bool { return slices.Contains(zoneCallerSaved, value.register) })
		}
	}
	for _, value := range back {
		if old, ok := walk.derived[value.register]; ok {
			walk.derived[value.register] = zoneOffsets{lo: min(old.lo, value.offsets.lo), hi: max(old.hi, value.offsets.hi), shaken: old.shaken}
		} else {
			walk.derived[value.register] = value.offsets
		}
	}
}

// strideThreats is check (d2). For every base B a lui with an addiu or ori
// on the same register builds within 8 words, with B inside the reach
// window [z0-0x8000-S*N, z1+0x8000), it walks the next 80 words tracking
// registers derived from B as offset intervals: addiu shifts an interval,
// addu with an index register makes an indexed access of stride S from a
// traced sll (unknown stride reaches 0x8000 either way), and every load or
// store through a tracked register reaches B plus its offset. Any reach
// that meets the zone is a threat. jr $ra ends the walk. Without strict the
// decode is the original's, including its quirks (the jr test reads only
// the function field and rs, andi adds like addiu, only the GPR byte to
// word loads and stores count, without their width), so verdicts match the
// recorded battery runs.
//
// The strict walk is what PASS needs. Every lui is a base (high<<16, so a
// lui followed directly by a load or store is seen) and so is $gp at every
// word that reads it, with no reach window; it walks 80 words from the
// base. jr $ra is opcode-checked and its delay slot runs; addi, addiu,
// daddi, daddiu and ori carry a base into any register (ori as the range
// [x, x+imm] unless exact); add, addu, dadd, daddu and or propagate, and sll
// by 0 copies; slt, slti, sltiu and andi (below 0x10000) end it; every load
// and store form of instructionAddressForms counts with its width; a write
// ends an earlier sll scale. Each access is listed once, with its kind:
// exact, stride, or index (stride unknown, with its table start, which
// scanZone clears when it is above the zone). A base that could meet the
// zone at some 16-bit displacement (plus the index range, for an indexed
// base) escapes when it is read by an MMI word or by any other word that
// writes something the walk does not follow (an unmodelled operand: other
// shifts, xori, subtraction, HI and LO, coprocessor moves, merge loads), is
// stored to memory (a spill among them; the walk does not follow a reload),
// is in $v0, $v1, $s0 to $s7 or $fp at a return (no callee-saved
// convention is assumed), is ended by a word a forward branch skips,
// or is in a register as a call, a jump or branch out of the walked words,
// an indirect jump or a syscall hands it on (see escapeAt); each site, kind
// and base is returned once. The walk is linear: at a word a forward branch
// skips, a changed offset or index range widens to cover the value the path
// around it brings, and a value a loop (a backward branch or jump to an
// earlier walked word) changes, other than by an identity write, escapes at
// the backward branch from any base, as unbounded passes can stride from
// any base into the zone. What a walk still tracks escapes at its last word
// when its window or the image runs out before a jr $ra, and at an eret,
// which ends the walk; a jr $ra or eret that a forward branch skips does not end it.
//
// Known limits, both conservative (more findings, never fewer): a register
// a call's census drops (dead after the return) inside a range a forward
// branch skips escapes as ended there, though the census already covers
// the join when the return reaches it; and after an unconditional exit (a
// j out of the walk, a jr other than $ra, an always-taken branch out) the
// walk keeps the stale values into the next words, so a later loop or
// window escape can repeat a value already escaped at the exit.
func (image zoneImage) strideThreats(z0, z1 uint32, strict bool) ([]ZoneBatteryStride, []ZoneBatteryRef) {
	findings := &zoneFindings{threats: []ZoneBatteryStride{}, escapes: []ZoneBatteryRef{}, reported: map[uint32]bool{}}
	const limit = 0x8000 + zoneIndexRange*zoneMaxStride
	words := image.words
	var seeds []zoneSeed
	reachLo, reachHi := z0-0x8000-zoneMaxStride*zoneIndexRange, z1+0x8000
	for i, word := range words {
		op, rs, rt := word>>26, word>>21&31, word>>16&31
		switch {
		case strict && op == 0x0f:
			seeds = append(seeds, zoneSeed{start: i + 1, register: rt, base: word << 16})
		case strict && op != 0x02 && op != 0x03 && (rs == 28 || op == 0 && rt == 28):
			seeds = append(seeds, zoneSeed{start: i, register: 28, base: image.gp, once: true})
		case !strict && op == 0x0f:
			for j := i + 1; j < min(i+9, len(words)); j++ {
				pair := words[j]
				if op := pair >> 26; op != 0x09 && op != 0x0d || pair>>21&31 != rt || pair>>16&31 != rt {
					continue
				}
				if base := luiAddress(word&0xffff, pair>>26, pair); base >= reachLo && base < reachHi {
					seeds = append(seeds, zoneSeed{start: j + 1, register: rt, base: base})
					break
				}
			}
		}
	}
	for _, from := range seeds {
		walk := &zoneWalk{zoneSpan: zoneSpan{z0, z1, strict}, image: image, seed: from, base: int64(from.base), derived: map[uint32]zoneOffsets{from.register: {}},
			indexed: map[uint32]zoneIndex{}, shift: map[uint32]int64{}, findings: findings}
		// indexed holds the stride a traced sll gives an index added to a base
		// (0 when unknown) and, in the strict walk, the base's own offsets,
		// which the historical walk drops.
		b, derived, indexed, shift, reported := walk.base, walk.derived, walk.indexed, walk.shift, findings.reported
		last, call, ret, ended := min(from.start+zoneStrideWindow-1, len(words)), -2, -2, false
		var skips [][2]int // the word ranges forward branches in the walk skip
		// A backward branch or jump to an earlier walked word runs the words
		// from its target again with what they left in the registers; from
		// the first such target the walk notes the last word that changed
		// each register's tracked value.
		loopFrom, changed := len(words), map[uint32]int{}
		if strict {
			last = min(from.start+zoneStrideWindow, len(words))
			for j := from.start; j < last; j++ {
				if target, kind, links := image.branchTarget(j); kind != "" && !links && target >= image.vma(from.start) && target <= image.vma(j) {
					loopFrom = min(loopFrom, int(target-image.base)/4)
				}
			}
		}
		for k := from.start; k < last; k++ {
			w := words[k]
			op, rs, rtp := w>>26, w>>21&31, w>>16&31
			function, rd, sa := w&0x3f, w>>11&31, w>>6&31
			imm := int64(int16(w))
			// A word a forward branch skips (see skips below) keeps what it
			// changes in a tracked register only alongside the value from
			// before it, which the path around it brings to the target.
			skipped := slices.ContainsFunc(skips, func(skip [2]int) bool { return skip[0] <= k && k < skip[1] })
			// jr $ra ends the walk after its delay slot and eret (the R5900's
			// exception return, with no delay slot) at once, unless a forward
			// branch skips the word: the path around it goes on from the
			// branch target, so the walk does too.
			switch {
			case strict && op == 0x00 && function == 0x08 && rs == 31:
				ret = k
				if !skipped {
					last, ended = min(last, k+2), true
				}
			case strict && w == 0x42000018:
				walk.escapeTracked(k, "the walk cannot follow 0x42000018", walk.escaping)
				if !skipped {
					last, ended = k+1, true
				}
			case !strict && function == 0x08 && rs == 31:
				last = k // the historical test, which reads no opcode
				continue
			}
			var held []uint32
			var heldDerived map[uint32]zoneOffsets
			var heldIndexed map[uint32]zoneIndex
			for register := uint32(1); skipped && register < 32; register++ {
				if walk.escaping(register) {
					held = append(held, register)
				}
			}
			if skipped || k >= loopFrom {
				heldDerived, heldIndexed = maps.Clone(derived), maps.Clone(indexed)
			}
			_, rsDerived := derived[rs]
			_, rtDerived := derived[rtp]
			_, rtIndexed := indexed[rtp]
			form := instructionAddressForms[op]
			// LL, LLD, SC and SCD are not in the address-form table, but LL
			// and LLD load rt and SC and SCD store it (and then write a
			// success flag to it).
			switch {
			case strict && (op == 0x30 || op == 0x34):
				form = instructionAddressForm{Kind: "load", ValueBank: "GPR", Width: 4}
			case strict && (op == 0x38 || op == 0x3c):
				form = instructionAddressForm{Kind: "store", ValueBank: "GPR", Width: 4}
			}
			if strict && (op == 0x34 || op == 0x3c) {
				form.Width = 8
			}
			memory := op == 0x1a || op == 0x1b || op >= 0x20 && op <= 0x2b || op == 0x2e
			if strict {
				memory = form.Kind == "load" || form.Kind == "store"
			}
			switch {
			case op == 0x00 && (function == 0x20 || function == 0x21 || function == 0x2d || strict && (function == 0x2c || function == 0x25)):
				// add, addu, daddu; strictly also dadd and or.
				switch {
				case rsDerived && rtDerived && rs != rd && rtp != rd:
					sum := zoneOffsets{lo: derived[rs].lo + derived[rtp].lo, hi: derived[rs].hi + derived[rtp].hi}
					derived[rd] = zoneOffsets{lo: max(-zoneOffsetCap, min(sum.lo, zoneOffsetCap)), hi: max(-zoneOffsetCap, min(sum.hi, zoneOffsetCap)), shaken: derived[rs].shaken || derived[rtp].shaken}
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
					index := zoneIndex{stride: stride}
					if strict && rsDerived {
						index.offsets = derived[rs]
					} else if strict {
						index.offsets = derived[rtp]
					}
					delete(derived, rd)
					indexed[rd] = index
				default:
					delete(derived, rd)
					delete(indexed, rd)
				}
			case op == 0x00 && function == 0x00: // sll, saturating before the shift
				shifted := func(x int64) int64 {
					if bound := int64(zoneOffsetCap) >> sa; x > bound || x < -bound {
						return max(-zoneOffsetCap, min(x, zoneOffsetCap))
					}
					return x << sa
				}
				_, rdDerived := derived[rd]
				switch {
				case strict && sa == 0 && rtDerived:
					derived[rd] = derived[rtp] // sign-extends a 32-bit value: a copy
					delete(indexed, rd)
				case strict && sa == 0 && rtIndexed:
					indexed[rd] = indexed[rtp]
					delete(derived, rd)
				case strict && (rtDerived || rtIndexed):
					walk.escapeOperands(k, zoneUnmodelledOperand, rtp)
					delete(derived, rd)
					delete(indexed, rd)
				case rdDerived && rtDerived:
					derived[rd] = zoneOffsets{lo: shifted(derived[rtp].lo), hi: shifted(derived[rtp].hi)}
				case rdDerived:
					delete(derived, rd)
				case !rtDerived:
					scale, ok := shift[rtp]
					if !ok {
						scale = 1
					}
					shift[rd] = shifted(scale)
				}
			case op == 0x00:
				if strict && !slices.Contains(zoneValuelessSpecials, function) {
					walk.escapeOperands(k, zoneUnmodelledOperand, rs, rtp)
				}
				delete(derived, rd)
				delete(indexed, rd)
			case !strict && (op == 0x09 || op == 0x0c) && rtDerived && rs == rtp:
				// The historical walk also adds an andi immediate.
				derived[rtp] = zoneOffsets{lo: derived[rtp].lo + imm, hi: derived[rtp].hi + imm}
			case !strict && (op == 0x09 || op == 0x0c):
				delete(derived, rtp)
				delete(indexed, rtp)
			case strict && (op == 0x08 || op == 0x09 || op == 0x0d || op == 0x18 || op == 0x19):
				// addi, addiu, daddi, daddiu and ori, into any register.
				offsets, tracked := derived[rs]
				index, wasIndexed := indexed[rs]
				delete(derived, rtp)
				delete(indexed, rtp)
				switch {
				case tracked && op == 0x0d && offsets.lo == offsets.hi && (b+offsets.lo)&0xffff == 0:
					derived[rtp] = zoneOffsets{lo: offsets.lo + int64(w&0xffff), hi: offsets.lo + int64(w&0xffff), shaken: offsets.shaken}
				case tracked && op == 0x0d:
					derived[rtp] = zoneOffsets{lo: offsets.lo, hi: offsets.hi + int64(w&0xffff), shaken: offsets.shaken} // x|i lies in [x, x+i]
				case tracked:
					derived[rtp] = zoneOffsets{lo: offsets.lo + imm, hi: offsets.hi + imm, shaken: offsets.shaken}
				case wasIndexed:
					indexed[rtp] = zoneIndex{index.stride, zoneOffsets{lo: index.offsets.lo + imm, hi: index.offsets.hi + imm}}
				}
			case memory:
				var reach *[2]int64
				if offsets, ok := derived[rs]; ok {
					reach = &[2]int64{max(b+imm+offsets.lo, b-limit), min(b+imm+offsets.hi, b+limit)}
				} else if index, ok := indexed[rs]; ok && index.stride != 0 {
					o := index.offsets
					reach = &[2]int64{b + o.lo + imm, b + o.hi + imm + zoneIndexRange*index.stride}
				} else if ok {
					o := index.offsets
					reach = &[2]int64{max(b+o.lo+imm-0x8000, b+o.lo-0x8000), min(b+o.hi+imm+0x8000, b+o.hi+0x8000)}
				}
				if reach != nil && strict {
					reach[1] += int64(max(form.Width, 1)) - 1
				}
				// The strict pass lists each access once; the historical walk
				// keeps its repeats, as the recorded runs counted them.
				if reach != nil && walk.meets(reach[0], reach[1]) && !(strict && reported[image.vma(k)]) {
					reported[image.vma(k)] = true
					threat := ZoneBatteryStride{VMA: fmt.Sprintf("0x%x", image.vma(k)), Base: fmt.Sprintf("0x%x", from.base), Reach: [2]string{fmt.Sprintf("0x%x", reach[0]), fmt.Sprintf("0x%x", reach[1])}}
					if strict {
						threat.Word, threat.Kind = fmt.Sprintf("0x%08x", w), "exact"
						if index, ok := indexed[rs]; ok && index.stride != 0 {
							threat.Kind = "stride"
						} else if ok {
							threat.Kind, threat.Table = "index", fmt.Sprintf("0x%x", b+index.offsets.lo+imm)
						}
					}
					findings.threats = append(findings.threats, threat)
				}
				// A load ends what rt held, but a merge load (LWL, LWR, LDL,
				// LDR) keeps part of it, which the walk does not model. A
				// stored value (a spill to the stack among them) leaves the
				// registers the walk follows, and a later reload or a callee
				// may read it back, so it escapes at the store.
				switch {
				case !strict || form.ValueBank != "GPR":
				case form.Kind == "load":
					if form.Merge {
						walk.escapeOperands(k, zoneUnmodelledOperand, rtp)
					}
					delete(derived, rtp)
					delete(indexed, rtp)
				case form.Kind == "store":
					walk.escapeOperands(k, zoneStoredOperand, rtp)
					if op == 0x38 || op == 0x3c { // SC and SCD then write a flag to rt
						delete(derived, rtp)
						delete(indexed, rtp)
					}
				}
			case strict && op == 0x1c:
				// MMI words are not modelled: a tracked operand that could
				// reach the zone escapes.
				walk.escapeOperands(k, "MMI operand", rs, rtp)
				delete(derived, rd)
				delete(indexed, rd)
			case strict && op >= 0x10 && op <= 0x12 && rs >= 4 && rs <= 6:
				// A move to a coprocessor register (MTC, DMTC, CTC).
				walk.escapeOperands(k, zoneUnmodelledOperand, rtp)
			case strict && (op >= 0x0a && op <= 0x0f || op >= 0x10 && op <= 0x12 && rs <= 2):
				// slti, sltiu, andi, xori, lui, and coprocessor moves to rt. An
				// xori result can still be near the base.
				if op == 0x0e {
					walk.escapeOperands(k, zoneUnmodelledOperand, rs)
				}
				delete(derived, rtp)
				delete(indexed, rtp)
			}
			if !strict {
				// Any other write to a tracked register ends its tracking.
				if _, ok := derived[rtp]; op != 0 && ok && !((op == 0x09 || op == 0x0c) && rs == rtp) {
					delete(derived, rtp)
					delete(indexed, rtp)
				}
				continue
			}
			// Once the word has read its sources, a write ends what an earlier
			// sll said about the register's scale (the historical walk keeps
			// it, so an andi-bounded index shifted in a loop looked ever wider).
			switch {
			case op == 0x00 && function != 0x00, op == 0x1c:
				delete(shift, rd)
			case op >= 0x08 && op <= 0x0f, op == 0x18, op == 0x19, op >= 0x10 && op <= 0x12 && rs <= 2, form.Kind == "load" && form.ValueBank == "GPR", op == 0x38, op == 0x3c:
				delete(shift, rtp)
			}
			if syscall := op == 0x00 && function == 0x0c; k == call+1 || syscall {
				site := call
				if syscall {
					site = k
				}
				walk.escapeAt(site, syscall)
			}
			// A base still tracked at a return in $v0 or $v1, or in $s0 to $s7
			// or $fp (the walk assumes no callee-saved convention), reaches
			// the caller, which no walk follows.
			if k == ret+1 {
				walk.escapeTracked(ret, zoneReturnedReason, func(register uint32) bool {
					return (register == 2 || register == 3 || register >= 16 && register <= 23 || register == 30) && walk.escaping(register)
				})
			}
			// A call, a jump or branch out of the walked words (a tail call
			// among them), or an indirect jump other than jr $ra hands the
			// registers on after its delay slot.
			switch target, kind, links := image.branchTarget(k); {
			case links, op == 0x00 && function == 0x09:
				call = k
			case op == 0x00 && function == 0x08 && rs != 31:
				call = k
			case kind != "" && (target < image.vma(from.start) || target >= image.vma(last)):
				call = k
			case kind == "j" && image.reaches != nil && target >= image.base && int(target-image.base)/4 < len(words) && image.reaches.called[(target-image.base)/4]:
				call = k // a tail call
			}
			if from.once && k == from.start {
				delete(derived, 28)
				delete(indexed, 28)
			}
			// Join the path around a skipped word: a base offset or index
			// range widens to cover the value from before the word, and a
			// value the word ends or turns into another kind escapes there.
			for _, register := range held {
				old, wasDerived := heldDerived[register]
				oldIndex, wasIndexed := heldIndexed[register]
				now, isDerived := derived[register]
				nowIndex, isIndexed := indexed[register]
				switch {
				case wasDerived && isDerived:
					derived[register] = zoneOffsets{lo: min(old.lo, now.lo), hi: max(old.hi, now.hi), shaken: old.shaken || now.shaken}
				case wasIndexed && isIndexed:
					if nowIndex.stride != oldIndex.stride {
						nowIndex.stride = 0
					}
					nowIndex.offsets = zoneOffsets{lo: min(oldIndex.offsets.lo, nowIndex.offsets.lo), hi: max(oldIndex.offsets.hi, nowIndex.offsets.hi), shaken: oldIndex.offsets.shaken || nowIndex.offsets.shaken}
					indexed[register] = nowIndex
				default:
					walk.escape(k, "escape ($"+zoneRegisterNames[register]+")", zoneForwardBranchReason)
				}
			}
			for register := uint32(1); k >= loopFrom && register < 32; register++ {
				old, wasDerived := heldDerived[register]
				now, isDerived := derived[register]
				oldIndex, wasIndexed := heldIndexed[register]
				nowIndex, isIndexed := indexed[register]
				if old != now || wasDerived != isDerived || oldIndex != nowIndex || wasIndexed != isIndexed {
					changed[register] = k
				}
			}
			// After a backward branch's delay slot, a value the loop changed
			// (an identity write changes nothing) may be anything the loop
			// makes of it on a later pass, which the walk does not follow. It
			// escapes from any base, as unbounded passes can stride from any
			// base into the zone.
			if target, kind, links := image.branchTarget(max(k-1, 0)); strict && k > from.start && kind != "" && !links && target >= image.vma(from.start) && target <= image.vma(k-1) {
				walk.escapeTracked(k-1, zoneLoopReason, func(register uint32) bool {
					_, isDerived := derived[register]
					_, isIndexed := indexed[register]
					at, ok := changed[register]
					return (isDerived || isIndexed) && ok && at >= int(target-image.base)/4
				})
			}
			// A forward branch or jump to a later walked word skips the words
			// after its delay slot (a likely branch its delay slot too).
			if target, kind, links := image.branchTarget(k); strict && kind != "" && !links && target > image.vma(k+1) && target < image.vma(last) {
				first := k + 2
				if kind == "branch" && (op >= 0x14 && op <= 0x17 || (op == 0x01 || op >= 0x10 && op <= 0x12) && rtp&2 != 0) {
					first = k + 1
				}
				skips = append(skips, [2]int{first, int(target-image.base) / 4})
			}
		}
		// A walk that runs out of window or off the image before it ends (at a
		// jr $ra and its delay slot, or an eret) leaves what it still tracks to
		// words it never reads.
		if strict && !ended {
			walk.escapeTracked(last-1, zoneWindowEndReason, walk.escaping)
		}
	}
	return findings.threats, compactZoneEscapes(findings.escapes)
}

// compactZoneEscapes lists each site, kind and base once, in that order. A
// call can be reached from several walks, and two walks can stop following
// one base at one word for different reasons (on 3f79 one counter-zone
// escape is both "a call between the base and the transfer" and "control
// flow between the base and the transfer"). The escape kept is the one that
// asks the most of a review, whatever order the walks ran in: one no callee
// summary clears over a summarized one (so a finding is summarized only
// when every walk's escape there is), any reason over the loop reason
// (which assumption A1 accepts unreviewed), and one that hands the base to
// a callee (which a record must then list) over one without; the reason and
// callee text settle any other tie. Distinct bases stay distinct findings,
// so one allowlist record covers one finding.
func compactZoneEscapes(escapes []ZoneBatteryRef) []ZoneBatteryRef {
	// falseFirst orders false before true.
	falseFirst := func(a, b bool) int {
		switch {
		case a == b:
			return 0
		case a:
			return 1
		}
		return -1
	}
	slices.SortFunc(escapes, func(a, b ZoneBatteryRef) int {
		return cmp.Or(strings.Compare(a.VMA+" "+a.Kind+" "+a.Target, b.VMA+" "+b.Kind+" "+b.Target),
			falseFirst(a.Summarized, b.Summarized), falseFirst(a.Reason == zoneLoopReason, b.Reason == zoneLoopReason), falseFirst(a.Callee == "", b.Callee == ""),
			strings.Compare(a.Reason, b.Reason), strings.Compare(a.Callee, b.Callee))
	})
	return slices.CompactFunc(escapes, func(a, b ZoneBatteryRef) bool { return a.VMA == b.VMA && a.Kind == b.Kind && a.Target == b.Target })
}

// class4 is check (g), runtime pointer indirection: a static pointer slot
// (any word at any alignment) whose value V lies within zoneClass4Near of
// the zone or of its copy in any RAM window (meets, so V need not lie in
// the image) points at a struct whose fields code may write through a
// register. From each lui plus addiu or ori that builds the slot's address
// (and each lui plus lw that reads the slot without an addiu), it walks
// zoneClass4Window words tracking registers that hold the slot address and
// registers loaded from it (struct pointers to V), following struct
// pointers passed in $a0-$a3 into a called function once. Every load or
// store through either kind touches V plus its offset. A slot is a hit when
// V is inside the zone or a touched field meets it. Changes from the Python
// walk, each only adding coverage: touches are ranges of the access width
// (at least 4 bytes, the Python span), the lui for an lw root is the
// rounded %hi, slots read only through such roots are walked, jr $ra is
// opcode-checked and its delay slot runs, and a copy of the address
// register is kept rather than dropped in the same step. A hit that meets
// the zone only through a RAM window alias is returned in aliasOnly, for
// review rather than a FAIL (see scanZone).
func (image zoneImage) class4(zone zoneSpan) (hits, aliasOnly []ZoneBatteryClass4) {
	words := image.words
	slots := map[uint32]uint32{} // slot VMA -> value
	var order []uint32
	for at := 0; at+4 <= len(image.code); at++ {
		value := binary.LittleEndian.Uint32(image.code[at:])
		if zone.meets(int64(value)-zoneClass4Near, int64(value)+zoneClass4Near) {
			slots[image.base+uint32(at)] = value
			order = append(order, image.base+uint32(at))
		}
	}
	slotted := func(address uint32) bool {
		_, ok := slots[address]
		return ok
	}
	// Materialisations: the addiu or ori completing the slot address, with
	// the register it lands in.
	sites := map[uint32]map[int]uint32{}
	for i, word := range words {
		if word>>26 != 0x0f {
			continue
		}
		rt := word >> 16 & 31
		for j := i + 1; j < min(i+9, len(words)); j++ {
			pair := words[j]
			if op := pair >> 26; op != 0x09 && op != 0x0d || pair>>21&31 != rt {
				continue
			}
			if address := luiAddress(word&0xffff, pair>>26, pair); slotted(address) {
				if sites[address] == nil {
					sites[address] = map[int]uint32{}
				}
				sites[address][j] = pair >> 16 & 31
			}
			if pair>>16&31 == rt {
				break
			}
		}
	}
	type walk struct {
		start   int
		sites   map[int]uint32
		structs map[uint32]bool
	}
	hits, aliasOnly = []ZoneBatteryClass4{}, []ZoneBatteryClass4{}
	numeric := zoneSpan{zone.z0, zone.z1, false}
	for _, slot := range order {
		value := slots[slot]
		var work []walk
		if found := sites[slot]; len(found) != 0 {
			work = append(work, walk{start: slices.Min(slices.Collect(maps.Keys(found))), sites: found})
		}
		high, low := (slot+0x8000)>>16, int16(slot)
		for i, word := range words {
			if word>>26 != 0x0f || word&0xffff != high {
				continue
			}
			rt := word >> 16 & 31
			for j := i + 1; j < min(i+9, len(words)); j++ {
				pair := words[j]
				if pair>>26 == 0x23 && pair>>21&31 == rt && int16(pair) == low {
					work = append(work, walk{start: i})
					break
				}
				if op := pair >> 26; (op == 0x09 || op == 0x0d) && pair>>21&31 == rt {
					break
				}
			}
		}
		var touched [][2]int64
		seen := map[int]bool{}
		for len(work) != 0 {
			current := work[len(work)-1]
			work = work[:len(work)-1]
			if seen[current.start] {
				continue
			}
			seen[current.start] = true
			addresses, structs, highs := map[uint32]bool{}, maps.Clone(current.structs), map[uint32]uint32{}
			if structs == nil {
				structs = map[uint32]bool{}
			}
			stop := min(current.start+zoneClass4Window, len(words))
			for k := current.start; k < stop; k++ {
				w := words[k]
				op, rs, rt, rd := w>>26, w>>21&31, w>>16&31, w>>11&31
				imm := int64(int16(w))
				if register, ok := current.sites[k]; ok {
					addresses[register] = true
				}
				if op == 0 && w&0x3f == 0x08 && rs == 31 {
					stop = min(stop, k+2)
				}
				form := instructionAddressForms[op]
				switch {
				case op == 0x0f:
					highs[rt] = w & 0xffff
					delete(addresses, rt)
					delete(structs, rt)
				case op == 0x09 || op == 0x0d:
					if _, site := current.sites[k]; addresses[rs] && rs == rt && !site {
						delete(addresses, rt)
					} else if structs[rt] {
						delete(structs, rt)
					}
					if base, ok := highs[rs]; ok {
						if luiAddress(base, op, w) == slot {
							addresses[rt] = true
						}
						delete(highs, rs)
					}
				case form.Kind == "load" || form.Kind == "store":
					if op == 0x23 {
						if addresses[rs] {
							if imm == 0 || uint32(int64(value)+imm) == slot {
								structs[rt] = true
							} else {
								delete(addresses, rs)
							}
						} else if base, ok := highs[rs]; ok && luiAddress(base, 0x09, w) == slot {
							structs[rt] = true
						}
					}
					if addresses[rs] || structs[rs] {
						first := int64(value) + imm
						touched = append(touched, [2]int64{first, first + int64(max(form.Width, 4)) - 1})
					}
				case op == 0x03:
					args := map[uint32]bool{}
					for register := uint32(4); register <= 7; register++ {
						if structs[register] {
							args[register] = true
						}
					}
					// The delay slot may set the argument: addu $aN,$sX,$zero.
					if k+1 < len(words) && words[k+1]>>26 == 0 {
						delay := words[k+1]
						drs, drt, drd := delay>>21&31, delay>>16&31, delay>>11&31
						if function := delay & 0x3f; (function == 0x20 || function == 0x21 || function == 0x2d) && drd >= 4 && drd <= 7 && (structs[drs] && drt == 0 || structs[drt] && drs == 0) {
							args[drd] = true
						}
					}
					target := (w&0x3ffffff)<<2 | (image.vma(k)+4)&0xf0000000
					if callee := int64(target) - int64(image.base); len(args) != 0 && callee >= 0 && callee/4 < int64(len(words)) {
						work = append(work, walk{start: int(callee / 4), structs: args})
					}
				case op == 0:
					if function := w & 0x3f; function == 0x20 || function == 0x21 || function == 0x2d {
						copied := addresses[rs] && rt == 0 && rd != rs || addresses[rt] && rs == 0 && rd != rt
						if structs[rs] && rt == 0 || structs[rt] && rs == 0 {
							structs[rd] = true
						}
						switch {
						case copied:
							addresses[rd] = true
						case rd != rs && rd != rt:
							delete(addresses, rd)
						}
					} else {
						delete(addresses, rd)
						delete(structs, rd)
					}
				}
			}
		}
		hit := ZoneBatteryClass4{Slot: fmt.Sprintf("0x%x", slot), Value: fmt.Sprintf("0x%x", value), Touched: [][2]string{}}
		direct := numeric.meets(int64(value), int64(value))
		for _, span := range touched {
			if zone.meets(span[0], span[1]) && len(hit.Touched) < 8 {
				hit.Touched = append(hit.Touched, [2]string{fmt.Sprintf("0x%x", span[0]), fmt.Sprintf("0x%x", span[1])})
			}
			direct = direct || numeric.meets(span[0], span[1])
		}
		switch {
		case len(hit.Touched) == 0 && !zone.meets(int64(value), int64(value)): // meets nowhere: not a finding
		case direct:
			hits = append(hits, hit)
		default:
			aliasOnly = append(aliasOnly, hit)
		}
	}
	return hits, aliasOnly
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

// zoneCounterMarker begins the evidence of the hook recipe's counter entry,
// the one word the hook writes at run time: the zone tripwire lets only it
// rise. It is evidence text, so the image builder's entry format and the
// output image stay as they are.
const zoneCounterMarker = "Rising counter: "

// The two zones of a hook (checkZoneHook).
const (
	zoneStub    = "stub"
	zoneCounter = "counter"
)

// The reasons the strict walk gives an escape and the operand words of its
// escape kinds, named once for the walk and the review's reason groups
// (zoneReasonGroup). zoneLoopReason, the reason of an escape a loop
// changes, is the one assumption A1 accepts (zone credit plan section 6):
// the .03 verdict counts those stub findings apart (countProbeZoneBattery)
// and the review leaves them out. zoneRemainingReason is a zone's reason
// for its remaining findings.
const (
	zoneLoopReason          = "a loop changes it"
	zoneCallBetweenReason   = "a call between the base and the transfer"
	zoneControlFlowReason   = "control flow between the base and the transfer"
	zoneForwardBranchReason = "a forward branch skips the word that ends it"
	zoneReturnedReason      = "returned to the caller"
	zoneWindowEndReason     = "the walk window ends"
	zoneUnmodelledOperand   = "unmodelled operand"
	zoneStoredOperand       = "stored"
	zoneRemainingReason     = "unbounded index accesses, escapes or alias-only references are not on the allowlist"
)

// zoneHookEntry is one entry of a guarded_words hook recipe: the bytes it
// guards at vma and the words it writes there.
type zoneHookEntry struct {
	vma      uint32
	expected []byte
	words    []uint32
	evidence string
	counter  bool // the evidence begins with zoneCounterMarker
}

// parseZoneHookEntries parses and validates the entries of a guarded_words
// hook recipe, for the zone battery and spec load alike: each key is an
// address, each entry guards exactly 4 bytes per word it writes and every
// word is a number; no two entries share an address or overlap, and exactly
// one entry is the marked counter. Judging the entries against an image is
// left to the callers.
func parseZoneHookEntries(recipes Recipes) (map[uint32]zoneHookEntry, error) {
	entries, counters := map[uint32]zoneHookEntry{}, 0
	for key, recipe := range recipes.Entries {
		vma, err := number(key)
		expected, hexErr := hex.DecodeString(recipe.ExpectedHex)
		if err != nil || hexErr != nil || vma+uint64(len(expected)) > 1<<32 || len(expected) != 4*len(recipe.Words) || len(expected) == 0 {
			return nil, fmt.Errorf("hook entry %s needs expected bytes for exactly its words", key)
		}
		if _, repeated := entries[uint32(vma)]; repeated {
			return nil, fmt.Errorf("hook entry %s repeats the address 0x%x", key, vma)
		}
		entry := zoneHookEntry{vma: uint32(vma), expected: expected, evidence: recipe.Evidence, counter: strings.HasPrefix(recipe.Evidence, zoneCounterMarker)}
		for _, word := range recipe.Words {
			value, err := number(word.Hex)
			if err != nil || value > 0xffffffff {
				return nil, fmt.Errorf("hook entry %s has an invalid word %q", key, word.Hex)
			}
			entry.words = append(entry.words, uint32(value))
		}
		if entry.counter {
			counters++
		}
		entries[entry.vma] = entry
	}
	// Each entry guards and writes its own bytes, so none may overlap.
	starts := slices.Sorted(maps.Keys(entries))
	for i := 1; i < len(starts); i++ {
		if previous := entries[starts[i-1]]; previous.vma+uint32(len(previous.expected)) > starts[i] {
			return nil, fmt.Errorf("hook entries 0x%x and 0x%x overlap", previous.vma, starts[i])
		}
	}
	if counters != 1 {
		return nil, fmt.Errorf("hook recipe marks %d entries as the counter (evidence beginning %q); exactly one is needed", counters, zoneCounterMarker)
	}
	return entries, nil
}

// checkZoneHook checks a guarded_words .03 counter hook against the image
// it pins. The recipe has a site, whose first new word jumps to the stub
// entry, the stub and the counter. Any further entries are watch-only: the
// zone tripwire's live neighbours and guard words (zone credit plan 3c),
// which must write exactly the bytes they guard. The stub replays the displaced
// site word, loads, increments and stores the counter through $t0 at a
// $gp offset, and jumps back to the word after the site's delay slot.
func checkZoneHook(image zoneImage, recipes Recipes, allowlist []byte) ([]ZoneBatteryZone, []ZoneBatteryCheck, error) {
	parsed, err := parseZoneHookEntries(recipes)
	if err != nil {
		return nil, nil, err
	}
	// The allowlist is matched by zone, site, kind and base, and scanZone
	// compares each record's word and code hashes with the image, so moved
	// or rebuilt code fails a stale record rather than inheriting its
	// reason, and a record covers one finding, not every escape at a site.
	allowlisted, err := parseZoneAllowlist(allowlist, image)
	if err != nil {
		return nil, nil, err
	}
	entries := map[uint32]zoneHookEntry{}
	checks := []ZoneBatteryCheck{}
	// add records a check that holds (PASS) or not (FAIL); a check that can
	// also be UNKNOWN appends its own status.
	add := func(name string, pass bool, detail string) {
		status := "FAIL"
		if pass {
			status = "PASS"
		}
		checks = append(checks, ZoneBatteryCheck{Name: name, Status: status, Detail: detail})
	}
	expectedOK := true
	for vma, entry := range parsed {
		key := fmt.Sprintf("0x%x", vma)
		if zoneAllowanceHead.MatchString(entry.evidence) {
			return nil, nil, fmt.Errorf("hook entry %s evidence carries an allowlist record; records live in the allowlist file beside the hook recipe (recipes/diagnostic/probe03-d2-allowlist.jsonl), one JSON object per line", key)
		}
		if entry.vma < image.base || uint64(entry.vma-image.base)+uint64(len(entry.expected)) > uint64(len(image.code)) {
			return nil, nil, fmt.Errorf("hook entry %s is outside the loaded segment", key)
		}
		if !bytes.Equal(image.code[entry.vma-image.base:entry.vma-image.base+uint32(len(entry.expected))], entry.expected) {
			expectedOK = false
		}
		entries[entry.vma] = entry
	}
	add("expected bytes", expectedOK, "every entry's expected bytes equal the image")
	var site, stub, counter zoneHookEntry
	for _, entry := range entries {
		jump := entry.words[0]
		if _, target := entries[(jump&0x3ffffff)<<2|(entry.vma+4)&0xf0000000]; jump>>26 == 0x02 && target {
			if site.words != nil {
				return nil, nil, fmt.Errorf("hook recipe has more than one jumping site")
			}
			site = entry
		}
	}
	if len(entries) < 3 || site.words == nil {
		return nil, nil, fmt.Errorf("hook recipe needs a site, a stub and a counter")
	}
	stub = entries[(site.words[0]&0x3ffffff)<<2|(site.vma+4)&0xf0000000]
	// The counter is the entry the stub's load names ($gp plus the offset
	// of its second word); every other entry is watch-only. The recipe also
	// marks its counter for spec load; the counter check FAILs unless the
	// marked entry is this one.
	counterVMA := uint32(0)
	if len(stub.words) > 1 {
		counterVMA = image.gp + uint32(int32(int16(stub.words[1]&0xffff)))
	}
	var watchOnly []zoneHookEntry
	for vma, entry := range entries {
		switch {
		case vma == site.vma, vma == stub.vma: // the hook itself
		case vma == counterVMA:
			counter = entry
		default:
			watchOnly = append(watchOnly, entry)
		}
	}
	if counter.words == nil {
		return nil, nil, fmt.Errorf("hook recipe has no counter entry at the stub's $gp offset 0x%x", counterVMA)
	}
	unchanged := true
	for _, entry := range watchOnly {
		for index, word := range entry.words {
			unchanged = unchanged && binary.LittleEndian.Uint32(entry.expected[4*index:]) == word
		}
	}
	add("watch entries", unchanged, fmt.Sprintf("%d watch-only entries write exactly the words they guard", len(watchOnly)))
	original := image.word(site.vma)
	// rows are the word before the site, the site (the displaced word) and
	// its kept delay word. The site must not sit in a delay slot, and the
	// kept word becomes the jump's delay slot, so neither may transfer
	// control.
	rows, err := image.zoneInstructions(image.elf, site.vma-4, site.vma+8)
	if err != nil {
		return nil, nil, err
	}
	before, displacedRow, delayRow := rows[0], rows[1], rows[2]
	add("site", len(site.words) == 2 && site.words[1] == image.word(site.vma+4) && before.Control == nil && delayRow.Control == nil,
		fmt.Sprintf("0x%x jumps to the stub at 0x%x and keeps its delay slot 0x%08x; the word before is 0x%08x; neither transfers control", site.vma, stub.vma, image.word(site.vma+4), image.word(site.vma-4)))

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
	// A word is too short for the glyph test, and a string that ran into
	// the counter would use it as its terminator: test 16 bytes either side.
	lo, hi := max(counter.vma, image.base+16)-16, min(counter.vma+4+16, image.base+uint32(len(image.code)))
	text := glyphQuads(image.code[lo-image.base : hi-image.base])
	add("counter neighbours", text == 0, fmt.Sprintf("%d glyph-like quads in 0x%x..0x%x", text, lo, hi))
	add("counter", counter.counter && len(counter.words) == 1 && counter.words[0] == 0 && counter.vma%4 == 0 && !slices.ContainsFunc(counter.expected, func(b byte) bool { return b != 0 }),
		fmt.Sprintf("0x%x is the marked counter (evidence beginning %q), word aligned, guarded zero and written zero", counter.vma, zoneCounterMarker))

	// The displaced word now runs after the delay slot word: it must not
	// transfer control, and the two must not touch each other's registers or
	// both reach memory.
	displaced, delay := displacedRow.Operands, delayRow.Operands
	overlaps := func(a, b []uint32) bool {
		return slices.ContainsFunc(a, func(r uint32) bool { return slices.Contains(b, r) })
	}
	independent := displacedRow.Control == nil && displaced.Status != "unsupported_or_not_modelled" && delay.Status != "unsupported_or_not_modelled" &&
		!overlaps(displaced.GPRMayWrite, slices.Concat(delay.GPRReads, delay.GPRMayWrite)) && !overlaps(delay.GPRMayWrite, displaced.GPRReads) && (displacedRow.memory == nil || delayRow.memory == nil)
	add("displaced instruction", stub.words[0] == original && independent,
		fmt.Sprintf("stub replays 0x%08x; writes %v, delay slot 0x%08x reads %v writes %v", original, displaced.GPRMayWrite, image.word(site.vma+4), delay.GPRReads, delay.GPRMayWrite))

	// $t0 must be dead where the stub returns: every path from there writes
	// it before any read, inside the decoded window around the site.
	window, err := image.zoneInstructions(image.elf, site.vma-0x10000, site.vma+0x10000)
	if err != nil {
		return nil, nil, err
	}
	back := fmt.Sprintf("0x%x", site.vma+8)
	flow, err := queryRegisterFlow(window, RegisterFlowSpec{EntryVMAs: []string{back}, Queries: map[string]RegisterFlowQuery{"t0": {Kind: "reads_before_kill", Register: 8, VMA: back, Context: "normal", MaxVisitedStates: 100000}}}, nil)
	if err != nil {
		return nil, nil, err
	}
	liveness := flow.Queries["t0"]
	add("t0 dead at return", liveness.CompleteWithinAssertedScope && len(liveness.KnownFactSites) == 0,
		fmt.Sprintf("reads before a write at %v; incomplete: %v", liveness.KnownFactSites, liveness.IncompleteReasons))

	// The stub addresses the counter through $gp, which only the startup
	// code sets: no definition of $gp may reach the site from the start of
	// its function (the word after the delay slot of the nearest jr $ra
	// before it, else the window start). The flow engine does not model a
	// call's return, so the word after each call's delay slot up to the
	// site is an entry too; a callee that changed $gp would break every
	// caller. The query runs on the words from the function entry to the
	// site's delay slot, assuming code enters them only at those entries,
	// so transfers after the site do not count. PASS needs an empty and
	// complete result.
	entry := uint32(window[0].VMA)
	for vma := site.vma - 4; vma > entry; vma -= 4 {
		if image.word(vma) == 0x03e00008 {
			entry = vma + 8
			break
		}
	}
	resumes := []string{fmt.Sprintf("0x%x", entry)}
	for vma := entry; vma+8 <= site.vma; vma += 4 {
		if word := image.word(vma); word>>26 == 0x03 || word>>26 == 0 && word&0x3f == 0x09 {
			resumes = append(resumes, fmt.Sprintf("0x%x", vma+8))
		}
	}
	gpStatus, gpDetail := "UNKNOWN", fmt.Sprintf("%d entries from the function entry 0x%x exceed the flow engine's 256", len(resumes), entry)
	if len(resumes) <= 256 {
		function := window[(entry-uint32(window[0].VMA))/4 : (site.vma+8-uint32(window[0].VMA))/4]
		flow, err = queryRegisterFlow(function, RegisterFlowSpec{EntryVMAs: resumes, Queries: map[string]RegisterFlowQuery{"gp": {Kind: "reaching_defs", Register: 28, VMA: fmt.Sprintf("0x%x", site.vma), Context: "normal", MaxVisitedStates: 100000}}}, nil)
		if err != nil {
			return nil, nil, err
		}
		definitions := flow.Queries["gp"]
		if len(definitions.KnownFactSites) == 0 && definitions.CompleteWithinAssertedScope {
			gpStatus = "PASS"
		}
		gpDetail = fmt.Sprintf("$gp definitions reaching 0x%x from the function entry 0x%x and %d call returns: %v; incomplete: %v", site.vma, entry, len(resumes)-1, definitions.KnownFactSites, definitions.IncompleteReasons)
	}
	checks = append(checks, ZoneBatteryCheck{Name: "gp unchanged at site", Status: gpStatus, Detail: gpDetail})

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
		entry zoneHookEntry
		dead  bool
	}{{zoneStub, stub, true}, {zoneCounter, counter, false}} {
		scanned, err := image.scanZone(zone.name, zone.entry.vma, zone.entry.vma+uint32(len(zone.entry.expected)), allowlisted[zone.name])
		if err != nil {
			return nil, nil, err
		}
		zones = append(zones, scanned)
		verdict := ProbeSegmentVerdict{Status: scanned.Status}
		if zone.dead && scanned.FallthroughReachable {
			verdict.add("FAIL", "")
		}
		checks = append(checks, ZoneBatteryCheck{Name: zone.name + " zone", Status: verdict.Status, Detail: fmt.Sprintf("%d u32, %d chain, %d stride, %d branch, %d class-4; strict: %d exact or stride, %d $gp, %d cleared, %d summarized, %d allowlisted, %d remaining; %s; %v", len(scanned.U32Refs), len(scanned.ChainRefs), len(scanned.StrideThreats), len(scanned.BranchTargets), len(scanned.Class4Hits), len(scanned.StrictStrideThreats), len(scanned.GPAccesses), scanned.Review.Cleared, scanned.Review.Summarized, scanned.Review.Allowlisted, scanned.Review.Remaining, scanned.FallthroughReason, scanned.Reasons)})
	}

	// The caller-saved census (zoneReaches.census) runs on this image every
	// time, over every known function entry, so a rebuilt image re-verifies
	// it. It is a report, not a verdict: a violating, incomplete or oversized
	// function only keeps every register across its calls. An image without
	// flow summaries has no census and drops nothing.
	if image.reaches == nil {
		checks = append(checks, ZoneBatteryCheck{Name: "caller-saved census", Status: "UNKNOWN", Detail: "no flow summaries for this image, so every register is kept across calls"})
		return zones, checks, nil
	}
	var clean, incomplete, oversized int
	var violating []string
	for index, entry := range image.reaches.called {
		if !entry {
			continue
		}
		switch census := image.reaches.census(index); {
		case census == nil:
			oversized++
		case len(census.violations) != 0:
			violating = append(violating, fmt.Sprintf("0x%x", image.vma(index)))
		case !census.complete:
			incomplete++
		default:
			clean++
		}
	}
	checks = append(checks, ZoneBatteryCheck{Name: "caller-saved census", Status: "PASS", Detail: fmt.Sprintf("%d functions: %d complete and clean, %d incomplete, %d oversized, %d violating %v",
		clean+incomplete+oversized+len(violating), clean, incomplete, oversized, len(violating), violating)})
	return zones, checks, nil
}

// runZoneBatteryCommand is -zone-battery: it runs the battery for the hook
// recipe at recipePath with the allowlist file at allowlistPath on the
// image at sourcePath, writes the report to stdout and returns an error
// when the report is not PASS (the report is written all the same).
func runZoneBatteryCommand(recipePath, allowlistPath, sourcePath string, stdout io.Writer) error {
	recipeData, err := readInput(recipePath, 1<<20)
	if err != nil {
		return err
	}
	// An empty allowlist file is valid, holding no records, but readInput
	// refuses an empty file, so only a nonempty one goes through it.
	var allowlist []byte
	if info, err := os.Stat(allowlistPath); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		if allowlist, err = readInput(allowlistPath, 16<<20); err != nil {
			return err
		}
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	report, err := runZoneBattery(recipeData, allowlist, source)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return err
	}
	if report.Status != "PASS" {
		return fmt.Errorf("zone battery: %s", report.Status)
	}
	return nil
}

// runZoneBattery checks a guarded_words hook recipe on the source image it
// pins: the ISO must match the recipe's size and hash, and its ELF is read
// at the recipe's ISO offset.
func runZoneBattery(recipeData, allowlist []byte, source *os.File) (ZoneBatteryReport, error) {
	report := ZoneBatteryReport{Limits: "Ported checks (a), (b), (c), (d2), (g), (h) and (i) of the historical battery, plus a strict stride pass whose unbounded index accesses and call or MMI escapes need a hand-checked record in the allowlist file, as do u32 words and class-4 slots that meet a zone only through a RAM window alias (an index table above the zone's copy in its own RAM window and 32 MiB period is cleared, assuming indexes are not negative and do not carry the table past that period into the next copy); the informational table and density scans are not ported. Liveness holds inside the decoded window of 32768 words around the site."}
	// The report names the recipe, the allowlist and the battery's own source revision,
	// learned the way the campaign controller learns its own
	// (observeProbeController), so the verdict can bind it to the campaign.
	report.RecipeSHA256, report.AllowlistSHA256 = fmt.Sprintf("%x", sha256.Sum256(recipeData)), fmt.Sprintf("%x", sha256.Sum256(allowlist))
	switch battery, err := observeProbeController(); {
	case err != nil:
		report.UnpinnableReason = err.Error()
	case battery.Revision == "" || battery.Modified:
		report.UnpinnableReason = "the battery was built from an unknown or modified source revision"
	default:
		report.BatteryRevision = battery.Revision
	}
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
	data, err := readBootELF(source, recipes.SourceSize, elfOffset)
	if err != nil {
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
	if report.Zones, report.Checks, err = checkZoneHook(image, recipes, allowlist); err != nil {
		return report, err
	}
	verdict := ProbeSegmentVerdict{Status: "PASS"}
	for _, check := range report.Checks {
		verdict.add(check.Status, "")
	}
	report.Status = verdict.Status
	return report, nil
}

// readBootELF reads the boot ELF of an ISO of size bytes at elfOffset, which
// must be where the ISO directory puts zoneBootELF. The ELF ends with its
// section headers, so its length comes from the header and must fit the
// extent; the battery and the rebind read the ELF this one way.
func readBootELF(source io.ReaderAt, size int64, elfOffset uint64) ([]byte, error) {
	extent, err := isoFileExtent(source, size, zoneBootELF)
	if err != nil {
		return nil, err
	}
	if extent.offset != int64(elfOffset) {
		return nil, fmt.Errorf("recipe ISO ELF offset 0x%x is not the %s extent at 0x%x", elfOffset, zoneBootELF, extent.offset)
	}
	var header [52]byte
	if _, err := source.ReadAt(header[:], int64(elfOffset)); err != nil {
		return nil, err
	}
	length := int64(binary.LittleEndian.Uint32(header[32:])) + int64(binary.LittleEndian.Uint16(header[46:]))*int64(binary.LittleEndian.Uint16(header[48:]))
	if length < 52 || length > extent.size {
		return nil, fmt.Errorf("ELF at the recipe offset does not fit the %s extent", zoneBootELF)
	}
	data := make([]byte, length)
	if _, err := source.ReadAt(data, int64(elfOffset)); err != nil {
		return nil, err
	}
	return data, nil
}
