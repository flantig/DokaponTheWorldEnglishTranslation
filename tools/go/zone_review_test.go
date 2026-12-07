package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestZoneReview checks the review tooling (plan 4d, 4e) on the test hook
// with a callee at 0x1000b0: two stub findings, the call at 0x100064 that
// hands $a0 to it and the jr $t9 there, an indirect transfer.
func TestZoneReview(t *testing.T) {
	words, recipes := zoneTestHook()
	words[24], words[25], words[44] = 0x3c040010, 0x0c04002c, 0x03200008
	elf := zoneTestELF(words, 0x100100)
	image, err := newZoneImage(elf)
	if err != nil {
		t.Fatal(err)
	}
	zones, _, err := checkZoneHook(image, recipes, nil)
	if err != nil {
		t.Fatal(err)
	}
	code := make([]byte, 4*len(words))
	for i, word := range words {
		binary.LittleEndian.PutUint32(code[4*i:], word)
	}
	caller, callee := sha256.Sum256(code[:4*44]), sha256.Sum256(code[4*44:])
	elfSHA := fmt.Sprintf("%x", sha256.Sum256(elf))
	first, second := "100064-a0-100000", "1000b0-a0-100000"
	want := [][]string{zoneFindingColumns,
		{first, "0x100064", "escape ($a0)", "0x0c04002c", "0x100000", "unresolved_indirect_exit", "callee summary incomplete", "0x100000", hex.EncodeToString(caller[:8]),
			"0x1000b0", hex.EncodeToString(callee[:8]), "callees/0x1000b0.md", "first finding of callee 0x1000b0; first, middle, last of group callee summary incomplete", "0123abcd", elfSHA},
		{second, "0x1000b0", "escape ($a0)", "0x03200008", "0x100000", "indirect transfer", "other", "0x1000b0", hex.EncodeToString(callee[:8]),
			"", "", "sites/0x1000b0.md", "first, middle, last of group other", "0123abcd", elfSHA},
	}
	report := ZoneBatteryReport{BatteryRevision: "0123abcd", ELFSHA256: elfSHA, Zones: zones}
	rows, err := zoneFindingRows(report)
	if err != nil || !slices.EqualFunc(rows, want, slices.Equal) {
		t.Fatalf("findings.csv: %q %v", rows, err)
	}
	for _, refused := range []struct {
		name, refusal string
		change        func(*ZoneBatteryReport)
	}{
		{"an unpinnable report", "a clean build at a known revision", func(report *ZoneBatteryReport) { report.UnpinnableReason = "modified" }},
		{"a report without a revision", "a clean build at a known revision", func(report *ZoneBatteryReport) { report.BatteryRevision = "" }},
		{"a report without a stub zone", "no stub zone", func(report *ZoneBatteryReport) { report.Zones = report.Zones[1:] }},
		{"a report without the hashes", "names no function and hash", func(report *ZoneBatteryReport) {
			report.Zones = slices.Clone(report.Zones)
			report.Zones[0].Remaining = slices.Clone(report.Zones[0].Remaining)
			report.Zones[0].Remaining[0].FunctionHash = ""
		}},
	} {
		changed := report
		refused.change(&changed)
		if _, err := zoneFindingRows(changed); err == nil || !strings.Contains(err.Error(), refused.refusal) {
			t.Fatalf("%s: %v", refused.name, err)
		}
	}
	// Each reason group of plan 2a, from the walk's kind or reason; any
	// other reason is "other".
	for _, row := range []struct{ kind, reason, group string }{
		{"escape (" + zoneUnmodelledOperand + " $a1)", zoneCallBetweenReason, "unmodelled operand"},
		{"escape (" + zoneStoredOperand + " $a0)", zoneWindowEndReason, "stored register"},
		{"escape ($a0)", zoneCallBetweenReason, zoneCallBetweenReason},
		{"escape ($a0)", zoneForwardBranchReason, zoneForwardBranchReason},
		{"escape ($a0)", zoneWindowEndReason, "walk end, return or control flow"},
		{"escape ($a0)", zoneReturnedReason, "walk end, return or control flow"},
		{"escape ($a0)", zoneControlFlowReason, "walk end, return or control flow"},
		{"escape ($a0)", "pointer_store_escape, unsupported_instruction", "callee summary incomplete"},
		{"escape ($a0)", "indirect transfer", "other"},
		{"escape (MMI operand $a0)", "", "other"},
	} {
		if group := zoneReasonGroup(ZoneBatteryRef{Kind: row.kind, Reason: row.reason}); group != row.group {
			t.Fatalf("%s for %q: group %q, not %q", row.kind, row.reason, group, row.group)
		}
	}
	// The spot check on one reason group of five, two callees: the
	// first finding of each callee and the group's first, middle and
	// last. Loop findings and reviewed ones are not listed.
	var group []ZoneBatteryRef
	for i, callee := range []string{"0x2000", "0x2000", "0x3000", "", "", "", ""} {
		group = append(group, ZoneBatteryRef{VMA: fmt.Sprintf("0x%x", 0x1000+4*i), Word: "0x00000000", Target: "0x100000", Kind: "escape ($a0)", Reason: "indirect transfer",
			Callee: callee, Function: "0x1000", FunctionHash: strings.Repeat("1", 16)})
	}
	group[5].Reason, group[6].Review = zoneLoopReason, "not cleared (open path)"
	rows, err = zoneFindingRows(ZoneBatteryReport{BatteryRevision: "0123abcd", ELFSHA256: elfSHA, Zones: []ZoneBatteryZone{{Name: "stub", Remaining: group}}})
	var picked []string
	for _, row := range rows[1:] {
		picked = append(picked, row[slices.Index(zoneFindingColumns, "spot_check")])
	}
	if wantPicked := []string{"first finding of callee 0x2000; first of group other", "", "first finding of callee 0x3000; middle of group other", "", "last of group other"}; err != nil || !slices.Equal(picked, wantPicked) {
		t.Fatalf("spot check: %q %v", picked, err)
	}
	// review is one row of a review file, by agent-a.
	review := func(id, verdict, verdictType, followed string) []string {
		return []string{id, verdict, verdictType, "test reason for " + id, followed, "agent-a", "2026-12-07", "0123abcd", elfSHA}
	}
	changed := func(row []string, column, value string) []string {
		row = slices.Clone(row)
		row[slices.Index(zoneReviewColumns, column)] = value
		return row
	}
	// writeFolder writes a review folder: findings.csv, the two
	// reviews and, with notes, both findings' notes. review-b.csv's rows by
	// agent-a are written as agent-b's, so the two files name two agents.
	writeFolder := func(folder string, findings, a, b [][]string, notes bool) {
		filesB := [][]string{zoneReviewColumns}
		for _, row := range b {
			if row[slices.Index(zoneReviewColumns, "reviewer")] == "agent-a" {
				row = changed(row, "reviewer", "agent-b")
			}
			filesB = append(filesB, row)
		}
		for name, rows := range map[string][][]string{"findings.csv": findings, "review-a.csv": append([][]string{zoneReviewColumns}, a...), "review-b.csv": filesB} {
			var data bytes.Buffer
			if err := csv.NewWriter(&data).WriteAll(rows); err != nil || os.WriteFile(filepath.Join(folder, name), data.Bytes(), 0o600) != nil {
				t.Fatal(name, err)
			}
		}
		for _, note := range []string{"callees/0x1000b0.md", "sites/0x1000b0.md"} {
			if notes && (os.MkdirAll(filepath.Dir(filepath.Join(folder, note)), 0o700) != nil || os.WriteFile(filepath.Join(folder, note), []byte("note"), 0o600) != nil) {
				t.Fatal(note)
			}
		}
	}
	clearedFirst, openFirst, openSecond := review(first, "cleared", "no reach", ""), review(first, "not cleared", "open path", ""), review(second, "not cleared", "open path", "")
	otherCommit := slices.Clone(want[2])
	otherCommit[slices.Index(zoneFindingColumns, "battery_commit")] = "fedcba98"
	for _, row := range []struct {
		name     string
		findings [][]string // findings.csv when not want
		a, b     [][]string
		elf      []byte
		noNotes  bool
		refusal  string
		verdicts []string // each finding's merged verdict and type
		callees  []string // the first finding's record callees
		differ   bool     // index.md says the followed sets differ
	}{
		{name: "an agreed clearing and a finding both left open", a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond},
			verdicts: []string{"cleared (no reach)", "not cleared (open path)"}, callees: []string{"0x1000b0"}},
		{name: "one agent clears, the other leaves it open", a: [][]string{clearedFirst, openSecond}, b: [][]string{openFirst, openSecond},
			verdicts: []string{"not cleared (disagreed)", "not cleared (open path)"}, callees: []string{"0x1000b0"}},
		{name: "one agent leaves it open, the other clears it", a: [][]string{openFirst, openSecond}, b: [][]string{clearedFirst, openSecond},
			verdicts: []string{"not cleared (disagreed)", "not cleared (open path)"}, callees: []string{"0x1000b0"}},
		{name: "two clearing types disagree", a: [][]string{clearedFirst, openSecond}, b: [][]string{review(first, "cleared", "load only", ""), openSecond},
			verdicts: []string{"not cleared (disagreed)", "not cleared (open path)"}, callees: []string{"0x1000b0"}},
		{name: "different followed callees, one verdict: the union", a: [][]string{review(first, "cleared", "no reach", "0x1000b0@2"), openSecond}, b: [][]string{review(first, "cleared", "no reach", "0x100000"), openSecond},
			verdicts: []string{"cleared (no reach)", "not cleared (open path)"}, callees: []string{"0x100000", "0x1000b0"}, differ: true},
		{name: "a review missing a finding", a: [][]string{clearedFirst}, b: [][]string{clearedFirst, openSecond}, refusal: "review-a.csv has no row for 1 of the 2 findings"},
		{name: "a review naming an unknown finding", a: [][]string{clearedFirst, openSecond, review("deadbeef-a0-100000", "cleared", "no reach", "")}, b: [][]string{clearedFirst, openSecond}, refusal: "which findings.csv does not list"},
		{name: "a review naming a finding twice", a: [][]string{clearedFirst, clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "names finding " + first + " twice"},
		{name: "a clearing with a not-cleared type", a: [][]string{review(first, "cleared", "open path", ""), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: `the verdict "cleared (open path)"`},
		{name: "a reviewer's disagreed type", a: [][]string{review(first, "not cleared", "disagreed", ""), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: `the verdict "not cleared (disagreed)"`},
		{name: "a call level beyond 3", a: [][]string{review(first, "cleared", "no reach", "0x1000b0@4"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "at call level \"4\""},
		{name: "a followed address that is not aligned", a: [][]string{review(first, "cleared", "no reach", "0x1000b2"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "0x1000b2 is not a function start in the ELF (it is not an aligned code address)"},
		{name: "a followed address inside a function", a: [][]string{review(first, "cleared", "no reach", "0x1000b4"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "0x1000b4 is not a function start"},
		{name: "a review against another commit", a: [][]string{changed(clearedFirst, "battery_commit", "fedcba98"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "against another battery commit or ELF"},
		{name: "a review against another ELF", a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, changed(openSecond, "elf_sha256", strings.Repeat("e", 64))}, refusal: "review-b.csv reviews finding " + second + " against another battery commit or ELF"},
		{name: "another source ELF", a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, elf: append(slices.Clone(elf), 0), refusal: "is not the ELF"},
		{name: "a missing note", a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, noNotes: true, refusal: "has no note callees/0x1000b0.md, sites/0x1000b0.md"},
		{name: "one reviewer in both files", a: [][]string{clearedFirst, changed(openSecond, "reviewer", "agent-c")}, b: [][]string{clearedFirst, changed(openSecond, "reviewer", "agent-c")},
			refusal: `both name the reviewer "agent-c"`},
		{name: "a followed address beyond 32 bits", a: [][]string{review(first, "cleared", "no reach", "0x1001000b0"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: `followed callee "0x1001000b0" is not an address`},
		{name: "findings.csv with another header", findings: append([][]string{append([]string{"finding"}, zoneFindingColumns[1:]...)}, want[1:]...), a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "findings.csv: the header must be id,site,"},
		{name: "findings.csv with an extra column in a row", findings: [][]string{want[0], want[1], append(slices.Clone(want[2]), "extra")}, a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "wrong number of fields"},
		{name: "findings.csv naming two commits", findings: [][]string{want[0], want[1], otherCommit}, a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "names more than one battery commit or ELF"},
		{name: "findings.csv listing a finding twice", findings: [][]string{want[0], want[1], want[2], want[1]}, a: [][]string{clearedFirst, openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "findings.csv lists finding " + first + " twice"},
		{name: "a reason on two lines", a: [][]string{changed(clearedFirst, "reason", "one\ntwo"), openSecond}, b: [][]string{clearedFirst, openSecond}, refusal: "does not read back"},
	} {
		folder := t.TempDir()
		findings := want
		if row.findings != nil {
			findings = row.findings
		}
		writeFolder(folder, findings, row.a, row.b, !row.noNotes)
		source := elf
		if row.elf != nil {
			source = row.elf
		}
		records, files, err := mergeZoneReviews(folder, source)
		if row.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), row.refusal) {
				t.Fatalf("%s: %v", row.name, err)
			}
			continue
		}
		if err != nil || len(records) != 2 {
			t.Fatalf("%s: %q %v", row.name, records, err)
		}
		var verdicts, callees []string
		cleared := 0
		for i, line := range records {
			var record ZoneAllowlistRecord
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatal(err)
			}
			verdicts = append(verdicts, record.Verdict+" ("+record.Type+")")
			if record.Verdict == "cleared" {
				cleared++
			}
			for _, code := range record.Callees {
				if i == 0 {
					callees = append(callees, code.At)
				}
			}
			if !strings.Contains(record.Reason, "A ") || !strings.Contains(record.Reason, " / B ") || record.Reviewed.By != "agent-a+agent-b" {
				t.Fatalf("%s: record %s keeps both agents: %+v", row.name, record.Site, record)
			}
		}
		// The review files, read back as tables: each file's finding ids,
		// and the index's "Followed callees" column.
		var disagreed []string
		for i, verdict := range verdicts {
			if strings.HasSuffix(verdict, "(disagreed)") {
				disagreed = append(disagreed, []string{first, second}[i])
			}
		}
		followed := markdownColumn(files["index.md"], 7)
		switch {
		case !slices.Equal(verdicts, row.verdicts), !slices.Equal(callees, row.callees):
			t.Fatalf("%s: verdicts %q callees %q", row.name, verdicts, callees)
		case !slices.Equal(markdownColumn(files["index.md"], 0), []string{first, second}), slices.Contains(followed, "differ") != row.differ,
			!slices.Equal(markdownColumn(files["spot-check.md"], 0), []string{first, second}), !slices.Equal(markdownColumn(files["disagreements.md"], 0), disagreed):
			t.Fatalf("%s: review files %q", row.name, files)
		}
		// The battery reads the merged records back: cleared ones
		// move to allowlisted, the others stay remaining, reviewed.
		zones, _, err := checkZoneHook(image, recipes, []byte(strings.Join(records, "\n")+"\n"))
		if err != nil || zones[0].Review.Allowlisted != cleared || zones[0].Review.NotCleared != 2-cleared || zones[0].Status == "FAIL" {
			t.Fatalf("%s: the battery reads the records back as %+v %s %q %v", row.name, zones[0].Review, zones[0].Status, zones[0].Reasons, err)
		}
	}
	// The two CLI modes: findings.csv from a report file, then the
	// merge, which writes the review files into the folder once and
	// refuses to overwrite them.
	dir := t.TempDir()
	raw, err := json.Marshal(report)
	reportPath, elfPath, folder := filepath.Join(dir, "report.json"), filepath.Join(dir, "elf"), filepath.Join(dir, "review")
	if err != nil || os.WriteFile(reportPath, raw, 0o600) != nil || os.WriteFile(elfPath, elf, 0o600) != nil || os.Mkdir(folder, 0o700) != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"-zone-findings", reportPath}, &out); err != nil {
		t.Fatal(err)
	}
	if rows, err := csv.NewReader(&out).ReadAll(); err != nil || !slices.EqualFunc(rows, want, slices.Equal) {
		t.Fatalf("-zone-findings: %q %v", rows, err)
	}
	writeFolder(folder, want, [][]string{clearedFirst, openSecond}, [][]string{clearedFirst, openSecond}, true)
	out.Reset()
	if err := run([]string{"-zone-review", folder, "-source", elfPath}, &out); err != nil || strings.Count(out.String(), "\n") != 2 {
		t.Fatalf("-zone-review: %q %v", out.String(), err)
	}
	for _, name := range []string{"index.md", "spot-check.md", "disagreements.md"} {
		if _, err := os.Stat(filepath.Join(folder, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Each mode takes exactly its own flags.
	for _, args := range [][]string{{"-zone-findings", reportPath, "-source", elfPath}, {"-zone-review", folder}, {"-zone-review", folder, "-source", elfPath, "-zone-allowlist", reportPath}} {
		if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), "takes") {
			t.Fatalf("%q: %v", args, err)
		}
	}
	if err := run([]string{"-zone-review", folder, "-source", elfPath}, io.Discard); err == nil || !strings.Contains(err.Error(), "disagreements.md already exists") {
		t.Fatalf("a second merge into the folder: %v", err)
	}
}

// markdownColumn reads one column of the data rows of the one table in a
// review file, leaving out the header and the separator row: column 0 is
// the finding id.
func markdownColumn(text string, column int) []string {
	var cells []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| --- ") {
			cells = append(cells, strings.Split(strings.Trim(line, "| "), " | ")[column])
		}
	}
	if len(cells) == 0 {
		return nil
	}
	return cells[1:]
}
