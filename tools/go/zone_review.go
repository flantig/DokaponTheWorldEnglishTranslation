package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// The zone review (plan 4d, 4e): findings.csv lists the stub findings two
// agents review separately, review-a.csv and review-b.csv hold their
// verdicts, and the merge joins the two by finding id into allowlist
// records and the owner's review folder. Each CSV starts with a header row
// naming exactly these columns.
var (
	zoneFindingColumns = strings.Fields("id site kind word base reason group function function_hash callee callee_hash note spot_check battery_commit elf_sha256")
	// A review row's verdict is "cleared" with a type (no reach, superset
	// only, load only) or "not cleared" with the type "open path", as the
	// allowlist defines them (zoneAllowlistTypes); "disagreed" is the
	// merge's own type. followed lists the callees the agent followed below
	// the finding's own callee (plan 4b), separated by spaces, each an
	// address with an optional call level after "@" ("0x119780@2").
	zoneReviewColumns = strings.Fields("id verdict type reason followed reviewer date battery_commit elf_sha256")
)

// zoneSummaryReasons matches a reason that lists a callee summary's
// incomplete reasons (resolveEscape), such as "pointer_store_escape,
// unsupported_instruction".
var zoneSummaryReasons = regexp.MustCompile(`^[a-z0-9_]+(?:, [a-z0-9_]+)*$`)

// zoneFindingRows builds findings.csv, header first, from a battery report
// made by a clean build at a known revision: one row per stub finding the
// agents review, in site order, each with a stable id built from its site,
// kind and base. Those are the remaining findings that are neither loop
// findings (assumption A1) nor already reviewed, the ones
// countProbeZoneBattery counts as never reviewed. A row carries what a
// record needs as the battery computed it (ZoneBatteryRef), the reason
// group of plan 2a, the note that explains it (callees/<callee>.md when it
// has a callee, else sites/<function>.md) and, when the spot check picks
// it, why: the first finding of each callee, and the first, middle and
// last finding of each reason group.
func zoneFindingRows(report ZoneBatteryReport) ([][]string, error) {
	if report.UnpinnableReason != "" || report.BatteryRevision == "" || len(report.ELFSHA256) != 64 {
		return nil, fmt.Errorf("findings need a battery report from a clean build at a known revision, on a named ELF")
	}
	stub := slices.IndexFunc(report.Zones, func(zone ZoneBatteryZone) bool { return zone.Name == "stub" })
	if stub < 0 {
		return nil, fmt.Errorf("the battery report has no stub zone")
	}
	var findings []ZoneBatteryRef
	for _, finding := range report.Zones[stub].Remaining {
		if finding.Review != "" || finding.Reason == zoneLoopReason {
			continue
		}
		if finding.Function == "" || finding.FunctionHash == "" {
			return nil, fmt.Errorf("the battery report names no function and hash for finding %s %s: run the battery again", finding.VMA, finding.Kind)
		}
		findings = append(findings, finding)
	}
	slices.SortStableFunc(findings, func(a, b ZoneBatteryRef) int {
		siteA, _ := number(a.VMA)
		siteB, _ := number(b.VMA)
		baseA, _ := number(a.Target)
		baseB, _ := number(b.Target)
		return cmp.Or(cmp.Compare(siteA, siteB), strings.Compare(a.Kind, b.Kind), cmp.Compare(baseA, baseB))
	})
	rows := [][]string{zoneFindingColumns}
	ids := map[string]bool{}
	picks := map[int][]string{}
	groups := map[string][]int{}
	for i, finding := range findings {
		group := "other"
		switch {
		case strings.HasPrefix(finding.Kind, "escape (unmodelled operand"):
			group = "unmodelled operand"
		case strings.HasPrefix(finding.Kind, "escape (stored"):
			group = "stored register"
		case finding.Reason == "a call between the base and the transfer", finding.Reason == "a forward branch skips the word that ends it":
			group = finding.Reason
		case finding.Reason == "the walk window ends", finding.Reason == "returned to the caller", finding.Reason == "control flow between the base and the transfer":
			group = "walk end, return or control flow"
		case zoneSummaryReasons.MatchString(finding.Reason):
			group = "callee summary incomplete"
		}
		groups[group] = append(groups[group], i)
		note := "sites/" + finding.Function + ".md"
		if finding.Callee != "" {
			note = "callees/" + finding.Callee + ".md"
			if !slices.ContainsFunc(findings[:i], func(earlier ZoneBatteryRef) bool { return earlier.Callee == finding.Callee }) {
				picks[i] = append(picks[i], "first finding of callee "+finding.Callee)
			}
		}
		kind := strings.Map(func(r rune) rune {
			if strings.ContainsRune("()$", r) {
				return -1
			}
			return unicode.ToLower(r)
		}, strings.TrimPrefix(finding.Kind, "escape "))
		id := strings.TrimPrefix(finding.VMA, "0x") + "-" + strings.Join(strings.Fields(kind), "-") + "-" + strings.TrimPrefix(finding.Target, "0x")
		if ids[id] {
			return nil, fmt.Errorf("two findings share the id %s (the same site, kind and base), so no record can cover either", id)
		}
		ids[id] = true
		rows = append(rows, []string{id, finding.VMA, finding.Kind, finding.Word, finding.Target, finding.Reason, group, finding.Function, finding.FunctionHash,
			finding.Callee, finding.CalleeHash, note, "", report.BatteryRevision, report.ELFSHA256})
	}
	for _, group := range slices.Sorted(maps.Keys(groups)) {
		members := groups[group]
		positions := map[int][]string{}
		for _, pick := range []struct {
			name string
			at   int
		}{{"first", 0}, {"middle", (len(members) - 1) / 2}, {"last", len(members) - 1}} {
			positions[members[pick.at]] = append(positions[members[pick.at]], pick.name)
		}
		for _, i := range slices.Sorted(maps.Keys(positions)) {
			picks[i] = append(picks[i], strings.Join(positions[i], ", ")+" of group "+group)
		}
	}
	for i, why := range picks {
		rows[i+1][slices.Index(zoneFindingColumns, "spot_check")] = strings.Join(why, "; ")
	}
	return rows, nil
}

// readZoneCSV reads one review CSV file: the header row, which must name
// columns exactly, then the rows, each with as many fields.
func readZoneCSV(path string, columns []string) ([][]string, error) {
	data, err := readInput(path, 16<<20)
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(rows) == 0 || !slices.Equal(rows[0], columns) {
		return nil, fmt.Errorf("%s: the header must be %s", path, strings.Join(columns, ","))
	}
	return rows[1:], nil
}

// mergeZoneReviews joins review-a.csv and review-b.csv in folder with its
// findings.csv by finding id (plan 4d) and returns the allowlist records
// (JSON lines for the allowlist file), in findings order, and the owner's
// review files by name (plan 4e). A finding is cleared only when both
// agents cleared it with the same type; both leaving it open gives "not
// cleared" with "open path", and anything else "not cleared" with
// "disagreed". Each record keeps both agents' reasons and names the
// finding's own callee and every callee either agent followed (the union),
// each hashed on elf by the battery (codeHash).
//
// It refuses: a review that misses a finding, names an unknown one or names
// one twice; a verdict or type outside zoneAllowlistTypes, or "disagreed";
// a stated call level beyond plan 4b's 3; a followed address that is not
// a function start as the battery bounds functions; a review made against
// another battery commit or ELF than findings.csv; an elf unlike the
// findings file's; a missing note; a reviewer named in both files; and a
// merged record the allowlist reader (parseZoneAllowlist) refuses, such as
// a reason on two lines.
//
// It trusts findings.csv, as -zone-findings wrote it from the battery
// report, for each finding's kind, word, function and callee: a wrong value
// there is not caught here but surfaces when the battery reads the records,
// as a stale record (a FAIL).
func mergeZoneReviews(folder string, elf []byte) ([]string, map[string]string, error) {
	findings, err := readZoneCSV(filepath.Join(folder, "findings.csv"), zoneFindingColumns)
	if err != nil {
		return nil, nil, err
	}
	if len(findings) == 0 {
		return nil, nil, fmt.Errorf("findings.csv lists no findings")
	}
	finding := func(row int, name string) string { return findings[row][slices.Index(zoneFindingColumns, name)] }
	commit, elfSHA := finding(0, "battery_commit"), finding(0, "elf_sha256")
	rowOf := map[string]int{}
	for row := range findings {
		if finding(row, "battery_commit") != commit || finding(row, "elf_sha256") != elfSHA {
			return nil, nil, fmt.Errorf("findings.csv names more than one battery commit or ELF")
		}
		if _, repeated := rowOf[finding(row, "id")]; repeated {
			return nil, nil, fmt.Errorf("findings.csv lists finding %s twice", finding(row, "id"))
		}
		rowOf[finding(row, "id")] = row
	}
	if fmt.Sprintf("%x", sha256.Sum256(elf)) != elfSHA {
		return nil, nil, fmt.Errorf("the source ELF is not the ELF %s findings.csv was built on", elfSHA)
	}
	image, err := newZoneImage(elf)
	if err != nil {
		return nil, nil, err
	}
	// review is one agent's row for a finding.
	type review struct {
		verdict, reason, reviewer, date string
		followed                        []uint32
	}
	reviews := [2]map[string]review{}
	for agent, name := range []string{"review-a.csv", "review-b.csv"} {
		rows, err := readZoneCSV(filepath.Join(folder, name), zoneReviewColumns)
		if err != nil {
			return nil, nil, err
		}
		reviews[agent] = map[string]review{}
		for _, row := range rows {
			field := func(column string) string { return row[slices.Index(zoneReviewColumns, column)] }
			id := field("id")
			verdict := field("verdict") + " (" + field("type") + ")"
			types := zoneAllowlistTypes[field("verdict")]
			switch _, known := rowOf[id]; {
			case !known:
				return nil, nil, fmt.Errorf("%s names finding %s, which findings.csv does not list", name, id)
			case reviews[agent][id].verdict != "":
				return nil, nil, fmt.Errorf("%s names finding %s twice", name, id)
			case field("battery_commit") != commit || field("elf_sha256") != elfSHA:
				return nil, nil, fmt.Errorf("%s reviews finding %s against another battery commit or ELF than findings.csv", name, id)
			case !slices.Contains(types, field("type")) || field("type") == "disagreed":
				return nil, nil, fmt.Errorf("%s finding %s: the verdict %q is not cleared with a type (no reach, superset only, load only) or not cleared (open path)", name, id, verdict)
			}
			entry := review{verdict: verdict, reason: field("reason"), reviewer: field("reviewer"), date: field("date")}
			for _, text := range strings.Fields(field("followed")) {
				address, level, leveled := strings.Cut(text, "@")
				vma, err := number(address)
				depth, depthErr := strconv.Atoi(level)
				switch {
				case err != nil || !strings.HasPrefix(address, "0x"):
					return nil, nil, fmt.Errorf("%s finding %s: followed callee %q is not an address", name, id, text)
				case leveled && (depthErr != nil || depth < 1 || depth > 3):
					return nil, nil, fmt.Errorf("%s finding %s: followed callee %s is at call level %q, not 1 to 3 (plan 4b)", name, id, address, level)
				case image.codeHash(uint32(vma)) == "":
					return nil, nil, fmt.Errorf("%s finding %s: followed callee %s is not a function start in the ELF", name, id, address)
				}
				if function, _ := image.reaches.function(int(uint32(vma)-image.base) / 4); image.vma(function.first) != uint32(vma) {
					return nil, nil, fmt.Errorf("%s finding %s: followed callee %s is not a function start in the ELF (the battery puts it in the function at 0x%x)", name, id, address, image.vma(function.first))
				}
				entry.followed = append(entry.followed, uint32(vma))
			}
			reviews[agent][id] = entry
		}
		if missing := len(findings) - len(reviews[agent]); missing != 0 {
			return nil, nil, fmt.Errorf("%s has no row for %d of the %d findings", name, missing, len(findings))
		}
	}
	// The two reviews are made separately (plan 4d), so no reviewer name
	// may appear in both files.
	reviewersA := map[string]bool{}
	for _, a := range reviews[0] {
		reviewersA[a.reviewer] = true
	}
	for _, b := range reviews[1] {
		if reviewersA[b.reviewer] {
			return nil, nil, fmt.Errorf("review-a.csv and review-b.csv both name the reviewer %q: the two reviews are made by two agents separately", b.reviewer)
		}
	}
	var missingNotes []string
	for row := range findings {
		if info, err := os.Stat(filepath.Join(folder, finding(row, "note"))); err != nil || !info.Mode().IsRegular() {
			missingNotes = append(missingNotes, finding(row, "note"))
		}
	}
	if slices.Sort(missingNotes); len(missingNotes) != 0 {
		return nil, nil, fmt.Errorf("the review folder has no note %s", strings.Join(slices.Compact(missingNotes), ", "))
	}
	cell := func(text string) string { return strings.ReplaceAll(text, "|", `\|`) }
	var records []string
	var index, spot, disagreements []string
	counts := map[string]int{}
	for row := range findings {
		id := finding(row, "id")
		a, b := reviews[0][id], reviews[1][id]
		// Both agents' verdicts are "<verdict> (<type>)" here.
		record := ZoneAllowlistRecord{Zone: "stub", Kind: finding(row, "kind"), Site: finding(row, "site"), Word: finding(row, "word"), Base: finding(row, "base"),
			Function: ZoneAllowlistCode{finding(row, "function"), finding(row, "function_hash")}, Verdict: "not cleared", Type: "disagreed",
			Reviewed: ZoneAllowlistReviewed{Commit: commit, ELF: elfSHA, Date: max(a.date, b.date), By: a.reviewer + "+" + b.reviewer},
			Reason:   "A " + a.verdict + ": " + a.reason + " / B " + b.verdict + ": " + b.reason}
		switch {
		case a.verdict == b.verdict && strings.HasPrefix(a.verdict, "cleared ("):
			record.Verdict, record.Type = "cleared", strings.TrimSuffix(strings.TrimPrefix(a.verdict, "cleared ("), ")")
		case a.verdict == b.verdict:
			record.Type = "open path"
		}
		counts[record.Verdict+" ("+record.Type+")"]++
		callees := slices.Concat(a.followed, b.followed)
		if callee, err := number(finding(row, "callee")); err == nil && finding(row, "callee_hash") != "" {
			callees = append(callees, uint32(callee))
		}
		slices.Sort(callees)
		for _, callee := range slices.Compact(callees) {
			record.Callees = append(record.Callees, ZoneAllowlistCode{fmt.Sprintf("0x%x", callee), image.codeHash(callee)})
		}
		line, err := json.Marshal(record)
		if err != nil {
			return nil, nil, err
		}
		// The battery's own reader checks the record, so a reason on more
		// than one line or a reviewer name of spaces is refused here, not
		// when the battery next reads the file.
		if _, err := parseZoneAllowlist(line, image); err != nil {
			return nil, nil, fmt.Errorf("finding %s: the merged record does not read back: %w", id, err)
		}
		records = append(records, string(line))
		agreed, followed, callee := "no", "same", cmp.Or(finding(row, "callee"), "none")
		if a.verdict == b.verdict {
			agreed = "yes"
		}
		if !slices.Equal(slices.Compact(slices.Sorted(slices.Values(a.followed))), slices.Compact(slices.Sorted(slices.Values(b.followed)))) {
			followed = "differ"
		}
		note := "[note](" + finding(row, "note") + ")"
		index = append(index, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s | %s |", id, finding(row, "site"), callee, cell(finding(row, "group")), a.verdict, b.verdict, agreed, followed, note))
		if why := finding(row, "spot_check"); why != "" {
			spot = append(spot, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", id, finding(row, "site"), cell(why), a.verdict, b.verdict, agreed, note))
		}
		if agreed == "no" {
			disagreements = append(disagreements, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", id, finding(row, "site"), a.verdict, cell(a.reason), b.verdict, cell(b.reason), note))
		}
	}
	table := func(title, intro, header string, rows []string) string {
		columns := strings.Count(header, "|") - 1
		return "# " + title + "\n\n" + intro + "\n\n" + header + "\n|" + strings.Repeat(" --- |", columns) + "\n" + strings.Join(append(rows, ""), "\n")
	}
	files := map[string]string{
		"index.md": table("Zone review: stub findings",
			fmt.Sprintf("Battery commit %s, ELF %s. %d findings: %d cleared, %d not cleared (open path), %d not cleared (disagreed). \"Followed callees\" says whether the agents followed the same callees; a record names them all.",
				commit, elfSHA, len(findings), len(findings)-counts["not cleared (open path)"]-counts["not cleared (disagreed)"], counts["not cleared (open path)"], counts["not cleared (disagreed)"]),
			"| Finding | Site | Callee | Reason group | Agent A | Agent B | Agreed | Followed callees | Note |", index),
		"spot-check.md": table("Spot check",
			fmt.Sprintf("The pre-picked sample, %d findings: the first finding of each callee by site address, and the first, middle and last finding of each reason group.", len(spot)),
			"| Finding | Site | Picked as | Agent A | Agent B | Agreed | Note |", spot),
		"disagreements.md": table("Disagreements",
			fmt.Sprintf("%d findings the agents did not agree on. Each stays not cleared (disagreed) until the owner decides it.", len(disagreements)),
			"| Finding | Site | Agent A | Agent A's reason | Agent B | Agent B's reason | Note |", disagreements),
	}
	return records, files, nil
}
