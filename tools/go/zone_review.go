package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// zoneReasonGroup is a finding's reason group (plan 2a), by the kind or
// reason the strict walk gave it: an unmodelled operand, a stored register,
// a call between the base and the transfer, a forward branch, a walk end,
// return or control flow, or an incomplete callee summary. A reason
// outside these six is "other", so a new reason in the walk shows in the
// review files instead of joining a group silently.
func zoneReasonGroup(finding ZoneBatteryRef) string {
	switch {
	case strings.HasPrefix(finding.Kind, "escape ("+zoneUnmodelledOperand+" "):
		return "unmodelled operand"
	case strings.HasPrefix(finding.Kind, "escape ("+zoneStoredOperand+" "):
		return "stored register"
	case finding.Reason == zoneCallBetweenReason, finding.Reason == zoneForwardBranchReason:
		return finding.Reason
	case finding.Reason == zoneWindowEndReason, finding.Reason == zoneReturnedReason, finding.Reason == zoneControlFlowReason:
		return "walk end, return or control flow"
	case zoneSummaryReasons.MatchString(finding.Reason):
		return "callee summary incomplete"
	}
	return "other"
}

// zoneSpotChecks says, for findings in site order with their reason
// groups, why the owner's spot check picks each one ("" when it does not):
// the first finding of each callee, and the first, middle and last finding
// of each reason group (plan 4e).
func zoneSpotChecks(findings []ZoneBatteryRef, groups []string) []string {
	why := make([][]string, len(findings))
	members := map[string][]int{}
	seen := map[string]bool{}
	for i, finding := range findings {
		if finding.Callee != "" && !seen[finding.Callee] {
			seen[finding.Callee] = true
			why[i] = append(why[i], "first finding of callee "+finding.Callee)
		}
		members[groups[i]] = append(members[groups[i]], i)
	}
	for _, group := range slices.Sorted(maps.Keys(members)) {
		in := members[group]
		picks := map[int][]string{} // a small group picks one finding more than once
		for _, pick := range []struct {
			name string
			at   int
		}{{"first", 0}, {"middle", (len(in) - 1) / 2}, {"last", len(in) - 1}} {
			picks[in[pick.at]] = append(picks[in[pick.at]], pick.name)
		}
		for _, i := range slices.Sorted(maps.Keys(picks)) {
			why[i] = append(why[i], strings.Join(picks[i], ", ")+" of group "+group)
		}
	}
	joined := make([]string, len(findings))
	for i := range why {
		joined[i] = strings.Join(why[i], "; ")
	}
	return joined
}

// zoneFindingRows builds findings.csv, header first, from a battery report
// made by a clean build at a known revision: one row per stub finding the
// agents review, in site order, each with a stable id built from its site,
// kind and base. Those are the remaining findings that are neither loop
// findings (assumption A1) nor already reviewed, the ones
// countProbeZoneBattery counts as never reviewed. A row carries what a
// record needs as the battery computed it (ZoneBatteryRef), the reason
// group (zoneReasonGroup), the note that explains it (callees/<callee>.md
// when it has a callee, else sites/<function>.md) and, when the spot check
// picks it, why (zoneSpotChecks).
func zoneFindingRows(report ZoneBatteryReport) ([][]string, error) {
	if report.UnpinnableReason != "" || report.BatteryRevision == "" || len(report.ELFSHA256) != 64 {
		return nil, fmt.Errorf("findings need a battery report from a clean build at a known revision, on a named ELF")
	}
	stub := slices.IndexFunc(report.Zones, func(zone ZoneBatteryZone) bool { return zone.Name == zoneStub })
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
	groups := make([]string, len(findings))
	for i, finding := range findings {
		groups[i] = zoneReasonGroup(finding)
	}
	spotChecks := zoneSpotChecks(findings, groups)
	rows := [][]string{zoneFindingColumns}
	ids := map[string]bool{}
	for i, finding := range findings {
		// The id is the site, the kind's register words and the base:
		// "100064-a0-100000" for escape ($a0) at 0x100064 from 0x100000.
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
		note := "sites/" + finding.Function + ".md"
		if finding.Callee != "" {
			note = "callees/" + finding.Callee + ".md"
		}
		rows = append(rows, []string{id, finding.VMA, finding.Kind, finding.Word, finding.Target, finding.Reason, groups[i], finding.Function, finding.FunctionHash,
			finding.Callee, finding.CalleeHash, note, spotChecks[i], report.BatteryRevision, report.ELFSHA256})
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

// zoneFindingsFile is findings.csv as the merge reads it: its rows (header
// left out), the row of each id, and the battery commit and ELF every row
// names.
type zoneFindingsFile struct {
	rows        [][]string
	row         map[string]int
	commit, elf string
}

// field is the value of a findings.csv column in a row.
func (findings zoneFindingsFile) field(row int, column string) string {
	return findings.rows[row][slices.Index(zoneFindingColumns, column)]
}

// readZoneFindings reads the review folder's findings.csv, refusing a file
// with no findings, a repeated id, or rows that name more than one battery
// commit or ELF.
func readZoneFindings(folder string) (zoneFindingsFile, error) {
	rows, err := readZoneCSV(filepath.Join(folder, "findings.csv"), zoneFindingColumns)
	if err != nil {
		return zoneFindingsFile{}, err
	}
	if len(rows) == 0 {
		return zoneFindingsFile{}, fmt.Errorf("findings.csv lists no findings")
	}
	findings := zoneFindingsFile{rows: rows, row: map[string]int{}}
	findings.commit, findings.elf = findings.field(0, "battery_commit"), findings.field(0, "elf_sha256")
	for row := range rows {
		id := findings.field(row, "id")
		if _, repeated := findings.row[id]; repeated {
			return zoneFindingsFile{}, fmt.Errorf("findings.csv lists finding %s twice", id)
		}
		if findings.field(row, "battery_commit") != findings.commit || findings.field(row, "elf_sha256") != findings.elf {
			return zoneFindingsFile{}, fmt.Errorf("findings.csv names more than one battery commit or ELF")
		}
		findings.row[id] = row
	}
	return findings, nil
}

// zoneReview is one agent's row for a finding.
type zoneReview struct {
	verdict                zoneVerdict
	reason, reviewer, date string
	followed               []uint32 // the callees followed (plan 4b)
}

// readZoneReview reads one agent's review file (review-a.csv or
// review-b.csv) and returns its rows by finding id. It refuses a row for
// an id findings.csv does not list or one already given, a row made
// against another battery commit or ELF, a verdict or type outside
// zoneAllowlistTypes or "disagreed" (the merge's own type), a followed
// callee that is not a function start in image or is stated at a call
// level beyond plan 4b's 3, and a file without a row for every finding.
func readZoneReview(path string, findings zoneFindingsFile, image zoneImage) (map[string]zoneReview, error) {
	name := filepath.Base(path)
	rows, err := readZoneCSV(path, zoneReviewColumns)
	if err != nil {
		return nil, err
	}
	reviews := map[string]zoneReview{}
	for _, row := range rows {
		field := func(column string) string { return row[slices.Index(zoneReviewColumns, column)] }
		id := field("id")
		verdict := zoneVerdict{field("verdict"), field("type")}
		_, known := findings.row[id]
		_, repeated := reviews[id]
		switch {
		case !known:
			return nil, fmt.Errorf("%s names finding %s, which findings.csv does not list", name, id)
		case repeated:
			return nil, fmt.Errorf("%s names finding %s twice", name, id)
		case field("battery_commit") != findings.commit || field("elf_sha256") != findings.elf:
			return nil, fmt.Errorf("%s reviews finding %s against another battery commit or ELF than findings.csv", name, id)
		case !slices.Contains(zoneAllowlistTypes[verdict.Verdict], verdict.Type) || verdict.Type == zoneDisagreed:
			return nil, fmt.Errorf("%s finding %s: the verdict %q is not cleared with a type (no reach, superset only, load only) or not cleared (open path)", name, id, verdict)
		}
		review := zoneReview{verdict: verdict, reason: field("reason"), reviewer: field("reviewer"), date: field("date")}
		for _, text := range strings.Fields(field("followed")) {
			address, level, leveled := strings.Cut(text, "@")
			vma, err := number(address) // 32 bits at most
			depth, depthErr := strconv.Atoi(level)
			switch {
			case err != nil || !strings.HasPrefix(address, "0x"):
				return nil, fmt.Errorf("%s finding %s: followed callee %q is not an address", name, id, text)
			case leveled && (depthErr != nil || depth < 1 || depth > 3):
				return nil, fmt.Errorf("%s finding %s: followed callee %s is at call level %q, not 1 to 3 (plan 4b)", name, id, address, level)
			}
			switch start, ok := image.functionStart(uint32(vma)); {
			case !ok:
				return nil, fmt.Errorf("%s finding %s: followed callee %s is not a function start in the ELF (it is not an aligned code address)", name, id, address)
			case start != uint32(vma):
				return nil, fmt.Errorf("%s finding %s: followed callee %s is not a function start in the ELF (the battery puts it in the function at 0x%x)", name, id, address, start)
			}
			review.followed = append(review.followed, uint32(vma))
		}
		reviews[id] = review
	}
	if missing := len(findings.rows) - len(reviews); missing != 0 {
		return nil, fmt.Errorf("%s has no row for %d of the %d findings", name, missing, len(findings.rows))
	}
	return reviews, nil
}

// mergeZoneFinding merges the two agents' reviews of one finding into its
// allowlist record. The record takes the agents' verdict when they gave
// the same one (cleared with one type, or both open path), and is "not
// cleared" with "disagreed" otherwise; its reason keeps both agents'
// reasons. It names the finding's own callee and every callee either agent
// followed (the union), each hashed on image by the battery (codeHash).
func mergeZoneFinding(findings zoneFindingsFile, row int, a, b zoneReview, image zoneImage) ZoneAllowlistRecord {
	record := ZoneAllowlistRecord{Zone: zoneStub, Kind: findings.field(row, "kind"), Site: findings.field(row, "site"), Word: findings.field(row, "word"), Base: findings.field(row, "base"),
		Function: ZoneAllowlistCode{findings.field(row, "function"), findings.field(row, "function_hash")}, Verdict: zoneNotCleared, Type: zoneDisagreed,
		Reviewed: ZoneAllowlistReviewed{Commit: findings.commit, ELF: findings.elf, Date: max(a.date, b.date), By: a.reviewer + "+" + b.reviewer},
		Reason:   "A " + a.verdict.String() + ": " + a.reason + " / B " + b.verdict.String() + ": " + b.reason}
	if a.verdict == b.verdict {
		record.Verdict, record.Type = a.verdict.Verdict, a.verdict.Type
	}
	callees := slices.Concat(a.followed, b.followed)
	if callee, err := number(findings.field(row, "callee")); err == nil && findings.field(row, "callee_hash") != "" {
		callees = append(callees, uint32(callee))
	}
	slices.Sort(callees)
	for _, callee := range slices.Compact(callees) {
		record.Callees = append(record.Callees, ZoneAllowlistCode{fmt.Sprintf("0x%x", callee), image.codeHash(callee)})
	}
	return record
}

// renderZoneReview writes the owner's review files (plan 4e) by name:
// index.md, one row per finding, spot-check.md, the findings the spot check
// picks, and disagreements.md, the findings the agents did not agree on,
// both reasons side by side. records are the merged records in findings
// order.
func renderZoneReview(findings zoneFindingsFile, reviews [2]map[string]zoneReview, records []ZoneAllowlistRecord) map[string]string {
	cell := func(text string) string { return strings.ReplaceAll(text, "|", `\|`) }
	var index, spot, disagreements []string
	counts := map[zoneVerdict]int{}
	for row, record := range records {
		id := findings.field(row, "id")
		a, b := reviews[0][id], reviews[1][id]
		counts[zoneVerdict{record.Verdict, record.Type}]++
		agreed, followed := "no", "same"
		if a.verdict == b.verdict {
			agreed = "yes"
		}
		if !slices.Equal(slices.Compact(slices.Sorted(slices.Values(a.followed))), slices.Compact(slices.Sorted(slices.Values(b.followed)))) {
			followed = "differ"
		}
		site, note := findings.field(row, "site"), "[note]("+findings.field(row, "note")+")"
		index = append(index, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s | %s |", id, site, cmp.Or(findings.field(row, "callee"), "none"), cell(findings.field(row, "group")),
			a.verdict, b.verdict, agreed, followed, note))
		if why := findings.field(row, "spot_check"); why != "" {
			spot = append(spot, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", id, site, cell(why), a.verdict, b.verdict, agreed, note))
		}
		if agreed == "no" {
			disagreements = append(disagreements, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", id, site, a.verdict, cell(a.reason), b.verdict, cell(b.reason), note))
		}
	}
	table := func(title, intro, header string, rows []string) string {
		columns := strings.Count(header, "|") - 1
		return "# " + title + "\n\n" + intro + "\n\n" + header + "\n|" + strings.Repeat(" --- |", columns) + "\n" + strings.Join(append(rows, ""), "\n")
	}
	open, disagreed := counts[zoneVerdict{zoneNotCleared, zoneOpenPath}], counts[zoneVerdict{zoneNotCleared, zoneDisagreed}]
	return map[string]string{
		"index.md": table("Zone review: stub findings",
			fmt.Sprintf("Battery commit %s, ELF %s. %d findings: %d cleared, %d not cleared (open path), %d not cleared (disagreed). \"Followed callees\" says whether the agents followed the same callees; a record names them all.",
				findings.commit, findings.elf, len(records), len(records)-open-disagreed, open, disagreed),
			"| Finding | Site | Callee | Reason group | Agent A | Agent B | Agreed | Followed callees | Note |", index),
		"spot-check.md": table("Spot check",
			fmt.Sprintf("The pre-picked sample, %d findings: the first finding of each callee by site address, and the first, middle and last finding of each reason group.", len(spot)),
			"| Finding | Site | Picked as | Agent A | Agent B | Agreed | Note |", spot),
		"disagreements.md": table("Disagreements",
			fmt.Sprintf("%d findings the agents did not agree on. Each is a not-cleared record (disagreed), counted and open until the owner decides it.", len(disagreements)),
			"| Finding | Site | Agent A | Agent A's reason | Agent B | Agent B's reason | Note |", disagreements),
	}
}

// mergeZoneReviews joins review-a.csv and review-b.csv in folder with its
// findings.csv by finding id (plan 4d) and returns the allowlist records
// as JSON lines for the allowlist file, in findings order, and the owner's
// review files by name (renderZoneReview). Each record is
// mergeZoneFinding's, read back through parseZoneAllowlist so that a
// record the battery would refuse (a reason on two lines) is refused here.
//
// Besides what readZoneFindings and readZoneReview refuse, it refuses an
// elf unlike the findings file's, a reviewer named in both files (the two
// reviews are made separately), and a missing note. It trusts
// findings.csv, as -zone-findings wrote it from the battery report, for
// each finding's kind, word, function and callee: a wrong value there is
// not caught here but surfaces when the battery reads the records, as a
// stale record (a FAIL).
func mergeZoneReviews(folder string, elf []byte) ([]string, map[string]string, error) {
	findings, err := readZoneFindings(folder)
	if err != nil {
		return nil, nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(elf)) != findings.elf {
		return nil, nil, fmt.Errorf("the source ELF is not the ELF %s findings.csv was built on", findings.elf)
	}
	image, err := newZoneImage(elf)
	if err != nil {
		return nil, nil, err
	}
	var reviews [2]map[string]zoneReview
	for agent, name := range []string{"review-a.csv", "review-b.csv"} {
		if reviews[agent], err = readZoneReview(filepath.Join(folder, name), findings, image); err != nil {
			return nil, nil, err
		}
	}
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
	for row := range findings.rows {
		if info, err := os.Stat(filepath.Join(folder, findings.field(row, "note"))); err != nil || !info.Mode().IsRegular() {
			missingNotes = append(missingNotes, findings.field(row, "note"))
		}
	}
	if slices.Sort(missingNotes); len(missingNotes) != 0 {
		return nil, nil, fmt.Errorf("the review folder has no note %s", strings.Join(slices.Compact(missingNotes), ", "))
	}
	var records []ZoneAllowlistRecord
	var lines []string
	for row := range findings.rows {
		id := findings.field(row, "id")
		record := mergeZoneFinding(findings, row, reviews[0][id], reviews[1][id], image)
		line, err := json.Marshal(record)
		if err != nil {
			return nil, nil, err
		}
		if _, err := parseZoneAllowlist(line, image); err != nil {
			return nil, nil, fmt.Errorf("finding %s: the merged record does not read back: %w", id, err)
		}
		records, lines = append(records, record), append(lines, string(line))
	}
	return lines, renderZoneReview(findings, reviews, records), nil
}

// writeZoneFindings is -zone-findings: findings.csv, from the battery
// report at reportPath, to stdout.
func writeZoneFindings(reportPath string, stdout io.Writer) error {
	raw, err := readInput(reportPath, 128<<20)
	if err != nil {
		return err
	}
	var report ZoneBatteryReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return fmt.Errorf("zone battery report %s: %w", reportPath, err)
	}
	rows, err := zoneFindingRows(report)
	if err != nil {
		return err
	}
	return csv.NewWriter(stdout).WriteAll(rows)
}

// writeZoneReview is -zone-review: it merges the reviews in folder against
// the ELF at sourcePath, writes the review files into folder and the
// allowlist records to stdout. Every review file must be new: one already
// there is refused before any is written, and each is created exclusively.
func writeZoneReview(folder, sourcePath string, stdout io.Writer) error {
	elf, err := readInput(sourcePath, 128<<20)
	if err != nil {
		return err
	}
	records, files, err := mergeZoneReviews(folder, elf)
	if err != nil {
		return err
	}
	names := slices.Sorted(maps.Keys(files))
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(folder, name)); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("review folder file %s already exists", name)
		}
	}
	for _, name := range names {
		file, err := os.OpenFile(filepath.Join(folder, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, writeErr := file.WriteString(files[name])
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(stdout, strings.Join(records, "\n"))
	return err
}
