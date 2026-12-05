package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestProbeArtifactIncremental covers the scoped accounting of long frame
// runs: running totals against the recount, the unclaimed-name and shape
// refusals (reported once, then charged), the scope of a call against the
// audit, and the append owner's refusals.
func TestProbeArtifactIncremental(t *testing.T) {
	setup := func(t *testing.T) (*ProbeArtifactBudget, string) {
		root := privateProbeTestRoot(t)
		if err := os.WriteFile(filepath.Join(root, "lifecycle.lock"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(root)
		if err != nil {
			t.Fatal(err)
		}
		budget := &ProbeArtifactBudget{MaxFiles: 1000, MaxBytes: 1 << 30, FinalizerFiles: 10, FinalizerBytes: 1 << 20, Roots: map[string]os.FileInfo{root: info}, NativeFiles: map[string]os.FileInfo{}, SnapshotRoots: map[string]os.FileInfo{}, RunRoot: root, ProfileTree: filepath.Join(root, "profile"), AuditPeriod: time.Hour}
		if err := accountProbeArtifacts(budget, probeArtifactReserve, nil); err != nil || !budget.Baseline[filepath.Join(root, "lifecycle.lock")] || budget.audits != 1 {
			t.Fatal("first walk did not admit the baseline", err)
		}
		return budget, root
	}
	write := func(budget *ProbeArtifactBudget, class ProbeArtifactClass, path string, data []byte) error {
		return writeProbeArtifact(budget, class, path, bytes.NewReader(data), int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data)), 0600)
	}
	// tick runs one sampler tick and returns the refusal it queued, if any. A
	// refusal must not fail a call that does not act on the refused path.
	tick := func(t *testing.T, budget *ProbeArtifactBudget) *probeArtifactRefusal {
		t.Helper()
		before := len(budget.pendingRefusals)
		if err := accountProbeArtifacts(budget, probeArtifactReserve, nil); err != nil {
			t.Fatal("a refusal failed an unrelated call", err)
		}
		if len(budget.pendingRefusals) == before {
			return nil
		}
		return budget.pendingRefusals[len(budget.pendingRefusals)-1]
	}
	t.Run("running totals match the recount after every action", func(t *testing.T) {
		budget, root := setup(t)
		part := filepath.Join(root, "part-001")
		if err := os.Mkdir(part, 0700); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Lstat(part)
		budget.Roots[part] = info
		check := func(step string) {
			t.Helper()
			if sum := sumProbeExposure(budget); sum != budget.totals {
				t.Fatalf("%s: running %+v, recount %+v", step, budget.totals, sum)
			}
		}
		for index := range 12 {
			directory, class := root, probeArtifactNormal
			if index%2 == 1 {
				directory = part
			}
			if index%5 == 4 {
				class = probeArtifactFinalizer
			}
			if err := write(budget, class, filepath.Join(directory, fmt.Sprintf("f%02d.json", index)), bytes.Repeat([]byte{'x'}, 10*(index+1))); err != nil {
				t.Fatal(index, err)
			}
			check(fmt.Sprintf("write %d", index))
		}
		// A larger reservation, then its commit at a smaller size.
		big := ProbeArtifactClaim{ID: "artifact:big", Path: filepath.Join(part, "big.bin"), MaxFinalBytes: 4096}
		if err := accountProbeArtifacts(budget, probeArtifactReserve, []ProbeArtifactClaim{big}); err != nil {
			t.Fatal(err)
		}
		check("reserve")
		if err := os.WriteFile(big.Path, []byte("small"), 0600); err != nil {
			t.Fatal(err)
		}
		big.ExpectedInfo, _ = os.Lstat(big.Path)
		big.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("small")))
		if err := accountProbeArtifacts(budget, probeArtifactCommit, []ProbeArtifactClaim{big}); err != nil {
			t.Fatal(err)
		}
		check("commit")
		// Release after removal.
		if err := os.Remove(big.Path); err != nil {
			t.Fatal(err)
		}
		if err := accountProbeArtifacts(budget, probeArtifactRelease, []ProbeArtifactClaim{big}); err != nil {
			t.Fatal(err)
		}
		check("release")
		audits := budget.audits
		budget.nextAudit = time.Time{}
		if err := accountProbeArtifacts(budget, probeArtifactReserve, nil); err != nil || budget.audits != audits+1 {
			t.Fatal("audit after the sequence", err)
		}
		// A drifted total is fatal at the next audit.
		budget.totals.OrdinaryBytes++
		budget.nextAudit = time.Time{}
		if err := accountProbeArtifacts(budget, probeArtifactReserve, nil); err == nil {
			t.Fatal("drifted totals passed the audit")
		}
	})
	t.Run("an unclaimed name is refused once at the next tick, then charged", func(t *testing.T) {
		budget, root := setup(t)
		path := filepath.Join(root, "planted.png")
		if err := os.WriteFile(path, []byte("\x89PNG\r\n\x1a\n0000"), 0600); err != nil {
			t.Fatal(err)
		}
		refused := tick(t, budget)
		if refused == nil || refused.Rule != "unclaimed-name" || refused.Detected != "png" || refused.Size != 12 || refused.Links != 1 || len(budget.pendingRefusals) != 1 || budget.forcedAudits != 1 {
			t.Fatalf("planted name: %+v", refused)
		}
		budget.nextAudit = time.Time{}
		if again := tick(t, budget); again != nil || budget.held[path] != 12 {
			t.Fatal("refused name was reported again or not charged", again)
		}
	})
	t.Run("a refusal fails a call that acts on its path", func(t *testing.T) {
		budget, root := setup(t)
		path := filepath.Join(root, "taken.json")
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		budget.nextStampCheck = time.Now().Add(time.Hour) // Found by the claim's own folder listing.
		err := accountProbeArtifacts(budget, probeArtifactReserve, []ProbeArtifactClaim{{ID: "artifact:" + path, Path: path, MaxFinalBytes: 10}})
		var refused *probeArtifactRefusal
		if !errors.As(err, &refused) || refused.Path != path || refused.Rule != "unclaimed-name" || budget.claims["artifact:"+path].Path != "" {
			t.Fatal("a reserve over an unclaimed file was not refused", err)
		}
	})
	t.Run("shape rules refuse with their rule names", func(t *testing.T) {
		budget, root := setup(t)
		committed := filepath.Join(root, "kept.json")
		if err := write(budget, probeArtifactNormal, committed, []byte("{}")); err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			rule, detected string
			make           func() error
		}{
			{"not-regular", "symlink", func() error { return os.Symlink("/etc/hostname", filepath.Join(root, "link")) }},
			{"hard-link", "json", func() error { return os.Link(committed, filepath.Join(root, "linked.json")) }},
		} {
			if err := row.make(); err != nil {
				t.Fatal(err)
			}
			budget.nextAudit = time.Time{}
			refused := tick(t, budget)
			if refused == nil || refused.Rule != row.rule || refused.Detected != row.detected {
				t.Fatalf("%s: %+v", row.rule, refused)
			}
		}
	})
	t.Run("a scoped call misses an in-place edit that the next audit refuses", func(t *testing.T) {
		budget, root := setup(t)
		path := filepath.Join(root, "kept.txt")
		if err := write(budget, probeArtifactNormal, path, []byte("abcdef")); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.WriteAt([]byte("X"), 2)
		_ = file.Close()
		other := filepath.Join(root, "receipts")
		if err := os.Mkdir(other, 0700); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Lstat(other)
		budget.Roots[other] = info
		budget.nextStampCheck = time.Now().Add(time.Hour) // No folder stamp check due.
		if err := write(budget, probeArtifactNormal, filepath.Join(other, "next.json"), []byte("{}")); err != nil {
			t.Fatal("scoped call walked outside its claim", err)
		}
		budget.nextAudit = time.Time{}
		refused := tick(t, budget)
		if refused == nil || refused.Rule != "changed-immutable" || refused.Path != path {
			t.Fatalf("audit missed the edit: %+v", refused)
		}
	})
	t.Run("a call's own folder churn forces no audit; another folder's does", func(t *testing.T) {
		budget, root := setup(t)
		part := filepath.Join(root, "part-001")
		snapshot := filepath.Join(root, "snapshots")
		for _, directory := range []string{part, snapshot} {
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
		}
		info, _ := os.Lstat(part)
		budget.Roots[part] = info
		info, _ = os.Lstat(snapshot)
		budget.SnapshotRoots[snapshot] = info
		budget.nextAudit = time.Time{} // Stamp the new folders.
		if err := accountProbeArtifacts(budget, probeArtifactReserve, nil); err != nil {
			t.Fatal(err)
		}
		forced, audits := budget.forcedAudits, budget.audits
		for index := range 5 {
			// A capture's PNG is born and unlinked in the snapshot root, then its
			// JPEG lands in the part folder.
			png := filepath.Join(snapshot, "shot.png")
			if err := os.WriteFile(png, []byte("png"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(png); err != nil {
				t.Fatal(err)
			}
			budget.nextStampCheck = time.Time{}
			if err := write(budget, probeArtifactNormal, filepath.Join(part, fmt.Sprintf("f%04d.jpg", index)), []byte("jpeg")); err != nil {
				t.Fatal(index, err)
			}
		}
		if budget.forcedAudits != forced || budget.audits != audits {
			t.Fatalf("own churn forced audits: forced %d, audits %d", budget.forcedAudits-forced, budget.audits-audits)
		}
		if err := os.WriteFile(filepath.Join(root, "planted.bin"), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		budget.nextStampCheck = time.Time{}
		if refused := tick(t, budget); refused == nil || refused.Rule != "unclaimed-name" || budget.forcedAudits != forced+1 {
			t.Fatalf("a plant elsewhere did not force an audit: %+v, forced %d", refused, budget.forcedAudits-forced)
		}
	})
	t.Run("the append owner refuses a changed file", func(t *testing.T) {
		root := privateProbeTestRoot(t)
		path := filepath.Join(root, "frames.csv")
		header := []byte("frame,t\n")
		if err := os.WriteFile(path, header, 0600); err != nil {
			t.Fatal(err)
		}
		info, _ := os.Lstat(path)
		var log probeAppendFile
		if err := log.adopt(nil, nil, path, header, info); err != nil {
			t.Fatal(err)
		}
		defer log.close()
		if from, _, err := log.append([]byte("1,0.5\n")); err != nil || from != int64(len(header)) {
			t.Fatal("append", from, err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.WriteAt([]byte("F"), 0)
		_ = file.Close()
		if _, _, err := log.append([]byte("2,1.0\n")); err == nil {
			t.Fatal("append accepted a rewritten file")
		}
	})
}
