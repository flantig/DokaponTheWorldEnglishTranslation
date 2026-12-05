package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"
	"testing"
)

// TestProbePreflight checks the read-only rig report: profile admission, the
// shared run root checks and the overall status rule. The residue check
// reads the real machine, so its outcome is not asserted.
func TestProbePreflight(t *testing.T) {
	// The Windows rig (W-0) requires this line in its native test run: it
	// names the binary that actually ran, read by that binary itself.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s%x", probeW0BinaryLine, sha256.Sum256(program))
	for _, raw := range []string{`not json`, `{"root":"relative"}`} {
		if _, err := preflightProbeRig([]byte(raw)); err == nil {
			t.Fatal("preflight admitted", raw)
		}
	}
	root := privateProbeTestRoot(t)
	raw, _ := json.Marshal(ProbeLifecycleProfile{Root: root})
	report, err := preflightProbeRig(raw)
	if err != nil || report.Root != root || report.ProfileSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || len(report.Checks) < 3 {
		t.Fatal("preflight report", report, err)
	}
	statuses := map[string]string{}
	failed := false
	for _, check := range report.Checks {
		statuses[check.Name] = check.Status
		failed = failed || check.Status == "FAIL"
	}
	if statuses["run root private and owned"] != "PASS" || statuses["run root free space"] == "" {
		t.Fatal("run root checks", report.Checks)
	}
	if failed != (report.Status == "FAIL") {
		t.Fatal("overall status does not follow the checks", report.Status, report.Checks)
	}
	// Owner-confirmed items are listed apart and never lower the status.
	for _, check := range report.Checks {
		if check.Status == "OWNER_CONFIRM" {
			t.Fatal("owner item among the checks", check)
		}
	}
	if background := slices.ContainsFunc(report.OwnerConfirm, func(check ProbePreflightCheck) bool {
		return check.Name == "PCSX2 reads the pad in the background" && check.Status == "OWNER_CONFIRM"
	}); background != (runtime.GOOS == "windows") {
		t.Fatal("background pad input owner item", report.OwnerConfirm)
	}
	// A Windows report names exactly the items the W-0 rig requires. This
	// profile is not admitted, so its source settings are not checked.
	if runtime.GOOS == "windows" {
		names := []string{}
		for _, check := range slices.Concat(report.Checks, report.OwnerConfirm) {
			names = append(names, check.Name)
			if !slices.Contains(probePreflightWindowsChecks, check.Name) {
				t.Error("Windows preflight item missing from the W-0 list", check.Name)
			}
		}
		for _, name := range probePreflightWindowsChecks {
			if !slices.Contains(names, name) && name != "source PCSX2.ini settings contract" {
				t.Error("Windows preflight lacks", name)
			}
		}
	}
}
