package main

import (
	"encoding/json"
	"testing"
)

// TestProbePreflight checks the read-only rig report: profile admission, the
// shared run root checks and the overall status rule. The residue check
// reads the real machine, so its outcome is not asserted.
func TestProbePreflight(t *testing.T) {
	for _, raw := range []string{`not json`, `{"root":"relative"}`} {
		if _, err := preflightProbeRig([]byte(raw)); err == nil {
			t.Fatal("preflight admitted", raw)
		}
	}
	root := privateProbeTestRoot(t)
	raw, _ := json.Marshal(ProbeLifecycleProfile{Root: root})
	report, err := preflightProbeRig(raw)
	if err != nil || report.Root != root || len(report.Checks) < 3 {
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
}
