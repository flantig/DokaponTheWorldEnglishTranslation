package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

	// Each missing prerequisite gives its own FAIL with a detail that names
	// the thing and the fix (M8, both OS paths: these rows also run in the
	// Windows test binary on NTFS). Rows marked posix rely on POSIX file
	// modes and are left out on Windows. The settings contract rows live in
	// TestProbeWindowsProfileScope; the Windows-only rig facts read the real
	// machine and are not asserted here.
	probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
	probeCampaignResidue = func(*ProbeLifecycleProfile) ([]string, error) { return []string{}, nil }
	t.Cleanup(func() {
		probeCampaignFreeDisk, probeCampaignResidue = probeAvailableStorage, observeProbeCampaignResidue
	})
	standIn, _ := probeLifecycleTestProfile(t, "preflight-rows")
	type refusal struct {
		name, check string
		posix       bool
		detail      []string
		breakRig    func(t *testing.T, profile *ProbeLifecycleProfile)
	}
	rows := []refusal{
		{name: "all present", check: "pinned inputs present and matching", detail: []string{"5 inputs match their pins"}},
		{name: "root missing", check: "run root private and owned", detail: []string{"absent"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			profile.Root = filepath.Join(profile.Root, "absent")
		}},
		{name: "root not private", check: "run root private and owned", posix: true, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			if err := os.Chmod(profile.Root, 0755); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "free space", check: "run root free space", detail: []string{"39 GiB free, 40 GiB required"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 39 << 30, nil }
		}},
		{name: "residue", check: "no PCSX2 process or PINE endpoint", detail: []string{"PCSX2 residue", "pcsx2-qt pid 7"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			probeCampaignResidue = func(*ProbeLifecycleProfile) ([]string, error) { return []string{"pcsx2-qt pid 7"}, nil }
		}},
		{name: "card linked", check: "pinned inputs present and matching", detail: []string{"memory card", "another hard link", "its own copy"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			if err := os.Link(profile.Inputs["card"].Path, profile.Inputs["card"].Path+".link"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "bios unreadable", check: "pinned inputs present and matching", posix: true, detail: []string{"BIOS file", "cannot be opened", "may read it"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			if err := os.Chmod(profile.Inputs["bios"].Path, 0); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, role := range []string{"iso", "settings", "bios", "card", "program"} {
		noun := probePreflightInputNouns[role]
		rows = append(rows, refusal{name: role + " missing", check: "pinned inputs present and matching", detail: []string{noun, "not found", "copy the pinned file"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			if role == "program" {
				profile.Program.Path += ".absent"
				return
			}
			input := profile.Inputs[role]
			input.Path += ".absent"
			profile.Inputs[role] = input
		}}, refusal{name: role + " hash", check: "pinned inputs present and matching", detail: []string{noun, "another sha256", "copy the pinned file again"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
			if role == "program" {
				profile.Program.SHA256 = strings.Repeat("0", 64)
				return
			}
			input := profile.Inputs[role]
			input.SHA256 = strings.Repeat("0", 64)
			profile.Inputs[role] = input
		}})
		if role != "program" {
			rows = append(rows, refusal{name: role + " writable", check: "pinned inputs present and matching", detail: []string{noun, "not the pinned file", "read-only"}, breakRig: func(t *testing.T, profile *ProbeLifecycleProfile) {
				if err := os.Chmod(profile.Inputs[role].Path, 0600); err != nil {
					t.Fatal(err)
				}
			}})
		}
	}
	for _, row := range rows {
		// W-0 runs this test natively and admits no skip: the POSIX rows are
		// left out on Windows (probeW0NativeTests counts the rest).
		if row.posix && runtime.GOOS == "windows" {
			continue
		}
		t.Run(row.name, func(t *testing.T) {
			profile := standIn
			profile.Root = privateProbeTestRoot(t)
			profile.Inputs = map[string]RegistryInput{}
			sources := t.TempDir()
			for role, input := range standIn.Inputs {
				data, err := os.ReadFile(input.Path)
				input.Path = filepath.Join(sources, role+".bin")
				if err != nil || os.WriteFile(input.Path, data, 0400) != nil {
					t.Fatal("stand-in input", role, err)
				}
				profile.Inputs[role] = input
			}
			if row.breakRig != nil {
				t.Cleanup(func() {
					probeCampaignFreeDisk = func(*os.File) (uint64, error) { return 50 << 30, nil }
					probeCampaignResidue = func(*ProbeLifecycleProfile) ([]string, error) { return []string{}, nil }
				})
				row.breakRig(t, &profile)
			}
			raw, _ := json.Marshal(profile)
			report, err := preflightProbeRig(raw)
			index := slices.IndexFunc(report.Checks, func(check ProbePreflightCheck) bool { return check.Name == row.check })
			if err != nil || index < 0 {
				t.Fatal("preflight", report, err)
			}
			check, want := report.Checks[index], "FAIL"
			if row.breakRig == nil {
				want = "PASS"
			}
			if check.Status != want || want == "FAIL" && report.Status != "FAIL" {
				t.Fatalf("%s: want %s, got %+v (report %s)", row.check, want, check, report.Status)
			}
			for _, part := range row.detail {
				if !strings.Contains(check.Detail, part) {
					t.Errorf("%s detail %q lacks %q", row.check, check.Detail, part)
				}
			}
		})
	}
}
