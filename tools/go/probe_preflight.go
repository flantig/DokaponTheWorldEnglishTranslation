package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ProbePreflightReport is the read-only rig check before a campaign run. It
// changes no setting: every check reports PASS, FAIL or UNOBSERVED (could not
// be read), with what it saw. OwnerConfirm lists what the owner confirms by
// hand in owner-confirm.json (status OWNER_CONFIRM: for example background pad
// input, or the Defender exclusion that needs administrator rights to read);
// those items never lower Status.
type ProbePreflightReport struct {
	Version      int                   `json:"version"`
	Platform     string                `json:"platform"`
	Root         string                `json:"root"`
	Status       string                `json:"status"`
	Checks       []ProbePreflightCheck `json:"checks"`
	OwnerConfirm []ProbePreflightCheck `json:"owner_confirm"`
	// ProfileSHA256 is the sha256 of the profile bytes the preflight
	// checked; the Windows smoke (W-1) must run that very profile.
	ProfileSHA256 string `json:"profile_sha256"`
}

type ProbePreflightCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// probePreflightWindowsChecks names every item a Windows preflight reports
// (plan 5.2), as a check or an owner_confirm item; the Windows rig (W-0)
// requires each one. probePreflightViGEmChecks are added for the vigem-x360
// pad. TestProbePreflight holds the Windows report to these lists.
var (
	probePreflightWindowsChecks = []string{"lifecycle launch contract", "source PCSX2.ini settings contract", "pinned inputs present and matching", "run root private and owned", "run root free space", "no PCSX2 process or PINE endpoint", "controller runs non-elevated", "run root on NTFS", "run root outside OneDrive", "on AC power", "sleep never on AC", "hibernate never on AC", "no lock on idle", "Windows Update paused through the run", "Defender excludes the run root", "crash dialog suppressed (WER DontShowUI)", "PCSX2 reads the pad in the background"}
	probePreflightViGEmChecks   = []string{"no real controller and no known consumer", "ViGEmBus " + probeViGEmBusVersion + " installed"}
)

// probePreflightMinFree is the free space a campaign run root needs.
const probePreflightMinFree = 40 << 30

// preflightProbeRig checks the machine a lifecycle profile will run on: the
// lifecycle start validation (admitProbeLifecycleStart), the source PCSX2.ini
// settings contract, the pinned launch inputs (preflightProbeInputs), the run
// root (private, owned, free space), no PCSX2 residue, and the platform rig
// checks (preflightProbePlatform). Status is PASS only when every check
// passes, FAIL when any fails, otherwise UNOBSERVED.
func preflightProbeRig(raw []byte) (ProbePreflightReport, error) {
	report := ProbePreflightReport{Version: 1, Platform: runtime.GOOS, Checks: []ProbePreflightCheck{}, OwnerConfirm: []ProbePreflightCheck{}}
	var profile ProbeLifecycleProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return report, fmt.Errorf("preflight requires a lifecycle profile: %w", err)
	}
	if !filepath.IsAbs(profile.Root) || filepath.Clean(profile.Root) != profile.Root {
		return report, fmt.Errorf("preflight requires the profile's absolute run root")
	}
	report.Root, report.ProfileSHA256 = profile.Root, fmt.Sprintf("%x", sha256.Sum256(raw))
	add := func(name string, err error, detail string) {
		check := ProbePreflightCheck{Name: name, Status: "PASS", Detail: detail}
		if err != nil {
			check.Status, check.Detail = "FAIL", err.Error()
		}
		report.Checks = append(report.Checks, check)
	}
	// The same start validation the lifecycle runs, then the source
	// PCSX2.ini against the settings contract the prepare effect checks.
	start, err := admitProbeLifecycleStart(raw)
	add("lifecycle launch contract", err, "")
	if err == nil {
		_, _, err = start.checkProbeSourceSettings()
		add("source PCSX2.ini settings contract", err, profile.Inputs["settings"].Path)
	}
	detail, err := preflightProbeInputs(profile)
	add("pinned inputs present and matching", err, detail)
	info, err := os.Lstat(profile.Root)
	if err == nil {
		_, _, _, err = probeFileAuthority(profile.Root, info, probePrivateDirectory)
	}
	add("run root private and owned", err, profile.Root)
	if root, err := openProbeDirectory(profile.Root, false); err != nil {
		add("run root free space", err, "")
	} else {
		free, err := probeCampaignFreeDisk(root)
		root.Close()
		if err == nil && free < probePreflightMinFree {
			err = fmt.Errorf("%d GiB free, 40 GiB required", free>>30)
		}
		add("run root free space", err, fmt.Sprintf("%d GiB free", free>>30))
	}
	residue, err := probeCampaignResidue(nil)
	if err == nil && len(residue) != 0 {
		err = fmt.Errorf("PCSX2 residue: %v", residue)
	}
	add("no PCSX2 process or PINE endpoint", err, "")
	for _, check := range preflightProbePlatform(profile) {
		if check.Status == "OWNER_CONFIRM" {
			report.OwnerConfirm = append(report.OwnerConfirm, check)
		} else {
			report.Checks = append(report.Checks, check)
		}
	}
	report.Status = "PASS"
	for _, check := range report.Checks {
		switch {
		case check.Status == "FAIL":
			report.Status = "FAIL"
		case check.Status != "PASS" && report.Status == "PASS":
			report.Status = "UNOBSERVED"
		}
	}
	return report, nil
}

// probePreflightInputNouns names each launch input role for the owner.
var probePreflightInputNouns = map[string]string{"iso": "game image", "settings": "source PCSX2.ini", "bios": "BIOS file", "card": "memory card", "program": "PCSX2 program", "launcher": "Flatpak launcher", "portal-iso": "portal game image", "vigem-client": "ViGEmClient.dll"}

// preflightProbeInputs is the "pinned inputs present and matching" check:
// every launch input of the profile (probeLifecycleSourceRoles, then the
// ViGEm client DLL), in the prepare step's order and through the prepare
// step's own check (checkProbeLifecycleInput), so a wrong BIOS path or image
// hash shows before launch and not hours into a campaign. The detail names
// the first refused file and the fix; the prepare step's reasons stay as
// they are. Every input is hashed in full: a multi-GiB image takes seconds.
func preflightProbeInputs(profile ProbeLifecycleProfile) (detail string, err error) {
	inputs, order, err := probeLifecycleSourceRoles(profile)
	if err != nil {
		return "", err
	}
	if profile.Windows != nil && profile.Windows.ViGEmClient != nil {
		inputs["vigem-client"] = *profile.Windows.ViGEmClient
		order = append(order, "vigem-client")
	}
	for _, role := range order {
		input := inputs[role]
		noun := probePreflightInputNouns[role]
		if companion, ok := strings.CutPrefix(role, "bios:"); ok {
			noun = "BIOS companion " + companion
		}
		switch reason := checkProbeLifecycleInput(role, input, nil); {
		case reason == "":
		case strings.HasPrefix(reason, "lifecycle input role identity differs"):
			if _, statErr := os.Lstat(input.Path); os.IsNotExist(statErr) || input.Path == "" {
				return "", fmt.Errorf("%s %q not found: copy the pinned file to exactly this path", noun, input.Path)
			}
			return "", fmt.Errorf("%s %q is not the pinned file: it must be a regular file of %d bytes at exactly this path, read-only unless it is a program or the DLL", noun, input.Path, input.Size)
		case reason == "source card is not exclusive":
			return "", fmt.Errorf("%s %q has another hard link: give the run its own copy", noun, input.Path)
		case strings.HasPrefix(reason, "lifecycle input unavailable"):
			return "", fmt.Errorf("%s %q cannot be opened: check that this account may read it", noun, input.Path)
		default:
			return "", fmt.Errorf("%s %q has another sha256 than its pin: copy the pinned file again", noun, input.Path)
		}
	}
	return fmt.Sprintf("%d inputs match their pins", len(order)), nil
}
