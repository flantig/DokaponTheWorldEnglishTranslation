package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// preflightProbePlatform checks the Windows rig settings a 30 h campaign run
// depends on. It only reads: registry values, powercfg queries and system
// facts. A value it cannot read is UNOBSERVED; one the owner confirms by
// hand (OWNER_CONFIRM) is listed apart by preflightProbeRig.
func preflightProbePlatform(profile ProbeLifecycleProfile) []ProbePreflightCheck {
	var checks []ProbePreflightCheck
	add := func(name string, err error, detail string) {
		check := ProbePreflightCheck{Name: name, Status: "PASS", Detail: detail}
		var unobserved probePreflightUnobserved
		var confirm probePreflightOwnerConfirm
		switch {
		case errors.As(err, &confirm):
			check.Status, check.Detail = "OWNER_CONFIRM", err.Error()
		case errors.As(err, &unobserved):
			check.Status, check.Detail = "UNOBSERVED", err.Error()
		case err != nil:
			check.Status, check.Detail = "FAIL", err.Error()
		}
		checks = append(checks, check)
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		add("controller runs non-elevated", errors.New("this process is elevated; run from the owner's normal session"), "")
	} else {
		add("controller runs non-elevated", nil, "")
	}
	filesystem, err := probeVolumeFilesystem(profile.Root)
	if err == nil && filesystem != "NTFS" {
		err = fmt.Errorf("run root is on %s; NTFS is required (change times)", filesystem)
	}
	add("run root on NTFS", err, filesystem)
	err = nil
	for _, variable := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		if sync := os.Getenv(variable); sync != "" && probePathWithin(profile.Root, sync) {
			err = fmt.Errorf("run root is inside %s (%s)", variable, sync)
		}
	}
	add("run root outside OneDrive", err, "")
	add("on AC power", probeOnACPower(), "")
	for _, setting := range []struct{ name, subgroup, value string }{
		{"sleep never on AC", "SUB_SLEEP", "STANDBYIDLE"},
		{"hibernate never on AC", "SUB_SLEEP", "HIBERNATEIDLE"},
	} {
		index, err := probePowerSettingAC(setting.subgroup, setting.value)
		if err == nil && index != 0 {
			err = fmt.Errorf("AC timeout is %d s; set it to never", index)
		}
		add(setting.name, err, "")
	}
	add("no lock on idle", probeNoIdleLock(), "")
	add("Windows Update paused through the run", probeUpdatesPaused(30*time.Hour), "")
	add("Defender excludes the run root", probeDefenderExcludes(profile.Root), "")
	add("crash dialog suppressed (WER DontShowUI)", probeCrashDialogOff(), "")
	if profile.PadBackend == probeViGEmBackend {
		system := &probeViGEm{}
		add("no real controller and no known consumer", checkProbePadMachine(system, -1), "the consumer check knows only its listed image names")
		version, err := system.busVersion()
		if err == nil && version != probeViGEmBusDriverVersion {
			err = fmt.Errorf("ViGEmBus driver %s found, %s required", version, probeViGEmBusDriverVersion)
		}
		add("ViGEmBus driver "+probeViGEmBusDriverVersion+" installed", err, version)
	}
	add("PCSX2 reads the pad in the background", probePreflightOwnerConfirm{"not readable here; the owner confirms Pause on focus loss is off in the W-0 record; PCSX2 2.8.2 has no separate background input option, and W-1 proves pad input while unfocused"}, "")
	return checks
}

// probePreflightUnobserved marks a check whose fact could not be read.
type probePreflightUnobserved struct{ reason string }

func (u probePreflightUnobserved) Error() string { return u.reason }

// probePreflightOwnerConfirm marks a fact this check cannot read that the
// owner confirms by hand; it is listed apart and never lowers the status.
type probePreflightOwnerConfirm struct{ reason string }

func (c probePreflightOwnerConfirm) Error() string { return c.reason }

// probePathWithin reports whether path is base or inside it, ignoring case.
func probePathWithin(path, base string) bool {
	relative, err := filepath.Rel(strings.ToLower(filepath.Clean(base)), strings.ToLower(filepath.Clean(path)))
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func probeVolumeFilesystem(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	volume := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(name, &volume[0], uint32(len(volume))); err != nil {
		return "", err
	}
	filesystem := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformation(&volume[0], nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(filesystem), nil
}

var probeGetSystemPowerStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")

func probeOnACPower() error {
	var status struct {
		ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag uint8
		BatteryLifeTime, BatteryFullLifeTime                            uint32
	}
	if ok, _, err := probeGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&status))); ok == 0 {
		return probePreflightUnobserved{fmt.Sprintf("power status unavailable: %v", err)}
	}
	if status.ACLineStatus != 1 {
		return fmt.Errorf("not on AC power (line status %d)", status.ACLineStatus)
	}
	return nil
}

// probePowerSettingAC reads the AC value of one setting of the active power
// plan from powercfg. Its labels are localized, so the value is the
// second-to-last hex index printed (AC, then DC).
func probePowerSettingAC(subgroup, setting string) (uint64, error) {
	output, err := exec.Command("powercfg", "/query", "SCHEME_CURRENT", subgroup, setting).Output()
	if err != nil {
		return 0, probePreflightUnobserved{fmt.Sprintf("powercfg query failed: %v", err)}
	}
	indices := regexp.MustCompile(`0x[0-9a-fA-F]{8}`).FindAllString(string(output), -1)
	if len(indices) < 2 {
		return 0, probePreflightUnobserved{"powercfg output has no AC and DC index"}
	}
	var index uint64
	_, err = fmt.Sscanf(indices[len(indices)-2], "0x%x", &index)
	return index, err
}

// probeNoIdleLock refuses a secure screen saver and a machine inactivity
// lock policy; either would lock the session during a run.
func probeNoIdleLock() error {
	desktop, err := registry.OpenKey(registry.CURRENT_USER, `Control Panel\Desktop`, registry.QUERY_VALUE)
	if err != nil {
		return probePreflightUnobserved{fmt.Sprintf("desktop settings unreadable: %v", err)}
	}
	defer desktop.Close()
	active, _, _ := desktop.GetStringValue("ScreenSaveActive")
	secure, _, _ := desktop.GetStringValue("ScreenSaverIsSecure")
	if active == "1" && secure == "1" {
		return fmt.Errorf("the screen saver locks the session; turn it off or untick the logon screen")
	}
	policy, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE)
	if err == nil {
		defer policy.Close()
		if seconds, _, err := policy.GetIntegerValue("InactivityTimeoutSecs"); err == nil && seconds != 0 {
			return fmt.Errorf("machine inactivity limit locks after %d s", seconds)
		}
	}
	return nil
}

// probeUpdatesPaused requires a Windows Update pause that lasts past the run.
func probeUpdatesPaused(run time.Duration) error {
	settings, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`, registry.QUERY_VALUE)
	if err != nil {
		return probePreflightUnobserved{fmt.Sprintf("Windows Update settings unreadable: %v", err)}
	}
	defer settings.Close()
	expiry, _, err := settings.GetStringValue("PauseUpdatesExpiryTime")
	if err != nil {
		return fmt.Errorf("Windows Update is not paused")
	}
	until, err := time.Parse(time.RFC3339, expiry)
	if err != nil {
		return probePreflightUnobserved{fmt.Sprintf("pause expiry %q is unreadable", expiry)}
	}
	if until.Before(time.Now().Add(run)) {
		return fmt.Errorf("Windows Update pause ends %s, before the run can finish", until.Format(time.RFC3339))
	}
	return nil
}

// probeDefenderExcludes looks for a Defender path exclusion covering root.
// Reading the list needs administrator rights on current Windows.
func probeDefenderExcludes(root string) error {
	paths, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, registry.QUERY_VALUE)
	if err != nil {
		return probePreflightOwnerConfirm{"the exclusion list needs administrator rights to read; the owner confirms the run root under Windows Security, Virus and threat protection, Exclusions"}
	}
	defer paths.Close()
	names, err := paths.ReadValueNames(0)
	if err != nil {
		return probePreflightUnobserved{fmt.Sprintf("exclusion list unreadable: %v", err)}
	}
	for _, excluded := range names {
		if probePathWithin(root, excluded) {
			return nil
		}
	}
	return fmt.Errorf("no Defender path exclusion covers the run root")
}

// probeCrashDialogOff requires Windows Error Reporting not to show a crash
// dialog, which would hold a crashed emulator open.
func probeCrashDialogOff() error {
	for _, hive := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		key, err := registry.OpenKey(hive, `Software\Microsoft\Windows\Windows Error Reporting`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		value, _, err := key.GetIntegerValue("DontShowUI")
		key.Close()
		if err == nil && value == 1 {
			return nil
		}
	}
	return fmt.Errorf("Windows Error Reporting may show a crash dialog (DontShowUI is not 1)")
}
