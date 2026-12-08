package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ProbeNativeSettings is a serialized, exact-path Flatpak writer handoff, never
// profile configuration. Prepared remains the exclusive writer's original proof.
// The destination and one concurrent save temporary each reserve one MiB; past
// observed temporaries retain their measured exposure for the whole bounded run.
type ProbeNativeSettings struct {
	Prepared ProbeArtifactClaim
	Parent   os.FileInfo
	Values   map[string]string
	Backend  string
	Armed    bool
}

// parseProbeSettings shares the existing literal grammar and refusal precedence.
// Backend-only folded duplicate checks stay distinct from exact duplicate keys;
// the first canonical UI header supplies the lossless version insertion point.
func parseProbeSettings(settings []byte, padBackend string, flatpak bool) (values map[string]string, uiInsertAt int, uiLineEnding string, err error) {
	values, uiInsertAt, uiLineEnding = map[string]string{}, -1, "\n"
	nativeKeys := map[string]bool{}
	section, offset := "", 0
	for _, rawLine := range strings.SplitAfter(string(settings), "\n") {
		offset += len(rawLine)
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if flatpak && strings.EqualFold(section, "UI") {
				if section != "UI" {
					return nil, -1, "", fmt.Errorf("private settings UI section is ambiguous")
				}
				if uiInsertAt < 0 && strings.HasSuffix(rawLine, "\n") {
					uiInsertAt = offset
					if strings.HasSuffix(rawLine, "\r\n") {
						uiLineEnding = "\r\n"
					}
				}
			}
			continue
		}
		key, value, found := strings.Cut(line, "=")
		name := section + "." + strings.TrimSpace(key)
		_, duplicate := values[name]
		folded := strings.ToLower(name)
		if flatpak && folded == "ui.settingsversion" && (name != "UI.SettingsVersion" || nativeKeys[folded]) {
			return nil, -1, "", fmt.Errorf("private settings version is ambiguous")
		}
		if !found || duplicate || (padBackend == "uinput" || padBackend == "private-x11" || padBackend == "vigem-x360") && nativeKeys[folded] {
			return nil, -1, "", fmt.Errorf("settings template is not normalized")
		}
		nativeKeys[folded] = true
		values[name] = strings.TrimSpace(value)
	}
	return values, uiInsertAt, uiLineEnding, nil
}

// validateProbeNativeSettings checks the prepared handoff or a normalized native
// replacement through a pinned parent. It publishes no accounting or new pins.
// Inode identity is a read-stability guard, not attribution to an application.
func validateProbeNativeSettings(settings *ProbeNativeSettings, expected os.FileInfo) (os.FileInfo, error) {
	if settings == nil || settings.Prepared.Path == "" || settings.Prepared.ExpectedInfo == nil || settings.Parent == nil || len(settings.Values) == 0 {
		return nil, fmt.Errorf("native settings lack their prepared writer proof")
	}
	path := settings.Prepared.Path
	parent := filepath.Dir(path)
	resolved, resolveErr := filepath.EvalSymlinks(parent)
	info, statErr := os.Lstat(parent)
	if resolveErr != nil || statErr != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || resolved != parent || !info.IsDir() || !os.SameFile(settings.Parent, info) {
		return nil, fmt.Errorf("native settings parent authority differs")
	}
	if _, _, _, err := probeFileAuthority(parent, info, probePrivateDirectory); err != nil {
		return nil, fmt.Errorf("native settings parent authority differs")
	}
	directory, err := openProbeDirectory(parent, false)
	if err != nil {
		return nil, err
	}
	openedParent, parentErr := directory.Stat()
	if parentErr != nil || !os.SameFile(info, openedParent) {
		directory.Close()
		return nil, fmt.Errorf("native settings opened parent differs")
	}
	file, openErr := openProbeFileAt(directory, filepath.Base(path), os.O_RDONLY, 0)
	if openErr != nil {
		directory.Close()
		return nil, openErr
	}
	before, beforeErr := file.Stat()
	boundedReason := ""
	switch {
	case beforeErr != nil:
		boundedReason = "opened file stat failed"
	case !before.Mode().IsRegular():
		boundedReason = "opened file is not regular"
	case before.Size() < 0 || before.Size() > 1<<20:
		boundedReason = fmt.Sprintf("opened file size is %d", before.Size())
	case expected == nil:
		boundedReason = "inventory proof is absent"
	case !os.SameFile(expected, before):
		boundedReason = "inventory and opened file identities differ"
	}
	if boundedReason != "" {
		file.Close()
		directory.Close()
		return nil, fmt.Errorf("native settings are not their bounded exclusive file: %s", boundedReason)
	}
	_, links, _, ownerErr := probeFileAuthority(path, before, probePrivateFile)
	if ownerErr != nil || links != 1 {
		file.Close()
		directory.Close()
		return nil, fmt.Errorf("native settings file ownership differs")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	after, afterErr := file.Stat()
	closeErr := file.Close()
	pathAfter, pathErr := os.Lstat(path)
	parentAfter, parentAfterErr := os.Lstat(parent)
	parentCloseErr := directory.Close()
	if readErr != nil || afterErr != nil || closeErr != nil || pathErr != nil || parentAfterErr != nil || parentCloseErr != nil || !os.SameFile(before, after) || !os.SameFile(before, pathAfter) || before.Size() != int64(len(data)) || before.Size() != after.Size() || before.ModTime() != after.ModTime() || before.Mode() != after.Mode() || after.Size() != pathAfter.Size() || after.ModTime() != pathAfter.ModTime() || after.Mode() != pathAfter.Mode() || !os.SameFile(settings.Parent, parentAfter) || parentAfter.Mode() != openedParent.Mode() {
		return nil, fmt.Errorf("native settings stable readback differs")
	}
	_, links, _, ownerErr = probeFileAuthority(path, pathAfter, probeNoForeignWrites)
	_, _, _, parentOwnerErr := probeFileAuthority(parent, parentAfter, probePrivateDirectory)
	if ownerErr != nil || links != 1 || parentOwnerErr != nil {
		return nil, fmt.Errorf("native settings final ownership differs")
	}
	if !settings.Armed && (!os.SameFile(settings.Prepared.ExpectedInfo, before) || settings.Prepared.ExpectedSHA256 != fmt.Sprintf("%x", sha256.Sum256(data))) {
		return nil, fmt.Errorf("native settings changed before writer handoff")
	}
	values, _, _, err := parseProbeSettings(data, settings.Backend, true)
	if err != nil {
		return nil, err
	}
	for key, value := range settings.Values {
		actual, present := values[key]
		if !present || actual != value {
			return nil, fmt.Errorf("native settings contract differs: %s", key)
		}
	}
	for key := range values {
		if _, original := settings.Values[key]; original {
			continue
		}
		switch key {
		case "UI.MainWindowGeometry", "UI.MainWindowState", "GameListTableView.HeaderState":
		default:
			return nil, fmt.Errorf("native settings have an unadmitted key: %s", key)
		}
	}
	return before, nil
}

// checkProbeSourceSettings reads the source PCSX2.ini of an admitted profile
// and checks it against the fixed settings contract: private folders, card
// slots, control hotkeys, the pad backend's bindings and, for a native
// PCSX2, PINE and the Windows pins (plan 5.2); [Logging] EnableTimestamps,
// when set, must be true. It returns the settings to
// stage, with UI.SettingsVersion=1 inserted when PCSX2 2.8.2 needs it, and
// the parsed values. The lifecycle prepare effect and -probe-preflight both
// call it, so the preflight judges the same contract the launch will.
func (start probeLifecycleStart) checkProbeSourceSettings() (settings []byte, values map[string]string, err error) {
	profile, padBackend, allowWarmReset, table := start.Profile, start.PadBackend, start.AllowWarmReset, start.Table
	_, pineSlot, nativePCSX2 := profile.nativePCSX2()
	settings, err = readInput(profile.Inputs["settings"].Path, 1<<20)
	if err != nil {
		return nil, nil, err
	}
	if nativePCSX2 && (int64(len(settings)) != profile.Inputs["settings"].Size || fmt.Sprintf("%x", sha256.Sum256(settings)) != profile.Inputs["settings"].SHA256) {
		return nil, nil, errors.New("source settings changed before private preparation")
	}
	required := map[string]string{"Folders.Bios": "bios", "Folders.Snapshots": "snaps", "Folders.Savestates": "sstates", "Folders.MemoryCards": "memcards", "Folders.Logs": "logs", "Folders.Cheats": "cheats", "Folders.Patches": "patches", "Folders.UserResources": "resources", "Folders.Cache": "cache", "Folders.Textures": "textures", "Folders.InputProfiles": "inputprofiles", "Folders.Videos": "videos", "Folders.DebuggerLayouts": "debuggerlayouts", "Folders.DebuggerSettings": "debuggersettings", "Filenames.BIOS": filepath.Base(profile.Inputs["bios"].Path), "MemoryCards.Slot1_Enable": "true", "MemoryCards.Slot1_Filename": "probe-slot1.ps2", "MemoryCards.Slot2_Enable": "false", "Hotkeys.ResetVM": "SDL-0/RightStick", "Hotkeys.TogglePause": "SDL-0/LeftStick"}
	if padBackend == "uinput" || padBackend == "vigem-x360" {
		var layout ProbePadLayout
		if err := json.Unmarshal(probePadLayout, &layout); err != nil {
			return nil, nil, err
		}
		for _, button := range layout.Buttons {
			required[button.SettingsKey] = button.SDLBinding
		}
		required["InputSources.SDL"] = "true"
		required["Pad1.Type"] = "DualShock2"
		required["Pad.MultitapPort1"] = "false"
		required["Pad.MultitapPort2"] = "false"
		for port := 2; port <= 8; port++ {
			required[fmt.Sprintf("Pad%d.Type", port)] = "NotConnected"
		}
	}
	if padBackend == "private-x11" {
		var layout ProbePadLayout
		if err := json.Unmarshal(probePadLayout, &layout); err != nil {
			return nil, nil, err
		}
		for _, button := range layout.Buttons {
			if button.KeyboardBinding != "" {
				required[button.SettingsKey] = button.KeyboardBinding
			}
		}
		required["Hotkeys.ResetVM"] = ""
		if allowWarmReset {
			required["Hotkeys.ResetVM"] = table.WarmKeyboardBinding
		}
		required["InputSources.SDL"], required["InputSources.Keyboard"], required["InputSources.Mouse"] = "false", "true", "false"
		required["Pad1.Type"], required["Pad.MultitapPort1"], required["Pad.MultitapPort2"] = "DualShock2", "false", "false"
		for port := 2; port <= 8; port++ {
			required[fmt.Sprintf("Pad%d.Type", port)] = "NotConnected"
		}
	}
	if nativePCSX2 {
		// Cheats would let a patch rewrite the watched zone words, and the
		// zone pre-check measured the ELF load with fast boot only (zone
		// credit plan 3d).
		required["EmuCore.EnableCheats"] = "false"
		required["EmuCore.EnableFastBoot"] = "true"
		required["EmuCore.EnablePINE"] = "true"
		required["EmuCore.PINESlot"] = probePINEDefaultSlot
		if pineSlot != 0 {
			required["EmuCore.PINESlot"] = strconv.Itoa(pineSlot)
		}
		required["UI.StartFullscreen"] = "false"
		required["UI.SetupWizardIncomplete"] = "false"
		for _, port := range []int{1, 2} {
			for _, slot := range []int{2, 3, 4} {
				required[fmt.Sprintf("MemoryCards.Multitap%d_Slot%d_Enable", port, slot)] = "false"
			}
		}
	}
	// Native Windows pins: STOP closes the main window, so no confirm or
	// save-state on shutdown; no update check, pause on focus loss or
	// separate render window; only SDL reads the virtual pad; the Vulkan
	// renderer (14) keeps the Linux cache file list. Key names and
	// background input are confirmed in the Windows rehearsal.
	if profile.Windows != nil {
		for key, value := range map[string]string{"UI.ConfirmShutdown": "false", "EmuCore.SaveStateOnShutdown": "false", "AutoUpdater.CheckAtStartup": "false", "UI.PauseOnFocusLoss": "false", "UI.RenderToSeparateWindow": "false", "UI.HideMainWindowWhenRunning": "false", "InputSources.XInput": "false", "InputSources.DInput": "false", "EmuCore/GS.Renderer": "14"} {
			required[key] = value
		}
	}
	values, uiInsertAt, uiLineEnding, err := parseProbeSettings(settings, padBackend, nativePCSX2)
	if err != nil {
		return nil, nil, err
	}
	// The soak's fault scan does not depend on log timestamps, but they keep
	// the logs uniform: absent (the PCSX2 default) or true.
	if timestamps, present := values["Logging.EnableTimestamps"]; present && timestamps != "true" {
		return nil, nil, errors.New("private settings contract differs: Logging.EnableTimestamps")
	}
	if nativePCSX2 {
		version, present := values["UI.SettingsVersion"]
		if present && version != "1" {
			return nil, nil, errors.New("private settings version is unsupported")
		}
		if !present {
			if uiInsertAt < 0 {
				return nil, nil, errors.New("private settings UI section is unavailable")
			}
			// PCSX2 2.8.2 blocks on a reset/abort dialog without this key.
			settings = slices.Concat(settings[:uiInsertAt], []byte("SettingsVersion=1"+uiLineEnding), settings[uiInsertAt:])
			values["UI.SettingsVersion"] = "1"
		}
	}
	for key, value := range required {
		if values[key] != value {
			return nil, nil, fmt.Errorf("private settings contract differs: %s", key)
		}
	}
	for key, value := range values {
		if padBackend == "uinput" || padBackend == "private-x11" || padBackend == "vigem-x360" {
			folded := strings.ToLower(key)
			_, canonical := required[key]
			if !canonical && value != "" && (strings.HasPrefix(folded, "pad") || strings.HasPrefix(folded, "hotkeys.") || strings.HasPrefix(folded, "inputsources.") && value != "false" || strings.Contains(strings.ToLower(value), "sdl-") || padBackend == "private-x11" && strings.Contains(strings.ToLower(value), "keyboard/")) {
				return nil, nil, fmt.Errorf("native settings have an extra input consumer: %s", key)
			}
		}
		if key != "Hotkeys.ResetVM" && key != "Hotkeys.TogglePause" && (strings.Contains(value, "SDL-0/RightStick") || strings.Contains(value, "SDL-0/LeftStick")) {
			return nil, nil, errors.New("private control hotkey overlaps game input")
		}
	}
	return settings, values, nil
}
