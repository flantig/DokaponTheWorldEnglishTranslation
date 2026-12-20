package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// errProbeWindowsLaunch refuses a launch of the Windows block elsewhere.
var errProbeWindowsLaunch = errors.New("the windows launch block requires Windows")

// probeArgNamesProfile reports whether a launch argument names the emulator's
// data path or log file, which the launch itself names on both the Windows
// and the Flatpak paths. Leading dashes and case are ignored.
func probeArgNamesProfile(argument string) bool {
	option := strings.ToLower(strings.TrimLeft(argument, "-"))
	return strings.HasPrefix(option, "datapath") || strings.HasPrefix(option, "logfile")
}

// planProbeLaunch is the lexical launch contract shared by lifecycle, saved
// admission and sequence preflight. It opens no paths and preserves literal profiles.
func planProbeLaunch(profile ProbeLifecycleProfile) (launchProgram RegistryInput, args []string, nativeArgs []string, err error) {
	launchProgram = profile.Program
	if profile.PadBackend == "private-x11" {
		x := profile.PrivateX11
		if x == nil || profile.Flatpak == nil || profile.Flatpak.PINESlot == 0 || fmt.Sprint(profile.Flatpak.PINESlot) == probePINEDefaultSlot || !regexp.MustCompile(`^:[1-9][0-9]{1,3}$`).MatchString(x.Display) || x.Server.PID < 1 || x.Server.Starttime == 0 {
			return launchProgram, nil, nil, fmt.Errorf("private X11 requires its pinned server, nondefault PINE slot and fresh owned Flatpak epoch")
		}
		for _, input := range []RegistryInput{x.Authority, x.ServerProgram} {
			if !cleanAbsolutePath(input.Path) || input.Size < 1 || input.Size > 256<<20 || len(input.SHA256) != 64 {
				return launchProgram, nil, nil, fmt.Errorf("private X11 resource identity is invalid")
			}
		}
		if x.Authority.Size > 65536 || !slices.Equal(x.Server.Cmdline, probeXephyrArgv(x.ServerProgram.Path, x.Display, x.Authority.Path)) {
			return launchProgram, nil, nil, fmt.Errorf("private Xephyr command differs from its fixed authenticated contract")
		}
		if profile.Resume != nil && (profile.Seed == nil || len(profile.Requests) == 0 || profile.Requests[0].Operation != "resume") {
			return launchProgram, nil, nil, fmt.Errorf("private saved resume requires its seed and first resume request")
		}
		for index, request := range profile.Requests {
			switch request.Operation {
			case "initial", "newgame", "scenario", "observe-frame", "observe-diagnostic", "refuse-read-image", "refuse-read-stale", "watch", "stop", "dismiss-notice", "warm", "cold", "pause", "unpause":
			case "load-saved", "select-saved-file", "restore-saved":
				if profile.Resume == nil || profile.Scenario == nil || profile.Seed == nil {
					return launchProgram, nil, nil, fmt.Errorf("saved lifecycle actions require qualified resume inputs and a source scenario")
				}
			case "resume":
				if index != 0 || profile.Resume == nil || profile.Seed == nil {
					return launchProgram, nil, nil, fmt.Errorf("private resume requires its existing saved-facts contract")
				}
			case "recover":
				if profile.Policy == nil || profile.Policy.MaxRecoveries < 1 {
					return launchProgram, nil, nil, fmt.Errorf("private recovery requires an explicit recovery budget")
				}
			default:
				return launchProgram, nil, nil, fmt.Errorf("private keyboard request is outside the bounded save/lifecycle contract")
			}
		}
	} else if profile.PrivateX11 != nil {
		return launchProgram, nil, nil, fmt.Errorf("private X11 facts require the private-x11 pad backend")
	}
	// The recorded platform's path rules, so saved admission rebuilds a
	// Windows argv on a Linux verdict host (probeRecordedPaths).
	isAbs, _, join, _ := probeRecordedPaths(profile)
	args = append(slices.Clone(profile.ProgramArgs), "-datapath", join(profile.Root, "profile"))
	if profile.Windows != nil {
		// Windows PCSX2 writes its log where the launch names it, as the
		// Flatpak does, for the startup wait and the soak's log rule.
		args = append(args, "-logfile", join(profile.Root, "profile", probeEmulogName))
	}
	args = append(args, "-batch", profile.Inputs["iso"].Path)
	nativeArgs = append([]string{profile.Program.Path}, args...)
	if len(profile.ProgramArgs) > 16 {
		return launchProgram, args, nativeArgs, fmt.Errorf("program argument prefix exceeds bounded contract")
	}
	if profile.PadBackend == "vigem-x360" && (profile.Windows == nil || profile.Windows.ViGEmClient == nil || !isAbs(profile.Windows.ViGEmClient.Path) || profile.Windows.ViGEmClient.Size < 1 || profile.Windows.ViGEmClient.Size > 16<<20 || len(profile.Windows.ViGEmClient.SHA256) != 64) {
		return launchProgram, args, nativeArgs, fmt.Errorf("the vigem-x360 pad requires the windows launch block and its pinned client DLL")
	}
	// The Windows block runs the program directly, like the fixture path. Its
	// records are judged on any platform; only a launch needs Windows
	// (errProbeWindowsLaunch).
	switch native := profile.Windows; {
	case native == nil:
	case profile.Flatpak != nil:
		return launchProgram, args, nativeArgs, fmt.Errorf("flatpak and windows launch blocks are exclusive")
	case !regexp.MustCompile(`^Qt[0-9]+QWindowIcon$`).MatchString(native.WindowClass):
		return launchProgram, args, nativeArgs, fmt.Errorf("windows launch block requires the pinned Qt main-window class")
	case slices.ContainsFunc(profile.ProgramArgs, probeArgNamesProfile):
		// The launch names the private profile and its log itself.
		return launchProgram, args, nativeArgs, fmt.Errorf("launch prefix overrides canonical grants or runtime identity")
	}
	if profile.Flatpak == nil {
		return launchProgram, args, nativeArgs, nil
	}
	var launcherArgs []string
	launchISO := profile.Inputs["iso"].Path
	if native := profile.Flatpak; native != nil {
		if native.PINESlot < 0 || native.PINESlot > 65535 {
			return launchProgram, args, nativeArgs, fmt.Errorf("Flatpak PINE slot must be omitted or1..65535")
		}
		if len(native.LauncherArgs) > 16 || native.Launcher.Size < 1 || len(native.Launcher.SHA256) != 64 || !cleanAbsolutePath(native.Launcher.Path) || native.RuntimeArgv0 == "" || len(native.RuntimeArgv0) > 4096 || strings.TrimSpace(native.RuntimeArgv0) != native.RuntimeArgv0 || strings.ContainsAny(native.RuntimeArgv0, "\x00\r\n") {
			return launchProgram, args, nativeArgs, fmt.Errorf("unsupported bounded Flatpak launch contract")
		}
		project := native.ProjectRoot
		rootRel, rootErr := filepath.Rel(native.ProjectRoot, profile.Root)
		isoRel, isoErr := filepath.Rel(native.ProjectRoot, launchISO)
		if !cleanAbsolutePath(project) || rootErr != nil || !strings.HasPrefix(rootRel, "generated"+string(os.PathSeparator)) || isoErr != nil || isoRel == ".." || strings.HasPrefix(isoRel, ".."+string(os.PathSeparator)) {
			return launchProgram, args, nativeArgs, fmt.Errorf("Flatpak source/profile mapping escapes its explicit project")
		}
		for _, arguments := range [][]string{native.LauncherArgs, profile.ProgramArgs} {
			for _, argument := range arguments {
				option := strings.ToLower(strings.TrimLeft(argument, "-"))
				if argument == "" || len(argument) > 4096 || strings.ContainsAny(argument, "\x00\r\n") || strings.TrimSpace(argument) != argument || !strings.HasPrefix(argument, "-") || strings.HasPrefix(option, "filesystem") || strings.HasPrefix(option, "env") || strings.HasPrefix(option, "command") || probeArgNamesProfile(argument) || strings.HasPrefix(option, "batch") || strings.HasPrefix(option, "portable") || strings.HasPrefix(option, "elf") || strings.HasPrefix(option, "bios") {
					return launchProgram, args, nativeArgs, fmt.Errorf("launch prefix overrides canonical grants or runtime identity")
				}
			}
		}
		if native.ISOAlias != "" {
			portal := filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "doc") + string(os.PathSeparator)
			if !cleanAbsolutePath(native.ISOAlias) || !strings.HasPrefix(native.ISOAlias, portal) || !strings.HasSuffix(native.ISOAlias, string(os.PathSeparator)+isoRel) {
				return launchProgram, args, nativeArgs, fmt.Errorf("unsupported source portal ISO spelling")
			}
			launchISO = native.ISOAlias
		} else if !strings.HasPrefix(isoRel, filepath.Join("generated", "work")+string(os.PathSeparator)) && !strings.HasPrefix(isoRel, filepath.Join("generated", "scratch")+string(os.PathSeparator)) {
			return launchProgram, args, nativeArgs, fmt.Errorf("Flatpak direct ISO grant requires source generated/work or generated/scratch")
		}
		privateProfile := filepath.Join(profile.Root, "profile")
		nativeArgs = append([]string{native.RuntimeArgv0}, profile.ProgramArgs...)
		nativeArgs = append(nativeArgs, "-batch", "-datapath", privateProfile, "-logfile", filepath.Join(privateProfile, probeEmulogName), launchISO)
		launcherArgs = append(slices.Clone(native.LauncherArgs), "run")
		if profile.PrivateX11 != nil {
			launcherArgs = append(launcherArgs, "--socket=x11", "--nosocket=wayland", "--env=QT_QPA_PLATFORM=xcb")
		}
		if native.ISOAlias == "" {
			launcherArgs = append(launcherArgs, "--filesystem="+filepath.Dir(launchISO)+":ro")
		}
		launcherArgs = append(launcherArgs, "--filesystem="+privateProfile+":rw", probeFlatpakAppID)
		launcherArgs = append(launcherArgs, nativeArgs[1:]...)
	}
	return profile.Flatpak.Launcher, launcherArgs, nativeArgs, nil
}

// validateProbeStartup checks the four source directory labels in complete log
// lines. Missing labels mean startup is still pending; conflicting paths refuse.
// File identity and immutable snapshot ownership belong to the caller.
func validateProbeStartup(log []byte, dataRoot string) (paths map[string]string, complete bool, err error) {
	paths = map[string]string{"DataRoot": dataRoot, "BIOS": filepath.Join(dataRoot, "bios"), "Snapshots": filepath.Join(dataRoot, "snaps"), "MemoryCards": filepath.Join(dataRoot, "memcards")}
	if len(log) > 4<<20 || !cleanAbsolutePath(dataRoot) {
		return paths, false, fmt.Errorf("startup prefix exceeds its canonical bounded contract")
	}
	lastLine := bytes.LastIndexByte(log, '\n')
	if lastLine < 0 {
		return paths, false, nil
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(log[:lastLine+1]), "\n") {
		for label, expected := range paths {
			key := label + " Directory: "
			index := strings.Index(line, key)
			if index < 0 {
				continue
			}
			if filepath.Clean(strings.TrimSpace(line[index+len(key):])) != expected {
				return paths, false, fmt.Errorf("emulator ignored private %s directory", label)
			}
			seen[label] = true
		}
	}
	return paths, len(seen) == len(paths), nil
}

// Source verification can span a multi-GiB ISO. Stop between reads, never during
// a file operation. The explicit STOP passes nil so its full identity check runs.
type probeLifecycleSourceReader struct {
	io.Reader
	timing *ProbeLifecycleTiming
}

func (r probeLifecycleSourceReader) Read(p []byte) (int, error) {
	if r.timing.expired(time.Now()) {
		return 0, errors.New(probeControllerCutoff)
	}
	return r.Reader.Read(p)
}

// probeLifecycleSourceRoles is the set of pinned launch inputs a lifecycle
// run checks before every effect, and their check order: iso, settings,
// bios, card, program, then the Flatpak launcher, the BIOS companions
// (sorted) and the Flatpak portal ISO. The companions are pinned in the
// profile's windows or flatpak block and must sit beside the BIOS with its
// stem. runProbeLifecycle appends its other source roles (storage, scenario
// glyph map, resume inputs) after these; -probe-preflight checks exactly
// these plus the ViGEm client DLL.
func probeLifecycleSourceRoles(profile ProbeLifecycleProfile) (inputs map[string]RegistryInput, order []string, err error) {
	order = []string{"iso", "settings", "bios", "card", "program"}
	inputs = maps.Clone(profile.Inputs)
	if inputs == nil {
		inputs = map[string]RegistryInput{}
	}
	inputs["program"] = profile.Program
	if native := profile.Flatpak; native != nil {
		inputs["launcher"] = native.Launcher
		order = append(order, "launcher")
	}
	if biosCompanions, _, nativePCSX2 := profile.nativePCSX2(); nativePCSX2 {
		companions := []string{}
		mainStem := strings.TrimSuffix(filepath.Base(profile.Inputs["bios"].Path), filepath.Ext(profile.Inputs["bios"].Path))
		for name, input := range biosCompanions {
			if filepath.Base(name) != name || !strings.EqualFold(strings.TrimSuffix(name, filepath.Ext(name)), mainStem) || input.Path != filepath.Join(filepath.Dir(profile.Inputs["bios"].Path), name) || input.Path == profile.Inputs["bios"].Path {
				return nil, nil, fmt.Errorf("BIOS companion is outside the pinned source stem")
			}
			role := "bios:" + name
			inputs[role] = input
			companions = append(companions, role)
		}
		sort.Strings(companions)
		order = append(order, companions...)
	}
	if native := profile.Flatpak; native != nil && native.ISOAlias != "" {
		input := profile.Inputs["iso"]
		input.Path = native.ISOAlias
		inputs["portal-iso"] = input
		order = append(order, "portal-iso")
	}
	return inputs, order, nil
}

// probeInputRefusal is why checkProbeLifecycleInput refused an input;
// probeInputAccepted means the file is the pin. Its reason is the prepare
// step's recorded text, which the lifecycle report oracles hold fixed.
type probeInputRefusal int

const (
	probeInputAccepted probeInputRefusal = iota
	probeInputIdentity
	probeInputCardShared
	probeInputUnavailable
	probeInputHash
)

// reason is the prepare step's refusal text for this refusal of role.
func (refusal probeInputRefusal) reason(role string) string {
	switch refusal {
	case probeInputIdentity:
		return "lifecycle input role identity differs: " + role
	case probeInputCardShared:
		return "source card is not exclusive"
	case probeInputUnavailable:
		return "lifecycle input unavailable: " + role
	case probeInputHash:
		return "lifecycle input hash differs: " + role
	}
	return ""
}

// checkProbeLifecycleInput checks one pinned source input as the prepare
// step does and returns its refusal, or probeInputAccepted when the file is the pin:
// a regular file at its canonical absolute path, of the pinned size (1 byte
// to 8 GiB), an exclusive card (one link), and the streamed sha256 of an
// unchanged file. Inputs other than the program, the launcher and the ViGEm
// client DLL must be read-only: no write bits on Linux, the read-only
// attribute on Windows (which Go reports as 0444). The same rule guards the
// resume, startup and image inputs; the hash pins stay the integrity guard.
// Hashing stops between reads once timing expires (nil never expires), which
// reads as a hash refusal; the caller checks its own deadline.
func checkProbeLifecycleInput(role string, input RegistryInput, timing *ProbeLifecycleTiming) probeInputRefusal {
	writable := role == "program" || role == "launcher" || role == "vigem-client"
	info, statErr := os.Lstat(input.Path)
	canonical, canonicalErr := filepath.EvalSymlinks(input.Path)
	if statErr != nil || canonicalErr != nil || !filepath.IsAbs(input.Path) || canonical != input.Path || !info.Mode().IsRegular() || input.Size < 1 || input.Size > 8<<30 || info.Size() != input.Size || len(input.SHA256) != 64 || !writable && info.Mode().Perm()&0222 != 0 {
		return probeInputIdentity
	}
	if role == "card" {
		_, links, _, ownerErr := probeFileAuthority(input.Path, info, probeLinkCount)
		if ownerErr != nil || links != 1 {
			return probeInputCardShared
		}
	}
	file, openErr := os.Open(input.Path)
	if openErr != nil {
		return probeInputUnavailable
	}
	hasher := sha256.New()
	count, hashErr := io.Copy(hasher, probeLifecycleSourceReader{io.LimitReader(file, input.Size+1), timing})
	after, afterErr := file.Stat()
	_ = file.Close()
	if hashErr != nil || afterErr != nil || count != input.Size || !os.SameFile(info, after) || info.Size() != after.Size() || info.ModTime() != after.ModTime() || fmt.Sprintf("%x", hasher.Sum(nil)) != input.SHA256 {
		return probeInputHash
	}
	return probeInputAccepted
}

// probeLifecycleTable is the embedded lifecycle action table
// (probeLifecycleActions).
type probeLifecycleTable struct {
	Version      int
	SourceSHA256 string `json:"source_sha256"`
	Actions      map[string]struct {
		From    []string
		Effects []string
		To      string
	}
	WarmCommand         string               `json:"warm_command"`
	WarmKeyboardBinding string               `json:"warm_keyboard_binding"`
	WarmSettleMS        int                  `json:"warm_settle_ms"`
	WarmWidths          []uint64             `json:"warm_widths"`
	NoticeCommand       string               `json:"notice_command"`
	NoticeWidth         uint64               `json:"notice_width"`
	NoticeClearedWidth  uint64               `json:"notice_cleared_width"`
	PauseCommand        string               `json:"pause_command"`
	PauseSettleMS       int                  `json:"pause_settle_ms"`
	StatusPolls         int                  `json:"status_polls"`
	StatusPollMS        int                  `json:"status_poll_ms"`
	WatchSourceSHA256   string               `json:"watch_source_sha256"`
	WatchReads          []ProbeMemoryRequest `json:"watch_reads"`
	ProgressOrder       []string             `json:"progress_order"`
	CampaignFinale      ProbeWatchFinale     `json:"campaign_finale"`
}

// probeLifecycleStart is a lifecycle profile admitted by
// admitProbeLifecycleStart, with what its validation derived.
type probeLifecycleStart struct {
	Profile          ProbeLifecycleProfile
	PadBackend       string
	Codec            string
	TerminalRecovery bool
	LaunchProgram    RegistryInput
	LaunchArgs       []string
	NativeArgs       []string
	Table            probeLifecycleTable
	AllowWarmReset   bool
}

// admitProbeLifecycleStart is the start validation shared by
// runProbeLifecycle and -probe-preflight: it decodes the profile strictly,
// fills the default deadlines and checks every contract that needs no file
// of the run root, including the launch plan and, off Windows, the refusal
// of a Windows block. It reads no input file and writes nothing.
func admitProbeLifecycleStart(raw []byte) (start probeLifecycleStart, err error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return start, fmt.Errorf("lifecycle profile exceeds1MiB")
	}
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true}); err != nil {
		return start, err
	}
	var profile ProbeLifecycleProfile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return start, err
	}
	if profile.Version != 1 || profile.SourceFormat != "go-owned-lifecycle-v1" || len(profile.Requests) < 1 || len(profile.Requests) > 32 || len(profile.Session) < 1 || len(profile.Session) > 128 || strings.TrimSpace(profile.Session) != profile.Session || len(profile.ProgramArgs) > 16 {
		return start, fmt.Errorf("unsupported lifecycle version or bounded session/request contract")
	}
	codec := probeLegacyJPEG
	if frames := profile.Frames; frames != nil && frames.JPEGEncoder != nil {
		if *frames.JPEGEncoder != probeLinuxJPEG {
			return start, fmt.Errorf("unsupported retained JPEG encoder identity")
		}
		codec = frames.JPEGEncoder.Preset
	}
	padBackend, err := probePadBackend(profile.PadBackend)
	if err != nil {
		return start, err
	}
	if padBackend == "private-x11" && !probeX11Available {
		return start, fmt.Errorf("private X11 input requires Linux and -tags nativex11 with the XCB SDK")
	}
	// A Windows block runs only on Windows and is refused before any side
	// effect. planProbeLaunch stays platform-free, so its records are judged
	// anywhere.
	if profile.Windows != nil && runtime.GOOS != "windows" {
		return start, errProbeWindowsLaunch
	}
	if segment := profile.Segment; segment != nil && segment.Platform != probeHostOS {
		return start, fmt.Errorf("campaign segment platform differs from this host")
	}
	// R3: only a refused-capture segment may restrict a capture.
	for _, request := range profile.Requests {
		if request.Operation == "refuse-capture" && (profile.Segment == nil || profile.Segment.Kind != "refused-capture") {
			return start, fmt.Errorf("a capture restriction needs a refused-capture campaign segment")
		}
	}
	lastRequestIndex := len(profile.Requests) - 1
	// Terminal recovery records a refusal; an unspent budget cannot launch without a later stop.
	terminalRecovery := profile.Requests[lastRequestIndex].Operation == "recover" &&
		lastRequestIndex > 0 && profile.Requests[lastRequestIndex-1].Operation == "stop" &&
		profile.Policy != nil && profile.Policy.MaxRecoveries > 0
	if profile.Requests[lastRequestIndex].Operation != "stop" && !terminalRecovery {
		return start, fmt.Errorf("bounded lifecycle slice must end with an explicit stop request")
	}
	if frames := profile.Frames; frames != nil && (frames.MaxRunSeconds == 0 || frames.MaxRunSeconds > 7*24*3600 || frames.MaxRetainedFrames == 0 || frames.MaxRetainedFrames > 1<<20 || frames.MaxManagedFiles < 64 || frames.MaxManagedFiles > 1<<20 || frames.MaxManagedBytes < 128<<20 || frames.MaxManagedBytes > 1<<40 || frames.MaxJournalBytes < 1024 || frames.MaxJournalBytes > 1<<30 || frames.MaxJournalBytes > frames.MaxManagedBytes/2 || frames.CaptureIntervalMS < 0 || frames.CaptureIntervalMS > 60000 || frames.MinChange != nil && (*frames.MinChange < 0 || *frames.MinChange > 255) || frames.FramesPerPart > 1<<16) {
		return start, fmt.Errorf("invalid explicit frame sampling duration/resource limits")
	}
	if frames := profile.Frames; frames != nil && probeHostOS == "windows" && (frames.MaxRunSeconds > probeWindowsMaxRunSeconds || frames.MaxRetainedFrames > probeWindowsMaxFrames) {
		return start, fmt.Errorf("frame runs on Windows are limited to %d h and %d retained frames", probeWindowsMaxRunSeconds/3600, probeWindowsMaxFrames)
	}
	if err := defaultProbeLifecycleDeadlines(&profile); err != nil {
		return start, err
	}
	if len(profile.Inputs) != 4 {
		return start, fmt.Errorf("lifecycle requires iso/settings/bios/card input roles")
	}
	if policy := profile.Policy; policy != nil {
		// A long watch is bounded by the frame-sampling run time; 4096 polls
		// stays the floor so earlier short profiles keep their limits.
		maxPolls := 4096
		if profile.Frames != nil && policy.PollMS > 0 {
			maxPolls = max(maxPolls, int(profile.Frames.MaxRunSeconds*1000/uint64(policy.PollMS)))
		}
		if policy.PollMS < 1 || policy.PollMS > 60000 || policy.WarnRepeats < 1 || policy.TerminalRepeats < policy.WarnRepeats || policy.TerminalRepeats > 4096 || policy.MaxPolls < 1 || policy.MaxPolls > maxPolls || policy.MaxRecoveries < 0 || policy.MaxRecoveries > 16 || policy.MaxDistinctSkips < 1 || policy.MaxDistinctSkips > 32 || policy.UntilStory < 0 || policy.UntilStory > 0xffff {
			return start, fmt.Errorf("invalid explicit bounded Go lifecycle policy")
		}
	}
	for _, role := range []string{"iso", "settings", "bios", "card"} {
		if profile.Inputs[role].Path == "" {
			return start, fmt.Errorf("missing lifecycle input role %s", role)
		}
	}
	launchProgram, launchArgs, nativeArgs, err := planProbeLaunch(profile)
	if err != nil {
		return start, err
	}
	if native := profile.Flatpak; native != nil {
		project, err := filepath.EvalSymlinks(native.ProjectRoot)
		if err != nil || project != native.ProjectRoot {
			return start, fmt.Errorf("Flatpak project root is not canonical")
		}
	}
	var table probeLifecycleTable
	if err := json.Unmarshal(probeLifecycleActions, &table); err != nil {
		return start, err
	}
	allowWarmReset := false
	if padBackend == "private-x11" {
		for _, request := range profile.Requests {
			allowWarmReset = allowWarmReset || slices.Contains(table.Actions[request.Operation].Effects, "reset")
		}
		if allowWarmReset && table.WarmKeyboardBinding == "" {
			return start, fmt.Errorf("requested warm reset has no keyboard recipe")
		}
	}
	start.Profile, start.PadBackend, start.Codec, start.TerminalRecovery = profile, padBackend, codec, terminalRecovery
	start.LaunchProgram, start.LaunchArgs, start.NativeArgs = launchProgram, launchArgs, nativeArgs
	start.Table, start.AllowWarmReset = table, allowWarmReset
	return start, nil
}

// probeLifecycleReceiptCap bounds the files in one run's receipts folder: the
// per-request budget and the board-acquisition reserve both check against it.
// 512 could not hold a live S0 fresh new game with the tutorial unseen; its
// receipt figures are probeTestNewGameReceipts, the receipt-newgame fixture row.
//
// Bound at 2048 (fixture runs: pending receipts about 0.5 KiB, completed effect
// receipts up to about 41 KiB since they embed the step, 3.2 KiB on average):
//   - Disk: about 6.5 MiB typical, about 82 MiB if every file were the largest.
//     With Frames == nil the count is the only bound; the step has no byte cap.
//     With Frames, MaxManagedFiles and MaxManagedBytes count every owned file,
//     receipts included, so they bind first whenever they are smaller.
//   - Memory and CPU: rebuildProbeLifecycleRoot reads one file at a time; only
//     pending receipts (fixed small fields) and at most 32 request reports (1 MiB
//     read limit each) are read, so at most about 33 MiB, not 2048 x 1 MiB.
//     Each request and each acquisition miss lists the folder once (os.ReadDir).
const probeLifecycleReceiptCap = 2048

// probeScenarioUITimeoutMS bounds each scenario UI walk (scenarioUIPlan), the
// readProbeUI maximum.
// dupe:allow 10000, the existing readProbeUI maximum timeout in milliseconds
var probeScenarioUITimeoutMS = 10000 // A variable only so tests can shorten it.

// probeEffectPreparationStart is the effect that starts a tutorial preparation;
// an action holding it acquires the board only for the source uninitialized
// owned actor.
const probeEffectPreparationStart = "emit-preparation-start"

// The skips a board acquisition retry reports: a changed or unready candidate,
// and a current player whose tutorial bit is set when a preparation needs a
// clear one.
const (
	probeAcquisitionCandidateMiss = "paused board candidate changed or Move/task not ready"
	probeAcquisitionTurnMiss      = "paused board current player is not the source uninitialized owned actor"
	// probeAcquisitionNoHumanTurn ends a preparation's wait that saw producer-ready
	// boards only on turns whose tutorial bit is set.
	probeAcquisitionNoHumanTurn = "board acquisition wait saw no uninitialized human turn"
)

// probeAcquisitionWindow locates the held board acquisition in effects: wait is
// the wait-board that opens the fixed wait-board..acquire-board sequence, or -1
// when effects hold no such sequence; takeover is takeover-control's index, or -1.
func probeAcquisitionWindow(effects []string) (wait, takeover int) {
	acquire := slices.Index(effects, "acquire-board")
	wait = acquire - 4
	if wait < 0 || !slices.Equal(effects[wait:acquire+1], []string{"wait-board", "status-running", "toggle-pause", "status-paused", "acquire-board"}) {
		wait = -1
	}
	return wait, slices.Index(effects, "takeover-control")
}

// preemptTarget returns the next clockwise player after current whose tutorial
// flag bit 0 is set (eligible for pre-emptive COM-to-human takeover), or -1
// when current is out of range, fewer than 4 players are present, or no other
// player has decoded tutorial flags with bit 0 set.
func preemptTarget(state ProbeSavedState, current uint64) int {
	if current >= 4 || len(state.Players) < 4 {
		return -1
	}
	for offset := 1; offset < 4; offset++ {
		candidate := (int(current) + offset) % 4
		if state.Players[candidate].TutorialFlags != nil && !state.uninitializedActor(candidate) {
			return candidate
		}
	}
	return -1
}

// probeBoardPollInterval bounds compact polling loops in board acquisition waits.
const probeBoardPollInterval = 250 * time.Millisecond

// probeBoardHeadersReady reports whether headers show an active board-mode
// 5-option menu with handle 1 and cursor 0 for current (or any player < 4 when
// current is 4).
func probeBoardHeadersReady(headers map[string]uint64, current uint64) bool {
	actorOK := headers["current"] == current
	if current == 4 {
		actorOK = headers["current"] < 4
	}
	return headers["mode"] == 0x1b0 && actorOK && headers["board_options"] == 5 && headers["board_handle"] == 1 && headers["board_cursor"] == 0
}

// probeBoardMoveReady scans decoded widgets for an active eligible Move entry
// from moveSource and reports whether any widget from moveSource is unsupported.
func probeBoardMoveReady(widgets []ProbeUIWidget, moveSource uint64) (move, unsupported bool) {
	for _, widget := range widgets {
		if widget.Source != moveSource {
			continue
		}
		if widget.Unsupported {
			unsupported = true
			continue
		}
		move = move || widget.Text == "Move" && widget.Ready == 0 && widget.Flags&3 == 1
	}
	return move, unsupported
}

// probeAcquisitionReceiptReserve is the receipt files the toggle-pause at index
// holds back: the worse of a takeover miss and one pass to completion or refusal
// (a miss ends at the next pause's census, which reserves again), plus each later
// stop and controller-timing.json. held is false unless index pauses a
// wait-board..acquire-board window before takeover.
func probeAcquisitionReceiptReserve(effects, stopEffects []string, index int, later []ProbeLifecycleRequest, row probeScenarioRow) (needed int, held bool) {
	wait, takeover := probeAcquisitionWindow(effects)
	if wait < 0 || takeover <= index {
		return 0, false
	}
	// The census holds this pause's pending file, so both paths start with its
	// complete file. A miss at takeover-control visits index+1..takeover, then
	// status-paused, toggle-pause and status-running, then wait..index-1, and ends
	// with the next pause's pending file.
	miss := 1 + 2*(takeover-index) + 2*3 + 2*(index-wait) + 1
	// A pass writes each later effect's worst count and, completed, its request report.
	pass := 1 + 1
	for _, effect := range effects[index+1:] {
		pass += row.heldEffectReceipts(effect)
	}
	// The run's one controller-timing.json.
	needed = max(miss, pass) + 1
	for _, future := range later {
		if future.Operation == "stop" {
			needed += 2*len(stopEffects) + 1
		}
	}
	return needed, true
}

// runProbeLifecycle owns one bounded direct-child session. Immutable pending
// receipts are directory-synced before effects; incomplete effects never replay.
// Native pad selection validates a fixed settings contract, without qualifying hardware.
// What a continuation or a recover inherits, and which verification facts it
// never does, is the contract in rebuildProbeLifecycleRoot's comment.
func runProbeLifecycle(raw []byte, started time.Time) (report ProbeLifecycleReport, resultErr error) {
	start, err := admitProbeLifecycleStart(raw)
	if err != nil {
		return report, err
	}
	profile, padBackend, codec, terminalRecovery := start.Profile, start.PadBackend, start.Codec, start.TerminalRecovery
	launchProgram, launchArgs, nativeArgs := start.LaunchProgram, start.LaunchArgs, start.NativeArgs
	// A campaign segment tags the journal before anything is launched or written.
	journal := ProbeEventJournal{Events: []probeJournalEntry{}}
	if segment := profile.Segment; segment != nil {
		if err := journal.stamp(*segment); err != nil {
			return report, err
		}
	}
	lastRequestIndex := len(profile.Requests) - 1
	// The controller limit is the earlier of the frame-sampling duration and the
	// outer wall deadline, in whole seconds from process start so a partial second
	// only makes the cutoff earlier. A wall deadline that has already passed still
	// admits the run: only STOP and replay of completed steps remain.
	var limit time.Duration
	limited := false
	if frames := profile.Frames; frames != nil {
		limit, limited = time.Duration(frames.MaxRunSeconds)*time.Second, true
	}
	reserve := min(30*time.Second, limit/20)
	var wallCutoff time.Time
	if profile.WallDeadline != nil {
		window := profile.WallDeadline.Sub(started)
		if window > 7*24*time.Hour {
			return report, fmt.Errorf("outer wall deadline must fall within 7d of controller start")
		}
		window = max(0, window.Truncate(time.Second))
		if !limited || window < limit {
			// A53b took 14.52s from the last UI request through durable STOP, so
			// a wall-bound run keeps the full reserve even in a short window.
			limit, limited, reserve = window, true, min(30*time.Second, window)
		}
		wallCutoff = profile.WallDeadline.Round(0).Add(-min(30*time.Second, window))
	}
	var timing *ProbeLifecycleTiming
	var cleanupStarted time.Time
	if limited {
		timing = &ProbeLifecycleTiming{LimitSeconds: uint64(limit / time.Second), StopReserveNS: reserve.Nanoseconds(), workDeadline: started.Add(limit - reserve), wallCutoff: wallCutoff, interruption: &atomic.Pointer[ProbeInterruption]{}}
		// SIGTERM and SIGINT stop work cooperatively for a timed session: the
		// next admission point sees an expired window, and the requested STOP
		// and disposal still run. Untimed sessions keep the default signals.
		signals, returned := make(chan os.Signal, 1), make(chan struct{})
		signal.Notify(signals, syscall.SIGTERM, os.Interrupt)
		go func() {
			select {
			case received := <-signals:
				timing.interruption.CompareAndSwap(nil, &ProbeInterruption{Signal: received.String(), At: time.Now().UTC()})
			case <-returned:
			}
		}()
		defer func() {
			signal.Stop(signals)
			close(returned)
		}()
		defer func() {
			report.Timing = timing.snapshot(started, cleanupStarted)
			if report.Timing.WorkExpired || report.Timing.Overrun {
				report.Status = "INCOMPLETE"
			}
		}()
	}
	// nativePCSX2 gates everything a real PCSX2 needs on either platform; the
	// Flatpak-only launcher, portal and process-query steps keep profile.Flatpak.
	biosCompanions, pineSlot, nativePCSX2 := profile.nativePCSX2()
	// STOP on Windows asks the pinned main window to close before any forced end.
	stopRuntime := ProbeMemoryRuntime{Root: profile.Root}
	if profile.Windows != nil {
		stopRuntime.WindowClass = profile.Windows.WindowClass
	}
	rootInfo, err := os.Lstat(profile.Root)
	resolved, resolveErr := filepath.EvalSymlinks(profile.Root)
	if err != nil || resolveErr != nil || !filepath.IsAbs(profile.Root) || resolved != profile.Root || !rootInfo.IsDir() || runtime.GOOS != "windows" && rootInfo.Mode().Perm() != 0700 {
		return report, fmt.Errorf("lifecycle requires an explicit private0700 canonical root")
	}
	_, _, rootInfo, err = probeFileAuthority(profile.Root, rootInfo, probePrivateDirectory)
	if err != nil {
		return report, fmt.Errorf("lifecycle root is not owned")
	}
	anchor, err := openProbeDirectory(profile.Root, false)
	if err != nil {
		return report, err
	}
	defer anchor.Close()
	openedRoot, err := anchor.Stat()
	if err != nil || !os.SameFile(rootInfo, openedRoot) {
		return report, fmt.Errorf("lifecycle root changed before acquiring ownership")
	}
	lock, err := openProbeFileAt(anchor, "lifecycle.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return report, err
	}
	defer lock.Close()
	if err := lockProbeFile(lock, true); err != nil {
		return report, fmt.Errorf("lifecycle root already has a controller")
	}
	defer lockProbeFile(lock, false)
	receiptDir := filepath.Join(profile.Root, "receipts")
	created, err := openProbeFileAt(anchor, "receipts", os.O_CREATE|os.O_EXCL, os.ModeDir|0700)
	if err != nil && !os.IsExist(err) {
		return report, err
	}
	if created != nil {
		defer created.Close()
	}
	receiptInfo, err := os.Lstat(receiptDir)
	if err != nil || !receiptInfo.IsDir() || runtime.GOOS != "windows" && receiptInfo.Mode().Perm() != 0700 {
		return report, fmt.Errorf("lifecycle receipts require a private directory")
	}
	if runtime.GOOS == "windows" {
		if _, _, receiptInfo, err = probeFileAuthority(receiptDir, receiptInfo, probePrivateDirectory); err != nil {
			return report, fmt.Errorf("lifecycle receipts require a private directory")
		}
	}
	if created != nil {
		opened, err := created.Stat()
		if err != nil || !os.SameFile(opened, receiptInfo) {
			return report, fmt.Errorf("lifecycle receipt directory changed during creation")
		}
	}
	namedRoot, err := os.Lstat(profile.Root)
	if err != nil || !os.SameFile(rootInfo, namedRoot) {
		return report, fmt.Errorf("lifecycle root changed during receipt setup")
	}
	table, allowWarmReset := start.Table, start.AllowWarmReset
	var scenarioData struct {
		Rows        map[string]probeScenarioRow `json:"rows"`
		MoveSource  uint64                      `json:"move_source"`
		ControlBase uint32                      `json:"control_base"`
		Stride      uint32                      `json:"player_stride"`
		Handoff     struct {
			Mode, Story, Week, Day, Current, Area uint64
			MoveIndex                             int    `json:"move_index"`
			MoveKind                              uint64 `json:"move_kind"`
			Controls                              []byte `json:"controls"`
		} `json:"handoff"`
		DataText        string `json:"data_text"`
		Prompts         []string
		StartupMessages map[string]string           `json:"startup_messages"`
		Recipes         map[string]ProbeStoryRecipe `json:"recipes"`
		NewGame         struct {
			TitleTarget   uint64 `json:"title_target"`
			NarrationMode uint64 `json:"narration_mode"`
			YesNoMode     uint64 `json:"yesno_mode"`
			IntroMode     uint64 `json:"intro_mode"`
			ImageMode     uint64 `json:"image_mode"`
			ImageTexture  string `json:"image_texture"`
			MaxFrontEndMS int    `json:"max_front_end_ms"`
		} `json:"newgame"`
		Reload struct {
			BootMode          uint64 `json:"boot_mode"`
			MovieMode         uint64 `json:"movie_mode"`
			ContinueTarget    uint64 `json:"continue_target"`
			TitlePrefix       string `json:"title_prefix"`
			TitleAttempts     int    `json:"title_attempts"`
			PreviewSamples    int    `json:"preview_samples"`
			PreviewPollMS     int    `json:"preview_poll_ms"`
			TitleTimeoutMS    int    `json:"title_timeout_ms"`
			AdvanceTimeoutMS  int    `json:"advance_timeout_ms"`
			BootMessageSource uint64 `json:"boot_message_source"`
			FileMenuSource    uint64 `json:"file_menu_source"`
			PreviewPrefix     string `json:"preview_prefix"`
		} `json:"reload"`
		Restore struct {
			Context ProbeRestoreContextTransition `json:"context_transition"`
		} `json:"restore"`
	}
	if json.Unmarshal(probeScenarioData, &scenarioData) != nil {
		return report, fmt.Errorf("invalid built-in scenario facts")
	}
	var playerLayout struct {
		Base   uint32 `json:"player_base"`
		Stride uint32 `json:"player_stride"`
	}
	if json.Unmarshal(probeUISource, &playerLayout) != nil || playerLayout.Stride != scenarioData.Stride || scenarioData.ControlBase < playerLayout.Base || scenarioData.ControlBase-playerLayout.Base >= playerLayout.Stride {
		return report, fmt.Errorf("built-in player control layout differs")
	}
	controlOffset := int(scenarioData.ControlBase - playerLayout.Base)
	var observationData ProbeObservationTable
	if json.Unmarshal(probeObservationData, &observationData) != nil {
		return report, fmt.Errorf("invalid built-in observation facts")
	}
	if profile.Storage != nil {
		row, ok := observationData.Rows[profile.Storage.ID]
		if !ok || profile.Storage.Glyphmap.SHA256 != row.GlyphmapSHA256 {
			return report, fmt.Errorf("unsupported source-bound storage observation")
		}
		switch row.Kind {
		case "image":
			if row.Image == nil || profile.Storage.Registry != (RegistryInput{}) || profile.Storage.Glyphmap != (RegistryInput{}) || profile.Storage.Recipe != nil || profile.Storage.PNG == nil || profile.Storage.CLUT == nil || profile.Storage.PNG.SHA256 != row.Image.PNGSHA256 || profile.Storage.CLUT.SHA256 != row.Image.CLUTSHA256 {
				return report, fmt.Errorf("image asset requires its approved PNG and native CLUT without string-registry inputs")
			}
		case "code":
			if profile.Storage.Recipe != nil || profile.Storage.Glyphmap != (RegistryInput{}) || row.Capacity == nil {
				return report, fmt.Errorf("configured capacity requires source facts without glyph or authoring inputs")
			}
		case "fixed":
			if profile.Storage.Recipe == nil || profile.Storage.Recipe.SHA256 != row.RecipeSHA256 {
				return report, fmt.Errorf("unsupported source-bound storage observation")
			}
		case "narrative", "positional":
			if profile.Storage.Recipe != nil || row.SpanBytes < 2 || row.SpanBytes > 4096 || row.SpanBytes%2 != 0 {
				return report, fmt.Errorf("stored stream requires its qualified source extent, not an authoring recipe")
			}
			if row.Kind == "positional" && (row.Cells < 1 || row.Cells > 2047 || row.CellWords < 1 || row.CellWords > 2047 || row.SpanBytes != 2*(row.Cells*row.CellWords+1)) {
				return report, fmt.Errorf("stored cell layout differs from its qualified extent")
			}
		default:
			return report, fmt.Errorf("unsupported source-bound storage observation")
		}
		if row.Kind != "image" && (profile.Storage.PNG != nil || profile.Storage.CLUT != nil) {
			return report, fmt.Errorf("image inputs require an approved asset observation")
		}
		if profile.Inputs["iso"].SHA256 != row.SourceISOSHA256 {
			return report, fmt.Errorf("storage address is unqualified for this ISO input")
		}
	}
	if profile.Scenario != nil {
		row, ok := scenarioData.Rows[profile.Scenario.ID]
		if !ok || profile.Scenario.TimeoutMS < 1 || profile.Scenario.TimeoutMS > 180000 || profile.Scenario.MaxUIReads < 1 || profile.Scenario.MaxUIReads > 32768 {
			return report, fmt.Errorf("unsupported bounded scenario")
		}
		if profile.Scenario.Route != "" && (profile.Scenario.Route != "direct-human-save" || profile.Scenario.ID != "first-save-nondefault" || row.FileIndex != 1 || row.DisplayFile != 2 || profile.Scenario.Recipe != "" || profile.Resume == nil) {
			return report, fmt.Errorf("unsupported bounded scenario route")
		}
		if profile.Scenario.Recipe != "" {
			if _, ok := scenarioData.Recipes[profile.Scenario.Recipe]; !ok || profile.Seed == nil || profile.Scenario.WaitTimeoutMS < 1 || profile.Scenario.WaitTimeoutMS > 86400000 || profile.Resume != nil {
				return report, fmt.Errorf("unsupported bounded story recipe or resume")
			}
		} else {
			if profile.Scenario.Calibration || profile.Scenario.WaitTimeoutMS < 0 || profile.Scenario.WaitTimeoutMS > 86400000 {
				return report, fmt.Errorf("scenario wait requires its explicit bounded policy")
			}
			for _, request := range profile.Requests {
				if slices.Contains(table.Actions[request.Operation].Effects, "wait-board") && profile.Scenario.WaitTimeoutMS < 1 {
					return report, fmt.Errorf("board acquisition requires its explicit wait timeout")
				}
			}
		}
	}
	report = ProbeLifecycleReport{Version: 1, SourceFormat: profile.SourceFormat, Session: profile.Session, Status: "COMPLETED", Steps: []ProbeLifecycleStep{}, SourceSHA256: map[string]string{}, PadLayoutSHA256: fmt.Sprintf("%x", sha256.Sum256(probePadLayout)), Limits: "Offline Go-owned direct-child/event-sink lifecycle and qualified saved-source resume. No native emulator/device/SDL/BIOS/card acceptance, legacy fixed-file IPC compatibility, Continue/restored-state proof, gameplay coverage or full.05 credit. Resource/soak agreement and native qualification remain pending."}
	factsSHA := probeLifecycleFactsSHA(profile)
	sourceInputs, roleOrder, err := probeLifecycleSourceRoles(profile)
	if err != nil {
		return report, err
	}
	var scenarioGlyphs json.RawMessage
	var storageGlyphs json.RawMessage
	var storageExpected string
	var storageAddress uint32
	var storageExpectedTokens []TextToken
	var storageExpectedRGBA, storageExpectedCLUT []byte
	storageBytes := 16
	if profile.Storage != nil {
		loaded := map[string][]byte{}
		inputs := map[string]RegistryInput{"storage-registry": profile.Storage.Registry}
		row := observationData.Rows[profile.Storage.ID]
		if row.Kind == "image" {
			inputs = map[string]RegistryInput{"storage-png": *profile.Storage.PNG, "storage-clut": *profile.Storage.CLUT}
		} else if row.Kind != "code" {
			inputs["storage-glyphmap"] = profile.Storage.Glyphmap
		}
		if profile.Storage.Recipe != nil {
			inputs["storage-recipe"] = *profile.Storage.Recipe
		}
		for role, input := range inputs {
			if timing.expired(time.Now()) {
				return report, nil
			}
			sourceInputs[role] = input
			roleOrder = append(roleOrder, role)
			loaded[role], err = readInput(input.Path, 64<<20)
			if err != nil || int64(len(loaded[role])) != input.Size || fmt.Sprintf("%x", sha256.Sum256(loaded[role])) != input.SHA256 || row.Kind != "image" && checkJSON(checkedJSON{raw: loaded[role], allObjects: true, text: true}) != nil {
				return report, fmt.Errorf("storage source input differs: %s", role)
			}
		}
		if row.Kind == "image" {
			pixels, _, decodeErr := decodePNG(loaded["storage-png"], 1<<20)
			facts := row.Image
			if decodeErr != nil || pixels.Bounds().Dx() != facts.Width || pixels.Bounds().Dy() != facts.Height || fmt.Sprintf("%x", sha256.Sum256(pixels.Pix)) != facts.RGBASHA256 || len(loaded["storage-clut"]) != facts.CLUTBytes {
				return report, fmt.Errorf("approved image geometry/RGBA/CLUT differs")
			}
			storageExpectedRGBA, storageExpectedCLUT = pixels.Pix, loaded["storage-clut"]
		} else {
			storageGlyphs = loaded["storage-glyphmap"]
			encodingGlyphs, _, err := glyphMaps(storageGlyphs, true)
			if err != nil && observationData.Rows[profile.Storage.ID].Kind != "code" {
				return report, err
			}
			var registry Registry
			var recipe Recipes
			address, parseErr := strconv.ParseUint(strings.TrimPrefix(row.RecipeID, "0x"), 16, 32)
			if json.Unmarshal(loaded["storage-registry"], &registry) != nil || parseErr != nil {
				return report, fmt.Errorf("storage registry/recipe contract differs")
			}
			if row.Kind == "fixed" {
				if json.Unmarshal(loaded["storage-recipe"], &recipe) != nil || recipe.Operation != "fixed_field" {
					return report, fmt.Errorf("storage registry/recipe contract differs")
				}
				entry, exists := recipe.Entries[row.RecipeID]
				oldBytes, decodeErr := hex.DecodeString(entry.ExpectedHex)
				if !exists || decodeErr != nil || len(oldBytes) != 16 {
					return report, fmt.Errorf("storage recipe does not declare the complete16-byte field")
				}
			} else {
				storageBytes = row.SpanBytes
			}
			if storageExpected, storageExpectedTokens, err = probeStorageExpectation(row, registry, encodingGlyphs); err != nil {
				return report, err
			}
			storageAddress = uint32(address)
		}
	}
	if profile.Scenario != nil {
		sourceInputs["scenario-glyphmap"] = profile.Scenario.Glyphmap
		roleOrder = append(roleOrder, "scenario-glyphmap")
		scenarioGlyphs, err = readInput(profile.Scenario.Glyphmap.Path, 8<<20)
		if err != nil || int64(len(scenarioGlyphs)) != profile.Scenario.Glyphmap.Size || fmt.Sprintf("%x", sha256.Sum256(scenarioGlyphs)) != profile.Scenario.Glyphmap.SHA256 {
			return report, fmt.Errorf("scenario glyph input differs")
		}
		if _, _, err := glyphMaps(scenarioGlyphs, true); err != nil {
			return report, err
		}
	}
	var resumeFacts *ProbeResumeFacts
	var resumeEvidence ProbeEvidenceBundle
	if profile.Resume != nil {
		if profile.Seed == nil || profile.Requests[0].Operation != "resume" {
			return report, fmt.Errorf("saved resume requires its explicit seed and first resume request")
		}
		resumeRoot, rootErr := filepath.EvalSymlinks(profile.Resume.Root)
		if rootErr != nil || !filepath.IsAbs(resumeRoot) || resumeRoot != profile.Resume.Root || resumeRoot == profile.Root {
			return report, fmt.Errorf("resume requires a distinct canonical source root")
		}
		for role, input := range map[string]RegistryInput{"resume-receipt": profile.Resume.Receipt, "resume-evidence": profile.Resume.Evidence} {
			resolved, err := filepath.EvalSymlinks(input.Path)
			rel, relErr := filepath.Rel(resumeRoot, input.Path)
			local, _ := filepath.Rel(profile.Root, input.Path)
			info, statErr := os.Lstat(input.Path)
			if err != nil || relErr != nil || resolved != input.Path || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || local != ".." && !strings.HasPrefix(local, ".."+string(filepath.Separator)) || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || input.Size < 1 || input.Size > 8<<20 || info.Size() != input.Size {
				return report, fmt.Errorf("resume metadata must be readonly regular files inside its source root")
			}
			sourceInputs[role] = input
			roleOrder = append(roleOrder, role)
		}
		rawReceipt, err := readInput(profile.Resume.Receipt.Path, 8<<20)
		if err == nil && (int64(len(rawReceipt)) != profile.Resume.Receipt.Size || fmt.Sprintf("%x", sha256.Sum256(rawReceipt)) != profile.Resume.Receipt.SHA256) {
			return report, fmt.Errorf("loaded resume receipt hash differs")
		}
		if err != nil || checkJSON(checkedJSON{raw: rawReceipt, allObjects: true, text: true}) != nil {
			return report, fmt.Errorf("resume receipt is malformed")
		}
		resumeFacts = &ProbeResumeFacts{}
		if json.Unmarshal(rawReceipt, resumeFacts) != nil || resumeFacts.Seed == nil || *resumeFacts.Seed != *profile.Seed {
			return report, fmt.Errorf("resume receipt seed differs")
		}
		rawEvidence, err := readInput(profile.Resume.Evidence.Path, 8<<20)
		if err == nil && (int64(len(rawEvidence)) != profile.Resume.Evidence.Size || fmt.Sprintf("%x", sha256.Sum256(rawEvidence)) != profile.Resume.Evidence.SHA256) {
			return report, fmt.Errorf("loaded resume evidence hash differs")
		}
		if err != nil || checkJSON(checkedJSON{raw: rawEvidence, allObjects: true, text: true}) != nil || json.Unmarshal(rawEvidence, &resumeEvidence) != nil {
			return report, fmt.Errorf("resume evidence is malformed")
		}
		loaded := map[string][]byte{}
		// The legacy Python lineage pins a sequence and its JSONL beside the run.
		// A Go story run is its own lifecycle report; its evidence file keeps the
		// checkpoint events it was qualified with, so it has no events role.
		var roles []string
		switch resumeEvidence.SourceSchema {
		case "probe-evidence-legacy-2026-11-13":
			roles = []string{"run", "sequence", "events", "card"}
		case "probe-evidence-go-v1":
			roles = []string{"run", "card"}
		default:
			return report, fmt.Errorf("unsupported resume source schema")
		}
		for _, role := range roles {
			if timing.expired(time.Now()) {
				return report, nil
			}
			input, ok := resumeFacts.Artifacts[role]
			resolved, err := filepath.EvalSymlinks(input.Path)
			rel, relErr := filepath.Rel(resumeRoot, input.Path)
			local, _ := filepath.Rel(profile.Root, input.Path)
			info, statErr := os.Lstat(input.Path)
			if !ok || err != nil || relErr != nil || resolved != input.Path || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || local != ".." && !strings.HasPrefix(local, ".."+string(filepath.Separator)) || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || info.Size() < 1 || info.Size() > 64<<20 || input.Size != 0 && input.Size != info.Size() {
				return report, fmt.Errorf("resume artifact %s is outside its readonly source contract", role)
			}
			input.Size = info.Size()
			resumeFacts.Artifacts[role] = input
			sourceInputs["resume-"+role] = input
			roleOrder = append(roleOrder, "resume-"+role)
			if role != "card" {
				loaded[role], err = readInput(input.Path, 8<<20)
				if err != nil {
					return report, err
				}
				if int64(len(loaded[role])) != input.Size || fmt.Sprintf("%x", sha256.Sum256(loaded[role])) != input.SHA256 {
					return report, fmt.Errorf("loaded resume artifact hash differs: %s", role)
				}
			}
		}
		resumeFacts.Run, resumeFacts.Sequence = loaded["run"], loaded["sequence"]
		resumeFacts.Screenshots = map[string]RegistryInput{}
		switch resumeEvidence.SourceSchema {
		case "probe-evidence-go-v1":
			// The evidence must be the exact file the accepting restore published.
			var source ProbeLifecycleReport
			var record *RegistryInput
			if json.Unmarshal(loaded["run"], &source) != nil {
				return report, fmt.Errorf("resume source run is not a lifecycle report")
			}
			for _, step := range source.Steps {
				if step.Request.Operation == "restore" {
					record = step.Evidence
				}
			}
			if record == nil || record.Size != int64(len(rawEvidence)) || record.SHA256 != fmt.Sprintf("%x", sha256.Sum256(rawEvidence)) {
				return report, fmt.Errorf("resume evidence differs from the accepting restore step's record")
			}
		case "probe-evidence-legacy-2026-11-13":
			resumeEvidence.Events = nil
			offset := int64(0)
			lines := bytes.SplitAfter(loaded["events"], []byte{'\n'})
			for _, line := range lines {
				if len(line) == 0 {
					continue
				}
				if line[len(line)-1] != '\n' {
					return report, fmt.Errorf("resume event stream has a partial final record")
				}
				data := bytes.TrimSuffix(line, []byte{'\n'})
				if len(data) == 0 {
					return report, fmt.Errorf("resume event stream has an empty record")
				}
				resumeEvidence.Events = append(resumeEvidence.Events, ProbeEvidenceEvent{Offset: offset, Data: bytes.Clone(data)})
				offset += int64(len(line))
				var event struct {
					Event      string `json:"event"`
					Checkpoint int    `json:"checkpoint"`
					Screenshot string `json:"screenshot"`
				}
				if json.Unmarshal(data, &event) != nil {
					return report, fmt.Errorf("resume event stream malformed")
				}
				if slices.Contains(resumeFacts.AcceptedCheckpoints, event.Checkpoint) && (event.Event == "save-complete" || event.Event == "reload-verified") {
					if event.Screenshot == "" || filepath.IsAbs(event.Screenshot) || filepath.Clean(event.Screenshot) != event.Screenshot || strings.HasPrefix(event.Screenshot, "..") {
						return report, fmt.Errorf("resume screenshot path is invalid")
					}
					path := filepath.Join(filepath.Dir(resumeFacts.Artifacts["events"].Path), event.Screenshot)
					resolved, err := filepath.EvalSymlinks(path)
					rel, relErr := filepath.Rel(resumeRoot, path)
					info, statErr := os.Lstat(path)
					if err != nil || relErr != nil || resolved != path || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || info.Size() < 1 || info.Size() > 16<<20 {
						return report, fmt.Errorf("resume screenshot is missing or mutable")
					}
					contents, err := readInput(path, 16<<20)
					if err != nil {
						return report, err
					}
					input := RegistryInput{Path: path, Size: int64(len(contents)), SHA256: fmt.Sprintf("%x", sha256.Sum256(contents))}
					resumeFacts.Screenshots[event.Screenshot] = input
					sourceInputs["resume-shot-"+event.Screenshot] = input
				}
			}
		default:
			return report, fmt.Errorf("unsupported resume source schema")
		}
		for role := range sourceInputs {
			if strings.HasPrefix(role, "resume-shot-") {
				roleOrder = append(roleOrder, role)
			}
		}
		sort.Strings(roleOrder)
		if resumeFacts.ISOSHA256 != profile.Inputs["iso"].SHA256 || resumeFacts.Artifacts["card"].Path != profile.Inputs["card"].Path || resumeFacts.Artifacts["card"].SHA256 != profile.Inputs["card"].SHA256 {
			return report, fmt.Errorf("resume ISO or copied source card differs")
		}
		resumeEvidence.Resume = resumeFacts
	}
	if padBackend == "uinput" {
		report.Limits = "Explicit uinput configuration with a fixed source-level SDL3 settings contract. Installed emulator, SDL device association, input calibration, Guide/pause/reset consumption, native scenarios, owner resource/soak agreement and handover remain unqualified."
	} else if padBackend == "private-x11" {
		if profile.PrivateX11.Display == os.Getenv("DISPLAY") {
			return report, fmt.Errorf("private X11 display must differ from the host desktop")
		}
		report.Limits = "Private authenticated Xephyr/XRes/XTEST keyboard input for the existing first-save path. SDL and host forwarders disabled; no global controller device. Native capture, input calibration, source scenarios, retention/resource and handover qualification remain separate."
	}

	profileDir := filepath.Join(profile.Root, "profile")
	dataRoot := filepath.Join(profileDir, "PCSX2")
	cardPath := filepath.Join(dataRoot, "memcards", "probe-slot1.ps2")
	phase, epoch, lastNonce := "new", 0, uint64(0)
	processes := ProbeLifecycleProcesses{}
	// Registered after the work loop's state exists, so it runs before the
	// timing snapshot and sees the final steps, frames and exits.
	defer func() {
		report.Exits = slices.Clone(processes.Exits)
		if timing != nil {
			report.Interruption = timing.interruption.Load()
		}
		if profile.Policy != nil && profile.Policy.UntilStory > 0 {
			report.EndReason = probeEndReason(report, timing)
		}
	}()
	var runErr error
	var readyDeadline time.Time
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	padReady, padDone := make(chan error, 1), make(chan error, 1)
	var retiredPad ProbeArtifactClaim
	var publishedPad ProbeArtifactClaim
	padStarted := false
	var privateNative atomic.Pointer[ProbeProcessRecord]
	skipReasons := map[string]bool{}
	recoveryAttempts := 0
	readFailure, ambiguousFailure := false, false
	lastSafeCardSHA := ""
	cardFlushPending := false
	forcedEnd := false // a Windows forced end leaves files unknown; the run ends
	resumeVerified, gameplayStarted := false, false
	scheduledIntervals := []int{}
	var lastOwnedStep ProbeLifecycleStep
	// smoke is the .06 packet 5.1 smoke segment, whose warm resets from a boot
	// screen and must read the reboot itself (the quiescent and verify-warm rules).
	smoke := profile.Segment != nil && profile.Segment.Kind == "smoke"
	var scenarioAdmission json.RawMessage
	var scenarioRuntime ProbeMemoryRuntime
	// scenarioUIPlan is the bounded UI walk on the current scenario admission: the
	// scenario's read cap and the 10 s UI deadline, ended early by projection ("" is
	// the full walk). It reads scenarioAdmission when called, so a later admission
	// counts; only a session with a scenario may call it.
	scenarioUIPlan := func(projection string) ProbeUIPlan {
		return ProbeUIPlan{Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256, Glyphmap: scenarioGlyphs, TimeoutMS: probeScenarioUITimeoutMS, MaxReads: profile.Scenario.MaxUIReads, Projection: projection}
	}
	var scenarioSaved *ProbeSavedState
	// scenarioEvent is the last event as journaled, segment tags included, so a
	// report bundle carries the exact bytes its capture receipt read.
	var scenarioEvent ProbeEvidenceEvent
	journal.timing = timing
	defer journal.log.close()
	var frameRun *ProbeFrameRun
	defer func() {
		if frameRun != nil {
			frameRun.csv.close()
		}
	}()
	var artifactBudget *ProbeArtifactBudget
	artifactClass := probeArtifactNormal
	// A continuation rebuilds its recovery state from everything durable on
	// the root before any request runs (plan 1.3, R2).
	rebuilt, err := rebuildProbeLifecycleRoot(profile, receiptDir, factsSHA)
	if err != nil {
		return report, err
	}
	phase, epoch, lastNonce, lastSafeCardSHA = rebuilt.phase, rebuilt.epoch, rebuilt.lastNonce, rebuilt.lastSafeCardSHA
	recoveryAttempts, readFailure, ambiguousFailure = rebuilt.recoveryAttempts, rebuilt.readFailure, rebuilt.ambiguousFailure
	priorForcedEnd := rebuilt.forcedEnd
	// A full replay republishes nothing: its timing comes from the recorded
	// controller-timing.json, with or without frame sampling.
	completed := 0
	if timing != nil {
		for _, request := range profile.Requests {
			if _, err := os.Lstat(filepath.Join(receiptDir, request.Nonce+".complete.json")); err == nil {
				completed++
			} else if !os.IsNotExist(err) {
				return report, err
			}
		}
	}
	fullReplay := timing != nil && completed == len(profile.Requests)
	if profile.Frames != nil && completed != 0 && !fullReplay {
		return report, fmt.Errorf("sampled lifecycle continuation needs an independently admitted run; partial saved state cannot reset ordinals or comparison samples")
	}
	sampledReplay := profile.Frames != nil && fullReplay
	if profile.Frames != nil && !sampledReplay {
		// Each admitted stop needs pending/completed effect records, a completed
		// step and cleanup facts. Two more records cover automatic disposal.
		finalizerFiles := uint64(2)
		for _, request := range profile.Requests {
			if request.Operation == "stop" {
				finalizerFiles += uint64(2*len(table.Actions["stop"].Effects) + 2)
			}
		}
		finalizerBytes := finalizerFiles * probeFinalizerArtifactBytes
		if finalizerFiles >= profile.Frames.MaxManagedFiles || finalizerBytes >= profile.Frames.MaxManagedBytes {
			return report, fmt.Errorf("frame budget cannot withhold admitted stop/finalization evidence")
		}
		artifactBudget = &ProbeArtifactBudget{MaxFiles: profile.Frames.MaxManagedFiles, MaxBytes: profile.Frames.MaxManagedBytes, FinalizerFiles: finalizerFiles, FinalizerBytes: finalizerBytes, Roots: map[string]os.FileInfo{profile.Root: rootInfo}, NativeFiles: map[string]os.FileInfo{}, SnapshotRoots: map[string]os.FileInfo{}, RunRoot: profile.Root, ProfileTree: profileDir, AuditPeriod: probeArtifactAuditPeriod, Baseline: map[string]bool{filepath.Join(profile.Root, "lifecycle.lock"): true}}
		processes.Budget = artifactBudget
		journal.Budget, journal.MaxBytes = artifactBudget, profile.Frames.MaxJournalBytes
		frameRun = &ProbeFrameRun{Policy: *profile.Frames, Budget: artifactBudget, CardPath: cardPath, Summary: ProbeFrameSummary{Status: "ACTIVE", CodecQualification: codec, Policy: *profile.Frames, Limits: "Cooperative owned-artifact accounting; native growth is observed, not a kernel quota. Retained JPEG quality is 82 for ordinary frames and 75 for checkpoints. Codec identity alone does not establish independent Pillow parity. Frame integrity does not establish gameplay/native coverage."}}
		if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, nil); err != nil {
			return report, err
		}
		if minimum, err := observeProbeStorage(artifactBudget, []string{profile.Root}); err != nil || minimum < 2<<30 {
			return report, fmt.Errorf("frame sampler initial storage unavailable or below2GiB reserve: %v", err)
		}
	} else if sampledReplay {
		frameRun = &ProbeFrameRun{Policy: *profile.Frames}
	}
	scenarioEvents := []ProbeEvidenceEvent{}
	scenarioCaptures := []ProbeCaptureObservation{}
	var captureDirInfo os.FileInfo
	loadMethod := ""
	var loadedFile1Card os.FileInfo
	warmVerified, coldVerified, restored := false, false, false
	previewSamples := 0
	lastFrontMode := uint64(0)
	yesNoBoxes := 0
	var preparedState *ProbeSavedState
	var frontEndDeadline time.Time
	yesNoPending := false
	yesNoTarget := uint64(0)
	preparationAcknowledged := false
	var scenarioUI ProbeUIState
	scenarioActor, originalControl := -1, uint32(0)
	fileSelected, saveCompleted := false, false
	saveCompletionAcknowledged := false
	fileDialogSeen, fileSelectionRetries := false, 0
	var stableFileMenu *ProbeUIState
	boardIdentityFields := [...]string{"mode", "story", "week", "day", "current", "area", "board_handle", "board_options", "board_cursor"}
	var scenarioDeadline time.Time
	checkpointNumber, acceptedCheckpoint := 0, 0
	checkpointFileIndex := 1
	pendingPromptKind := ""
	var pendingPrompt *ProbeUIWidget
	var pendingPromptHeaders map[string]uint64
	var pendingPromptYesNo *ProbeUIChoice
	seenPromptWitness := map[string]bool{}
	scenarioFileIndex := 1
	if profile.Scenario != nil {
		scenarioFileIndex = scenarioData.Rows[profile.Scenario.ID].FileIndex
		if profile.Scenario.Recipe != "" {
			scenarioFileIndex = scenarioData.Recipes[profile.Scenario.Recipe].StartFile
		}
	}
	var checkpointDue, postClearSince time.Time
	var createdCardBefore string
requests:
	for requestIndex, request := range profile.Requests {
		step := ProbeLifecycleStep{Request: request, Status: "REFUSED", Epoch: epoch, Owned: processes.Native, Effects: []string{}, RecoveryAttempts: recoveryAttempts, Segment: profile.Segment, Criteria: journal.Criteria}
		checkingAcknowledged := false // This request alone owns the post-Checking handoff.
		saveTargetConfirmed := false
		waitingForFileReturn := false
		var checkedSaveUI, pendingFileRows *ProbeUIState
		var creationChecking *ProbeUIState
		var creationCard os.FileInfo
		var creationRows, populatedRows string
		var secondCompletionCircleDue time.Time // Zero when no second Savecomplete CIRCLE may be sent.
		var observedSaveRows string
		titleContinuationAcknowledged := false
		startInputOrdinal := 0
		var checkingAcknowledgedAt time.Time
		artifactClass = probeArtifactNormal
		journal.Finalizing = false
		workTiming := timing
		// A step that already completed is replayed, not run, so a passed cutoff
		// (for example a wall deadline reached by an earlier invocation) admits it.
		_, completedErr := os.Lstat(filepath.Join(receiptDir, request.Nonce+".complete.json"))
		alreadyCompleted := probeLifecycleNonce.MatchString(request.Nonce) && completedErr == nil
		if alreadyCompleted {
			workTiming = nil
		}
		if request.Operation != "stop" && !cleanupStarted.IsZero() {
			timing.CleanupNS += time.Since(cleanupStarted).Nanoseconds()
			cleanupStarted = time.Time{}
		}
		if frameRun != nil {
			frameRun.Finalizing = request.Operation == "stop"
		}
		if request.Operation == "stop" {
			workTiming = nil
			if timing != nil && cleanupStarted.IsZero() {
				cleanupStarted = time.Now()
			}
			outstanding := processes.Launched && (cardFlushPending || !processes.NativeExited || !processes.LauncherReaped || len(processes.Unqualified) != 0)
			if timing.expired(time.Now()) && !outstanding && !sampledReplay && !alreadyCompleted {
				step.Reason = "safe stop requires an established owned child"
				report.Status = "INCOMPLETE"
				report.Steps = append(report.Steps, step)
				continue
			}
			artifactClass = probeArtifactFinalizer
			journal.Finalizing = true
			if artifactBudget != nil {
				artifactBudget.nextAudit = time.Time{} // One audit at STOP start; scoped calls after.
			}
			if frameRun != nil {
				frameRun.Ready = false
			}
		} else if workTiming.expired(time.Now()) {
			step.Reason = probeControllerCutoff
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		} else if frameRun != nil && frameRun.Summary.Failure != "" {
			step.Reason = "frame sampler failed; only explicit stop remains admitted"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		frameActor, frameReason := -1, ""
		frameEpochReady := false
		if profile.Flatpak != nil {
			step.Launcher = processes.Launcher
		}
		if nativePCSX2 {
			step.Startup = processes.Startup
		}
		// Current source bytes and role identities precede effects, not supplied claims.
		sourceOK := true
		for _, role := range roleOrder {
			if workTiming.expired(time.Now()) {
				step.Reason, sourceOK = probeControllerCutoff, false
				break
			}
			input := sourceInputs[role]
			if refusal := checkProbeLifecycleInput(role, input, workTiming); refusal != probeInputAccepted {
				step.Reason, sourceOK = refusal.reason(role), false
				break
			}
			report.SourceSHA256[role] = input.SHA256
		}
		if workTiming.expired(time.Now()) {
			step.Reason, sourceOK = probeControllerCutoff, false
		}
		if !sourceOK {
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if resumeFacts != nil && !resumeVerified {
			data, _ := json.Marshal(resumeEvidence)
			qualified, err := reportProbeEvidence(data)
			if err != nil || qualified.ResumeStatus != "QUALIFIED_SAVED_FACTS" || qualified.ISOSHA256 != profile.Inputs["iso"].SHA256 || qualified.Session == profile.Session {
				runErr = fmt.Errorf("saved resume qualification failed: %w", err)
				break requests
			}
			if !rebuilt.continued {
				epoch = qualified.Epoch + 1
			}
			step.Epoch = epoch
			resumeVerified = true
			scheduledIntervals = slices.Clone(resumeFacts.ScheduledIntervals)
			gameplayStarted = true
			step.ResumeEvidenceSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		}
		if request.Session != profile.Session {
			step.Reason = "lifecycle request session differs"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if request.Phase != "requested" {
			step.Reason = "lifecycle request phase is not requested"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		parts := probeLifecycleNonce.FindStringSubmatch(request.Nonce)
		if len(parts) != 3 || parts[2] != request.Operation {
			step.Reason = "invalid lifecycle operation/nonce"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		ordinal, parseErr := strconv.ParseUint(parts[1], 10, 64)
		if parseErr != nil {
			step.Reason = "invalid lifecycle nonce sequence"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		completePath := filepath.Join(receiptDir, request.Nonce+".complete.json")
		if old, err := readInput(completePath, 1<<20); err == nil {
			var saved ProbeLifecycleStep
			if json.Unmarshal(old, &saved) != nil || saved.Status != "COMPLETED" || saved.ProfileSHA256 != factsSHA || !reflect.DeepEqual(saved.Request, request) {
				step.Reason = "conflicting completed lifecycle nonce"
				report.Status = "INCOMPLETE"
			} else {
				step = saved
				step.Replayed = true
				if sampledReplay && saved.Frames != nil {
					frameRun.Summary = *saved.Frames
				}
			}
			report.Steps = append(report.Steps, step)
			continue
		} else if !os.IsNotExist(err) {
			step.Reason = "lifecycle completion receipt unreadable"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		existing, err := os.ReadDir(receiptDir)
		if err != nil {
			runErr = err
			break requests
		}
		if len(existing) > probeLifecycleReceiptCap {
			runErr = fmt.Errorf("lifecycle receipt budget exceeded")
			break requests
		}
		pending := false
		for _, entry := range existing {
			if strings.HasPrefix(entry.Name(), request.Nonce+"-") && strings.HasSuffix(entry.Name(), ".pending.json") {
				pending = true
			}
		}
		if pending {
			// An earlier invocation began this step and never completed it;
			// rebuildProbeLifecycleRoot has already counted the failure.
			step.Status, step.Reason = "UNKNOWN", "durable pending effect prevents replay"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if ordinal <= lastNonce {
			step.Reason = "replayed or reordered lifecycle nonce"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		actionName := request.Operation
		if request.Operation == "scenario" && profile.Scenario != nil && profile.Scenario.Route == "direct-human-save" {
			actionName = "scenario-direct-human"
		} else if request.Operation == "refuse-capture" {
			actionName = "observe-frame" // The same frame effects, inside a capture restriction.
		}
		action, ok := table.Actions[actionName]
		if ok && priorForcedEnd != "" && slices.Contains(action.Effects, "launch") {
			step.Reason = priorForcedEnd
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if !ok || !slices.Contains(action.From, phase) {
			step.Reason = "lifecycle operation not valid in current state"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		// dupe:allow the built-in action name, as in every scenario request
		if request.Operation == "scenario" && profile.Scenario != nil && len(report.Steps) > 0 {
			prior := report.Steps[len(report.Steps)-1]
			provedEntry := false
			switch prior.Request.Operation {
			case "newgame":
				provedEntry = slices.Contains(prior.Effects, "boot-handoff")
			case "restore":
				// dupe:allow the built-in effect name, as in the action table
				provedEntry = profile.Scenario.Recipe != "" && prior.ControlReadback && slices.Contains(prior.Effects, "restore-control") && slices.Contains(prior.Effects, "report-checkpoint")
			}
			if prior.Status == "COMPLETED" && provedEntry && prior.Owned != nil && processes.Native != nil && prior.Epoch == epoch && prior.Owned.PID == processes.Native.PID && prior.Owned.Starttime == processes.Native.Starttime {
				// A proved newgame boot-handoff already handed the board to COM, so strip the
				// handoff-human prefix even when profile.Scenario.Recipe is empty; restore
				// stays gated on Recipe != "" above.
				prefix := []string{"wait-board", "status-running", "toggle-pause", "status-paused", "handoff-human", "toggle-pause", "status-running"}
				if len(action.Effects) < len(prefix) || !slices.Equal(action.Effects[:len(prefix)], prefix) {
					step.Reason = "recipe scenario handoff action changed"
					report.Status, phase = "INCOMPLETE", "unknown"
					report.Steps = append(report.Steps, step)
					continue
				}
				action.Effects = action.Effects[len(prefix):]
			}
		}
		if request.Operation == "stop" && phase == "unknown" && !processes.Launched {
			step.Reason = "safe stop requires an established owned child"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if request.Operation == "watch" && profile.Policy == nil {
			step.Reason = "watch requires explicit bounded Go policy"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if slices.Contains([]string{"scenario", "newgame", "prepare-scenario"}, request.Operation) && profile.Scenario == nil {
			runErr = fmt.Errorf("scenario request requires its pinned source recipe")
			break requests
		}
		if slices.Contains([]string{"load-saved", "select-saved-file", "restore-saved"}, request.Operation) && (!resumeVerified || resumeFacts == nil || profile.Scenario == nil) {
			step.Reason = "saved lifecycle action lacks qualified source facts"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if request.Operation == "observe-storage" && profile.Storage == nil {
			runErr = fmt.Errorf("storage request requires its pinned source recipe")
			break requests
		}
		_, refusal := probeDiagnosticRefusals[request.Operation]
		if (refusal || request.Operation == "observe-diagnostic") && (profile.Scenario == nil || profile.Policy == nil || profile.Policy.Zone == nil) {
			runErr = fmt.Errorf("diagnostic request requires its pinned glyph map and zone policy")
			break requests
		}
		if refusal {
			// The L-03 native refusals: replay the admission of the last completed
			// oracle read with a diagnostic plan the reader must refuse before
			// any packet, the release image's for refuse-read-image, the
			// session image's after the cold relaunch for refuse-read-stale. A
			// request-level refusal, as lifecycle D: no effect, receipt,
			// artifact or event.
			prior := -1
			for index, done := range report.Steps {
				if done.Request.Operation == "observe-diagnostic" && done.Status == "COMPLETED" {
					prior = index
				}
			}
			step.Status, step.Reason = "UNKNOWN", "no diagnostic admission to replay"
			if prior >= 0 {
				admissionPath := filepath.Join(profile.Root, "go-records-"+report.Steps[prior].Request.Nonce+".json")
				admission, err := readInput(admissionPath, 1<<20)
				image := profile.Inputs["iso"].SHA256
				hook, hookErr := probeHookRecipe()
				if request.Operation == "refuse-read-image" {
					image = hook.SourceSHA256
				}
				var diagnostic ProbeMemoryBundle
				if err == nil {
					err = hookErr
				}
				if err == nil {
					diagnostic, err = planProbeDiagnosticRead(ProbeMemoryBundle{Version: 1, SourceSHA256: table.SourceSHA256, Admission: admission, BuildSHA256: profile.Program.SHA256, ImageSHA256: image}, *profile.Policy.Zone)
				}
				if err != nil {
					step.Reason += ": " + err.Error()
				} else {
					planRaw, _ := json.Marshal(diagnostic)
					runtimeRaw, _ := json.Marshal(ProbeMemoryRuntime{Provenance: "owned_go", Root: profile.Root, TimeoutMS: 1000, Evidence: &RegistryInput{Path: admissionPath, Size: int64(len(admission)), SHA256: fmt.Sprintf("%x", sha256.Sum256(admission))}})
					_, readErr := readProbeMemory(planRaw, runtimeRaw)
					switch {
					case readErr == nil:
						step.Status, step.Reason = "COMPLETED", "a stale or other-image read was admitted"
					case probeDiagnosticRefusalCause(request.Operation, probeHostOS, readErr.Error()):
						step.Status, step.Reason = "REFUSED", probeDiagnosticRefusals[request.Operation].Prefix+": "+readErr.Error()
					default:
						step.Reason = "refused for a cause outside the " + probeHostOS + " refusal table: " + readErr.Error()
					}
				}
			}
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if slices.Contains([]string{"load", "prepare-load", "resave", "warm-load", "cold-load", "restore", "finish", "select-saved-file", "restore-saved"}, request.Operation) && (profile.Scenario == nil || scenarioSaved == nil) {
			step.Reason = "checkpoint action lacks the source Save context"
			report.Status = "INCOMPLETE"
			report.Steps = append(report.Steps, step)
			continue
		}
		if request.Operation == "resume" {
			if !resumeVerified {
				runErr = fmt.Errorf("resume requires qualified bound saved artifacts")
				break requests
			}
			if _, err := os.Lstat(profileDir); !os.IsNotExist(err) {
				runErr = fmt.Errorf("resume destination is not a fresh profile")
				break requests
			}
		}
		if request.Operation == "recover" {
			if profile.Policy == nil || recoveryAttempts >= profile.Policy.MaxRecoveries {
				step.Reason = "explicit Go recovery budget exhausted"
			} else if terminalRecovery && requestIndex == lastRequestIndex {
				step.Reason = "terminal recovery requires exhausted budget"
			} else if !readFailure || ambiguousFailure || lastSafeCardSHA == "" || processes.Command != nil || processes.Native != nil {
				step.Reason = "recovery requires proved disposal after a read-only failure"
			} else if padBackend == "private-x11" && (len(report.Steps) == 0 || report.Steps[len(report.Steps)-1].Request.Operation != "stop" || report.Steps[len(report.Steps)-1].Status != "COMPLETED" || !padStarted || privateNative.Load() != nil) {
				step.Reason = "private recovery lacks its durable neutralized stop"
			} else {
				data, err := readInput(cardPath, 64<<20)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != lastSafeCardSHA {
					step.Reason = "recovery retained card differs from stable postflush bytes"
				}
			}
			if step.Reason != "" {
				report.Status = "INCOMPLETE"
				report.Steps = append(report.Steps, step)
				continue
			}
			recoveryAttempts++
			step.RecoveryAttempts, step.CardAfter = recoveryAttempts, lastSafeCardSHA
			// Cleared on admission, before the relaunch runs: see the memory-only
			// facts in rebuildProbeLifecycleRoot's comment.
			warmVerified, coldVerified, restored = false, false, false
		}
		step.Status = "UNKNOWN"
		step.ProfileSHA256 = factsSHA
		lastNonce = ordinal
		requestBytes, _ := json.Marshal(request)
		requestSHA := fmt.Sprintf("%x", sha256.Sum256(requestBytes))
		var stopPublicationErr error
		var transitionReleaseErr error
		var acquisitionDeadline time.Time
		// acquisitionMiss is a pending board acquisition retry: the skip it
		// reports, or empty when no retry is pending.
		acquisitionMiss := ""
		effectVisits := map[int]int{}
		var pendingRow ProbeLifecycleEffect
		var effectBase string
		var acknowledged []ProbeInputAcknowledgement
		// readScenarioUI performs one bounded UI walk with at most one PINE
		// timeout retry after probeUIRetryBackoff, counted in step.PINERetries.
		// Non-timeout errors, controller cutoffs and decoded screens are never
		// retried; attempt 0 stays unclamped, while attempt 1 is clamped to stepDeadline.
		readScenarioUI := func(projection string, stepDeadline time.Time) (ProbeUIState, error) {
			refuse := func(err error) (ProbeUIState, error) {
				return ProbeUIState{}, fmt.Errorf("%s: %w", probeObservationPINEUnreachable, err)
			}
			plan := scenarioUIPlan(projection)
			minRetry := max(time.Millisecond, min(time.Second, time.Duration(plan.TimeoutMS)*time.Millisecond))
			for attempt := 0; ; attempt++ {
				ui, err := readProbeUI(plan, scenarioRuntime)
				if err == nil {
					return ui, nil
				}
				if workTiming.expired(time.Now()) {
					return ProbeUIState{}, errors.New(probeControllerCutoff)
				}
				if !probePINETimedOut(err) {
					return ProbeUIState{}, err
				}
				if attempt >= 1 {
					return refuse(err)
				}
				if !stepDeadline.IsZero() && !time.Now().Add(probeUIRetryBackoff+minRetry).Before(stepDeadline) {
					return refuse(err)
				}
				if waitErr := waitProbeFrame(profile, &journal, frameRun, probeUIRetryBackoff); waitErr != nil {
					return ProbeUIState{}, waitErr
				}
				plan = scenarioUIPlan(projection)
				if !stepDeadline.IsZero() {
					remaining := time.Until(stepDeadline)
					if remaining < minRetry {
						return refuse(err)
					}
					plan.TimeoutMS = max(1, min(plan.TimeoutMS, int((remaining+time.Millisecond-1)/time.Millisecond)))
				}
				step.PINERetries++
			}
		}
		// An unstripped scenario still runs handoff-human on the non-held first wait-board and preempts on the held window.
		preempt := slices.Contains(action.Effects, "wait-human-board")
	actions:
		for index, repeats := 0, 0; index < len(action.Effects); {
			acknowledged = acknowledged[:0]
			effect := action.Effects[index]
			if workTiming.expired(time.Now()) {
				step.Reason = probeControllerCutoff
				break actions
			}
			if frameRun != nil && frameRun.Ready && !frameRun.Finalizing {
				if err := sampleProbeFrame(profile, &journal, frameRun, time.Now()); err != nil {
					step.Reason = err.Error()
					break actions
				}
			}
			repeatEffect := false
			pendingAt := time.Now().UTC()
			pendingRow = ProbeLifecycleEffect{Version: 1, Session: profile.Session, Nonce: request.Nonce, RequestSHA256: requestSHA, Action: effect, Phase: "pending", Segment: profile.Segment, Criteria: journal.Criteria, At: &pendingAt}
			if checkingAcknowledged && effect == "select-file" {
				started := time.Now()
				pendingRow.Details, _ = json.Marshal(map[string]any{"ui_acquisition": map[string]any{
					"started_at":         started.UTC().Format(time.RFC3339Nano),
					"after_input_ack_ns": started.UTC().Sub(checkingAcknowledgedAt.UTC()).Nanoseconds(),
					"scope":              "durable effect start before the next UI read",
				}})
			}
			pendingData, _ := json.Marshal(pendingRow)
			effectBase = fmt.Sprintf("%s-%02d-%s", request.Nonce, index, effect)
			visit := effectVisits[index]
			effectVisits[index] = visit + 1
			if visit > 0 {
				effectBase += fmt.Sprintf("-repeat%d", visit)
			}
			if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(receiptDir, effectBase+".pending.json"), bytes.NewReader(pendingData), int64(len(pendingData)), fmt.Sprintf("%x", sha256.Sum256(pendingData)), 0600); err != nil {
				if request.Operation != "stop" || frameRun == nil {
					step.Reason = fmt.Sprintf("pending effect publication failed: %v", err)
					break
				}
				stopPublicationErr = errors.Join(stopPublicationErr, err)
			}
			directory, err := openProbeDirectory(receiptDir, true)
			if err == nil {
				err = directory.Sync()
				_ = directory.Close()
			}
			if err != nil {
				if request.Operation != "stop" || frameRun == nil {
					step.Reason = "pending directory durability failed"
					break
				}
				stopPublicationErr = errors.Join(stopPublicationErr, err)
			}
			receiptSyncReturnedAt := time.Now()
			if workTiming.expired(receiptSyncReturnedAt) {
				step.Reason = probeControllerCutoff
				break actions
			}
			// Prompt observations share the same serialized journal publisher. The
			// admitted planned effect remains card-save, including across repeats.
			plannedEffect := effect
			if pendingPromptKind != "" {
				effect = "emit-card-witness"
			}
			switch effect {
			case "wait-board", "wait-human-board", "acquire-board", "qualify-load", "qualify-saved", "qualify-handoff", "qualify-newgame", "qualify-resave", "qualify-terminal", "observe-storage", "observe-diagnostic", "admit-frame":
				if processes.Native == nil || lastOwnedStep.Status != "COMPLETED" {
					step.Reason = "scenario requires completed current ownership"
					break actions
				}
				if effect == "qualify-load" {
					loadMethod = lastOwnedStep.Request.Operation
					loadMethod = strings.TrimSuffix(loadMethod, "-load")
					if request.Operation == "load-saved" {
						// Historical payload is an expectation only. Find the most
						// recent durable boot/reset in this actual native epoch. A
						// completed recover relaunches from boot exactly like resume.
						loadMethod = ""
						for prior := len(report.Steps) - 1; prior >= 0; prior-- {
							candidate := report.Steps[prior]
							if candidate.Status != "COMPLETED" || candidate.Owned == nil || candidate.Owned.PID != processes.Native.PID || candidate.Owned.Starttime != processes.Native.Starttime || candidate.Epoch != epoch {
								break
							}
							if candidate.Request.Operation == "load-saved" {
								break
							}
							if slices.Contains([]string{"resume", "recover", "warm", "cold"}, candidate.Request.Operation) {
								loadMethod = candidate.Request.Operation
								break
							}
						}
						// A recover relaunches on the last safe card, which a save may
						// have changed since the resume. The admission below refuses
						// every saved action whose private card is not the resume
						// card, so a boot Load never meets a card the receipt's
						// expected state does not describe.
						if loadMethod == "resume" || loadMethod == "recover" {
							loadMethod = "boot"
						}
						if loadMethod != "boot" && loadMethod != "warm" && loadMethod != "cold" || loadMethod == "cold" && !warmVerified || loadMethod != "boot" && scenarioSaved == nil || resumeFacts.Slot == nil || *resumeFacts.Slot < 0 || resumeFacts.Actor == nil || *resumeFacts.Actor > 3 || resumeFacts.OriginalControl == nil || *resumeFacts.OriginalControl < 1 || *resumeFacts.OriginalControl > 3 {
							step.Reason = "saved Load lacks a fresh durable boot/reset and bounded source owner"
							break actions
						}
						scenarioActor, originalControl = int(*resumeFacts.Actor), *resumeFacts.OriginalControl
						scenarioFileIndex, checkpointFileIndex = *resumeFacts.Slot, *resumeFacts.Slot
					} else if scenarioSaved == nil || loadMethod != "warm" && loadMethod != "cold" || loadMethod == "cold" && !warmVerified {
						step.Reason = "load lacks the completed source warm/cold transition"
						break actions
					}
					if request.Operation == "prepare-load" && (preparedState == nil || loadMethod != "warm") {
						step.Reason = "preparation Load lacks exact initialized-state contract"
						break actions
					}
					if request.Operation != "prepare-load" && request.Operation != "load-saved" && (scenarioSaved.Players[scenarioActor].TutorialFlags == nil || *scenarioSaved.Players[scenarioActor].TutorialFlags&1 == 0) {
						step.Reason = "ordinary paired reload does not admit uninitialized tutorial actors"
						break actions
					}
				}
				if effect == "qualify-handoff" && (!warmVerified || !coldVerified || scenarioSaved == nil) {
					step.Reason = "handoff lacks independently verified warm/cold pair"
					break actions
				}
				if effect == "qualify-resave" && (!preparationAcknowledged || preparedState == nil) {
					step.Reason = "final resave lacks completed preparation"
					break actions
				}
				observed, err := observeProbeProcess(ProbeMemoryRuntime{}, processes.Native.PID, processes.Native, profile.Program.SHA256)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				path := filepath.Join(profile.Root, "go-records-"+request.Nonce+".json")
				if scenarioRuntime.Evidence == nil || scenarioRuntime.Evidence.Path != path {
					card, err := readInput(cardPath, 64<<20)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					scenarioAdmission, err = buildProbeGoAdmission(profile, lastOwnedStep, processes.Native, observed, fmt.Sprintf("%x", sha256.Sum256(card)))
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					digest := fmt.Sprintf("%x", sha256.Sum256(scenarioAdmission))
					if err := writeProbeArtifact(artifactBudget, artifactClass, path, bytes.NewReader(scenarioAdmission), int64(len(scenarioAdmission)), digest, 0600); err != nil {
						step.Reason = err.Error()
						break actions
					}
					scenarioRuntime = ProbeMemoryRuntime{timing: workTiming, Provenance: "owned_go", Root: profile.Root, TimeoutMS: 1000, Evidence: &RegistryInput{Path: path, Size: int64(len(scenarioAdmission)), SHA256: digest}}
				}
				admitted, err := admitProbeRecords(scenarioAdmission, probeRecordsCurrent)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if slices.Contains([]string{"load-saved", "select-saved-file", "restore-saved"}, request.Operation) {
					if admitted.CardSHA256 != profile.Inputs["card"].SHA256 {
						step.Reason = "saved lifecycle private card differs from qualified copied bytes"
						break actions
					}
					step.CardBefore = admitted.CardSHA256
				}
				if effect == "admit-frame" {
					plan := ProbeMemoryBundle{Version: 1, SourceSHA256: table.SourceSHA256, Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256}
					for _, read := range table.WatchReads {
						if read.ID == "current" {
							plan.Requests = append(plan.Requests, read)
						}
					}
					plan.Decoders = []ProbeMemoryDecoder{{ID: "current", Kind: "scalar", Requests: []string{"current"}}}
					planRaw, _ := json.Marshal(plan)
					runtimeRaw, _ := json.Marshal(scenarioRuntime)
					memory, err := readProbeMemory(planRaw, runtimeRaw)
					if err != nil || len(memory.Decoded) != 1 || memory.Decoded[0].Status != "KNOWN" || memory.Decoded[0].Value == nil || *memory.Decoded[0].Value > 3 {
						step.Reason = "ordinary frame current player is unavailable or outside 0..3"
						if err != nil {
							step.Reason += ": " + err.Error()
						}
						break actions
					}
					frameActor = int(*memory.Decoded[0].Value)
					break
				}
				// The storage rows that read the ISO (capacity and image) and the
				// diagnostic read's hook image readback share one source check:
				// the pinned ISO is reopened, its identity and full hash checked,
				// and it must not change while it is inspected.
				if effect == "observe-storage" || effect == "observe-diagnostic" {
					var row ProbeObservationRow
					var hook Recipes
					sourceKind := "" // "" reads no ISO
					switch {
					case effect == "observe-diagnostic":
						sourceKind = "hook image"
						// The cheap refusals come before the full ISO hash:
						// the pinned ISO must be the hook recipe's output and
						// the scenario glyph map its pinned glyph map.
						var hookErr error
						hook, hookErr = probeHookRecipe()
						switch {
						case hookErr != nil:
							step.Reason = hookErr.Error()
							break actions
						case hook.OutputSHA256 != profile.Inputs["iso"].SHA256:
							step.Reason = "hook image source is not the recipe's output image"
							break actions
						case fmt.Sprintf("%x", sha256.Sum256(scenarioGlyphs)) != hook.GlyphmapSHA256:
							step.Reason = "the scenario glyph map is not the hook recipe's glyph map"
							break actions
						}
					default:
						row = observationData.Rows[profile.Storage.ID]
						switch row.Kind {
						case "code":
							sourceKind = "capacity"
						case "image":
							sourceKind = "image"
						}
					}
					var capacityArtifact *ProbeCapacityArtifact
					var imageData map[string]any
					if sourceKind != "" {
						input := profile.Inputs["iso"]
						before, err := os.Lstat(input.Path)
						file, openErr := os.Open(input.Path)
						if err != nil || openErr != nil {
							if file != nil {
								_ = file.Close()
							}
							step.Reason = sourceKind + " source unavailable"
							break actions
						}
						opened, err := file.Stat()
						hasher := sha256.New()
						count, hashErr := io.Copy(hasher, probeLifecycleSourceReader{io.LimitReader(file, input.Size+1), workTiming})
						if err != nil || !before.Mode().IsRegular() || !os.SameFile(before, opened) || count != input.Size || hashErr != nil || fmt.Sprintf("%x", hasher.Sum(nil)) != input.SHA256 {
							_ = file.Close()
							step.Reason = sourceKind + " source identity/hash differs"
							break actions
						}
						var inspectErr error
						switch sourceKind {
						case "hook image":
							// The image half of the oracle: the ISO holds every
							// recipe word. plan takes no source for guarded
							// words; its glyph map pin was checked above.
							edits, planErr := plan([]Recipes{hook}, Registry{}, scenarioGlyphs, nil)
							inspectErr = planErr
							if inspectErr == nil {
								inspectErr = readBackProbeHookImage(file, edits, len(hook.Entries))
							}
							if inspectErr != nil {
								inspectErr = fmt.Errorf("hook image words differ from the recipe: %w", inspectErr)
							}
						case "capacity":
							facts := row.Capacity
							var inspection Inspection
							inspection, inspectErr = inspect(file, nil, &Recipes{Operation: "stream_capacity_observation", SourceSize: input.Size, SourceSHA256: input.SHA256, Evidence: row.Limits, ISOELFOffset: facts.ISOELFOffset, ELFVMADelta: facts.ELFVMADelta, Stream: &facts.Stream})
							capacityArtifact = &ProbeCapacityArtifact{Source: input, Offset: inspection.BlobOffset, Bytes: int64(len(inspection.Blob)), SHA256: fmt.Sprintf("%x", sha256.Sum256(inspection.Blob)), Used: inspection.BlobUsed, Cursor: inspection.BlobCursor}
						case "image":
							facts := row.Image
							decodedImage, decodeErr := probeImageFacts(file, input.Size, *facts)
							inspectErr = decodeErr
							if decodeErr == nil {
								pixels, clut, member := decodedImage.Pixels, decodedImage.CLUT, decodedImage.Member
								imageData = map[string]any{"asset_id": profile.Storage.ID, "recipe_id": row.RecipeID, "width": facts.Width, "height": facts.Height, "format": "RGBA8", "expected_rgba": storageExpectedRGBA, "actual_rgba": pixels.Pix, "expected_clut": storageExpectedCLUT, "actual_clut": clut, "actual_width": pixels.Bounds().Dx(), "actual_height": pixels.Bounds().Dy(), "clut_sha256": facts.CLUTSHA256, "actual_clut_sha256": fmt.Sprintf("%x", sha256.Sum256(clut)), "iso_sha256": input.SHA256, "source": input, "offset": member.offset, "bytes": member.size, "native_sha256": decodedImage.NativeSHA256}
							}
						}
						after, statErr := file.Stat()
						pathAfter, pathErr := os.Lstat(input.Path)
						_ = file.Close()
						if statErr != nil || pathErr != nil || !os.SameFile(before, after) || !os.SameFile(before, pathAfter) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
							step.Reason = sourceKind + " source changed during inspection"
							break actions
						}
						if inspectErr != nil {
							step.Reason = inspectErr.Error()
							break actions
						}
					}
					if effect == "observe-diagnostic" {
						// The RAM half of the oracle: the reader under test
						// reads the guards and zone words, guarded at the
						// recipe words the image just held. The report is the
						// L-03 oracle artifact.
						base := ProbeMemoryBundle{Version: 1, SourceSHA256: table.SourceSHA256, Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256, ImageSHA256: profile.Inputs["iso"].SHA256}
						diagnostic, err := planProbeDiagnosticRead(base, *profile.Policy.Zone)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						planRaw, _ := json.Marshal(diagnostic)
						runtimeRaw, _ := json.Marshal(scenarioRuntime)
						memory, err := readProbeMemory(planRaw, runtimeRaw)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						step.Memory = &memory
						memoryRaw, _ := json.Marshal(memory)
						memoryPath := filepath.Join(profile.Root, "diagnostic-"+request.Nonce+".memory.json")
						memorySHA := fmt.Sprintf("%x", sha256.Sum256(memoryRaw))
						if err := writeProbeArtifact(artifactBudget, artifactClass, memoryPath, bytes.NewReader(memoryRaw), int64(len(memoryRaw)), memorySHA, 0600); err != nil {
							step.Reason = err.Error()
							break actions
						}
						step.Evidence = &RegistryInput{Path: memoryPath, Size: int64(len(memoryRaw)), SHA256: memorySHA}
						break
					}
					var memory ProbeMemoryReport
					var actual []byte
					memoryPath, memorySHA := "", ""
					var memoryRaw []byte
					if row.Kind != "image" {
						plan := ProbeMemoryBundle{Version: 1, SourceSHA256: table.SourceSHA256, Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256}
						var readIDs []string
						if row.Kind == "code" {
							facts := row.Capacity.Stream
							var shifts []string
							for site := range facts.WindowSRLWords {
								shifts = append(shifts, site)
							}
							slices.Sort(shifts)
							sites := append(append(slices.Clone(facts.LoaderVMAs), facts.WindowLUIVMAs...), shifts...)
							for index, site := range sites {
								vma, err := number(site)
								if err != nil {
									step.Reason = "invalid configured capacity site"
									break actions
								}
								opcode, address := uint8(2), uint32(vma)
								id := fmt.Sprintf("capacity%d", index)
								plan.Requests = append(plan.Requests, ProbeMemoryRequest{ID: id, Opcode: &opcode, Address: &address})
								plan.Decoders = append(plan.Decoders, ProbeMemoryDecoder{ID: id, Kind: "scalar", Requests: []string{id}})
							}
						} else {
							for offset := 0; offset < storageBytes; {
								opcode, address := uint8(3), storageAddress+uint32(offset)
								for 1<<opcode > storageBytes-offset {
									opcode--
								}
								id := fmt.Sprintf("field%d", len(readIDs))
								readIDs = append(readIDs, id)
								plan.Requests = append(plan.Requests, ProbeMemoryRequest{ID: id, Opcode: &opcode, Address: &address})
								offset += 1 << opcode
							}
							decoderKind := row.Kind
							if row.Kind == "narrative" || row.Kind == "positional" {
								decoderKind = "stream"
							}
							plan.Decoders = []ProbeMemoryDecoder{{ID: profile.Storage.ID, Kind: decoderKind, Requests: readIDs, Glyphmap: storageGlyphs}}
						}
						planRaw, _ := json.Marshal(plan)
						runtimeRaw, _ := json.Marshal(scenarioRuntime)
						memory, err = readProbeMemory(planRaw, runtimeRaw)
						if err != nil && (row.Kind == "fixed" || len(memory.Observations) != len(plan.Requests)) {
							step.Reason = err.Error()
							break actions
						}
						step.Memory = &memory
						memoryRaw, _ = json.Marshal(memory)
						memoryPath = filepath.Join(profile.Root, "storage-"+request.Nonce+".memory.json")
						memorySHA = fmt.Sprintf("%x", sha256.Sum256(memoryRaw))
						if err := writeProbeArtifact(artifactBudget, artifactClass, memoryPath, bytes.NewReader(memoryRaw), int64(len(memoryRaw)), memorySHA, 0600); err != nil {
							step.Reason = err.Error()
							break actions
						}
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						for index, observation := range memory.Observations {
							var word [8]byte
							binary.LittleEndian.PutUint64(word[:], observation.Value)
							actual = append(actual, word[:1<<*plan.Requests[index].Opcode]...)
						}
					}
					// This event is a storage acquisition, not a displayed-UI or checkpoint witness.
					eventData := map[string]any{"event": "storage-observed", "event_id": 1, "checkpoint": 0, "time": time.Now().Format("2006-01-02T15:04:05-0700"), "registry_id": profile.Storage.ID, "memory": RegistryInput{Path: memoryPath, Size: int64(len(memoryRaw)), SHA256: memorySHA}, "registry": profile.Storage.Registry, "recipe": profile.Storage.Recipe, "source_iso_sha256": row.SourceISOSHA256, "historical_static_iso_sha256": row.HistoricalStaticISOSHA256, "limits": row.Limits}
					if row.Kind == "image" {
						delete(eventData, "registry_id")
						delete(eventData, "registry")
						delete(eventData, "memory")
						eventData["asset_id"], eventData["recipe_id"] = profile.Storage.ID, row.RecipeID
						eventData["approved_png"], eventData["native_clut"] = profile.Storage.PNG, profile.Storage.CLUT
						eventData["archive"], eventData["member"], eventData["selector"], eventData["index_sha256"] = row.Image.Archive, row.Image.Member, row.Image.Selector, row.Image.IndexSHA256
					}
					eventRaw, _ := json.Marshal(eventData)
					checkData := map[string]any{"expected": storageExpected, "actual_hex": hex.EncodeToString(actual), "glyphmap": storageGlyphs}
					switch row.Kind {
					case "image":
						checkData = imageData
					case "code":
						checkData = map[string]any{"contract": "current-configured-capacity-v1", "actual": memory.Observations, "artifact": capacityArtifact}
					case "narrative":
						checkData = map[string]any{"expected": storageExpected, "actual": *memory.Decoded[0].Text}
					case "positional":
						tokens := memory.Decoded[0].Tokens
						if len(tokens) != row.Cells*row.CellWords+1 {
							step.Reason = "acquired grid token count differs from source layout"
							break actions
						}
						for index, token := range tokens {
							if token.Offset != index*2 || len(token.Payload) != 0 {
								step.Reason = "acquired grid token offsets/payload differ from source layout"
								break actions
							}
							if index == len(tokens)-1 {
								if token.Kind != "end" || token.Word != 0xf800 {
									step.Reason = "acquired grid lacks its stored END guard"
									break actions
								}
							} else if token.Word >= 0x800 || token.Kind != "glyph" && token.Kind != "space" {
								step.Reason = "acquired grid contains a non-cell control word"
								break actions
							}
						}
						checkData = map[string]any{"expected": storageExpectedTokens, "actual": tokens}
					}
					checkRaw, _ := json.Marshal(checkData)
					evidence := ProbeEvidenceBundle{Version: 1, SourceSchema: "probe-evidence-go-v1", SourceSHA256: "f6d9bcf48634a234da6632f42e4faea9f66d79dcaad0783b79ccce477ed4f0e8", Admission: scenarioAdmission, RunID: admitted.RunID, Session: admitted.Session, ISOSHA256: admitted.ISOSHA256, Epoch: &admitted.Epoch, Cohort: "go-storage-observation-v1", Members: []string{profile.Storage.ID}, Events: []ProbeEvidenceEvent{{Offset: 0, Data: eventRaw}}, Checks: []ProbeEvidenceCheck{{ID: profile.Storage.ID, Kind: row.Kind, SourceSHA256: row.ComparisonSourceSHA256, EventID: 1, Observation: "observed", Data: checkRaw}}}
					evidenceRaw, _ := json.Marshal(evidence)
					evidencePath := filepath.Join(profile.Root, "storage-"+request.Nonce+".evidence.json")
					evidenceSHA := fmt.Sprintf("%x", sha256.Sum256(evidenceRaw))
					if err := writeProbeArtifact(artifactBudget, artifactClass, evidencePath, bytes.NewReader(evidenceRaw), int64(len(evidenceRaw)), evidenceSHA, 0600); err != nil {
						step.Reason = err.Error()
						break actions
					}
					comparison, err := reportProbeEvidence(evidenceRaw)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					step.Checkpoint = &comparison
					step.Evidence = &RegistryInput{Path: evidencePath, Size: int64(len(evidenceRaw)), SHA256: evidenceSHA}
					break
				}
				if effect == "wait-board" {
					if acquisitionDeadline.IsZero() {
						acquisitionDeadline = time.Now().Add(time.Duration(profile.Scenario.WaitTimeoutMS) * time.Millisecond)
					}
					candidateReady := false
					// The wait that opens a held acquisition also reads the board AI
					// queue and the tutorial flags (probeUIBoardTurn), so its pause
					// lands only on a board the paused check below can take.
					wait, _ := probeAcquisitionWindow(action.Effects)
					held := index == wait
					preparation := slices.Contains(action.Effects, probeEffectPreparationStart)
					// lastCPUTurn names the last producer-ready board skipped for its
					// turn, for the refusal when no human turn ever comes.
					lastCPUTurn := ""
					projection := probeUIHeadersOnly
					if held {
						projection = probeUIBoardTurn
					}
					for time.Now().Before(acquisitionDeadline) {
						compact, err := readProbeUI(scenarioUIPlan(projection), scenarioRuntime)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						scenarioUI = compact
						step.UI = &scenarioUI
						gameplay := compact.Headers["story"] >= 1 && compact.Headers["story"] <= 49
						if profile.Scenario.Recipe != "" && gameplay && !gameplayStarted {
							intervals, err := probeCheckpointIntervals(*profile.Seed, 1, profile.Scenario.Calibration)
							if err != nil {
								step.Reason = err.Error()
								break actions
							}
							scheduledIntervals, gameplayStarted = intervals, true
							checkpointDue = time.Now().Add(time.Duration(intervals[0]) * time.Second)
						}
						step.ScheduledIntervals = slices.Clone(scheduledIntervals)
						eligible := gameplay && !time.Now().Before(checkpointDue) && probeBoardHeadersReady(compact.Headers, 4)
						if held && preempt {
							// Pre-emptive takeover may pause any board-mode turn as long as
							// another clockwise player is already initialized; do not wait
							// on the current COM player's menu or AI queue.
							eligible = gameplay && !time.Now().Before(checkpointDue) && compact.Headers["mode"] == 0x1b0 && compact.Headers["current"] < 4 && preemptTarget(compact.Saved, compact.Headers["current"]) >= 0
						} else if held {
							// The AI menu producer is installed (cursor 0 is checked
							// above) and, for a preparation, the turn is the human's
							// (tutorial bit clear): CPU turns and the movement phase
							// cost no pause, and Move stays the paused check's.
							current := int(compact.Headers["current"])
							humanTurn := !preparation || compact.Saved.uninitializedActor(current)
							if eligible && compact.BoardAIReady && !humanTurn {
								flags := []uint32{}
								for _, player := range compact.Saved.Players {
									flags = append(flags, *player.TutorialFlags)
								}
								lastCPUTurn = fmt.Sprintf("current %d, tutorial flags %v", current, flags)
							}
							eligible = eligible && compact.BoardAIReady && humanTurn
						}
						if eligible && time.Now().Before(acquisitionDeadline) {
							if frameRun != nil {
								// Do not insert ordinary F8 between candidacy and its owned pause.
								frameRun.OrdinaryCaptureInhibited = true
							}
							candidateReady = true
							break
						}
						if err := waitProbeFrame(profile, &journal, frameRun, min(probeBoardPollInterval, max(time.Duration(0), time.Until(acquisitionDeadline)))); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
					if !candidateReady {
						step.Reason = "board acquisition wait deadline expired"
						if len(step.Skips) > 0 {
							step.Reason += " (prior skips: " + strings.Join(step.Skips, "; ") + ")"
						} else if lastCPUTurn != "" {
							step.Reason = probeAcquisitionNoHumanTurn + ": last ready board " + lastCPUTurn
						}
						break actions
					}
					break
				}
				if effect == "wait-human-board" {
					if scenarioActor < 0 || scenarioActor >= 4 || len(scenarioUI.Saved.Players) != 4 {
						step.Reason = "human board wait lacks a qualified preempted actor"
						break actions
					}
					// Runs after post-takeover resume with ordinary capture enabled,
					// under a fresh bounded deadline independent of acquisitionDeadline.
					humanBoardDeadline := workTiming.bound(time.Now().Add(time.Duration(profile.Scenario.WaitTimeoutMS) * time.Millisecond))
					badMenuStreak := 0
					observed := false
					var lastMode, lastCurrent, lastHandle, lastOptions uint64
					humanReady := false
					for time.Now().Before(humanBoardDeadline) {
						compact, err := readScenarioUI(probeUIHeadersOnly, humanBoardDeadline)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						observed = true
						lastMode = compact.Headers["mode"]
						lastCurrent = compact.Headers["current"]
						// dupe:allow built-in UI header keys from ui-source.json
						lastHandle = compact.Headers["board_handle"]
						// dupe:allow built-in UI header keys from ui-source.json
						lastOptions = compact.Headers["board_options"]
						if lastMode == 0x1b0 && lastCurrent == uint64(scenarioActor) && lastHandle == 1 && lastOptions != 5 {
							badMenuStreak++
							if badMenuStreak >= 2 {
								step.Reason = "preempted human turn opened non-5-option board menu"
								break actions
							}
						} else {
							badMenuStreak = 0
						}
						if probeBoardHeadersReady(compact.Headers, uint64(scenarioActor)) && time.Now().Before(humanBoardDeadline) {
							ui, err := readScenarioUI("", humanBoardDeadline)
							if err != nil {
								step.Reason = err.Error()
								break actions
							}
							lastMode = ui.Headers["mode"]
							lastCurrent = ui.Headers["current"]
							// dupe:allow built-in UI header keys from ui-source.json
							lastHandle = ui.Headers["board_handle"]
							// dupe:allow built-in UI header keys from ui-source.json
							lastOptions = ui.Headers["board_options"]
							if len(ui.Saved.Players) != 4 {
								step.Reason = "preempted player controls unavailable while waiting for human board"
								break actions
							}
							for player, record := range ui.Saved.Players {
								expected := scenarioUI.Saved.Players[player].Control
								if record.Control == nil || expected == nil {
									step.Reason = "preempted player controls unavailable while waiting for human board"
									break actions
								}
								if player == scenarioActor {
									if *record.Control != 0 {
										step.Reason = "preempted target player control is no longer human"
										break actions
									}
								} else if *record.Control != *expected || *record.Control < 1 || *record.Control > 3 {
									step.Reason = "preempted non-target player control changed while waiting for human board"
									break actions
								}
							}
							move, unsupportedMove := probeBoardMoveReady(ui.Widgets, scenarioData.MoveSource)
							if probeBoardHeadersReady(ui.Headers, uint64(scenarioActor)) && move && !unsupportedMove {
								scenarioUI = ui
								step.UI = &scenarioUI
								scenarioDeadline = workTiming.bound(time.Now().Add(time.Duration(profile.Scenario.TimeoutMS) * time.Millisecond))
								humanReady = true
								break
							}
							if lastMode == 0x1b0 && lastCurrent == uint64(scenarioActor) && lastHandle == 1 && lastOptions != 5 {
								badMenuStreak++
								if badMenuStreak >= 2 {
									step.Reason = "preempted human turn opened non-5-option board menu"
									break actions
								}
							}
						}
						if err := waitProbeFrame(profile, &journal, frameRun, min(probeBoardPollInterval, max(time.Duration(0), time.Until(humanBoardDeadline)))); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
					if !humanReady {
						if !observed {
							step.Reason = fmt.Sprintf("human board wait deadline expired for player %d before any poll", scenarioActor)
						} else {
							step.Reason = fmt.Sprintf("human board wait deadline expired for player %d (last mode=0x%x current=%d board_handle=%d board_options=%d)", scenarioActor, lastMode, lastCurrent, lastHandle, lastOptions)
						}
						break actions
					}
					break
				}
				if effect != "acquire-board" {
					scenarioDeadline = time.Now().Add(time.Duration(profile.Scenario.TimeoutMS) * time.Millisecond)
				}
				if effect == "qualify-terminal" {
					scenarioDeadline = time.Now().Add(time.Duration(profile.Scenario.WaitTimeoutMS) * time.Millisecond)
				}
				if effect == "qualify-newgame" {
					timeout := profile.Scenario.FrontEndTimeoutMS
					if timeout == 0 {
						timeout = scenarioData.NewGame.MaxFrontEndMS
					}
					if timeout < 1 || timeout > scenarioData.NewGame.MaxFrontEndMS {
						step.Reason = "front-end timeout outside declared source bound"
						break actions
					}
					scenarioDeadline = time.Now().Add(time.Duration(timeout) * time.Millisecond)
					frontEndDeadline = scenarioDeadline
					lastFrontMode = 0
					yesNoBoxes = 0
					yesNoPending = false
				}
				candidateHeaders := scenarioUI.Headers
				heldCardSHA := ""
				uiDeadline := scenarioDeadline
				if effect == "acquire-board" {
					uiDeadline = acquisitionDeadline
					var admissionFacts ProbeRecordBundle
					_ = json.Unmarshal(scenarioAdmission, &admissionFacts)
					card, cardErr := readInput(cardPath, 64<<20)
					heldCardSHA = fmt.Sprintf("%x", sha256.Sum256(card))
					if cardErr != nil || admissionFacts.GoOwner == nil || heldCardSHA != admissionFacts.GoOwner.CardSHA256 {
						step.Reason = "private card changed after board candidate admission"
						break actions
					}
					step.CardBefore = heldCardSHA
				}
				scenarioUI, err = readScenarioUI("", uiDeadline)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if heldCardSHA != "" {
					card, cardErr := readInput(cardPath, 64<<20)
					if cardErr != nil || fmt.Sprintf("%x", sha256.Sum256(card)) != heldCardSHA {
						step.Reason = "private card changed during held board acquisition"
						break actions
					}
				}
				if effect != "acquire-board" {
					if effect == "qualify-saved" && (scenarioSaved == nil || scenarioActor < 0 || scenarioActor > 3 || scenarioUI.Headers["current"] != uint64(scenarioActor) || !reflect.DeepEqual(scenarioUI.Saved, *scenarioSaved) || *scenarioUI.Saved.Players[scenarioActor].Control != 0) {
						step.Reason = "saved file navigation lacks its fresh restored human payload"
						break actions
					}
					fileSelected = false
					fileDialogSeen, fileSelectionRetries = false, 0
					if effect == "qualify-resave" {
						saveCompleted, saveCompletionAcknowledged = false, false
					}
					previewSamples = 0
					step.UI = &scenarioUI
					break
				}
				if preempt {
					if scenarioUI.Headers["mode"] != 0x1b0 || scenarioUI.Headers["current"] >= 4 {
						acquisitionMiss = "paused board left mode 0x1b0 or lacked initialized preempt target"
						step.UI = &scenarioUI
						break
					}
					for _, player := range scenarioUI.Saved.Players {
						if player.Control == nil || *player.Control < 1 || *player.Control > 3 {
							step.Reason = "source board has unowned human or invalid control"
							break actions
						}
					}
					target := preemptTarget(scenarioUI.Saved, scenarioUI.Headers["current"])
					if target < 0 {
						acquisitionMiss = "paused board left mode 0x1b0 or lacked initialized preempt target"
						step.UI = &scenarioUI
						break
					}
					scenarioActor = target
				} else {
					scenarioActor = int(scenarioUI.Headers["current"])
					if scenarioActor < 0 || scenarioActor >= 4 {
						step.Reason = "source board current player is invalid"
						break actions
					}
					for _, player := range scenarioUI.Saved.Players {
						if player.Control == nil || *player.Control < 1 || *player.Control > 3 {
							step.Reason = "source board has unowned human or invalid control"
							break actions
						}
					}
					candidateMatches := true
					for _, key := range boardIdentityFields {
						candidateMatches = candidateMatches && candidateHeaders[key] == scenarioUI.Headers[key]
					}
					if !candidateMatches || !scenarioUI.BoardAIReady {
						// A changed candidate or unready board task must resume before Move matters.
						acquisitionMiss = probeAcquisitionCandidateMiss
						step.UI = &scenarioUI
						break
					}
					move, unsupportedMove := probeBoardMoveReady(scenarioUI.Widgets, scenarioData.MoveSource)
					if unsupportedMove {
						step.Reason = "source board/Move/task context is not eligible"
						break actions
					}
					if !probeBoardHeadersReady(scenarioUI.Headers, uint64(scenarioActor)) || !move {
						// No control write has occurred. Reuse the checked unpause
						// effects before returning to the same bounded candidate wait.
						acquisitionMiss = probeAcquisitionCandidateMiss
						step.UI = &scenarioUI
						break
					}
					// A preparation needs the owned human, which this gate infers from
					// the tutorial bit alone: a current player with the bit set is not
					// taken. No control write has occurred: resume and wait for a turn
					// whose bit is clear.
					if slices.Contains(action.Effects, probeEffectPreparationStart) && !scenarioUI.Saved.uninitializedActor(scenarioActor) {
						acquisitionMiss = probeAcquisitionTurnMiss
						step.UI = &scenarioUI
						break
					}
				}
				originalControl = *scenarioUI.Saved.Players[scenarioActor].Control
				if profile.Seed != nil && !gameplayStarted {
					intervals, err := probeCheckpointIntervals(*profile.Seed, 1, profile.Scenario.Calibration)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					scheduledIntervals = intervals
					gameplayStarted = true
					checkpointDue = time.Now().Add(time.Duration(intervals[0]) * time.Second)
					step.ScheduledIntervals = slices.Clone(intervals)
				}
				step.UI = &scenarioUI
			case "takeover-control", "restore-control", "boot-handoff", "handoff-human", "admit-human":
				if processes.Native == nil || effect != "handoff-human" && effect != "admit-human" && (scenarioActor < 0 || scenarioActor >= 4) || len(scenarioAdmission) == 0 {
					step.Reason = "named control transaction has no qualified owner"
					break actions
				}
				uiDeadline := scenarioDeadline
				// dupe:allow effect names matching the enclosing case arm above
				if effect == "takeover-control" || effect == "handoff-human" || effect == "admit-human" {
					uiDeadline = acquisitionDeadline
				}
				fresh, err := readScenarioUI("", uiDeadline)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if effect == "restore-control" {
					dataMain := false
					for _, widget := range fresh.Widgets {
						dataMain = dataMain || !widget.Unsupported && widget.Text == scenarioData.DataText
					}
					if !warmVerified || !coldVerified || scenarioSaved == nil || !dataMain || fresh.Headers["mode"] != 0x2e0 || fresh.Headers["data_context"] != 0 || fresh.Headers["data_focus"] != 0 || fresh.Headers["mc_dialog"] != 0 || !reflect.DeepEqual(fresh.Saved, *scenarioSaved) {
						step.Reason = "restore lacks matching pair and Data MAIN owner"
						break actions
					}
					scenarioUI = fresh
					before := fresh
					step.ControlUIBefore = &before
				}
				if effect == "boot-handoff" {
					humans := 0
					sharedSquares := true
					for _, player := range fresh.Saved.Players {
						if *player.Control == 0 {
							humans++
						}
						sharedSquares = sharedSquares && *player.Square == *fresh.Saved.Players[0].Square
					}
					if fresh.Headers["mode"] != scenarioData.NewGame.IntroMode || humans != 1 || !sharedSquares || *fresh.Saved.Players[scenarioActor].Control != 0 || fresh.Headers["story"] > 1 || fresh.Headers["week"] != 0 {
						step.Reason = "fresh intro handoff owner changed"
						break actions
					}
					scenarioUI = fresh
				}
				if effect == "handoff-human" || effect == "admit-human" {
					move := false
					controls := make([]byte, len(fresh.Saved.Players))
					for player, record := range fresh.Saved.Players {
						if record.Control == nil {
							step.Reason = "held board handoff lacks exact controllers"
							break actions
						}
						controls[player] = byte(*record.Control)
					}
					for _, widget := range fresh.Widgets {
						move = move || !widget.Unsupported && widget.Index == scenarioData.Handoff.MoveIndex && widget.Kind == scenarioData.Handoff.MoveKind && widget.Source == scenarioData.MoveSource && widget.Text == "Move" && widget.Ready == 0 && widget.Flags == 1
					}
					if fresh.Headers["mode"] != scenarioData.Handoff.Mode || fresh.Headers["story"] != scenarioData.Handoff.Story || fresh.Headers["week"] != scenarioData.Handoff.Week || fresh.Headers["day"] != scenarioData.Handoff.Day || fresh.Headers["current"] != scenarioData.Handoff.Current || fresh.Headers["area"] != scenarioData.Handoff.Area || fresh.Headers["board_options"] != 5 || fresh.Headers["board_handle"] != 1 || fresh.Headers["board_cursor"] != 0 || !move || !slices.Equal(controls, scenarioData.Handoff.Controls) {
						step.Reason = "held board handoff owner changed"
						break actions
					}
					scenarioActor = int(scenarioData.Handoff.Current)
					scenarioUI = fresh
					scenarioDeadline = time.Now().Add(time.Duration(profile.Scenario.TimeoutMS) * time.Millisecond)
				}
				if effect == "admit-human" {
					if profile.Scenario.Route != "direct-human-save" || resumeFacts == nil || resumeFacts.Actor == nil || resumeFacts.OriginalControl == nil || int(*resumeFacts.Actor) != scenarioActor || uint64(scenarioActor) != scenarioData.Handoff.Current || *resumeFacts.OriginalControl < 1 || *resumeFacts.OriginalControl > 3 {
						step.Reason = "direct human admission lacks its qualified source owner"
						break actions
					}
					originalControl = *resumeFacts.OriginalControl
					checkpointNumber++
					// The resumed Load used its historical slot. This Save starts at the scenario's destination.
					scenarioFileIndex = scenarioData.Rows[profile.Scenario.ID].FileIndex
					checkpointFileIndex = scenarioFileIndex
					warmVerified, coldVerified, restored = false, false, false
					preparedState = nil
					preparationAcknowledged = false
					fileSelected, saveCompleted, saveCompletionAcknowledged = false, false, false
					fileDialogSeen, fileSelectionRetries = false, 0
					if profile.Seed != nil && !gameplayStarted {
						intervals, err := probeCheckpointIntervals(*profile.Seed, 1, profile.Scenario.Calibration)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						scheduledIntervals, gameplayStarted = intervals, true
						checkpointDue = time.Now().Add(time.Duration(intervals[0]) * time.Second)
						step.ScheduledIntervals = slices.Clone(intervals)
					}
					step.UI = &scenarioUI
					break
				}
				ownerChanged := false
				for _, key := range boardIdentityFields {
					if fresh.Headers[key] != scenarioUI.Headers[key] {
						ownerChanged = true
					}
				}
				if effect == "takeover-control" {
					// Only the fully read candidate tuple may defer a pre-write
					// takeover. Unexplained saved/player/widget changes stay fatal.
					validControls := fresh.Headers["current"] < 4 && len(fresh.Saved.Players) == 4
					for _, player := range fresh.Saved.Players {
						validControls = validControls && player.Control != nil && *player.Control >= 1 && *player.Control <= 3
					}
					if !validControls {
						step.Reason = "source board has unowned human or invalid control"
						break actions
					}
					if preempt {
						targetInitialized := scenarioActor >= 0 && scenarioActor < len(fresh.Saved.Players) && fresh.Saved.Players[scenarioActor].TutorialFlags != nil && !fresh.Saved.uninitializedActor(scenarioActor)
						if fresh.Headers["mode"] != 0x1b0 || fresh.Headers["current"] == uint64(scenarioActor) || !targetInitialized {
							acquisitionMiss = probeAcquisitionCandidateMiss
							step.UI = &fresh
							break
						}
					} else {
						knownSaved := scenarioUI.Saved
						knownSaved.Story, knownSaved.Week, knownSaved.Day, knownSaved.Current, knownSaved.Area = fresh.Saved.Story, fresh.Saved.Week, fresh.Saved.Day, fresh.Saved.Current, fresh.Saved.Area
						knownSaved.Players = slices.Clone(scenarioUI.Saved.Players)
						knownRecords := make([][]byte, len(scenarioUI.PlayerRecords))
						knownControls := len(knownRecords) == 4 && len(fresh.PlayerRecords) == 4 && len(knownSaved.Players) == 4
						if knownControls {
							for player, previous := range scenarioUI.PlayerRecords {
								if len(previous) != int(playerLayout.Stride) || len(fresh.PlayerRecords[player]) != len(previous) || knownSaved.Players[player].Control == nil || *knownSaved.Players[player].Control < 1 || *knownSaved.Players[player].Control > 3 {
									knownControls = false
									break
								}
								knownRecords[player] = bytes.Clone(previous)
								control := fresh.PlayerRecords[player][controlOffset]
								ownerChanged = ownerChanged || control != previous[controlOffset]
								knownRecords[player][controlOffset] = control
								knownSaved.Players[player].Control = fresh.Saved.Players[player].Control
								knownSaved.Players[player].RecordSHA256 = fresh.Saved.Players[player].RecordSHA256
								knownSaved.Players[player].TutorialInitializedSHA256 = fresh.Saved.Players[player].TutorialInitializedSHA256
							}
						}
						knownWidgets := slices.Clone(scenarioUI.Widgets)
						knownMove := false
						if len(knownWidgets) == len(fresh.Widgets) {
							for index, widget := range knownWidgets {
								if widget.Source != scenarioData.MoveSource || widget.Text != "Move" || widget.Unsupported || fresh.Widgets[index].Index != widget.Index || fresh.Widgets[index].Unsupported {
									continue
								}
								next := fresh.Widgets[index]
								knownMove = true
								ownerChanged = ownerChanged || next.Source != widget.Source || next.Text != widget.Text || next.Ready != widget.Ready || next.Flags != widget.Flags
								knownWidgets[index].Source, knownWidgets[index].Text, knownWidgets[index].Ready, knownWidgets[index].Flags = next.Source, next.Text, next.Ready, next.Flags
							}
						}
						if ownerChanged && knownMove && knownControls && reflect.DeepEqual(knownSaved, fresh.Saved) && reflect.DeepEqual(knownRecords, fresh.PlayerRecords) && reflect.DeepEqual(knownWidgets, fresh.Widgets) {
							acquisitionMiss = probeAcquisitionCandidateMiss
							step.UI = &fresh
							break
						}
					}
				}
				if ownerChanged {
					step.Reason = "source board owner changed before takeover"
					break actions
				}
				if !reflect.DeepEqual(fresh.Saved, scenarioUI.Saved) || !reflect.DeepEqual(fresh.Widgets, scenarioUI.Widgets) {
					step.Reason = "source widget/player owner changed before takeover"
					break actions
				}
				if _, err := observeProbeProcess(ProbeMemoryRuntime{}, processes.Native.PID, processes.Native, profile.Program.SHA256); err != nil {
					step.Reason = err.Error()
					break actions
				}
				connection, err := connectProbePINE(ProbeMemoryRuntime{Root: profile.Root, Provenance: "owned_go"}, *processes.Native, profile.Program.SHA256, time.Second)
				if err != nil {
					step.Reason = err.Error()
					if errors.Is(err, errProbePINEPeer) {
						step.Reason = "named control transaction peer differs"
					}
					break actions
				}
				_ = connection.SetDeadline(time.Now().Add(time.Second))
				status, err := exchangeProbeFrame(connection, []byte{5, 0, 0, 0, 15}, 9)
				wantedStatus := uint32(1)
				writeControl := byte(0)
				if effect == "restore-control" {
					wantedStatus = 0
					writeControl = byte(originalControl)
				}
				if effect == "boot-handoff" {
					wantedStatus = 0
					writeControl = 1
				}
				if effect == "handoff-human" {
					writeControl = 1
				}
				if err != nil || binary.LittleEndian.Uint32(status[5:]) != wantedStatus {
					_ = connection.Close()
					step.Reason = "takeover requires actual paused status"
					break actions
				}
				if effect == "takeover-control" {
					// A deferred pre-write candidate consumes neither a checkpoint
					// ordinal nor the acquired transaction's fresh Save clock.
					checkpointNumber++
					checkpointFileIndex = scenarioFileIndex
					scenarioDeadline = time.Now().Add(time.Duration(profile.Scenario.TimeoutMS) * time.Millisecond)
					warmVerified, coldVerified, restored = false, false, false
					preparedState, scenarioSaved = nil, nil
					preparationAcknowledged = false
					fileSelected, saveCompleted, saveCompletionAcknowledged = false, false, false
					fileDialogSeen, fileSelectionRetries = false, 0
				}
				address := scenarioData.ControlBase + uint32(scenarioActor)*scenarioData.Stride
				ordinaryAttempts := uint64(0)
				if effect == "restore-control" {
					zero := 0
					step.OrdinaryCaptureAttempts = &zero
					if frameRun != nil {
						frameRun.OrdinaryCaptureInhibited = true
						ordinaryAttempts = frameRun.Summary.Attempts
					}
				}
				if workTiming.expired(time.Now()) {
					_ = connection.Close()
					step.Reason = probeControllerCutoff
					break actions
				}
				if effect == "restore-control" {
					step.ControlWrites++
				}
				err = writeProbeControl(connection, address, writeControl)
				_ = connection.Close()
				if err != nil {
					step.Reason = "named takeover acknowledgement unknown: " + err.Error()
					if errors.Is(err, errProbeControlReadback) {
						step.Reason = "named takeover readback differs"
					}
					break actions
				}
				if effect == "restore-control" {
					step.ControlReadback = true
				}
				if effect == "boot-handoff" {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{}, processes.Native.PID, processes.Native, profile.Program.SHA256); err != nil {
						step.Reason = err.Error()
						break actions
					}
					break
				}
				if effect == "restore-control" {
					remaining := time.Until(scenarioDeadline)
					if remaining <= 0 {
						step.Reason = "source scenario deadline expired"
						break actions
					}
					if err := waitProbeFrame(profile, &journal, frameRun, min(time.Duration(scenarioData.Rows[profile.Scenario.ID].IdlePollMS)*time.Millisecond, remaining)); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				attempts := 1
				if effect == "restore-control" && profile.Scenario.MaxUIReads > 1 {
					attempts = 2
				}
				remainingReads := profile.Scenario.MaxUIReads
				for attempt := 0; attempt < attempts; attempt++ {
					remaining := time.Until(scenarioDeadline)
					if remaining <= 0 {
						step.Reason = "source scenario deadline expired"
						break actions
					}
					timeoutMS := min(probeScenarioUITimeoutMS, int((remaining+time.Millisecond-1)/time.Millisecond))
					plan := scenarioUIPlan("")
					plan.TimeoutMS = timeoutMS
					if effect == "restore-control" {
						plan.RemainingReads = &remainingReads
					}
					beforeReads := remainingReads
					// Keeps its own 2-attempt loop for glyph-node readback and the step.UIAttempts contract.
					fresh, err = readProbeUI(plan, scenarioRuntime)
					if effect == "restore-control" {
						attemptEvidence := ProbeUIAttempt{Reads: beforeReads - remainingReads, RemainingReads: remainingReads, TimeoutMS: timeoutMS, ScenarioRemainingMS: int((remaining + time.Millisecond - 1) / time.Millisecond)}
						if err != nil {
							attemptEvidence.Reason = err.Error()
						}
						step.UIAttempts = append(step.UIAttempts, attemptEvidence)
						if frameRun != nil {
							captures := int(frameRun.Summary.Attempts - ordinaryAttempts)
							step.OrdinaryCaptureAttempts = &captures
						}
					}
					if err == nil {
						break
					}
					if effect != "restore-control" || err.Error() != "glyph node source layout differs" || attempt+1 == attempts {
						step.Reason = err.Error()
						break actions
					}
					remaining = time.Until(scenarioDeadline)
					if remaining <= 0 {
						step.Reason = "source scenario deadline expired"
						break actions
					}
					if err := waitProbeFrame(profile, &journal, frameRun, min(time.Duration(scenarioData.Rows[profile.Scenario.ID].IdlePollMS)*time.Millisecond, remaining)); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				if effect == "restore-control" {
					after := fresh
					step.ControlUIAfter = &after
				}
				for player := range fresh.PlayerRecords {
					expected := bytes.Clone(scenarioUI.PlayerRecords[player])
					if player == scenarioActor {
						expected[controlOffset] = writeControl
					}
					if !bytes.Equal(expected, fresh.PlayerRecords[player]) {
						step.Reason = "source owner changed during takeover"
						break actions
					}
				}
				sameContext := reflect.DeepEqual(fresh.Headers, scenarioUI.Headers) && reflect.DeepEqual(fresh.Widgets, scenarioUI.Widgets)
				if effect == "restore-control" && !sameContext {
					sameContext = scenarioData.Restore.Context.Matches(scenarioUI, fresh)
				}
				if !sameContext {
					step.Reason = "source context changed during takeover"
					break actions
				}
				step.UI = &fresh
				if effect == "takeover-control" {
					scenarioUI = fresh
				}
				if effect == "restore-control" {
					if frameRun != nil {
						frameRun.OrdinaryCaptureInhibited = false
					}
					restored = true
				}
			case "verify-human", "select-data", "select-save", "select-file", "card-save", "select-continue", "select-newgame", "front-end", "card-preview", "card-load", "card-prepare-load", "card-load-prepared", "ack-preparation-image", "wait-advance", "wait-terminal":
				if repeats == 0 && effect == "front-end" {
					scenarioDeadline = frontEndDeadline
				}
				if repeats == 0 && (effect == "select-continue" || effect == "wait-advance") {
					timeout := scenarioData.Reload.TitleTimeoutMS
					if effect == "wait-advance" {
						timeout = scenarioData.Reload.AdvanceTimeoutMS
					}
					limit := time.Now().Add(time.Duration(timeout) * time.Millisecond)
					if limit.Before(scenarioDeadline) {
						scenarioDeadline = limit
					}
				}
				if !time.Now().Before(scenarioDeadline) {
					step.Reason = "source scenario deadline expired"
					break actions
				}
				var uiReadScheduledAt time.Time
				if checkingAcknowledged && effect == "select-file" {
					uiReadScheduledAt = time.Now()
					acquiringRow := ProbeLifecycleEffect{Version: 1, Session: profile.Session, Nonce: request.Nonce, RequestSHA256: requestSHA, Action: effect, Phase: "acquiring", Segment: profile.Segment, Criteria: journal.Criteria}
					acquiringRow.Details, _ = json.Marshal(map[string]any{
						"receipt_sync_returned_at": receiptSyncReturnedAt.UTC().Format(time.RFC3339Nano),
						"ui_read_scheduled_at":     uiReadScheduledAt.UTC().Format(time.RFC3339Nano),
						"scope":                    "durable marker publication immediately precedes the next UI read call",
					})
					acquiringData, _ := json.Marshal(acquiringRow)
					if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(receiptDir, effectBase+".acquiring.json"), bytes.NewReader(acquiringData), int64(len(acquiringData)), fmt.Sprintf("%x", sha256.Sum256(acquiringData)), 0600); err != nil {
						step.Reason = "UI acquisition marker publication failed"
						break actions
					}
				}
				uiReadStartedAt := time.Now()
				ui, err := readScenarioUI("", scenarioDeadline)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if !uiReadScheduledAt.IsZero() {
					returned := time.Now()
					pendingRow.Details, _ = json.Marshal(map[string]any{"ui_acquisition": map[string]any{
						"scheduled_at":     uiReadScheduledAt.UTC().Format(time.RFC3339Nano),
						"read_started_at":  uiReadStartedAt.UTC().Format(time.RFC3339Nano),
						"returned_at":      returned.UTC().Format(time.RFC3339Nano),
						"read_duration_ns": returned.UTC().Sub(uiReadStartedAt.UTC()).Nanoseconds(),
					}})
				}
				step.UI = &ui
				selection, rows := uint64(4), uint64(0)
				directCardSave := request.Operation == "scenario" && effect == "card-save" && profile.Scenario.Route == "direct-human-save"
				saveCheckingOwner := request.Operation == "select-saved-file" && effect == "select-file" || directCardSave && !fileSelected
				saveCheckingScreen := saveCheckingOwner &&
					reflect.DeepEqual(ui.Widgets, []ProbeUIWidget{
						{Index: 0, Flags: 17, Kind: 6, Source: 0x4070ac0, Text: scenarioData.DataText, Selection: &selection, Rows: &rows},
						{Index: 1, Flags: 1}, {Index: 2, Flags: 1}, {Index: 3, Flags: 1}, {Index: 4, Flags: 1}, {Index: 5, Flags: 1},
						{Index: 6, Flags: 1, Source: scenarioData.Reload.BootMessageSource, Text: "NODATANODATA"},
						{Index: 7, Flags: 17, Kind: 4, Ready: 1, Text: scenarioData.StartupMessages["0x4889d0"], Unsupported: true},
						{Index: 8, Flags: 17, Kind: 4, Source: 0x40424a0, Text: "MemoryCardSlot1"},
					}) && reflect.DeepEqual(ui.Unsupported, []string{"widget7 glyph pointer unsupported"}) && ui.YesNo != nil && ui.YesNo.Source == "header" && ui.YesNo.Selection != nil && *ui.YesNo.Selection == 0 && ui.YesNo.Widget == nil
				for name, expected := range map[string]uint64{"mode": 0x2e0, "save_kind": 1, "mc_dialog": 1, "mc_phase": 0, "message_widget": 7, "file_widget": 0xffffffff, "yesno": 0, "data_context": 0, "data_focus": 1} {
					saveCheckingScreen = saveCheckingScreen && ui.Headers[name] == expected
				}
				row := scenarioData.Rows[profile.Scenario.ID]
				var directSaveComplete *ProbeUIWidget
				if directCardSave && saveTargetConfirmed && reflect.DeepEqual(ui.Saved, scenarioUI.Saved) && len(ui.Widgets) == 10 && ui.YesNo != nil && ui.YesNo.Source == "header" && ui.YesNo.Selection != nil && *ui.YesNo.Selection == 0 && ui.YesNo.Widget == nil {
					complete, seen, summaryWarnings := true, [10]bool{}, 0
					for index := range ui.Widgets {
						widget := &ui.Widgets[index]
						if widget.Index < 0 || widget.Index >= len(seen) || seen[widget.Index] {
							complete = false
							continue
						}
						seen[widget.Index] = true
						switch widget.Index {
						case 0:
							complete = complete && !widget.Unsupported && widget.Flags == 17 && widget.Kind == 6 && widget.Source == 0x4070ac0 && widget.Ready == 0 && widget.Page == 0 && widget.Text == scenarioData.DataText && widget.Selection != nil && *widget.Selection == 4 && widget.Rows != nil && *widget.Rows == 0
						case 1, 2, 3, 4, 5:
							complete = complete && !widget.Unsupported && widget.Flags == 1 && widget.Kind == 0 && widget.Source == 0 && widget.Ready == 0 && widget.Page == 0 && widget.Text == "" && widget.Selection == nil && widget.Rows == nil
						case 6:
							summaryWarnings = len(widget.UnsupportedGlyphLabelHex)
							complete = complete && widget.Unsupported && summaryWarnings > 0 && widget.Flags == 1 && widget.Kind == 0 && widget.Source == scenarioData.Reload.BootMessageSource && widget.Ready == 0 && widget.Page == 0 && widget.Text != "" && widget.Selection == nil && widget.Rows == nil
						case 7:
							complete = complete && !widget.Unsupported && widget.Flags == 1 && widget.Kind == 0 && widget.Source == row.SaveFileSource && widget.Ready == 0 && widget.Page == 0 && strings.HasPrefix(widget.Text, "File") && widget.Selection != nil && *widget.Selection == 0 && widget.Rows != nil && *widget.Rows == 0
						case 8:
							canonical := false
							for _, prefix := range scenarioData.Prompts {
								canonical = canonical || prefix == "Savecomplete." && strings.HasPrefix(widget.Text, prefix)
							}
							complete = complete && canonical && widget.Unsupported && widget.Flags == 17 && widget.Kind == 4 && widget.Source == 0 && widget.Ready == 1 && widget.Page == 0 && widget.Selection == nil && widget.Rows == nil
							directSaveComplete = widget
						case 9:
							complete = complete && !widget.Unsupported && widget.Flags == 17 && widget.Kind == 4 && widget.Source == 0x40424a0 && widget.Ready == 0 && widget.Page == 0 && widget.Text == "MemoryCardSlot1" && widget.Selection == nil && widget.Rows == nil
						}
					}
					for index := range seen {
						complete = complete && seen[index]
					}
					complete = complete && len(ui.Unsupported) == summaryWarnings+2
					for index, warning := range ui.Unsupported {
						if index < summaryWarnings {
							complete = complete && warning == "native glyph label is not charN"
						} else {
							complete = complete && warning == "widget8 glyph pointer unsupported"
						}
					}
					for name, expected := range map[string]uint64{"mode": 0x2e0, "save_kind": 1, "mc_dialog": 1, "mc_phase": 0, "message_widget": 8, "file_widget": 7, "yesno": 0, "data_context": 0, "data_focus": 1} {
						complete = complete && ui.Headers[name] == expected
					}
					if !complete {
						directSaveComplete = nil
					}
				}
				if request.Operation == "select-saved-file" && (scenarioSaved == nil || !reflect.DeepEqual(ui.Saved, *scenarioSaved)) {
					step.Reason = "saved file navigation payload changed before input"
					break actions
				}
				if request.Operation == "select-saved-file" && ui.Headers["mc_dialog"] != 0 && !saveCheckingScreen {
					step.Reason = "saved file navigation refuses card dialogs"
					break actions
				}
				loading := effect == "wait-terminal" || effect == "select-continue" || effect == "select-newgame" || effect == "front-end" || effect == "card-preview" || effect == "preview-dwell" || effect == "card-load" || effect == "card-prepare-load" || effect == "card-load-prepared" || effect == "ack-preparation-image"
				var quietLoadFileMenu *ProbeUIWidget
				quietLoadFileScreen := request.Operation == "load-saved" && (effect == "select-continue" || effect == "card-preview")
				quietLoadFileWidgets := quietLoadFileScreen
				if quietLoadFileScreen {
					for index := range ui.Widgets {
						widget := &ui.Widgets[index]
						switch {
						case widget.Source == scenarioData.Reload.FileMenuSource:
							if quietLoadFileMenu != nil || widget.Index <= 0 || widget.Unsupported || widget.Flags != 1 || widget.Kind != 0 || widget.Ready != 0 || widget.Selection == nil || *widget.Selection > 2 || !strings.HasPrefix(widget.Text, "File") {
								quietLoadFileScreen = false
							}
							quietLoadFileMenu = widget
						case !widget.Unsupported && widget.Index == 0 && widget.Flags == 21 && widget.Kind == 14 && widget.Source == 0 && widget.Ready == 0 && widget.Text == "" && widget.Selection == nil:
						case widget.Source == scenarioData.Reload.BootMessageSource && widget.Flags == 1 && widget.Kind == 0 && widget.Ready == 0 && widget.Selection == nil && strings.HasPrefix(widget.Text, scenarioData.Reload.PreviewPrefix):
							// Decorative saved summary is not input authority.
						default:
							quietLoadFileScreen = false
						}
					}
					quietLoadFileWidgets = quietLoadFileScreen
					quietLoadFileScreen = quietLoadFileScreen && quietLoadFileMenu != nil && ui.Headers["mode"] == scenarioData.Reload.BootMode && ui.Headers["save_kind"] == 0 && ui.Headers["mc_dialog"] == 0 && ui.Headers["file_widget"] == uint64(quietLoadFileMenu.Index) && ui.YesNo == nil
				}
				if !loading && effect != "wait-advance" && (ui.Headers["current"] != uint64(scenarioActor) || *ui.Saved.Players[scenarioActor].Control != 0) {
					step.Reason = "source human actor changed"
					break actions
				}
				for player, record := range ui.Saved.Players {
					if loading || effect == "wait-advance" {
						break
					}
					if player != scenarioActor && (record.Control == nil || *record.Control != *scenarioUI.Saved.Players[player].Control) {
						step.Reason = "source other controller changed"
						break actions
					}
				}
				row.FileIndex, row.DisplayFile = scenarioFileIndex, scenarioFileIndex+1
				command := ""
				retryAfterIdlePoll := false
				selectingFile := false
				confirmingLoad := false
				confirmingSave := false
				acknowledgingChecking := false
				acknowledgingSaveCompletion := false
				acknowledgingTitleContinuation := false
				acknowledgingPostTitleChecking := false
				switch effect {
				case "wait-terminal":
					if profile.Scenario.Recipe == "" || acceptedCheckpoint < 1 {
						step.Reason = "terminal requires accepted recipe checkpoint"
						break actions
					}
					postClear := ui.Headers["story"] == 49 && ui.Headers["mode"] == 0x280
					for _, player := range ui.Saved.Players {
						postClear = postClear && player.Control != nil && *player.Control == 0
					}
					if postClear {
						if postClearSince.IsZero() {
							postClearSince = time.Now()
						}
					} else {
						postClearSince = time.Time{}
					}
					if ui.Headers["story"] >= 50 || !postClearSince.IsZero() && time.Since(postClearSince) >= 60*time.Second {
						break
					}
					if err := waitProbeFrame(profile, &journal, frameRun, time.Second); err != nil {
						step.Reason = err.Error()
						break actions
					}
					repeatEffect = true
				case "front-end":
					mode := ui.Headers["mode"]
					if mode != lastFrontMode {
						if mode == scenarioData.NewGame.YesNoMode {
							yesNoBoxes++
						}
						lastFrontMode = mode
					}
					if yesNoPending {
						yesNoPending = false
						if mode != scenarioData.NewGame.YesNoMode || ui.Headers["yesno"] != yesNoTarget {
							repeatEffect = true
							break
						}
					}
					if mode == scenarioData.NewGame.IntroMode {
						humans := []int{}
						sharedSquares := true
						for index, player := range ui.Saved.Players {
							if *player.Control == 0 {
								humans = append(humans, index)
							}
							sharedSquares = sharedSquares && *player.Square == *ui.Saved.Players[0].Square
						}
						if len(humans) == 1 && sharedSquares && ui.Headers["story"] <= 1 && ui.Headers["week"] == 0 {
							scenarioActor = humans[0]
							scenarioUI = ui
							break
						}
						if err := waitProbeFrame(profile, &journal, frameRun, time.Second); err != nil {
							step.Reason = err.Error()
							break actions
						}
						repeatEffect = true
						break
					}
					if mode == scenarioData.NewGame.YesNoMode {
						yesNoTarget = 0
						if profile.Scenario.NoTutorial && yesNoBoxes == 2 {
							yesNoTarget = 1
						}
						if ui.Headers["yesno"] != yesNoTarget {
							command = "UP"
							if yesNoTarget == 1 {
								command = "DOWN"
							}
							yesNoPending = true
						} else {
							command = "CIRCLE"
						}
					} else {
						command = "CIRCLE"
					}
					repeatEffect = true
				case "ack-preparation-image":
					image := false
					for _, widget := range ui.Widgets {
						image = image || !widget.Unsupported && widget.Index == 0 && widget.Kind == 9 && widget.Ready == 1 && widget.Flags&3 == 1 && widget.ImageTexture == scenarioData.NewGame.ImageTexture
					}
					if preparationAcknowledged || preparedState == nil || !image || ui.Headers["mode"] != scenarioData.NewGame.ImageMode || ui.Headers["current"] != uint64(scenarioActor) || *ui.Saved.Players[scenarioActor].Control != 0 || !reflect.DeepEqual(ui.Saved, *preparedState) || step.Capture == nil || step.Capture.Status != "CAPTURED" {
						step.Reason = "preparation image/initialized state changed before acknowledgement"
						break actions
					}
					command = "CIRCLE"
				case "select-continue", "select-newgame":
					if repeats >= scenarioData.Reload.TitleAttempts {
						step.Reason = "source Continue selector timed out"
						break actions
					}
					var menu *ProbeUIWidget
					for index := range ui.Widgets {
						widget := &ui.Widgets[index]
						if !widget.Unsupported && strings.HasPrefix(widget.Text, scenarioData.Reload.TitlePrefix) && widget.Selection != nil {
							menu = widget
						}
					}
					bootMessage, acceptedPartialCheck := false, false
					for _, widget := range ui.Widgets {
						bootWidget := ui.Headers["mode"] == scenarioData.Reload.MovieMode && widget.Index == 0 && widget.Source == scenarioData.Reload.BootMessageSource
						bootMessage = bootMessage || bootWidget
						if widget.Unsupported && widget.Text != "" && widget.Text == scenarioData.StartupMessages["0x488780"] {
							// The frozen reader skips out-of-range glyph pointers. Keep the
							// warning; this exact boot message alone retains its ready action.
							pointerWarning := len(ui.Unsupported) == 1 && ui.Unsupported[0] == "widget0 glyph pointer unsupported"
							bootIdentity := bootWidget && widget.Flags == 1 && widget.Kind == 0 && widget.Page == 0
							idleCard := ui.Headers["save_kind"] == 0 && ui.Headers["mc_dialog"] == 0 && ui.Headers["mc_phase"] == 0 &&
								ui.Headers["message_widget"] == 0 && ui.Headers["file_widget"] == 0
							if !pointerWarning || !bootIdentity || !idleCard || len(ui.Widgets) != 1 {
								step.Reason = "unrecognized startup card prompt"
								break actions
							}
							acceptedPartialCheck = true
						}
					}
					// Archive event220 is a non-choice Checking screen; the frozen title
					// handler acknowledges Ready1. Keep its lone skipped-pointer warning.
					checkingScreen := false
					if request.Operation == "load-saved" && effect == "select-continue" && (len(ui.Unsupported) == 0 || len(ui.Unsupported) == 1 && ui.Unsupported[0] == "widget2 glyph pointer unsupported") {
						checking := reflect.DeepEqual(ui.Widgets, []ProbeUIWidget{
							{Index: 0, Flags: 21, Kind: 14},
							{Index: 1, Flags: 1, Source: scenarioData.Reload.BootMessageSource, Text: "NODATANODATA"},
							{Index: 2, Flags: 17, Kind: 4, Ready: 1, Text: scenarioData.StartupMessages["0x4889d0"], Unsupported: len(ui.Unsupported) != 0},
							{Index: 3, Flags: 17, Kind: 4, Source: 0x40424a0, Text: "MemoryCardSlot1"},
						}) && ui.YesNo != nil && ui.YesNo.Source == "header" && ui.YesNo.Selection != nil && *ui.YesNo.Selection == 0 && ui.YesNo.Widget == nil
						for name, expected := range map[string]uint64{"mode": scenarioData.Reload.BootMode, "save_kind": 0, "mc_dialog": 1, "mc_phase": 0, "message_widget": 2, "file_widget": 0xffffffff, "yesno": 0, "current": 0, "story": 0, "week": 0, "day": 0, "area": 0, "board_options": 0, "board_handle": 0, "board_cursor": 0, "data_context": 0, "data_focus": 0} {
							checking = checking && ui.Headers[name] == expected
						}
						checkingScreen = checking
						acceptedPartialCheck = checking
					}
					startup := bootMessage || (ui.Headers["mode"] == scenarioData.Reload.BootMode || ui.Headers["mode"] == scenarioData.Reload.MovieMode) && ui.Headers["save_kind"] == 0 && ui.Headers["mc_dialog"] == 1
					target := scenarioData.Reload.ContinueTarget
					if effect == "select-newgame" {
						target = scenarioData.NewGame.TitleTarget
					}
					// The idle movie-mode boot Checking message is drawn glyph by glyph; a
					// read caught mid-draw, before or after its ACK, is waited out at idle poll.
					movieIdle := reflect.DeepEqual(ui.Headers, map[string]uint64{
						"area": 0, "board_cursor": 0, "board_handle": 0, "board_options": 0, "current": 0,
						"data_context": 0, "data_focus": 0, "day": 0, "file_widget": 0, "mc_dialog": 0,
						"mc_phase": 0, "message_widget": 0, "mode": scenarioData.Reload.MovieMode, "save_kind": 0,
						"story": 0, "week": 0, "yesno": 0,
					}) && ui.YesNo == nil
					if movieIdle && ui.drawingBootChecking(scenarioData.Reload.BootMessageSource, scenarioData.StartupMessages["0x488780"]) {
						retryAfterIdlePoll = true
						break
					}
					if request.Operation == "load-saved" {
						// Header acquisition precedes widgets. Only the exact post-ACK
						// empty/skeleton movie transition advances; it never confirms or previews.
						headerOnlyChoice := ui.YesNo != nil && ui.YesNo.Source == "header" && ui.YesNo.Widget == nil && ui.YesNo.Selection != nil && *ui.YesNo.Selection == 0
						advancingCheckingWidgets := len(ui.Widgets) == 0 && len(ui.Unsupported) == 0 ||
							reflect.DeepEqual(ui.Widgets, []ProbeUIWidget{{Index: 0, Flags: 21, Kind: 14}}) && len(ui.Unsupported) == 0
						advancingCheckingTransition := checkingAcknowledged && movieIdle && advancingCheckingWidgets
						titleTransition := checkingAcknowledged && reflect.DeepEqual(ui.Headers, map[string]uint64{
							"area": 0, "board_cursor": 0, "board_handle": 0, "board_options": 0, "current": 0,
							"data_context": 0, "data_focus": 0, "day": 0, "file_widget": 0, "mc_dialog": 0,
							"mc_phase": 0, "message_widget": 0, "mode": scenarioData.Reload.BootMode, "save_kind": 0,
							"story": 0, "week": 0, "yesno": 0,
						}) && (len(ui.Widgets) == 0 || reflect.DeepEqual(ui.Widgets, []ProbeUIWidget{{Index: 0, Flags: 21, Kind: 14}})) && len(ui.Unsupported) == 0 && ui.YesNo == nil
						if titleTransition {
							retryAfterIdlePoll = true
							break
						}
						if advancingCheckingTransition {
							command = "START"
						}
						if quietLoadFileScreen {
							break
						}
						if quietLoadFileWidgets && quietLoadFileMenu != nil && ui.Headers["mode"] == scenarioData.Reload.BootMode && ui.Headers["save_kind"] == 0 && ui.Headers["mc_phase"] == 0 && ui.Headers["file_widget"] == 0xffffffff && ui.Headers["message_widget"] == uint64(quietLoadFileMenu.Index) {
							postChecking := checkingAcknowledged && headerOnlyChoice && ui.Headers["mc_dialog"] == 1
							messageOwnedFile := effect == "select-continue" && ui.Headers["mc_dialog"] == 0 && ui.Headers["yesno"] == 0 && ui.YesNo == nil && quietLoadFileMenu.Rows != nil && *quietLoadFileMenu.Rows == 0 && *quietLoadFileMenu.Selection == 0
							if messageOwnedFile && repeats >= row.CardAttempts {
								step.Reason = "source File menu transition timed out"
								break actions
							}
							if postChecking || messageOwnedFile {
								retryAfterIdlePoll = true
								break
							}
						}
					}
					if request.Operation == "load-saved" && (checkingAcknowledged && !checkingScreen && !(menu != nil && ui.Headers["mode"] == scenarioData.Reload.BootMode && !startup) && command == "" || !startup && menu == nil && ui.Headers["mode"] == scenarioData.Reload.BootMode && ui.Headers["file_widget"] != 0) {
						step.Reason = "unrecognized startup card prompt"
						break actions
					}
					if menu != nil && ui.Headers["mode"] == scenarioData.Reload.BootMode && !startup {
						if *menu.Selection == target {
							command = "CIRCLE"
							acknowledgingTitleContinuation = request.Operation == "load-saved" && checkingAcknowledged
						} else if *menu.Selection > target {
							command = "UP"
						} else {
							command = "DOWN"
						}
					} else if startup {
						messageIndex := ui.Headers["message_widget"]
						if bootMessage {
							messageIndex = 0
						}
						for _, widget := range ui.Widgets {
							if uint64(widget.Index) == messageIndex {
								if widget.Unsupported && !acceptedPartialCheck {
									step.Reason = "unrecognized startup card prompt"
									break actions
								}
								if widget.Text != "" && !strings.HasPrefix(widget.Text, "Checkingthememorycard") && !strings.HasPrefix(widget.Text, "Thereisnodataonthememorycard(PS2).") {
									step.Reason = "unrecognized startup card prompt"
									break actions
								}
								if widget.Ready == 1 && widget.Text != "" {
									if request.Operation == "load-saved" && acceptedPartialCheck {
										acknowledgingChecking = true
									}
									if request.Operation == "load-saved" && checkingScreen {
										if checkingAcknowledged {
											if !titleContinuationAcknowledged {
												continue
											}
											acknowledgingPostTitleChecking = true
										}
										acknowledgingChecking = true
									}
									command = "CIRCLE"
								}
							}
						}
					} else if ui.Headers["mode"] == scenarioData.Reload.BootMode {
						command = "CROSS,START"
					} else if command == "" && ui.Headers["mode"] == scenarioData.Reload.MovieMode {
						command = "START"
					}
					if request.Operation != "load-saved" && ui.Headers["mode"] == scenarioData.Reload.BootMode && ui.Headers["mc_dialog"] == 0 && ui.Headers["file_widget"] != 0 && menu == nil {
						break
					}
					if effect == "select-newgame" && (ui.Headers["mode"] == scenarioData.NewGame.NarrationMode || ui.Headers["mode"] == scenarioData.NewGame.YesNoMode || ui.Headers["mode"] == scenarioData.NewGame.IntroMode) {
						break
					}
					repeatEffect = true
					if command == "" {
						if err := waitProbeFrame(profile, &journal, frameRun, 250*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
				case "wait-advance":
					if !restored || scenarioSaved == nil {
						step.Reason = "advancement lacks guarded COM restoration"
						break actions
					}
					before := scenarioSaved
					changed := *ui.Saved.Story != *before.Story || *ui.Saved.Week != *before.Week || *ui.Saved.Day != *before.Day
					for player, record := range ui.Saved.Players {
						changed = changed || *record.Square != *before.Players[player].Square || *record.Money != *before.Players[player].Money
					}
					if !changed {
						if err := waitProbeFrame(profile, &journal, frameRun, 250*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						repeatEffect = true
					}
				case "verify-human":
					retainedMove := false
					for _, before := range scenarioUI.Widgets {
						if before.Unsupported || before.Source != scenarioData.MoveSource || before.Text != "Move" || before.Ready != 0 || before.Flags&3 != 1 {
							continue
						}
						for _, after := range ui.Widgets {
							if !after.Unsupported && after.Index == before.Index && after.Source == before.Source && after.Text == before.Text && after.Ready == before.Ready && after.Flags&3 == 1 {
								retainedMove = true
							}
						}
					}
					if !retainedMove {
						step.Reason = "source Move owner changed after resume"
						break actions
					}
					for _, key := range boardIdentityFields {
						if ui.Headers[key] != scenarioUI.Headers[key] {
							step.Reason = "source owner changed after unpause"
							break actions
						}
					}
				case "select-data":
					dataMain := false
					for _, widget := range ui.Widgets {
						dataMain = dataMain || !widget.Unsupported && widget.Text == scenarioData.DataText
					}
					if ui.Headers["mode"] == 0x2e0 && ui.Headers["data_context"] == 0 && ui.Headers["data_focus"] == 0 && ui.Headers["mc_dialog"] == 0 && dataMain {
						break
					}
					if repeats >= row.DataAttempts || ui.Headers["mode"] != 0x1b0 {
						step.Reason = "source Data selection failed"
						break actions
					}
					if ui.Headers["board_cursor"] == row.DataCursor {
						command = "CIRCLE"
					} else {
						command = "DOWN"
					}
					repeatEffect = true
				case "select-save":
					if ui.Headers["save_kind"] == 1 && ui.Headers["mc_dialog"] == 0 && ui.Headers["file_widget"] != 0 {
						break
					}
					var tabs *ProbeUIWidget
					for index := range ui.Widgets {
						if !ui.Widgets[index].Unsupported && ui.Widgets[index].Text == scenarioData.DataText {
							tabs = &ui.Widgets[index]
						}
					}
					if repeats >= row.SaveAttempts+1 || tabs == nil || tabs.Selection == nil || ui.Headers["mode"] != 0x2e0 {
						step.Reason = "source Save tab unavailable"
						break actions
					}
					if *tabs.Selection == row.SaveTab {
						command = "CIRCLE"
					} else {
						command = "DOWN"
						repeatEffect = true
					}
					// The acknowledged Save-tab Circle enters card(), which can
					// begin with creation I/O/dialogs before any file menu exists.
				case "card-save", "card-preview", "card-load", "card-prepare-load", "card-load-prepared", "select-file":
					expectedLoad := scenarioSaved
					if request.Operation == "load-saved" && loadMethod == "boot" {
						// A boot is a resume or a recover: see the card admission
						// described at qualify-load.
						expectedLoad = resumeFacts.Expected
					}
					if effect == "card-load-prepared" {
						expectedLoad = preparedState
					}
					if request.Operation == "load-saved" && effect == "card-preview" {
						if !quietLoadFileScreen {
							step.Reason = "source file menu unavailable"
							break actions
						}
					}
					phase := ui.Headers["mc_phase"]
					if directCardSave && creationRows != "" {
						// One DOWN was acknowledged. A stalled or divergent cursor cannot retry or confirm.
						stage := "selected"
						if fileSelected {
							stage = "complete"
						}
						if saveCompletionAcknowledged && ui.Headers["mc_dialog"] == 0 {
							stage = "returned"
						}
						if !ui.matchesFile2Creation(creationChecking, stage, creationRows, populatedRows, scenarioData.Reload.PreviewPrefix, scenarioData.Reload.BootMessageSource, row.SaveFileSource) {
							// X178r: the selecting CIRCLE saves at once, with no question. Until the exact
							// Savecomplete screen this route sends nothing. A dialog that has not opened yet
							// (still the exact selected screen), an empty or unready message and the Saving
							// screen only wait. A ready question or any other screen refuses.
							waits := false
							if stage == "complete" && !saveCompletionAcknowledged && repeats < row.CardAttempts {
								if ui.Headers["mc_dialog"] == 0 {
									waits = ui.matchesFile2Creation(creationChecking, "selected", creationRows, "", scenarioData.Reload.PreviewPrefix, scenarioData.Reload.BootMessageSource, row.SaveFileSource)
								}
								for _, widget := range ui.Widgets {
									if ui.Headers["mc_dialog"] != 0 && uint64(widget.Index) == ui.Headers["message_widget"] {
										waits = widget.Text == "" || widget.Ready != 1 || strings.HasPrefix(widget.Text, "Saving.")
									}
								}
							}
							if !waits {
								step.Reason = "File2 creation screen or target changed"
								break actions
							}
							retryAfterIdlePoll = true
							break
						}
						switch stage {
						case "selected":
							pin := profile.Inputs["card"]
							src, srcErr := readInput(pin.Path, 64<<20)
							card, cardErr := readInput(cardPath, 64<<20)
							// A failed Lstat leaves private nil: authority and SameFile then refuse below.
							private, _ := os.Lstat(cardPath)
							_, links, _, authErr := probeFileAuthority(cardPath, private, probePrivateFile)
							source, statErr := os.Stat(pin.Path)
							if srcErr != nil || cardErr != nil || authErr != nil || statErr != nil || links != 1 || !os.SameFile(private, creationCard) || os.SameFile(private, source) || fmt.Sprintf("%x", sha256.Sum256(src)) != pin.SHA256 || !bytes.Equal(src, card) {
								step.Reason = "File2 creation private card or source changed"
								break actions
							}
							step.CardBefore = pin.SHA256
							command, selectingFile, repeatEffect = "CIRCLE", true, true
						case "complete":
							if saveCompletionAcknowledged {
								if ui.Widgets[7].Text != populatedRows {
									step.Reason = "created File2 rows changed"
									break actions
								}
								// X178s: one acknowledged CIRCLE left this exact screen showing until the
								// deadline. The legacy routine pressed twice about a second apart, so the
								// settled screen gets one more CIRCLE a second later, and never a third.
								if phase == 3 && !secondCompletionCircleDue.IsZero() && !time.Now().Before(secondCompletionCircleDue) {
									secondCompletionCircleDue = time.Time{}
									command, repeatEffect = "CIRCLE", true
									break
								}
								retryAfterIdlePoll = true
								break
							}
							if phase != 3 {
								// Phase 0 is Savecomplete before it settles. CIRCLE is only known to be
								// consumed at phase 3, and only the exact screen ever receives one.
								if repeats >= row.CardAttempts {
									step.Reason = "source card UI unavailable or timed out"
									break actions
								}
								retryAfterIdlePoll = true
								break
							}
							populatedRows = ui.Widgets[7].Text
							command, acknowledgingSaveCompletion, repeatEffect = "CIRCLE", true, true
						case "returned":
							saved := ui.Saved
							scenarioSaved = &saved
							createdCardBefore = step.CardBefore
						}
						break
					}
					passiveFilePhase := !fileSelected && ui.Headers["mc_dialog"] == 0 && phase == 3
					if directCardSave && (passiveFilePhase || waitingForFileReturn) {
						// The observed File 1 handoff changed only mc_phase across complete reads.
						if !checkingAcknowledged || stableFileMenu == nil || row.FileIndex != 1 || ui.Headers["file_widget"] != 7 || ui.Headers["message_widget"] != 7 || ui.Headers["data_context"] != 0 || ui.Headers["data_focus"] != 1 || phase != 0 && phase != 3 {
							step.Reason = "source file menu owner changed"
							break actions
						}
						expected := *stableFileMenu
						expected.Headers = maps.Clone(expected.Headers)
						expected.Headers["mc_phase"] = phase
						if !reflect.DeepEqual(expected, ui) {
							step.Reason = "source file menu owner changed"
							break actions
						}
						if phase == 3 && stableFileMenu.Headers["mc_phase"] == 3 && creationChecking != nil && len(ui.Widgets) == 8 && ui.matchesFile2Creation(creationChecking, "source", ui.Widgets[7].Text, "", scenarioData.Reload.PreviewPrefix, scenarioData.Reload.BootMessageSource, row.SaveFileSource) {
							pin := profile.Inputs["card"]
							if lastOwnedStep.Request.Operation != "load-saved" || lastOwnedStep.Epoch != epoch || lastOwnedStep.CardAfter != pin.SHA256 || loadMethod != "boot" || resumeFacts.Slot == nil || *resumeFacts.Slot != 0 || scenarioFileIndex != 1 || checkpointFileIndex != 1 || !reflect.DeepEqual(ui.Saved, scenarioUI.Saved) || ui.Headers["current"] != uint64(scenarioActor) || ui.Headers["board_cursor"] != row.DataCursor || ui.Headers["board_handle"] != 0 || ui.Headers["board_options"] != 5 {
								step.Reason = "File2 creation lacks its owned File1 load"
								break actions
							}
							creationCard, err = os.Lstat(cardPath)
							_, links, _, authErr := probeFileAuthority(cardPath, creationCard, probePrivateFile)
							if err != nil || authErr != nil || links != 1 || !os.SameFile(creationCard, loadedFile1Card) {
								step.Reason = "File2 creation lacks its private card"
								break actions
							}
							creationRows = ui.Widgets[7].Text
							command, repeatEffect = "DOWN", true
							break
						}
						// Keep checking the full UI until both consecutive reads are phase zero.
						waitingForFileReturn = phase == 3 || stableFileMenu.Headers["mc_phase"] == 3
					}
					if checkedSaveUI != nil && !saveCheckingScreen {
						checked := checkedSaveUI
						checkedSaveUI = nil
						if ui.Headers["mc_dialog"] != 0 {
							// X174 exposed the File rows before the two dialog headers changed.
							if !reflect.DeepEqual(ui.Headers, checked.Headers) || ui.Headers["board_cursor"] != row.DataCursor || ui.Headers["board_handle"] != 0 || ui.Headers["board_options"] != 5 || !reflect.DeepEqual(ui.YesNo, checked.YesNo) || !reflect.DeepEqual(ui.Saved, scenarioUI.Saved) || !reflect.DeepEqual(ui.Saved, checked.Saved) || len(ui.Widgets) != 8 || !reflect.DeepEqual(ui.Widgets[:6], checked.Widgets[:6]) {
								step.Reason = "source file menu owner changed"
								break actions
							}
							summary, menu := ui.Widgets[6], ui.Widgets[7]
							icons := probeSaveSummaryIcons
							expectedSummary := ProbeUIWidget{Index: 6, Flags: 1, Source: scenarioData.Reload.BootMessageSource, Text: summary.Text, Unsupported: true, UnsupportedGlyphLabelHex: icons}
							expectedMenu := ProbeUIWidget{Index: 7, Flags: 1, Source: row.SaveFileSource, Text: menu.Text, Selection: &rows, Rows: &rows}
							if !reflect.DeepEqual(summary, expectedSummary) || !strings.HasPrefix(summary.Text, scenarioData.Reload.PreviewPrefix) || !reflect.DeepEqual(menu, expectedMenu) || !probeOnlyFile1.MatchString(menu.Text) || len(ui.Unsupported) != len(icons) {
								step.Reason = "source file menu owner changed"
								break actions
							}
							for _, warning := range ui.Unsupported {
								if warning != "native glyph label is not charN" {
									step.Reason = "source file menu owner changed"
									break actions
								}
							}
							pendingFileRows = &ui
						}
					}
					if pendingFileRows != nil {
						expected := *pendingFileRows
						if ui.Headers["mc_dialog"] == 0 {
							expected.Headers = maps.Clone(expected.Headers)
							expected.Headers["mc_dialog"], expected.Headers["file_widget"], expected.YesNo = 0, 7, nil
						}
						if !reflect.DeepEqual(ui, expected) {
							step.Reason = "source file menu owner changed"
							break actions
						}
						if repeats >= row.CardAttempts {
							step.Reason = "source File menu transition timed out"
							break actions
						}
						if ui.Headers["mc_dialog"] == 0 {
							// The first quiet read seeds the existing full-read phase/ownership check.
							pendingFileRows, waitingForFileReturn = nil, true
						}
					}
					if saveCheckingScreen || pendingFileRows != nil {
						if !checkingAcknowledged {
							command, acknowledgingChecking = "CIRCLE", true
						} else if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(row.IdlePollMS)*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						repeatEffect = true
						break
					}
					if effect == "select-file" && (ui.Headers["mc_dialog"] != 0 || ui.Headers["save_kind"] != 1 || scenarioSaved == nil || !reflect.DeepEqual(ui.Saved, *scenarioSaved)) {
						step.Reason = "saved file selection requires unchanged owned payload and a non-dialog Save FILE menu"
						break actions
					}
					if (effect == "card-prepare-load" || effect == "card-load-prepared") && ui.Headers["mode"] == scenarioData.NewGame.ImageMode {
						image := false
						ready := false
						for _, widget := range ui.Widgets {
							ready = ready || widget.Index == 0 && widget.Kind == 9 && widget.Ready == 1
							image = image || !widget.Unsupported && widget.Index == 0 && widget.Kind == 9 && widget.Ready == 1 && widget.Flags&3 == 1 && widget.ImageTexture == scenarioData.NewGame.ImageTexture
						}
						if !ready {
							if err := waitProbeFrame(profile, &journal, frameRun, 250*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
							repeatEffect = true
							break
						}
						if preparedState == nil || !image || !reflect.DeepEqual(ui.Saved, *preparedState) || ui.Headers["current"] != uint64(scenarioActor) || *ui.Saved.Players[scenarioActor].Control != 0 {
							step.Reason = "unrecognized preparation image or additional saved-state mutation"
							break actions
						}
						if effect == "card-prepare-load" && !preparationAcknowledged {
							break
						}
						if err := waitProbeFrame(profile, &journal, frameRun, 250*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						repeatEffect = true
						break
					}
					if (effect == "card-load" || effect == "card-load-prepared") && ui.Headers["mode"] == 0x1b0 && ui.Headers["story"] > 0 {
						if request.Operation == "load-saved" && (!fileSelected || !fileDialogSeen) {
							step.Reason = "saved Load lacks its acknowledged file selection and confirmation"
							break actions
						}
						if previewSamples != 40 || expectedLoad == nil || effect == "card-load-prepared" && !preparationAcknowledged || !reflect.DeepEqual(ui.Saved, *expectedLoad) {
							step.Reason = "loaded source fingerprint or complete preview dwell differs"
							break actions
						}
						if effect == "card-load-prepared" {
							break
						}
						if request.Operation == "load-saved" {
							if ui.Headers["story"] > 49 || ui.Headers["current"] != uint64(scenarioActor) {
								step.Reason = "saved Load has no bounded owned human board"
								break actions
							}
							for actor, player := range ui.Saved.Players {
								if player.Control == nil || actor == scenarioActor && *player.Control != 0 || actor != scenarioActor && (*player.Control < 1 || *player.Control > 3) {
									step.Reason = "saved Load actor or other control owner differs"
									break actions
								}
							}
							menuReady := ui.Headers["board_options"] == 5 && ui.Headers["board_handle"] == 1 && ui.Headers["board_cursor"] == 0
							move := false
							if menuReady {
								for _, widget := range ui.Widgets {
									if widget.Source == scenarioData.MoveSource && widget.Unsupported {
										step.Reason = "saved Load selected Move owner is unsupported"
										break actions
									}
									move = move || !widget.Unsupported && widget.Source == scenarioData.MoveSource && widget.Text == "Move" && widget.Ready == 0 && widget.Flags&3 == 1
								}
							}
							if !menuReady || !move {
								retryAfterIdlePoll = true
								break
							}
							if loadMethod == "warm" {
								warmVerified = true
							} else if loadMethod == "cold" && warmVerified {
								coldVerified = true
							} else if loadMethod != "boot" {
								step.Reason = "saved Load reset verification order differs"
								break actions
							}
							saved := ui.Saved
							scenarioSaved, scenarioUI = &saved, ui
							break
						}
						if loadMethod == "warm" {
							warmVerified = true
						} else if loadMethod == "cold" && warmVerified {
							coldVerified = true
						} else {
							step.Reason = "invalid paired reload order"
							break actions
						}
						break
					}
					passiveLoadWidgets := true
					for _, widget := range ui.Widgets {
						moveRow := !widget.Unsupported && widget.Source == scenarioData.MoveSource && widget.Flags&3 == 1 && widget.Kind == 0
						if widget.Ready != 0 || (widget.Selection != nil || widget.Rows != nil) && !moveRow || widget.Unsupported && (widget.Selection != nil || widget.Rows != nil) {
							passiveLoadWidgets = false
						}
						for _, prefix := range scenarioData.Prompts {
							passiveLoadWidgets = passiveLoadWidgets && !strings.HasPrefix(widget.Text, prefix)
						}
					}
					passiveLoadTransition := passiveLoadWidgets && request.Operation == "load-saved" && effect == "card-load" && fileSelected && fileDialogSeen && expectedLoad != nil && reflect.DeepEqual(ui.Saved, *expectedLoad) &&
						(ui.Headers["mode"] == scenarioData.Reload.BootMode || ui.Headers["mode"] == 0x260) && ui.Headers["save_kind"] == 0 && ui.Headers["mc_dialog"] == 0 && ui.Headers["file_widget"] == 0xffffffff && ui.YesNo == nil &&
						(ui.Headers["board_options"] == 0 || ui.Headers["board_options"] == 5) && ui.Headers["board_handle"] == 0
					if passiveLoadTransition {
						if repeats >= row.CardAttempts {
							step.Reason = "source card UI unavailable or timed out"
							break actions
						}
						retryAfterIdlePoll = true
						break
					}
					wantedMode := uint64(0x2e0)
					if effect != "card-save" && effect != "select-file" {
						wantedMode = 0x260
					}
					if request.Operation == "load-saved" && effect == "card-preview" {
						wantedMode = scenarioData.Reload.BootMode
					}
					if repeats >= row.CardAttempts || ui.Headers["mode"] != wantedMode {
						step.Reason = "source card UI unavailable or timed out"
						break actions
					}
					if ui.Headers["mc_dialog"] != 0 {
						stableFileMenu = nil
						if fileSelected && request.Operation != "load-saved" && !directCardSave {
							fileDialogSeen = true
						}
						var prompt *ProbeUIWidget
						for index := range ui.Widgets {
							if uint64(ui.Widgets[index].Index) == ui.Headers["message_widget"] && (!ui.Widgets[index].Unsupported || directSaveComplete == &ui.Widgets[index]) {
								prompt = &ui.Widgets[index]
							}
						}
						known := false
						if prompt != nil {
							for _, prefix := range scenarioData.Prompts {
								known = known || strings.HasPrefix(prompt.Text, prefix)
							}
						}
						if !known {
							step.Reason = "unrecognized source card prompt"
							break actions
						}
						if effect != "card-save" && (strings.HasPrefix(prompt.Text, "Create") || strings.HasPrefix(prompt.Text, "Creating") || strings.HasPrefix(prompt.Text, "Newdata") || strings.HasPrefix(prompt.Text, "Overwrite") || strings.HasPrefix(prompt.Text, "Saveto") || strings.HasPrefix(prompt.Text, "Saving.") || strings.HasPrefix(prompt.Text, "Savecomplete.")) {
							step.Reason = "Load refuses a mutating card prompt"
							break actions
						}
						if request.Operation == "load-saved" {
							loadPrompt := "LoadFile" + strconv.Itoa(row.FileIndex+1) + "?"
							confirmingLoad = effect == "card-load" && fileSelected && prompt.Text == loadPrompt
							if !strings.HasPrefix(prompt.Text, "Checkingthememorycard") && !confirmingLoad && !strings.HasPrefix(prompt.Text, "Loading.") && !strings.HasPrefix(prompt.Text, "Loadcomplete.") {
								step.Reason = "Load refuses nonmatching or mutating card prompt"
								break actions
							}
						}
						fileMutationQuestion := directCardSave && (strings.HasPrefix(prompt.Text, "OverwriteFile") || strings.HasPrefix(prompt.Text, "Savetoanewfile"))
						exactFileDialog := prompt.Text == "OverwriteFile"+strconv.Itoa(row.DisplayFile)+"andsave?"
						provedFileTarget := (directCardSave || (effect == "card-save" && profile.Scenario.Recipe != "")) && exactFileDialog && fileSelected && reflect.DeepEqual(ui.Saved, scenarioUI.Saved)
						if provedFileTarget {
							fileDialogSeen = true
							confirmingSave = ui.YesNo != nil && ui.YesNo.Selection != nil && *ui.YesNo.Selection == 0
						}
						needsSaveTarget := directCardSave && !saveTargetConfirmed && (fileSelected || strings.HasPrefix(prompt.Text, "Savecomplete."))
						if (fileMutationQuestion || needsSaveTarget) && !provedFileTarget {
							step.Reason = "source card mutation prompt target is unproved"
							break actions
						}
						if profile.Scenario.Recipe != "" {
							kind := ""
							if provedFileTarget && strings.HasPrefix(prompt.Text, "OverwriteFile") && ui.YesNo != nil && *ui.YesNo.Selection == 0 {
								kind = "overwrite-confirmed"
							}
							if effect == "card-save" && strings.HasPrefix(prompt.Text, "Newdatawascreated") && prompt.Ready == 1 {
								kind = "card-data-created"
							}
							if kind != "" && !seenPromptWitness[fmt.Sprintf("%d:%s", checkpointNumber, kind)] {
								pendingPromptKind = kind
								observed := *prompt
								pendingPrompt = &observed
								pendingPromptHeaders = map[string]uint64{"mode": ui.Headers["mode"], "mc_dialog": ui.Headers["mc_dialog"], "yesno": ui.Headers["yesno"], "message_widget": ui.Headers["message_widget"]}
								pendingPromptYesNo = ui.YesNo
								repeatEffect = true
								break
							}
						}
						busy := strings.HasPrefix(prompt.Text, "Saving.") || strings.HasPrefix(prompt.Text, "Creatingnewdata") || strings.HasPrefix(prompt.Text, "Loading.")
						question := strings.HasPrefix(prompt.Text, "Createnewdata") || strings.HasPrefix(prompt.Text, "OverwriteFile") || strings.HasPrefix(prompt.Text, "Savetoanewfile") || strings.HasPrefix(prompt.Text, "LoadFile")
						if busy && prompt.Ready != 1 {
							if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(row.PollMS)*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
						} else if question && ui.YesNo != nil && *ui.YesNo.Selection != 0 {
							command = "UP"
						} else if directSaveComplete != nil {
							if saveCompletionAcknowledged {
								if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(row.IdlePollMS)*time.Millisecond); err != nil {
									step.Reason = err.Error()
									break actions
								}
							} else {
								command, acknowledgingSaveCompletion = "CIRCLE", true
							}
						} else if question || prompt.Ready == 1 {
							if strings.HasPrefix(prompt.Text, "Savecomplete.") {
								saveCompleted = true
							}
							command = "CIRCLE"
						} else {
							if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(row.IdlePollMS)*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
						}
						repeatEffect = true
					} else {
						var menu *ProbeUIWidget
						for index := range ui.Widgets {
							if uint64(ui.Widgets[index].Index) == ui.Headers["file_widget"] && !ui.Widgets[index].Unsupported {
								menu = &ui.Widgets[index]
							}
						}
						if menu == nil || menu.Selection == nil {
							step.Reason = "source file menu unavailable"
							break actions
						}
						if directCardSave && !saveCompleted {
							menuPhase := phase == 0 || passiveFilePhase && *menu.Selection == 0 && strings.HasPrefix(menu.Text, "File1")
							menuOwner := ui.Headers["mode"] == 0x2e0 && ui.Headers["save_kind"] == 1 && ui.Headers["mc_dialog"] == 0 && menuPhase && ui.Headers["file_widget"] == uint64(menu.Index) && ui.Headers["yesno"] == 0 && ui.YesNo == nil && reflect.DeepEqual(ui.Saved, scenarioUI.Saved) && menu.Flags == 1 && menu.Kind == 0 && menu.Source == row.SaveFileSource && menu.Ready == 0 && menu.Page == 0 && strings.HasPrefix(menu.Text, "File") && menu.Rows != nil && *menu.Rows == 0
							if !menuOwner {
								step.Reason = "source file menu owner changed"
								break actions
							}
							// Retain the list across navigation. DOWN changes the cursor, never the file inventory.
							occupied := probeOccupiedFile2.MatchString(menu.Text)
							if !occupied && !probeOnlyFile1.MatchString(menu.Text) || observedSaveRows != "" && observedSaveRows != menu.Text {
								step.Reason = "source file menu owner changed"
								break actions
							}
							observedSaveRows = menu.Text
							if *menu.Selection == 1 && !occupied {
								step.Reason = "File2 creation screen or target changed"
								break actions
							}
							stable := phase == 0 && stableFileMenu != nil && reflect.DeepEqual(stableFileMenu.Headers, ui.Headers) && reflect.DeepEqual(stableFileMenu.Saved, ui.Saved)
							if stable {
								var previous *ProbeUIWidget
								for index := range stableFileMenu.Widgets {
									if stableFileMenu.Widgets[index].Index == menu.Index {
										previous = &stableFileMenu.Widgets[index]
									}
								}
								stable = previous != nil && previous.Selection != nil && menu.Selection != nil && previous.Rows != nil && menu.Rows != nil && previous.Source == menu.Source && *previous.Selection == *menu.Selection && *previous.Rows == *menu.Rows
							}
							if !stable {
								observed := ui
								stableFileMenu = &observed
								retryAfterIdlePoll = true
								break
							}
						}
						if fileSelected {
							if effect != "card-save" || !saveCompleted {
								if fileDialogSeen || fileSelectionRetries >= 5 || *menu.Selection != uint64(row.FileIndex) {
									step.Reason = "source file selection returned without Save completion"
									break actions
								}
								fileSelectionRetries++
								command = "CIRCLE"
								repeatEffect = true
								break
							}
							saved := ui.Saved
							scenarioSaved = &saved
							break
						}
						if (effect == "card-preview" || effect == "select-file") && *menu.Selection == uint64(row.FileIndex) {
							break
						}
						if *menu.Selection != uint64(row.FileIndex) {
							if *menu.Selection > uint64(row.FileIndex) {
								command = "UP"
							} else {
								command = "DOWN"
							}
						} else {
							command = "CIRCLE"
							selectingFile = true
						}
						repeatEffect = true
					}
				}
				if retryAfterIdlePoll {
					if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(row.IdlePollMS)*time.Millisecond); err != nil {
						step.Reason = err.Error()
						break actions
					}
					repeatEffect = true
				} else if command != "" {
					for _, button := range strings.Split(command, ",") {
						if _, err := observeProbeProcess(ProbeMemoryRuntime{}, processes.Native.PID, processes.Native, profile.Program.SHA256); err != nil {
							step.Reason = err.Error()
							break actions
						}
						connection, err := dialProbePad(profile.Root, time.Second)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
						submitStarted := time.Now()
						if workTiming.expired(submitStarted) {
							_ = connection.Close()
							step.Reason = probeControllerCutoff
							break actions
						}
						tapMS := 100
						if acknowledgingChecking {
							tapMS = profile.CheckingTapMS
						}
						seconds := strconv.FormatFloat(float64(tapMS)/1000, 'f', -1, 64)
						_, err = io.Copy(connection, strings.NewReader("tap "+button+" "+seconds))
						if err == nil {
							err = connection.CloseWrite()
						}
						submitEnded := time.Now()
						ack, ackErr := io.ReadAll(io.LimitReader(connection, 257))
						ackEnded := time.Now()
						_ = connection.Close()
						if err != nil || ackErr != nil || string(ack) != "ok\n" {
							step.Reason = "source input acknowledgement unknown"
							break actions
						}
						if workTiming != nil {
							acknowledged = append(acknowledged, ProbeInputAcknowledgement{EffectID: effectBase, Command: "tap " + button + " " + seconds, At: ackEnded.UTC()})
						}
						if acknowledgingChecking {
							checkingAcknowledged = true
							checkingAcknowledgedAt = ackEnded
							if directCardSave {
								checkedSaveUI, creationChecking = &ui, &ui
							}
						}
						if acknowledgingSaveCompletion {
							saveCompletionAcknowledged, saveCompleted = true, true
							secondCompletionCircleDue = ackEnded.Add(time.Second)
						}
						if acknowledgingTitleContinuation {
							titleContinuationAcknowledged = true
						}
						if acknowledgingPostTitleChecking {
							titleContinuationAcknowledged = false
						}
						if acknowledgingChecking || button == "START" || creationRows != "" && directCardSave {
							acknowledgement := map[string]any{
								"button":             button,
								"tap_duration_ms":    tapMS,
								"submit_started_at":  submitStarted.UTC().Format(time.RFC3339Nano),
								"submit_duration_ns": submitEnded.Sub(submitStarted).Nanoseconds(),
								"ack_ended_at":       ackEnded.UTC().Format(time.RFC3339Nano),
								"ack_wait_ns":        ackEnded.Sub(submitEnded).Nanoseconds(),
								"scope":              "private input-server submission and ACK only; game consumption is not implied",
							}
							if button == "START" {
								startInputOrdinal++
								acknowledgement["ordinal"] = startInputOrdinal
							}
							pendingRow.Details, _ = json.Marshal(map[string]any{"input_acknowledgement": acknowledgement})
						}
						if selectingFile {
							fileSelected = true
							fileDialogSeen = false
							fileSelectionRetries = 0
						}
						stableFileMenu = nil
						if confirmingLoad && button == "CIRCLE" {
							fileDialogSeen = true
						}
						if confirmingSave && button == "CIRCLE" {
							saveTargetConfirmed = true
						}
						if effect == "ack-preparation-image" {
							preparationAcknowledged = true
						}
						settle := row.SettleMS
						if button == "UP" || button == "DOWN" || button == "CROSS" {
							settle = 300
						}
						if effect == "front-end" {
							settle = 1200
							if ui.Headers["mode"] == scenarioData.NewGame.YesNoMode {
								settle = 1500
								if button == "UP" || button == "DOWN" {
									settle = 600
								}
							}
						}
						if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(settle)*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
				}
			case "preview-dwell":
				expected := scenarioSaved
				if request.Operation == "load-saved" && loadMethod == "boot" {
					expected = resumeFacts.Expected
				}
				if expected == nil || fileSelected {
					step.Reason = "preview dwell lacks unconfirmed File2"
					break actions
				}
				for previewSamples < scenarioData.Reload.PreviewSamples {
					if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(scenarioData.Reload.PreviewPollMS)*time.Millisecond); err != nil {
						step.Reason = err.Error()
						break actions
					}
					if !time.Now().Before(scenarioDeadline) {
						step.Reason = "preview dwell deadline exhausted"
						break actions
					}
					plan := ProbeMemoryBundle{Version: 1, SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256}
					for index, field := range []struct {
						Opcode  uint8
						Address uint32
					}{{1, 0x56581c}, {2, 0x570108}} {
						opcode, address := field.Opcode, field.Address
						id := fmt.Sprintf("preview%d", index)
						plan.Requests = append(plan.Requests, ProbeMemoryRequest{ID: id, Opcode: &opcode, Address: &address})
						plan.Decoders = append(plan.Decoders, ProbeMemoryDecoder{ID: id, Kind: "scalar", Requests: []string{id}})
					}
					planRaw, _ := json.Marshal(plan)
					runtimeRaw, _ := json.Marshal(scenarioRuntime)
					observed, err := readProbeMemory(planRaw, runtimeRaw)
					if err != nil || len(observed.Observations) != 2 || observed.Observations[0].Value != 0x260 || observed.Observations[1].Value != 0 {
						step.Reason = "preview dwell changed or read failed"
						break actions
					}
					previewSamples++
				}
				step.PreviewSamples = previewSamples
			case "capture-save", "capture-preparation-save", "capture-preparation-image", probeEffectPreparationStart, "emit-preparation-ack", "emit-preparation-complete", "capture-preview", "capture-reload", "capture-handoff", "capture-advance", "emit-resumed", "emit-reload-start", "capture-terminal", "emit-card-witness", "capture-frame":
				ordinary := effect == "capture-frame"
				captureID := "save-" + request.Nonce
				if ordinary {
					captureID = "frame-" + request.Nonce
				} else if effect != "capture-save" && effect != "capture-preparation-save" {
					captureID = effect + "-" + request.Nonce
				}
				event := map[string]any{"event": probeOrdinaryFrameEventKind, "event_id": len(journal.Events) + 1, "checkpoint": 0, "capture_id": captureID, "time": time.Now().UTC().Format("2006-01-02T15:04:05-0700")}
				if ordinary {
					if frameActor < 0 || frameActor > 3 {
						step.Reason = "ordinary frame lacks its admitted current player"
						break actions
					}
				} else {
					if effect == probeEffectPreparationStart {
						if step.UI == nil || !step.UI.Saved.uninitializedActor(scenarioActor) {
							step.Reason = "preparation requires source uninitialized owned actor"
							break actions
						}
						saved := step.UI.Saved
						scenarioSaved = &saved
						encoded, _ := json.Marshal(saved)
						var initialized ProbeSavedState
						_ = json.Unmarshal(encoded, &initialized)
						*initialized.Players[scenarioActor].TutorialFlags |= 1
						initialized.Players[scenarioActor].RecordSHA256 = initialized.Players[scenarioActor].TutorialInitializedSHA256
						preparedState = &initialized
						preparationAcknowledged = false
					}
					isPrompt := effect == "emit-card-witness"
					if !isPrompt && (effect != probeEffectPreparationStart && !saveCompleted || scenarioSaved == nil) || scenarioActor < 0 || originalControl == 0 {
						step.Reason = "capture requires source-confirmed nondefault save"
						break actions
					}
					row := scenarioData.Rows[profile.Scenario.ID]
					row.FileIndex, row.DisplayFile = checkpointFileIndex, checkpointFileIndex+1
					eventKind := map[string]string{"capture-save": "save-complete", "capture-preparation-save": "save-complete", probeEffectPreparationStart: "tutorial-preparation-start", "capture-preparation-image": "tutorial-preparation-image", "emit-preparation-ack": "tutorial-preparation-ack", "emit-preparation-complete": "tutorial-preparation-complete", "capture-preview": "continue-preview", "capture-reload": "reload-verified", "capture-handoff": "com-handoff-data-main", "capture-advance": "story-advanced-after-reload", "emit-resumed": "resumed", "emit-reload-start": "reload-start"}[effect]
					if effect != "capture-save" && step.UI == nil {
						step.Reason = "checkpoint event lacks current acquired UI"
						break actions
					}
					if effect == "capture-terminal" {
						eventKind = "story-target-reached"
					}
					if isPrompt {
						eventKind = pendingPromptKind
					}
					event = map[string]any{"event": eventKind, "event_id": len(journal.Events) + 1, "checkpoint": checkpointNumber, "time": time.Now().UTC().Format("2006-01-02T15:04:05-0700"), "state": scenarioSaved, "slot": row.FileIndex, "display_file": row.DisplayFile, "hardware_card_slot": row.CardSlot, "actor": scenarioActor, "original_control": originalControl, "epoch": epoch}
					if effect == "capture-terminal" {
						event["mode"] = step.UI.Headers["mode"]
					}
					if isPrompt {
						event["prompt"] = pendingPrompt
						event["prompt_headers"] = pendingPromptHeaders
						event["prompt_yesno"] = pendingPromptYesNo
					}
					if effect != "capture-save" {
						event["state"] = step.UI.Saved
					}
					if effect == "capture-preview" || effect == "capture-reload" {
						event["method"] = loadMethod
						event["phase"] = "verification"
						if request.Operation == "prepare-load" {
							event["phase"] = "preparation"
						}
					}
					if effect == "emit-reload-start" {
						event["method"] = strings.TrimSuffix(request.Operation, "-load")
						event["phase"] = "verification"
						if preparedState != nil && !preparationAcknowledged {
							event["phase"] = "preparation"
						}
					}
					if effect == "capture-reload" {
						event["successful_preview_samples"] = previewSamples
					}
					if effect == "emit-resumed" {
						if !restored {
							step.Reason = "resumed lacks guarded restoration"
							break actions
						}
						event["expected"] = scenarioSaved
					}
				}
				eventRaw, _ := json.Marshal(event)
				published, err := publishProbeEvent(profile.Root, &journal, eventRaw)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				scenarioEvent = published
				log, logOffset := published.Data, published.Offset
				if !ordinary {
					scenarioEvents = append(scenarioEvents, published)
				}
				if effect == "emit-card-witness" {
					seenPromptWitness[fmt.Sprintf("%d:%s", checkpointNumber, pendingPromptKind)] = true
					pendingPromptKind = ""
					repeatEffect = true
					break
				}
				if effect == "emit-preparation-complete" {
					if !preparationAcknowledged || preparedState == nil || !reflect.DeepEqual(step.UI.Saved, *preparedState) {
						step.Reason = "preparation completed with changed saved state"
						break actions
					}
					saved := step.UI.Saved
					scenarioSaved = &saved
				}
				if effect == "emit-reload-start" || effect == probeEffectPreparationStart || effect == "emit-preparation-ack" || effect == "emit-preparation-complete" {
					break
				}
				if effect == "emit-resumed" {
					if profile.Seed != nil && profile.Scenario.Recipe == "" {
						intervals, err := probeCheckpointIntervals(*profile.Seed, len(scheduledIntervals)+1)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						scheduledIntervals = intervals
						step.ScheduledIntervals = slices.Clone(intervals)
					}
					clear(skipReasons)
					break
				}
				captureRoot := filepath.Join(profile.Root, "captures")
				createErr := os.Mkdir(captureRoot, 0700)
				captureInfo, statErr := os.Lstat(captureRoot)
				_, _, _, captureOwnerErr := probeFileAuthority(captureRoot, captureInfo, probePrivateDirectory)
				if statErr != nil || createErr != nil && (!os.IsExist(createErr) || captureDirInfo == nil) || !captureInfo.IsDir() || captureOwnerErr != nil || captureDirInfo != nil && !os.SameFile(captureInfo, captureDirInfo) {
					step.Reason = "capture directory is not the owned private directory"
					break actions
				}
				captureDirInfo = captureInfo
				memory := ProbeMemoryBundle{Version: 1, SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", Admission: scenarioAdmission, BuildSHA256: profile.Program.SHA256}
				actor, captureCheckpoint := scenarioActor, checkpointNumber
				if ordinary {
					actor, captureCheckpoint = frameActor, 0
					for _, read := range table.WatchReads {
						if read.ID == "current" {
							memory.Requests = append(memory.Requests, read)
						}
					}
					memory.Decoders = append(memory.Decoders, ProbeMemoryDecoder{ID: "current", Kind: "scalar", Requests: []string{"current"}})
				}
				for index, field := range []struct {
					Opcode  uint8
					Address uint32
				}{{1, 0x56581c}, {1, 0x56b598}, {0, 0x56b18c}} {
					opcode, address := field.Opcode, field.Address
					memory.Requests = append(memory.Requests, ProbeMemoryRequest{ID: fmt.Sprintf("tag%d", index), Opcode: &opcode, Address: &address})
				}
				memory.Decoders = append(memory.Decoders, ProbeMemoryDecoder{ID: "source-tags", Kind: "frame_tags", Requests: []string{"tag0", "tag1", "tag2"}})
				playerIDs := []string{}
				for offset := uint32(0); offset < 508; offset += 4 {
					opcode, address := uint8(2), uint32(0x56bed0)+uint32(actor)*508+offset
					id := fmt.Sprintf("player-%d", offset)
					playerIDs = append(playerIDs, id)
					memory.Requests = append(memory.Requests, ProbeMemoryRequest{ID: id, Opcode: &opcode, Address: &address})
				}
				memory.Decoders = append(memory.Decoders, ProbeMemoryDecoder{ID: "source-player", Kind: "player", Requests: playerIDs})
				memoryRaw, _ := json.Marshal(memory)
				captureProfile := ProbeCaptureProfile{Version: 1, SourceSHA256: memory.SourceSHA256, PadSourceSHA256: "1c1dab832d28026ad960eeb9d08e19c5ab40e00f9c30517aadc906921c555a36", Memory: memoryRaw, CaptureID: captureID, EventID: len(journal.Events), Checkpoint: captureCheckpoint, LogOffset: int64(logOffset), LogBytes: len(log), LogSHA256: fmt.Sprintf("%x", sha256.Sum256(log)), MaxSnapshotFiles: 16, MaxImageBytes: 16 << 20, MaxPixels: 1 << 20, MaxRetainedFiles: 32, MaxRetainedBytes: 256 << 20, LockTimeoutMS: 1000, CaptureTimeoutMS: 3000}
				if artifactBudget != nil {
					captureProfile.MaxSnapshotFiles, captureProfile.MaxRetainedFiles, captureProfile.MaxRetainedBytes = 256, 1024, 512<<20
				}
				captureRuntime := ProbeCaptureRuntime{Memory: scenarioRuntime, Snapshots: filepath.Join(dataRoot, "snaps"), Output: captureRoot, BackendPID: os.Getpid()}
				if padBackend == "private-x11" {
					captureProfile.TriggerBackend = "private-x11"
					captureProfile.PadSourceSHA256 = fmt.Sprintf("%x", sha256.Sum256(probePadLayout))
				}
				captureRaw, _ := json.Marshal(captureProfile)
				runtimeRaw, _ := json.Marshal(captureRuntime)
				var restore func() error
				if request.Operation == "refuse-capture" {
					var restrictErr error
					if restore, restrictErr = restrictProbeSnapshots(profile.Root, &journal, filepath.Join(dataRoot, "snaps"), request.Nonce); restrictErr != nil {
						step.Reason = "capture restriction refused: " + restrictErr.Error()
						break actions
					}
				}
				receipt, err := captureProbeEvidence(captureRaw, runtimeRaw, nil, artifactBudget, workTiming)
				if restore != nil {
					if restoreErr := restore(); restoreErr != nil {
						step.Reason = "capture restriction restore failed, the snaps folder is a lost root: " + restoreErr.Error()
						break actions
					}
				}
				step.Capture = &receipt
				if ordinary {
					if receipt.Version != 1 || receipt.CaptureID != captureID || receipt.EventID != captureProfile.EventID || receipt.Checkpoint != 0 || receipt.LogOffset != int64(logOffset) || receipt.LogSHA256 != captureProfile.LogSHA256 {
						step.Reason = fmt.Sprintf("ordinary capture lacks its bound receipt: %v", err)
						break actions
					}
					if err != nil || receipt.Status != "CAPTURED" {
						frameReason = "ordinary frame is unavailable: " + receipt.Reason
						if err != nil {
							frameReason += ": " + err.Error()
						}
					} else if receipt.MemoryBefore == nil || len(receipt.MemoryBefore.Decoded) == 0 || receipt.MemoryBefore.Decoded[0].ID != "current" || receipt.MemoryBefore.Decoded[0].Value == nil || *receipt.MemoryBefore.Decoded[0].Value != uint64(frameActor) {
						frameReason = "ordinary frame selected player changed before capture"
					}
					break
				}
				if err != nil || receipt.Status != "CAPTURED" {
					step.Reason = "save original-PNG capture is unknown: " + receipt.Reason
					if err != nil {
						step.Reason += ": " + err.Error()
					}
					break actions
				}
				image, err := readInput(filepath.Join(captureRoot, receipt.ImagePath), 16<<20)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				// After the retained-frame cap the checkpoint is still captured and
				// journaled, but its frame is not retained (sampling ended cleanly).
				if frameRun != nil && frameRun.Summary.SelectedCommits+frameRun.Summary.CheckpointCommits < frameRun.Policy.MaxRetainedFrames {
					if len(image) < 26 || image[24] != 8 || !slices.Contains([]byte{0, 2, 6}, image[25]) {
						step.Reason = "checkpoint JPEG supports only qualified8-bit Gray/RGB/RGBA input"
						frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", step.Reason
						break actions
					}
					raster, _, decodeErr := decodePNG(image, 1<<20)
					if decodeErr != nil {
						step.Reason = decodeErr.Error()
						break actions
					}
					normalized, pixels, facts, normalizeErr := normalizeProbeFrame(raster)
					if normalizeErr != nil {
						step.Reason = normalizeErr.Error()
						break actions
					}
					facts.CaptureID = receipt.CaptureID
					if err := publishProbeFrame(profile, &journal, frameRun, ProbeFrameSample{Normalized: normalized, Sample: pixels, Facts: facts}, receipt, time.Now()); err != nil {
						step.Reason = err.Error()
						frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", step.Reason
						break actions
					}
				}
				scenarioCaptures = append(scenarioCaptures, ProbeCaptureObservation{Receipt: receipt, ImageHex: hex.EncodeToString(image), Admission: bytes.Clone(scenarioAdmission)})
			case "report-save", "report-pair", "report-checkpoint", "report-story", "report-frame":
				ordinary := effect == "report-frame"
				if step.Capture == nil || !ordinary && step.Capture.Status != "CAPTURED" || len(scenarioEvent.Data) == 0 {
					step.Reason = "save report requires its captured event"
					break actions
				}
				var image []byte
				if step.Capture.Status == "CAPTURED" {
					var err error
					image, err = readInput(filepath.Join(profile.Root, "captures", step.Capture.ImagePath), 16<<20)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				currentEpoch := epoch
				bundle := ProbeEvidenceBundle{Version: 1, SourceSchema: "probe-evidence-go-v1", SourceSHA256: "f6d9bcf48634a234da6632f42e4faea9f66d79dcaad0783b79ccce477ed4f0e8", Admission: scenarioAdmission, RunID: profile.Session, Session: profile.Session, ISOSHA256: profile.Inputs["iso"].SHA256, Epoch: &currentEpoch, Cohort: probeOrdinaryFrameCohort, Events: []ProbeEvidenceEvent{scenarioEvent}, Captures: []ProbeCaptureObservation{{Receipt: *step.Capture, ImageHex: hex.EncodeToString(image)}}}
				if !ordinary {
					bundle.Cohort, bundle.Members = profile.Scenario.ID, []string{"paired-checkpoint"}
				}
				if !ordinary && (effect != "report-save" || profile.Scenario.Recipe != "") {
					bundle.Cohort = "go-checkpoint-only-v1"
					bundle.Members = nil
					bundle.Events = scenarioEvents
					bundle.Captures = scenarioCaptures
					if profile.Scenario.Recipe != "" {
						bundle.Cohort = "go-story-checkpoints-v1"
						bundle.Story = &ProbeStoryFacts{Recipe: profile.Scenario.Recipe, Phase: "checkpoint"}
						if effect == "report-story" {
							bundle.Story.Phase = "complete"
							bundle.Story.TerminalEventID = step.Capture.EventID
							if !postClearSince.IsZero() {
								bundle.Story.PostClearMS = time.Since(postClearSince).Milliseconds()
							}
						}
					}
				}
				bundleRaw, _ := json.Marshal(bundle)
				if effect != "report-save" {
					path := filepath.Join(profile.Root, request.Nonce+"-evidence.json")
					hash := fmt.Sprintf("%x", sha256.Sum256(bundleRaw))
					if err := writeProbeArtifact(artifactBudget, artifactClass, path, bytes.NewReader(bundleRaw), int64(len(bundleRaw)), hash, 0400); err != nil {
						step.Reason = err.Error()
						break actions
					}
					step.Evidence = &RegistryInput{Path: path, Size: int64(len(bundleRaw)), SHA256: hash}
				}
				result, err := reportProbeEvidence(bundleRaw)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if !ordinary {
					step.Checkpoint = &result
				}
				if effect == "report-save" && (result.Status != "UNKNOWN" || len(result.Checkpoints) != checkpointNumber || result.Checkpoints[len(result.Checkpoints)-1].Warm || result.Checkpoints[len(result.Checkpoints)-1].Cold || result.Checkpoints[len(result.Checkpoints)-1].Advanced || profile.Scenario.Recipe == "" && len(result.CoveredAreas) != 0) {
					step.Reason = "save-only evidence cannot accept a paired checkpoint"
					break actions
				}
				if (effect == "report-checkpoint" || effect == "report-story") && (result.Status != "PASS" || len(result.Checkpoints) != checkpointNumber || !result.Checkpoints[len(result.Checkpoints)-1].Warm || !result.Checkpoints[len(result.Checkpoints)-1].Cold || !result.Checkpoints[len(result.Checkpoints)-1].Advanced) {
					step.Reason = "actual checkpoint evidence is incomplete or inconsistent"
					break actions
				}
				if effect == "report-checkpoint" && profile.Scenario.Recipe != "" {
					acceptedCheckpoint = checkpointNumber
					intervals, err := probeCheckpointIntervals(*profile.Seed, len(scheduledIntervals)+1, profile.Scenario.Calibration)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					scheduledIntervals = intervals
					step.ScheduledIntervals = slices.Clone(intervals)
					checkpointDue = time.Now().Add(time.Duration(intervals[len(intervals)-1]) * time.Second)
					if scenarioData.Recipes[profile.Scenario.Recipe].Alternate {
						scenarioFileIndex = 1 - scenarioFileIndex
					}
				}
				resultRaw, _ := json.Marshal(result)
				resultName := "save-report.json"
				if ordinary || effect != "report-save" || profile.Scenario.Recipe != "" {
					resultName = request.Nonce + "-report.json"
				}
				if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(profile.Root, resultName), bytes.NewReader(resultRaw), int64(len(resultRaw)), fmt.Sprintf("%x", sha256.Sum256(resultRaw)), 0600); err != nil {
					step.Reason = err.Error()
					break actions
				}
				if ordinary {
					if frameReason != "" {
						step.Reason = frameReason
					} else if result.Status != "PASS" {
						step.Reason = "ordinary frame integrity is unavailable"
					}
				}
			case "prepare":
				settings, values, err := start.checkProbeSourceSettings()
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if nativePCSX2 {
					entries, err := os.ReadDir(filepath.Dir(profile.Inputs["bios"].Path))
					if err != nil {
						step.Reason = "source BIOS companions unavailable"
						break actions
					}
					stem := strings.TrimSuffix(filepath.Base(profile.Inputs["bios"].Path), filepath.Ext(profile.Inputs["bios"].Path))
					for _, entry := range entries {
						if entry.Name() != filepath.Base(profile.Inputs["bios"].Path) && strings.EqualFold(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())), stem) {
							if _, pinned := biosCompanions[entry.Name()]; !pinned {
								step.Reason = "source BIOS companion is not pinned: " + entry.Name()
								break actions
							}
						}
					}
				}
				if err := os.Mkdir(profileDir, 0700); err != nil {
					step.Reason = "private profile already exists or cannot be created"
					break actions
				}
				ignore := []byte("*\n")
				if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(profileDir, ".gitignore"), bytes.NewReader(ignore), int64(len(ignore)), fmt.Sprintf("%x", sha256.Sum256(ignore)), 0400); err != nil {
					step.Reason = err.Error()
					break actions
				}
				for _, name := range []string{"inis", "bios", "memcards", "snaps", "logs", "sstates", "cache", "cheats", "patches", "resources", "textures", "inputprofiles", "videos", "debuggerlayouts", "debuggersettings"} {
					if err := os.MkdirAll(filepath.Join(dataRoot, name), 0700); err != nil {
						step.Reason = err.Error()
						break actions
					}
					if name == "cache" && nativePCSX2 && artifactBudget != nil {
						path := filepath.Join(dataRoot, name)
						pin, err := os.Lstat(path)
						if err == nil {
							_, _, pin, err = probeFileAuthority(path, pin, probePrivateDirectory)
						}
						if err != nil || !pin.IsDir() {
							step.Reason = "private cache parent is unavailable"
							break actions
						}
						artifactBudget.Roots[path] = pin
					}
				}
				copyRoles := []string{"settings", "bios", "card"}
				for _, role := range roleOrder {
					if strings.HasPrefix(role, "bios:") {
						copyRoles = append(copyRoles, role)
					}
				}
				for _, copyRole := range copyRoles {
					input := sourceInputs[copyRole]
					target := cardPath
					if copyRole == "settings" {
						target = filepath.Join(dataRoot, "inis", "PCSX2.ini")
					}
					if copyRole == "bios" || strings.HasPrefix(copyRole, "bios:") {
						target = filepath.Join(dataRoot, "bios", filepath.Base(input.Path))
					}
					var source io.Reader
					var sourceFile *os.File
					if copyRole == "settings" && nativePCSX2 {
						source = bytes.NewReader(settings)
						input.Size, input.SHA256 = int64(len(settings)), fmt.Sprintf("%x", sha256.Sum256(settings))
					} else {
						sourceFile, err = os.Open(input.Path)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						source = sourceFile
					}
					err = writeProbeArtifact(artifactBudget, artifactClass, target, source, input.Size, input.SHA256, 0600)
					if sourceFile != nil {
						_ = sourceFile.Close()
					}
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					if copyRole == "settings" && nativePCSX2 {
						step.Evidence = &RegistryInput{Path: target, Size: input.Size, SHA256: input.SHA256}
						if artifactBudget != nil {
							artifactBudget.NativeSettings = &ProbeNativeSettings{Prepared: artifactBudget.claims["artifact:"+target], Parent: artifactBudget.Roots[filepath.Dir(target)], Values: values, Backend: padBackend}
						}
					}
				}
			case "pad":
				// A root too long for its sockets is refused by name before the pad
				// service, so before any device, launcher or emulator, rather than
				// left to a bare bind error.
				if err := checkProbeSocketPaths(runtime.GOOS, profile.Root); err != nil {
					step.Reason = "pad service failed: " + err.Error()
					break actions
				}
				if artifactBudget != nil {
					// The ViGEm pad has no socket and no event file; it publishes only
					// pad-device.json.
					padFiles := []string{"pad-events.bin", "pad.sock"}
					if padBackend == "vigem-x360" {
						padFiles = nil
					}
					for _, name := range padFiles {
						path := filepath.Join(profile.Root, name)
						artifactBudget.NativeFiles[path] = nil
						extent := uint64(0)
						if name == "pad-events.bin" {
							extent = 64 << 20
						}
						if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{{ID: "native:" + path, Path: path, Class: probeArtifactNative, MaxFinalBytes: extent}}); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
				}
				padSpec := ProbePadSpec{Root: profile.Root, Backend: padBackend, PrivateX11: profile.PrivateX11, Native: &privateNative, BuildSHA256: profile.Program.SHA256, CleanupMS: min(profile.StopTimeoutMS, 1000)}
				if allowWarmReset {
					padSpec.WarmKeyboardBinding = table.WarmKeyboardBinding
				}
				if padBackend == "vigem-x360" {
					padSpec.ViGEmClient = *profile.Windows.ViGEmClient
				}
				if artifactBudget != nil {
					claim := ProbeArtifactClaim{ID: "artifact:" + filepath.Join(profile.Root, "pad-device.json"), Path: filepath.Join(profile.Root, "pad-device.json"), Class: probeArtifactNormal, MaxFinalBytes: 4 << 20}
					if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				if artifactBudget != nil || allowWarmReset {
					parent, err := os.Open(profile.Root)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					opened, statErr := parent.Stat()
					if statErr != nil || !os.SameFile(rootInfo, opened) {
						parent.Close()
						step.Reason = "owned pad parent changed"
						break actions
					}
					padSpec.DeviceParent, padSpec.Published, padSpec.MaxEventBytes = parent, &publishedPad, 64<<20
				}
				var removal *ProbeArtifactClaim
				if artifactBudget != nil {
					removal = &retiredPad
				}
				go serveProbePad(ctx, padSpec, padReady, padDone, removal)
				padErr := <-padReady
				if padSpec.DeviceParent != nil {
					padErr = errors.Join(padErr, padSpec.DeviceParent.Close())
				}
				if padErr != nil {
					cancel()
					_ = <-padDone
					step.Reason = "pad service failed: " + padErr.Error()
					break actions
				}
				padStarted = true
				if artifactBudget != nil {
					if err := accountProbeArtifacts(artifactBudget, probeArtifactCommit, []ProbeArtifactClaim{publishedPad}); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
			case "launch":
				if priorForcedEnd != "" {
					step.Reason = priorForcedEnd
					break actions
				}
				if transitionReleaseErr != nil {
					step.Reason = "private epoch key release is uncertain: " + transitionReleaseErr.Error()
					break actions
				}
				if frameRun != nil {
					frameRun.Ready = false
				}
				if processes.Command != nil || processes.Native != nil || len(processes.Candidates) > 0 || len(processes.Unqualified) > 0 {
					step.Reason = "a child or uncertain runtime is already owned"
					break actions
				}
				if request.Operation == "cold" || request.Operation == "cold-load" || request.Operation == "recover" {
					epoch++
					if artifactBudget != nil {
						artifactBudget.nextAudit = time.Time{} // A new epoch starts with an audit.
					}
				}
				if artifactBudget != nil {
					snapshots := filepath.Join(dataRoot, "snaps")
					if artifactBudget.SnapshotRoots[snapshots] == nil {
						pin, err := os.Lstat(snapshots)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						artifactBudget.SnapshotRoots[snapshots] = pin
					}
					if minimum, err := observeProbeStorage(artifactBudget, []string{profile.Root, snapshots, filepath.Dir(cardPath)}); err != nil || minimum < 2<<30 {
						step.Reason = fmt.Sprintf("frame sampler launch storage unavailable or below2GiB reserve: %v", err)
						frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", step.Reason
						break actions
					}
					cardPin := artifactBudget.observed[cardPath].info
					if cardPin == nil {
						step.Reason = "frame sampler lacks acknowledged private card"
						break actions
					}
					artifactBudget.NativeFiles[cardPath] = cardPin
					if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{{ID: "artifact:" + cardPath, Path: cardPath, Class: probeArtifactNormal, MaxFinalBytes: 64 << 20, ExpectedInfo: cardPin}}); err != nil {
						step.Reason = err.Error()
						break actions
					}
					nativePaths := []string{filepath.Join(profile.Root, "peer.sock"), filepath.Join(profile.Root, fmt.Sprintf("child-epoch-%d.log", epoch)), filepath.Join(profileDir, probeEmulogName)}
					playtime := filepath.Join(dataRoot, "inis", probePlaytimeFile)
					if nativePCSX2 {
						for _, name := range probeVulkanCacheFiles {
							nativePaths = append(nativePaths, filepath.Join(dataRoot, "cache", name))
						}
						nativePaths = append(nativePaths, playtime)
					}
					for _, path := range nativePaths {
						if prior := artifactBudget.NativeFiles[path]; prior != nil {
							continue
						}
						artifactBudget.NativeFiles[path] = nil
						reserveBytes := uint64(16 << 20)
						if path == playtime {
							reserveBytes = probePlaytimeRowBytes
						}
						if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{{ID: "native:" + path, Path: path, Class: probeArtifactNative, MaxFinalBytes: reserveBytes}}); err != nil {
							step.Reason = err.Error()
							break actions
						}
					}
				}
				args := slices.Clone(launchArgs)
				program := launchProgram.Path
				// Every native epoch refuses a running owner and rotates the prior log;
				// the Flatpak also asks its launcher that the app is not running.
				if nativePCSX2 {
					if err := refuseProbeNativeOwner(profile); err != nil {
						step.Reason = "source native owner already exists or is uncertain"
						break actions
					}
					if native := profile.Flatpak; native != nil {
						queryContext, queryCancel := context.WithDeadline(ctx, workTiming.bound(time.Now().Add(10*time.Second)))
						query := exec.CommandContext(queryContext, native.Launcher.Path, append(slices.Clone(native.LauncherArgs), "ps", "--columns=application")...)
						var listing bytes.Buffer
						query.Stdout = &listing
						query.Stderr = io.Discard
						queryErr := query.Run()
						queryCancel()
						if queryErr != nil || slices.Contains(strings.Fields(listing.String()), probeFlatpakAppID) {
							step.Reason = "source Flatpak app is already present or unavailable"
							break actions
						}
					}
					logPath := filepath.Join(profileDir, probeEmulogName)
					if _, err := os.Lstat(logPath); err == nil {
						if epoch < 1 || !processes.NativeExited || !processes.LauncherReaped || len(processes.Unqualified) != 0 {
							step.Reason = "epoch log rotation requires proved prior writer disposal"
							break actions
						}
						prior := filepath.Join(profileDir, fmt.Sprintf(probeEmulogArchive, epoch-1))
						if _, err := os.Lstat(prior); !os.IsNotExist(err) {
							step.Reason = "epoch log preservation target already exists"
							break actions
						}
						parentInfo, err := os.Lstat(profileDir)
						parent, openErr := openProbeDirectory(profileDir, true)
						if err != nil || openErr != nil {
							if parent != nil {
								_ = parent.Close()
							}
							step.Reason = "epoch log parent is unavailable"
							break actions
						}
						openedParent, statErr := parent.Stat()
						if statErr != nil || !parentInfo.IsDir() || runtime.GOOS != "windows" && parentInfo.Mode().Perm() != 0700 || !os.SameFile(parentInfo, openedParent) || artifactBudget != nil && (artifactBudget.Roots[profileDir] == nil || !os.SameFile(artifactBudget.Roots[profileDir], openedParent)) {
							_ = parent.Close()
							step.Reason = "epoch log parent differs from its private pin"
							break actions
						}
						if _, _, _, err := probeFileAuthority(profileDir, openedParent, probePrivateDirectory); err != nil {
							_ = parent.Close()
							step.Reason = "epoch log parent has another owner"
							break actions
						}
						file, err := openProbeFileAt(parent, filepath.Base(logPath), os.O_RDONLY, 0)
						if err != nil {
							_ = parent.Close()
							step.Reason = "epoch log cannot be opened through its pinned parent"
							break actions
						}
						info, err := file.Stat()
						if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() == 1<<63-1 || runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0 {
							_ = file.Close()
							_ = parent.Close()
							step.Reason = "epoch log is not a bounded regular file"
							break actions
						}
						_, links, _, ownerErr := probeFileAuthority(logPath, info, probeNoForeignWrites)
						if ownerErr != nil || links != 1 || artifactBudget != nil && (artifactBudget.NativeFiles[logPath] == nil || !os.SameFile(artifactBudget.NativeFiles[logPath], info)) {
							_ = file.Close()
							_ = parent.Close()
							step.Reason = "epoch log lacks its exclusive prior native inode"
							break actions
						}
						hash := sha256.New()
						count, readErr := io.Copy(hash, probeLifecycleSourceReader{io.LimitReader(file, info.Size()+1), workTiming})
						after, afterErr := file.Stat()
						closeErr := file.Close()
						if readErr != nil || afterErr != nil || closeErr != nil || count != info.Size() || !os.SameFile(info, after) || info.Size() != after.Size() || info.ModTime() != after.ModTime() || info.Mode() != after.Mode() {
							_ = parent.Close()
							step.Reason = "epoch log stable readback changed"
							break actions
						}
						digest := fmt.Sprintf("%x", hash.Sum(nil))
						archive := ProbeArtifactClaim{ID: "artifact:" + prior, Path: prior, Class: probeArtifactNormal, MaxFinalBytes: uint64(info.Size()), ExpectedInfo: after, ExpectedSHA256: digest}
						var source ProbeArtifactClaim
						if artifactBudget != nil {
							source = artifactBudget.claims["native:"+logPath]
							source.ExpectedInfo = after
							archive.MaxFinalBytes = max(archive.MaxFinalBytes, artifactBudget.held[logPath])
							if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{archive}); err != nil {
								_ = parent.Close()
								step.Reason = err.Error()
								break actions
							}
						}
						renameErr := renameProbeArtifact(parent, filepath.Base(logPath), filepath.Base(prior), after)
						if renameErr == nil {
							renameErr = parent.Sync()
						}
						parentCloseErr := parent.Close()
						archived, archiveErr := os.Lstat(prior)
						_, absentErr := os.Lstat(logPath)
						currentParent, parentErr := os.Lstat(profileDir)
						if renameErr != nil || parentCloseErr != nil || archiveErr != nil || !os.IsNotExist(absentErr) || parentErr != nil || !os.SameFile(openedParent, currentParent) || !os.SameFile(after, archived) || after.Size() != archived.Size() || after.ModTime() != archived.ModTime() || after.Mode() != archived.Mode() {
							step.Reason = fmt.Sprintf("epoch log no-replace rotation or parent durability is unknown: %v", errors.Join(renameErr, parentCloseErr))
							break actions
						}
						_, links, archived, ownerErr = probeFileAuthority(prior, archived, probeNoForeignWrites)
						_, _, _, parentOwnerErr := probeFileAuthority(profileDir, currentParent, probePrivateDirectory)
						if ownerErr != nil || links != 1 || parentOwnerErr != nil {
							step.Reason = "epoch log archive ownership changed"
							break actions
						}
						archive.ExpectedInfo = archived
						if artifactBudget != nil {
							if err := accountProbeArtifacts(artifactBudget, probeArtifactRotate, []ProbeArtifactClaim{source, archive}); err != nil {
								step.Reason = err.Error()
								break actions
							}
						}
						step.Evidence = &RegistryInput{Path: prior, Size: archived.Size(), SHA256: digest}
					} else if !os.IsNotExist(err) {
						step.Reason = "epoch log identity unavailable"
						break actions
					}
					program, args = launchProgram.Path, slices.Clone(launchArgs)
				}
				processes = ProbeLifecycleProcesses{Epoch: epoch, Budget: artifactBudget, ArtifactClass: artifactClass}
				processes.Command = exec.Command(program, args...)
				processes.Command.Env = append(os.Environ(), "DOKAPON_PROBE_SESSION_ROOT="+profile.Root)
				if profile.PrivateX11 != nil {
					processes.Command.Env = nil
					for _, entry := range os.Environ() {
						key, _, _ := strings.Cut(entry, "=")
						switch key {
						case "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM":
						default:
							processes.Command.Env = append(processes.Command.Env, entry)
						}
					}
					processes.Command.Env = append(processes.Command.Env, "DOKAPON_PROBE_SESSION_ROOT="+profile.Root, "DISPLAY="+profile.PrivateX11.Display, "XAUTHORITY="+profile.PrivateX11.Authority.Path, "QT_QPA_PLATFORM=xcb")
				}
				if nativePCSX2 && artifactBudget != nil && artifactBudget.NativeSettings != nil && !artifactBudget.NativeSettings.Armed {
					settings := artifactBudget.NativeSettings
					claim := settings.Prepared
					claim.MaxFinalBytes = 1 << 20
					if err := accountProbeArtifacts(artifactBudget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				log, err := os.OpenFile(filepath.Join(profile.Root, fmt.Sprintf("child-epoch-%d.log", epoch)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					processes.Command = nil
					step.Reason = err.Error()
					break actions
				}
				processes.Command.Stdout, processes.Command.Stderr = log, log
				if workTiming.expired(time.Now()) {
					_ = log.Close()
					processes.Command = nil
					step.Reason = probeControllerCutoff
					break actions
				}
				if err := startProbeProcess(&processes, profile.Flatpak != nil); err != nil {
					_ = log.Close()
					processes.Command = nil
					step.Reason = "child launch failed: " + err.Error()
					break actions
				}
				_ = log.Close()
				if nativePCSX2 && artifactBudget != nil && artifactBudget.NativeSettings != nil {
					artifactBudget.NativeSettings.Armed = true
				}
				processes.Launched = true
				cardFlushPending = true
				processes.BootstrapPending = true
				readyDeadline = time.Now().Add(time.Duration(profile.ReadyTimeoutMS) * time.Millisecond)
				var observed ProbeProcessRecord
				for time.Now().Before(readyDeadline) {
					if profile.Flatpak == nil {
						observed, err = observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child", Root: profile.Root, Process: processes.Command.Process}, processes.Command.Process.Pid, nil, profile.Program.SHA256)
						if err == nil && slices.Equal(observed.Cmdline, processes.Command.Args) {
							processes.Launcher = &observed
							break
						}
					} else {
						launcher, observeErr := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_launcher", Root: profile.Root}, processes.Command.Process.Pid, nil, "")
						if observeErr == nil || launcher.PID == processes.Command.Process.Pid && launcher.Starttime > 0 && (launcher.State == "Z" || launcher.State == "X") {
							processes.Launcher = &launcher
						}
						if processes.Launcher != nil {
							processes.Candidates, processes.Unqualified, err = selectProbeProcesses(ProbeMemoryRuntime{PINESlot: pineSlot}, nil, profile.Program.SHA256, nativeArgs, processes.Launcher.Starttime)
							if err == nil && len(processes.Candidates) == 1 && len(processes.Unqualified) == 0 {
								observed = processes.Candidates[0]
								processes.Candidates = nil
								break
							}
						}
					}
					if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				if observed.PID < 1 || profile.Flatpak == nil && (err != nil || !slices.Equal(observed.Cmdline, processes.Command.Args)) {
					step.Reason = "launched emulator identity is not uniquely qualified"
					break actions
				}
				observed.Session, observed.Profile, observed.ISO, observed.ISOSHA256 = profile.Session, profileDir, profile.Inputs["iso"].Path, profile.Inputs["iso"].SHA256
				currentEpoch := epoch
				observed.Epoch = &currentEpoch
				processes.Native = &observed
				step.Owned, step.Epoch = processes.Native, epoch
				if profile.Flatpak != nil {
					step.Launcher = processes.Launcher
				}

			case "verify", "verify-warm", "await-notice", "verify-notice", "quiescent", "status-running", "status-paused", "watch-progress":
				if processes.Native == nil {
					step.Reason = "no owned child for observation"
					break actions
				}
				deadline := time.Now().Add(time.Duration(profile.ReadyTimeoutMS) * time.Millisecond)
				if effect == "verify" {
					deadline = readyDeadline
				}
				quietSince := time.Now()
				lastCard := ""
				if effect == "quiescent" {
					// Explicit Go profile timing, not source60s/1s quiescence parity.
					deadline = time.Now().Add(time.Duration(profile.QuietMS+profile.ReadyTimeoutMS) * time.Millisecond)
				}
				statusOnly := effect == "status-running" || effect == "status-paused"
				afterToggle := index > 0 && action.Effects[index-1] == "toggle-pause"
				wait, takeover := probeAcquisitionWindow(action.Effects)
				acquisitionObservation := statusOnly && acquisitionMiss == "" && !acquisitionDeadline.IsZero() && wait >= 0 && index > wait && index < takeover
				watch := effect == "watch-progress"
				pollLimit := int(^uint(0) >> 1)
				if statusOnly {
					pollLimit = table.StatusPolls
					if !afterToggle {
						pollLimit = 1
					}
					deadline = time.Now().Add(time.Duration(table.StatusPolls*table.StatusPollMS+profile.ReadyTimeoutMS) * time.Millisecond)
				}
				if watch {
					pollLimit = profile.Policy.MaxPolls
					deadline = time.Now().Add(time.Duration(profile.Policy.PollMS*pollLimit+profile.ReadyTimeoutMS) * time.Millisecond)
				}
				var watchState ProbeWatchState
				// zoneSet holds the zone tripwire's reads, both guards and then
				// the policy's words, each one aligned 32-bit read (MsgRead32).
				// They follow the watch reads in every poll but stay out of the
				// memory report, whose source hash covers only the legacy watch
				// reads (zone credit plan 3c). Opcode 2 is the PINE 32-bit read; the
				// code has no named constant for it. The step's zone summary is
				// settled before its first poll, so it starts unknown.
				var zoneSet []ProbeMemoryRequest
				if watch && profile.Policy.Zone != nil {
					step.Zone = &ProbeZoneStep{}
					step.Zone.settle()
					zone := profile.Policy.Zone
					for _, word := range slices.Concat(zone.Guards[:], zone.Words) {
						opcode, address := uint8(2), word.Address
						zoneSet = append(zoneSet, ProbeMemoryRequest{ID: fmt.Sprintf("zone 0x%08x", address), Opcode: &opcode, Address: &address})
					}
				}
				// retryPINE waits out one backoff step (counted in pine_retries) and
				// returns the refusal once the window is spent or the wait would pass
				// the step deadline, which also stops a watch. A watch retries any PINE
				// failure, a status or verify read only a timeout; a good exchange
				// resets the window (resetPINE).
				pineWindow, pineRefusal := probeWatchPINEWindow, probePINEUnreachable
				if !watch {
					pineWindow, pineRefusal = probeObservationPINEWindow, probeObservationPINEUnreachable
				}
				var pineFailedSince time.Time
				pineRetries := 0
				resetPINE := func() { pineFailedSince, pineRetries = time.Time{}, 0 }
				retryPINE := func(cause error) string {
					if pineFailedSince.IsZero() {
						pineFailedSince = time.Now()
					}
					backoff := min(time.Duration(2*(pineRetries+1))*time.Second, probePINEBackoffCap)
					windowSpent := time.Since(pineFailedSince) >= pineWindow
					pastDeadline := time.Now().Add(backoff).After(deadline)
					if windowSpent || pastDeadline {
						return pineRefusal + ": " + cause.Error()
					}
					pineRetries++
					step.PINERetries++
					if err := waitProbeFrame(profile, &journal, frameRun, backoff); err != nil {
						return err.Error()
					}
					return ""
				}
				verified := false
				verifyStarted := time.Now()
				launchStatusReady := false
				// The smoke's warm reset starts and ends on a boot screen (608 or
				// 588), so a boot width alone proves nothing: the reset counts only
				// after the reboot's cleared mode word (0) is read. Every measured
				// reset read 0 for 5.9 to 8.7 s from 0.1 to 0.5 s after the tap, and
				// no screen change without a reset did (measurements.md, 2026-12-18).
				resetSeen := effect != "verify-warm" || !smoke
				for polls := 0; polls < pollLimit && time.Now().Before(deadline); polls++ {
					if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child", Root: profile.Root}, processes.Native.PID, processes.Native, profile.Program.SHA256); err != nil {
						var exited *probeExitedError
						if errors.As(err, &exited) {
							processes.Exits = append(processes.Exits, exited.Exit)
						}
						step.Reason = err.Error()
						break actions
					}
					if nativePCSX2 && processes.Startup == nil {
						logPath := filepath.Join(profileDir, probeEmulogName)
						info, statErr := os.Lstat(logPath)
						if os.IsNotExist(statErr) {
							if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
							continue
						}
						resolved, resolveErr := filepath.EvalSymlinks(logPath)
						if statErr != nil || resolveErr != nil || resolved != logPath || !info.Mode().IsRegular() {
							step.Reason = "current epoch startup log identity differs"
							break actions
						}
						logFile, openErr := os.Open(logPath)
						if openErr != nil {
							step.Reason = openErr.Error()
							break actions
						}
						opened, fileErr := logFile.Stat()
						if fileErr != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
							_ = logFile.Close()
							step.Reason = "startup log handle identity changed"
							break actions
						}
						logBytes, readErr := io.ReadAll(io.LimitReader(logFile, (4<<20)+1))
						after, afterErr := logFile.Stat()
						_ = logFile.Close()
						current, currentErr := os.Lstat(logPath)
						if readErr != nil || afterErr != nil || currentErr != nil || !os.SameFile(opened, current) || after.Size() < opened.Size() || len(logBytes) > 4<<20 {
							step.Reason = "startup log prefix identity or capacity changed"
							break actions
						}
						lastLine := bytes.LastIndexByte(logBytes, '\n')
						if lastLine < 0 {
							if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
							continue
						}
						logBytes = logBytes[:lastLine+1]
						paths, complete, startupErr := validateProbeStartup(logBytes, dataRoot)
						if startupErr != nil {
							step.Reason = startupErr.Error()
							break actions
						}
						if !complete {
							if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
							continue
						}
						snapshot := filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.log", epoch))
						logSHA := fmt.Sprintf("%x", sha256.Sum256(logBytes))
						if err := writeProbeArtifact(artifactBudget, artifactClass, snapshot, bytes.NewReader(logBytes), int64(len(logBytes)), logSHA, 0400); err != nil {
							step.Reason = err.Error()
							break actions
						}
						facts, _ := json.Marshal(ProbeStartupFacts{Epoch: epoch, Native: *processes.Native, Launcher: processes.Launcher, Directories: paths, Log: RegistryInput{Path: snapshot, Size: int64(len(logBytes)), SHA256: logSHA}})
						path := filepath.Join(profile.Root, fmt.Sprintf("startup-epoch-%d.json", epoch))
						digest := fmt.Sprintf("%x", sha256.Sum256(facts))
						if err := writeProbeArtifact(artifactBudget, artifactClass, path, bytes.NewReader(facts), int64(len(facts)), digest, 0400); err != nil {
							step.Reason = err.Error()
							break actions
						}
						processes.Startup = &RegistryInput{Path: path, Size: int64(len(facts)), SHA256: digest}
					}
					step.Startup = processes.Startup
					pinePath := filepath.Join(profile.Root, "peer.sock")
					var peerSocket os.FileInfo
					if processes.Native.Windows == nil && processes.Native.PINESocket == "" {
						peerSocket, err = os.Lstat(pinePath)
						if err != nil || peerSocket.Mode()&os.ModeSocket == 0 {
							if effect == "verify" && step.LaunchVerifyAttempts > 0 {
								step.Reason = "owned PINE endpoint identity unavailable after launch status"
								break actions
							}
							if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
								step.Reason = err.Error()
								break actions
							}
							continue
						}
					}
					connection, err := connectProbePINE(ProbeMemoryRuntime{Root: profile.Root, Provenance: "owned_go"}, *processes.Native, profile.Program.SHA256, 100*time.Millisecond)
					if err != nil {
						if errors.Is(err, errProbePINEPeer) {
							step.Reason = "PINE peer is not the owned child"
							break actions
						}
						var op *net.OpError
						if !errors.As(err, &op) || op.Op != "dial" {
							step.Reason = "PINE peer identity unavailable"
							break actions
						}
						if effect == "verify" && step.LaunchVerifyAttempts > 0 {
							step.Reason = "owned PINE endpoint dial failed after launch status"
							break actions
						}
						if watch {
							if reason := retryPINE(err); reason != "" {
								step.Reason = reason
								break actions
							}
							polls-- // A retry is not a watch poll.
							continue
						}
						if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						continue
					}
					_ = connection.SetDeadline(time.Now().Add(100 * time.Millisecond))
					if peerSocket != nil {
						current, statErr := os.Lstat(pinePath)
						if statErr != nil || !os.SameFile(peerSocket, current) {
							_ = connection.Close()
							step.Reason = "PINE socket identity changed during owned peer admission"
							break actions
						}
						processes.PeerSocket = peerSocket
					}
					status, err := exchangeProbeFrame(connection, []byte{5, 0, 0, 0, 15}, 9)
					if err == nil && effect == "verify" {
						vmStatus := binary.LittleEndian.Uint32(status[5:])
						step.LaunchVerifyAttempts++
						value := vmStatus
						step.LaunchVerifyStatus = &value
						step.LaunchVerifyElapsedMS = time.Since(verifyStarted).Milliseconds()
						launchStatusReady = vmStatus == 0
						if vmStatus != 0 {
							resetPINE() // The whole exchange of this poll, its status, answered.
							_ = connection.Close()
							wait := min(time.Duration(table.StatusPollMS)*time.Millisecond, time.Until(deadline))
							if wait > 0 {
								if err := waitProbeFrame(profile, &journal, frameRun, wait); err != nil {
									step.Reason = err.Error()
									break actions
								}
							}
							continue
						}
					}
					readSet := table.WatchReads[:1]
					if watch {
						readSet = table.WatchReads
					}
					if statusOnly {
						readSet = nil
						wanted := uint32(0)
						if effect == "status-paused" {
							wanted = 1
						}
						if acquisitionObservation && err == nil && binary.LittleEndian.Uint32(status[5:]) == wanted {
							// Diagnostic reads never replace the original candidate's
							// nine-field qualification or grant any write authority.
							for _, read := range table.WatchReads {
								if read.ID == "current" || read.ID == "board_handle" || read.ID == "board_cursor" {
									readSet = append(readSet, read)
								}
							}
						}
					}
					readMap := map[string]ProbeMemoryRequest{}
					payloads := map[string][]byte{}
					values := map[string]uint64{}
					memory := ProbeMemoryReport{Version: 1, SourceSHA256: table.WatchSourceSHA256, BuildSHA256: profile.Program.SHA256, Session: profile.Session, Epoch: epoch, ISOSHA256: profile.Inputs["iso"].SHA256, Provenance: "go-owned-lifecycle-v1", ProcessGuarded: true, Observations: []ProbeMemoryObservation{}, Decoded: []ProbeMemoryDecoded{}, Limits: "Actual owned Go-child finite reads; not legacy admission or gameplay/coverage acceptance."}
					decoders := []ProbeMemoryDecoder{}
					var zoneReads []ProbeHexWord // guards, then words; nil without a zone policy
					readStarted := time.Now()
					for index, read := range slices.Concat(readSet, zoneSet) {
						if err != nil {
							break
						}
						requestData := []byte{9, 0, 0, 0, *read.Opcode, 0, 0, 0, 0}
						binary.LittleEndian.PutUint32(requestData[5:], *read.Address)
						var reply []byte
						reply, err = exchangeProbeFrame(connection, requestData, 5+1<<*read.Opcode)
						zoneRead := index >= len(readSet)
						if err != nil {
							if zoneRead {
								// Named, so an unreadable zone address is not a bare
								// PINE failure in the step reason.
								err = fmt.Errorf("zone read at 0x%08x: %w", *read.Address, err)
							}
							break
						}
						if zoneRead {
							zoneReads = append(zoneReads, ProbeHexWord(binary.LittleEndian.Uint32(reply[5:])))
							continue
						}
						var padded [8]byte
						copy(padded[:], reply[5:])
						value := binary.LittleEndian.Uint64(padded[:])
						readMap[read.ID], payloads[read.ID], values[read.ID] = read, reply[5:], value
						memory.Observations = append(memory.Observations, ProbeMemoryObservation{ID: read.ID, RequestHex: fmt.Sprintf("%x", requestData), ReplyHex: fmt.Sprintf("%x", reply), Value: value})
						decoders = append(decoders, ProbeMemoryDecoder{ID: read.ID, Kind: "scalar", Requests: []string{read.ID}})
					}
					readEnded := time.Now()
					_ = connection.Close()
					// A status or verify read retries only a timeout: a refused or
					// malformed reply, or a wrong answer, still ends the step.
					observationRead := statusOnly || effect == "verify"
					retryable := watch || observationRead && probePINETimedOut(err)
					if err != nil && retryable {
						if reason := retryPINE(err); reason != "" {
							step.Reason = reason
							break actions
						}
						polls-- // A retry is not a poll.
						continue
					}
					resetPINE()
					if err != nil {
						if observationRead {
							step.Reason = "owned observation failed: " + err.Error()
							break actions
						}
						if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						continue
					}
					vmStatus := binary.LittleEndian.Uint32(status[5:])
					if statusOnly {
						wanted := uint32(0)
						if effect == "status-paused" {
							wanted = 1
						}
						if !afterToggle {
							value := vmStatus
							step.VMStatusBefore = &value
						} else {
							value := vmStatus
							step.VMStatusAfter = &value
						}
						if vmStatus == wanted {
							if acquisitionObservation {
								origin := acquisitionDeadline.Add(-time.Duration(profile.Scenario.WaitTimeoutMS) * time.Millisecond)
								pendingRow.Details, _ = json.Marshal(map[string]any{
									"memory": memory,
									"acquisition_handoff": map[string]any{
										"candidate_attempt": effectVisits[wait], "epoch": epoch,
										"clock":         "nanoseconds since original acquisition watch start; monotonic",
										"phase":         effect,
										"scope":         "three headers after verified status; not whole UI or an instantaneous snapshot",
										"read_start_ns": readStarted.Sub(origin).Nanoseconds(),
										"read_end_ns":   readEnded.Sub(origin).Nanoseconds(),
									},
								})
							}
							if wanted == 0 && afterToggle && frameRun != nil {
								frameRun.OrdinaryCaptureInhibited = false
							}
							verified = true
							break
						}
						if !afterToggle || vmStatus != 1-wanted {
							step.Reason = "unexpected VM status during guarded toggle"
							break actions
						}
						if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(table.StatusPollMS)*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						continue
					}
					if vmStatus != 0 && smoke && effect == "verify-warm" {
						// The reset reports status 2 for up to 0.9 s after the tap
						// (measurements.md); the reboot is still to be read.
						if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						continue
					}
					if vmStatus != 0 {
						step.Reason = "owned VM is not running"
						break actions
					}
					if watch {
						memory.Decoded, err = decodeProbeMemory(readMap, payloads, values, decoders)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						step.Memory = &memory
						step.Samples++
						if !gameplayStarted && profile.Seed != nil && values["story"] >= 1 && values["story"] <= 49 {
							calibration := profile.Scenario != nil && profile.Scenario.Calibration
							intervals, err := probeCheckpointIntervals(*profile.Seed, len(scheduledIntervals)+1, calibration)
							if err != nil || !slices.Equal(intervals[:len(scheduledIntervals)], scheduledIntervals) {
								step.Reason = "checkpoint schedule prefix differs"
								break actions
							}
							scheduledIntervals = intervals
							gameplayStarted = true
							if profile.Scenario != nil && profile.Scenario.Recipe != "" {
								checkpointDue = time.Now().Add(time.Duration(intervals[len(intervals)-1]) * time.Second)
							}
						}
						step.ScheduledIntervals = slices.Clone(scheduledIntervals)
						sample := ProbeWatchSample{At: readEnded, Story: values["story"], Mode: values["mode"]}
						for _, id := range table.ProgressOrder {
							value := values[id]
							if id == "week" {
								value++
							}
							sample.Progress = append(sample.Progress, value)
						}
						for player := range 4 {
							sample.Controls = append(sample.Controls, values[fmt.Sprintf("p%d-control", player)])
						}
						if zoneReads != nil {
							sample.ZoneGuards, sample.Zone = [2]ProbeHexWord(zoneReads[:2]), zoneReads[2:]
						}
						verdict := decideProbeWatch(watchState, sample, *profile.Policy, table.CampaignFinale)
						// Every judged poll is recorded first, an invalid one
						// included, so a step that ends below never reads clean.
						// A TRIPPED verdict is the step's outcome from here on, so
						// a failed journal write below still ends it as a trip;
						// the step itself ends once this poll's events are written.
						if step.Zone != nil {
							step.Zone.record(sample, verdict)
						}
						if verdict.Outcome == "TRIPPED" {
							step.WatchOutcome = "TRIPPED"
						}
						if verdict.ZoneInvalid {
							step.Reason = "zone reads do not match the zone policy"
							break actions
						}
						watchState = verdict.State
						step.Repeated = watchState.Repeated
						step.Warning = step.Warning || verdict.Warning
						// The trip is journaled before the progress event and the
						// outcome switch, whatever stop_on_trip says, from this
						// poll's own reads; a failed write ends the step on either
						// image (zone credit plan 3d, N6).
						if len(verdict.Trips) > 0 {
							tripEvent, _ := json.Marshal(map[string]any{"event": "go-zone-tripwire", "event_id": len(journal.Events) + 1, "time": readEnded.UTC().Format(time.RFC3339Nano), "epoch": epoch, "trips": verdict.Trips, "guards": sample.ZoneGuards, "words": sample.Zone, "stop_on_trip": profile.Policy.Zone.StopOnTrip})
							if _, err := publishProbeEvent(profile.Root, &journal, tripEvent); err != nil {
								step.Reason = err.Error()
								break actions
							}
						}
						if len(verdict.Reflip) > 0 {
							connection, err := connectProbePINE(ProbeMemoryRuntime{Root: profile.Root, Provenance: "owned_go"}, *processes.Native, profile.Program.SHA256, time.Second)
							if err != nil {
								step.Reason = "re-flip PINE peer unavailable: " + err.Error()
								break actions
							}
							_ = connection.SetDeadline(time.Now().Add(time.Second))
							for _, player := range verdict.Reflip {
								if err = writeProbeControl(connection, scenarioData.ControlBase+uint32(player)*scenarioData.Stride, 1); err != nil {
									break
								}
							}
							_ = connection.Close()
							if err != nil {
								step.Reason = "re-flip control write failed: " + err.Error()
								break actions
							}
							step.Reflips += len(verdict.Reflip)
						}
						progress := map[string]any{"event": "go-watch-progress", "event_id": len(journal.Events) + 1, "time": readEnded.UTC().Format(time.RFC3339Nano), "epoch": epoch, "story": sample.Story, "week": values["week"] + 1, "mode": fmt.Sprintf("0x%x", sample.Mode), "controls": sample.Controls, "progress": sample.Progress, "repeat": watchState.Repeated, "stall": verdict.Warning, "holding": verdict.Holding, "reflipped": verdict.Reflip, "outcome": verdict.Outcome}
						if step.Zone != nil {
							// Each compared poll keeps the raw reads of its rising
							// words, so a poll that raised a floor stays visible.
							progress["zone_checked"], progress["zone_guard_lost"] = verdict.ZoneChecked, verdict.ZoneGuardLost
							if verdict.ZoneChecked {
								rising := []ProbeZoneRisingRead{}
								for index, word := range profile.Policy.Zone.Words {
									if word.Rises {
										rising = append(rising, ProbeZoneRisingRead{Address: ProbeHexWord(word.Address), Read: sample.Zone[index]})
									}
								}
								progress["zone_rising"] = rising
							}
						}
						progressEvent, _ := json.Marshal(progress)
						if _, err := publishProbeEvent(profile.Root, &journal, progressEvent); err != nil {
							step.Reason = err.Error()
							break actions
						}
						// A trip ends the step first, once this poll's events are
						// written: before the skip budget and the outcome switch.
						if verdict.Outcome == "TRIPPED" {
							step.Reason = "zone tripwire"
							break actions
						}
						skip := ""
						switch {
						case values["current"] > 3:
							skip = "invalid current player"
						case values["mode"] != 0x1b0:
							skip = "event or combat instead of board menu"
						case values["board_options"] != 5:
							skip = "unsupported board menu"
						case values["board_handle"] != 1 || values["board_cursor"] != 0:
							skip = "board Move selection inactive"
						}
						if skip != "" && !skipReasons[skip] {
							if len(skipReasons) >= profile.Policy.MaxDistinctSkips {
								step.Reason = "explicit Go skip budget exhausted"
								break actions
							}
							skipReasons[skip] = true
							step.Skips = append(step.Skips, skip)
						}
						switch verdict.Outcome {
						case "STALLED":
							step.WatchOutcome = "STALLED"
							step.Reason = "progress stalled"
							break actions
						case "TARGET", "FINALE":
							step.WatchOutcome = verdict.Outcome
							verified = true
						}
						if verified {
							break
						}
						if polls+1 == pollLimit {
							step.WatchOutcome = "OBSERVED"
							verified = true
							break
						}
						if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(profile.Policy.PollMS)*time.Millisecond); err != nil {
							step.Reason = err.Error()
							break actions
						}
						continue
					}
					width := values["mode"]
					if effect == "quiescent" {
						wantedWidths := []uint64{0x2e0}
						if request.Operation == "cold-load" {
							wantedWidths = []uint64{0x1b0}
						}
						// The smoke never reaches the saved-card UI, so its warm
						// resets from a boot screen; cold-load never does.
						if smoke && request.Operation == "warm" {
							wantedWidths = append(wantedWidths, table.WarmWidths...)
						}
						if !slices.Contains(wantedWidths, width) {
							step.Reason = "warm reset requires the saved-card UI"
							break actions
						}
						if scenarioSaved != nil {
							ui, err := readProbeUI(scenarioUIPlan(""), scenarioRuntime)
							if err != nil || ui.Headers["mc_dialog"] != 0 || !reflect.DeepEqual(ui.Saved, *scenarioSaved) {
								step.Reason = "source held card-quiescence owner changed"
								break actions
							}
							if request.Operation == "cold-load" {
								if ui.Headers["current"] != uint64(scenarioActor) || *ui.Saved.Players[scenarioActor].Control != 0 {
									step.Reason = "cold quiescence lost human turn"
									break actions
								}
							} else {
								matched := false
								for _, widget := range ui.Widgets {
									if uint64(widget.Index) == ui.Headers["file_widget"] && widget.Selection != nil && *widget.Selection == uint64(checkpointFileIndex) && !widget.Unsupported {
										matched = true
									}
								}
								if ui.Headers["save_kind"] != 1 || !matched {
									step.Reason = "warm quiescence lost File2 owner"
									if profile.Scenario.Recipe != "" {
										step.Reason = "warm quiescence lost declared game-file owner"
									}
									break actions
								}
							}
							step.UI = &ui
						}
						data, err := readInput(cardPath, 64<<20)
						if err != nil {
							step.Reason = err.Error()
							break actions
						}
						digest := fmt.Sprintf("%x", sha256.Sum256(data))
						if digest != lastCard {
							lastCard = digest
							quietSince = time.Now()
						}
						if time.Since(quietSince) >= time.Duration(profile.QuietMS)*time.Millisecond {
							step.CardBefore = digest
							value := width
							step.WidthBefore = &value
							verified = true
							break
						}
					} else {
						resetSeen = resetSeen || width == 0
						accepted := resetSeen && slices.Contains(table.WarmWidths, width)
						switch effect {
						case "await-notice":
							accepted = width == table.NoticeWidth
						case "verify-notice":
							accepted = width == table.NoticeClearedWidth
						}
						if accepted {
							value := width
							step.WidthAfter = &value
							if effect != "verify" && frameRun != nil {
								frameRun.OrdinaryCaptureInhibited = false
							}
							verified = true
							break
						}
					}
					if err := waitProbeFrame(profile, &journal, frameRun, 10*time.Millisecond); err != nil {
						step.Reason = err.Error()
						break actions
					}
				}
				if !verified {
					if effect == "verify" && !launchStatusReady && step.LaunchVerifyAttempts > 0 {
						step.LaunchVerifyElapsedMS = time.Since(verifyStarted).Milliseconds()
						step.Reason = "owned VM status did not reach running before launch ready deadline"
					} else {
						step.Reason = "owned boot/quiescence observation timed out"
					}
					break actions
				}
			case "reset", "toggle-pause", "tap-notice":
				if processes.Native == nil {
					step.Reason = "warm reset has no owned child"
					break actions
				}
				if _, err := observeProbeProcess(ProbeMemoryRuntime{Provenance: "owned_child", Root: profile.Root}, processes.Native.PID, processes.Native, profile.Program.SHA256); err != nil {
					step.Reason = err.Error()
					break actions
				}
				if effect == "toggle-pause" && acquisitionMiss == "" && profile.Scenario != nil && index+1 < len(action.Effects) && action.Effects[index+1] == "status-paused" {
					needed, held := probeAcquisitionReceiptReserve(action.Effects, table.Actions["stop"].Effects, index, profile.Requests[requestIndex+1:], scenarioData.Rows[profile.Scenario.ID])
					if held {
						// A real candidate can consume durable receipts; idle polls cannot.
						existing, err := os.ReadDir(receiptDir)
						if err != nil {
							step.Reason = "board acquisition receipt census failed"
							break actions
						}
						if len(existing)+needed > probeLifecycleReceiptCap {
							step.Reason = "board acquisition receipt reserve exhausted"
							break actions
						}
					}
				}
				if effect == "reset" && padBackend == "private-x11" {
					if !allowWarmReset || publishedPad.ExpectedInfo == nil || publishedPad.ExpectedSHA256 == "" {
						step.Reason = "warm reset lacks its written keyboard recipe"
						break actions
					}
					step.Evidence = &RegistryInput{Path: publishedPad.Path, Size: int64(publishedPad.MaxFinalBytes), SHA256: publishedPad.ExpectedSHA256}
				}
				connection, err := dialProbePad(profile.Root, time.Second)
				if err != nil {
					step.Reason = "owned pad unavailable"
					break actions
				}
				_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
				command, settle := table.WarmCommand, table.WarmSettleMS
				if frameRun != nil {
					// Renderer transitions must not race the ordinary F8 sampler.
					frameRun.OrdinaryCaptureInhibited = true
				}
				switch effect {
				case "toggle-pause": // dupe:allow the built-in effect name, as in the action table
					command, settle = table.PauseCommand, table.PauseSettleMS
				case "tap-notice":
					// verify-notice polls for the cleared notice itself.
					command, settle = table.NoticeCommand, 0
				}
				submitStarted := time.Now()
				if workTiming.expired(submitStarted) {
					_ = connection.Close()
					step.Reason = probeControllerCutoff
					break actions
				}
				_, sendErr := io.Copy(connection, strings.NewReader(command))
				_ = connection.CloseWrite()
				submitEnded := time.Now()
				ackStarted := submitEnded
				ack, ackErr := io.ReadAll(io.LimitReader(connection, 257))
				ackEnded := time.Now()
				_ = connection.Close()
				if sendErr != nil || ackErr != nil || strings.TrimSpace(string(ack)) != "ok" {
					step.Reason = "warm reset effect is ambiguous"
					break actions
				}
				if workTiming != nil {
					acknowledged = append(acknowledged, ProbeInputAcknowledgement{EffectID: effectBase, Command: command, At: ackEnded.UTC()})
				}
				wait, takeover := probeAcquisitionWindow(action.Effects)
				if effect == "toggle-pause" && acquisitionMiss == "" && !acquisitionDeadline.IsZero() && wait >= 0 && index > wait && index < takeover {
					origin := acquisitionDeadline.Add(-time.Duration(profile.Scenario.WaitTimeoutMS) * time.Millisecond)
					pendingRow.Details, _ = json.Marshal(map[string]any{"acquisition_handoff": map[string]any{
						"candidate_attempt": effectVisits[wait], "epoch": epoch,
						"clock":           "nanoseconds since original acquisition watch start; monotonic",
						"phase":           "pause-client",
						"scope":           "client submission and ACK only; no XTEST dispatch timestamp; read-to-submit gap is unobserved",
						"submit_start_ns": submitStarted.Sub(origin).Nanoseconds(),
						"submit_end_ns":   submitEnded.Sub(origin).Nanoseconds(),
						"ack_start_ns":    ackStarted.Sub(origin).Nanoseconds(),
						"ack_end_ns":      ackEnded.Sub(origin).Nanoseconds(),
					}})
				}
				if err := waitProbeFrame(profile, &journal, frameRun, time.Duration(settle)*time.Millisecond); err != nil {
					step.Reason = err.Error()
					break actions
				}
			case "terminate":
				processes.ArtifactClass = artifactClass
				if frameRun != nil {
					frameRun.Ready = false
				}
				if padBackend == "private-x11" && padStarted {
					preservePad := request.Operation == "cold"
					if request.Operation == "stop" && requestIndex+1 < len(profile.Requests) && readFailure && !ambiguousFailure && profile.Policy != nil && recoveryAttempts < profile.Policy.MaxRecoveries && (frameRun == nil || frameRun.Summary.Failure == "") {
						next := profile.Requests[requestIndex+1]
						parts := probeLifecycleNonce.FindStringSubmatch(next.Nonce)
						if next.Operation == "recover" && next.Phase == "requested" && next.Session == profile.Session && len(parts) == 3 && parts[2] == "recover" {
							nextOrdinal, parseErr := strconv.ParseUint(parts[1], 10, 64)
							preservePad = parseErr == nil && nextOrdinal > ordinal
						}
					}
					if preservePad {
						bound := privateNative.Load()
						if bound == nil || processes.Native == nil || !reflect.DeepEqual(*bound, *processes.Native) {
							transitionReleaseErr = fmt.Errorf("private epoch transition lacks its bound old target")
						} else {
							connection, err := dialProbePad(profile.Root, time.Second)
							if err != nil {
								transitionReleaseErr = fmt.Errorf("private epoch release service is unavailable: %w", err)
							} else {
								_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
								_, sendErr := io.Copy(connection, strings.NewReader("releaseall"))
								if sendErr == nil {
									sendErr = connection.CloseWrite()
								}
								ack, ackErr := io.ReadAll(io.LimitReader(connection, 257))
								_ = connection.Close()
								if sendErr != nil || ackErr != nil || string(ack) != "ok\n" {
									transitionReleaseErr = fmt.Errorf("private epoch release acknowledgement is unknown")
								}
							}
						}
						preservePad = transitionReleaseErr == nil
						if preservePad {
							// Keep IDs and the socket grant, with no input target
							// during the gap between proven native epochs.
							privateNative.Store(nil)
						}
					}
					if !preservePad {
						// An attempted stop still disposes its exact owned processes
						// after uncertain input release; it never admits recovery.
						cancel()
						if err := <-padDone; err != nil {
							runErr = errors.Join(runErr, fmt.Errorf("private keyboard release is uncertain: %w", err))
						}
						padStarted = false
						privateNative.Store(nil)
					}
				}
				if processes.Native != nil {
					data, err := readInput(cardPath, 64<<20)
					if err != nil {
						step.Reason = err.Error()
						break actions
					}
					step.CardBefore = fmt.Sprintf("%x", sha256.Sum256(data))
				}
				processes.BootstrapPending = false
				var err error
				var retirement *ProbeArtifactClaim
				if !padStarted {
					retirement = &retiredPad
				}
				step.ExitedBeforeStop, err = terminateProbeProcesses(&processes, stopRuntime, profile.Program.SHA256, time.Duration(profile.StopTimeoutMS)*time.Millisecond, retirement)
				if processes.ForcedEnd {
					forcedEnd = true
					// The card is unknown until the flush hashes it.
					step.ForcedEndUnknown = probeForcedEndUnknown("", lastSafeCardSHA, profile.Inputs["card"].SHA256)
					report.ForcedEndUnknown = step.ForcedEndUnknown
				}
				if err != nil {
					if frameRun == nil || request.Operation != "stop" || !processes.NativeExited || !processes.LauncherReaped || len(processes.Unqualified) != 0 {
						step.Reason = err.Error()
						break actions
					}
					stopPublicationErr = errors.Join(stopPublicationErr, err)
				}

			case "flush":
				if !processes.NativeExited || !processes.LauncherReaped || len(processes.Unqualified) > 0 {
					step.Reason = "card flush requires confirmed native exit and launcher disposal"
					break actions
				}
				file, err := os.Open(cardPath)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				err = file.Sync()
				_ = file.Close()
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				data, err := readInput(cardPath, 64<<20)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				post := fmt.Sprintf("%x", sha256.Sum256(data))
				if err := waitProbeFrame(profile, &journal, frameRun, 250*time.Millisecond); err != nil {
					step.Reason = err.Error()
					break actions
				}
				stable, err := readInput(cardPath, 64<<20)
				if err != nil || fmt.Sprintf("%x", sha256.Sum256(stable)) != post {
					step.Reason = "private card still changing after exit"
					break actions
				}
				step.CardAfter = post
				if processes.ForcedEnd {
					step.ForcedEndUnknown = probeForcedEndUnknown(post, lastSafeCardSHA, profile.Inputs["card"].SHA256)
					report.ForcedEndUnknown = step.ForcedEndUnknown
					// A stop goes on to publish its remaining effects; any other
					// operation stops here. Either way the step ends UNKNOWN below.
					if request.Operation != "stop" {
						break actions
					}
				}
				if createdCardBefore != "" {
					pin := profile.Inputs["card"]
					source, err := readInput(pin.Path, 64<<20)
					if err != nil || fmt.Sprintf("%x", sha256.Sum256(source)) != pin.SHA256 || post == createdCardBefore {
						step.Reason = "created File2 lacks a changed flushed private card and unchanged source"
						if request.Operation != "stop" {
							break actions
						}
						stopPublicationErr = errors.Join(stopPublicationErr, errors.New(step.Reason))
						step.Reason = ""
					}
					createdCardBefore = ""
				}
				if !slices.Contains(step.ForcedEndUnknown, "card") {
					lastSafeCardSHA = post
				}
				cardFlushPending = false
				if artifactBudget != nil {
					if minimum, err := observeProbeStorage(artifactBudget, []string{profile.Root, filepath.Join(dataRoot, "snaps"), filepath.Dir(cardPath)}); err != nil || minimum < 2<<30 {
						spaceErr := fmt.Errorf("frame sampler final storage unavailable or below2GiB reserve: %v", err)
						frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", spaceErr.Error()
						if request.Operation == "stop" {
							stopPublicationErr = errors.Join(stopPublicationErr, spaceErr)
						} else {
							step.Reason = spaceErr.Error()
							break actions
						}
					}
				}
			case "backup":
				data, err := readInput(cardPath, 64<<20)
				if err != nil {
					step.Reason = err.Error()
					break actions
				}
				if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(receiptDir, request.Nonce+".flushed-card"), bytes.NewReader(data), int64(len(data)), step.CardAfter, 0600); err != nil {
					step.Reason = err.Error()
					break actions
				}
			default:
				step.Reason = "unsupported lifecycle action"
				break actions
			}
			if acquisitionMiss != "" && (effect == "acquire-board" || effect == "takeover-control") {
				if !slices.Contains(step.Skips, acquisitionMiss) {
					step.Skips = append(step.Skips, acquisitionMiss)
				}
			}
			if index == len(action.Effects)-1 && !repeatEffect && slices.Contains([]string{"load-saved", "select-saved-file", "restore-saved"}, request.Operation) {
				card, err := readInput(cardPath, 64<<20)
				if err != nil || step.CardBefore == "" || fmt.Sprintf("%x", sha256.Sum256(card)) != step.CardBefore {
					step.Reason = "saved lifecycle card changed during the owned transition"
					break actions
				}
				step.CardAfter = step.CardBefore
				facts, _ := json.Marshal(map[string]any{"operation": request.Operation, "method": loadMethod, "session": profile.Session, "epoch": epoch, "owned": processes.Native, "resume_receipt": profile.Resume.Receipt, "expected": resumeFacts.Expected, "observed": step.UI, "actor": scenarioActor, "original_control": originalControl, "native_file_index": checkpointFileIndex, "card_sha256_before": step.CardBefore, "card_sha256_after": step.CardAfter, "warm_load_verified": warmVerified, "cold_load_verified": coldVerified, "restored": restored, "limits": "Current owned saved-card lifecycle evidence; no fresh Save/checkpoint/Pillow qualification."})
				path := filepath.Join(receiptDir, request.Nonce+".saved-lifecycle.json")
				digest := fmt.Sprintf("%x", sha256.Sum256(facts))
				if err := writeProbeArtifact(artifactBudget, artifactClass, path, bytes.NewReader(facts), int64(len(facts)), digest, 0600); err != nil {
					step.Reason = err.Error()
					break actions
				}
				step.Evidence = &RegistryInput{Path: path, Size: int64(len(facts)), SHA256: digest}
			}
			effect = plannedEffect
			if !repeatEffect && acquisitionMiss == "" {
				step.Effects = append(step.Effects, effect)
			}
			pendingRow.Phase = "complete"
			detail, _ := json.Marshal(step)
			if len(pendingRow.Details) != 0 {
				// Add scoped evidence to this receipt only. Raw values preserve
				// typed integers, and the shared step cannot carry it forward.
				var fields, scoped map[string]json.RawMessage
				_ = json.Unmarshal(detail, &fields)
				_ = json.Unmarshal(pendingRow.Details, &scoped)
				for key, value := range scoped {
					fields[key] = value
				}
				detail, _ = json.Marshal(fields)
			}
			pendingRow.Details = detail
			completeData, _ := json.Marshal(pendingRow)
			if err := writeProbeArtifact(artifactBudget, artifactClass, filepath.Join(receiptDir, effectBase+".complete.json"), bytes.NewReader(completeData), int64(len(completeData)), fmt.Sprintf("%x", sha256.Sum256(completeData)), 0600); err != nil {
				if request.Operation != "stop" || frameRun == nil {
					step.Reason = fmt.Sprintf("effect completion publication failed: %v", err)
					break
				}
				stopPublicationErr = errors.Join(stopPublicationErr, err)
			}
			directory, err = openProbeDirectory(receiptDir, true)
			if err == nil {
				err = directory.Sync()
				_ = directory.Close()
			}
			if err != nil {
				if request.Operation != "stop" || frameRun == nil {
					step.Reason = "effect completion durability failed"
					break
				}
				stopPublicationErr = errors.Join(stopPublicationErr, err)
			}
			if acquisitionMiss != "" {
				next := -1
				switch effect {
				case "acquire-board", "takeover-control":
					// Both known misses recheck the same owner and PAUSED status
					// before choosing the existing checked resume pair.
					next = slices.Index(action.Effects, "acquire-board") - 1
					if next < 0 || action.Effects[next] != "status-paused" {
						next = -1
					}
				case "status-paused":
					next = slices.Index(action.Effects, "takeover-control") + 1
					if next < 1 || next+1 >= len(action.Effects) || action.Effects[next] != "toggle-pause" || action.Effects[next+1] != "status-running" {
						next = -1
					}
				case "toggle-pause":
					next = index + 1
					if next >= len(action.Effects) || action.Effects[next] != "status-running" {
						next = -1
					}
				case "status-running":
					next, _ = probeAcquisitionWindow(action.Effects)
					if next >= 0 {
						step.Effects = step.Effects[:next]
						acquisitionMiss = ""
					} else {
						next = -1
					}
				}
				if next < 0 {
					step.Reason = "board acquisition retry lacks its checked resume effects"
					break actions
				}
				index, repeats = next, repeats+1
			} else if repeatEffect {
				repeats++
			} else {
				index++
				repeats = 0
			}
		}
		if workTiming.expired(time.Now()) {
			if step.Reason == "" {
				step.Reason = probeControllerCutoff
			}
			if len(acknowledged) != 0 && pendingRow.Phase == "pending" {
				pendingRow.Phase = "acknowledged"
				step.UnsettledInputs = acknowledged
				data, _ := json.Marshal(struct {
					ProbeLifecycleEffect
					Inputs []ProbeInputAcknowledgement `json:"acknowledged_unsettled_inputs"`
				}{pendingRow, acknowledged})
				path := filepath.Join(receiptDir, effectBase+".acknowledged.json")
				if err := writeProbeArtifact(artifactBudget, artifactClass, path, bytes.NewReader(data), int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data)), 0400); err != nil {
					step.Reason += "; input acknowledgement publication failed: " + err.Error()
				}
			}
		}
		// Any forced end ends the run (owner rule: never wrong). Even a
		// preserved card would relaunch on a PCSX2.ini that may be cut short.
		if forcedEnd {
			if step.Reason == "" {
				step.Reason = "forced end leaves " + strings.Join(step.ForcedEndUnknown, ", ") + " unknown"
			}
			step.Status, phase = "UNKNOWN", "unknown"
		}
		if stopPublicationErr != nil && step.Reason == "" {
			step.Reason = "stop evidence publication is unknown: " + stopPublicationErr.Error()
		}
		if transitionReleaseErr != nil && step.Reason == "" {
			step.Reason = "private epoch key release is uncertain: " + transitionReleaseErr.Error()
		}
		if step.Reason == "" && len(step.Effects) == len(action.Effects) {
			step.Status = "COMPLETED"
			if request.Operation == "recover" {
				readFailure = false
			}
			phase = action.To
			step.Epoch = epoch
			if frameRun != nil && step.Status == "COMPLETED" && slices.Contains([]string{"initial", "resume", "cold", "cold-load", "recover"}, request.Operation) {
				// A completed owned-ready epoch admits immutable facts once. Every
				// acquisition still repeats the process, peer, source and epoch guards.
				frameRun.Previous = nil
				frameRun.Summary.Epoch, frameRun.Summary.EpochCaptures, frameRun.Summary.PreviousComparisonHash = epoch, 0, ""
				frameRun.Summary.FinalCaptureGapSeconds = nil
				epochSummary := frameRun.Summary
				step.Frames = &epochSummary
				observed, observeErr := observeProbeProcess(ProbeMemoryRuntime{}, processes.Native.PID, processes.Native, profile.Program.SHA256)
				card, cardErr := readInput(cardPath, 64<<20)
				admission, admissionErr := buildProbeGoAdmission(profile, step, processes.Native, observed, fmt.Sprintf("%x", sha256.Sum256(card)))
				if observeErr != nil || cardErr != nil || admissionErr != nil {
					frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", fmt.Sprintf("frame sampler epoch admission failed: %v", errors.Join(observeErr, cardErr, admissionErr))
				} else {
					captureRoot := filepath.Join(profile.Root, "captures")
					createErr := os.Mkdir(captureRoot, 0700)
					captureInfo, captureErr := os.Lstat(captureRoot)
					snapshotInfo, snapshotErr := os.Lstat(filepath.Join(dataRoot, "snaps"))
					_, _, _, captureOwnerErr := probeFileAuthority(captureRoot, captureInfo, probePrivateDirectory)
					if createErr != nil && (!os.IsExist(createErr) || captureDirInfo == nil) || captureErr != nil || snapshotErr != nil || !captureInfo.IsDir() || captureOwnerErr != nil || captureDirInfo != nil && !os.SameFile(captureDirInfo, captureInfo) {
						frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", "frame sampler private capture roots unavailable"
					} else {
						captureDirInfo = captureInfo
						artifactBudget.Roots[captureRoot] = captureInfo
						artifactBudget.SnapshotRoots[filepath.Join(dataRoot, "snaps")] = snapshotInfo
						path := filepath.Join(profile.Root, fmt.Sprintf("go-records-frame-epoch%d.json", epoch))
						digest := fmt.Sprintf("%x", sha256.Sum256(admission))
						initErr := writeProbeArtifact(artifactBudget, probeArtifactNormal, path, bytes.NewReader(admission), int64(len(admission)), digest, 0600)
						if initErr == nil && frameRun.csv.state.info == nil {
							header := []byte("frame,t,mode,story,week\n")
							initErr = writeProbeArtifact(artifactBudget, probeArtifactNormal, filepath.Join(profile.Root, "frames.csv"), bytes.NewReader(header), int64(len(header)), fmt.Sprintf("%x", sha256.Sum256(header)), 0600)
							if initErr == nil {
								initErr = frameRun.csv.adopt(artifactBudget, nil, filepath.Join(profile.Root, "frames.csv"), header, artifactBudget.observed[filepath.Join(profile.Root, "frames.csv")].info)
							}
						}
						if initErr != nil {
							frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", "frame sampler epoch publication failed: "+initErr.Error()
						} else {
							now := time.Now()
							if frameRun.Started.IsZero() {
								frameRun.Started = now
								frameRun.NextHealth, frameRun.NextStorage = now.Add(10*time.Second), now
							}
							frameRun.Admission = admission
							frameRun.Runtime = ProbeCaptureRuntime{Memory: ProbeMemoryRuntime{Provenance: "owned_go", Root: profile.Root, TimeoutMS: 1000, Evidence: &RegistryInput{Path: path, Size: int64(len(admission)), SHA256: digest}}, Snapshots: filepath.Join(dataRoot, "snaps"), Output: captureRoot, BackendPID: os.Getpid()}
							frameRun.Ready, frameRun.Finalizing, frameRun.EpochStarted = false, false, now
							frameEpochReady = true
							frameRun.NextAttempt, frameRun.Previous = now.Add(frameRun.Policy.captureInterval()), nil
							frameRun.Summary.Epoch, frameRun.Summary.EpochCaptures = epoch, 0
							frameRun.Summary.FinalCaptureGapSeconds = nil
							frameRun.Summary.PreviousComparisonHash = ""
						}
					}
				}
				if frameRun.Summary.Failure != "" {
					step.Status, step.Reason, report.Status, phase = "UNKNOWN", frameRun.Summary.Failure, "INCOMPLETE", "unknown"
				}
			}
			if frameRun != nil {
				if request.Operation == "stop" {
					if err := sampleProbeFrame(profile, &journal, frameRun, time.Now()); err != nil {
						report.Status = "INCOMPLETE"
					}
				}
				frames := frameRun.Summary
				step.Frames = &frames
			}
			if frameRun != nil && request.Operation == "stop" && requestIndex == lastRequestIndex {
				step.TimingReceipt = true
			}
			completeData, _ := json.Marshal(step)
			if err := writeProbeArtifact(artifactBudget, artifactClass, completePath, bytes.NewReader(completeData), int64(len(completeData)), fmt.Sprintf("%x", sha256.Sum256(completeData)), 0600); err != nil {
				step.Status, step.Reason = "UNKNOWN", "operation completion publication failed"
			} else {
				directory, err := openProbeDirectory(receiptDir, true)
				if err == nil {
					err = directory.Sync()
					_ = directory.Close()
				}
				if err != nil {
					step.Status, step.Reason = "UNKNOWN", "operation completion durability failed"
				}
			}
		} else {
			phase = "unknown"
			if request.Operation == "watch" || request.Operation == "observe-frame" || frameRun != nil && frameRun.Summary.Failure != "" {
				readFailure = true
			} else if request.Operation != "stop" {
				ambiguousFailure = true
			}
		}
		if step.Status == "COMPLETED" && slices.Contains([]string{"initial", "resume", "cold", "cold-load", "recover"}, request.Operation) {
			processes.BootstrapPending = false
			if padBackend == "private-x11" && processes.Native != nil {
				bound := *processes.Native
				bound.Cmdline = slices.Clone(bound.Cmdline)
				privateNative.Store(&bound)
			}
		}
		if frameEpochReady {
			if step.Status == "COMPLETED" {
				frameRun.Ready, frameRun.NextAttempt = true, time.Now().Add(frameRun.Policy.captureInterval())
				frameRun.OrdinaryCaptureInhibited = false
			} else {
				frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", "frame sampler owned-ready completion is not durable"
			}
		}
		if step.Status != "COMPLETED" {
			report.Status = "INCOMPLETE"
		}
		if step.Status == "COMPLETED" && step.Owned != nil {
			lastOwnedStep = step
			if request.Operation == "load-saved" && loadMethod == "boot" && resumeFacts.Slot != nil && *resumeFacts.Slot == 0 {
				// A failed Lstat leaves this nil, so the later SameFile check refuses File2 creation.
				loadedFile1Card, _ = os.Lstat(cardPath)
			}
		}
		if reported, err := reportProbeArtifactRefusals(profile.Root, &journal, frameRun); reported != 0 || err != nil {
			report.Status = "INCOMPLETE"
			runErr = errors.Join(runErr, err)
		}
		if frameRun != nil {
			frames := frameRun.Summary
			step.Frames = &frames
			report.Frames = &frames
		}
		report.Steps = append(report.Steps, step)
		if forcedEnd {
			// No later epoch may start after a forced end; the timing receipt
			// is still published below.
			break requests
		}
	}
	if cleanupStarted.IsZero() {
		cleanupStarted = time.Now()
	}
	if frameRun != nil {
		frameRun.Finalizing = true
		if err := sampleProbeFrame(profile, &journal, frameRun, time.Now()); err != nil {
			report.Status = "INCOMPLETE"
		}
	}
	if padBackend == "private-x11" && padStarted {
		cancel()
		runErr = errors.Join(runErr, <-padDone)
		padStarted = false
		privateNative.Store(nil)
	}
	var retirement *ProbeArtifactClaim
	if !padStarted {
		retirement = &retiredPad
	}
	if !processes.Launched && retirement != nil && retirement.ExpectedInfo != nil || processes.BootstrapPending || frameRun != nil && (frameRun.Summary.Failure != "" || timing.WorkExpired) && (processes.Command != nil || processes.Native != nil || len(processes.Candidates) != 0) {
		processes.ArtifactClass = probeArtifactFinalizer
		_, cleanupErr := terminateProbeProcesses(&processes, stopRuntime, profile.Program.SHA256, time.Duration(profile.StopTimeoutMS)*time.Millisecond, retirement)
		runErr = errors.Join(runErr, cleanupErr)
		if processes.ForcedEnd {
			// Failure cleanup has no flush step, so the card is judged as read.
			post := ""
			if card, err := readInput(cardPath, 64<<20); err == nil {
				post = fmt.Sprintf("%x", sha256.Sum256(card))
			}
			report.ForcedEndUnknown = probeForcedEndUnknown(post, lastSafeCardSHA, profile.Inputs["card"].SHA256)
		}
		report.Status = "INCOMPLETE"
	}
	cancel()
	if padStarted {
		if err := <-padDone; err != nil {
			report.Status = "INCOMPLETE"
		}
		// Completed disposal has no writers left; retain any unresolved exposure
		// rather than turn an already reported artifact refusal into a lost report.
		if retiredPad.ExpectedInfo != nil && (!processes.Launched || processes.NativeExited && processes.LauncherReaped && len(processes.Unqualified) == 0) {
			processes.ArtifactClass = probeArtifactFinalizer
			_, cleanupErr := terminateProbeProcesses(&processes, stopRuntime, profile.Program.SHA256, time.Duration(profile.StopTimeoutMS)*time.Millisecond, &retiredPad)
			if processes.Launched && cleanupErr != nil {
				// Exit/reap are already proven. A missing artifact release blocks only the new timing receipt.
				report.TimingReceiptError = "final pad artifact retirement: " + cleanupErr.Error()
				report.Status = "INCOMPLETE"
			} else {
				runErr = errors.Join(runErr, cleanupErr)
			}
		}
	}
	if reported, err := reportProbeArtifactRefusals(profile.Root, &journal, frameRun); reported != 0 || err != nil {
		report.Status = "INCOMPLETE"
		runErr = errors.Join(runErr, err)
	}
	if processes.Command != nil || processes.Native != nil || len(processes.Candidates) > 0 || len(processes.Unqualified) > 0 || runErr != nil {
		report.Status = "INCOMPLETE"
	}
	if frameRun != nil {
		if frameRun.Summary.Failure == "" {
			frameRun.Summary.Status = "COMPLETED"
			if !sampledReplay && (!processes.NativeExited || !processes.LauncherReaped || len(processes.Unqualified) != 0) {
				frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", "frame sampler final owned disposal remains unknown"
				report.Status = "INCOMPLETE"
			}
			if frameRun.Summary.Failure == "" && (frameRun.Summary.SampleSuccesses == 0 || frameRun.Summary.SelectedCommits == 0) {
				frameRun.Summary.Status = "UNKNOWN"
				frameRun.Summary.Failure = "frame sampler lacks a successful retained frame"
				report.Status = "INCOMPLETE"
			}
		}
		frames := frameRun.Summary
		report.Frames = &frames
	}
	if timing != nil {
		// This immutable observation ends after the pad and process finalizers.
		// The returned invocation timing additionally includes publishing this file.
		receiptPath := filepath.Join(receiptDir, "controller-timing.json")
		// The wall deadline is recorded beside the hash, not in it: a replay keeps
		// the recorded limits even when invoked with a later deadline.
		canonicalProfile := profile
		canonicalProfile.WallDeadline = nil
		canonical, _ := json.Marshal(canonicalProfile)
		profileSHA := fmt.Sprintf("%x", sha256.Sum256(canonical))
		receipt := struct {
			ProfileSHA256 string                `json:"profile_sha256"`
			WallDeadline  *time.Time            `json:"wall_deadline,omitempty"`
			Status        string                `json:"status"`
			Timing        *ProbeLifecycleTiming `json:"timing"`
		}{ProfileSHA256: profileSHA, WallDeadline: profile.WallDeadline}
		if fullReplay {
			raw, err := readInput(receiptPath, 4096)
			required := len(report.Steps) > 0 && report.Steps[len(report.Steps)-1].TimingReceipt
			if err == nil {
				receipt.ProfileSHA256, receipt.WallDeadline = "", nil
				err = checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true})
				if err == nil {
					err = json.Unmarshal(raw, &receipt)
				}
				saved := receipt.Timing
				if err != nil || saved == nil || receipt.ProfileSHA256 != profileSHA || profile.WallDeadline == nil && receipt.WallDeadline == nil && (saved.LimitSeconds != timing.LimitSeconds || saved.StopReserveNS != timing.StopReserveNS) || saved.ElapsedNS <= 0 || saved.CleanupNS < 0 || saved.CleanupNS > saved.ElapsedNS || saved.Overrun != (saved.ElapsedNS >= (time.Duration(saved.LimitSeconds)*time.Second).Nanoseconds()) || receipt.Status != "COMPLETED" && receipt.Status != "INCOMPLETE" {
					report.Status = "INCOMPLETE"
					return report, fmt.Errorf("invalid recorded controller timing")
				}
				report.DisposalTiming = saved
				// The disposition precedes its own fsync and lock release. Only the
				// original returned report covers both, even for a timely disposal.
				report.OriginalReturnTimingUnknown = true
				report.Status = "INCOMPLETE"
			} else if required || !os.IsNotExist(err) {
				report.Status = "INCOMPLETE"
				return report, fmt.Errorf("recorded controller timing unavailable: %w", err)
			}
		} else if report.TimingReceiptError == "" {
			saved := timing.snapshot(started, cleanupStarted)
			if saved.WorkExpired || saved.Overrun {
				report.Status = "INCOMPLETE"
			}
			receipt.Status, receipt.Timing = report.Status, saved
			data, _ := json.Marshal(receipt)
			err := writeProbeArtifact(artifactBudget, probeArtifactFinalizer, receiptPath, bytes.NewReader(data), int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data)), 0400)
			if err != nil {
				report.Status = "INCOMPLETE"
				report.TimingReceiptError = err.Error()
			} else {
				report.DisposalTiming = saved
			}
		}
	}
	return report, runErr
}

// buildProbeGoAdmission shares the factual lifecycle bundle construction. Fresh
// kernel/card observations remain caller-owned; this builder acquires no files.
func buildProbeGoAdmission(profile ProbeLifecycleProfile, step ProbeLifecycleStep, owned *ProbeProcessRecord, observed ProbeProcessRecord, cardSHA256 string) (json.RawMessage, error) {
	if owned == nil {
		return nil, fmt.Errorf("Go admission requires completed native ownership")
	}
	profileDir := filepath.Join(profile.Root, "profile")
	dataRoot := filepath.Join(profileDir, "PCSX2")
	view := ProbeProfileRecord{Datapath: profileDir, DataRoot: dataRoot, SourceSettings: profile.Inputs["settings"].Path, SourceSettingsSHA256: profile.Inputs["settings"].SHA256, SourceCard: profile.Inputs["card"].Path, SourceCardSHA256: profile.Inputs["card"].SHA256, Card: filepath.Join(dataRoot, "memcards", "probe-slot1.ps2"), CardInitialSHA256: profile.Inputs["card"].SHA256, BIOS: filepath.Join(dataRoot, "bios", filepath.Base(profile.Inputs["bios"].Path))}
	viewRaw, _ := json.Marshal(view)
	ownedRaw, _ := json.Marshal(owned)
	bundle := ProbeRecordBundle{Version: 1, SourceSchema: "go-probe-records-v1", SourceSHA256: "5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f", ProjectRoot: profile.Root, WorkingDirectory: profile.Root, RunRoot: profile.Root, Context: "owned_go", Records: []ProbeRecord{{Role: "profile", Data: viewRaw}, {Role: "owned", Data: ownedRaw}}, AfterProcess: &observed, GoOwner: &ProbeGoOwner{Profile: profile, Step: step, CardSHA256: cardSHA256}}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	if _, err := admitProbeRecords(raw, probeRecordsCurrent); err != nil {
		return nil, err
	}
	return raw, nil
}

// readBackProbeHookImage is the image half of the L-03 oracle read: it reads
// the hook recipe's planned edits back from the hook image as patchCopy reads
// back its own output, one edit at a time, and stops at the first edit that
// is not "already patched". plan emits exactly one edit per guarded_words
// entry (TestZoneBattery pins that for the shipped recipe), so a plan with
// another count than entries, an empty one included, is refused before any
// read. Candidates considered: inspect (a generic reader that reports every
// edit's state and knows no recipe), patchCopy's readback (bound to the
// output it writes) and the inline lifecycle block (testable only through a
// native run).
func readBackProbeHookImage(image io.ReaderAt, edits []Edit, entries int) error {
	if len(edits) != entries {
		return fmt.Errorf("the recipe planned %d edits for its %d entries", len(edits), entries)
	}
	for _, edit := range edits {
		inspection, err := inspect(image, []Edit{edit}, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", edit.ID, err)
		}
		if inspection.States[0] != "already patched" {
			return fmt.Errorf("%s: %s", edit.ID, inspection.States[0])
		}
	}
	return nil
}

// planProbeDiagnosticRead builds the L-03 typed read of the zone:
// one u32 read and one scalar decoder per guard and zone word, in ascending
// address order, each ID the address as "0x%08x". Every word but the zone's
// rising counter is guarded at the embedded hook recipe's hook image word,
// and the plan is versioned by the recipe's hash. base carries the version,
// source, admission, build and image hash; the image hash is required, so
// every diagnostic plan is refused against a session on another image.
// A zone word the recipe does not list is refused: spec load ties the zone
// to the recipe, but a lifecycle profile run alone has no spec.
func planProbeDiagnosticRead(base ProbeMemoryBundle, zone ProbeZoneWatch) (ProbeMemoryBundle, error) {
	if base.ImageSHA256 == "" {
		return ProbeMemoryBundle{}, fmt.Errorf("a diagnostic read must bind its image")
	}
	recipe, _, err := probeHookRecipeWords()
	if err != nil {
		return ProbeMemoryBundle{}, err
	}
	rising := map[uint32]bool{}
	addresses := []uint32{zone.Guards[0].Address, zone.Guards[1].Address}
	for _, word := range zone.Words {
		addresses = append(addresses, word.Address)
		rising[word.Address] = word.Rises
	}
	slices.Sort(addresses)
	if len(slices.Compact(slices.Clone(addresses))) != len(addresses) {
		return ProbeMemoryBundle{}, fmt.Errorf("diagnostic zone lists a word address twice")
	}
	plan := base
	plan.Requests, plan.Decoders, plan.WordGuards = nil, nil, map[string]uint32{}
	plan.DiagnosticVersion = fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData))
	for _, address := range addresses {
		images, listed := recipe[address]
		if !listed {
			return ProbeMemoryBundle{}, fmt.Errorf("diagnostic zone word 0x%08x is not a hook recipe word", address)
		}
		id, opcode, at := fmt.Sprintf("0x%08x", address), uint8(2), address
		plan.Requests = append(plan.Requests, ProbeMemoryRequest{ID: id, Opcode: &opcode, Address: &at})
		plan.Decoders = append(plan.Decoders, ProbeMemoryDecoder{ID: id, Kind: "scalar", Requests: []string{id}})
		if !rising[address] {
			plan.WordGuards[id] = images[1]
		}
	}
	return plan, nil
}

// publishProbeEvent appends to the serialized owner's admitted private journal.
// A partial write or failed durability/readback is fatal to that owner: callers
// must not retry or advance the all-event ordinal from an unacknowledged append.
// The journal keeps only offsets in memory; the returned event carries its data.
func publishProbeEvent(root string, journal *ProbeEventJournal, event json.RawMessage) (ProbeEvidenceEvent, error) {
	var published ProbeEvidenceEvent
	var header struct {
		EventID  int             `json:"event_id"`
		Event    string          `json:"event"`
		Segment  json.RawMessage `json:"segment"`
		Criteria json.RawMessage `json:"criteria"`
	}
	if journal == nil || json.Unmarshal(event, &header) != nil || header.EventID != len(journal.Events)+1 {
		return published, fmt.Errorf("event journal requires its next all-event ordinal")
	}
	log := append(bytes.Clone(event), '\n')
	if journal.Segment != nil {
		// The tags are the journal's own: splice them before the closing brace.
		if header.Segment != nil || header.Criteria != nil || event[len(event)-1] != '}' {
			return published, fmt.Errorf("event journal tags belong to the journal, not the caller")
		}
		tags, mapped := journal.tags[header.Event]
		if !mapped {
			tags = journal.tags[""]
		}
		log = slices.Concat(event[:len(event)-1], tags, []byte("}\n"))
	}
	limit := journal.MaxBytes
	if limit == 0 {
		limit = 4 << 20
	}
	size := uint64(journal.log.size)
	if uint64(len(log)) > limit || size > limit-uint64(len(log)) {
		return published, fmt.Errorf("owned event journal exceeds exclusive bounded contract")
	}
	logPath := filepath.Join(root, "events.jsonl")
	class := probeArtifactNormal
	if journal.Finalizing {
		class = probeArtifactFinalizer
	}
	claim := ProbeArtifactClaim{ID: "artifact:" + logPath, Path: logPath, Class: class, MaxFinalBytes: size + uint64(len(log))}
	var directory *os.File
	if journal.Budget != nil {
		if err := accountProbeArtifacts(journal.Budget, probeArtifactReserve, []ProbeArtifactClaim{claim}); err != nil {
			return published, err
		}
	}
	// Windows applies the private file DACL through an anchored create even without a budget.
	if journal.Budget != nil || runtime.GOOS == "windows" {
		var err error
		directory, err = openProbeDirectory(root, true)
		if err != nil {
			return published, err
		}
		defer directory.Close()
	}
	if journal.Budget != nil {
		opened, statErr := directory.Stat()
		if pin := journal.Budget.Roots[root]; statErr != nil || pin == nil || !os.SameFile(pin, opened) || !opened.IsDir() || runtime.GOOS != "windows" && opened.Mode().Perm() != 0700 {
			return published, fmt.Errorf("event journal parent authority differs")
		}
		if _, _, _, err := probeFileAuthority(root, opened, probePrivateDirectory); err != nil {
			return published, fmt.Errorf("event journal parent owner differs")
		}
	}
	if journal.log.file == nil {
		if journal.log.state.info != nil || len(journal.Events) != 0 {
			return published, fmt.Errorf("owned event journal descriptor was released")
		}
		// This owner performs the single accounting commit for both create and
		// append. The generic writer returns facts, not another budget commit.
		info, err := writeNewFile(logPath, directory, bytes.NewReader(log), int64(len(log)), fmt.Sprintf("%x", sha256.Sum256(log)), 0600)
		if err != nil {
			return published, err
		}
		// A newly created directory entry must also be durable before acknowledging.
		syncDirectory := directory
		if syncDirectory == nil {
			if syncDirectory, err = os.Open(root); err != nil {
				return published, err
			}
			defer syncDirectory.Close()
		}
		if err := syncDirectory.Sync(); err != nil {
			return published, fmt.Errorf("event journal directory durability unknown")
		}
		if err := journal.log.adopt(journal.Budget, directory, logPath, log, info); err != nil {
			return published, err
		}
		claim.ExpectedInfo, claim.ExpectedSHA256, claim.FullSHA256 = info, fmt.Sprintf("%x", sha256.Sum256(log)), journal.log.fullSHA256()
	} else {
		from, prior, err := journal.log.append(log)
		if err != nil {
			return published, fmt.Errorf("owned event prefix or identity changed: %w", err)
		}
		claim = journal.log.appendClaim(claim, from, prior, log)
	}
	if runtime.GOOS == "windows" {
		_, links, pinned, err := probeFileAuthority(logPath, journal.log.state.info, probePrivateFile)
		if err != nil || links != 1 {
			return published, fmt.Errorf("event journal readback authority differs")
		}
		journal.log.state.info = pinned
		claim.ExpectedInfo = pinned
	}
	if journal.Budget != nil {
		if err := accountProbeArtifacts(journal.Budget, probeArtifactCommit, []ProbeArtifactClaim{claim}); err != nil {
			return published, err
		}
	}
	published = ProbeEvidenceEvent{Offset: int64(size), Data: log}
	journal.Events = append(journal.Events, probeJournalEntry{Offset: int64(size), Length: int64(len(log))})
	return published, nil
}

// event reads one acknowledged journal event back from the held descriptor.
func (journal *ProbeEventJournal) event(index int) (ProbeEvidenceEvent, error) {
	if index < 0 || index >= len(journal.Events) || journal.log.file == nil {
		return ProbeEvidenceEvent{}, fmt.Errorf("event is not in the acknowledged journal")
	}
	entry := journal.Events[index]
	data := make([]byte, entry.Length)
	if _, err := journal.log.file.ReadAt(data, entry.Offset); err != nil {
		return ProbeEvidenceEvent{}, fmt.Errorf("acknowledged journal event is unreadable: %w", err)
	}
	return ProbeEvidenceEvent{Offset: entry.Offset, Data: data}, nil
}

// decideProbeWatch is the whole per-poll watch decision, kept free of I/O so a
// recorded campaign trace can replay through it. It ports the campaign
// driver's order: the finale hold first, then re-flip, stall count, target and
// stall end. A target poll wins over a stall end on the same poll.
//
// Re-flip applies only with policy.UntilStory set: scenario watches hand a
// player to the human on purpose and must never have that undone here.
//
// The zone tripwire (policy.Zone, judgeProbeZone) is judged before all of
// that, so no other outcome can hide a trip. A trip with StopOnTrip ends the
// watch TRIPPED on that poll, ahead of TARGET, FINALE and STALLED; without
// it the trip is only reported and the poll is decided as usual.
func decideProbeWatch(state ProbeWatchState, sample ProbeWatchSample, policy ProbeLifecyclePolicy, finale ProbeWatchFinale) ProbeWatchVerdict {
	verdict := ProbeWatchVerdict{State: state}
	if policy.Zone != nil {
		verdict = judgeProbeZone(state, sample, *policy.Zone)
		if len(verdict.Trips) > 0 && policy.Zone.StopOnTrip {
			// The stall count and finale hold are deliberately not
			// advanced: the watch ends on this poll.
			verdict.Outcome = "TRIPPED"
			return verdict
		}
		state = verdict.State
	}
	allHuman := len(sample.Controls) > 0
	for _, control := range sample.Controls {
		allHuman = allHuman && control == 0
	}
	cleared := policy.UntilStory != 0 && policy.UntilStory == finale.UntilStory && sample.Story == finale.Story && sample.Mode == finale.Mode && allHuman
	if cleared {
		if state.ClearedSince.IsZero() {
			state.ClearedSince = sample.At
		}
		verdict.State, verdict.Holding = state, true
		if sample.At.Sub(state.ClearedSince) >= time.Duration(finale.HoldMS)*time.Millisecond {
			verdict.Outcome = "FINALE"
		}
		return verdict
	}
	state.ClearedSince = time.Time{}
	if policy.UntilStory != 0 {
		for player, control := range sample.Controls {
			if control == 0 {
				verdict.Reflip = append(verdict.Reflip, player)
			}
		}
	}
	if state.Previous != nil && slices.Equal(state.Previous, sample.Progress) {
		state.Repeated++
	} else {
		state.Repeated = 0
	}
	state.Previous = slices.Clone(sample.Progress)
	verdict.State = state
	verdict.Warning = state.Repeated >= policy.WarnRepeats
	switch {
	case policy.UntilStory != 0 && sample.Story >= uint64(policy.UntilStory):
		verdict.Outcome = "TARGET"
	case state.Repeated >= policy.TerminalRepeats:
		verdict.Outcome = "STALLED"
	}
	return verdict
}

// judgeProbeZone judges one watch poll against the zone tripwire (zone
// credit plan 3d). It returns a verdict whose State and zone fields
// (ZoneChecked, ZoneGuardLost, ZoneInvalid, Trips) are set and whose other
// fields are zero; the outcome is left to decideProbeWatch. The caller starts
// each watch step with a zero state.
//
// The rules per word, in a compared poll: a fixed word must equal its image
// word; a rising word must not fall below its floor, which starts at the
// image word on the step's first compared poll and only ever rises, to the
// highest value read.
//
// sample.Zone is nil when the poll carries no zone reads; otherwise it holds
// one value per zone word, in the policy's order. The read loop passes the
// words only when every read decoded, so a full slice stands in for "reads
// decoded without error". Any other length is a caller error, reported as
// ZoneInvalid and never compared.
//
// A poll is compared only when both guards hold their image words in that
// same poll. Once a step has had a compared poll, a later poll whose guards
// no longer match (an emulator reset or a game reboot inside the step) is
// reported as ZoneGuardLost: not itself a trip, but the step's zone coverage
// is UNKNOWN at credit time. The floor is kept across the loss, so on the
// hook image a counter restarted by a reboot inside the step trips on the
// next compared poll: the conservative result, and the diagnostic segment is
// short enough to rerun.
func judgeProbeZone(state ProbeWatchState, sample ProbeWatchSample, zone ProbeZoneWatch) ProbeWatchVerdict {
	verdict := ProbeWatchVerdict{State: state}
	switch {
	case sample.Zone == nil:
		return verdict
	case len(sample.Zone) != len(zone.Words):
		verdict.ZoneInvalid = true
		return verdict
	}
	firstCompared := state.ZoneFloor == nil
	guarded := sample.ZoneGuards[0] == ProbeHexWord(zone.Guards[0].Word) && sample.ZoneGuards[1] == ProbeHexWord(zone.Guards[1].Word)
	if !guarded {
		verdict.ZoneGuardLost = !firstCompared
		return verdict
	}
	floors := make([]ProbeHexWord, len(zone.Words))
	for index, word := range zone.Words {
		floors[index] = ProbeHexWord(word.Word)
	}
	if !firstCompared {
		copy(floors, state.ZoneFloor)
	}
	verdict.ZoneChecked = true
	for index, word := range zone.Words {
		read := sample.Zone[index]
		if !word.Rises {
			if read != ProbeHexWord(word.Word) {
				verdict.Trips = append(verdict.Trips, ProbeZoneTrip{Address: ProbeHexWord(word.Address), Expected: ProbeHexWord(word.Word), Read: read})
			}
			continue
		}
		// A rising word may only grow. Its floor starts at the image word,
		// rises with every higher read and never falls, so a value below it
		// trips on every compared poll until the word is back at or above
		// it. A u32 wrap is therefore a decrease.
		if read < floors[index] {
			verdict.Trips = append(verdict.Trips, ProbeZoneTrip{Address: ProbeHexWord(word.Address), Expected: floors[index], Read: read})
		} else {
			floors[index] = read
		}
	}
	verdict.State.ZoneFloor = floors
	return verdict
}

// record counts one judged watch poll into the step's zone summary, keeps
// that poll's zone reads and settles the result. Unguarded counts polls
// before the first compared poll and polls without zone reads; a poll
// without zone reads keeps the last reads rather than writing zeros. The
// read loop records a ZoneInvalid poll before it ends the step, so such a
// step reads unknown, never clean.
func (zone *ProbeZoneStep) record(sample ProbeWatchSample, verdict ProbeWatchVerdict) {
	switch {
	case verdict.ZoneInvalid:
		zone.Invalid++
	case verdict.ZoneChecked:
		zone.Compared++
	case verdict.ZoneGuardLost:
		zone.GuardLost++
	default:
		zone.Unguarded++
	}
	if len(verdict.Trips) > 0 {
		zone.Tripped++
	}
	if sample.Zone != nil {
		zone.Guards = []ProbeHexWord{sample.ZoneGuards[0], sample.ZoneGuards[1]}
		zone.Words = slices.Clone(sample.Zone)
	}
	zone.settle()
}

// settle sets Result and Reason from the counts, in the precedence
// ProbeZoneStep documents. It is the one place the result is decided: the
// read loop settles a new summary before its first poll, so a step starts
// unknown with "no compared poll".
//
// Result describes the polls only, not how the step ended: a step with one
// compared poll that then crashed still reads clean, so a reader must also
// require the step's own status.
func (zone *ProbeZoneStep) settle() {
	zone.Result, zone.Reason = "unknown", ""
	switch {
	case zone.Tripped > 0:
		zone.Result = "tripped"
	case zone.Invalid > 0:
		zone.Reason = "the zone reads did not match the zone policy"
	case zone.GuardLost > 0:
		zone.Reason = "the guards were lost after a compared poll"
	case zone.Compared == 0:
		zone.Reason = "no compared poll"
	default:
		zone.Result = "clean"
	}
}

// probeFatalSignals are the Linux signal numbers that count as an observed
// emulator crash: SEGV, ABRT, BUS, ILL, FPE and SYS. SIGKILL is not one, since
// an operator or the fault tool sends it on purpose.
var probeFatalSignals = []int{11, 6, 7, 4, 8, 31}

// probeEndReason names why a campaign run ended, in the campaign runner's
// precedence: an observed fatal signal, a runner error, the run-time limit, a
// stall, the story target, an emulator exit of unknown cause, PINE
// unreachable, else autoplay_failure. An interruption is a runner error. A
// sampler failure is one when it ended a step, or after the target as a
// final health failure; otherwise the cause that ended the step decides.
func probeEndReason(report ProbeLifecycleReport, timing *ProbeLifecycleTiming) string {
	crashed := slices.ContainsFunc(report.Exits, func(exit ProbeExitStatus) bool {
		return slices.Contains(probeFatalSignals, exit.Signal)
	})
	failure := ""
	if report.Frames != nil {
		failure = report.Frames.Failure
	}
	timeLimit := timing != nil && timing.WorkExpired && report.Interruption == nil || failure == "frame sampler run-time budget exhausted"
	tripped, stalled, reached, exited, pine, samplerEnded := false, false, false, false, false, false
	for _, step := range report.Steps {
		tripped = tripped || step.WatchOutcome == "TRIPPED"
		stalled = stalled || step.WatchOutcome == "STALLED"
		reached = reached || step.WatchOutcome == "TARGET" || step.WatchOutcome == "FINALE"
		exited = exited || step.ExitedBeforeStop || strings.Contains(step.Reason, os.ErrProcessDone.Error())
		pine = pine || strings.HasPrefix(step.Reason, probePINEUnreachable) || strings.HasPrefix(step.Reason, probeObservationPINEUnreachable)
		samplerEnded = samplerEnded || failure != "" && strings.Contains(step.Reason, failure)
	}
	// A sampler failure that follows an emulator exit is a consequence of it.
	runnerError := report.Interruption != nil || failure != "" && !timeLimit && !exited && (samplerEnded || reached)
	switch {
	case crashed:
		return "crash_signal_observed"
	case runnerError:
		return "runner_error"
	case tripped:
		return "zone_tripwire"
	case timeLimit:
		return "runner_time_limit"
	case stalled:
		return "watchdog_stall"
	case reached:
		return "story_target_reached"
	case exited:
		return "emulator_exited_cause_unknown"
	case pine:
		return "pine_unreachable"
	}
	return "autoplay_failure"
}

// errProbeControlReadback marks a control write whose readback differs; any
// other writeProbeControl error leaves the write acknowledgement unknown.
var errProbeControlReadback = errors.New("control readback differs")

// writeProbeControl writes one player's control byte over an admitted PINE
// connection and reads the byte back. The caller owns the connection, the
// status precondition and every refusal reason.
func writeProbeControl(connection net.Conn, address uint32, value byte) error {
	packet := []byte{10, 0, 0, 0, 4, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(packet[5:], address)
	packet[9] = value
	if _, err := exchangeProbeFrame(connection, packet, 5); err != nil {
		return err
	}
	readback := []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(readback[5:], address)
	reply, err := exchangeProbeFrame(connection, readback, 6)
	if err != nil || reply[5] != value {
		return errProbeControlReadback
	}
	return nil
}

// defaultProbeLifecycleDeadlines fills the controller's default deadlines and
// bounds them. The fault tool applies the same defaults, so both compute the
// same profile facts hash for one session.
func defaultProbeLifecycleDeadlines(profile *ProbeLifecycleProfile) error {
	if profile.CheckingTapMS == 0 {
		profile.CheckingTapMS = 100
	} else if profile.CheckingTapMS < 10 || profile.CheckingTapMS > 1000 {
		return fmt.Errorf("Checking tap duration is outside 10..1000ms")
	}
	if profile.ReadyTimeoutMS == 0 {
		profile.ReadyTimeoutMS = 10000
	}
	if profile.StopTimeoutMS == 0 {
		profile.StopTimeoutMS = 10000
	}
	if profile.QuietMS == 0 {
		profile.QuietMS = 15000
	}
	readyLimit := 10000
	if _, _, native := profile.nativePCSX2(); native {
		readyLimit = 60000
	}
	if profile.ReadyTimeoutMS < 1 || profile.ReadyTimeoutMS > readyLimit || profile.StopTimeoutMS < 1 || profile.StopTimeoutMS > 10000 || profile.QuietMS < 1 || profile.QuietMS > 15000 {
		return fmt.Errorf("lifecycle deadlines exceed bounded first-slice limits")
	}
	return nil
}

// probeLifecycleFactsSHA pins the session facts that step receipts carry as
// profile_sha256. Requests and the outer wall deadline are left out, so a later
// invocation of the same session may replay with a new deadline.
func probeLifecycleFactsSHA(profile ProbeLifecycleProfile) string {
	profile.Requests, profile.WallDeadline = nil, nil
	raw, _ := json.Marshal(profile)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// probeLifecycleOperations lists every request operation; a nonce is its
// decimal ordinal, a hyphen and its operation.
const probeLifecycleOperations = `initial|newgame|prepare-scenario|prepare-load|resave|dismiss-notice|warm|warm-load|cold|cold-load|load|load-saved|select-saved-file|restore-saved|stop|pause|unpause|watch|recover|resume|scenario|restore|finish|observe-storage|observe-diagnostic|refuse-read-image|refuse-read-stale|observe-frame|refuse-capture`

var (
	probeLifecycleNonce        = regexp.MustCompile(`^([1-9][0-9]*)-(` + probeLifecycleOperations + `)$`)
	probeLifecycleEffectRecord = regexp.MustCompile(`^(([1-9][0-9]*)-(` + probeLifecycleOperations + `))-[0-9]{2}-([a-z0-9-]+?)(-repeat[0-9]+)?\.pending\.json$`)
)

// probeLifecycleRoot is the recovery state a lifecycle invocation inherits
// from every earlier invocation on the same root.
type probeLifecycleRoot struct {
	continued                     bool // something durable is on the root
	phase                         string
	epoch                         int
	lastNonce                     uint64
	lastSafeCardSHA               string
	recoveryAttempts              int
	readFailure, ambiguousFailure bool
	forcedEnd                     string // the launch refusal reason, or ""
}

// rebuildProbeLifecycleRoot rebuilds the continuation state from the root
// alone (plan 1.3, R2), never from the requests a continuation chooses to
// send. A nonce is durable once it has a step completion receipt or a
// pending effect receipt. In nonce order: a completed stop proves disposal
// and flushes the last safe card; a completed recover clears the read
// failure; any other durable step, or an unfinished stop or recover, names
// a process this invocation does not own, so the phase is unknown and only
// a stop is admitted. An unfinished watch or frame read is the read-only
// failure a recover may follow; any other unfinished effect (and an
// unfinished Windows stop, which may have ended the emulator by force)
// leaves the card ambiguous.
//
// The warm, cold and restore verification facts are memory-only and belong
// to one emulator process: no receipt restores them, so a continuation
// starts without them, and an admitted recover clears them before its
// relaunch runs, whether or not that relaunch then completes. The recovery
// bound (the attempt count and the read-failure state rebuilt here) does not
// read them, and the recovery budget tests hold that bound across
// continuations. The facts are read only where a saved Load, a handoff or a
// file navigation requires a fresh verification; that a missing fact can
// only refuse there is the intent and has no test of its own.
//
// Receipts can be deleted or forged on the root, so the rebuild trusts
// none of them by name:
//   - the attempt count is the largest any completed step carries, so
//     deleting a spent recover's own receipts does not refund it, and a
//     startup receipt newer than the rebuilt epoch refuses the continuation;
//   - each pending receipt must parse as this session's effect for its own
//     nonce, action and segment, with the hash of the request sent now;
//   - a forced end in a completed stop or in any cleanup-epoch record (or a
//     cleanup record that cannot be read) refuses every launch for good.
//
// The requests must carry every durable nonce in nonce order. A
// continuation that leaves one out or reorders them is refused as a whole,
// because the receipts it skipped would otherwise stop counting. A request
// that repeats a durable nonce keeps that nonce's first place. The run never
// runs an effect for a repeat: a repeat of a completed nonce is replayed from
// its receipt, and a repeat of a pending nonce reports UNKNOWN. So a repeat
// cannot hide a reorder or skip a nonce.
//
// A pending receipt is checked against the first request for its nonce that
// the run would execute: this session, phase requested, and the operation the
// nonce names. The run refuses any other request before it runs an effect,
// and every executable request for one nonce is identical.
func rebuildProbeLifecycleRoot(profile ProbeLifecycleProfile, receiptDir, factsSHA string) (probeLifecycleRoot, error) {
	state := probeLifecycleRoot{phase: "new"}
	entries, err := os.ReadDir(receiptDir)
	if err != nil && !os.IsNotExist(err) {
		return state, fmt.Errorf("lifecycle receipts unreadable: %w", err)
	}
	completed := map[string]bool{}
	ordinals := map[uint64]string{}
	pending := map[string][]string{} // nonce -> pending receipt names
	for _, entry := range entries {
		nonce, ordinal := "", ""
		if parts := probeLifecycleNonce.FindStringSubmatch(strings.TrimSuffix(entry.Name(), ".complete.json")); parts != nil && strings.HasSuffix(entry.Name(), ".complete.json") {
			nonce, ordinal = parts[0], parts[1]
			completed[nonce] = true
		} else if parts := probeLifecycleEffectRecord.FindStringSubmatch(entry.Name()); parts != nil {
			nonce, ordinal = parts[1], parts[2]
			pending[nonce] = append(pending[nonce], entry.Name())
		} else {
			continue
		}
		number, _ := strconv.ParseUint(ordinal, 10, 64)
		if other, ok := ordinals[number]; ok && other != nonce {
			return state, fmt.Errorf("durable lifecycle nonces %s and %s share an ordinal", other, nonce)
		}
		ordinals[number] = nonce
	}
	durable := slices.Sorted(maps.Keys(ordinals))
	sent := []uint64{}
	requests := map[string]ProbeLifecycleRequest{}
	for _, request := range profile.Requests {
		if parts := probeLifecycleNonce.FindStringSubmatch(request.Nonce); parts != nil {
			number, _ := strconv.ParseUint(parts[1], 10, 64)
			if ordinals[number] != request.Nonce {
				continue
			}
			if !slices.Contains(sent, number) {
				sent = append(sent, number)
			}
			_, known := requests[request.Nonce]
			if !known && request.Session == profile.Session && request.Phase == "requested" && parts[2] == request.Operation {
				requests[request.Nonce] = request
			}
		}
	}
	for index, number := range durable {
		switch {
		case !slices.Contains(sent, number):
			return state, fmt.Errorf("lifecycle continuation leaves out durable nonce %s", ordinals[number])
		case index >= len(sent) || sent[index] != number:
			return state, fmt.Errorf("lifecycle continuation reorders durable nonce %s", ordinals[number])
		}
	}
	for _, number := range durable {
		nonce := ordinals[number]
		operation := strings.TrimPrefix(nonce, strconv.FormatUint(number, 10)+"-")
		requestBytes, _ := json.Marshal(requests[nonce])
		requestSHA := fmt.Sprintf("%x", sha256.Sum256(requestBytes))
		for _, name := range pending[nonce] {
			parts := probeLifecycleEffectRecord.FindStringSubmatch(name)
			var effect ProbeLifecycleEffect
			data, err := readInput(filepath.Join(receiptDir, name), 1<<20)
			if err != nil || json.Unmarshal(data, &effect) != nil || effect.Phase != "pending" || effect.Nonce != nonce || effect.Action != parts[4] || effect.Session != profile.Session || !reflect.DeepEqual(effect.Segment, profile.Segment) || effect.RequestSHA256 != requestSHA {
				return state, fmt.Errorf("pending lifecycle receipt %s is not this session's effect for its request", name)
			}
		}
		state.continued, state.lastNonce, state.phase = true, number, "unknown"
		if !completed[nonce] {
			switch operation {
			case "watch", "observe-frame":
				state.readFailure = true
			case "stop":
				state.ambiguousFailure = state.ambiguousFailure || profile.Windows != nil
			default:
				state.ambiguousFailure = true
			}
			continue
		}
		var saved ProbeLifecycleStep
		data, err := readInput(filepath.Join(receiptDir, nonce+".complete.json"), 1<<20)
		if err != nil || json.Unmarshal(data, &saved) != nil || saved.Status != "COMPLETED" || saved.ProfileSHA256 != factsSHA || saved.Request.Nonce != nonce {
			return state, fmt.Errorf("completed lifecycle receipt %s is unreadable or belongs to another profile", nonce)
		}
		state.epoch = max(state.epoch, saved.Epoch)
		state.recoveryAttempts = max(state.recoveryAttempts, saved.RecoveryAttempts)
		if len(saved.ForcedEndUnknown) != 0 && state.forcedEnd == "" {
			state.forcedEnd = "an earlier forced end (" + nonce + ") left " + strings.Join(saved.ForcedEndUnknown, ", ") + " unknown; this root never relaunches"
		}
		switch operation {
		case "stop":
			state.phase, state.lastSafeCardSHA = "stopped", saved.CardAfter
		case "recover":
			state.readFailure, state.lastSafeCardSHA = false, saved.CardAfter
		}
	}
	startups, _ := filepath.Glob(filepath.Join(profile.Root, "startup-epoch-*.json"))
	for _, path := range startups {
		var epoch int
		if _, err := fmt.Sscanf(filepath.Base(path), "startup-epoch-%d.json", &epoch); err != nil || epoch > state.epoch {
			return state, fmt.Errorf("startup receipt %s is newer than the rebuilt epoch %d", filepath.Base(path), state.epoch)
		}
	}
	records, err := filepath.Glob(filepath.Join(profile.Root, "cleanup-epoch-*.json"))
	if err != nil {
		state.forcedEnd = "earlier cleanup records unreadable: " + err.Error()
	}
	for _, path := range records {
		var cleanup struct {
			ForcedEnd bool `json:"forced_end"`
		}
		if data, err := readInput(path, 1<<20); err != nil || json.Unmarshal(data, &cleanup) != nil {
			state.forcedEnd = "earlier cleanup record unreadable: " + filepath.Base(path)
		} else if cleanup.ForcedEnd && state.forcedEnd == "" {
			state.forcedEnd = "an earlier forced end (" + filepath.Base(path) + ") left PCSX2.ini unknown; this root never relaunches"
		}
	}
	return state, nil
}

// reportProbeArtifactRefusals journals each refusal the accounting recorded
// since the last report as a go-artifact-refusal event, and ends frame
// sampling with the first refusal's facts. The refused paths are already
// admitted as charged, so this event and the stop records can still be
// written. A refusal whose event cannot be published yet goes back on the
// queue, so a later drain (the STOP finalizer's) writes it. It returns how
// many refusals it took up.
func reportProbeArtifactRefusals(root string, journal *ProbeEventJournal, frameRun *ProbeFrameRun) (int, error) {
	if journal == nil || journal.Budget == nil {
		return 0, nil
	}
	pending := journal.Budget.pendingRefusals
	journal.Budget.pendingRefusals = nil
	var failure error
	for index, refusal := range pending {
		facts, _ := json.Marshal(refusal)
		if frameRun != nil && frameRun.Summary.Failure == "" {
			frameRun.Summary.Status, frameRun.Summary.Failure = "UNKNOWN", "artifact refusal: "+string(facts)
		}
		event, _ := json.Marshal(struct {
			Event   string `json:"event"`
			EventID int    `json:"event_id"`
			Time    string `json:"time"`
			*probeArtifactRefusal
		}{"go-artifact-refusal", len(journal.Events) + 1, time.Now().UTC().Format("2006-01-02T15:04:05-0700"), refusal})
		if _, err := publishProbeEvent(root, journal, event); err != nil {
			journal.Budget.pendingRefusals = append(pending[index:], journal.Budget.pendingRefusals...)
			failure = fmt.Errorf("artifact refusal event: %w", err)
			break
		}
	}
	return len(pending), failure
}

// probeForcedEndUnknown lists what a Windows forced end leaves unproven.
// PCSX2.ini and the playtime row may be cut mid-write. The card is proven
// only while it still holds the last stable bytes: the previous postflush
// (lastSafe) or, in the first epoch, the verified source card. An empty card
// hash (not yet flushed or unreadable) leaves it unknown.
func probeForcedEndUnknown(card, lastSafe, source string) []string {
	unknown := []string{"PCSX2.ini", probePlaytimeFile}
	baseline := lastSafe
	if baseline == "" {
		baseline = source
	}
	if card == "" || card != baseline {
		unknown = append(unknown, "card")
	}
	return unknown
}

// probeXephyrArgv is the one private Xephyr command: the campaign scheduler
// starts it and the launch planner admits only a server running exactly it.
func probeXephyrArgv(program, display, authority string) []string {
	return []string{program, display, "-screen", "1024x768", "-auth", authority, "-nolisten", "tcp", "-no-host-grab", "-noreset"}
}
