package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

// ProbeKitProfile pins every file of a campaign kit: the ZIP an operator
// carries to the machine that runs one platform's campaign (the Windows PC,
// or the Linux rig). It is written by hand, so every pin comes from one
// operator: a coherent but stale set passes. Paths are local files on the
// build host; the kit stores none of them. Windows-only fields must be
// absent from a Linux kit.
type ProbeKitProfile struct {
	SourceFormat string                   `json:"source_format"` // go-probe-kit-v1
	Platform     string                   `json:"platform"`      // linux or windows
	Purpose      string                   `json:"purpose"`       // rehearsal or final
	Commit       string                   `json:"commit"`        // the controller's full revision
	Controller   RegistryInput            `json:"controller"`
	TestBinary   *RegistryInput           `json:"test_binary,omitempty"` // Windows: the W-0 native test binary
	Spec         RegistryInput            `json:"spec"`
	Settings     RegistryInput            `json:"settings"`
	Testdata     map[string]RegistryInput `json:"testdata,omitempty"` // Windows: exactly probeKitW0Testdata
	Guide        RegistryInput            `json:"guide"`
	ViGEmClient  *RegistryInput           `json:"vigem_client,omitempty"`
	ViGEmRecord  *RegistryInput           `json:"vigem_record,omitempty"`
	// ViGEmLicenses maps LICENSE-ViGEmClient.txt and LICENSE-ViGEmBus.txt
	// to the upstream licence texts.
	ViGEmLicenses      map[string]RegistryInput `json:"vigem_licenses,omitempty"`
	ViGEmBusSetup      *ProbeKitSetup           `json:"vigem_bus_setup,omitempty"`
	PCSX2SHA256        string                   `json:"pcsx2_program_sha256"`
	ReleaseImageSHA256 string                   `json:"release_image_sha256"`
}

// ProbeKitSetup records an installer the owner fetches from upstream; the
// kit never ships it.
type ProbeKitSetup struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// ProbeKitReport is what -probe-kit prints: the kit's hash and every
// member's, which the private records keep as the kit report.
type ProbeKitReport struct {
	Version   int               `json:"version"`
	Platform  string            `json:"platform"`
	Purpose   string            `json:"purpose"`
	Commit    string            `json:"commit"`
	GoVersion string            `json:"go_version"`
	Applied   bool              `json:"applied"`
	Output    string            `json:"output,omitempty"`
	KitSHA256 string            `json:"kit_sha256"`
	KitSize   int               `json:"kit_size"`
	Members   map[string]string `json:"members"`
	Limits    string            `json:"limits"`
}

// probeKitW0Testdata is every fixture the W-0 native tests read from
// tests/testdata (the kit recipe's inotify survey): TestProbeRecords reads
// the first seven, TestProbeCampaignScale the two lifecycle fixtures, and its
// child may read probe-capture.json. Re-check it whenever a W-0 test changes.
var probeKitW0Testdata = []string{"probe-capture.json", "probe-evidence.json", "probe-flatpak.json", "probe-frame-normalization.zip", "probe-lifecycle-policy.json", "probe-lifecycle.json", "probe-memory.json", "probe-paired.json", "probe-records.json"}

var probeKitViGEmLicenses = []string{"LICENSE-ViGEmBus.txt", "LICENSE-ViGEmClient.txt"}

// probeKitTestBinaryPath is where the guide unpacks the W-0 test binary; the
// Windows rig segment must pin exactly this path.
const probeKitTestBinaryPath = `C:\Dokapon\kit\tests\dokapon-go-tools.test.exe`

// probeKitBuildInfo reads a binary's Go build information; tests replace it
// for stand-in binaries.
var probeKitBuildInfo = func(program []byte) (*debug.BuildInfo, error) {
	return buildinfo.Read(bytes.NewReader(program))
}

// probeKitUnpinned reports a value an operator has not filled in yet: empty,
// FILL, or a hash of zeros.
func probeKitUnpinned(value string) bool {
	return value == "" || strings.Contains(value, "FILL") || strings.Trim(value, "0") == ""
}

// buildProbeKit checks a kit profile and assembles the kit; with apply it
// writes the ZIP to output, a new file outside any repository. It reads only
// the pinned local files and runs no child process: it never builds,
// fetches, tags or publishes anything, and the kit is never a release.
//
// Refusals, in order: the profile's shape; every unpinned field at once,
// each with what it waits for (the Windows PC or the image freeze); each
// pin's size and sha256; the controller (and Windows test binary) build
// info, executable format and revision; the spec through
// checkProbeCampaignSpec, against the kit's platform, purpose, PCSX2 and
// image; every segment profile against the settings (and DLL) pins; every
// criterion of the platform through missingProbeEvidence over the spec's
// segments as if each passed, a soak counting by its run-time budget; a
// final kit's PCSX2 hash in the criteria map's emulators; the filled ViGEm
// build record. The ZIP is encoded twice and must match itself (the same
// inputs give the same bytes; reproducing the binaries is the documented
// two-builds rule), and every input is read again before publication.
//
// Profile admission and the settings contract are not judged here, on
// either platform: a Windows profile cannot be admitted on Linux (it stops
// at errProbeWindowsLaunch), so both kits leave them to the native preflight
// on the target machine (profiles/preflight.profile.json) and the
// scheduler's own start.
func buildProbeKit(profilePath, output string, apply bool, stdout io.Writer) error {
	profileRaw, err := readInput(profilePath, 1<<20)
	if err != nil {
		return err
	}
	if err := checkJSON(checkedJSON{raw: profileRaw, allObjects: true, text: true, nonNull: true}); err != nil {
		return err
	}
	var profile ProbeKitProfile
	decoder := json.NewDecoder(bytes.NewReader(profileRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return fmt.Errorf("kit profile: %w", err)
	}
	windows := profile.Platform == "windows"
	switch {
	case profile.SourceFormat != "go-probe-kit-v1" || profile.Platform != "linux" && !windows || profile.Purpose != "rehearsal" && profile.Purpose != "final":
		return fmt.Errorf("kit profile needs source_format go-probe-kit-v1, a platform (linux or windows) and a purpose (rehearsal or final)")
	case !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(profile.Commit):
		return fmt.Errorf("kit profile needs the controller's full 40-hex commit")
	case !windows && (profile.TestBinary != nil || len(profile.Testdata) != 0 || profile.ViGEmClient != nil || profile.ViGEmRecord != nil || len(profile.ViGEmLicenses) != 0 || profile.ViGEmBusSetup != nil):
		return fmt.Errorf("a Linux kit takes no test binary, testdata or ViGEm files")
	case windows && (profile.TestBinary == nil || !slices.Equal(slices.Sorted(maps.Keys(profile.Testdata)), probeKitW0Testdata) || !slices.Equal(slices.Sorted(maps.Keys(profile.ViGEmLicenses)), probeKitViGEmLicenses)):
		return fmt.Errorf("a Windows kit needs the test binary, exactly the W-0 testdata %v and the licences %v", probeKitW0Testdata, probeKitViGEmLicenses)
	}
	if output != "" {
		if err := refuseProbeKitOutput(output); err != nil {
			return err
		}
	}

	// Every unpinned field is listed at once, in table order, with what it
	// waits for, so one run shows all that is missing.
	waiting := []string{}
	pending := func(field string, unpinned bool, reason string) {
		if unpinned {
			waiting = append(waiting, field+" ("+reason+")")
		}
	}
	for _, field := range []struct {
		name  string
		input *RegistryInput
	}{{"controller", &profile.Controller}, {"test_binary", profile.TestBinary}, {"spec", &profile.Spec}, {"settings", &profile.Settings}, {"guide", &profile.Guide}} {
		if windows || field.name != "test_binary" {
			pending(field.name, field.input == nil || probeKitUnpinned(field.input.Path) || probeKitUnpinned(field.input.SHA256), "build or write it, then pin it")
		}
	}
	if windows {
		pending("vigem_client", profile.ViGEmClient == nil || probeKitUnpinned(profile.ViGEmClient.SHA256), "needs the Windows PC: build ViGEmClient.dll by the build record")
		pending("vigem_record", profile.ViGEmRecord == nil || probeKitUnpinned(profile.ViGEmRecord.SHA256), "needs the Windows PC: the filled ViGEmClient build record")
		pending("vigem_bus_setup", profile.ViGEmBusSetup == nil || profile.ViGEmBusSetup.Name == "" || probeKitUnpinned(profile.ViGEmBusSetup.SHA256), "needs the Windows PC: the ViGEmBus "+probeViGEmBusVersion+" setup name and sha256")
		pending("pcsx2_program_sha256", probeKitUnpinned(profile.PCSX2SHA256), "needs the Windows PC: pin pcsx2-qt.exe")
	} else {
		pending("pcsx2_program_sha256", probeKitUnpinned(profile.PCSX2SHA256), "pin the Linux PCSX2 program")
	}
	imageWait := "pin the current release image"
	if profile.Purpose == "final" {
		imageWait = "needs the image freeze"
	}
	pending("release_image_sha256", probeKitUnpinned(profile.ReleaseImageSHA256), imageWait)
	if len(waiting) != 0 {
		return fmt.Errorf("kit profile has unpinned fields: %s", strings.Join(waiting, "; "))
	}

	// Each pinned file becomes one kit member, read once here and again
	// before publication.
	executable := "dokapon-go-tools"
	if windows {
		executable += ".exe"
	}
	specMember := "campaign/" + profile.Platform + "-" + profile.Purpose + ".json"
	pins := map[string]RegistryInput{executable: profile.Controller, specMember: profile.Spec, "settings/PCSX2.ini": profile.Settings, "docs/" + filepath.Base(profile.Guide.Path): profile.Guide}
	if windows {
		pins["tests/dokapon-go-tools.test.exe"] = *profile.TestBinary
		for name, input := range profile.Testdata {
			pins["tests/testdata/"+name] = input
		}
		pins["vigem/ViGEmClient.dll"], pins["vigem/PROVENANCE.md"] = *profile.ViGEmClient, *profile.ViGEmRecord
		for name, input := range profile.ViGEmLicenses {
			pins["vigem/"+name] = input
		}
	}
	members := map[string][]byte{}
	for name, input := range pins {
		if input.Size < 1 || input.Size > 128<<20 {
			return fmt.Errorf("kit input %s pins %d bytes, outside 1 byte to 128 MiB", name, input.Size)
		}
		data, err := readInput(input.Path, input.Size)
		if err != nil {
			return fmt.Errorf("kit input %s: %w", name, err)
		}
		if int64(len(data)) != input.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != input.SHA256 {
			return fmt.Errorf("kit input %s (%s) differs from its pin", name, input.Path)
		}
		members[name] = data
	}

	// The spec, decoded as -probe-sequence decodes it.
	var spec ProbeSequenceSpec
	specDecoder := json.NewDecoder(bytes.NewReader(members[specMember]))
	specDecoder.DisallowUnknownFields()
	if err := checkJSON(checkedJSON{raw: members[specMember], allObjects: true, text: true, nonNull: true}); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	if err := specDecoder.Decode(&spec); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	if err := checkProbeCampaignSpec(spec); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	switch {
	case spec.Platform != profile.Platform || spec.Purpose != profile.Purpose:
		return fmt.Errorf("kit spec is a %s %s campaign, the kit a %s %s kit", spec.Platform, spec.Purpose, profile.Platform, profile.Purpose)
	case spec.ProgramSHA256 != profile.PCSX2SHA256:
		return fmt.Errorf("kit spec pins another PCSX2 program than pcsx2_program_sha256")
	case spec.ReleaseImageSHA256 != profile.ReleaseImageSHA256:
		return fmt.Errorf("kit spec pins another release image than release_image_sha256")
	}

	// The binaries: format, build settings and, for the controller, the
	// revision. A go test -c binary carries no vcs stamp, so the test binary
	// is bound to the commit by the spec pin and the two-builds rule.
	x11 := false
	for _, segment := range spec.Segments {
		x11 = x11 || segment.Profile != nil && segment.Profile.PadBackend == "private-x11"
	}
	goVersion := ""
	for _, binary := range []string{executable, "tests/dokapon-go-tools.test.exe"} {
		program, present := members[binary]
		if !present {
			continue
		}
		magic := []byte("\x7fELF")
		if windows {
			magic = []byte("MZ")
		}
		if !bytes.HasPrefix(program, magic) {
			return fmt.Errorf("kit binary %s is not a %s executable", binary, profile.Platform)
		}
		info, err := probeKitBuildInfo(program)
		if err != nil {
			return fmt.Errorf("kit binary %s has no Go build information: %w", binary, err)
		}
		settings := map[string]string{}
		for _, setting := range info.Settings {
			settings[setting.Key] = setting.Value
		}
		switch {
		case settings["GOOS"] != profile.Platform || settings["GOARCH"] != "amd64" || settings["-trimpath"] != "true":
			return fmt.Errorf("kit binary %s is built for %s/%s with -trimpath=%s, not %s/amd64 with -trimpath", binary, settings["GOOS"], settings["GOARCH"], settings["-trimpath"], profile.Platform)
		case windows && settings["CGO_ENABLED"] != "0":
			return fmt.Errorf("kit binary %s is built with cgo; the Windows kit needs CGO_ENABLED=0", binary)
		case !windows && x11 && !slices.Contains(strings.Split(settings["-tags"], ","), "nativex11"):
			return fmt.Errorf("kit binary %s lacks the nativex11 tag its private-x11 segments need", binary)
		case binary == executable && (settings["vcs.revision"] != profile.Commit || settings["vcs.modified"] != "false"):
			return fmt.Errorf("kit controller revision is %q (modified %q), not the clean commit %s", settings["vcs.revision"], settings["vcs.modified"], profile.Commit)
		}
		if binary == executable {
			goVersion = info.GoVersion
		}
	}

	// Every segment against the kit's pins. The rig's test binary is the
	// kit's, at the guide's path.
	rig := -1
	for position, segment := range spec.Segments {
		if segment.Kind == "rig" && rig < 0 {
			rig = position
		}
		if segment.TestBinary != nil && (segment.TestBinary.Path != probeKitTestBinaryPath || segment.TestBinary.Size != profile.TestBinary.Size || segment.TestBinary.SHA256 != profile.TestBinary.SHA256) {
			return fmt.Errorf("kit spec segment %s pins another test binary than %s with the kit's size and sha256", segment.ID, probeKitTestBinaryPath)
		}
		if segment.Profile == nil {
			continue
		}
		settings := segment.Profile.Inputs["settings"]
		if settings.Size != profile.Settings.Size || settings.SHA256 != profile.Settings.SHA256 {
			return fmt.Errorf("kit spec segment %s pins another PCSX2.ini than the kit's settings", segment.ID)
		}
		if windows {
			client := segment.Profile.Windows
			if segment.Profile.PadBackend != "vigem-x360" || client == nil || client.ViGEmClient == nil || client.ViGEmClient.Size != profile.ViGEmClient.Size || client.ViGEmClient.SHA256 != profile.ViGEmClient.SHA256 {
				return fmt.Errorf("kit spec segment %s does not drive the vigem-x360 pad with the kit's ViGEmClient.dll", segment.ID)
			}
		}
	}
	if rig < 0 {
		return fmt.Errorf("kit spec has no rig segment")
	}
	preflight := probeRigSmokeProfile(spec, rig)
	if preflight == nil {
		return fmt.Errorf("kit spec has no smoke depending on the rig to preflight")
	}

	// The spec must be able to satisfy every criterion of its platform:
	// each segment is credited as if it passed.
	criteria, err := loadProbeCriteria()
	if err != nil {
		return err
	}
	passed := []probeCreditedSegment{}
	for _, segment := range spec.Segments {
		run := ProbeSegmentRun{Profile: segment.Profile}
		if segment.Profile != nil && segment.Profile.Frames != nil {
			budget := time.Duration(segment.Profile.Frames.MaxRunSeconds) * time.Second
			run.Report = &ProbeLifecycleReport{Timing: &ProbeLifecycleTiming{ElapsedNS: budget.Nanoseconds()}}
		}
		passed = append(passed, probeCreditedSegment{kind: segment.Kind, run: run})
	}
	for _, criterion := range criteria.Criteria {
		if criterion.Platform != profile.Platform {
			continue
		}
		if missing := missingProbeEvidence(criterion.Required, passed); missing != "" {
			return fmt.Errorf("kit spec cannot satisfy %s: %s", criterion.ID, missing)
		}
	}
	if profile.Purpose == "final" && !slices.Contains(criteria.Emulators, profile.PCSX2SHA256) {
		return fmt.Errorf("a final kit needs the PCSX2 hash in the criteria map's emulators; until the freeze every final verdict refuses")
	}
	if windows {
		record := string(members["vigem/PROVENANCE.md"])
		if strings.Contains(record, "FILL") || !strings.Contains(record, profile.ViGEmClient.SHA256) {
			return fmt.Errorf("the ViGEmClient build record still holds FILL or lacks the DLL's sha256")
		}
	}

	// Derived members: the profile the owner preflights (the very bytes W-0
	// preflights), the segment folders the guide creates, the provenance and
	// the checksums.
	members["profiles/preflight.profile.json"], _ = json.Marshal(preflight)
	roots := ""
	for _, segment := range spec.Segments {
		if segment.Profile != nil {
			roots += segment.ID + "\n"
		}
	}
	members["campaign/segment-roots.txt"] = []byte(roots)
	sums := map[string]string{}
	for name, data := range members {
		sums[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	provenance := map[string]any{"version": 1, "platform": profile.Platform, "purpose": profile.Purpose, "commit": profile.Commit, "go_version": goVersion, "criteria_sha256": fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData)), "pcsx2_program_sha256": profile.PCSX2SHA256, "release_image_sha256": profile.ReleaseImageSHA256, "members": sums}
	if windows {
		provenance["vigem_bus_setup"] = profile.ViGEmBusSetup
	}
	members["kit-provenance.json"], _ = json.MarshalIndent(provenance, "", "  ")
	sums["kit-provenance.json"] = fmt.Sprintf("%x", sha256.Sum256(members["kit-provenance.json"]))
	lines := []string{}
	for _, name := range slices.Sorted(maps.Keys(sums)) {
		lines = append(lines, sums[name]+"  "+name+"\n")
	}
	members["SHA256SUMS.txt"] = []byte(strings.Join(lines, ""))

	kit, err := storedZip(members)
	if err != nil {
		return err
	}
	again, err := storedZip(members)
	if err != nil || !bytes.Equal(kit.Bytes(), again.Bytes()) {
		return fmt.Errorf("kit ZIP is not reproducible from the same members")
	}
	for name, input := range pins {
		current, err := readInput(input.Path, input.Size)
		if err != nil || !bytes.Equal(current, members[name]) {
			return fmt.Errorf("kit input %s changed before publication", name)
		}
	}
	if current, err := readInput(profilePath, 1<<20); err != nil || !bytes.Equal(current, profileRaw) {
		return fmt.Errorf("kit profile changed before publication")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(kit.Bytes()))
	if apply {
		if _, err := writeNewFile(output, nil, bytes.NewReader(kit.Bytes()), int64(kit.Len()), digest, 0600); err != nil {
			return err
		}
	}
	sums["SHA256SUMS.txt"] = fmt.Sprintf("%x", sha256.Sum256(members["SHA256SUMS.txt"]))
	report := ProbeKitReport{Version: 1, Platform: profile.Platform, Purpose: profile.Purpose, Commit: profile.Commit, GoVersion: goVersion, Applied: apply, Output: output, KitSHA256: digest, KitSize: kit.Len(), Members: sums,
		Limits: "Assembles pinned local files only; builds, fetches and publishes nothing. Every pin comes from one operator-written profile, so a coherent but stale set passes. Proves the ZIP is reproducible from identical inputs, not that the binaries are: rebuild from a clean checkout and compare the kit hash. Profile admission and the settings contract are left to the native preflight."}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// refuseProbeKitOutput refuses a kit path inside any repository (an
// ancestor folder holding .git, a folder or a worktree file), so a kit is
// never committed by accident.
func refuseProbeKitOutput(output string) error {
	if !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return fmt.Errorf("kit output needs an absolute, clean path")
	}
	for folder := filepath.Dir(output); ; folder = filepath.Dir(folder) {
		if _, err := os.Lstat(filepath.Join(folder, ".git")); err == nil {
			return fmt.Errorf("kit output %s is inside the repository at %s; write kits outside any repository", output, folder)
		}
		if parent := filepath.Dir(folder); parent == folder {
			return nil
		}
	}
}
