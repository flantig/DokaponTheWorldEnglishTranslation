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
	// ViGEmLicenses maps exactly probeKitViGEmLicenses to their pins: the
	// licence and notice files (the upstream licence texts and the
	// ViGEmClient copyright notice), all shipped beside the DLL in vigem/.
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

// probeKitViGEmLicenses is every licence and notice file a Windows kit ships
// in vigem/, sorted: the two upstream licence texts and NOTICE-ViGEmClient.txt,
// which records the copyright line the DLL and its sources carry (the MIT
// notice must travel with the DLL, and LICENSE-ViGEmClient.txt names an older
// one).
var probeKitViGEmLicenses = []string{"LICENSE-ViGEmBus.txt", "LICENSE-ViGEmClient.txt", "NOTICE-ViGEmClient.txt"}

// probeKitTestBinaryPath is where the guide unpacks the W-0 test binary; the
// Windows rig segment must pin exactly this path.
const probeKitTestBinaryPath = `C:\Dokapon\kit\tests\dokapon-go-tools.test.exe`

// probeRehearsalSoakSeconds is the shortest soak a rehearsal kit may declare.
// It applies only to the kit's coverage check: a rehearsal root is never
// credited, and the verdict reads measured length only.
const probeRehearsalSoakSeconds = 3600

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

// probeKitTestBinaryMember is the Windows test binary's place in the kit.
const probeKitTestBinaryMember = "tests/dokapon-go-tools.test.exe"

// probeKit is one kit being assembled: the decoded profile, the file pins by
// kit member name, the members read so far and what the checks learned.
type probeKit struct {
	profile    ProbeKitProfile
	windows    bool
	executable string // the controller's member name
	specMember string
	pins       map[string]RegistryInput
	members    map[string][]byte
	spec       ProbeSequenceSpec
	goVersion  string
}

// buildProbeKit checks a kit profile and assembles the kit; with apply it
// writes the ZIP to output, a new file outside any repository. It reads only
// the pinned local files and runs no child process: it never builds,
// fetches, tags or publishes anything, and the kit is never a release.
//
// The refusal stages run once each, in this order: decodeProbeKit (shape and
// every unpinned field at once), refuseProbeKitOutput, readPins (size and
// sha256), loadSpec (checkProbeCampaignSpec and the kit's platform, purpose,
// PCSX2 and image), checkBinaries (format, build settings, revision),
// checkSegments (settings, DLL and test binary pins, the rig's smoke),
// checkCriteria (coverage, a rehearsal soak from 1 h, emulators, the ViGEm
// build record) and addDerived. Every input is read again before
// publication. The same members always give the same ZIP; reproducing the
// binaries is the documented two-builds rule (rebuild, run again, compare
// kit_sha256).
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
	kit, err := decodeProbeKit(profileRaw)
	if err != nil {
		return err
	}
	if output != "" {
		if err := refuseProbeKitOutput(output); err != nil {
			return err
		}
	}
	if err := kit.readPins(); err != nil {
		return err
	}
	if err := kit.loadSpec(); err != nil {
		return err
	}
	if err := kit.checkBinaries(); err != nil {
		return err
	}
	preflight, err := kit.checkSegments()
	if err != nil {
		return err
	}
	if err := kit.checkCriteria(); err != nil {
		return err
	}
	sums, err := kit.addDerived(preflight)
	if err != nil {
		return err
	}
	packed, err := storedZip(kit.members, kit.executable, probeKitTestBinaryMember)
	if err != nil {
		return err
	}
	for name, input := range kit.pins {
		current, err := readInput(input.Path, input.Size)
		if err != nil || !bytes.Equal(current, kit.members[name]) {
			return fmt.Errorf("kit input %s changed before publication", name)
		}
	}
	if current, err := readInput(profilePath, 1<<20); err != nil || !bytes.Equal(current, profileRaw) {
		return fmt.Errorf("kit profile changed before publication")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(packed.Bytes()))
	if apply {
		if _, err := writeNewFile(output, nil, bytes.NewReader(packed.Bytes()), int64(packed.Len()), digest, 0600); err != nil {
			return err
		}
	}
	report := ProbeKitReport{Version: 1, Platform: kit.profile.Platform, Purpose: kit.profile.Purpose, Commit: kit.profile.Commit, GoVersion: kit.goVersion, Applied: apply, KitSHA256: digest, KitSize: packed.Len(), Members: sums,
		Limits: "Assembles pinned local files only; builds, fetches and publishes nothing. Every pin comes from one operator-written profile, so a coherent but stale set passes. The same inputs give the same ZIP; that the binaries reproduce is shown only by rebuilding from a clean checkout and comparing kit_sha256. Profile admission and the settings contract are left to the native preflight."}
	if output != "" {
		report.Output = filepath.Base(output) // never a host path
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// decodeProbeKit decodes a kit profile strictly, checks its shape (platform
// fields, the W-0 testdata and licence and notice file names, a plain guide
// file name) and lists every unpinned field at once, in table order, with
// what it waits for, so one run shows all that is missing.
func decodeProbeKit(raw []byte) (*probeKit, error) {
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true}); err != nil {
		return nil, err
	}
	kit := &probeKit{executable: "dokapon-go-tools", members: map[string][]byte{}}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&kit.profile); err != nil {
		return nil, fmt.Errorf("kit profile: %w", err)
	}
	profile := &kit.profile
	kit.windows = profile.Platform == "windows"
	guide := filepath.Base(profile.Guide.Path)
	switch {
	case profile.SourceFormat != "go-probe-kit-v1" || profile.Platform != "linux" && !kit.windows || profile.Purpose != "rehearsal" && profile.Purpose != "final":
		return nil, fmt.Errorf("kit profile needs source_format go-probe-kit-v1, a platform (linux or windows) and a purpose (rehearsal or final)")
	case !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(profile.Commit):
		return nil, fmt.Errorf("kit profile needs the controller's full 40-hex commit")
	case !kit.windows && (profile.TestBinary != nil || len(profile.Testdata) != 0 || profile.ViGEmClient != nil || profile.ViGEmRecord != nil || len(profile.ViGEmLicenses) != 0 || profile.ViGEmBusSetup != nil):
		return nil, fmt.Errorf("a Linux kit takes no test binary, testdata or ViGEm files")
	case kit.windows && (profile.TestBinary == nil || !slices.Equal(slices.Sorted(maps.Keys(profile.Testdata)), probeKitW0Testdata) || !slices.Equal(slices.Sorted(maps.Keys(profile.ViGEmLicenses)), probeKitViGEmLicenses)):
		return nil, fmt.Errorf("a Windows kit needs the test binary, exactly the W-0 testdata %v and the licence and notice files %v", probeKitW0Testdata, probeKitViGEmLicenses)
	case !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`).MatchString(guide) || strings.Contains(guide, ".."):
		return nil, fmt.Errorf("kit guide file name %q must be a plain name: letters, digits, dot, hyphen or underscore, no \"..\"", guide)
	}

	waiting := []string{}
	pending := func(field string, unpinned bool, reason string) {
		if unpinned {
			waiting = append(waiting, field+" ("+reason+")")
		}
	}
	filePending := func(field string, input *RegistryInput) {
		pending(field, input == nil || probeKitUnpinned(input.Path) || probeKitUnpinned(input.SHA256), "build or write it, then pin it")
	}
	filePending("controller", &profile.Controller)
	filePending("spec", &profile.Spec)
	filePending("settings", &profile.Settings)
	filePending("guide", &profile.Guide)
	if kit.windows {
		filePending("test_binary", profile.TestBinary)
		pending("vigem_client", profile.ViGEmClient == nil || probeKitUnpinned(profile.ViGEmClient.SHA256), "needs the Windows PC: build ViGEmClient.dll by the build record")
		pending("vigem_record", profile.ViGEmRecord == nil || probeKitUnpinned(profile.ViGEmRecord.SHA256), "needs the Windows PC: the filled ViGEmClient build record")
		pending("vigem_bus_setup", profile.ViGEmBusSetup == nil || profile.ViGEmBusSetup.Name == "" || probeKitUnpinned(profile.ViGEmBusSetup.SHA256), "needs the Windows PC: the ViGEmBus 1.22.0 release setup name and sha256")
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
		return nil, fmt.Errorf("kit profile has unpinned fields: %s", strings.Join(waiting, "; "))
	}

	if kit.windows {
		kit.executable += ".exe"
	}
	kit.specMember = "campaign/" + profile.Platform + "-" + profile.Purpose + ".json"
	kit.pins = map[string]RegistryInput{kit.executable: profile.Controller, kit.specMember: profile.Spec, "settings/PCSX2.ini": profile.Settings, "docs/" + guide: profile.Guide}
	if kit.windows {
		kit.pins[probeKitTestBinaryMember] = *profile.TestBinary
		for name, input := range profile.Testdata {
			kit.pins["tests/testdata/"+name] = input
		}
		kit.pins["vigem/ViGEmClient.dll"], kit.pins["vigem/PROVENANCE.md"] = *profile.ViGEmClient, *profile.ViGEmRecord
		for name, input := range profile.ViGEmLicenses {
			kit.pins["vigem/"+name] = input
		}
	}
	return kit, nil
}

// readPins reads every pinned file once (1 byte to 128 MiB) and holds it to
// its size and sha256; buildProbeKit reads each again before publication.
func (kit *probeKit) readPins() error {
	for name, input := range kit.pins {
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
		kit.members[name] = data
	}
	return nil
}

// loadSpec decodes the spec as -probe-sequence does, admits it through
// checkProbeCampaignSpec and holds it to the kit's platform, purpose, PCSX2
// program and release image.
func (kit *probeKit) loadSpec() error {
	raw := kit.members[kit.specMember]
	if err := checkJSON(checkedJSON{raw: raw, allObjects: true, text: true, nonNull: true}); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&kit.spec); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	if err := checkProbeCampaignSpec(kit.spec); err != nil {
		return fmt.Errorf("kit spec: %w", err)
	}
	spec, profile := kit.spec, kit.profile
	switch {
	case spec.Platform != profile.Platform || spec.Purpose != profile.Purpose:
		return fmt.Errorf("kit spec is a %s %s campaign, the kit a %s %s kit", spec.Platform, spec.Purpose, profile.Platform, profile.Purpose)
	case spec.ProgramSHA256 != profile.PCSX2SHA256:
		return fmt.Errorf("kit spec pins another PCSX2 program than pcsx2_program_sha256")
	case spec.ReleaseImageSHA256 != profile.ReleaseImageSHA256:
		return fmt.Errorf("kit spec pins another release image than release_image_sha256")
	}
	return nil
}

// checkBinaries holds the controller (and the Windows test binary) to the
// kit's platform: the executable format, amd64, -trimpath, no cgo on
// Windows, the nativex11 tag when Linux segments drive a private-x11 pad,
// and for the controller the clean revision of the commit. A go test -c
// binary carries no vcs stamp, so the test binary is bound to the commit by
// the spec pin and the two-builds rule.
func (kit *probeKit) checkBinaries() error {
	x11 := false
	for _, segment := range kit.spec.Segments {
		x11 = x11 || segment.Profile != nil && segment.Profile.PadBackend == "private-x11"
	}
	magic := []byte("\x7fELF")
	if kit.windows {
		magic = []byte("MZ")
	}
	for _, binary := range []string{kit.executable, probeKitTestBinaryMember} {
		program, present := kit.members[binary]
		if !present {
			continue
		}
		if !bytes.HasPrefix(program, magic) {
			return fmt.Errorf("kit binary %s is not a %s executable", binary, kit.profile.Platform)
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
		case settings["GOOS"] != kit.profile.Platform || settings["GOARCH"] != "amd64" || settings["-trimpath"] != "true":
			return fmt.Errorf("kit binary %s is built for %s/%s with -trimpath=%s, not %s/amd64 with -trimpath", binary, settings["GOOS"], settings["GOARCH"], settings["-trimpath"], kit.profile.Platform)
		case kit.windows && settings["CGO_ENABLED"] != "0":
			return fmt.Errorf("kit binary %s is built with cgo; the Windows kit needs CGO_ENABLED=0", binary)
		case !kit.windows && x11 && !slices.Contains(strings.Split(settings["-tags"], ","), "nativex11"):
			return fmt.Errorf("kit binary %s lacks the nativex11 tag its private-x11 segments need", binary)
		case binary == kit.executable && (settings["vcs.revision"] != kit.profile.Commit || settings["vcs.modified"] != "false"):
			return fmt.Errorf("kit controller revision is %q (modified %q), not the clean commit %s", settings["vcs.revision"], settings["vcs.modified"], kit.profile.Commit)
		}
		if binary == kit.executable {
			kit.goVersion = info.GoVersion
		}
	}
	return nil
}

// checkSegments holds every segment to the kit's pins (the PCSX2.ini, on
// Windows the vigem-x360 pad with the kit's DLL and the rig's test binary at
// the guide's path) and returns the profile the rig preflights.
func (kit *probeKit) checkSegments() (*ProbeLifecycleProfile, error) {
	rig := -1
	for position, segment := range kit.spec.Segments {
		if segment.Kind == "rig" && rig < 0 {
			rig = position
		}
		// checkProbeCampaignSpec lets only a Windows rig pin a test binary.
		if testBinary := segment.TestBinary; testBinary != nil && (!kit.windows || testBinary.Path != probeKitTestBinaryPath || testBinary.Size != kit.profile.TestBinary.Size || testBinary.SHA256 != kit.profile.TestBinary.SHA256) {
			return nil, fmt.Errorf("kit spec segment %s pins another test binary than %s with the kit's size and sha256", segment.ID, probeKitTestBinaryPath)
		}
		if segment.Profile == nil {
			continue
		}
		settings := segment.Profile.Inputs["settings"]
		if settings.Size != kit.profile.Settings.Size || settings.SHA256 != kit.profile.Settings.SHA256 {
			return nil, fmt.Errorf("kit spec segment %s pins another PCSX2.ini than the kit's settings", segment.ID)
		}
		if kit.windows {
			client := segment.Profile.Windows
			if segment.Profile.PadBackend != "vigem-x360" || client == nil || client.ViGEmClient == nil || client.ViGEmClient.Size != kit.profile.ViGEmClient.Size || client.ViGEmClient.SHA256 != kit.profile.ViGEmClient.SHA256 {
				return nil, fmt.Errorf("kit spec segment %s does not drive the vigem-x360 pad with the kit's ViGEmClient.dll", segment.ID)
			}
		}
	}
	if rig < 0 {
		return nil, fmt.Errorf("kit spec has no rig segment")
	}
	preflight := probeRigSmokeProfile(kit.spec, rig)
	if preflight == nil {
		return nil, fmt.Errorf("kit spec has no smoke depending on the rig to preflight")
	}
	return preflight, nil
}

// checkCriteria requires that the spec can satisfy every criterion of its
// platform, crediting each segment as if it passed (a soak by its
// frame_sampling.max_run_seconds budget; a rehearsal kit's soak counts from
// probeRehearsalSoakSeconds, and a length refusal names the floor); a final
// kit's PCSX2 hash in the criteria map's emulators (otherwise every final
// verdict refuses); and on Windows a build record without FILL that names the
// DLL's sha256.
func (kit *probeKit) checkCriteria() error {
	criteria, err := loadProbeCriteria()
	if err != nil {
		return err
	}
	passed := []probeCreditedSegment{}
	for _, segment := range kit.spec.Segments {
		run := ProbeSegmentRun{Profile: segment.Profile}
		if segment.Profile != nil && segment.Profile.Frames != nil {
			budget := time.Duration(segment.Profile.Frames.MaxRunSeconds) * time.Second
			run.Report = &ProbeLifecycleReport{Timing: &ProbeLifecycleTiming{ElapsedNS: budget.Nanoseconds()}}
		}
		passed = append(passed, probeCreditedSegment{kind: segment.Kind, run: run})
	}
	for _, criterion := range criteria.Criteria {
		if criterion.Platform != kit.profile.Platform {
			continue
		}
		// Clamp on a clone so the shared criteria stay untouched.
		required := slices.Clone(criterion.Required)
		if kit.profile.Purpose == "rehearsal" {
			for index := range required {
				if required[index].MinSeconds != 0 {
					required[index].MinSeconds = min(required[index].MinSeconds, probeRehearsalSoakSeconds)
				}
			}
		}
		missing := missingProbeEvidence(required, passed)
		if missing == "" {
			continue
		}
		// The message names the failing kind; add the floor hint when that kind has a soak bound.
		for _, requirement := range required {
			if requirement.MinSeconds != 0 && strings.Contains(missing, " passing "+requirement.Kind+" segment") {
				missing += fmt.Sprintf(" (a %s soak counts from %d s of frame_sampling.max_run_seconds)", kit.profile.Purpose, requirement.MinSeconds)
				break
			}
		}
		return fmt.Errorf("kit spec cannot satisfy %s: %s", criterion.ID, missing)
	}
	if kit.profile.Purpose == "final" && !slices.Contains(criteria.Emulators, kit.profile.PCSX2SHA256) {
		return fmt.Errorf("a final kit needs the PCSX2 hash in the criteria map's emulators; until the freeze every final verdict refuses")
	}
	if kit.windows {
		record := string(kit.members["vigem/PROVENANCE.md"])
		if strings.Contains(record, "FILL") || !strings.Contains(record, kit.profile.ViGEmClient.SHA256) {
			return fmt.Errorf("the ViGEmClient build record still holds FILL or lacks the DLL's sha256")
		}
	}
	return nil
}

// addDerived writes the members the command derives, never by hand: the
// profile the owner preflights (the very bytes W-0 preflights), the segment
// folders the guide creates, kit-provenance.json and SHA256SUMS.txt (every
// other member). It returns every member's sha256 for the report.
func (kit *probeKit) addDerived(preflight *ProbeLifecycleProfile) (map[string]string, error) {
	preflightRaw, err := json.Marshal(preflight)
	if err != nil {
		return nil, err
	}
	kit.members["profiles/preflight.profile.json"] = preflightRaw
	roots := ""
	for _, segment := range kit.spec.Segments {
		if segment.Profile != nil {
			roots += segment.ID + "\n"
		}
	}
	kit.members["campaign/segment-roots.txt"] = []byte(roots)
	sums := map[string]string{}
	for name, data := range kit.members {
		sums[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	profile := kit.profile
	provenance := map[string]any{"version": 1, "platform": profile.Platform, "purpose": profile.Purpose, "commit": profile.Commit, "go_version": kit.goVersion, "criteria_sha256": fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData)), "pcsx2_program_sha256": profile.PCSX2SHA256, "release_image_sha256": profile.ReleaseImageSHA256, "members": maps.Clone(sums)}
	if kit.windows {
		provenance["vigem_bus_setup"] = profile.ViGEmBusSetup
	}
	provenanceRaw, err := json.MarshalIndent(provenance, "", "  ")
	if err != nil {
		return nil, err
	}
	kit.members["kit-provenance.json"] = provenanceRaw
	sums["kit-provenance.json"] = fmt.Sprintf("%x", sha256.Sum256(provenanceRaw))
	lines := []string{}
	for _, name := range slices.Sorted(maps.Keys(sums)) {
		lines = append(lines, sums[name]+"  "+name+"\n")
	}
	kit.members["SHA256SUMS.txt"] = []byte(strings.Join(lines, ""))
	sums["SHA256SUMS.txt"] = fmt.Sprintf("%x", sha256.Sum256(kit.members["SHA256SUMS.txt"]))
	return sums, nil
}

// refuseProbeKitOutput refuses a kit path that is relative or unclean, that
// already exists (also for a check-only run), or that lies inside a
// repository. The nearest existing ancestor is resolved through symlinks
// first, so a symlinked parent cannot lead into a repository; from there
// every folder up to the root is checked for .git (a folder, or the file of
// a worktree or submodule) and for a bare repository (HEAD beside objects/).
// A repository reached only through a later mount or a GIT_DIR setting is not
// detected.
func refuseProbeKitOutput(output string) error {
	if !cleanAbsolutePath(output) {
		return fmt.Errorf("kit output needs an absolute, clean path")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		return fmt.Errorf("kit output %s already exists or cannot be checked; choose a new file", output)
	}
	existing := filepath.Dir(output)
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return fmt.Errorf("kit output %s has no existing folder above it", output)
		}
		existing = parent
	}
	resolved, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return fmt.Errorf("kit output folder %s: %w", existing, err)
	}
	for folder := resolved; ; folder = filepath.Dir(folder) {
		_, gitErr := os.Lstat(filepath.Join(folder, ".git"))
		head, headErr := os.Lstat(filepath.Join(folder, "HEAD"))
		objects, objectsErr := os.Lstat(filepath.Join(folder, "objects"))
		bare := headErr == nil && head.Mode().IsRegular() && objectsErr == nil && objects.IsDir()
		if gitErr == nil || bare {
			return fmt.Errorf("kit output %s is inside the repository at %s; write kits outside any repository", output, folder)
		}
		if parent := filepath.Dir(folder); parent == folder {
			return nil
		}
	}
}
