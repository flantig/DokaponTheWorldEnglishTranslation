package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// TestProbeKit builds Linux and Windows kits from stand-in files. Its full
// specs (plan 3.2 for Windows, the Linux campaign for .03, .05 and .06) are
// the first end-to-end check of a whole campaign spec through
// checkProbeCampaignSpec and missingProbeEvidence: every criterion of the
// platform must be satisfiable, and dropping one story or shortening the
// soak names the gap. The binaries are stand-ins, so their Go build
// information comes from the probeKitBuildInfo seam.
func TestProbeKit(t *testing.T) {
	hookRecipe, err := probeHookRecipe()
	if err != nil {
		t.Fatal(err)
	}
	storyOrder, err := probeStoryOrder()
	if err != nil {
		t.Fatal(err)
	}
	var shipped ProbeCriteriaMap
	if err := json.Unmarshal(probeCriteriaData, &shipped); err != nil {
		t.Fatal(err)
	}
	cohorts := shipped.Criteria[0].Required[0].Cohorts
	commit := strings.Repeat("ab", 20)
	pcsx2, release, hook := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	shippedCriteria := probeCriteriaData
	t.Cleanup(func() { probeCriteriaData = shippedCriteria })
	buildSettings := map[string]string{}
	original := probeKitBuildInfo
	t.Cleanup(func() { probeKitBuildInfo = original })
	probeKitBuildInfo = func([]byte) (*debug.BuildInfo, error) {
		info := &debug.BuildInfo{GoVersion: "go1.test"}
		for _, key := range slices.Sorted(maps.Keys(buildSettings)) {
			info.Settings = append(info.Settings, debug.BuildSetting{Key: key, Value: buildSettings[key]})
		}
		return info, nil
	}

	// fixture writes the stand-in inputs and a full campaign spec for one
	// platform and purpose, and returns the kit profile pinning them.
	fixture := func(t *testing.T, platform, purpose string, editSpec func(*ProbeSequenceSpec)) ProbeKitProfile {
		t.Helper()
		dir := t.TempDir()
		pin := func(name string, data []byte) RegistryInput {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, data, 0600) != nil {
				t.Fatal("stand-in", name, err)
			}
			return RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
		}
		windows := platform == "windows"
		buildSettings = map[string]string{"GOOS": platform, "GOARCH": "amd64", "-trimpath": "true", "CGO_ENABLED": "0", "vcs.revision": commit, "vcs.modified": "false"}
		kit := ProbeKitProfile{SourceFormat: "go-probe-kit-v1", Platform: platform, Purpose: purpose, Commit: commit, PCSX2SHA256: pcsx2, ReleaseImageSHA256: release}
		kit.Controller = pin("controller", []byte("\x7fELF stand-in controller"))
		kit.Settings = pin("PCSX2.ini", []byte("[UI]\nstand-in=true\n"))
		kit.Guide = pin("windows-campaign-run.md", []byte("# guide\n"))
		root, separator := "/srv/dokapon/runs/linux-"+purpose, "/"
		if windows {
			kit.Controller = pin("controller.exe", []byte("MZ stand-in controller"))
			testBinary := pin("tests.exe", []byte("MZ stand-in test binary"))
			kit.TestBinary = &testBinary
			kit.Testdata = map[string]RegistryInput{}
			for _, name := range probeKitW0Testdata {
				kit.Testdata[name] = pin("testdata/"+name, []byte(name))
			}
			client := pin("ViGEmClient.dll", []byte("MZ stand-in client"))
			record := pin("PROVENANCE.md", []byte("ViGEmClient.dll sha256 "+client.SHA256+"\n"))
			kit.ViGEmClient, kit.ViGEmRecord = &client, &record
			kit.ViGEmLicenses = map[string]RegistryInput{"LICENSE-ViGEmClient.txt": pin("l1", []byte("MIT")), "LICENSE-ViGEmBus.txt": pin("l2", []byte("BSD-3-Clause")), "NOTICE-ViGEmClient.txt": pin("l3", []byte("Copyright notice"))}
			kit.ViGEmBusSetup = &ProbeKitSetup{Name: "ViGEmBus_1.22.0_x64_x86_arm64.exe", SHA256: strings.Repeat("4", 64)}
			root, separator = `C:\Dokapon\runs\windows-`+purpose, `\`
		}
		profile := func(id, iso string, operations ...string) *ProbeLifecycleProfile {
			profile := &ProbeLifecycleProfile{Root: root + separator + id, Program: RegistryInput{Path: root + separator + "pcsx2", Size: 1, SHA256: pcsx2}, ProgramArgs: []string{}, Inputs: map[string]RegistryInput{"iso": {SHA256: iso}, "settings": {Size: kit.Settings.Size, SHA256: kit.Settings.SHA256}}}
			for _, operation := range append(append([]string{"initial"}, operations...), "stop") {
				profile.Requests = append(profile.Requests, ProbeLifecycleRequest{Operation: operation})
			}
			if windows {
				profile.PadBackend = "vigem-x360"
				profile.Windows = &ProbeWindowsLaunch{WindowClass: "Qt", ViGEmClient: &RegistryInput{Path: `C:\Dokapon\kit\vigem\ViGEmClient.dll`, Size: kit.ViGEmClient.Size, SHA256: kit.ViGEmClient.SHA256}}
			}
			return profile
		}
		watched := func(id, iso string, zone *ProbeZoneWatch) *ProbeLifecycleProfile {
			watched := profile(id, iso, "watch")
			watched.Policy = &ProbeLifecyclePolicy{PollMS: 100, Zone: zone}
			return watched
		}
		prefix := strings.ToUpper(platform[:1]) + "-"
		rig := ProbeSegmentSpec{ID: prefix + "0", Kind: "rig"}
		if windows {
			rig.TestBinary = &RegistryInput{Path: probeKitTestBinaryPath, Size: kit.TestBinary.Size, SHA256: kit.TestBinary.SHA256}
		}
		spec := ProbeSequenceSpec{Version: 2, SourceFormat: "go-probe-sequence-v2", Root: root, Platform: platform, Purpose: purpose, ProgramSHA256: pcsx2, ReleaseImageSHA256: release, HookImageSHA256: hook, ZoneBattery: &RegistryInput{Path: root + separator + "zone-battery.json", Size: 1, SHA256: strings.Repeat("5", 64)}, Segments: []ProbeSegmentSpec{
			rig,
			{ID: prefix + "1", Kind: "smoke", Profile: profile(prefix+"1", release), DependsOn: []string{rig.ID}},
			{ID: prefix + "RC", Kind: "refused-capture", Profile: profile(prefix+"RC", release), DependsOn: []string{rig.ID}},
		}}
		for index, cohort := range cohorts {
			id := fmt.Sprintf("%s06c-%d", prefix, index+1)
			cohortProfile := profile(id, release)
			cohortProfile.Storage = &ProbeStorageSpec{ID: cohort}
			spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: id, Kind: "cohort", Profile: cohortProfile, DependsOn: []string{rig.ID}})
		}
		hookZone := probeTestZone(true)
		hookZone.StopOnTrip = true
		diagnostic := watched(prefix+"03", hook, hookZone)
		diagnostic.Scenario = &ProbeScenarioSpec{Glyphmap: RegistryInput{SHA256: hookRecipe.GlyphmapSHA256}}
		spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: prefix + "03", Kind: "diagnostic-03", Profile: diagnostic, DependsOn: []string{rig.ID}})
		previous := rig.ID
		for index, recipe := range storyOrder {
			id := fmt.Sprintf("%s06-%d", prefix, index+1)
			story := watched(id, release, probeTestZone(false))
			story.Scenario = &ProbeScenarioSpec{Recipe: recipe}
			if index == 0 {
				story.Inputs["card"] = RegistryInput{Size: 1, SHA256: strings.Repeat("6", 64)}
			}
			spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: id, Kind: "story", Profile: story, DependsOn: []string{previous}})
			previous = id
		}
		soak := watched(prefix+"SOAK", release, probeTestZone(false))
		// A rehearsal kit declares its soak at exactly the rehearsal floor.
		soak.Frames = &ProbeFramePolicy{MaxRunSeconds: 108000}
		if purpose == "rehearsal" {
			soak.Frames.MaxRunSeconds = probeRehearsalSoakSeconds
		}
		spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: prefix + "SOAK", Kind: "soak", Profile: soak, DependsOn: []string{rig.ID}})
		if !windows {
			spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: "L-05S0", Kind: "bundle-s0", Profile: profile("L-05S0", release), DependsOn: []string{rig.ID}}, ProbeSegmentSpec{ID: "L-05S0b", Kind: "bundle-s0b", DependsOn: []string{"L-05S0"}})
			for _, kind := range []string{"lifecycle-a", "lifecycle-d", "lifecycle-b", "lifecycle-c"} {
				resumed := profile("L-05"+kind[len(kind)-1:], release)
				resumed.Requests[0].Operation = "resume"
				spec.Segments = append(spec.Segments, ProbeSegmentSpec{ID: "L-05" + kind[len(kind)-1:], Kind: kind, Profile: resumed, DependsOn: []string{"L-05S0b"}})
			}
		}
		probeCriteriaData = shippedCriteria
		if purpose == "final" {
			probeCriteriaData = bytes.Replace(shippedCriteria, []byte(`"emulators": []`), []byte(`"emulators": ["`+pcsx2+`"]`), 1)
		}
		spec.CriteriaSHA256 = fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData))
		if editSpec != nil {
			editSpec(&spec)
		}
		raw, _ := json.Marshal(spec)
		kit.Spec = pin("spec.json", raw)
		return kit
	}
	writeProfile := func(t *testing.T, kit ProbeKitProfile) string {
		raw, _ := json.Marshal(kit)
		path := filepath.Join(t.TempDir(), "kit.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// The passing kits: both platforms and purposes, written twice to equal
	// bytes and read back member by member.
	for _, platform := range []string{"linux", "windows"} {
		for _, purpose := range []string{"rehearsal", "final"} {
			t.Run(platform+" "+purpose, func(t *testing.T) {
				kit := fixture(t, platform, purpose, nil)
				profilePath := writeProfile(t, kit)
				outputs := []string{filepath.Join(t.TempDir(), "kit-1.zip"), filepath.Join(t.TempDir(), "kit-2.zip")}
				var stdout bytes.Buffer
				for _, output := range outputs {
					if err := buildProbeKit(profilePath, output, true, &stdout); err != nil {
						t.Fatal(err)
					}
				}
				first, err1 := os.ReadFile(outputs[0])
				second, err2 := os.ReadFile(outputs[1])
				if err1 != nil || err2 != nil || !bytes.Equal(first, second) {
					t.Fatal("two kits from the same inputs differ", err1, err2)
				}
				var report ProbeKitReport
				if err := json.NewDecoder(&stdout).Decode(&report); err != nil || !report.Applied || report.KitSHA256 != fmt.Sprintf("%x", sha256.Sum256(first)) || report.GoVersion != "go1.test" || report.Output != "kit-1.zip" {
					t.Fatal("kit report", report, err)
				}
				archive, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
				if err != nil {
					t.Fatal(err)
				}
				names, contents := []string{}, map[string][]byte{}
				for _, file := range archive.File {
					if file.Method != zip.Store || file.ModifiedDate != 0 || file.ModifiedTime != 0 {
						t.Fatal("kit member is compressed or dated", file.Name, file.Modified)
					}
					if executable := file.Name == "dokapon-go-tools" || strings.HasSuffix(file.Name, ".exe"); executable != (file.Mode().Perm() == 0755) {
						t.Fatal("kit member executable mode", file.Name, file.Mode())
					}
					reader, _ := file.Open()
					contents[file.Name], _ = io.ReadAll(reader)
					names = append(names, file.Name)
				}
				if !slices.IsSorted(names) {
					t.Fatal("kit members are not sorted", names)
				}
				sums := strings.Split(strings.TrimSuffix(string(contents["SHA256SUMS.txt"]), "\n"), "\n")
				if len(sums) != len(names)-1 {
					t.Fatal("SHA256SUMS.txt does not list every other member", sums, names)
				}
				for _, line := range sums {
					hash, name, _ := strings.Cut(line, "  ")
					if fmt.Sprintf("%x", sha256.Sum256(contents[name])) != hash {
						t.Error("SHA256SUMS.txt line does not verify:", line)
					}
				}
				var spec ProbeSequenceSpec
				if err := json.Unmarshal(contents["campaign/"+platform+"-"+purpose+".json"], &spec); err != nil {
					t.Fatal(err)
				}
				preflight, _ := json.Marshal(probeRigSmokeProfile(spec, 0))
				if !bytes.Equal(contents["profiles/preflight.profile.json"], preflight) {
					t.Fatal("the kit's preflight profile is not what the rig preflights")
				}
				roots := ""
				for _, segment := range spec.Segments {
					if segment.Profile != nil {
						roots += segment.ID + "\n"
					}
				}
				if string(contents["campaign/segment-roots.txt"]) != roots || strings.Contains(roots, spec.Segments[0].ID+"\n") {
					t.Fatal("segment roots", string(contents["campaign/segment-roots.txt"]))
				}
				_, hasDLL := contents["vigem/ViGEmClient.dll"]
				_, hasNotice := contents["vigem/NOTICE-ViGEmClient.txt"]
				_, hasTests := contents["tests/testdata/probe-records.json"]
				if hasDLL != (platform == "windows") || hasNotice != (platform == "windows") || hasTests != (platform == "windows") {
					t.Fatal("platform members", names)
				}
			})
		}
	}

	// Each refusal names the field or file and what to do.
	for _, row := range []struct {
		name, platform, purpose, refusal string
		checkOnly, exact                 bool
		editSpec                         func(*ProbeSequenceSpec)
		edit                             func(t *testing.T, kit *ProbeKitProfile) string // returns the output path, or ""
	}{
		{name: "unpinned PC fields", platform: "windows", purpose: "rehearsal", refusal: "unpinned fields: vigem_client (needs the Windows PC: build ViGEmClient.dll by the build record); pcsx2_program_sha256 (needs the Windows PC: pin pcsx2-qt.exe)", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.ViGEmClient.SHA256, kit.PCSX2SHA256 = "FILL", strings.Repeat("0", 64)
			return ""
		}},
		{name: "final image before the freeze", platform: "linux", purpose: "final", refusal: "release_image_sha256 (needs the image freeze)", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.ReleaseImageSHA256 = ""
			return ""
		}},
		{name: "settings pin", platform: "linux", purpose: "rehearsal", refusal: "kit input settings/PCSX2.ini", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.Settings.SHA256 = strings.Repeat("7", 64)
			return ""
		}},
		{name: "dirty controller", platform: "windows", purpose: "rehearsal", refusal: "not the clean commit", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			buildSettings["vcs.modified"] = "true"
			return ""
		}},
		{name: "controller for Linux in a Windows kit", platform: "windows", purpose: "rehearsal", refusal: "is built for linux/amd64", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			buildSettings["GOOS"] = "linux"
			return ""
		}},
		{name: "Windows controller in a Linux kit", platform: "linux", purpose: "rehearsal", refusal: "is not a linux executable", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			data := []byte("MZ stand-in controller")
			os.WriteFile(kit.Controller.Path, data, 0600)
			kit.Controller.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			kit.Controller.Size = int64(len(data))
			return ""
		}},
		{name: "missing ViGEmClient notice", platform: "windows", purpose: "rehearsal", refusal: "the licence and notice files [LICENSE-ViGEmBus.txt LICENSE-ViGEmClient.txt NOTICE-ViGEmClient.txt]", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			delete(kit.ViGEmLicenses, "NOTICE-ViGEmClient.txt")
			return ""
		}},
		{name: "Linux kit with ViGEm", platform: "linux", purpose: "rehearsal", refusal: "a Linux kit takes no test binary", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.ViGEmBusSetup = &ProbeKitSetup{}
			return ""
		}},
		{name: "spec emulator", platform: "linux", purpose: "rehearsal", refusal: "another PCSX2 program", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.PCSX2SHA256 = strings.Repeat("8", 64)
			return ""
		}},
		{name: "spec image", platform: "windows", purpose: "rehearsal", refusal: "another release image", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.ReleaseImageSHA256 = strings.Repeat("9", 64)
			return ""
		}},
		{name: "rig test binary", platform: "windows", purpose: "rehearsal", refusal: "pins another test binary", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[0].TestBinary.SHA256 = strings.Repeat("a", 64)
		}},
		{name: "profile DLL", platform: "windows", purpose: "rehearsal", refusal: "with the kit's ViGEmClient.dll", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[1].Profile.Windows.ViGEmClient.SHA256 = strings.Repeat("b", 64)
		}},
		{name: "unfilled build record", platform: "windows", purpose: "rehearsal", refusal: "still holds FILL", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			data := []byte("ViGEmClient.dll sha256 FILL\n")
			os.WriteFile(kit.ViGEmRecord.Path, data, 0600)
			kit.ViGEmRecord.SHA256, kit.ViGEmRecord.Size = fmt.Sprintf("%x", sha256.Sum256(data)), int64(len(data))
			return ""
		}},
		{name: "missing story", platform: "windows", purpose: "rehearsal", exact: true, refusal: "kit spec cannot satisfy probe_orchestration_evidence.windows.08: needs a passing story segment for alternate-slots", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments = slices.DeleteFunc(spec.Segments, func(segment ProbeSegmentSpec) bool {
				return segment.Profile != nil && segment.Profile.Scenario != nil && segment.Profile.Scenario.Recipe == "alternate-slots"
			})
		}},
		{name: "short final soak", platform: "linux", purpose: "final", refusal: "cannot satisfy probe_orchestration_evidence.06: needs 1 passing soak segments, has 0 (a final soak counts from 108000 s of frame_sampling.max_run_seconds)", editSpec: func(spec *ProbeSequenceSpec) {
			for _, segment := range spec.Segments {
				if segment.Kind == "soak" {
					segment.Profile.Frames.MaxRunSeconds = 6000
				}
			}
		}},
		{name: "rehearsal soak below the floor", platform: "linux", purpose: "rehearsal", refusal: "cannot satisfy probe_orchestration_evidence.06: needs 1 passing soak segments, has 0 (a rehearsal soak counts from 3600 s of frame_sampling.max_run_seconds)", editSpec: func(spec *ProbeSequenceSpec) {
			for _, segment := range spec.Segments {
				if segment.Kind == "soak" {
					segment.Profile.Frames.MaxRunSeconds = 3599
				}
			}
		}},
		{name: "rehearsal soak below the floor on Windows", platform: "windows", purpose: "rehearsal", refusal: "cannot satisfy probe_orchestration_evidence.windows.01: needs 1 passing soak segments, has 0 (a rehearsal soak counts from 3600 s of frame_sampling.max_run_seconds)", editSpec: func(spec *ProbeSequenceSpec) {
			for _, segment := range spec.Segments {
				if segment.Kind == "soak" {
					segment.Profile.Frames.MaxRunSeconds = 3599
				}
			}
		}},
		{name: "final without the emulator", platform: "windows", purpose: "final", refusal: "needs the PCSX2 hash in the criteria map's emulators", editSpec: func(spec *ProbeSequenceSpec) {
			probeCriteriaData = shippedCriteria
			spec.CriteriaSHA256 = fmt.Sprintf("%x", sha256.Sum256(probeCriteriaData))
		}},
		// Output rules: a new file, absolute and clean, outside any
		// repository (also through a symlinked parent), checked also when
		// the run only checks.
		{name: "existing output, check only", platform: "linux", purpose: "rehearsal", refusal: "already exists", checkOnly: true, edit: func(t *testing.T, kit *ProbeKitProfile) string {
			output := filepath.Join(t.TempDir(), "kit.zip")
			os.WriteFile(output, []byte("earlier"), 0600)
			return output
		}},
		{name: "existing output", platform: "linux", purpose: "rehearsal", refusal: "already exists", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			output := filepath.Join(t.TempDir(), "kit.zip")
			os.WriteFile(output, []byte("earlier"), 0600)
			return output
		}},
		{name: "relative output", platform: "linux", purpose: "rehearsal", refusal: "absolute, clean path", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			return filepath.Join("release-prep", "kit.zip")
		}},
		{name: "unclean output", platform: "linux", purpose: "rehearsal", refusal: "absolute, clean path", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			return t.TempDir() + string(filepath.Separator) + "." + string(filepath.Separator) + "kit.zip"
		}},
		{name: "output in a worktree", platform: "windows", purpose: "rehearsal", refusal: "is inside the repository", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			repository := t.TempDir()
			os.WriteFile(filepath.Join(repository, ".git"), []byte("gitdir: elsewhere\n"), 0600)
			return filepath.Join(repository, "release-prep", "kit.zip")
		}},
		{name: "output in a repository", platform: "linux", purpose: "rehearsal", refusal: "is inside the repository", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			repository := t.TempDir()
			os.Mkdir(filepath.Join(repository, ".git"), 0700)
			return filepath.Join(repository, "kit.zip")
		}},
		{name: "output in a bare repository", platform: "linux", purpose: "rehearsal", refusal: "is inside the repository", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			repository := t.TempDir()
			os.WriteFile(filepath.Join(repository, "HEAD"), []byte("ref: refs/heads/main\n"), 0600)
			os.Mkdir(filepath.Join(repository, "objects"), 0700)
			return filepath.Join(repository, "kits", "kit.zip")
		}},
		{name: "output through a symlinked parent", platform: "linux", purpose: "rehearsal", refusal: "is inside the repository", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			repository := t.TempDir()
			os.Mkdir(filepath.Join(repository, ".git"), 0700)
			os.Mkdir(filepath.Join(repository, "inside"), 0700)
			link := filepath.Join(t.TempDir(), "outside")
			if err := os.Symlink(filepath.Join(repository, "inside"), link); err != nil {
				t.Skip("no symlinks here:", err)
			}
			return filepath.Join(link, "kit.zip")
		}},
		{name: "guide name", platform: "linux", purpose: "rehearsal", refusal: "must be a plain name", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			kit.Guide.Path = filepath.Dir(kit.Guide.Path) + string(filepath.Separator) + ".."
			return ""
		}},
		// Platform fields: checkProbeCampaignSpec refuses them for every spec.
		{name: "Linux spec with a windows block", platform: "linux", purpose: "rehearsal", refusal: "runs on Linux and takes no windows block", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[1].Profile.Windows = &ProbeWindowsLaunch{WindowClass: "Qt", ViGEmClient: &RegistryInput{Path: `C:\Dokapon\kit\vigem\ViGEmClient.dll`, Size: 1, SHA256: strings.Repeat("c", 64)}}
		}},
		{name: "Linux spec with the ViGEm pad", platform: "linux", purpose: "rehearsal", refusal: "or vigem-x360 pad", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[1].Profile.PadBackend = "vigem-x360"
		}},
		{name: "Windows spec with a flatpak block", platform: "windows", purpose: "rehearsal", refusal: "runs on Windows and takes no flatpak block", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[1].Profile.Flatpak = &ProbeFlatpakLaunch{}
		}},
		{name: "Linux rig with a test binary", platform: "linux", purpose: "rehearsal", refusal: "a Windows rig, and only it, pins the native test binary", editSpec: func(spec *ProbeSequenceSpec) {
			spec.Segments[0].TestBinary = &RegistryInput{Path: "/srv/dokapon/kit/tests.test", Size: 1, SHA256: strings.Repeat("d", 64)}
		}},
		{name: "input changed before publication", platform: "linux", purpose: "rehearsal", refusal: "changed before publication", edit: func(t *testing.T, kit *ProbeKitProfile) string {
			guide := kit.Guide.Path
			probeKitBuildInfo = func(program []byte) (*debug.BuildInfo, error) {
				os.WriteFile(guide, []byte("# GUIDE\n"), 0600)
				return &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"}, {Key: "-trimpath", Value: "true"}, {Key: "vcs.revision", Value: commit}, {Key: "vcs.modified", Value: "false"}}}, nil
			}
			return ""
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			saved := probeKitBuildInfo
			t.Cleanup(func() { probeKitBuildInfo = saved })
			kit := fixture(t, row.platform, row.purpose, row.editSpec)
			output := filepath.Join(t.TempDir(), "kit.zip")
			if row.edit != nil {
				if chosen := row.edit(t, &kit); chosen != "" {
					output = chosen
				}
			}
			err := buildProbeKit(writeProfile(t, kit), output, !row.checkOnly, io.Discard)
			if err == nil || !strings.Contains(err.Error(), row.refusal) {
				t.Fatalf("want a refusal with %q, got %v", row.refusal, err)
			}
			if row.exact && err.Error() != row.refusal {
				t.Fatalf("want exactly %q, got %q", row.refusal, err)
			}
			if _, statErr := os.Stat(output); !strings.HasPrefix(row.name, "existing output") && statErr == nil {
				t.Fatal("a refused kit was written")
			}
		})
	}

	// The guide's sample Windows profile decodes with every field known and
	// the exact testdata and licence and notice names, so the only refusal
	// left, once its commit is filled, lists every field still to fill.
	t.Run("guide sample profile", func(t *testing.T) {
		guide, err := os.ReadFile("docs/windows-campaign-run.md")
		if err != nil {
			t.Fatal(err)
		}
		_, kitSection, _ := strings.Cut(string(guide), "## Build the kit")
		_, sample, _ := strings.Cut(kitSection, "```json\n")
		sample, _, found := strings.Cut(sample, "```")
		if !found {
			t.Fatal("no sample profile in the guide's Build the kit section")
		}
		_, err = decodeProbeKit([]byte(strings.Replace(sample, `"commit": "FILL"`, `"commit": "`+commit+`"`, 1)))
		for _, field := range []string{"controller", "spec", "settings", "guide", "test_binary", "vigem_client", "vigem_record", "vigem_bus_setup", "pcsx2_program_sha256", "release_image_sha256"} {
			if err == nil || !strings.Contains(err.Error(), "unpinned fields: ") || !strings.Contains(err.Error(), field+" (") {
				t.Fatalf("the sample should wait for %s, got %v", field, err)
			}
		}
	})
}
