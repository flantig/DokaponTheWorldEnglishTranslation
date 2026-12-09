package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

const probeRebindFormat = "go-probe-rebind-v1"

// probeRebindInputs holds the admitted profile inputs. The ISOs stay open
// for the battery, the hook inspection and the row reads.
type probeRebindInputs struct {
	frozen, bound, hook  *os.File
	glyphmap, registry   []byte
	freezeLine, previous []byte
}

func (inputs probeRebindInputs) close() {
	for _, file := range []*os.File{inputs.frozen, inputs.bound, inputs.hook} {
		if file != nil {
			_ = file.Close()
		}
	}
}

// runProbeRebind is -probe-rebind: it loads the profile, lets the embedded
// hook recipe pick the mode, admits every input against its pin and prints
// the report. Nothing is written. A battery FAIL (R9) or an unbound tree
// (R11) still prints the report, then returns the refusal.
func runProbeRebind(profilePath string, stdout io.Writer) error {
	profile, err := loadProbeRebindProfile(profilePath)
	if err != nil {
		return err
	}
	recipe, err := probeHookRecipe()
	if err != nil {
		return err
	}
	mode, err := probeRebindMode(profile, recipe)
	if err != nil {
		return err
	}
	inputs, err := admitProbeRebindInputs(profile)
	defer inputs.close()
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(inputs.glyphmap)) != recipe.GlyphmapSHA256 {
		return fmt.Errorf("the glyph map is not the hook recipe's pinned glyph map")
	}
	var report ProbeRebindReport
	var refusal error
	if mode == "rebind" {
		report, refusal = rebindProbeImage(profile, recipe, inputs)
	} else {
		report, refusal = verifyProbeRebind(profile, recipe, inputs)
	}
	if report.Mode == "" {
		return refusal
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if _, err := stdout.Write(append(encoded, '\n')); err != nil {
		return err
	}
	return refusal
}

// loadProbeRebindProfile reads the profile strictly: unknown fields and any
// other source format are refused (R2).
func loadProbeRebindProfile(path string) (ProbeRebindProfile, error) {
	var profile ProbeRebindProfile
	data, err := readInput(path, 1<<20)
	if err != nil {
		return profile, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil {
		return profile, fmt.Errorf("rebind profile: %v", err)
	}
	if profile.SourceFormat != probeRebindFormat {
		return profile, fmt.Errorf("rebind profile source_format must be %s", probeRebindFormat)
	}
	return profile, nil
}

// probeRebindMode is the mode the embedded recipe names (R4, R5), with the
// inputs that mode requires and forbids (R2).
func probeRebindMode(profile ProbeRebindProfile, recipe Recipes) (string, error) {
	frozen := profile.FrozenImage.SHA256
	if profile.BoundImage != nil && profile.BoundImage.SHA256 == frozen {
		return "", fmt.Errorf("the frozen image is the bound image; nothing to rebind")
	}
	switch {
	case profile.BoundImage != nil && recipe.SourceSHA256 == profile.BoundImage.SHA256:
		if profile.FreezeDecision != nil || profile.PreviousReport != nil || profile.HookImage != nil {
			return "", fmt.Errorf("rebind profile: freeze_decision, previous_report and hook_image belong to verify mode")
		}
		return "rebind", nil
	case recipe.SourceSHA256 == frozen:
		if profile.BoundImage != nil {
			return "", fmt.Errorf("rebind profile: bound_image belongs to rebind mode")
		}
		if profile.FreezeDecision == nil {
			return "", fmt.Errorf("no owner freeze decision names %s", frozen)
		}
		return "verify", nil
	}
	return "", fmt.Errorf("the hook recipe pins %s, neither the bound nor the frozen image", recipe.SourceSHA256)
}

// admitProbeRebindInputs checks every input's size and sha256 (R3). ISOs go
// through the lifecycle's input check (a read-only regular file at its
// canonical path, streamed hash) and are then held open; a file swapped
// after admission changes identity, which the battery's own hash catches.
func admitProbeRebindInputs(profile ProbeRebindProfile) (probeRebindInputs, error) {
	var inputs probeRebindInputs
	images := []struct {
		role  string
		input *RegistryInput
		file  **os.File
	}{
		{"frozen_image", &profile.FrozenImage, &inputs.frozen},
		{"bound_image", profile.BoundImage, &inputs.bound},
		{"hook_image", profile.HookImage, &inputs.hook},
	}
	for _, image := range images {
		if image.input == nil {
			continue
		}
		if checkProbeLifecycleInput("iso", *image.input, nil) != probeInputAccepted {
			return inputs, fmt.Errorf("rebind input %s differs from its pin", image.role)
		}
		file, err := os.Open(image.input.Path)
		if err != nil {
			return inputs, fmt.Errorf("rebind input %s differs from its pin", image.role)
		}
		*image.file = file
	}
	files := []struct {
		role  string
		input *RegistryInput
		data  *[]byte
	}{
		{"glyphmap", &profile.Glyphmap, &inputs.glyphmap},
		{"registry", &profile.Registry, &inputs.registry},
		{"freeze_decision", profile.FreezeDecision, &inputs.freezeLine},
		{"previous_report", profile.PreviousReport, &inputs.previous},
	}
	for _, file := range files {
		if file.input == nil {
			continue
		}
		data, err := readInput(file.input.Path, 64<<20)
		if err != nil || int64(len(data)) != file.input.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != file.input.SHA256 {
			return inputs, fmt.Errorf("rebind input %s differs from its pin", file.role)
		}
		*file.data = data
	}
	return inputs, nil
}

// rebindProbeImage is rebind mode, steps 2 to 11 of the plan: it compares the
// bound and frozen images, proposes the recipe and the hook image hash, runs
// the battery on both, checks every row and scenario fact on the frozen
// image and sums the review items. A battery FAIL drops the proposal (R9).
func rebindProbeImage(profile ProbeRebindProfile, recipe Recipes, inputs probeRebindInputs) (ProbeRebindReport, error) {
	report := newProbeRebindReport("rebind", profile.FrozenImage.SHA256)
	report.BoundImageSHA256 = profile.BoundImage.SHA256
	bound, err := loadRebindImage(inputs.bound, *profile.BoundImage, recipe)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	frozen, err := loadRebindImage(inputs.frozen, profile.FrozenImage, recipe)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	if err := compareRebindLayout(bound, frozen); err != nil {
		return ProbeRebindReport{}, err
	}
	report.BoundELFSHA256, report.FrozenELFSHA256, report.GP = bound.elfSHA256, frozen.elfSHA256, fmt.Sprintf("0x%x", frozen.zone.gp)
	report.ChangedWords, report.NearWords, report.SiteFunction = nearRebindWords(bound, frozen, recipe)
	for _, word := range report.NearWords {
		report.Review = append(report.Review, fmt.Sprintf("word 0x%s changed %s", strings.TrimPrefix(word.VMA, "0x"), word.Near))
	}

	proposed, err := proposeRebindRecipe(profile.BoundImage.SHA256, profile.FrozenImage.SHA256, recipe.OutputSHA256, "")
	if err != nil {
		return ProbeRebindReport{}, err
	}
	if report.HookStates, report.ExpectedHookSHA256, err = checkRebindHook(frozen, proposed, inputs.glyphmap); err != nil {
		return ProbeRebindReport{}, err
	}
	if proposed, err = proposeRebindRecipe(profile.BoundImage.SHA256, profile.FrozenImage.SHA256, recipe.OutputSHA256, report.ExpectedHookSHA256); err != nil {
		return ProbeRebindReport{}, err
	}

	boundBattery, boundRun, err := runRebindBattery(probeHookRecipeData, inputs.bound)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	frozenBattery, frozenRun, err := runRebindBattery(proposed, inputs.frozen)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	report.Battery = ProbeRebindBattery{Bound: &boundRun, Frozen: frozenRun, Delta: rebindBatteryDelta(boundBattery, frozenBattery)}
	if frozenRun.Status == "FAIL" {
		report.Status = "FAIL"
		return report, fmt.Errorf("zone battery FAILs on the frozen image: %s", failingZoneChecks(frozenBattery))
	}
	if boundRun.Counts.StubFindings != frozenRun.Counts.StubFindings {
		report.Review = append(report.Review, fmt.Sprintf("stub findings %d on the bound image, %d on the frozen image", boundRun.Counts.StubFindings, frozenRun.Counts.StubFindings))
	}
	for _, line := range report.Battery.Delta {
		if !strings.HasPrefix(line, "function hash ") {
			report.Review = append(report.Review, "battery "+line)
		}
	}

	report.ProposedRecipe, report.ProposedRecipeSHA256 = string(proposed), fmt.Sprintf("%x", sha256.Sum256(proposed))
	report.GoldenSourceLine = fmt.Sprintf(`  "source_sha256": %q,`, profile.FrozenImage.SHA256)
	report.Rows, err = checkRebindRows(frozen, inputs.registry, inputs.glyphmap)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	for _, row := range report.Rows {
		if row.Status == "REVIEW" {
			report.Review = append(report.Review, fmt.Sprintf("row %s: %s", row.ID, row.Reason))
		}
	}
	report.ScenarioFacts = readRebindFacts(&bound, frozen)
	for _, fact := range report.ScenarioFacts {
		if fact.Status != "same" {
			report.Review = append(report.Review, fmt.Sprintf("scenario fact %s at %s changed", fact.Name, fact.Address))
		}
	}
	report.PinSheet = map[string]string{
		"release_image_sha256":   profile.FrozenImage.SHA256,
		"hook_image_sha256":      report.ExpectedHookSHA256,
		"hook_recipe_sha256":     report.ProposedRecipeSHA256,
		"frozen_elf_sha256":      report.FrozenELFSHA256,
		"scenario_glyphmap":      recipe.GlyphmapSHA256,
		"cohort_registry":        profile.Registry.SHA256,
		"zone_battery":           "built by -zone-battery at the kit or campaign commit",
		"observation_source_iso": profile.FrozenImage.SHA256,
	}
	report.Status = "READY"
	if len(report.Review) != 0 {
		report.Status = "REVIEW"
	}
	return report, nil
}

// verifyProbeRebind is verify mode: at the pin commit every pin must name the
// frozen image and every check of rebind mode must pass, with the scenario
// facts equal to the reviewed rebind report's. Any miss is listed in
// Unbound and refused (R11); the freeze record's form is R12.
func verifyProbeRebind(profile ProbeRebindProfile, recipe Recipes, inputs probeRebindInputs) (ProbeRebindReport, error) {
	frozenSHA := profile.FrozenImage.SHA256
	if !regexp.MustCompile(`^freeze: [0-9a-f]{64}\n?$`).Match(inputs.freezeLine) || strings.TrimSpace(strings.TrimPrefix(string(inputs.freezeLine), "freeze: ")) != frozenSHA {
		return ProbeRebindReport{}, fmt.Errorf("no owner freeze decision names %s", frozenSHA)
	}
	if inputs.previous == nil {
		return ProbeRebindReport{}, fmt.Errorf("the tree is not bound to the frozen image: no previous_report")
	}
	report := newProbeRebindReport("verify", frozenSHA)
	frozen, err := loadRebindImage(inputs.frozen, profile.FrozenImage, recipe)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	report.FrozenELFSHA256, report.GP = frozen.elfSHA256, fmt.Sprintf("0x%x", frozen.zone.gp)
	report.SiteFunction = siteRebindFunction(frozen, nil, recipe)
	if report.HookStates, report.ExpectedHookSHA256, err = checkRebindHook(frozen, probeHookRecipeData, inputs.glyphmap); err != nil {
		return ProbeRebindReport{}, err
	}
	unbound := func(format string, args ...any) {
		report.Unbound = append(report.Unbound, fmt.Sprintf(format, args...))
	}
	if report.ExpectedHookSHA256 != recipe.OutputSHA256 {
		unbound("hook recipe output_sha256 %s, streamed %s", recipe.OutputSHA256, report.ExpectedHookSHA256)
	}
	if inputs.hook != nil {
		edits, err := plan([]Recipes{recipe}, Registry{}, inputs.glyphmap, nil)
		if err == nil {
			err = readBackProbeHookImage(inputs.hook, edits, len(recipe.Entries))
		}
		if err != nil {
			unbound("hook image: %v", err)
		}
	}
	verifyRebindRows(&report, frozen, inputs, unbound)
	_, run, err := runRebindBattery(probeHookRecipeData, inputs.frozen)
	if err != nil {
		return ProbeRebindReport{}, err
	}
	report.Battery.Frozen = run
	if run.Status == "FAIL" {
		unbound("zone battery FAILs on the frozen image")
	}
	verifyRebindFacts(&report, frozen, inputs.previous, unbound)
	if report.UnpinnableReason != "" {
		unbound("unpinnable build: %s", report.UnpinnableReason)
	}
	if len(report.Unbound) != 0 {
		report.Status = "UNBOUND"
		return report, fmt.Errorf("the tree is not bound to the frozen image: %s", strings.Join(report.Unbound, "; "))
	}
	report.Status = "BOUND"
	return report, nil
}

// newProbeRebindReport starts a report with the tool's own revision, learned
// as the battery learns it; a modified or unknown build is unpinnable.
func newProbeRebindReport(mode, frozen string) ProbeRebindReport {
	report := ProbeRebindReport{
		Version:           1,
		SourceFormat:      probeRebindFormat,
		Mode:              mode,
		FrozenImageSHA256: frozen,
		HookStates:        map[string]string{},
		NearWords:         []ProbeRebindWord{},
		Rows:              []ProbeRebindRow{},
		ScenarioFacts:     []ProbeRebindFact{},
		Review:            []string{},
		Battery:           ProbeRebindBattery{Delta: []string{}},
	}
	report.Limits = "Check only: bytes, layout, static references and the cohorts' offline text comparisons on the frozen image. Runtime behaviour is proved by the tripwire, L-03 and the rehearsal. Pins are committed by hand and the hook image is built by the patch path."
	switch controller, err := rebindController(); {
	case err != nil:
		report.UnpinnableReason = err.Error()
	case controller.Revision == "" || controller.Modified:
		report.UnpinnableReason = "the rebind was built from an unknown or modified source revision"
	default:
		report.ToolRevision = controller.Revision
	}
	return report
}

// proposeRebindRecipe is the embedded recipe with only its two hash values
// replaced, every other byte kept. An empty output keeps the old output hash.
// Gotcha: each replaced text must occur exactly once in the recipe, else it
// errors rather than proposing an unchanged recipe.
func proposeRebindRecipe(bound, frozen, oldOutput, output string) ([]byte, error) {
	swaps := []struct{ field, from, to string }{{"source_sha256", bound, frozen}}
	if output != "" {
		swaps = append(swaps, struct{ field, from, to string }{"output_sha256", oldOutput, output})
	}

	proposed := probeHookRecipeData
	for _, swap := range swaps {
		from := []byte(`"` + swap.field + `": "` + swap.from + `"`)
		if bytes.Count(proposed, from) != 1 {
			return nil, fmt.Errorf("the hook recipe must hold %s exactly once to propose a rebind", from)
		}
		proposed = bytes.Replace(proposed, from, []byte(`"`+swap.field+`": "`+swap.to+`"`), 1)
	}
	return proposed, nil
}

// rebindController observes the running tool's build; tests replace it because
// a test binary carries no source revision.
var rebindController = observeProbeController
