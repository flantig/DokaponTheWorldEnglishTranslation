package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rebindTestData is the synthetic rows' data after the zone test hook's
// words, at 0x100100: a fixed field "POOP MAN", the 26-byte narrative
// "woke up!" stream, a one-cell grid "PO", a scenario fact "PO" and a call that bounds the
// site function at 0x100048.
var rebindTestData = []uint32{
	0x00530054, 0x00540053, 0x00510000, 0x00520045,
	0xa000b002, 0x0041b008, 0x00350039, 0x0000002f, 0x003a003f, 0x1000000b, 0x0000f800,
	0x00530054, 0x0000f800,
	0x00530054, 0x0000f800,
	0x0c040012, // jal 0x100048 ends the site function before the counter's neighbour
}

// rebindTestLonger is the narrative with one inserted space word (the 020f
// shape): its first END moves from byte 24 to byte 26.
var rebindTestLonger = []uint32{0xa000b002, 0x0000b008, 0x00390041, 0x002f0035, 0x003f0000, 0x000b003a, 0xf8001000}

// rebindFixture writes read-only inputs into one folder and swaps the
// embedded recipe, observation table and scenario facts for synthetic ones.
type rebindFixture struct {
	t                       *testing.T
	dir                     string
	bound, frozen           RegistryInput
	glyphmap, registry      RegistryInput
	recipe                  Recipes
	boundWords, frozenWords []uint32
}

func newRebindFixture(t *testing.T, mutate func(frozen []uint32), gp uint32) *rebindFixture {
	words, recipe := zoneTestHook()
	words = append(words, rebindTestData...)
	fixture := &rebindFixture{t: t, dir: t.TempDir(), recipe: recipe, boundWords: words}
	fixture.frozenWords = append([]uint32(nil), words...)
	fixture.frozenWords[45] = 0x24090005 // one immediate far from the hook
	if mutate != nil {
		mutate(fixture.frozenWords)
	}
	fixture.bound = fixture.pin("bound.iso", zoneTestISO(zoneTestELF(words, 0x100100)))
	fixture.frozen = fixture.pin("frozen.iso", zoneTestISO(zoneTestELF(fixture.frozenWords, gp)))
	glyphs, err := os.ReadFile("testdata/probe-storage-glyphmap.json")
	if err != nil {
		t.Fatal(err)
	}
	fixture.glyphmap = fixture.pin("glyphmap.json", glyphs)
	fixture.registry = fixture.pin("registry.json", []byte(`{"entries":[{"id":"0x100100","en":"POOP MAN"},{"id":"0x100110","en":"woke up!"},{"id":"0x10012c","en":"PO"}]}`))
	recipe.SourceSize, recipe.SourceSHA256, recipe.OutputSHA256 = fixture.bound.Size, fixture.bound.SHA256, strings.Repeat("e", 64)
	recipe.ISOELFOffset, recipe.ELFVMADelta, recipe.GlyphmapSHA256 = "0x9000", "0xfff00", fixture.glyphmap.SHA256
	recipe.Evidence = "Synthetic rebind hook."
	for key, entry := range recipe.Entries {
		if entry.Evidence == "" {
			entry.Evidence = "Synthetic entry."
		}
		for i := range entry.Words {
			entry.Words[i].Assembly = "synthetic"
		}
		recipe.Entries[key] = entry
	}
	fixture.recipe = recipe
	recipeData, _ := json.MarshalIndent(recipe, "", "  ")
	originals := [][]byte{probeHookRecipeData, probeObservationData, probeScenarioData}
	t.Cleanup(func() {
		probeHookRecipeData, probeObservationData, probeScenarioData = originals[0], originals[1], originals[2]
	})
	probeHookRecipeData = recipeData
	probeScenarioData = []byte(`{"startup_messages":{"0x100134":"PO"},"reload":{"boot_message_source":1048884}}`)
	fixture.rows(fixture.bound.SHA256, 26, "")
	return fixture
}

// pin writes a read-only input and returns its pin.
func (fixture *rebindFixture) pin(name string, data []byte) RegistryInput {
	path := filepath.Join(fixture.dir, name)
	if err := os.WriteFile(path, data, 0o444); err != nil {
		fixture.t.Fatal(err)
	}
	return RegistryInput{Path: path, Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
}

// rows swaps in the three text rows, bound to source with the narrative's
// span length and span hash.
func (fixture *rebindFixture) rows(source string, span int, spanSHA string) {
	probeObservationData = []byte(fmt.Sprintf(`{"version":1,"rows":{
		"0x100100":{"kind":"fixed","recipe_id":"0x100100","source_iso_sha256":%[1]q},
		"0x100110":{"kind":"narrative","recipe_id":"0x100110","span_bytes":%[2]d,"source_span_sha256":%[3]q,"source_iso_sha256":%[1]q},
		"0x10012c":{"kind":"positional","recipe_id":"0x10012c","span_bytes":6,"cells":1,"cell_words":2,"source_span_sha256":%[4]q,"source_iso_sha256":%[1]q}}}`,
		source, span, spanSHA, fmt.Sprintf("%x", sha256.Sum256([]byte{0x54, 0, 0x53, 0, 0, 0xf8}))))
}

// run writes the profile and runs -probe-rebind through the command line.
func (fixture *rebindFixture) run(profile map[string]any, extra ...string) (ProbeRebindReport, string, error) {
	profile["source_format"] = probeRebindFormat
	data, _ := json.Marshal(profile)
	path := filepath.Join(fixture.dir, fmt.Sprintf("profile-%d.json", len(data)))
	_ = os.Remove(path)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fixture.t.Fatal(err)
	}
	var out bytes.Buffer
	err := run(append([]string{"-probe-rebind", path}, extra...), &out)
	var report ProbeRebindReport
	if out.Len() != 0 {
		if decodeErr := json.Unmarshal(out.Bytes(), &report); decodeErr != nil {
			fixture.t.Fatal(decodeErr)
		}
	}
	return report, out.String(), err
}

func (fixture *rebindFixture) rebindProfile() map[string]any {
	return map[string]any{"frozen_image": fixture.frozen, "bound_image": fixture.bound, "glyphmap": fixture.glyphmap, "registry": fixture.registry}
}

func TestProbeRebind(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		fixture := newRebindFixture(t, nil, 0x100100)
		report, out, err := fixture.run(fixture.rebindProfile())
		if err != nil || report.Status != "READY" || report.Mode != "rebind" || report.ChangedWords != 1 || len(report.Battery.Delta) != 0 || len(report.Review) != 0 {
			t.Fatalf("T1: %v %s", err, out)
		}
		// Only the two hash values move.
		want := bytes.Replace(probeHookRecipeData, []byte(fixture.bound.SHA256), []byte(fixture.frozen.SHA256), 1)
		want = bytes.Replace(want, []byte(strings.Repeat("e", 64)), []byte(report.ExpectedHookSHA256), 1)
		if report.ProposedRecipe != string(want) || report.ProposedRecipeSHA256 != fmt.Sprintf("%x", sha256.Sum256(want)) {
			t.Fatalf("T1 proposed recipe: %s", report.ProposedRecipe)
		}
		// The streamed hash is what the patch path writes for that recipe.
		var proposed Recipes
		_ = json.Unmarshal(want, &proposed)
		edits, err := plan([]Recipes{proposed}, Registry{}, mustReadFile(t, fixture.glyphmap.Path), nil)
		source, openErr := os.Open(fixture.frozen.Path)
		if err != nil || openErr != nil {
			t.Fatal(err, openErr)
		}
		defer source.Close()
		digest, err := patchCopy(source, filepath.Join(t.TempDir(), "hook.iso"), []Recipes{proposed}, edits, Registry{}, mustReadFile(t, fixture.glyphmap.Path))
		if err != nil || digest != report.ExpectedHookSHA256 {
			t.Fatalf("T1 streamed hash %s, patch path %s: %v", report.ExpectedHookSHA256, digest, err)
		}
		// T10: two runs give byte-equal reports.
		if _, again, err := fixture.run(fixture.rebindProfile()); err != nil || again != out {
			t.Fatal("T10: nondeterministic report", err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		for _, test := range []struct {
			name, want string
			mutate     func(frozen []uint32)
			gp         uint32
		}{
			{"T2 stub word", "hook entry 0x100018 differs on the frozen image", func(frozen []uint32) { frozen[6] = 1 }, 0x100100},
			{"T2 counter word", "hook entry 0x100040 differs on the frozen image", func(frozen []uint32) { frozen[16] = 1 }, 0x100100},
			{"T3 $gp", "the frozen image moves the executable layout ($gp)", nil, 0x100104},
			{"T4 u32 into the stub", "zone battery FAILs on the frozen image", func(frozen []uint32) { frozen[45] = 0x100018 }, 0x100100},
		} {
			fixture := newRebindFixture(t, test.mutate, test.gp)
			report, _, err := fixture.run(fixture.rebindProfile())
			if err == nil || !strings.HasPrefix(err.Error(), test.want) {
				t.Fatalf("%s: %v", test.name, err)
			}
			if strings.HasPrefix(test.name, "T4") && (report.Status != "FAIL" || report.ProposedRecipe != "") {
				t.Fatalf("T4 prints the report with no proposal: %+v", report)
			}
		}
	})

	t.Run("review", func(t *testing.T) {
		fixture := newRebindFixture(t, func(frozen []uint32) {
			frozen[3] = 0x24080002  // inside the site function
			frozen[19] = 0x24090001 // within 0x40 of the counter
			copy(frozen[68:], rebindTestLonger)
			frozen[75] = 0x00540053 // grid tokens swapped
			frozen[77] = 0x00540053 // scenario fact changed
		}, 0x100100)
		fixture.registry = fixture.pin("registry-2.json", []byte(`{"entries":[{"id":"0x100100","en":"POOP MAX"},{"id":"0x100110","en":"woke up!"},{"id":"0x10012c","en":"PO"}]}`))
		report, out, err := fixture.run(fixture.rebindProfile())
		if err != nil || report.Status != "REVIEW" {
			t.Fatalf("T5-T7: %v %s", err, out)
		}
		for _, want := range []string{"word 0x10000c changed inside the site function", "word 0x10004c changed within 0x40 of entry 0x100018", "row 0x100100: fixed-field text mismatch", "row 0x10012c: positional token or scaffold mismatch", "scenario fact startup_messages 0x100134 at 0x100134 changed"} {
			if !strings.Contains(strings.Join(report.Review, "\n"), want) {
				t.Fatalf("review lacks %q: %q", want, report.Review)
			}
		}
		narrative := report.Rows[1]
		if narrative.Status != "REVIEW" || narrative.EndOffset == nil || *narrative.EndOffset != 26 || narrative.SpanBytes != 28 || !strings.HasPrefix(narrative.Reason, "unsupported stored stream: ") || !strings.Contains(narrative.Reason, "at span_bytes 28 the comparison passes") {
			t.Fatalf("T6 narrative: %+v", narrative)
		}
	})

	t.Run("recipe text count", func(t *testing.T) {
		fixture := newRebindFixture(t, nil, 0x100100)
		pin := fixture.bound.SHA256
		for name, data := range map[string][]byte{
			"missing":   bytes.Replace(probeHookRecipeData, []byte(pin), []byte(strings.Repeat("0", 64)), 1),
			"duplicate": append(append([]byte{}, probeHookRecipeData...), probeHookRecipeData...),
		} {
			probeHookRecipeData = data
			if _, err := proposeRebindRecipe(pin, fixture.frozen.SHA256, strings.Repeat("e", 64), ""); err == nil || !strings.Contains(err.Error(), "exactly once") {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})

	t.Run("profile refusals", func(t *testing.T) {
		fixture := newRebindFixture(t, nil, 0x100100)
		wrongSize, otherGlyphs := fixture.bound, fixture.pin("glyphmap-2.json", []byte(`{"0":""}`))
		wrongSize.Size++
		for _, test := range []struct {
			name, want string
			change     func(profile map[string]any)
			extra      []string
		}{
			{"R1", "probe rebind takes one rebind profile; nothing is written", func(map[string]any) {}, []string{"-apply"}},
			{"R2", "rebind profile: json: unknown field \"spare\"", func(profile map[string]any) { profile["spare"] = 1 }, nil},
			{"R3", "rebind input bound_image differs from its pin", func(profile map[string]any) { profile["bound_image"] = wrongSize }, nil},
			{"R4", "the frozen image is the bound image; nothing to rebind", func(profile map[string]any) { profile["frozen_image"] = fixture.bound }, nil},
			{"R5", "the hook recipe pins " + fixture.bound.SHA256 + ", neither the bound nor the frozen image", func(profile map[string]any) { profile["bound_image"] = fixture.glyphmap }, nil},
			{"R6", "the glyph map is not the hook recipe's pinned glyph map", func(profile map[string]any) { profile["glyphmap"] = otherGlyphs }, nil},
		} {
			profile := fixture.rebindProfile()
			test.change(profile)
			if _, _, err := fixture.run(profile, test.extra...); err == nil || err.Error() != test.want {
				t.Fatalf("%s: %v", test.name, err)
			}
		}
	})

	t.Run("verify", func(t *testing.T) {
		fixture := newRebindFixture(t, func(frozen []uint32) { copy(frozen[68:], rebindTestLonger) }, 0x100100)
		rebind, out, err := fixture.run(fixture.rebindProfile())
		if err != nil || rebind.Status != "REVIEW" {
			t.Fatalf("verify setup: %v %s", err, out)
		}
		previous := fixture.pin("rebind-plan.json", []byte(out))
		probeHookRecipeData = []byte(rebind.ProposedRecipe)
		proposedRecipe := probeHookRecipeData
		spanSHA := rebind.Rows[1].SpanSHA256
		fixture.rows(fixture.frozen.SHA256, 28, spanSHA)
		freeze := fixture.pin("freeze.txt", []byte("freeze: "+fixture.frozen.SHA256+"\n"))
		profile := func() map[string]any {
			return map[string]any{"frozen_image": fixture.frozen, "glyphmap": fixture.glyphmap, "registry": fixture.registry, "freeze_decision": freeze, "previous_report": previous}
		}
		fakeRevision := func() (ProbeCampaignController, error) {
			return ProbeCampaignController{Revision: strings.Repeat("a", 40)}, nil
		}
		originalController := rebindController
		t.Cleanup(func() { rebindController = originalController })
		rebindController = fakeRevision
		bound, _, err := fixture.run(profile())
		if err != nil || bound.Status != "BOUND" || bound.Mode != "verify" {
			t.Fatalf("T9 BOUND: %v %+v", err, bound.Unbound)
		}
		otherFacts := strings.Replace(out, rebind.ScenarioFacts[0].Hex, strings.Repeat("0", len(rebind.ScenarioFacts[0].Hex)), -1)
		for _, test := range []struct {
			name, want string
			change     func(profile map[string]any)
		}{
			{"stale row", "the tree is not bound to the frozen image: row 0x100100 pins ", func(map[string]any) {
				fixture.rows(fixture.bound.SHA256, 28, spanSHA)
			}},
			{"narrative span", "the tree is not bound to the frozen image: row 0x100110 is REVIEW", func(map[string]any) { fixture.rows(fixture.frozen.SHA256, 26, spanSHA) }},
			{"previous facts", "the tree is not bound to the frozen image: scenario fact startup_messages 0x100134 at 0x100134 differs", func(profile map[string]any) {
				profile["previous_report"] = fixture.pin("rebind-plan-2.json", []byte(otherFacts))
			}},
			{"span hash", "the tree is not bound to the frozen image: row 0x100110 source_span_sha256 ", func(map[string]any) { fixture.rows(fixture.frozen.SHA256, 28, strings.Repeat("0", 64)) }},
			{"badly formed freeze", "no owner freeze decision names " + fixture.frozen.SHA256, func(profile map[string]any) {
				profile["freeze_decision"] = fixture.pin("freeze-3.txt", []byte("freeze: abc\n"))
			}},
			{"hook output hash", "the tree is not bound to the frozen image: hook recipe output_sha256 ", func(map[string]any) {
				probeHookRecipeData = bytes.Replace(proposedRecipe, []byte(rebind.ExpectedHookSHA256), []byte(strings.Repeat("0", 64)), 1)
			}},
			{"hook image read-back", "the tree is not bound to the frozen image: hook image: ", func(profile map[string]any) { profile["hook_image"] = fixture.frozen }},
			{"unpinnable build", "the tree is not bound to the frozen image: unpinnable build: ", func(map[string]any) { rebindController = observeProbeController }},
			{"no previous", "the tree is not bound to the frozen image: no previous_report", func(profile map[string]any) { delete(profile, "previous_report") }},
			{"freeze names another", "no owner freeze decision names " + fixture.frozen.SHA256, func(profile map[string]any) {
				profile["freeze_decision"] = fixture.pin("freeze-2.txt", []byte("freeze: "+fixture.bound.SHA256+"\n"))
			}},
		} {
			fixture.rows(fixture.frozen.SHA256, 28, spanSHA)
			probeHookRecipeData, rebindController = proposedRecipe, fakeRevision
			changed := profile()
			test.change(changed)
			if _, _, err := fixture.run(changed); err == nil || !strings.HasPrefix(err.Error(), test.want) {
				t.Fatalf("T9 %s: %v", test.name, err)
			}
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestRenderStoredTextFixedRefusal pins the fixed-field decoding refusal.
func TestRenderStoredTextFixedRefusal(t *testing.T) {
	if _, _, err := renderStoredText("fixed", []byte{0x54}, map[uint16]string{}); err == nil || !strings.HasPrefix(err.Error(), "unsupported fixed memory field: ") {
		t.Fatalf("fixed refusal: %v", err)
	}
}
