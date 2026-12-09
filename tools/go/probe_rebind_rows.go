package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// probeRebindCapacityFacts is the code row's capacity facts.
func probeRebindCapacityFacts() ProbeCapacitySpec {
	var table ProbeObservationTable
	_ = json.Unmarshal(probeObservationData, &table)
	for _, row := range table.Rows {
		if row.Kind == "code" && row.Capacity != nil {
			return *row.Capacity
		}
	}
	return ProbeCapacitySpec{}
}

// checkRebindRows runs each observation row's own comparison on the frozen
// image's bytes (step 8). A row that passes as pinned is "same"; a code row
// whose artifact moved is "remeasured" with the new facts; anything else is
// REVIEW with its reason and, for a stream, the first END and decoded text.
func checkRebindRows(image probeRebindImage, registryData, glyphmap []byte) ([]ProbeRebindRow, error) {
	var table ProbeObservationTable
	var registry Registry
	if err := json.Unmarshal(probeObservationData, &table); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(registryData, &registry); err != nil {
		return nil, fmt.Errorf("rebind input registry is not a string registry")
	}
	encoding, decoding, err := glyphMaps(glyphmap, true)
	if err != nil {
		return nil, err
	}
	rows := []ProbeRebindRow{}
	for _, id := range slices.Sorted(maps.Keys(table.Rows)) {
		row := table.Rows[id]
		result := ProbeRebindRow{ID: id, Kind: row.Kind, Status: "same"}
		switch row.Kind {
		case "fixed", "narrative", "positional":
			checkRebindTextRow(image, row, registry, encoding, decoding, &result)
		case "code":
			checkRebindCodeRow(image, row, &result)
		case "image":
			checkRebindImageRow(image, row, &result)
		default:
			result.Status, result.Reason = "REVIEW", "unsupported row kind"
		}
		rows = append(rows, result)
	}
	return rows, nil
}

// checkRebindTextRow compares a fixed, narrative or positional row against
// the registry. A stream that fails the END rule at its pinned span reports
// the first END and the span, text and comparison it would have instead.
func checkRebindTextRow(image probeRebindImage, row ProbeObservationRow, registry Registry, encoding map[rune]uint16, decoding map[uint16]string, result *ProbeRebindRow) {
	address, _ := strconv.ParseUint(strings.TrimPrefix(row.RecipeID, "0x"), 16, 32)
	expected, tokens, err := probeStorageExpectation(row, registry, encoding)
	if err != nil {
		result.Status, result.Reason = "REVIEW", err.Error()
		return
	}
	if row.Kind == "fixed" {
		if status, reason := compareProbeStorage("fixed", probeStorageValues{Expected: expected, Bytes: image.elfAt(uint32(address), 16), Glyphs: decoding}); status != "PASS" {
			result.Status, result.Reason = "REVIEW", reason
		}
		return
	}
	span := image.elfAt(uint32(address), row.SpanBytes)
	result.SpanBytes, result.SpanSHA256 = row.SpanBytes, fmt.Sprintf("%x", sha256.Sum256(span))
	text, actual, err := renderStoredText("stream", span, decoding)
	if err != nil {
		result.Status, result.Reason = "REVIEW", err.Error()
		end := firstRebindEND(image, uint32(address))
		result.EndOffset = &end
		if end < 0 {
			return
		}
		if span = image.elfAt(uint32(address), end+2); span == nil {
			return
		}
		result.SpanBytes, result.SpanSHA256 = end+2, fmt.Sprintf("%x", sha256.Sum256(span))
		if text, actual, err = renderStoredText("stream", span, decoding); err != nil {
			return
		}
	}
	result.Text = text
	status, reason := compareProbeStorage(row.Kind, probeStorageValues{Expected: expected, ExpectedTokens: tokens, Text: text, Tokens: actual})
	switch {
	case status != "PASS":
		result.Status, result.Reason = "REVIEW", strings.TrimPrefix(result.Reason+"; ", "; ")+reason
	case result.Status == "REVIEW":
		result.Reason += fmt.Sprintf("; at span_bytes %d the comparison passes", result.SpanBytes)
	}
}

// firstRebindEND is the byte offset of the first END word (0xf800) from a
// VMA, searched within 4096 bytes, or -1.
func firstRebindEND(image probeRebindImage, vma uint32) int {
	at := int64(vma) - int64(image.delta)
	data := image.elfAt(vma, int(min(4096, max(int64(len(image.elf))-at, 0))))
	for at := 0; at+2 <= len(data); at += 2 {
		if binary.LittleEndian.Uint16(data[at:]) == 0xf800 {
			return at
		}
	}
	return -1
}

// checkRebindCodeRow reports the capacity inspection's artifact; a moved
// artifact is "remeasured", a failed inspection or moved extent REVIEW.
func checkRebindCodeRow(image probeRebindImage, row ProbeObservationRow, result *ProbeRebindRow) {
	if image.capacityErr != nil {
		result.Status, result.Reason = "REVIEW", "stream sites differ: "+image.capacityErr.Error()
		return
	}
	blob := image.capacity
	result.Artifact = &ProbeCapacityArtifact{Source: RegistryInput{Size: image.size, SHA256: image.sha256}, Offset: blob.BlobOffset, Bytes: int64(len(blob.Blob)), SHA256: fmt.Sprintf("%x", sha256.Sum256(blob.Blob)), Used: blob.BlobUsed, Cursor: blob.BlobCursor}
	facts := row.Capacity
	switch {
	case result.Artifact.Offset != facts.ArtifactOffset || result.Artifact.Bytes != facts.ArtifactBytes:
		result.Status, result.Reason = "REVIEW", "the serialized artifact extent moved"
	case result.Artifact.SHA256 != facts.ArtifactSHA256 || result.Artifact.Used != facts.ArtifactUsed || result.Artifact.Cursor != facts.ArtifactCursor:
		result.Status = "remeasured"
	}
}

// checkRebindImageRow decodes the image member and compares it with the
// row's pinned facts (the rebind has no PNG input).
func checkRebindImageRow(image probeRebindImage, row ProbeObservationRow, result *ProbeRebindRow) {
	decoded, err := probeImageFacts(image.file, image.size, *row.Image)
	switch {
	case err != nil:
		result.Status, result.Reason = "REVIEW", err.Error()
	case decoded.NativeSHA256 != row.Image.NativeSHA256 ||
		decoded.Pixels.Bounds().Dx() != row.Image.Width ||
		decoded.Pixels.Bounds().Dy() != row.Image.Height ||
		fmt.Sprintf("%x", sha256.Sum256(decoded.Pixels.Pix)) != row.Image.RGBASHA256 ||
		fmt.Sprintf("%x", sha256.Sum256(decoded.CLUT)) != row.Image.CLUTSHA256:
		result.Status, result.Reason = "REVIEW", "image native/geometry/RGBA/CLUT differs from the row"
	}
}

// readRebindFacts reads the file-backed scenario facts on the frozen image,
// and on the bound image when given (status "same" or "changed"; "frozen"
// without a bound image).
func readRebindFacts(bound *probeRebindImage, frozen probeRebindImage) []ProbeRebindFact {
	var scenario struct {
		StartupMessages map[string]string `json:"startup_messages"`
		Restore         struct {
			Context struct {
				BeforeWidgets []struct {
					Source uint64 `json:"Source"`
					Text   string `json:"text"`
				} `json:"before_widgets"`
			} `json:"context_transition"`
		} `json:"restore"`
		Reload struct {
			BootMessageSource uint64 `json:"boot_message_source"`
		} `json:"reload"`
	}
	_ = json.Unmarshal(probeScenarioData, &scenario)
	type source struct {
		name    string
		address uint64
	}
	var sources []source
	for _, key := range slices.Sorted(maps.Keys(scenario.StartupMessages)) {
		address, _ := number(key)
		sources = append(sources, source{"startup_messages " + key, address})
	}
	for index, widget := range scenario.Restore.Context.BeforeWidgets {
		if widget.Source != 0 && widget.Text != "" {
			sources = append(sources, source{fmt.Sprintf("before_widgets[%d]", index), widget.Source})
		}
	}
	sources = append(sources, source{"reload.boot_message_source", scenario.Reload.BootMessageSource})
	facts := []ProbeRebindFact{}
	for _, fact := range sources {
		result := ProbeRebindFact{Name: fact.name, Address: fmt.Sprintf("0x%x", fact.address), Hex: hex.EncodeToString(rebindFactBytes(frozen, fact.address)), Status: "frozen"}
		if bound != nil {
			result.BoundHex = hex.EncodeToString(rebindFactBytes(*bound, fact.address))
			result.Status = "same"
			if result.BoundHex != result.Hex || result.Hex == "" {
				result.Status = "changed"
			}
		}
		facts = append(facts, result)
	}
	return facts
}

// rebindFactBytes is the words from address to and including the first END,
// capped at 512 bytes: from the ELF below the blob base, else from the blob
// at the capacity inspection's ISO offset. Nil when unreadable.
func rebindFactBytes(image probeRebindImage, address uint64) []byte {
	data := make([]byte, 512)
	switch {
	case address < probeRebindBlobBase:
		at := int64(address) - int64(image.delta)
		if at < 0 || at >= int64(len(image.elf)) {
			return nil
		}
		data = data[:copy(data, image.elf[at:])]
	case image.capacityErr == nil && image.capacity.BlobOffset > 0:
		n, _ := image.file.ReadAt(data, image.capacity.BlobOffset+int64(address-probeRebindBlobBase))
		data = data[:n]
	default:
		return nil
	}
	for at := 0; at+2 <= len(data); at += 2 {
		if binary.LittleEndian.Uint16(data[at:]) == 0xf800 {
			return data[:at+2]
		}
	}
	return data[:len(data)&^1]
}

// verifyRebindRows lists every row not bound to the frozen image: a stale
// source pin, a comparison that is not "same" and, for the narrative and
// positional rows, a span hash other than the frozen span's.
func verifyRebindRows(report *ProbeRebindReport, frozen probeRebindImage, inputs probeRebindInputs, unbound func(string, ...any)) {
	var table ProbeObservationTable
	_ = json.Unmarshal(probeObservationData, &table)
	rows, err := checkRebindRows(frozen, inputs.registry, inputs.glyphmap)
	if err != nil {
		unbound("rows: %v", err)
		return
	}
	report.Rows = rows
	for _, row := range rows {
		pinned := table.Rows[row.ID]
		if pinned.SourceISOSHA256 != report.FrozenImageSHA256 {
			unbound("row %s pins %s", row.ID, pinned.SourceISOSHA256)
		}
		if row.Status != "same" {
			unbound("row %s is %s: %s", row.ID, row.Status, row.Reason)
		}
		if (row.Kind == "narrative" || row.Kind == "positional") && row.SpanSHA256 != pinned.SourceSpanSHA256 {
			unbound("row %s source_span_sha256 %s, frozen span %s", row.ID, pinned.SourceSpanSHA256, row.SpanSHA256)
		}
	}
}

// verifyRebindFacts compares the frozen scenario facts with the reviewed
// rebind-mode report, which must name the same frozen image and the recipe
// now embedded.
func verifyRebindFacts(report *ProbeRebindReport, frozen probeRebindImage, previousData []byte, unbound func(string, ...any)) {
	var previous ProbeRebindReport
	if err := json.Unmarshal(previousData, &previous); err != nil || previous.Mode != "rebind" || previous.FrozenImageSHA256 != report.FrozenImageSHA256 {
		unbound("previous_report is not a rebind-mode report for this frozen image")
		return
	}
	if previous.ProposedRecipeSHA256 != fmt.Sprintf("%x", sha256.Sum256(probeHookRecipeData)) {
		unbound("previous_report proposed recipe %s, not the embedded recipe", previous.ProposedRecipeSHA256)
	}
	report.ScenarioFacts = readRebindFacts(nil, frozen)
	reviewed := map[string]string{}
	for _, fact := range previous.ScenarioFacts {
		reviewed[fact.Name+" "+fact.Address] = fact.Hex
	}
	for _, fact := range report.ScenarioFacts {
		if hex, ok := reviewed[fact.Name+" "+fact.Address]; !ok || hex != fact.Hex {
			unbound("scenario fact %s at %s differs from previous_report", fact.Name, fact.Address)
		}
	}
	if len(previous.ScenarioFacts) != len(report.ScenarioFacts) {
		unbound("previous_report holds %d scenario facts, the frozen image %d", len(previous.ScenarioFacts), len(report.ScenarioFacts))
	}
}
