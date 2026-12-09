package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"strings"
)

// probeStorageExpectation is a text row's expected wording: the one registry
// entry whose id is the row's recipe id. A positional row also gets its
// expected cell tokens, each label encoded into its cell's words and padded
// with spaces, then END. The lifecycle and the rebind share these checks.
func probeStorageExpectation(row ProbeObservationRow, registry Registry, glyphs map[rune]uint16) (expected string, tokens []TextToken, err error) {
	matches := 0
	for _, entry := range registry.Entries {
		if entry.ID == row.RecipeID {
			expected = entry.EN
			matches++
		}
	}
	if matches != 1 || expected == "" {
		return "", nil, fmt.Errorf("storage requires one canonical registry wording row")
	}
	if row.Kind == "positional" {
		labels := strings.Split(expected, "|")
		if len(labels) != row.Cells {
			return "", nil, fmt.Errorf("registry cell count differs from source grid")
		}
		for _, label := range labels {
			encoded, err := encode(label, nil, glyphs, TextEncodeOptions{})
			if err != nil || len(encoded) > row.CellWords*2 {
				return "", nil, fmt.Errorf("registry label exceeds source cell capacity")
			}
			for index := 0; index < row.CellWords; index++ {
				token := TextToken{Kind: "space", Offset: len(tokens) * 2}
				if index*2 < len(encoded) {
					token.Word = binary.LittleEndian.Uint16(encoded[index*2:])
				}
				if token.Word >= 0x800 {
					return "", nil, fmt.Errorf("registry grid labels must contain only plain glyph words")
				}
				if token.Word != 0 {
					token.Kind = "glyph"
				}
				tokens = append(tokens, token)
			}
		}
		tokens = append(tokens, TextToken{Kind: "end", Word: 0xf800, Offset: row.SpanBytes - 2})
	}
	return expected, tokens, nil
}

// probeImageDecoded is an image row's member as the ISO holds it.
type probeImageDecoded struct {
	Member       fileSpan
	NativeSHA256 string
	Pixels       *image.NRGBA
	CLUT         []byte
}

// probeImageFacts decodes an image row's member from the ISO: the archive
// index must hash as pinned and hold the member at its pinned offset and
// size, and the CLUT must lie inside it. The caller compares the decoded
// facts (the lifecycle with its approved PNG, the rebind with the row's pins).
func probeImageFacts(source io.ReaderAt, size int64, facts ProbeImageSpec) (probeImageDecoded, error) {
	archive, err := isoFileExtent(source, size, facts.Archive)
	var members map[string]fileSpan
	if err == nil {
		members, _, err = cmbIndex(source, archive, facts.IndexSHA256)
	}
	member, exists := members[facts.Member]
	if err != nil || !exists ||
		member.offset != facts.Offset ||
		member.size != facts.Bytes ||
		member.size < 12 || member.size > 64<<20 ||
		facts.CLUTOffset < 0 ||
		facts.CLUTBytes != 1024 ||
		int64(facts.CLUTOffset)+int64(facts.CLUTBytes) > member.size {
		return probeImageDecoded{}, fmt.Errorf("image archive/index/member differs: %v", err)
	}
	native := make([]byte, int(member.size))
	if _, err := source.ReadAt(native, member.offset); err != nil {
		return probeImageDecoded{}, err
	}
	index, err := indexTextures(native)
	if err != nil {
		return probeImageDecoded{}, err
	}
	_, pixels, err := texture(native, facts.Selector, nil, nil, "", &index)
	if err != nil {
		return probeImageDecoded{}, err
	}
	return probeImageDecoded{
		Member:       member,
		NativeSHA256: fmt.Sprintf("%x", sha256.Sum256(native)),
		Pixels:       pixels,
		CLUT:         native[facts.CLUTOffset : facts.CLUTOffset+facts.CLUTBytes],
	}, nil
}
