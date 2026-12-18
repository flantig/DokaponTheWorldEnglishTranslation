# Dokapon the World English Translation

English translation data and translated image assets for the PlayStation 2 game
Dokapon the World.

Please support Sting's official releases of Dokapon including: [Dokapon Kingdom: Connect](https://store.steampowered.com/app/2338140/Dokapon_Kingdom_Connect/), [DOKAPON! Sword of Fury](https://store.steampowered.com/app/3077020/DOKAPON_Sword_of_Fury/), and the upcoming [Dokapon Kingdom: Connect 2](https://store.steampowered.com/app/5268930/Dokapon_Kingdom_Connect_2/).

The translated textures contain original game artwork; rights to that artwork
and the game remain with their respective owners.

- [Translation registry](registry/string-registry.json): 5,544 source/translation
  records, with implementation notes and verification status.
- [Terminology glossary](registry/glossary.json): shared names and terminology.
- [Reviewed glossary](registry/glossary-occurences.json): 1,606 meanings and
  their 7,231 occurrences in the current build (v1.0.1-pre-3), reviewed
  November 13, 2026.
- [Translated images](images/): 224 PNGs organized by their role in the game.
- [Image manifest](images/manifest.json): source locations, dimensions and hashes.

I used a handful of llms (Claude, Codex, Deepseek, Kimi, etc.), they all more or less hover around similar effectiveness for translation work. My recommendation for api models like Deepseek is to build a good harness before starting.

## Manual Testing Methodology

Automated checks guard the bytes that get written (guarded edits, the Go test
suite, a whole-image comparison and text fit measurement), but a version only
moves forward after I review it by hand.

| Review | What I look at |
|---|---|
| Probe snapshots | The probe plays the story automatically in PCSX2 and saves a screenshot every few seconds. I go through those screenshots looking for text and layout problems. |
| Mock-ups | Before a text or layout change is accepted, I review a mock-up and before and after images of the changed screen. |
| Manual playthrough | I play the game by hand through chapter 3 before moving on to the next version. |
| Player reports | Problems reported through [GitHub issues](https://github.com/flantig/DokaponTheWorldEnglishTranslation/issues) are followed up. |

Passing these checks does not mean every line or screen has been reviewed
in-game. Please report any problems you find.

## Updated image assets

The original artwork is largely preserved, with image edits mainly covering
text that the game stores directly inside graphics. The 224 translated PNGs are
in [images/](images/), grouped by folder in the [image README](images/README.md).

Updated image assets include:

- Tutorial and help screens.
- Minigame instructions and rule cards.
- Event explainers and battle diagrams.
- Location nameplates and dungeon banners.
- Menu labels, calendar notices, and other interface text.
- Text within selected title and minigame graphics.


## Go migration tooling

The [Go toolkit](tools/go/README.md) replaces the older patch scripts. 14 of
its 15 tool families are done; details are in the toolkit documentation.

| Name of Tool | What it does | Done |
|---|---|:---:|
| [Guarded patching](tools/go/patch.go) | Writes edits to a new image only when the original bytes and source hash match. | ✅ |
| [Text codec](tools/go/patch.go) | Encodes and decodes the game's text format. | ✅ |
| [Text fitting and layout](tools/go/fit.go) | Measures text against its box and wraps or flags lines that do not fit. | ✅ |
| [Instruction and reference inspection](tools/go/references.go) | Finds and checks the code and pointers that refer to each string. | ✅ |
| [Image allocation and capacity](tools/go/patch.go) | Plans where longer text goes in the image and checks the space available. | ✅ |
| [Registry authoring and import](tools/go/registry_authoring.go) | Adds and updates translations in the registry. | ✅ |
| [Registry versus installed content](tools/go/stream_audit.go) | Compares the registry with the text actually in a built image. | ✅ |
| [Snapshot and restore](tools/go/snapshots.go) | Saves hashed copies of working files and restores them with verification. | ✅ |
| [Reports and exports](tools/go/stream_audit.go) | Produces read-only reports and exports from the registry and image. | ✅ |
| [Patch composition](tools/go/patch.go) | Combines separate recipes into one staged build. | ✅ |
| [Texture and font-atlas codec](tools/go/texture.go) | Converts game textures and the font atlas to and from PNG. | ✅ |
| [ISO/CMB asset placement](tools/go/cmb.go) | Replaces files in the ISO and members of its CMB archives. | ✅ |
| [Raster and text rendering](tools/go/raster.go) | Renders English text into image artwork. | ✅ |
| [Specifications, previews and inventory](tools/go/texture_manifest.go) | Builds asset specifications, preview sheets and the texture inventory. | ✅ |
| [Probe orchestration and evidence](tools/go/probe_lifecycle.go) | Runs automated playthroughs in PCSX2 and records what they capture. | ❌ |

Building needs your own copy of the original game image and a glyph map file.
Neither is distributed here.
