# Translation registry

`string-registry.json` is the project's canonical per-line translation record.
Its top-level `entries` array contains 5,544 records with stable `id` values.
On December 17, 2026 its English, `landing_vma` and new `copies` lists were
synced to the v1.0.1-pre-3 candidate (`step15.iso`, SHA-256 `88a1faeb...`):
`en` is the shipped English of the full name.
`glossary.json` contains 1,634 curated shared terms and naming decisions. It
covers approved NPC names, Spinner terminology, revised item/spell names,
status labels and context-specific UI/image exceptions. Unresolved names remain
explicit TODOs, not silently chosen replacements.

| File | Contents |
| --- | --- |
| `string-registry.json` | Per-line JP, EN and provenance |
| `glossary.json` | Shared terms and naming decisions |
| `glossary-occurences.json` | One row per term meaning: `term`, `definition`, `OCCURENCES`, then `forms` (the text drawn at each place) and `VMA` (`table`: the text's address, `site`: the word that reaches it); `OCCURENCES` equals the length of both. Lists only occurrences reachable in the current build (v1.0.1-pre-3, `step15.iso`): text the build orphaned or rewrote is left out, and copies for older builds are in `archive/` |
| `short-forms.json` | Shortened names the game draws instead of a full name, each linked to its full-name entry |
| `archive/` | Frozen older snapshots, each with `SHA256SUMS`; probe profiles for older discs pin these by hash |

Useful fields include:

| Field | Meaning |
| --- | --- |
| `id` | Stable identifier, often the original game address |
| `jp` / `en` | Source Japanese and English translation |
| `chapter`, `character`, `event` | Where the text is used |
| `note` | Translation, spacing, alignment and implementation decisions |
| `status` | The recorded verification stage, not a blanket completion claim |
| `ref_sites`, `landing_vma`, `patch_ref` | Technical provenance where available |
| `copies` | Other streams that draw the same text (address, spec and spec line) |

English fields can include control notation, substitutions and line/page markers.
Preserve those when proposing wording changes; they are not ordinary prose.
Retain stable IDs and consult shared terms in the glossary. Image-only labels
are tracked separately in [the image inventory](../images/manifest.json).

The JSON files are copied byte-for-byte from the active development registry.
The image manifest records the registry hashes of its own export date. Legacy
paths in notes are development-workspace references, not necessarily links in
this repository. This snapshot is for review and collaboration; it is not a
patch installer or proof of complete runtime verification.
