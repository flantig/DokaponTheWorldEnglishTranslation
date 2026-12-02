# Migration coverage

The user now prioritizes **common capabilities over migrating every script**.
All **410 historical paths** have been crawled as a discovery corpus; the
[capability-first plan](analysis/reusable-toolkit-plan.json) maps recurring work
to shared engines and purpose-grouped profiles/recipes. The [verified crawl](analysis/pattern-crawl-verification.json)
checked all 410 source hashes and disjoint memberships at its discovery snapshot. Static similarity
identifies review candidates, not semantic equivalence or safe deletion.

**Record wording and pin note (2026-12-02).** The wording of records, documents and fixtures was neutralised and
the audit record files were renamed to `evidence/independent-audit-NNN.*`. Dated
sha256 values recorded before that date (per-audit pin files, `previous_*` and
`historical_*` views, increment source pins and proofs of past states) describe
the bytes as they were before this change. They were not recomputed and no longer
match the edited files; only the path names in those records were updated so they
still name existing files. Live pins (the scoped pins, the final report pins, the
`latest_*` blocks and the image layout assessment pins) were recomputed for the
files this change touched. Entries that were already stale for unrelated files
were left as they were, so this is not a full reseal. The string registry's
provenance notes were reworded as part of the same change: its sha256 moved from
7ca46737 to fa03ec23, and records dated before the change cite the earlier value.
The same holds for the single-field pins that are not live: the
`previous_independent_review_before_*` fields, `historical_v1_views.accepted808.*`
and `historical_v2_views.*` in `analysis/reusability-coverage.json`,
`latest_taxonomy_update.previous_views.*` in `evidence/reusability-coverage-checks.json`,
`previous_checklist.sha256` in `analysis/migration-roadmap.json`, the per-file
hashes in `analysis/go-current-input-accounting.json` and the `manifest_sha256` in
`docs/audits/2026-11/2026-11-15-image-source-review.json` describe earlier bytes by
design. A follow-up on the same date removed `.goal/USAGE-CHECK.md` and reworded
three members of `testdata/registry-import-pretty.zip` (one renamed to
`audit-receipt.json`); dated records still list the removed file and the earlier
archive, member and manifest hashes.

The current [coverage](analysis/reusability-coverage.md) is **14/15 fully verified core families (93.33%)**, with one Partial and none Unsupported. Image allocation and capacity is Full with 5/6 credited rows; its sixth row is a reviewed retired disposition at zero credit. The [granular roadmap](analysis/migration-roadmap.md) exposes all **98 acceptance groups: 86 proven (87.76%)**, including eight Windows requirements within the existing probe family. Probe orchestration and evidence is Partial with **3/14** groups proven in Go; Windows is **0/8 native-qualified**, with partial component implementation and tests recorded separately. These are capability/checklist counts, not code reuse, effort, time or script migration percentages.

The original14 authoring families retain their scoped usable operations. The new full probe workflow has no verified Go orchestration owner. Existing Python remains the sole production owner until identical native acceptance and explicit handover. Starting a story probe, unattended crash/stall detection, bounded recovery, safe stop/resume, preservation and bounded evidence/resource use are required. The probe owner must agree the soak duration, recovery outcomes and budgets before acceptance; earlier three-story tests do not prove unattended acceptance.

The [v1 baseline](analysis/reusability-coverage-baseline.json) remains byte-identical. Its accepted808 views preserve **10/14 Full (71.43%)**, **76/84 (90.48%)** and expanded **10/17 (58.82%)** as history. The original three optional runtime groups are retained as non-additive facets of the one new core family, so v2 introduced 15 unique families, which v3 retains. Native hook/counter/ABI duties and fixed-field, narrative, positional-grid, code/hook/capacity and image-state scenario duties remain in scope. No Go/runtime implementation, new native proof, retirement or capability credit follows from this taxonomy update.

Raster rendering is6/6 under the [canonical fixed-data assessment](evidence/reconstruction-row-proof.json#current_raster_criterion_assessment). Five groups remain uncredited: four probe criteria and the reviewed retired image.06 disposition, which is not an active coding task.

The [offline saved-record proof](evidence/probe-records-proof.json) completes probe.01. Next is probe.02, preserving event/cohort slots, fingerprints, order, warm/cold and SKIPPED/UNKNOWN semantics. Saved records do not establish runtime authenticity or handover.

| Capability | Verified shared behavior | Remaining limit |
|---|---|---|
| Text and layout | Read-only native measurement, word/page wrapping, bounded numbers; dialogue, item and Job Center profiles | Scale, positioned text and nested substitutions need proven consumer contracts |
| Guarded patching | Exact current-mod rebuild, typed references, named ISO/CMB replacement, exclusive copies and full readback | New hooks and destinations still need their own ABI and placement evidence |
| Asset authoring | Shared indexed4/8 and direct conversion, exact/approximate palettes; styled runs and source-qualified donor/fixed-data paths | Codec and rendering criteria complete within reviewed source bounds; arbitrary generators and gameplay are not claimed |
| Asset discovery | Pinned extracted TXD native names/raw headers through the shared structural parser; metadata errors stay local | Original spec/preview/contact contract verified; inventory alone does not assess codec support |
| Registry | Existing-ID authoring, reviewed new-draft insertion, machine merge, ordered flat CSV projection and markup/report operations share guarded source/publication owners | Discovery scanning, batch-specific text validation, full imports and remaining field policies |
| Offline verification | Shared text/reference/ISO/CMB reports, three-input registry progress and pinned ELF LOAD/file-backed/BSS/unmapped range mapping | Disc-truth exports and combined audits remain partial; mapping does not prove safe caves or runtime control flow |
| Runtime probes | Existing Python ownership and reference implementations retained; inherited static Go diagnostic facts only | Core probe family Partial0/6; Go lifecycle/unattended/native acceptance remains unproven |

The [ELF mapping increment](evidence/elf-layout-proof.json) enhances existing
`inspect` and report dispatch with no new function. Independent headers, interval
vectors and frozen-executable probes pass; production grows6,842 bytes and one
query table adds716 bytes. Tests/fixtures add7,164/7,267 bytes separately. This is
shared capability growth, with no family promotion or historical retirement.

The [status-report increment](evidence/registry-status-proof.json) enhances the
existing registry reader, shared collection counter and publisher with complete
registry/glossary/flow facts. One pinned Markdown template separates presentation
from aggregation; no new function or per-report writer. Null/missing identity,
source-order diagnostic IDs and exact VMA spellings remain explicit. Presentation
is redesigned rather than claimed as historical Markdown byte parity. This
extends the Partial offline-report family, without historical retirement.

The [reference-guard extension](evidence/reference-check-proof.json) makes the
existing `pointer_check` usable for declared struct fields and strict LUI/ADDIU
pairs. One site-kind switch feeds the existing physical word guards, scope hash,
source verifier and read-only gate. Code guards reuse `guarded_words`, as append
already does; no new function, type, recipe field or validator mode. Exact known
sites are now checked across these forms. Content/argument reconciliation and
general divergence reports remain separate gaps; family/script scores unchanged.

The [declared-reference observation proof](evidence/observed-reference-proof.json)
adds strict observed words, targets and storage classes through existing report
and ELF-mapping owners. Two actual extractions share site geometry and observed
word interpretation with patch planning. Expected guards remain separate from
observed reads; candidate heuristics remain advisory. Repeated and divergent
sites are explicit, with no ID fallback. Native18-word checks do not prove live
content, caller reachability or complete references. Production grows11,257B and
one selector443B; this adds capability, with no family promotion or retirement.

The [paired stream audit](evidence/stream-audit-proof.json) adds common reference/
observed content comparison without copying historical audit heuristics. Existing
`controls` supplies explicit-style tokens; the former embedded registry JSON
scanner becomes shared `checkJSON`. One justified audit lifecycle owner compares
raw spans, through-END bytes, glyphs, controls, arguments and payloads separately.
Unknown decode semantics remain null. Source-bound small examples and a 65 MiB
same-source probe do not prove reference selection, canonical wording or disc
truth. This is capability growth; no family promotion or script retirement.

The [reference-bound comparison](evidence/reference-bound-audit-proof.json)
connects existing observed-reference and paired-stream owners. Optional family
and registry inputs require the exact numeric ID set, every site valid and
convergent, and full-window mapping to the declared observed file span, including
tails. Existing source records handle registry hashing and identity rechecks.
No new function, decoder, mapper, CLI path or per-patch handler is added; plain
audit bytes remain unchanged. Production grows3,547B and all five example inputs
add7,762B. Tests add6,370B and the independent fixture90,845B separately. This
extends Partial inspection/reconciliation/reporting without family promotion,
historical retirement or net reduction. Frozen native self-comparisons are source
facts, not current mod content or gameplay proof.

The [CSV projection proof](evidence/registry-export-proof.json) verifies all5,544
rows against a complete independent3,674,934-byte historical CSV oracle. Ordered
columns are recipe data; existing registry and publication owners serve new
views. The [CSV historical disposition](evidence/registry-export-disposition-proof.json)
adds one Partial path while leaving legacy execution/callers available.
Production grows3,761 bytes and the recipe474 bytes; tests/fixture add
7,212/11,231 bytes separately, with no new function or retirement claim. Selected
containers/floats deliberately refuse; full status/glossary/flow and disc-truth
exports remain distinct gaps.

A capability is complete only for its declared contract. An exact compiled build
is reproducible today; the full authoring toolkit remains in progress.

The [coverage ledger](evidence/go-coverage.json) retains historical accounting:
**8 full Go paths, 22 reviewed historical dispositions, 23 partial paths and
357 other paths**. These counts are not the implementation roadmap or a demand
to reproduce every old CLI, diagnostic, repair or test. Retained paths keep
explicit refusals. Scoped active-source savings below remain historical;
no whole-workspace savings is claimed.

The read-only authoring prototype is implemented: separate consumer profiles
select registry IDs; existing encoding, native font inspection, measurement and
page formatting produce bytes/hash and per-line/page diagnostics without patch
targets or reference topology. Measured wrapping is opt-in; unknown scale,
position and substitution semantics refuse measurement. Real-font trials reduce
a414-unit sentence to280/120-unit lines and retain920-unit long-word overflow.
This adds a reusable authoring capability; no historical engine was retired and
no net reduction is claimed. See [usage and limits](README.md).

[Approximate palette generation](evidence/approximate-palette-proof.json) now
matches the original 1,513-color image and six independent synthetic oracles.
One pure numerical owner absorbs exact generation; native parsing, mapping,
CLUT writes and exclusive publication retain their existing owners. Root and
independent race suites, the 227-case corpus, numerical mutation checks and
actual standalone CLI workflows pass. Production grows5,593 bytes and one
function; tests grow571 bytes and fixtures16,465 bytes separately. No historical
retirement or family promotion is claimed. The following [full-page increment](evidence/fullpage-tbw2-proof.json)
verifies required128x64 and128x256 palette positions with one existing rule,
adding51 production bytes and no function or option. Two source representatives,
all prior regressions and native/safety checks pass;299 historical exports were
not individually executed. The [final same-contract assessment](analysis/texture-codec-final-assessment.md)
now closes the codec family after checking all seven duties; overall migration
remains incomplete.

The [bitmap renderer prototype](evidence/bitmap-render-proof.json) now generates
five HUD labels through one shared compositor and separate font/cell data.
Original source -> approved whole TXD and raw RGBA match;2,361 native changes stay
within2,922 allowed pixels with CLUT/header/outside bytes preserved. Root race
52.779s and independent87.289s, all227 prior cases and input/publication refusals
pass. Rendering moves from Unsupported to Partial under the original contract;
full coverage stays4/14. Combined code+runtime-data cost is12,694 bytes/5files;
production Go8,987 bytes/one function, tests14,487 bytes and fixtures87,348 bytes
are reported separately. No source retirement or net reduction follows.

The [resampling foundation](evidence/raster-resize-proof.json) now matches all
134 independently frozen image cases,8,803 signed filter coefficients and1,362
source starts. One pure owner shares Gray/RGBA scaling; actual glyph and word
stages use the same algorithm. Root race52.826s and independent86.983s with227
prior cases and four numerical mutants pass. Code plus required license grows
5,972 bytes/2files; tests4,866 bytes and fixtures330,610 bytes are separate.
The native-font caller is now integrated in the bounded workflow below; the
resampling primitive alone earned no workflow credit.

The exact build below remains pinned to frozen817962e2. Current live49ab69ac
adds1,602 changed executable bytes in62 guarded spans; the
[independent delta](analysis/live-vs-frozen-baseline-delta.json) explains every
byte and confirms unchanged font/space metrics. Latest-artifact reproduction is
now [verified](evidence/latest-build-proof.json) by an actual isolated Go build
and full-image readback after two fresh independent reviews. All4,173,391 changed
original bytes lie inside the150 declared edits; zero unexplained changes.

The current plan starts with the [read-only original-to-shipping sector diff](analysis/original-to-current-sector-diff.json)
and [ISO-file ownership map](analysis/original-to-current-byte-ownership.json),
then uses the registry and historical scripts to explain each change family.
The pinned original and current images differ in 4,173,378 bytes across 6,857
sectors and 368 adjacent-sector groups. Six `GRAPHIC/*.CMB` files account for
3,765,552 changed bytes; the executable's original extent has 32,014, and its
320-sector expansion into the former `ZERO.BIN` extent has 375,798. Two ISO9660
directory entries change size/extent. These counts are discovery and eventual
whole-image acceptance data, not 368 independent patch operations or proof that
a raw byte replay would preserve authoring intent.

The [CMB member diff](analysis/cmb-entry-diff.json) resolves the six changed
archives to 142 named TXD members among 4,201 indexed members. Both images have
identical CMB indexes, member offsets and sizes; all index and gap bytes are
unchanged. The 142 members account for all 3,765,552 changed CMB bytes. An
independent parser rechecked both full-image hashes, every member extent and
hash, and the unchanged gaps. This gives a bounded, reusable asset-patch
candidate; the Go operation below implements byte replacement but does not
prove that the TXDs render correctly.
Their 482,454 separate changed runs make a literal per-run recipe unwieldy;
read-only compression trials yielded about 4.1 MB for per-member XOR payloads
versus 7.9 MB for complete compressed replacement members. Asset provenance,
TXD decoding and visual checks remain before a rendering claim.

The Go runner now resolves each archive through ISO9660 and each member through
its pinned CMB index. A separate [recipe](recipes/assets/cmb-members.json) names
all 142 fixed-size replacements; an [8.18 MB compressed bundle](assets/cmb-members.zip)
holds their complete target bytes. Existing transaction planning, edit validation,
source replan, exclusive copy and readback are reused. The ISO/CMB parsers are
shared format boundaries, not member-specific handlers. A [Go dry run](evidence/cmb-members-stage-dry-run.json)
listed 142 digest-only edits. Two fresh independent reviews checked all 4,201
index records, member hashes and prior 3,772 edit spans and predicted the same
full-image SHA before the isolated [scratch apply](evidence/cmb-members-stage-apply.json).
The [proof](evidence/cmb-members-stage-proof.json) rehashes the actual output
(`97f54f91…e5d653`), verifies all 3,765,552 changed bytes lie inside those
142 members, and rehashes the pristine/shipping images unchanged. The
[whole-image gap](analysis/rebuild-vs-shipping-byte-gap.json) fell from
3,946,689 to 181,137 changed bytes (6,724 to 567 sectors). All remaining
differences are in the first 8 MiB: 23,270 bytes in the original executable
extent and 157,867 in its expanded text extent. This is byte parity progress;
art intent, rendering and gameplay have not been certified.

The [migration input accounting](analysis/go-current-input-accounting.json)
is the authoritative current total for production Go, build entry point, module,
recipe tables, selector and consumer profiles. It separately charges compressed
bundles, executed evidence inputs, tests and fixtures. Asset data and new
capabilities are costs, not code-reduction claims. Three preexisting analysis
profiles (9,274 B) omitted from earlier totals are now included; both build
reviewers verified their golden hashes. Prior executable bundles remain charged
because their historical builds remain reproducible. Original ISOs and canonical
registry/glyphmap are separately pinned external inputs.

The [bounded text-slot prototype](evidence/stream-slot-proof.json) now shares
the same planner, validator and copy writer with code words. It preserves the
existing control allowlist and each non-break control position, verifies a full
slot preimage and active encoding hash, then pads only after END. Root and
independent race/vet/build checks, exhaustive 65,536-word policy parity and 214
CLI cases passed. This adds 1,356 production bytes and 11,238 test bytes, with no
new function, writer or flag. Native slot/caller ownership remains a separate
requirement; no historical family is promoted from the synthetic prototype.

The [native label trial](evidence/native-slot-proof.json) now verifies a real
original-stage slot through the same engine. Its [canonical JP restoration](evidence/jp-selector-proof.json)
uses one recipe selector and the registry's original wording, with no new function
or writer. Two fresh independent reviews, full race/vet/build checks and an actual
exclusive copy verify all 4,243,259,392 output bytes equal the original. Seven bytes
change inside the one eight-byte slot; none change outside. The selector costs
891 production bytes and its recipe costs 1,100 bytes; tests and fixtures add
2,505 and 875 bytes separately. This is capability growth. Independent workflow
classification remains separate from byte parity and historical script replay.

Standalone texture authoring is verified for
[PSMT8](evidence/texture-codec-proof.json),
[calibrated PSMT4](evidence/psmt4-codec-proof.json) and
[monochrome font atlases](evidence/raw-font-codec-proof.json).
One RW parser, mask and publisher handles all 227 surveyed rasters. Indexed
formats share quantization; the direct font mode preserves unchanged pixels and
uses an explicit nearest-PS2-alpha policy for edits. Actual PNG export/import
recovers identical TXDs for all three modes. The two extensions add no function,
handler, schema, CLI flag or dependency. The [CLUT packet correction](evidence/clut-packet-proof.json)
adds the source-proven 128-square palette upload at Y=64 to the existing checker.
Fresh corpus checks match every raster, no-op and one-pixel edit; 70 independent
malformed CLI attempts refuse safely. This costs five production lines and adds
no function or alternate mapping. Other positions remain unsupported. The
[metadata correction](evidence/texture-metadata-proof.json)
checks separate raster-format/version and palette-base/TEX1LOW fields; old
combined-field labels in historical receipts are superseded. Other layouts and colored fonts refuse; glyph metrics, rendering and
source-script retirement are separate. No net code reduction is claimed.

The [512-square PSMT4 extension](evidence/multipage-psmt4-proof.json) reuses that
same codec. A finite geometry/footprint switch and width-based form of the existing
column/row/bank expression cover the original village and multipage native modes.
Independent table composition verifies all262,144addresses and the unchanged
4,096-entry village map. Four frozen full-TXD/RGBA edits cover corners, a page
boundary and two nibbles sharing one byte; five independent address-digit ramps
cover all18address bits. Actual standalone export/import/readback and coherent
unsupported shapes pass their guards. Rootrace22.482s/independent56.699s, all227
prior rasters, existing exact-palette cases, vet/build/format/scans pass. Production
grows88bytes; tests add2,594bytes and fixtures30,391bytes separately. No new
function/table/schema/writer, historical non-village ISO apply or family credit.

[Explicit RGBA authoring](evidence/direct-rgba-proof.json) extends the existing
512-square version0 direct mode with `pixel_policy: "rgba"`. Default monochrome
font guards remain. Raw source alpha stays0–128, hidden RGB is preserved and odd
PNG alpha rounds to the nearest native value with ties upward. PNG opacity is
an authoring convention, not native GS blend simulation. Actual NPC export,
no-op import, two colored edits, masks, publication safety and all256candidate
alpha values are verified independently. The default227-raster corpus remains
exact. No function, argument, type, writer or runtime bundle was added. Production
grows1,017bytes; tests add2,917bytes and fixtures201,431bytes separately. Other
direct layouts were held by that first proof; the texture family stays partial.

The [finite direct-layout extension](evidence/direct-layouts-proof.json) adds
version0 256×512/512×256 and version2 256-square/128×16/16-square modes under the
same explicit RGBA policy. Default font scope stays512-square/version0. The
existing depth32 guard, storage switch and upload checker now bind exact native
TEX0/version pairs, minimum TBW1, page-rounded allocation and the one-header/no-CLUT
version2 layout. Pixel conversion, masks, cloning and publication are reused.
Five original full-member oracles include a114-texture member whose113 unselected
siblings remain intact. This costs814production bytes,1,583test bytes and
1,193,157fixture bytes separately, with no new function/type/argument/schema or
writer. Smaller indexed modes and approximate palette generation remain separate
texture-family gaps; no family or historical-retirement credit is inferred.

The [small PSMT8 extension](evidence/small-psmt8-proof.json) adds native version2
32×32/64×128/64×256 layouts to the existing depth8 branch. Exact TEX0/base pairs,
minimum TBW2, allocation and palette X/Y bind the finite formats. Four actual
source rasters and four independent exact-palette outputs reuse the same index,
CLUT, quantizer, mask and publisher. The source member has 27 textures; each edit
preserves the other 26. Existing test owners now use the actual row width for
palette-limit and alpha vectors. Production grows 748 bytes; tests add 284 bytes
and fixtures 539,820 bytes separately. No function, type, argument, profile policy,
writer or runtime asset bundle was added. This is capability growth; texture
coverage stays partial and no historical script retirement is claimed.

The [grouped PSMT8 extension](evidence/grouped-psmt8-proof.json) replaces the
three repeated partial-page case bodies with19 calibrated dimension pairs and
one native allocation/base calculation. TBW2 merged uploads and wider separate
CLUT uploads share the existing packet validator. Sixteen new representatives
pass frozen preserve/corner/exact outputs and actual CLI checks; prior26 base
and10 exact fixture records remain unchanged. Existing field-map data covers11
new groups; only three additional members are needed for five others, appended
to the existing test ZIP. No new fixture file or loader was added.

Root race tests pass in53.320s and independent tests in84.913s, including the227
prior rasters and21 direct regressions. Native joins, alpha/capacity limits,
idempotence, sibling containment, publication and coherent refusals pass.
[Independent audit 026](evidence/independent-audit-026.json) found no actionable issue and independently
passed focused tests in6.286s; it grants no approval or coverage credit. Production
grows341 bytes, tests392 bytes and fixtures701,725 bytes separately. All new
layouts share existing functions; this is capability growth, not a net source
reduction. Coverage remains3/14 core workflows. The1,089 discovery rows identify
16 groups, not1,089 individually verified authoring operations.

The [PSMT4 frontier check](analysis/remaining-psmt4-frontier.json) found all75
observed records in the two supported modes. The original material authoring
caller uses village plates; the other shape has a read-only round-trip caller.
Earlier generic “other PSMT4 geometry” gap wording is superseded by this bounded
census. Approximate palette generation remains a real unimplemented caller;
below16 logical crop/padding layouts stay held.

[Exact palette regeneration](evidence/exact-palette-proof.json) now extends the
same codec with one explicit whole-standard-PSMT8 policy. Its CLUT permutation,
pixel walk, index map and publication path are reused; no new function, handler,
writer or dependency was added. Five actual standalone image imports match frozen
TXD, raw palette, swizzled-pixel and RGBA hashes with changes confined to selected
pixel/CLUT bytes. The sixth image requires 1,513 colors and refuses. Default mode
still matches all 227 prior rasters, no-ops and one-pixel edits. Root race tests
passed in 19.590s; the independent full race run with the corpus passed in 53.524s.
Vet/build/format/scoped scans pass. Runtime grows by 2,601 bytes; tests add 8,073
bytes and fixtures add 149,573 bytes separately. This is capability growth; the
texture family remains partial. Approximate quantization and ISO palette-sharing
checks are separate responsibilities. No new artwork or ISO was applied.

The [footprint validation](evidence/texture-footprint-proof.json) closes independent audit 024's
malformed-size acceptance in the same codec. All225 supported cases remain exact;
48 malformed export/import preview/apply attempts refuse without output or source
changes. This adds no function or alternate writer.

The [native advance correction](evidence/native-advance-exception-proof.json)
closes the comma discrepancy in shared font extraction: 6 units rather than 20.
Two required source facts reach nine recipe tables and three fit profiles; their prior
values and all historical byte oracles are preserved. All 108 selected fit rows
pass fresh exact-source checks, and the former unsafe relative-envelope example
refuses. No new function or alternate measurer was added. Earlier reports remain
historical; this proves integer pen fitting within declared limits, not visual fit.

The [font executor retirement](evidence/font-executor-retirement-proof.json)
withdraws the completed apostrophe installer. The current build retains its exact
tile and metric; the old source remains in Git. Ten helpers were removed, while
the existing entry point refuses before I/O and the constant used by three layout
tests remains. This is a reviewed historical disposition, not generic glyph
authoring or full-path Go parity. The focused withdrawal test passes. The broader
[legacy rerun](evidence/font-retirement-broad-maintenance-rerun.json) remains failed:
4,041 passes and 68 classified fixture/snapshot failures. No broad green result
or whole-workspace reduction is claimed.

The [registry-authoring proof](evidence/registry-author-proof.json) verifies
existing-ID English/note edits through the same snapshot parser and exclusive
writer. Status locks, strict Unicode and duplicate rewritten keys are checked;
a synthetic request creates a new 5,544-entry snapshot with only its declared
fields/date changed. The selected existing-English check closes a malformed
Unicode comparison bypass. No function, writer, dependency or production recipe
was added. Full historical imports and Python caller retirement remain separate.

The [one-command current-mod build](build-current.sh) is verified for49ab69ac:
actual original→7ed45000→f1670b44→49ab69ac, full-image equality and containment.
The retained817962e2 build proof is historical.
Its three pinned stages reuse allocation/loader tables,
replace the whole named executable, then reuse the existing CMB member table.
The [read-only full-image probe](analysis/frozen-baseline-reproduction-probe.json)
reproduces shipping SHA `817962e2…226c3` with no uncovered bytes. The Go bundle
planner and exclusive writer are shared, including enforced whole-output hashes;
no new production function or patch writer was added. After two fresh independent
reviews, the [actual build proof](evidence/current-build-proof.json) confirms all
4,243,259,392 output bytes equal shipping. Its 150 edits collapse to 26 union
intervals containing all 4,173,378 changed bytes; no other byte changed. Protected
images, registry and glyphmap retain their expected hashes. This freezes embedded
behavior as compiled data; it does not make every embedded modification editable
or change the 410-path coverage.

The [residual landing census](analysis/rebuild-residual-stream-landing-map.json)
finds 1,734 byte-equal intervals among all 5,262 canonical landings, leaving
3,528 mismatched intervals in the expanded text extent. A [read-only cohort
probe](analysis/remaining-landing-stream-append-cohorts.json) found that the
scratch bytes at those destinations are not the original source streams: only
three scratch intervals contain an END before the next landing. The next text
batch must read each original stream through its ID or validated source
reference, then check canonical encoding, ordered controls, pointer sites and
layout with the existing Go planner. The census alone authorizes no recipe.
An [original-ELF residual classification](analysis/rebuild-residual-original-elf-classification.json)
maps 9,304 of its 23,270 bytes to registry pointer-array site spans, 2,439 to
struct fields, 4,249 to code-immediate pairs, 27 to gp-relative words, seven
to fixed-UI recipe spans and 7,244 to unresolved bytes. These are discovery
classes, not independent patches; exact old-word and stream-consumer guards
remain required. The [ELF follow-up](analysis/rebuild-residual-elf-followup.json)
places all 7,244 previously unmapped bytes in an unnamed executable/load
section, not ELF metadata. Existing recipe byte spans intersect 811 of them;
6,433 still lack exact operation ownership. The 23 bytes whose scratch values
match neither original nor shipping are intentional intermediate values from
the earlier consumer-install recipe, whose full-source pin does not permit
replay on this scratch image.

A [direct original-stream selection](analysis/remaining-landing-stream-append-selection.json)
found 15 homogeneous pointer-array entries with byte-exact canonical payloads,
sites and zeroed landing slots. Their [draft recipe](recipes/text/remaining-landing-already-migrated.json)
dry-runs to 30 edits / 185 changed bytes, all matching shipping spans. One
independent reviewer still requires evidence that these consumers read through
END, rather than copying through an unmeasured limit; no scratch apply or
coverage credit follows. A [read-only consumer trace](analysis/remaining15-consumer-contract.json)
finds shared END loops and eight observed or conditional paths, while seven
rows still lack sufficient consumer dataflow. The full 15-row recipe stays
held.

The [exact patch-reference priority report](analysis/remaining-landing-priority.json)
groups all 3,528 mismatched landing intervals without assigning operations.
The largest already-migrated registry group is 1,998 intervals / 72,250
changed bytes; the drafted-2026-09-30 group is 593 / 41,342. Together they
account for 113,592 of the 157,867 text-region mismatch bytes (about 72%).
The first mixes pointer-array, code-immediate and struct-field references;
the second also contains markup and unknown reference types. They need
typed source/consumer and target proofs before a single Go table can replay
either group.

A [drafted markup diagnostic](analysis/drafted-markup-go-gap-diagnostic.json)
narrowed the second group to 239 aligned pointer-array rows. All 239 have
original-ID pointer preimages, shipping landing pointers, END-terminated
shipping streams and zeroed scratch destinations. Among 162 rows without
explicit PARAM or angle-code syntax, 124 differ only in LINE/PAGE control
words, 13 differ in other controls and 25 preserve the control sequence.
Individual Go dry runs of all 25 preserve exact encoded shipping bytes but
correctly refuse the English width/height under the existing JP envelope.
A 0x7000 pilot requires substitution/position semantics, and a reflow pilot
fails the ordered-control guard. The older
`migrate_drafted_2026_09_30.py` has chapter layout and consumer-trace logic
to study; its limits are reference evidence, not a blanket Go waiver. No
drafted recipe or scratch apply follows from this diagnostic.
The [historical applied-ledger check](analysis/drafted-markup-ledger-target-check.json)
finds 199 of these 239 payloads still equal the September ledger and 40
different in current shipping. A direct replay of that old ledger would
reintroduce stale bytes in those 40 rows.

Both original `fixed_field` tables plan unchanged against the current scratch
source after only a temporary source-hash
repin: all 160 rows match shipping and would change 1,072 bytes. Two
[815-byte source-stage manifests](recipes/stages/fixed-fields-current) now pin
the original tables by hash and the exact scratch source, using a small
`reuse_table` loader branch and the same `fixed_field` planner. Its
[dry run](evidence/fixed-fields-current-dry-run.json) matches the temporary
trial byte-for-byte. Two [independent](evidence/fixed160-review-a.json)
[reviews](evidence/fixed160-review-b.json) cleared all 160 spans and the
predicted full-image hash before apply. The [isolated scratch apply](evidence/fixed-fields-current-apply.json)
and [full-image proof](evidence/fixed-fields-current-proof.json) agree on SHA-256
`35b1017d…223ae6`: 2,560 declared field bytes, 1,072 actually changed,
all new fields shipping-equal and every other byte unchanged. The remaining
shipping gap is 180,065 bytes across 566 sectors. This is static byte parity
progress, with no gameplay or whole-path coverage credit.

A [read-only same-length probe](analysis/same-length-current-probe.json) tried
three existing source-table recipes against this stage through temporary
source-pin copies. All four `inplace` rows are shipping-equal, and
`menu-boy` duplicates one. The third `original-short` row (`0x5363a0`)
would overwrite unchanged shipping inline bytes, so that whole table cannot
be replayed. This small cohort does not justify widening `reuse_table` or
claiming another applied stage.

The shared `stream_append` planner now has an explicit, hash-pinned
`line_page_reflow` contract for END-driven readers. It preserves the ordered
non-layout controls and meaningful source/target boundary signatures. It
rejects changed trailing/empty boundaries and PAGE inside active highlight,
and requires per-row encoded hash, byte ceiling, native width and line bounds.
Audit021 reproduced a missing trailing-pause guard; the existing planner now
uses its existing boundary equality check, with preservation and deletion,
addition and changed-kind tests. No new production function was added.

The [40-entry hint-NPC replay](evidence/hint-npcs-reflow-applied-recipe.json)
remains factual byte evidence: its [scratch proof](evidence/hint-npcs-reflow-proof.json)
matches SHA `57586676…60eb3a`, with 6,375 changed bytes and complete containment.
The [boundary recheck](analysis/hint40-boundary-contract-recheck.json) finds that
all 40 omit a source trailing PAGE. The stricter planner refuses them; their
recipe is held as executed evidence, pending independent pause-removal semantics.
The active scratch baseline therefore remains fixed160 SHA `35b1017d…223ae6`,
with 180,065 bytes differing from shipping. Six other hint rows remain held for
PAGE inside active highlight. Neither hint cohort has gameplay or full-path
credit. Moving the held recipe out of active inputs changes classification,
not total code/data; the current totals appear once in the accounting section.

The separate [45-row village-chief table](recipes/text/village-chief-reflow.json)
preserves source trailing pauses. The Go planner verifies exact shipping
encoding within conservative 398-unit/three-line bounds; three rows with
unproven consumer-table reach and two speaker-control mismatches are excluded.
It remains a pre-apply candidate pending two fresh independent reviews.

The [current stream census](analysis/current-stream-landing-census.json) verifies
all 5,262 canonical sentinel landings are unique, aligned and terminate before
the next landing; their actual payload spans total 512,342 B. The
[unregistered pointer transition](analysis/unregistered-pointer-transition.json)
checks all 1,813 registry entries and 2,112 listed sites: every original word
holds its original ID and every current word holds its canonical landing VMA.
The [Go current-image pointer check](recipes/checks/current-pointer-checks.json) uses
the same `pointer_check` operation with an opt-in landing state. Its
[full-source dry run](evidence/current-pointer-checks-dry-run.json) and
[proof](evidence/current-pointer-checks-proof.json) confirm all 2,112 sites
without writing; apply is refused. Existing `stream_append` also accepts an
opt-in, scope-pinned registry landing placement, tested with a byte-exact
synthetic copy and refusals for missing, misaligned, overlapping or changed
landings. No new production function was added. These structural checks do not
prove English encoding, exhaustive consumer reachability or a reproducible
predecessor stage. Native source/recipes/config/selectors total 41 files /
236,855 B, up 2,903 B since the 92-entry source-only recipe stage; no reduction
or whole-path credit follows. Earlier stream content and current asset changes
still need to be rebuilt before full original-to-current output can be claimed.

A separate [current-state 92-label table](recipes/checks/current-unregistered-short-check.json)
reuses `stream_append` with canonical placement to check the encoded English
payloads as well as the pointers. The [shipping-image dry run](evidence/current-unregistered-short-dry-run.json)
and [proof](evidence/current-unregistered-short-proof.json) verify all 92
installed streams and 94 already-correct pointer words. The planner derives
93 exact pointer ranges from scope-pinned registry sites, shrinking the table
from 10,943 to 4,215 B. Native source/recipes/config/selectors now total
42 files / 242,119 B; within the same 42-file scope, derivation reduced the
initial 247,830 B design by 5,711 B despite adding shared Go logic. This
remains a current-state check, not reconstruction from the pristine ISO.

A bounded [reverse-and-rebuild trial](evidence/unregistered-short-rebuild-proof.json)
now shows that the same `stream_append` planner can actually install those 92
English streams and redirect their 94 listed pointers. Two independent reviews
checked the [reverse plan](analysis/unregistered-short-reverse-plan.json) before
any scratch write. The plan cleared only the installed payload spans and restored
only those pointer words in an isolated copy of the current image. Go's
[dry run](evidence/unregistered-short-rebuild-dry-run.json) then produced the
exact inverse 186 edits, and its exclusive scratch [apply](evidence/unregistered-short-rebuild-apply.json)
matched the entire 4.24 GB current image by SHA-256 and `cmp`. The pristine
image hash stayed unchanged; both scratch images were removed after proof.
This validates the shared encoder, canonical placement and pointer rewrite for
one bounded family. The synthetic reverse source is **not** a historical
predecessor or a route from pristine to shipping. Its 4,204 B analysis recipe
raises the measured native Go source/recipe/config/selector population to
43 files / 246,323 B; no script-coverage or net-code-reduction credit follows.
An exploratory read-only expansion to the whole 1,813-entry unregistered
pointer family found all 1,813 canonical landings 16-byte aligned, but the
current exact-control stream contract stops at entry `0x45ff60`. Removing the
first 17 failing entries from a temporary selector exposes an unsupported
source word `0xd86e` at `0x464f90`. The historical migration checked ordered
argument tokens, while this Go operation currently checks the entire control
sequence; widening it needs an explicit, tested safety contract. This probe
does not certify the remaining 1,796 entries or justify relaxing checks.

The same 92-entry selector also passes against the earlier [Go bootstrap
stage](evidence/bootstrap-proof-status.json) built from the pristine ISO.
Its [read-only plan](evidence/unregistered-short-bootstrap-dry-run.json)
has the same 186 edits as the synthetic trial. After two fresh independent
reviews, an exclusive isolated [apply](evidence/unregistered-short-bootstrap-apply.json)
produced the independently predicted full-image SHA-256. The
[proof](evidence/unregistered-short-bootstrap-proof.json) rehashes source,
output, original and shipping images and shows all 186 output spans match
shipping: 1,852 declared bytes, 1,108 actual changed bytes. The exact
[applied selector](evidence/unregistered-short-bootstrap-recipe.json) is
retained as evidence; it is not another production recipe. This is a real
pristine-derived **partial build stage**, not a reconstruction of the full
shipping image. Other stream entries, later ELF edits and CMB assets remain.

The [historical CSV applicability scan](analysis/unregistered-historical-csv-applicability.json)
found 1,762 eligible distinct IDs among the 1,813 unregistered entries:
1,541 historical payloads still equal shipping bytes and their projected
English still equals the canonical registry, 221 differ in both checks, and
51 lack an eligible row. A conservative [selection](analysis/unregistered-plain-selection.json)
removed the prior 92 and entries with markup/line controls or original source
controls, yielding 392 more plain one-line entries. Their separate
[recipe](recipes/text/unregistered-plain.json) names each registry ID and
coalesces 392 exact landing-to-next-entry allowances into 36 ranges (38,036
to 12,017 B), with no new Go function. A [shipping-image dry run](evidence/unregistered-plain-current-dry-run.json)
checks the 392 encoded payloads and 467 already-correct pointer words; its
[selector](evidence/unregistered-plain-current-selector.json) is evidence,
not another runtime recipe.

The same planner then made 859 exact edits on the pristine-derived
bootstrap-plus-92 source. After two fresh independent reviews, the isolated
[apply](evidence/unregistered-plain-stage-apply.json) reproduced the predicted
full-image SHA-256. The [proof](evidence/unregistered-plain-stage-proof.json)
rehashes all inputs and shows every new span matches shipping: 392 payloads,
467 pointer redirects, 10,642 declared bytes and 5,977 changed bytes. The
stage now contains **484** Go-installed canonical entries, but is still a
partial image; it adds no full historical-script credit or gameplay result.
Native Go source/recipe/config/selectors total 44 files / 258,340 B
(+12,017 B recipe data; production Go source unchanged), and no net code
reduction from the native baseline is claimed. Audit 019 corrected the
accounting boundary: two consumed selectors under `evidence/` add 15,786 B,
so the complete then-current replay input set was 46 files / 274,126 B.

The [strict-control selection](analysis/unregistered-strict-selection.json)
compares the original and shipping ordered control words for the 1,057
remaining CSV/current/registry-equal entries. Exactly 535 retain every control
word, including speaker, line, page, highlight and END; 522 differ and remain
outside this stage. The existing Go planner independently checked the 535
installed English payloads and 626 pointer words on shipping using a
[current selector](evidence/unregistered-strict-current-selector.json).
The separate [535-entry recipe](recipes/text/unregistered-strict.json) then
planned 1,161 edits on bootstrap-plus-484. Two fresh independent reviews
checked source/preimages, exact sites, next-landing bounds, shipping-byte
identity and the full virtual output SHA. The isolated scratch
[apply](evidence/unregistered-strict-stage-apply.json) produced exactly that
SHA `472e955a…701578d`; the [proof](evidence/unregistered-strict-stage-proof.json)
shows 29,885 changed bytes toward shipping within 62,830 declared. The
partial pristine-derived build now contains **1,019** Go-installed streams.
Audit 019 also found and fixed a mixed pending/installed overlap in the
existing planner; two refusal fixtures cover selected and unselected
neighbors. No production function was added. Native source/config/recipes/
selectors now total 45 files / 287,113 B; including three consumed evidence
selectors gives 48 executable replay inputs / 330,914 B. These are growth
figures, not net savings or whole-path/gameplay credit. The other 522
control-different entries need an explicit geometry/control contract; the
historical argument-token rule alone is insufficient.

A further [strict scan](analysis/unregistered-revised-strict-selection.json)
used the current registry and image rather than assuming old CSV payloads
were final. It found 143 original/current control-equal entries among the 221
historically revised CSV rows and 14 among the 51 CSV-missing entries. The
existing planner checked all 157 installed shipping payloads and 168 pointer
words, then emitted 325 exact edits on bootstrap-plus-1,019. Two fresh
independent reviews agreed on preimages, sites, bounds, shipping bytes and
the full virtual hash. The isolated [apply](evidence/unregistered-revised-strict-stage-apply.json)
reproduced that hash `dabb45c6…82bd61fd`; the [proof](evidence/unregistered-revised-strict-stage-proof.json)
records 5,667 changed bytes within 11,382 declared. The partial build now
contains **1,176** Go-installed streams. Native source/config/recipes/selectors
are 46 files / 296,434 B; including the four consumed evidence selectors,
the complete executable replay set is 50 files / 349,507 B. No full historical
path or gameplay credit follows.

The [remaining-control classification](analysis/unregistered-control-diff-classification.json)
shows 637 entries outside those strict stages: 554 differ only by LINE words,
73 by LINE/PAGE, nine also by highlight words, and one changes other control
words including unsupported source tokens. This is a deterministic discovery
partition, not permission to ignore layout, paging, speaker adjacency or
consumer bounds. The existing `controls` scanner already omits a LINE between
two text glyphs from its invariant control signature, while recording exceptional
line/page boundaries. An attempted separate control policy duplicated that
behavior and was removed before use.

The eight native SPACE instructions were independently reviewed and changed
from 24 to 14 in a separate [guarded scratch stage](evidence/stage1176-space14-stage-proof.json).
The full output SHA is `88cb061b…fc27ac`; the whole-image diff finds only
the eight declared immediate bytes. The protected images remain unchanged.
The [simple LINE selection](analysis/unregistered-line-simple-selection.json)
then found 146 additional entries with only HDR/LINE/PAGE/END controls,
unchanged Go ordered-control and exceptional-boundary signatures, and exact
shipping English encodings. A separate [recipe](recipes/text/unregistered-line-simple.json)
pins full source streams, destination encodings, native-14 width/line limits and
canonical pointer scope. The [stage dry run](evidence/unregistered-line-simple-stage-dry-run.json)
plans 146 payloads and 202 pointers, all matching shipping byte spans; the
[shipping dry run](evidence/unregistered-line-simple-current-dry-run.json)
finds only 202 already-correct pointer no-ops. The exclusive isolated
[apply](evidence/unregistered-line-simple-stage-apply.json) produces full SHA
`10344f33…fc27ac`; the [proof](evidence/unregistered-line-simple-stage-proof.json)
checks the entire image and all 348 edited spans. The partial build now holds
**1,322** Go-installed unregistered streams. The second independent reviewer
completed their full streamed overlay after the guarded apply; I had treated
their preliminary no-blocker message as final. Their completed review found no
defect, but this sequence is recorded rather than called two completed
pre-apply reviews. No gameplay, shipping-image or full historical-path credit
follows. Native source/config/recipes/selectors are 47 files / 368,672 B;
the complete replay input set, including five evidence selectors, is 52 files /
423,582 B, both above the earlier native baseline.

The next [markup/speaker LINE selection](analysis/unregistered-line-markup-selection.json)
reuses the same ordered-control and exceptional-boundary contract for 355 more
entries. Their canonical English, including speaker and highlight markup,
encodes exactly to shipping; original source streams are derived under the
complete image pin and independently hashed per ID. The separate
[recipe](recipes/text/unregistered-line-markup.json) holds complete output
hashes, byte/width/line limits and registry landing scope. Its source-derived
preimages avoid 355 repeated hexadecimal source payloads in the runtime table.
Go [shipping validation](evidence/unregistered-line-markup-current-dry-run.json)
reports only 393 pointer no-ops, and the [stage plan](evidence/unregistered-line-markup-stage-dry-run.json)
has 355 payloads plus those 393 pointers. Two fresh independent reviewers
completed all edit, source, landing and streamed full-image checks **before**
the exclusive [scratch apply](evidence/unregistered-line-markup-stage-apply.json).
The [proof](evidence/unregistered-line-markup-stage-proof.json) verifies actual
full SHA `e9b9107e…7d5c5e`, 28,482 changed bytes within 60,496 declared,
all new spans shipping-exact, and unchanged protected images. The partial
Go build now holds **1,677 of 1,813** unregistered streams. Native runtime
source/config/recipes/selectors total 48 files / 466,190 B; complete replay
inputs including five evidence selectors total 53 files / 521,100 B. Both
are growth against the earlier native baseline, not a code-reduction claim.
The next [LINE/PAGE selection](analysis/unregistered-line-page-selection.json)
retains 57 of the 73 candidates after excluding changed exceptional boundaries,
new PAGE controls, unsupported position tokens and planner layout refusals. Its
separate [recipe](recipes/text/unregistered-line-page.json) uses the existing
control scanner, encoder and `stream_append` planner with no new production Go
function. The [stage dry run](evidence/unregistered-line-page-stage-dry-run.json)
has 57 payload and 80 pointer edits; the [shipping dry run](evidence/unregistered-line-page-current-dry-run.json)
has 80 pointer no-ops and validates the installed payloads. Two fresh independent
reviews cleared all 137 edits and the same streamed virtual full-image hash
before the isolated [scratch apply](evidence/unregistered-line-page-stage-apply.json).
The [proof](evidence/unregistered-line-page-stage-proof.json) independently
rehashes the full output (`895d0978…493d0`), verifies whole-image containment
to 8,687 changed bytes within 18,998 declared bytes, and confirms the pristine
and shipping images are unchanged. This partial stage now has **1,734 of 1,813**
unregistered streams. The 79 remaining **in that 1,813-entry subset** comprise
53 LINE-only, 16 LINE/PAGE,
nine LINE/PAGE/HL and one other control case. The extra 16,739-byte recipe and
16,739-byte consumed shipping selector are capability/data growth, not code
reduction. The [complete landing census](analysis/rebuild-residual-stream-landing-map.json)
shows 1,734 byte-equal intervals of all 5,262 registry landings, leaving 3,528
intervals overall. No shipping-image, gameplay or full historical-path credit follows.

The [standalone architecture diagram](ARCHITECTURE.html) shows the Go runner's
components, dry-run/apply flow and registry/report boundaries; desktop and
mobile screenshots are in [screenshots](screenshots/). A bounded
[original-image fixed-UI pilot](evidence/fixed-ui-board-original-proof.json) uses
`exact_control_stream` in the existing encoder, scanner, planner and edit
validator. Four separate JSON recipes cover two board-UI labels and their
instruction guards; the second label needed no Go code change. The frozen
[golden fixture](testdata/fixed-ui-original.json) and
[source dry run](evidence/fixed-ui-board-original-dry-run.json) agree on seven
changed glyph words, unchanged control words and offsets, and four no-op
consumer guards. The earlier [EXP-only proof](evidence/fixed-ui-original-proof.json)
and its exact fixture remain separately reproducible. This targets the untouched
original ISO only. The current modded ISO has a different full hash and
relocated consumers, so it is not a live or applied patch and adds no whole-path
coverage. Go race tests, vet, build, formatting, scoped secret scan and
desktop/mobile diagram checks pass. Native Go source/recipes/config grow from
215,288 B to 219,637 B (+4,349 B); no code reduction is claimed from this
capability pilot.

A deterministic [868-entry code-immediate scan](analysis/original-short-scan.json)
found five further original-image labels whose English fits the old byte span
and preserves every control position. Separate [short-label recipes](recipes/text/original-short)
reuse `same_length_stream`, `exact_control_stream` and `guarded_words`; no Go
handler or function was added. The [frozen fixture](testdata/original-short.json)
and [23-edit source dry run](evidence/original-short-dry-run.json) are checked in
the [bounded proof](evidence/original-short-proof.json): 22 glyph words change,
26 control words keep their positions, and 18 no-op instruction guards form
nine listed consumer pairs. One otherwise fitting entry was excluded because
its listed code pairs target an interior address. This scan verifies listed
consumers, not exhaustive reference ownership. The additional recipe data is
6,140 B; cumulative native source/recipe/config is 225,777 B (+10,489 B from
the prior native baseline), with no source reduction or whole-path credit.

A further [92-entry original-image pointer-label table](recipes/text/original-short/03-unregistered-short.json)
uses the same `same_length_stream` operation with no new Go production code. Its
[frozen fixture](testdata/unregistered-short.json), [full-source dry run](evidence/unregistered-short-dry-run.json)
and [proof](evidence/unregistered-short-proof.json) agree on 92 edits, 645 changed
glyph words, 92 END controls at unchanged offsets, and all 94 registry-listed
pointer words resolving to their IDs. A [combined dry run](evidence/original-short-combined-dry-run.json)
confirms these 92 edits and the previous 23 coexist without overlap. Listed
pointers are not an exhaustive reference search. Native source/recipe/config
now totals 40 files / 233,952 B: the new recipe adds 8,175 B, while tests,
fixtures and evidence are separate overhead. This is original-source planning
only; it adds no full-path credit, current-image apply, gameplay proof, or net
code reduction. A [current-image applicability check](analysis/unregistered-current-applicability.json)
found all 92 old inline spans still present, all 94 listed pointers redirected
to their canonical landing VMAs, and all 92 encoded English streams at those
landings. Future work on this family must reproduce stream allocation, payloads
and pointer redirects; in-place recipes alone do not reconstruct shipping.

The [bulk-stream explorer checkpoint](evidence/bulk-stream-explorer-retirement-checkpoint.json)
seals a fifth historical exploratory executor now routed through the established
reference-only refusal. Its original 21,315-byte source remains in Git, and its
644-entry ledger is hash-verified in the current workspace for later readers;
it is untracked in Git. The retained run log names a
different ledger path and has an inconsistent count, so it does not establish the
surviving ledger's provenance. The disposable ISO is absent. The original default
nonempty run overwrote those artifacts and had no reviewed Stage 2 role. This
disposition removes nine executable functions but adds no Go patch capability or
whole-path migration credit. The corrected full Python regression has all 8,732
test IDs, 8,663 passes and the exact 69 inherited failures, with 525 inputs
pinned; an earlier 50-failure fixture-path mistake is recorded separately.
Go race/vet/build/format, focused compatibility, scoped lint/compile/secrets and
independent ordinary and adversarial reviews passed. The final count-19 full
regression and independent re-review verified the corrected 410-path summary.
[Equal-70 accounting](analysis/bulk-stream-explorer-retirement-accounting.json)
records 20,134 fewer runtime/policy bytes in this batch and 1,287,807 B removed
across the equal-70 baseline; native Go remains 215,288 B.

The [loader/PINE checkpoint](evidence/loader-pine-retirement-checkpoint.json)
retires two completed loader correction executors after source-pinned current
mapped-code checks. Their exact originals remain in Git; the old `--verify`
utilities are retired with them. The existing Go loader recipe is unchanged and
is pinned to a different pristine source, so this adds historical dispositions,
not Go loader coverage. The active Python PINE helper now handles fragmented
headers and bodies and rejects truncated or wrongly sized replies, verified with
fake sockets only. The 8,732-case regression has 8,663 passes and the same 69
inherited failures, with no test-ID or 524-input drift. Go race/vet/build/format,
focused compatibility, static checks and ordinary review passed. [Equal-population
accounting](analysis/loader-pine-retirement-accounting.json) records 26,340 fewer
runtime/policy bytes in this phase and 1,175,883 B cumulative across 65 slots;
native Go remains 215,288 B. Six production functions were removed, none added.

The [exploratory-executor checkpoint](evidence/exploratory-executors-retirement-checkpoint.json)
records four more reference-only historical paths: the blocked charcreate-c pass
and three completed exploratory integrations. Their exact originals remain at
Git `7e2080e`; the three historical 624/344/933-entry ledgers and later
trampoline builder remain available. The old executors now refuse through the
established shared gate. No new Go patch capability, current-image equivalence
or gameplay result follows from this disposition. The full Python regression
keeps all 8,732 test IDs, 8,663 passes and the same 69 inherited failures;
525 inputs stayed pinned. Go race, vet, build, format and scoped static checks
passed. [Equal-population accounting](analysis/exploratory-executors-retirement-accounting.json)
records 91,790 fewer runtime/policy bytes in this increment, 27 production
functions removed and none added. Across 69 measured slots, cumulative reduction
is 1,267,673 B; native Go remains 215,288 B. The shared stream-slot planner is
the next actual Go capability candidate, subject to its control/registry duties.

The [menu2 checkpoint](evidence/menu2-retirement-checkpoint.json) retires the
completed, later-adjusted `patch_menu2.py` replay. Eight current mapped-code
sites match the reviewed menu edit or its F051 New Game spacing successor, and
the F051 scratch test confines 120 changed bytes to two certified slots. The old
script now uses the shared refusal stub; its exact original remains in Git.
The full 8,732-case Python regression has 8,663 passes and the same 69 inherited
failures, with no test-ID or 522-input drift. Go race, vet, build and format checks,
focused compatibility, scoped static checks and ordinary review passed. The
[equal-population accounting](analysis/menu2-retirement-accounting.json) records
37,190 fewer runtime/policy bytes for this increment, seven production functions
removed and none added. Across 61 measured slots, cumulative reduction is
1,149,543 B; native Go remains 215,288 B. This historical disposition does not
claim a fresh Go menu2 rebuild or native gameplay proof.

The completed Yes/No human correction has a reviewed historical disposition.
Its old routes now refuse, and dead reference data and wrapper exports are removed.
Both ordinary reviews and the terminal 9,207-case regression are sealed: 9,138
passed with the same 69 known failures. The initial 72-failure attempt is retained;
its three new failures were corrected. See the [closure](evidence/yesno-closure.json).
The existing
markup factory's flat aliases were fixed; its later full native replacement is
sealed in the [markup closure](evidence/markup-retirement-closure.json). [Equal-population accounting](evidence/yesno-accounting.json)
records 6,987 fewer active runtime/data bytes in this increment, including final
ledger growth. This is not a whole-workspace savings claim.

[Independent audit 009](evidence/independent-audit-009.md) separately found an inherited receipt
validation bug when primary role paths collide. None of the current 54 receipts
contain that condition. The [root fix](evidence/receipt-collision-checkpoint.json)
now preserves every role's hash, including repeated paths. Independent review,
targeted checks and the terminal 9,207-case regression (the same 69 known failures)
seal the fix. It adds 21 runtime bytes and no function or coverage credit. The independent reviewer
is solely an adversarial challenger and supplies no approval.

## Retired dated authoring replay

Three fixed September 9 authoring passes (`migrate_board_event_ui_labels`,
`migrate_item_village_event_messages` and `migrate_village_chief_event`) no longer
execute their old engines. All 69 candidates are already recorded as patched;
52 original wordings remain exact and 17 have later canonical revisions. Replaying
those fixed drafts would overwrite current authoring decisions. The canonical
registry remains the sole wording source.

The existing legacy launcher marks these paths reference-only. Their existing
`main` entry points also refuse unconditionally, including direct execution or a
missing launcher disposition. No alternate authoring engine or apply redirect was
added. Full original source remains in Git commit
`7e2080e95e57bfa79de8f819a4cf21b60761aa69` at the same three `tools/*.py` paths;
`git show COMMIT:PATH` retrieves it. Historical ledgers and the frozen 410-path
inventory are preserved.

This removes obsolete executors and copied wording, not unresolved Go work. Only
the trap pilot has its bounded native proof; the other 68 entries still need
consumer/domain/reference/geometry closure. Counts stay **8 full / 5 historical /
11 partial / 386 outstanding**. The [checkpoint](evidence/stale-authoring-retirement-checkpoint.json)
records caller refusals, complete regression, reviews and accounting.

`legacy describe` labels the original audit facts and verification status as
historical; it does not certify current compatibility. The frozen 410-path baseline
and earlier receipts keep their original identities. Current source facts for the
three refusal scripts are captured separately, without repinning unrelated drift.

Equal-population [accounting](analysis/stale-authoring-retirement-accounting.json)
includes all Go runtime/recipes and the same 25 bridge/source slots: **90,125 fewer
active bytes**. Removing the three engines deletes 92,629 B; policy adds 2,257 B and
the shared historical qualifier adds 247 B. Tests add 2,697 B; documentation,
evidence, private reviews and backups are additional. This is code retirement,
not moving the engines into new runtime data or a whole-workspace disk-space claim.

## Further fixed authoring executors

The board/battle-status and two no-markup September 9 executors also retain only
unconditional refusal mains. Their 252 duties include 187 authoring entries,
18 writebacks and 47 heldback notes. The source selection includes writebacks
chosen after preflight; counting `NEW_EN` alone misses them. Canonical corrections,
reference repairs, superseded notes and later holdout dispositions remain explicit.
This retires stale fixed replay, with no new Go capability or whole-path credit.
All three paths remain outstanding and aggregate coverage is unchanged.

The [checkpoint](evidence/fixed-authoring-batch-retirement-checkpoint.json) records
exact Git originals, source facts, independent review and the full regression.
The existing launcher policy and explicit refusal test are reused. One literal
six-name tuple serves both route and direct-entry checks; it does not derive its
expected coverage from the policy under test. Missing, malformed or re-enabled
policy cannot make direct stubs write. No helper or function was added; 13 removed.

[Equal-population accounting](analysis/fixed-authoring-batch-retirement-accounting.json)
records **137,548 fewer active bytes** including ledger growth, across the same
28 bridge/source slots plus unchanged Go/module/16 recipes/selector. The original
140,871 B become 1,464 B of stubs; policy grows 1,859 B. Tests add 94 B separately.
Combined reduction across both dated-authoring retirements is 227,673 B against the
same 28-slot population. Documentation, evidence, private reviews/backups, Git and
scratch images remain additional storage; this is not a whole-workspace claim.

The full Python regression retains exactly **8,722 passes and the same 69 inherited
failures, 8,791 total**, with no changed test IDs, skips or frozen-input drift.
Go race, vet/build/format and scoped Python lint/compile checks pass. Ordinary review
adds 120 fresh CLI cases and four caught mutations. The suite is not all green.
Native/window/metadata/report contracts and unknown external callers remain open.

## Further stale replays and a superseded proposal

The two battle-message passes, odd-highlight proposal, regions/cities pass and
flagged-prologue pass now retain only their existing unconditional refusal mains.
The [checkpoint](evidence/fixed-replay-retirement-checkpoint.json) accounts for
64 duty memberships across **61 unique IDs**; the three odd-highlight IDs overlap.
All five paths remain outstanding. No Go capability or whole-path credit was added.

The odd-highlight ledger explicitly records a **dry run**. Later no-markup batch2
decisions supersede that proposal; it receives no historical application credit.
Regions/cities contains three plain migrations and eight writebacks, with a dynamic
candidate predicate that now matches zero rather than the historical eleven.
Flagged-prologue includes fourteen authors and a separate conditional exclusion
note on0x4595f0. Its correction note identifies0x459800's0x8800 argument as a
curse-target player name. It must not become a numeric debt contract.

The pen0 pass also reverifies seven earlier holdouts and checks shared LUI sites
across the registry. Those checks, control domains, native/window geometry,
metadata/report duties and unknown computed callers remain explicitly unresolved.
Original sources remain byte-exact at Git 7e2080e9, at their original paths;
canonical revisions and reference corrections remain authoritative.

[Equal-population accounting](analysis/fixed-replay-retirement-accounting.json)
records **159,579 fewer active source/data bytes**, including3,074B of policy
additions:165,093B of old executors become2,440B of stubs.19functions removed,
zero added; the existing explicit refusal tuple grows by five names, with272B of
test growth separately. Same33slots plus allnative runtime/recipes total
3,223,461→3,063,882B. Across all three dated-authoring retirement batches, the
same-population reduction is387,252B. Tests, docs, evidence, private copies/backups,
Git and scratch images remain additional storage; no whole-workspace claim.

Full Python regression retains8,722passes and the same69inherited failures,
8,791total, with no changed test IDs, skips or507-input drift. Root focused checks,
Go race/vet/build/format and scoped Python lint/compile checks pass. Ordinary review
adds200freshCLI checks and six caught mutations. The suite is not all green;
retirement does not establish native or gameplay equivalence.

## Seven further historical executors

Seven more fixed executors retain their existing unconditional refusal mains. The
[checkpoint](evidence/seven-replay-retirement-checkpoint.json) distinguishes
168 duty memberships from 166 unique IDs, including the two overlapping charcreate
targets. Existing launcher policy and the explicit 18-name refusal tuple are reused.
No helper, engine, function or Go capability was added;36 functions were removed.
All seven paths remain outstanding, with aggregate coverage unchanged.

Historical facts remain qualified. Charcreate 07d/07f read inputs before their
historical guards; patched metadata does not establish safe refusal. Static ledger
reconstruction shows a collision despite equal sector counts: Weak reused the old
intro slot and the old gender slot was cleared. 07f restored 180 payload bytes at fresh
slots. That is historical evidence, with no fresh current-image claim. The later
JP fix and current canonical wording remain authoritative.

The four other passes cover 21 prologue/shifted, 30 singleton, 30 status/memory and
74 weekly/event duties. Independent readiness checked 143 full source-formatted
notes and targets. The twelve shifted rows do not rewrite English or JP, and their
ledger omits those fields. Later reference restoration at 0x47e770 and correction
from 0x2c0a54 to 0x2c0a50 supersede older diagnoses; no current native connection is
inferred. Weekly's 40 held notes include four proposals this pass did not apply.
Control, pixel, global alias, metadata/report and unknown-caller work remains open.

[Equal-population accounting](analysis/seven-replay-retirement-accounting.json)
records 310,301 fewer active bytes after 4,712 B of policy growth. 318,429 B of old
executors become 3,416 B of stubs; tests add 410 B separately. Same 40 bridge/source
slots plus all native Go/module/16 recipes/selector total 3,382,311→3,072,010 B.
Across the four dated-executor batches, active source/data is down 697,553 B and
80 functions. The original 18 executors had 13,120 physical lines; refusal stubs total 270,
excluding policy, tests, data and documentation. Physical lines are not model-token
estimates. Evidence, private copies/backups, Git and scratch images add storage;
this is not a whole-workspace savings claim.

Full Python regression retains 8,722 passes and the same 69 inherited failures,
8,791 total, with no test-ID, skip or 507-input drift. Focused refusal tests, Go
race/vet/build/format, scoped Python lint/compile and ordinary independent review
pass. The suite is not all green; executor retirement does not certify native or
gameplay equivalence.

## Eight further fixed executors and unresolved duties

Eight more dated executors now refuse historical replay before imports or I/O.
The [checkpoint](evidence/fixed-history-retirement-checkpoint.json) accounts for
275 unique duties. Two historical IDs have documented successors:
`0x47e262` → `0x47e2c0` and `0x534c76` → `0x534c80`. The anomaly at `0x534cba`
and the entry with unknown references at `0x535938` remain drafted and unresolved.
All eight paths remain outstanding; retirement adds no Go or whole-path coverage.

The markup pass selected 138 entries and wrote only machine fields. The midcontent
pass selected 30, migrated 26 and held four for later authoring. Current wording,
reference corrections, Magic Ward relocation and suffix-table repairs remain
authoritative. Charcreate's name echo and two collision warnings retain their
historical qualifications; that pass wrote no landing metadata. The two Settings
streams have different absolute positions despite identical Japanese text, while
the nine Help rewordings use a separate contract. Controls, geometry, consumers,
global references, metadata and reports remain independent obligations.

The existing launcher gate and one explicit 26-name refusal tuple are reused.
No helper, engine, function, dependency or Go capability was added; 40 functions
were removed. Two active documentation references now cite frozen Git or explain
their invariants locally, with executable syntax unchanged. Originals remain
byte-exact in Git; the frozen 410-path audit keeps its historical identity.

[Accounting](analysis/fixed-history-retirement-accounting.json) records **299,440
fewer active bytes**: 308,603 original source bytes become 3,760 stub bytes, policy
adds 5,667 B, and source documentation removes 264 B. Tests add 443 B separately.
The same 49 source/data slots plus all native runtime and recipes total
3,406,834 → 3,107,394 B. Across five batches, the reduction is **996,993 B and 120
functions**. Charge the separate 1,894 B composition cost when comparing against
a baseline before that capability. Tests, docs, evidence, private copies, backups,
Git and images remain additional storage; this is not a whole-workspace claim.

The full regression retained 8,722 passes and exactly 69 inherited failures across
8,791 cases, with no input drift. Afterward, one EOF blank byte was removed from
each stub. All eight parsed trees are identical and the other 499 inputs unchanged.
Final focused refusal, lint/compile, Git whitespace and fresh ordinary CLI checks
verify that final delta. Both phases are preserved; no duplicate full run on the
final bytes is claimed. The suite is not all green. No image or emulator work was
performed for these retirements.

## Formatted-event pilot

Shared source-context encoding now supports the original wrapping/page-cut policy.
Numeric measurement enhances the existing validator for explicitly bounded `0x7000`
arguments; recipes retain final-byte pins, source-native metrics and reviewed geometry.
The [one-entry recipe](recipes/initialized/native14/formatted-events.json) has a verified
[isolated-copy application](evidence/formatted-events-checkpoint.json): three effects,
39 changed bytes within 74 guarded bytes, and full-image comparison. Source, registry
and glyph map are preserved. That original single-entry application remains a
separate source14 branch with its own immutable identity. The current composition
proof below combines it with the 172-event table from their common source; it does
not patch the staged Menu output. Normal-entry count 1..10 and ordinary valid
allocator/scheduler behavior remain explicit assumptions; gameplay is unverified.

The curated original-reference fixture retains all 69 canonical formatted outputs,
12 semantic edges and resource refusals. Independent mutation challenges caught
three losses that equal statement coverage missed; two original cases restore them.
Full 1,670-case and independent 1,000-case comparisons remain separately pinned proof.
[Accounting](analysis/formatted-events-accounting.json) includes all16 recipes and
records 13,003 added native runtime/recipe bytes plus the ledger delta. This is capability growth: no historical
file deletion, whole-path coverage credit or net-reduction claim.

## Same-source append composition

The existing `plan` now shares allocation and raw-reference discovery across
compatible `stream_append` tables, reserving every old read span first. Each table
keeps its own reference/landing scopes, source-context policy, byte pin, numeric
bounds and geometry checks. Exact source, mapping and native profiles must match;
mixed growth/word operations remain outside this transaction. No new function,
type, schema, dependency or per-patch handler was added.

Two unchanged tables now live in `recipes/initialized/native14`. Selecting that
directory combines 172 literal events and the one formatted trap event. Existing
lexical filename order and numeric registry-ID order determine allocation. The
single event-streams file still reproduces the earlier 172-entry branch; Menu and
Boy keep their different staged source pins and remain separate.

Two fresh ordinary reviews, full race/vet/build checks and a new exclusive scratch
copy are recorded in the [checkpoint](evidence/append-composition-checkpoint.json).
All 375 historical effects remain byte-identical; three trap effects follow the
shared allocation cursor. Full-image comparison, old-byte guards and readback
preserve the source, registry and glyph map. This is capability growth, not path
retirement: coverage remains 8 full / 5 historical / 11 partial / 386 outstanding.

[Accounting](analysis/append-composition-accounting.json) records 1,612 added native
runtime bytes and 282 ledger bytes: combined runtime/data is 3,051,077 B, up 1,894 B.
Tests add 13,156 B and the path manifest 18 B; documentation, evidence, reviews,
binaries and scratch images are additional. The two table moves are organization
only. Static caller/geometry assumptions remain and gameplay is unverified.

## Current source and text transition

The initialized core `329f93e9…a90adaa2` actually uses SPACE24 at eight native
measurement, substitution, centering and drawing sites. Earlier reviews assumed
shipping F003's SPACE14. [Fresh counterevidence](evidence/native-space-correction.json)
changed the former 172 relative passes to 95 passes and 77 width refusals; the full
1,813-entry family changed from 509 to 371 relative passes. Greater width than JP
does not establish clipping. Those refusals remain valid on core24; the separately reviewed actual14 transition below is distinct.

The corrected [95-entry proof](evidence/native-space-checkpoint.json) on core24 is
complete: two fresh ordinary reviews, a new exclusive copy, all 4,243,259,392 bytes
compared against the independent oracle, completed-state no-allocation recheck,
private RAM and post-probe hash. Its 204 effects change 10,265 bytes within 22,282
declared bytes; 95 EN payloads, six JP seeds, padding and 283 words match RAM twice.
Its source, table and binary identities remain frozen separately.

The historical [default F003 transition](evidence/space-width-checkpoint.json) is
also verified separately. Existing `guarded_words`, two shared blocks and one named
value change the eight native SPACE instructions from 24 to 14. Two fresh ordinary
reviews and a whole-image oracle establish exactly 8 changed bytes / 32 declared;
all other image bytes and source input are preserved. Completed-state inspection
observes eight New spans while retaining the original eight Old/New intent rows.
Two private samples match 176 installed words and six JP seeds; owned processes
exit cleanly and the post-probe full hash matches. Custom-value float policy,
Japanese keyboard/label appearance and caller closure remain open: partial only.

The [explicit word-only reverse proof](evidence/reverse-word-proof.json) now
restores `fd446934…d5f672c` to its complete known `329f93e9…a90adaa2`
predecessor. The same `guarded_words` planner accepts an optional whole-output
pin for one table; the existing copy writer enforces it. Both fresh ordinary
reviews, race/vet/build/format checks, 75 independent synthetic CLI cases and
full-image readback/containment passed. Exactly eight bytes change inside eight
four-byte spans; all other bytes and both input images remain intact. There is
no new function, operation, flag or writer: production grows 344 B and the
separate recipe 1,822 B, with tests/fixtures charged separately. This is explicit
source-bound restoration, not automatic mixed code/text or registry rollback.

That actual spacing-corrected source is `fd446934…d5f672c`. The active event recipe
selects the original **172 entries** (171 opcode40 texts plus Bigfoot) against
it, with explicit native14 preimages. [Fresh reviews and the new proof](evidence/native14-events-checkpoint.json)
are complete: all 375 edits match across the full image, with 40,312 payload bytes,
41,136 declared bytes and 18,864 changed bytes. Completed state has 202 no-op
pointers and one no-op reservation, with no allocation. Two private samples match
172 EN payloads, six JP seeds, padding and 377 code/reference/native words; owned
processes exit cleanly and the post-probe full hash matches. This completes those
77 entries only for the reviewed actual14 transition; their native24 refusals
remain valid. Physical fit and gameplay remain unverified.

Earlier [172-entry byte/RAM evidence](evidence/full-scene-checkpoint.json) on the
SPACE24 source retains its exact old code/table/image identity. Its relative-width
endorsement is withdrawn; its byte containment and RAM facts remain valid. Neither
old evidence nor current relative compatibility establishes physical fit or gameplay.

The [Name/Girl proof](evidence/menu-labels-checkpoint.json) is complete on that
172-entry output. The shared append planner gained source-bound, encoding-pinned
layout limits; a [separate recipe](recipes/initialized/menu-labels.json) supplies
the two IDs. Two fresh ordinary reviews, full Go checks and an independent
whole-image oracle establish seven effects: 22 changed / 40 declared bytes.
Completed state returns five no-op references with no allocation. Two private
samples match all 174 EN payloads, six JP seeds, padding and 382 words; owned
processes exit cleanly and the post-probe hash matches. Main processes/settings/
socket are preserved; its log size did not advance during this short check.
No new function or dependency was added. This is the first actual reviewed
code-immediate application, limited to Name's two pairs.

The separate [Boy stage](evidence/menu-boy-checkpoint.json) now completes the three
labels in this rebuilt branch. It reuses the unchanged same-length operation:
one eight-byte effect, five changed bytes and full-image containment/source
preservation. Completed inspection retains its original Old/New intent row and
independently observes New; it is not an Old==New no-op row or another apply. Two
private samples match the inline Boy words plus all prior payloads/references, and
the post-probe hash matches. No Go code, test source, schema, function or dependency
was added for Boy. [Full Menu closure](evidence/menu-closure.json) now covers all
eight effects, meaningful guards and known callers, with two independent ordinary
reviews. The existing generic launcher policy makes Menu reference-only; canonical,
flat and dispatcher routes refuse before execution while preserving describe.
This replaces Menu under the explicit six-stage rebuild above; it does not provide
standalone Menu application. Physical fit/gameplay remain open.

## Coverage and shared behavior

| Capability | Verified scope | Remaining responsibility |
| --- | --- | --- |
| Same-length streams | Four goldens; 164-row original-image composition and current exact replay | Menu closed with append and caller policy; metadata/ledger work remains separate |
| Fixed fields | 100 rename and 60 nickname fields | Registry writes/recovery; two dated repairs have reviewed historical dispositions |
| Codec and pointer checks | All 1,813 historical encodings; read-only 1,813-ID / 2,112-site family | Each consumer, reference completeness and layout |
| Initialized append | Shared guarded writer, corrected 95-copy proof; actual14/172 copy proof | Five other seed owners and actual physical geometry |
| Allocation/growth/bootstrap | Isolated whole-image proofs and bounded RAM checks | Restore/shrink, all variants and consumers, gameplay |
| Native spacing | Default eight-site transition using existing word operation | Custom values, JP UI and caller closure |

Yes/No and Eek's internal Python launcher is explicitly [reference-only](evidence/legacy-bridge-closure.json).
Existing `legacy.main` reads the disposition before `execv`; describe and unconverted
paths retain their behavior. Independent dispatcher/flat/canonical routes prove six
refusals and zero executions. No script-specific wrapper or automatic adaptation of
old in-place argv was added. Manual research execution is outside this bridge policy.

Existing append supports canonical code-immediate LUI/ADDIU pairs, signed-low carry,
opcode/register/state guards and a ScopeSHA projection of declared IDs/pairs/registers.
It emits existing word edits and shares encoding, allocation, verification and copying.
Synthetic tests and the actual two-pair Name proof pass. Scope binding does not
discover missing references or prove CFG/liveness; the Name consumer has separate
fresh source/CFG reviews, and every broader family still needs its own review.

Menu's historical `0x514038` / `0x514050` destinations corrupt live leading-one-count
table cells and are rejected. Current canonical Name/Girl have source-bound static
geometry and buffer proofs, literal encoding/byte/width guards and fresh
implementation/data reviews bound to the new isolated proof. Boy now has its
separate same-length proof and completed generic legacy caller policy. The registry's
868 code-immediate rows are candidates.
Three other seeded events retain PAGE/width obligations; HellShaman/ChiefEagle retain
18-byte complete-copy and F104 record-ABI obligations. Trace all six wrapper callers
before changing their pointer/copy policy.

## Verified registry policy replacements

The [controller](recipes/registry/controller.json) and [GP-reference](recipes/registry/gp.json)
policies now use the unchanged registry-merge runtime. Two separate tables contain
all four controller status/provenance updates and all nine GP reference updates.
Current canonical metadata is already in those intended states. Synthetic Go
oracles exercise real changes using the pinned original scripts and original merge
semantics; the current snapshot proof must additionally preserve every other value.

Old Python mutation bodies are replaced with reference-only checks and fail-closed
fallbacks. The existing execution-disposition check moved into `legacy.lookup`;
generic legacy and metadata context routes share it. Direct helpers, dated wrappers,
canonical/flat/rework package aliases and the top dispatcher refuse old execution.
At that checkpoint describe and four unconverted metadata policies retained their
behavior; the later report-retirement candidate below leaves markup/YesNo active. The
explicit native Go workflow replaces the old implicit canonical overwrite/local-date
interface; old argv is not silently redirected.

[305 focused tests](evidence/registry-policy-focused.json) pass. Native Go tests
compare both complete synthetic outputs against frozen-original oracles, including
human/unknown values and numeric precision. [Current Go checks](evidence/registry-policy-go-checks.json)
pass race, vet, build and gofmt with the unchanged runtime binary. The
[full Python regression](evidence/registry-policy-full-python.json) ran 9,507 cases:
9,388 passed and 119 failed. Fifty failures were a scratch-location configuration
error; all fifty passed with corrected TMPDIR on unchanged code. The consolidated
result is 9,438 passes and the same 69 known failures. This was not an all-green
suite or a single full run with only 69 failures. Initial results remain retained.

[Closure evidence](evidence/registry-policy-closure.json) binds two independent
ordinary reviews and two exclusive new JSON outputs. Both exactly match an
independently derived byte oracle; the canonical source is unchanged. Since these
entries were already done, current-copy semantic changes are date-only; synthetic
non-noop oracles prove the policies' actual effects. Both paths now have full credit.
Their explicit
[test retirement inventory](analysis/registry-policy-test-retirement.json) replaces
obsolete Python mutation parity checks with Go effects and Python refusal checks.
No skip markers or whole `registry_io` caller-retirement claim is used.

## Verified registry-core checkpoint accounting

[Current Go checks](evidence/registry-core-checks.json) pass 9 top-level tests and
310 named subtests, race detection, vet, build and formatting. Existing CLI tests
also exercise the registry status matrix, opaque machine values, data preservation,
source limits, exclusive outputs and malformed inputs. The new generic
`registry_merge` branch reuses `run`, the hexadecimal ID parser and strict recipe
decoder, with no new function. JSON uses separate whole-document handling so the
image writer's fixed-size guards remain intact; image profiles refuse registry fields.
An [independent review and Python differential](analysis/registry-core-contracts.json)
found no blocking defect. The documented 64 MiB limit remains.

The [full Python regression](evidence/menu-bridge-full-python.json) has 9,531 passes
and exactly the same 69 known failures, with no new or resolved failure IDs. It is
not all-green. [25 focused legacy tests](evidence/menu-bridge-focused.json), Ruff and
compilation pass. Only the existing Python route test loop changed; runtime Python
code is unchanged. Menu's status promotion preserves the tested execution policy
projection. No Python code changed during the later registry-core increment.

[Current accounting](evidence/registry-core-accounting.json) includes all Go source,
module configuration, **11 recursive recipe tables** and the selector:
**134,105 bytes / 3,372 lines**. Tests are 128,599 bytes; fixtures 315,071 bytes.
Registry core adds 5,791 runtime source bytes and 10,627 test bytes, no runtime
tables, functions or external dependencies. It adds zero historical-path credits:
85 Python registry import callers and their evidence policies remain unconverted.
This is capability growth, not code reduction. The larger CLI and existing large
planner/inspector remain maintenance costs.

Menu's completed byte/RAM proofs remain bound to their original binary `160e97a0…`
and source pins. The new registry-capable binary is separately checked; the old
whole-image or emulator proofs are not reattributed to it.

The frozen [Name/Girl checkpoint accounting](evidence/menu-labels-accounting.json)
is 127,338 runtime bytes including ten recursive tables: +1,056 shared source
bytes plus recipe data. Tests are 117,972 bytes. This is coverage growth, not code
reduction; no retirement or net-savings credit is added.

The frozen [Boy checkpoint accounting](evidence/menu-boy-accounting.json) retains
its pre-closure identity and partial-status claims. Menu caller closure added no
Go runtime/test source, recipe, function or dependency. It changes the existing
bridge disposition and extends the existing route test loop; historical sources
remain behavioral references.

The retained Python launcher imports its package, dispatcher, legacy and parity
sources and reads the full 2.48 MB matrix plus coverage ledger. That complete chain
is **2,539,524 bytes**; combined Go plus bridge is
**2,673,629 bytes** with the registry increment, before any invoked unconverted
original/dependencies. Analysis, evidence, forensic logs, documentation, external
harnesses and scratch images remain additional costs. No deletion or net codebase
savings is claimed.

The writer requires an explicit source pin and an exclusive new output, complete
Old/New guards, source verification, readback and containment. Completed-state
inspection uses a reviewed output pin. Original/shipping/custom-art images, canonical
registry and the story probe remain protected. [Independent audit every two hours](.goal/independent-audits.json)
is strictly adversarial/read-only with no implementation or approval role; root owns
fixes. Registry, caller, restoration, font and all remaining 410-path work stay active.

Current [policy accounting](evidence/registry-policy-accounting.json):
137,059 Go runtime/source/module/table/selector bytes, including all
13 recursive recipe tables; 2,656,180 bridge bytes;
2,793,239 combined. The expanded bridge scope counts
existing metadata dependencies, so its increase cannot be called newly added code.
Go runtime source is unchanged from the registry-core checkpoint; the two new
recipe tables, tests and fixtures remain maintenance costs. No net savings claim.

## Registry key-preservation correction

[Independent audit 008](evidence/independent-audit-008.md) reproduced silent loss when distinct escaped
lone-surrogate keys decode to the same Go map key. The shared CLI now refuses
these keys at the root/entry levels it rewrites. Nested RawMessage keys/values
remain opaque; ordinary Unicode, valid surrogate pairs, U+FFFD and literal escape
text are preserved. No function, schema, table or dependency was added.

[Current full Go checks](evidence/surrogate-key-go-checks.json) and the
[exact original three-case reproduction](evidence/surrogate-key-repro.json) pass.
Canonical Controller/GP previews retain the prior output hash and preserve source
bytes/stats. These are previews, not new actual-copy/image/RAM proofs. Ordinary
independent review remains tracked separately from the independent reviewer's challenge.

[Current accounting](evidence/surrogate-key-accounting.json): 138,696 Go bytes,
2,656,180 bridge bytes, 2,794,876 combined; Go tests 134,256 bytes. The 1,637-byte
source increase fixes a demonstrated defect; it is not a reduction or path credit.
The report-retirement closure below is final for those two dated responsibilities.

## Verified dated-report historical retirement

Both one-time report importers now refuse through every supported mutation route,
including the arbitrary-report interfaces added by the Python migration. The
existing metadata factory owns the common lookup and unconditional retired fallback;
four retired helper stubs reuse it. The factory constructs only active markup and
Yes/No helpers. Two obsolete imperative bodies and unused Pool-B runtime policy
facts are removed; original sources and reports were already archived as evidence.
No Go handler, runtime recipe, function, dependency or copied reference map is added.

Misc's 180 resolved updates match the pinned registry. Pool B's 1,238 intentions
are present or superseded: 1,227 exact, nine later twin-LUI corrections, one site
order change, one corrected ID/reference. The [provenance](analysis/report-registry-provenance.json)
records the last category's pen-table error and the later Git checkpoint. These
paths now have two reviewed historical dispositions, not full Go credits.
Current counts are 5 full Go /4 historical /10 partial /391 outstanding.

[13 focused checks](evidence/report-policy-focused.xml) and
[offline Ruff/compilation](evidence/report-policy-python-static.json) pass.
The [full Python regression](evidence/report-policy-full-python.json) finished:
9,264 cases, 9,195 passed, exactly the same 69 known failures, no new or resolved
failure IDs. Pytest returned 1; this is not an all-green suite. The 247 removed
and four added testcase IDs exactly match the reviewed inventory, with no
unplanned changes. Both fresh ordinary code/data/caller reviews are sealed in
[the closure](evidence/report-policy-closure.json): independent 182-case and
210-case route matrices plus original-data/provenance checks. No independent audit approval.

[Final same-population accounting](evidence/report-policy-accounting.json) removes
7,346 bytes from the active bridge, including the complete promoted ledger.
Go stays 138,696 bytes with all 13 recursive tables and selector. The bridge is
2,650,839 bytes; combined 2,789,535. The scope includes two previously
existing report wrappers (2,005 bytes), so the comparable bridge baseline is
2,658,185 bytes. This is a bounded active-runtime deletion, not a whole-workspace
savings claim. Tests shrink separately; archives, evidence and docs remain costs.
Final promotion changes statuses/counts only; all seven execution dispositions
are identical to those tested and independently reviewed.

An [inherited flat-markup alias import error](analysis/markup-flat-alias-open.json)
remains open in the unconverted Python service. The same relative import exists
before and after this candidate; the canonical module resolves it correctly.
Retirement coverage does not imply all remaining Python aliases work.


The [shared source scanner](evidence/markup-scanner-checkpoint.json) and
[native metadata consumer](evidence/markup-consumer-checkpoint.json) enhanced
existing `controls` and `run`, retaining strict patch validation. The later
[full markup closure](evidence/markup-retirement-closure.json) retires Python
mutation callers after two independent caller reviews, a fresh exclusive registry
copy, complete Go checks and 9,076 Python cases: 9,007 passed, the same 69 failures.
Independent audit 010's positive-offset defect was [fixed by root](evidence/independent-audit-010-disposition.json)
in the shared guard; the independent reviewer remains an adversarial challenger with no approval role.
Older scanner/consumer checkpoints retain their original source and proof scopes.

The [combined text-shape consumer](evidence/text-shape-consumer-checkpoint.json)
now reuses that source pipeline for both shape and cluster reports. One read-only
operation preserves ordered examples and detailed rows, exclusions, decode-failure
IDs, highlight pairs, pen families and payload counts. Actual Go checks, four full
Python report fixtures and an independent 1,400-stream comparison pass. The
[actual read-only report](evidence/text-shape-actual-report.json) matches its
independent oracle and preserves all three input hashes/stat identities; its zero
decoded rows do not replace synthetic coverage. The [two-report closure](evidence/text-shape-retirement-closure.json)
now seals Python helper removal and caller withdrawal after two ordinary reviews.
The terminal 8,791-case regression has 8,722 passes and exactly the same 69 known
failures; all 45 source/data pins stayed unchanged. Eleven post-promotion checks
pass, with the same 11 reference-only legacy execution policies.
[Final equal-population accounting](analysis/text-shape-retirement-final-accounting.json)
records Python source −21,239 bytes, Go runtime/data +8,320 bytes and ledger +1,113
bytes: a net reduction of **11,806 bytes** in the selected runtime dependency
population. All 15 recursive recipes and the selector are included. Tests and
fixtures are 155,985 and 576,992 bytes respectively; docs/evidence/archives/external
harnesses are additional costs. No whole-workspace reduction is claimed. The
[actual independent audit 010 snapshot comparison](analysis/text-shape-audit010-comparison.json)
is separately **−11,280 bytes**; that earlier baseline predates the 5-byte address
fix and 521-byte final markup ledger growth.


## Shared icon grammar and the next 69-entry family

The [grammar checkpoint](evidence/icon-grammar-checkpoint.json) consolidates source
classification inside existing `controls`; `encode` now asks that same parser to
validate PARAM/ICON aliases. No new function, schema, flag, dependency or recipe
was added. All 65,536 word classifications were independently compared to the
original Python classifier. The existing golden test checks both marker spellings
for every word, including refusal of opaque payloads and measured variable layout.
Production race/vet/build/gofmt and the independent ordinary review pass.

The [69-entry responsibility inventory](evidence/clone-responsibility-review.json)
contains 30 code pairs and 39 pointer sites from three nearly identical migration
mains. Current registry wording supersedes 17 old authored texts. The read-only
native census now encodes all 69 literal texts, preserving the prior 61 encodings;
all 69 still refuse layout. This adds no migrated path or application credit.
Four width-only symbolic candidates fail the existing control-context checks.
The [layout review](evidence/variable-layout-review.json) also shows that 35 entries
cannot fit a universal unchanged source-page envelope even at zero argument width.
Type-20 string rendering can dispatch nested controls, so unknown substitutions
cannot automatically become scalar widths.

The [next contracts](analysis/variable-substitution-contracts.json) require source
prologue/trailing-pause preservation, actual argument domains, consumer geometry
and reflow before the three scripts can retire. Keep source control order and
boundary checks. The [current accounting](analysis/icon-grammar-accounting.json)
records **+216 runtime bytes** for this increment: Go source/module/all 15 recursive
recipes/selector total 158,973 bytes, with the unchanged declared Python bridge
bringing the selected population to 3,029,988 bytes. Tests are 156,953 bytes;
fixtures remain 576,992 bytes. This increment is groundwork, not a code reduction.
Earlier copy/report/RAM proofs retain their own source and binary identities.


## Source context checkpoint (2026-10-18)

The existing encoder/planner now support explicit `source_context` on append
profiles with measured layout. No function, dependency or recipe was added. Source
speakers and pauses are retained through the shared grammar; independent prefixes,
unsafe control changes and unresolved variable widths refuse. All15existing profiles
remain unchanged and leave this mode disabled. No additional historical path is
credited. [Checkpoint](evidence/source-context-checkpoint.json),
[ordinary review](evidence/source-context-review.md), [checks](evidence/source-context-checks.json).

The frozen original Python fixture covers248cases:167native byte matches including
69capturedcanonical texts,17original refusals and64explicit stricter native refusals.
Independent review adds348Python cases,19planner refusals and exact full ordered-edit
comparisons across17legacy fixture variants. Fresh production race5.919s/vet/build/
gofmt pass. No game-image application or gameplay check was performed.

[Equal-population accounting](analysis/source-context-accounting.json) includes all
15recursive recipes, module, source and selector:164036native bytes (+3492 this
increment), unchanged22bridge slots2871015bytes, combined3035051bytes. Tests163005B
(+6052), fixtures754447B (+177455) and docs/evidence/archives/externalharnesses are
additional. This increment adds shared capability; it is not a code-reduction claim.

The [original formatter census](analysis/source-context-reference-wrapping.json)
changes51of69encodings from context-only output and inserts19automatic pages across
18entries. Full migration needs shared wrapping/page contracts, proven substituted
value domains and actual consumer geometry, reference origins and caller/metadata
closure. Literal/context equivalence alone does not establish physical fit. The independent reviewer
continues as a strictly adversarial reviewer every two hours; the user quota stop
policy is recorded in [.goal/work-limit.json](.goal/work-limit.json).


## Positional Settings/Controls labels (2026-10-18)

[Verified checkpoint](evidence/positional-labels-checkpoint.json) adds one shared
source-template path for three registry entries: two distinct Settings scaffolds
and one Controls stream with three code pairs. Recipes hold run counts23/23/4,
complete source guards and output pins; canonical English remains the only wording
input. Existing encode reuses fixed-field encoding per label; controls selects the
bounded native word grammar; plan/writer retain common reference/allocation/replan
and exclusive-copy checks. No function, per-ID handler or dependency was added.

The [independent native trace](evidence/positional-labels-native-cursor-review.md)
separates the source cursor from external varargs: B000/D800 do not consume inline
source payloads in these five callers. Default narrative decoding remains unchanged.
[Ordinary review](evidence/positional-labels-review.md) reconstructed all131complete
byte cases (3real/128synthetic), including370/370/126-byte outputs. Root full Go
race6.013s, vet/build/format/whitespace/credential checks and51inputpins passed;
reviewer full race6.161s also passed. A fresh read-only source14 plan produced13edits;
full source identity/hash and canonical hash were preserved. No real image applied.

[Accounting](evidence/positional-labels-accounting.json):178586→188524native bytes,
**9938B shared-capability cost**,11named functions unchanged. Prior16recipes plus
selector pins unchanged;17recipes now. Tests+9936B, fixture83627B and testmanifest
+125B are separate. Against the same49bridge population and five-retirement baseline,
net reduction is987055B after charging this growth. No Python deletion or historical
path closure is credited here; coverage remains8/5/11/386. Widget/ink fit, dynamic
argument values and gameplay remain unverified; output pins establish byte contracts.


## Python positional-authoring cleanup (2026-10-18)

[Checkpoint](evidence/ui-template-retirement-checkpoint.json) retires the Controls
executor and the old positional encoder body after the shared Go byte contract was
verified. The existing Python helper keeps its signature and gives a clear
reference-only error; the legacy command refuses before I/O. Four live verification
scripts still need the decoder/run finder, whose executable behavior is unchanged.
Original authoring sources remain in Git 7e2080e9. Historical orchestration, registry
writeback and report duties remain outstanding; no full-path credit was added.

Full Python: 8,722 passed and the identical 69 baseline failures across 8,791 tests,
with no skipped/changed test IDs or drift in 509 inputs. After that run, the review's
one comment correction changed only a docstring (+11B); 508 other inputs and all
51 Go pins stayed unchanged. Final focused test passed in8.31s; compile, scoped Ruff,
whitespace and credential checks passed. Broad legacy Ruff still has290 inherited
findings (302 before; no new normalized findings). The full suite is not all green.
[Final review](evidence/ui-template-retirement-review.md) closes the comment finding;
full-phase receipts remain immutable and are not represented as a final-byte rerun.

[Accounting](analysis/ui-template-retirement-accounting.json):32,255 source bytes
removed minus911 policy bytes =31,344 net runtime bytes removed;736 test bytes are
separate. Cumulative27executor retirements remove124functions/0new. Charging the
9,938B Go positional capability cost gives1,018,399B net removal in the same49-slot
comparison (4,104,387→3,085,988B), including188,524 native source/module/all17recipes/
selector bytes. Tests, docs, evidence and private copies are additional. Coverage
remains8full/5reviewedhistorical/11partial/386outstanding. No image apply or gameplay
verification occurred. Next work moves to the discovery/reconciliation family.


## Shared reference discovery (2026-10-18)

[Checkpoint](evidence/reference-discovery-checkpoint.json) adds a read-only report
for four purpose-specific [query tables](recipes/reports/references). One shared
`references` function owns scanning, padding-aware resolution and advisory content
checks. Serena/caller analysis and [independent review](evidence/reference-discovery-review.md)
justify its boundary: existing `inspect` verifies stream readiness/edit states,
`plan` emits guarded edits, and `controls` owns text grammar. Adding discovery to
those functions would mix responsibilities and trust levels. `run`, shared site
types, the register-name list and existing tests are reused. No per-script handler
or test function was added.

The report keeps the historical 64-instruction high-half heuristic explicitly
separate from patch authorization. ADDIU sign-extends its immediate; ORI zero-extends
and combines bits ([MIPS Technologies quick reference, p1](https://www.cs.csub.edu/~eddie/cmps2240/doc/mips32-instruc-set.pdf)).
All four old local scanners got ORI wrong; correcting it changes none of the
selected rows on this captured pristine ELF. The heuristic still does not prove
register liveness, control flow or the absence of other references. Apply/output
is refused. Collision reporting uses exact pointer/struct-field addresses and
complete LUI/lower pairs; it does not establish arbitrary write-overlap safety.

A fresh final binary matches1,728 actual selected rows and44 private projected
prologue rows against immutable original-function outputs. The current prologue
selection has0 rows; only the private fixture sets53 landings to null and retains
the9 historical omissions. This is not a change to canonical status. Independent
review decoded1,512 raw pointer/code sites and160 declared struct rows, then
confirmed the field-offset collision correction and its regression probes. Full Go
race6.076s, vet/build/format/whitespace/credential checks passed. Previous Python
checks retain their69 inherited failures; no Python code changed in this increment.

[Accounting](analysis/reference-discovery-accounting.json):188,524→214,227 native
bytes, a25,703B capability cost including all21 recipes and the selector;12 named
non-test functions now (one new). Test source+8,976B and test pins+486B are separate;
no new fixture file. The same49-slot net reduction is992,696B after charging this
growth. All18 older table/selector pins remain unchanged. The four Python scripts
remain active pending closure of old report/one-off evidence/writeback/caller
responsibilities. No retirement, full-path credit or image application is claimed.

## Four reference executors retired (2026-10-18)

The [retirement checkpoint](evidence/reference-retirement-checkpoint.json) closes
execution of the four dated discovery producers through the existing no-I/O stub
and shared launcher gate. The original sources remain exact in Git; their four
fixed report artifacts and known readers are unchanged. The Go report adds query
summaries inside its existing final row loop. No function was added in this batch;
40 historical functions were removed. Discovery still supplies advisory evidence,
not permission to patch an image or update the canonical registry.

The fresh five-report comparison covers 1,772 rows. Every previous JSON value is
unchanged after removing only the new summary member, and summaries are independently
recomputed. Separately, the existing registry writer matches 1,334 historical
machine-field updates on private JSON copies. That probe uses its earlier sealed
binary; the writer source is unchanged. It does not approve those updates for the
current registry. Purpose-specific old console prose and full old report bytes
remain historical artifacts rather than claimed Go equivalents.

[Accounting](analysis/reference-retirement-accounting.json) charges all production
source and recipe growth: 91,913 source bytes removed, 5,689 policy bytes added and
1,061 Go summary bytes added gives **85,163 bytes saved in this batch**. Charging the
previous 25,703-byte discovery capability leaves **59,460 bytes saved for this
family**. Tests add 1,159 bytes separately. On the same 53 source/data slots plus
all native runtime and recipes, 4,198,180 → 3,120,321 B is a cumulative **1,077,859 B
reduction**. Both sides include the four previously active reporters. These scoped
figures do not measure the entire 410-script corpus or workspace. Across seven
retirement batches, 31 executors and 164 functions have been retired; other redesigns
also gate legacy paths. Full Go coverage is still **8**, reviewed historical
closures **5**, partial/reference paths **15**, and outstanding paths **382**.

The full Python run retains 8,722 passes and the exact same 69 inherited failures
across 8,791 cases, with no skips, changed test IDs or drift in 520 frozen inputs.
After it finished, two policy count scalars were corrected (11/386 → 15/382).
The other 519 inputs are exact; the final focused test passes in 9.01 s. A fresh
ordinary review independently verifies the two-value delta, XML IDs/failures and
eight refusal cases. The full-suite receipt preserves the earlier bytes and is
not repinned to final metadata. Current Go race/vet/build/format and scoped Python
lint/compile/whitespace/credential checks pass. The Python suite is not all green.
No image, canonical registry or emulator changes were made.

## Completed pointer repairs and larger native cohort (2026-10-18)

The [pointer checkpoint](evidence/native-pointer-retirement-checkpoint.json) retires
three completed or superseded executors. Their direct paths are no-I/O stubs;
the existing grouped command uses the shared legacy refusal gate. Seven unused
shared functions were deleted, while 32 other function bodies remain exact.
The offset and word-reading helpers still serve other policies and remain.

A fresh read-only capture holds the shipping image's full hash and identity before
and after reading. Independent review verifies eleven local twin paths, the paid
message correction, TIFF branch provenance and canonical metadata. One historical
restoration is superseded: `0x26ed64` now builds the translated sibling's address
`0x4042040`. Forcing its former high word would build incorrect `0x462040`.
The failed old-word assertion is preserved as evidence of that later change.
This is a reviewed historical disposition, not a general Go native-repair engine.

The review caught a flat-import failure. The owned full test run was stopped without
a pass claim; an absolute import fixed it and the existing tests now cover both
owners. The corrected full run has 8,770 cases, 8,701 passes and the exact same
69 inherited failures, with zero drift in 520 inputs. Exactly 42 obsolete write,
body and replay cases became 21 refusal cases; all other test IDs are unchanged.
Focused checks pass (306), and independent review passes 111 CLI cases. Scoped
lint, compile and whitespace checks pass. Go inputs are unchanged from their
verified race/vet/build results. The suite is not all green.

[Accounting](analysis/native-pointer-retirement-accounting.json) removes 14,734
source bytes and adds 1,083 policy bytes: **13,651 net runtime bytes removed**.
Tests shrink by 7,327 bytes separately. Twelve production functions were removed;
none were added. The equal comparison has 56 slots because the shared addresses
module was already counted: cumulative 4,203,970 → 3,112,460 B, a **1,091,510 B**
reduction after all native runtime and recipe costs. Across eight retirement
batches, 34 executors and 176 functions are retired. Full Go coverage remains 8;
reviewed historical dispositions are 8, partial/reference paths 15 and outstanding
paths 379. These are scoped counts, not full corpus or workspace savings.

The next [cohort design](analysis/native-probe-cohort-design.md) covers 21 native
patch/probe scripts (227,935 B) and 14 existing payload specifications (103,266 B).
Root extracted only their fourteen existing pure byte planners, never imports,
entry points or I/O functions. The unchanged Go executor reproduces all 49 edits
and 900 replacement bytes on synthetic fixtures. Draft data costs 55,171 B and
remains private; it is not promoted runtime code or a deletion claim. Existing
`guarded_words`, word blocks and fixups suffice for this core proof. Sanity checks,
zone and predecessor constraints, native relationships, callers, revert/read/live
read duties and the variable-address option remain separate closure work. Probe
revisions overlap and must never be applied as one bundle. No image or canonical
registry was written, and no emulator, controller or PINE access occurred.

Three more historical writers are now [verified as retired](evidence/three-native-writer-retirement-checkpoint.json): the completed controller and Mage pointer fixes, and the hero v1 diagnostic explicitly superseded by v2. The hero v1 bytes remain old in the current image; this is not an applied-patch claim. Their entry points are neutral refusal stubs. The two pointer aliases reuse the existing shared gate, while the other 18 cohort executors remain active.

This phase removed 10 production functions and added none. Its [equal-population accounting](analysis/three-native-writer-retirement-accounting.json) removes 22,179 source bytes and adds 1,336 policy bytes, for **20,843 net runtime bytes removed**. Across 60 tracked slots, including the retained hero payload on both sides, the cumulative comparison is 4,229,055 to 3,116,702 bytes: **1,112,353 bytes removed**. These are scoped runtime counts. Nine batches have retired 37 executors and 186 production functions. Full Go coverage remains 8; 11 paths are reviewed historical dispositions, 15 partial, and 376 outstanding.

The full Python run collected 8,732 tests: 8,663 passed, with exactly the same 69 inherited failures and no new failures, skips, or drift in 521 pinned inputs. Fifty-four obsolete direct-writer test IDs were replaced by 16 existing central refusal/CLI IDs; all other IDs stayed exact. Focused tests (268), Go race/vet/build/format, scoped lint/compile, and an independent ordinary code review passed. No native gameplay or complete Go replacement is claimed for these three paths.


The [native run integration](evidence/native-text-proof.json) reproduces an actual
original three-run rule, including automatic22->19.25 fit and mixed colors. Whole
TXD, raw candidate, word layer and decoded RGBA match;5,371 changes stay within
6,636 allowed pixels with CLUT/header/outside bytes unchanged. Root race64.560s,
independent99.411s with227 prior cases and six killed mutants pass. A separate
independent counter fixture closes the initial connectivity test gap. Existing
compositor and authoring owners are enhanced; renderRuns/pixelOver are the two
justified pure additions, reusing resizeRaster and the existing writer.
Runtime source+font+profile grows36,712B/4files; tests16,566B/fixtures216,953B are
separate. Native totals89files/702,322B. No retirement or reduction claim.
Raster stays Partial, core4/14=28.57%; full-card, other styles/TTF/donors remain.

The [four-style proof](evidence/native-styles-proof.json) and
[independent review](evidence/native-styles-review.md) verify all four observed
native style groups through existing renderRuns/composeCells/texture owners.
Tracking, minimum fitting, semantic ordered strokes, float composition and
source-palette projection match independent references. Separate paint and ink
bounds restore the original tutorial result:6,411 changes, whole8931937b.
Root race123.166s and independent157.690s/current227, fourteen killed mutants,
build/vet/format/whitespace/credential checks pass. Zero new functions/dependencies;
11,091B runtime growth,18,095B tests and2,909,007B fixtures separately. Native total
is90files/713,413B. This is capability growth; no retirement or savings.
Core4/14=28.57% remains unchanged; raster Partial, multiline/icons/TTF/donors remain.

The [shared multiline prototype](evidence/native-line-groups-proof.json) adds
optional `group` data to native cells: cell-relative `box`, `lines` of colored
runs, `leading` and `vertical_align` (`middle`/`top`). Shared layout supplies
style/size/minimum and `align` (`center`/`left`); omit its scalar `at`/`max_width`
for groups. Each group fits one size and rounds the destination after each line.
Fit geometry, approved writes and background paint remain distinct. Groups allow
1..16 lines within the existing raster and aggregate stroke-work bounds.
The [tutorial example](profiles/textures/help01-command-order.json) matches its
independent original whole TXD, decoded RGBA and11,735 native changes. Eight
frozen layout examples and focused tests/CLI/build/vet checks pass; the full
integrated/race suite is deferred. No functions added; runtime grows6,903B,
tests4,315B/fixtures280,722B separately. Icons, TTF and donors remain future
enhancements. Raster stays Partial; a usable toolkit does not require full
historical coverage.

The [snapshot baseline](evidence/snapshots-proof.json) adds the missing scoped
create/list/restore workflow using shared streaming publication and bounded input
reading. Independent focused review passes; all14 core areas now have usable
entry points, without implying complete family contracts or historical parity.
Full verified families remain4/14=28.57%; partial10/unsupported0.
Runtime11,070B growth (one justified lifecycle function); tests5,519B separately.
Native93files/731,386B. Full integrated/race tests are deferred. Next improve the
registry transformation boundary in run, then verify the integrated toolkit.

The [registry boundary and integrated checkpoint](evidence/registry-owner-proof.json)
passes the full uncached Go race suite145.271s plus build/vet/format/scans. One
registry document owner preserves the original482-line policy body, argument
values, borrowed source lifetime and refusal/report order exactly. Existing tests
and fixtures are unchanged. run737->258lines is relocation; full source/import/type
overhead is568B/1file, not deletion/savings. Native94files/731,954B and28named
functions. All14 areas have bounded entrypoints, with an owner/extension map.
Core full coverage remains4/14; no new historical/full-family or ISO credit.
Independent audit 028 is an independent adversarial challenge, not approval.

### Snapshot family completion under the unchanged baseline (2026-10-20)

The [independent seven-duty crosswalk](evidence/snapshot-family-assessment.json)
and [positive multi-version proof](evidence/snapshot-family-proof.json) support
artifact_snapshots Full: explicit-file create/index/hash/inventory/verified restore,
with tag/receipt/source/overwrite guards and declared provenance. Per-tag receipts
are the index, including missing-payload metadata. Legacy aggregate-ledger import
is compatibility; workspace-wide role/reference/allocation audits remain reports.
Core5Full/9Partial/0Unsupported=35.71%; expanded5/17=29.41%, same frozen taxonomy.
No new runtime capability, function, savings or historical-path credit. The
current manager source is identical to the full integrated145.271s race baseline;
empty/1MiB multi-tag CLI checks add positive generic-version evidence.

### Exact LINE constraints reuse the existing fit preview (2026-10-21)

F034/F035 menu references require exact LINE separators, including trailing
breaks; MaxLines alone permits missing options. FitBox.required_line_breaks and
FitRow.line_breaks extend previewFit/controls without another function or scanner.
Wrapping refuses for constrained boxes. Mismatches retain other diagnostics;
unsupported scale stays unknown. Seventeen independent literal cases, five domain
refusals, ambiguous JSON refusals, two complete legacy report parity cases and
two native plain menus plus one held scaled entry exercise the contract.
The original scale rawword oracle was corrected to match the existing encoder's
pre-measurement refusal; the sealed pack and erratum remain available.
This is capability growth, not code reduction or another completed family.
Full integrated tests and gameplay remain deferred. See
[evidence](evidence/fit-line-count-proof.json).

### Authored asset specifications share native source selection (2026-10-21)

The read-only `specification` operation joins stable-ID-keyed authored facts to
exact unique native texture names. Existing authorTexture/indexTextures/texture
own input identity, one shared name-to-ordinal index, metadata and calibrated
decoding. No new function, CLI, decoder, loader or writer. Missing/ambiguous
joins and repeated selection refuse; selected decoder failures retain unknown
geometry/hash with a diagnostic. Archive/member/context remain declared labels.
The separate specification table does not update canonical wording or approve art.

Independent constant-index two-native oracles cover opaque and alpha0 hiddenRGB;
an unchanged native church_siba frame reuses its accepted independent pixel
oracle. Eighteen complete precode legacy output/refusal captures protect prior
inventory/export and duplicate-plus-metadata-error precedence. New fields are
closed, source-pinned and bounded. Runnable two-input example lives under
examples/asset-specification. See [proof](evidence/asset-specification-proof.json).
This targets roadmap .03 only. Mandatory discovery scores/tiers/flags and batch
manifest responsibility .04, comparisons .05 and contact sheets .06 remain open.
Implementation/data growth is capability cost, not code reduction or retirement.


### Streaming asset manifests and shared discovery (2026-10-21)

The existing texture-profile entrypoint now dispatches CMB batches to
`manifestTextures`. The shared `cmbIndex` returns index order as well as exact
name lookup; the existing placement caller ignores the added order return.
Batches reuse the calibrated native codec, retain every entry/failure, join
separate authored tables and publish one contained ZIP through `writeNewFile`.
`inspectRaster` measures unchanged pixels and records advisory tiers/flags.
These two functions have an explicit existing-owner analysis in
[the reuse decision](analysis/asset-manifest-reuse-decision.json): neither pixel
quantization nor selected-TXD orchestration reasonably owns these responsibilities.

Independent Python source oracles cover strict tile/alpha/color/neighbor/run
thresholds and Unicode hint behavior. The reference's sub-8px and cropped-mask
bugs remain explicit unavailable measurements rather than invented parity.
Checkerboards/contact sheets and full-family assessment remain open. Current
verification and accounting are in [the proof](evidence/asset-manifest-proof.json).


### Reuse parsed dictionaries across batch selection (2026-10-21)

Independent audit 031 found that the new manifest parsed each complete TXD for every native.
The existing codec now accepts the already validated, read-only source index from
manifest/specification callers; foreign buffers refuse reuse. Standalone calls
and artifact verification still parse fresh, preserving the original refusal
ordering and decoder guards. Source-color recursion shares its unchanged index.
No function, parser, writer or global cache was added. This reduces repeated
work rather than claiming a source-code reduction. See
[the reuse proof](evidence/texture-index-reuse-proof.json).

The [preview resampling foundation](evidence/preview-resample-proof.json) extends
the existing numerical owner with explicit NEAREST and optional padded crop.
Existing rendering remains explicit LANCZOS with unchanged bounds. Ten complete
original-only RGBA cases, their Gray channels, padded views, and a 131,072-pair
original digest cover the sequential binary64 behavior; rational center sampling
is observably different. Larger bounded output supports normal 3x asset previews.
This foundation alone earns no comparison-preview milestone or family credit.

The [checkerboard comparison](evidence/asset-comparison-proof.json) reuses the
existing texture entry point, nearest resampler, exact alpha compositor and
exclusive writer. Shared `decodePNG` is extracted from manifest normalization,
preventing a second 16-bit/tRNS/hidden-RGB convention. Both inputs receive the
same optional padded crop; before geometry controls both scaled panels, even for
unequal source sizes. Each panel restarts the 8-pixel checker and gap stays six
output pixels. Inputs are rechecked before new RGB PNG publication. Labelled
contacts and the distinct flat90/RGBA pair variant remain full-family obligations.


### Labelled contact inventories and shared font masks (2026-10-21)

The existing texture-profile entry point now accepts pinned manifest collections
through `contactSheets`, with separate `profiles/previews/inventory-layout.json`
facts. Existing RegistryInput, JSON validation, PNG conversion, resampling,
compositing and exclusive publication owners are reused. A justified whole-label
`textMasks` boundary uses installed FreeType/Raqm in the optional Linux/CGO
`nativefonts` build; the complementary refusal preserves the default tools.
Font/header/notices and external native dependencies are explicit costs.

The [proof](evidence/asset-contact-integration-proof.json) covers59 rows across
9scenarios/16 whole RGB pages,56 font vectors,4 thumbnail vectors, refusal/source/write
safety and the runnable 13-row / 2-page example. Fresh CLI and actual historicalGolden
race checks, default/native builds/vet/scans and desktop/mobile diagram checks
pass. Independent [earlier review](evidence/asset-contact-integration-review.json)
found LF and overlap defects; [fresh closure](evidence/asset-contact-integration-final-review.json)
verifies their fixes against complete original pages and more than 4,096 physical
lines. Historical reports are preserved, not rewritten as successful.

Actual growth34,070 B Go and833,508 Bruntime including759,720 B exact font. Current totals
37 production files / 386,187 B / 39 named declarations; runtime134 files / 1,696,016 B and 222
accounted inputs. Tests19,427 B/fixture954,792 B are separate. No code reduction or
historical retirement claimed. Captioned weekday pairs and flat90 / source gap 4
scaled/RGBA variants plus original full-family assessment still prevent .06
promotion. Coverage stays5 Full / 9 Partial of 14, 62/84 planning milestones and
8 Full Go / 20 reviewed / 16 partial / 366 outstanding of 410. Full suite/gameplay deferred;
no ISO/canonical/protected runtime access or patch writes.


### Flat and captioned pair layouts through the existing owner (2026-10-21)

`authorTexture` now consumes checker, flat and weekday facts from one separate
pair-layout table. Flat crops/pads unequal inputs and scales its four-source-pixel
gap; weekday uses pinned BASIC font masks and whole-page nearest scaling. The
small `rgbaPNG.Opaque` method retains the original flat RGBA wire format through
the standard PNG encoder. No per-script handler, new font backend or bespoke
PNG writer was introduced. Default checker bytes/reports remain unchanged.

The [proof](evidence/asset-pair-variants-proof.json) covers 17 checker + 22 variant
whole outputs and retains two checker capacity cases. Root actual CLI/Golden
checks pass normally (27.104 s) and with race checking (336.754 s); default/native
builds/vet and final fallback wording checks pass. Independent
[review](evidence/asset-pair-variants-review.json) adds six original-provider pixel
cases, 17 checker/20 legacy complete output comparisons, JSON cuts and four
prepublication input-drift refusals. Both documented examples match original
pixels and PNG modes. Static architecture desktop/mobile checks pass.

Measured growth: 5,472 B Go / 22,964 B runtime, including 12,676 B exact Aileron
font and 4,816 B layout/notice/example files. Production totals 37 files / 391,659 B
/ 40 named declarations; runtime 141 files / 1,718,980 B; 229 accounted inputs.
Tests +3,915 B / fixtures +80,814 B are separate. No reduction or retirement claim.

The [source-family assessment](analysis/asset-preview-family-assessment.json)
keeps .06 Partial: original successful odd-size detector-error records retain
four group pages; root reproduced zero Go pages because contacts skips nil
scores. Missing detector records are a separate control. Enhance the existing
collection/status/presentation owner without fabricating measurements. Raw-PNG
labels currently use measured geometry when no native header exists; stable-ID
JSON, decoded statuses, ZIP-relative paths and Go CSV newlines are explicit new
representations, not blanket historical launcher byte parity. Document and test
the semantic crosswalk before the final family decision. Coverage remains
5 Full / 9 Partial of 14, 62/84 planning milestones, and unchanged 410-path counts.
Full suite/gameplay remain deferred; no protected runtime or ISO writes.


## Verified sixth toolkit family — 2026-10-21

The [score-policy proof](evidence/asset-contact-score-policy-proof.json),
[fresh ordinary review](evidence/asset-contact-score-policy-review.json) and
[source closure](analysis/asset-preview-family-closure.json) close the original
asset specification/preview/inventory contract. Existing contactSheets now
distinguishes evaluated failures from absent detector records. Four original
pages that the prior Go version omitted match whole RGB bytes; JSON scores remain
null, with -1 glyph/0 line only in presentation. Headerless PNG geometry and
canonical serialized views are explicit policies documented in README. The
historical HOLD assessment is preserved against its prior source.

Root focused CLI/race, actual Golden/race, core CLI, both builds/vets, formatting
and scoped credential checks pass; all230 prior ZIP contents remain identical.
The complete contact corpus is11 scenarios,64 rows and20 pages. Runtime grows
633B to141 files/1,719,613B; production37files/392,292B/40 declarations. Tests grow
1,852B and fixture40,310B separately. No new function, deletion or retirement claim.
Coverage is6 Full/8 Partial of14 (42.86%); planning63/84 (75%). Historical
8FullGo/20reviewed/16partial/366outstanding of410 remains unchanged. Full suite
and gameplay are deferred. Next: inline icons in the existing raster run owner.


## Shared inline-icon rendering — 2026-10-21

The [proof](evidence/inline-icons-proof.json) and [independent review](evidence/inline-icons-review.json)
verify fixed-size icon runs through existing renderRuns/composeCells/authorTexture.
Eleven original whole-RGBA cases, shifted origins, native texture projection and
CLI guards pass. Original per-line immutable replacement includes transparent
hidden RGB; there is no second compositor or patch-specific handler. The
normalized group fixture had three incorrect white fills; independent original
default/black replay justified correcting only those inputs, preserving every
expected image. Historical8TTFartoperation parity is not claimed.

Production grows3,526B, zero functions. Runtime141files/1,723,139B and
production37files/395,818B/40declarations;230accountedinputs. Tests and the313,846B
fixture are separate in proof. This proves raster milestone .04 (4/6), planning
64/84=76.19%; core6/14 Full and historical410-path counts remain unchanged.
Focused native/core and race/build/vet pass; full suite/gameplay deferred.


## Shared TrueType source — 2026-10-21

The [proof](evidence/truetype-raster-proof.json) and [independent review](evidence/truetype-raster-review.json)
verify pinned TrueType through existing textMasks/renderRuns/composeCells and
the same native importer/publisher. No new function or per-patch executor.
Actual tutorial op8, eight further styled images, fractional font phases and
implicit newline cases match original captures. Independent review found an LF
painting gap; the existing run request planner now preserves multiline painting
before styling and raw advances. Final cell containment stays shared.

Production37files/403,624B/40declarations; runtime145files/2,360,840B,235inputs.
Growth7,806B Go and637,701B runtime includes one623,368B reusable font and its
4,396B OFL notice. Tests18,532B and fixture1,599,445B are separate. This is
capability growth, with no deletion savings or historical retirement. Raster5/6,
planning65/84=77.38%; core6/14 Full and410-path counts remain unchanged.
Focused native/core/race/build/vet and actual packaged-profile CLI pass; full
integration and gameplay remain deferred. Donor reconstruction is next.


## Finite ordered reconstruction — 2026-10-21

The [proof](evidence/reconstruction-row-proof.json) and [independent review](evidence/reconstruction-row-review.json)
verify one shared flat/clear/row/column kernel inside the existing compositor,
native importer and publisher. Current donors/text and immutable icon sources
retain their distinct contracts. Mixed steps use explicit order and exact
allow/exclude/add geometry; native bounds are coarse guards. Canonical owned
JSON fields and caller-owned default-order storage have regression checks.

Production39files/417,383B/41declarations; runtime148files/2,375,964B,239inputs.
Growth13,759BGo/15,124Bruntime is capability growth, not deletion or relocation
savings. One function was justified before implementation; no new helper or
test function. Tests+21,101B/fixture350,493B are separate. All45source vectors,
shifted padded origins, whole native projection and focused native/core/race,
build/vet/format checks pass. Native expected bytes use the OLD accepted codec,
not an independent encoder. Full integration/gameplay remain deferred.
Raster5/6,planning65/84 andcore6/14 Full/410-path counts remain unchanged.
Other masks/morphology, PDE, exemplar, plate, radial/contour, material and
source-art algorithms remain; one primitive cannot close .06.


## Reusable color-exclusion masks — 2026-10-21

The [proof](evidence/reconstruction-mask-proof.json) and [independent review](evidence/reconstruction-mask-review.json)
verify RGB exclusions, finite ANDclauses with separate tolerances, andsat_lt
inside the existing reconstruction selector. RasterSelection groups the oldflat
fields; RasterErase.All adds at most32 clauses. The same kernel/nativewriter
handles currentpixels, growth, donors and write containment.0newfunctions/files.

Production39Go files419,307B/41declarations; runtime149files2,380,078B/241inputs.
Growth1,924BGo/4,114Bruntime includes the2,190B profile; tests+4,325B and
fixture155,124B separate. This is capability growth, with no savings, script
retirement or milestone credit.18neworiginalwholeRGBAoutputs/twoorigins plus
old45cases and exact5,685-byte native projection pass. Native expectation uses
the OLD accepted codec, not an independent encoder or artwork approval.
Focused native/core/race/build/vet/format andfreshreview pass; fullintegration
andgameplay remain deferred. Core6/14Full,planning65/84 andraster5/6 unchanged.
Broader shape/OR/morphology andvisual-source algorithms remain explicit gaps.


## Canonical narrative comparison increment

The existing audit now supports an explicit per-entry source-context policy and
reuses the encoder, decoder, comparison scanner, reference binding and publisher
lifecycle. Eleven source-frozen literal rows and two binding refusals are portable
example/test data. No function or production file was added. Existing plain/bound
reports retain their original fields and comparisons; canonical generation failure
is unknown rather than mismatch or success. This is capability growth with no
historical retirement, savings or complete milestone/family credit. Full-suite
integration and gameplay remain deferred. Broader setup/opaque, sentinel, fixed
field and native-width reporting policies remain separate.


## Source-state prefix increment

Existing `encode` now preserves proven payload-free leading setup/non-scale pen
state without changing literal, positional, ExactControls, global scanner or
wrapper contracts. Original order/speaker substitution is retained; prefix and
translated body use their respective existing grammar. Original-reference tests
cover 24 synthetic and four actual extracted source cases. Fourteen are supported;
fourteen preserve original failures or deliberately held policy/bug domains. The
existing source-context corpus gains one former setup refusal; the canonical setup
example becomes known. No new function, production file or patch authority is added.
Full families and milestone credits remain unchanged.


Explicit plain-colour source contract: existing encode uses the same prefix/body
boundary and source decoder as setup prefixes. Plain and marked routes are
distinct historical caller decisions; the optional authoring field preserves
that decision rather than inferring it from marker absence. Plain can locally
prove a missing-marker readiness diagnostic safe only when all colour is before
content, with no unsupported body/payload/icon/scale tokens. Shared diagnostics
and caller context remain unchanged. The default path and all old mixed bytes
and refusals remain unchanged.50paired route cases plus6real frozen source
streams/synthetic wordings establish a finite contract;2original scale/opaque
successes remain deliberate refusals. No full-family/script retirement credit.


Bounded inline16 comparison reuses encode/controls/references/normalizeReference/
inspect/auditStreams. Nonterminated encoding now means literal glyphs, including
<A> and A//B; the original fixed-label helper accepts these. Terminated markup is
unchanged. Empty literal encoding validates policy before succeeding; the patch
planner still refuses missing/empty selected wording. Controls FixedWords provides
exact bounded plain-word decoding through the shared token loop; the audit uses8.
Inline observation is explicitly distinct from pointer decoding and supplies no
Target. Typed source ownership plus both ELF field mappings establish exact16B
windows.28records derive from original helpers and independent literal/source-
equation padding/classification, not an original main or live field population.
The2short-bound source vectors and metadata guards are tested separately.
No sentinel/source-pool/proposal/write authority or complete-family claim follows.


Sentinel transport now has an explicit read-only layout: declared retail EOF,
four loader instruction sites and two copies each of base/length LUI/ORI pairs.
The shared ELF mapper verifies those twelve words through PT_LOAD only, then
requires exact opcode/register roles, copy agreement and positive sector counts.
Loader byte count, sector counts and the full aligned physical trailer must agree;
zero padding and the complete declared windows are checked. A larger dispatcher
range does not extend the loaded data. `sentinel_blob` mappings have no program
header; ordinary PT_LOAD/BSS boundaries retain their original meaning.

The existing bound stream audit consumes these facts and reuses canonical
generation/comparison. Its reference target mappings still describe ordinary ELF
segments; `observed_mappings` identifies the actual verified external transport.
Retail EOF is a pinned layout assumption, not discovered canonical provenance.
All changes are read-only; source-pool readers, joined reconciliation/proposals
and runtime verification remain separate work. This adds capability, with no
new family/milestone/script-retirement or code-reduction credit.


Pinned raw reading reuses the existing scanner rather than introducing a decoder
per source pool. An explicit `pinned_raw` entry supplies `read_pins` for both
reference and observed sides. Each policy pins the complete span, word count,
relative-byte final END offset and exact one-word rawarg/rawcontrol roles.
The scanner verifies original bytes first, substitutes reviewed words only in a
local copy, uses the common decoder, then restores roles after proving one token
per word and every offset. Source-context summaries remain blocked for authoring
and native layout. Default B000/D800/4800 payload interpretation is unchanged.

Existing token fields represent roles; raw arguments join the existing ordered
argument comparison, while raw controls stay in the control sequence. Existing
byte/window/reference owners retain their responsibilities. Side-policy and role
JSON fields must be explicit, including zero-valued Word/Offset; the common key
validator enforces scoped required fields without changing existing token JSON.
The independent corpus contains nine direct source-refusal projections, one
source-side-label refusal represented by an explicit profile side-key guard,
and five original positive spans across three paired records. Actual source bytes
use frozen native glyphmap facts; portable ELF/pointer ownership is synthetic.
No source-English generation, runtime ABI, fit, code-reduction or new coverage
credit follows. Remaining source pools require their own finite compatibility proof.


GP-relative single-instruction observations share the existing ELF/reference
owners. `inspect` retains an optional unique uncompressed24B register-info fact
with source byte range; missing/ambiguous/invalid metadata leaves GP unknown.
`normalizeReference` uses existing addiu_vma/reg fields, and `referenceTarget`
checks ADDIU/rs28/rt before signed32-bit wrapping addition. Only the observer
joins the file-derived GP base. Pointer-check and stream writers keep GP refused.
Three portable paired rows, fourteen repinned refusal cases, eight independent
instruction vectors, zero-GP/short-reader and partial-word-retention checks cover
the contract. Nine native IDs/ten site records independently match frozen source
equations; shared Male/Female labels and NumberPlayers nullcheck do not prove
separate text ownership or runtime use. No new function or per-script handler.


The joined reconciliation prototype extends existing read-only stream audits.
Explicit review facts in the existing stable-ID entry table combine with fresh
canonical/observed byte comparisons and full reference bindings. Drafted,
allowed, exact-match pointer streams without tails can suggest machine status
and observed landing; all unknowns/holds remain visible. Human wording and
patch_ref never become generated writebacks. Inline fields now share the same
proposal policy: their landing is the independently mapped field location, never
a glyph-word pointer. Linked fit/progress evidence remains open. This increment
is capability growth, not
script retirement, a full-family promotion or a code-reduction claim.


## Installed structural reporting and composed workflow

The existing audit owner now offers explicit per-entry `line_limit` projections
from its decoded tokens. Headerless growth uses the declared original window;
unknown decode facts remain null. Full page arrays and filtered overflow indices
preserve original report semantics without treating token counts as native fit.
The independent25case source corpus covers zero SPACE versus a nonzero blank
glyph, payload lookalikes, page trimming, empty pages, reference-relative growth
and unknowns. Existing CLI tests cover omission compatibility and strict request
refusals. No function or decoder was added.

Four existing report operations compose around pinned registry/source/glyph data.
A portable frozen bundle and README commands reproduce audit, authored fit, CSV
and full status outputs. Foreign-registry and incomplete-selection counterexamples
keep their identity and coverage obligations separate. The registry publisher is
still a distinct machine-field owner; the probe previews three updates without
applying them. This is capability growth. Full-family and planning credit remain
subject to independent criterion assessment; no historical script retirement or
native/gameplay acceptance follows from this work.


## Shared GP-base index (2026-10-21)

The [index example](examples/gp-audit/index-profile.json) adds discovery without
a registry to existing `references`; `inspect` owns ELF metadata/mapping and
`run` owns read-only publication. The [reuse decision](analysis/gp-index-reuse-decision.json)
keeps effective addresses separate from loaded pointers and live GP. No new
function or Go file was added; two fact types share the existing reference file.

[Root proof](evidence/gp-index-proof.json) records13 independent variants/1,480
complete row facts,39 refusals, core/native complete-output equality,10,212
source-derived rows from683,392 frozen ELF words, eight whole audit examples and
three older report outputs unchanged. After consolidating one repeated read-only
guard, focused15.347s/race167.474s, core/native build/vet/format/hygiene
and complete source/legacy replays pass again. The [fresh review](evidence/gp-index-review.json)
closes the repeated-guard finding and independently verifies the exact final delta.

Production grows11344B and runtime including the example grows11956B;
tests grow6,213B and the unchanged independent fixture ZIP adds76,544B
(1,557,499B uncompressed source facts). This is capability cost, with no code
reduction or script retirement. The [root assessment](analysis/gp-index-milestone-assessment.json)
awards one planning milestone:71/84 (84.52%); Full families stay8/14. Full suite/nativefonts race
and gameplay checks remain deferred.


## Shared finite instruction index - 2026-11-04

[Example](examples/gp-audit/instruction-profile.json) and
[ownership decision](analysis/instruction-flow-reuse-decision.json) extend the
existing reporter, validated reverse LOAD scan and source-word walk. One28-entry
address-form table serves both GP and operand indexes. GP point mapping and
instruction delay resolution remain separate terminal paths. Unsupported facts
and unresolved exits stay unknown; normal destinations are not whole128-bit kills.

[Proof](evidence/instruction-flow-proof.json): focused14.325s/race166.772s,
core/native build/vet/format/hygiene,87completecases,247newindependentrowfacts,
13oldGP+8oldauditwhole-outputparities,6mapping+16wirecuts,32768positive/32769refusal.
[Fresh review](evidence/instruction-flow-review.json) adds381semanticprobes and
42malformedprofiles, own14.196s focused/buildvet; no confirmed findings.

41productionGo files489925B/41functions, runtime184files2564808B: growth15204Go/
15564runtime including360Bexample. Eightnewtypes/twofiles are capability cost.
Existingtestloop handlesbothfixtures; tests+2752B, fixtureZIP16115B separate.
No reduction/retirement/coverage credit. Actual graph/def-use and fullsuite/
nativefonts race/gameplay remain outstanding; no gamepatch occurred.


## Bounded shared register graph - 2026-11-04

[Example](examples/gp-audit/register-flow-profile.json) sends an optional register request through the existing instruction index. [queryRegisterFlow](register_flow.go) consumes decoded rows and builds one bounded context graph per batch. Before-read definitions and after-execution uses share a worklist loop; no new decoder, runner, per-patch handler or test function is added.

[Proof](evidence/register-flow-proof.json) and [final review](evidence/register-flow-final-review.json) cover26graphcases/48independentqueries,14locallycomplete,113wholeCLIcases,88oldindex+8auditwhole-output parities and148decodedrowpreservations. Initial review found unknown predecessors could be lost when a query also had a known root. The fix preserves facts but holds backward completeness for reachable unknown frontiers, including indirect targets. An independently corrected source corpus preserves original fixtures and adds both counterexamples plus forward kill shielding.

43productionGo files503383B/42functions; runtime187files2579104B. Growth13458BGo/14296Bruntime, tests3916B/ZIP8475B separate, one justified pure function/four grouped request-result types/two Go files. This is capability cost, not code reduction. Binary.05 remains partial, Full8/14/planning71/84 unchanged; original caller duties, interior/hook/ABI scope and fullsuite/nativefontsrace/gameplay remain open. No game patch occurred.


## Shared registry ownership diagnostics - 2026-11-04

[Example](examples/reference-flow/profile.json) adds reference_flow to the existing reference_candidates route. One extracted [indexInstructions](instruction_index.go) producer serves index and registry reports; it moves16,137B rather than duplicating the word decoder. Existing [references](references.go) collects both exact-pair and distinct lower-reader ownership; [queryRegisterFlow](register_flow.go) remains a pure one-batch graph owner. Stable-ID recipes carry exact benign reader pairs and bounded padding facts, never injected graph proofs.

[Proof](evidence/reference-owner-proof.json) and [final review](evidence/reference-owner-final-review.json) verify31actualELFcases/129manualqueries/33rowpolicies/23refusals,31oldadvisory reports and8auditwhole-output parities, sharedproducer rawrows and124identities. ORI zeroextends observations without changing strict canonical LUI/ADDIU patch grammar. Unknowns remain refusals alongside known foreign readers; canonical errors stay visible and caller eligibility grants no patch authority. Initial review found known FIFO inputs could block before regular-file validation. The shared readInput pre-stat plus bounded recipe/base intake and image pre-stat close that lifecycle gap; hostile atomic path swaps are not covered.

45productionGo files525164B/43functions; runtime193files2604317B. Growth21781BGo/25213Bruntime, tests14304B/ZIP14518B separate, one justified extractedfunction/six grouped types/two Go files/four example files. Binary.05 remains partial, Full8/14/planning71/84 unchanged; original reads_arg/Tracerconsumer, interior/hookABI, fullsuite/nativefontsrace/gameplay remain open. No game patch occurred. Next assess raster.06 remaining contracts rather than count this increment as the ninth family.


## Shared raster permission resources - 2026-11-05

Existing RasterRender binds pinned permission data beside font resources; existing authorTexture validates one bounded JSON table and resolves its three rectangle arrays. composeCells and the reconstruction kernel stay unchanged. Two existing native profiles now share [one table](profiles/permissions/help00-panels.json); the fixed [batch C shape](profiles/permissions/batch-c-panels.json) uses13existingrectangles matching all80254sourcepixels. No parametric shape or eleven artwork migrations are claimed.

[Proof](evidence/permission-resource-proof.json) and [final review](evidence/permission-resource-final-review.json) preserve whole native goldens, old inline report bytes, resource refusals and source identity. Initial review found a duplicate render followed by null could hide an invalid resource request and export PNG. Raw root/render checks now run before decoded optional pointers; permanent apply-output-absence cases and independent closure verify refusal.

45Go527998B/43functions, runtime195files2607715B. Growth2834Go/3398runtime, tests9860B/ZIP734B separate,0newfunctions/types. Full8/14/planning71/84/raster5/6 unchanged; nine remaining source-material groups, fullsuite/nativefontsrace/gameplay stay open. No game patch occurred.


## Shared source-pixel permission pipeline - 2026-11-05

Current erases and immutable original permissions now use one finite predicate constructor, selectRaster. Erase growth, font counter filling and footprint morphology share transformRasterMask. Existing callers keep image choice, current donor application, styling, global ordering and publication. Two numerical functions were justified through existing-owner Serena analysis and read-only independent preflight before implementation. No provider-specific handlers or runtime Python were added.

Seven tables under profiles/permissions/footprints keep source asset facts separate from algorithms. The mini_t2 table deliberately covers its generic footprint only. Source-derived tests cover14genericproviderrecords/19nestedfootprints on two synthetic images,179requests plus3shifted observations. [Proof](evidence/mask-pipeline-proof.json) retains full expected masks, permission stages, RGBA ordering, old whole-report refusals and move-only styled-pixel parity. [Independent review](evidence/mask-pipeline-review.json) checked14179numericassertions and46CLIprobes with no confirmed findings.

47Go542244B/45functions, runtime204files2635757B. Growth14246Go/28042runtime, tests19437B/fixtures157572B separate,2newfunctions/4types. One redundant contained literal mask was removed; this is no net-code reduction or historical retirement. Full8/14/planning71/84/raster5/6 unchanged. Other27providers and donor/advanced reconstruction/art/material duties remain. Fullsuite/nativefontsrace/gameplay deferred; no protected image or registry changed.


## Shared source component selection - 2026-11-05

Existing selectRaster gains sampling bounds and a tag predicate role; existing transformRasterMask shares one component traversal across size, foreground seed membership and whole-component veto. Explicit4/8component neighbors do not change four-neighbor morphology or font counters. One cohesive filter type holds authored facts, with no new function or per-provider handler. Existing authorTexture keeps one resolution/validation boundary and checks deeper component selector objects separately from scalar maps.

[Proof](evidence/component-mask-proof.json) and [review](evidence/component-mask-review.json) cover14actual/16manual new source masks plus30shifted observations, alongside old179+3shifted. Legacy valid negative-index wrapping normalizes during conversion; runtime seeds stay explicit. Whole old reports/refusals, build/vet/format/hygiene and focused core/native tests pass, with race recorded separately. Original full4globalcontexts contain source flood semantics and remain held; no partial global runtime tables are published.

47Go547352B/45functions, runtime204files2640865B. Growth5108Go/runtime;tests9932B/fixture66388B separate,0newfunctions/1type/0Gofiles/0retirements.21of41declaredmaskfnrecords with typed normalization is a bounded source accounting fact, not reusability percentage or completed scripts. Full8/14/planning71/84/raster5/6 unchanged. Fullsuite/nativefontsrace/gameplay deferred; no protected input changed.


## Source flood and full permission contexts - 2026-11-05

Existing transformRasterMask selects label zero from immutable component input, preserving all background pixels even when disconnected. The default foreground-seed refusal stays unchanged. Existing selectRaster uses the proven hole-fill kernel and calls the existing four-neighbor erosion after the selected union, before final growth and clipping. Rect stays the original source crop for flood recipes. No new function or type was added.

[Proof](evidence/flood-mask-proof.json) and [review](evidence/flood-mask-review.json) bind297sourcevectors/121shifted observations, including12actual+20manual flood masks and56full global-stage masks. Three complete tables cover four stable asset IDs; g02/g12 share identical operands. The old476Bpartial t2 runtime input is explicitly removed from active accounting/pins/bindings/evidence while old literal expectations and immutable snapshots remain. No historical script is retired by that deletion.

Independent audit 044 found an unclear authored-versus-flattened geometry contract. The README and existing table loop now identify one panel authority and five dependent prefixes, with a finite update/repin procedure. A later read-only check found the documented Golden-only command missed a truncated authority; the documentation now runs the already verified combined CLI/Golden checks. Go/test/data stayed unchanged for that two-file documentation closure.

47Go548925B/45functions, runtime206files2649535B. Growth1573Go/8670runtime;tests8408B/fixture152220B separate,0newfunctions/types/Gofiles,0retirements. Full8/14/planning71/84/raster5/6 remain unchanged. Fullsuite/nativefontsrace/gameplay/artwork and donor responsibilities remain open; no protected game image or registry changed.


## Ordered source text codec - 2026-11-05

[Contract](analysis/ordered-text-contract.json), [proof](evidence/ordered-text-proof.json) and [review](evidence/ordered-text-review.json) bind the original finite text-codec requirements. Existing encode/controls/wrapPages share the lexer, layout and byte writer; no chapter-specific handler or new function. One local occurrence record carries token, placeholder ID, prefix/pair role and speaker boundary. Payload bytes never enter word-level layout/highlight scans. Fit, plan and canonical audit expose the same explicit source policy while preserving unknown native/write refusals.

111 source-policy cases, changed/noop literal bytes, context and resource refusals, exact whole-copy containment, core/native focused tests, build/vet/format/hygiene and post-guard CLI race pass. Independent review closed a duplicate-prefix-speaker override defect and independent audit 045 parallel bookkeeping finding. Full9/14, planning73/84, text6/6;410 script retirements unchanged. Unknown native fit, opaque writes, narrative E000 ABI and multi-rune authoring remain explicitly unproved. Full suite/nativefonts race/gameplay remain deferred.


## Shared registry draft admission - 2026-11-05

[Proof](evidence/registry-import-proof.json), [review](evidence/registry-import-review.json) and [contract](analysis/registry-import-contract.json) verify four declared JSON/CSV draft policies through the existing owner. Source policies intentionally differ; binary controls are not a lexical-import parser. Pinned input roles, normalized whole-cohort IDs, raw metadata/numbers, exact all-present bytes and the exclusive publisher are shared. CSV field spans preserve quoted CRLF after standard-library grammar validation.

The shared JSON rewrite branch now checks the complete compact document before indentation, including inherited metadata; all rewritten snapshots fit 64 MiB. The estimate conservatively overcounts empty containers. CSV provenance is capped at512 UTF-8 bytes, retaining the original 282-byte label. Independent review found and root closed both multiplication risks. Whole outputs for author/merge/add/markup match accepted718;33 deep rows match66,538,175 bytes,34 refuse, and deep inline/import no-ops retain75,133 source bytes. No hostile-memory sandbox is claimed.

Runtime grows; no function or per-script handler was added. Coverage remains 9/14, registry 3/6, planning 73/84 and410 retirements unchanged. Fixed constructor facts, missing selection/occurrence source bindings and glossary/correction/drift reconciliation remain separate work. Full suite/nativefonts race/gameplay stay deferred.


## Paired registry corrections and glossary - 2026-11-05

[Proof](evidence/registry-paired-proof.json), [review](evidence/registry-paired-review.json) and [contract](analysis/registry-paired-contract.json) verify the first paired .06 slice. One fixed operation consumes three pinned roles and stages the complete pair. Existing EN/note mutation and an ordered document loop retain readable serialization, metadata and exact numbers. Fully authored suffixes keep historical wording in data; already-applied rows never append again. Held rows allow independent glossary advancement; stale or conflicting data refuses everything.

The ZIP contains exactly registry.json and glossary.json, deterministic Store members, closed before the existing exclusive publisher runs once. Successful return verifies a complete artifact; the pathname is visible during writing and no canonical files are installed. Unchanged members retain exact bytes/dates, deliberately improving old date-rewrite behavior. Independent50fixtures, emitted-member replay, typed/wire/source-profile/budget refusals and old route tests pass. A resulting-glossary count bug found in review is closed at the existing append guard: the final slot succeeds/replays, one extra term refuses.

No new function or runtime file was added. This is capability growth, not a code reduction or script retirement. Coverage remains9/14, registry3/6, planning73/84. Human drift/force and decoded-flow/source construction remain separate unfinished responsibilities. Full suite/nativefonts race/gameplay remain deferred.


## Human source and field ownership - 2026-11-05

[Proof](evidence/registry-human-proof.json), [review](evidence/registry-human-review.json) and [milestone crosswalk](analysis/registry-ownership-milestone.json) close registry .06. Registry progress is4/6; the planning index is74/84 (88.10%). Core families remain9/14 (64.29%), with no script retirement or code-reuse percentage claimed. Per-pool .04/.05 duties remain.

One justified pure source resolver joins decoded winners, flow scope and named authored fields. Registry status/mutation/noop/serialization/publication stay with their existing owner. It shares insertion only for missing rows; matching, locked and drifted rows still refresh metadata. Human force never changes locked wording and only known unlocked statuses permit actual wording replacement. Selected-only metadata checks preserve unrelated incomplete records; this and unchanged-byte/date behavior deliberately differ from the old writer.

Separate tables capture62human entries,52complete correction intents and17glossary proposals. Literal annotations and the deliberate no-fix Doom row require no term/date formatter or per-script handler. Real62source semantic parity and controlled52/17state comparisons pass; complete Go replay preserves bytes/date. Current applicability of historical corrections and native/gameplay readiness remain unproved.

This increment adds one production file and one function for a distinct source relationship, plus two shared value types. Combined code/module/data accounting grows by97397B (224runtimefiles/2792590B). This is capability growth, not deletion or a reduction. Test and fixture overhead are reported separately in the proof. Full suite/nativefonts race/gameplay remain deferred.


## Registry pool responsibilities - 2026-11-05

[Proof](evidence/registry-pools-proof.json), [review](evidence/registry-pools-review.json) and [original-scope assessment](analysis/registry-pools-family-assessment.json) close registry .04/.05 and its material family contract. Registry is6/6, core families10/14 (71.43%), planning76/84 (90.48%). This measures verified toolkit responsibilities, not code reuse or historical script retirement.

The existing admission owner gains the finite full_sweep policy. It checks ten required fields and the source speaker/page/glyph/apostrophe rules. Exact decoded-text hashes bind reviewed complete one-based EN-ordinal to JP-source-position marker permutations; no note substring grants a waiver. Kind-only default validation retains an explicit source weakness. This proves lexical admission, not opaque native argument bytes.

Separate data holds142 original constructor facts, five marker mappings and five complete note replacements. The six historical keeper decisions are represented by current normalized source facts. Legacy raw temporary inputs are absent, so their preselection replay is not claimed. All3186 current batch rows match independently frozen original whole-document expectations. Evolved current wording conflicts refuse historical constructor application.

No production file or function was added. Go grows4488B; code/module/recipe/runtime inputs together grow184978B to233files/2977568B. Tests grow5543B and fixture/configuration inputs64795B separately. This is capability growth, not a reduction. The golden pin verifier now distinguishes exact disjoint profile/resource roles and retains all56 prior hashes. Fullsuite/nativefonts race/gameplay remain deferred.


## Square permission masks - 2026-11-13

[Proof](evidence/square-mask-proof.json) and [independent review](evidence/square-mask-review.json) verify three batchE permission calls on two declared synthetic contexts (six provider comparisons). Existing mask owners gain one optional cross/square morphology setting; hole filling stays four-connected and component connectivity remains separate. Button crops remain separate, and full-canvas sale protection clips to its own sign after growth. The old implementation failed the independently frozen sale mask before API edits. All three runtime tables now supply the complete-mask test, with unchanged source bytes.

Go grows1265B with no new function, production file, type or dependency. Code/module/recipe/runtime inputs together grow9309B to236files/2986877B. Tests grow8736B and fixtures31096B; the110267B source archive is separate evidence overhead. This is capability growth, with no deletion or reduction claim. Core10/14, planning76/84 and raster5/6 remain unchanged;17other Epermission calls and advanced artwork duties remain. Source masks do not prove actual game art dimensions or complete rendering hooks. Fullsuite/nativefonts race/gameplay remain deferred.


## Named approved fixed artwork - 2026-11-13

[Proof](evidence/fixed-art-proof.json), [fresh pre-apply reviews](evidence/fixed-art-reviews.json) and [maintenance contract](docs/fixed-art.md) establish one source-bound allmap_1 logo-A replay through the existing static PNG importer. The canonical versioned record owns approval/provenance and independent whole-native/RGBA/mask facts, with one profile owning operational fields. Shared source/image/mask PNGs remain readable data. The two concrete reviews preceded the exclusive standalone native write; every263584byte matches the old independently approved target. WholeRGBA/11570mask/11027changedpixels/outside0 and unchanged CLUT/nonpixel data were checked separately.

No production Go function, file, field, type or dependency changed. Runtime data grows1465122B to241files/4451999B; tests grow11659B and fixtures180506B separately. This is data/workflow growth, not a new generator or reduction. Exact-target and hole-mask checks are external to the runtime coarse rectangle/self-integrity guards. In-memory maintenance counterexamples demonstrate that repinning an edited image requires a new approved version and independent expected artifact. Original14/84/410history, unsupported editable generators and core10/14/planning76/84/raster5/6 remain unchanged, with no retirement credit. No ISO, live artwork or public main change. Broader fullsuite/nativefonts/race/gameplay were not repeated for unchangedproduction/staticPNGdata.


### Root-inclusive dependency queries - 2026-11-13

The existing register graph now accepts root-inclusive `reads_before_kill` through
the shared forward traversal. See the [contract](analysis/register-inclusive-contract.json)
and [verification](evidence/register-inclusive-proof.json) for semantics, source
fixture corrections and remaining Tracer duties. No function or milestone credit
was added. Current binary consumer tooling is next; probe implementation is last.


### Bounded pointer-origin consumers - 2026-11-13

[Pointer consumers](analysis/pointer-consumer-contract.json) reuse the instruction
producer and the same register graph for aliases, bounded frame spills and typed
consumer events. One pure analysis function contains the distinct mutable value
domain; existing report/schema/test owners integrate it. Declared call policy is
separate from byte-attested software behavior, and unresolved call continuation
is preserved. This is capability growth, with no full `.05` milestone credit.

The owner-directed [retired static ELF design](analysis/retired-static-elf-design.json)
records why PH1/InitHeap and speculative BSS growth are not ported. Current stream
allocation remains distinct, including its deliberate sector alignment. Historical
criteria and scores are preserved. Probe implementation remains last.


### Native source-grid ink for authoring - 2026-11-13

The existing fit report accepts one optional pinned native font TXD. Shared source
metrics, texture decoding and token measurement now expose full-tile ink bounds
alongside advance. [Contract](analysis/native-ink-contract.json) and
[checks](evidence/native-ink-proof.json) retain literal, symbolic and source-guard
limits. No function/type or milestone credit was added.

The [current-tooling scope amendment](analysis/current-tooling-scope-v3.json) preserves exact accepted-834 history and changes two current obligations without adding Go credit. The [v3 roadmap](analysis/migration-roadmap.md) remains 76/90 proven groups and 10/15 Full families. The next bounded task is source-bound maintenance of the current documented name policy; historical F112 70% is not current, and native replay, ownership and fit remain unproved. Probe work is last.

## Source-bound name cohorts

The shared `reference_cohort` report selects declarative pointer tables, preserves each slot occurrence and measures the first-END stream through existing font and grammar owners. Its explicit historical nominal policy is separate from native advances, source-grid ink and physical fit. An optional source-policy join reuses the instruction index and graph; raw buckets are capped before allocation, and known hazards remain beside UNKNOWN.

Start with the [synthetic runnable example](examples/name-cohort/README.md). The [contract](analysis/name-cohort-contract.json), [proof](evidence/name-cohort-proof.json) and [reviews](evidence/name-cohort-review.json) document the 43 cases, 28 typed refusals, source limits and capability costs. The actual 207-name game census, fixed F112 alias, complete ownership and landing proof remain pending. No new handler, decoder, graph or scale interpreter was added. This is capability growth, not code reduction; coverage remains 10/15 Full and 76/90 proven, and probe work is last.

## Synthetic declarative name-policy replay

The [eleven-record example](examples/name-policy/README.md) exercises existing guarded-word planning and complete synthetic copy readback with no production code change. It preserves source-version boundaries, distinguishes dry-run pin echoes from computed outputs, and grants no native, reduction or migration credit.
