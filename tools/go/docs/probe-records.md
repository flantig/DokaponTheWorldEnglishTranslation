# Offline probe records

Current state (2026-12-08):

- The Windows build cross-compiles: `GOOS=windows go vet ./...` and `GOOS=windows go build` pass.
- `-probe-kit` builds the Windows campaign kit ([Campaign kits](../README.md#campaign-kits)).
- Native Windows qualification is the W-0 rig and the W segments of the final campaign ([Windows campaign run](windows-campaign-run.md)).
- Native Linux `.04` was credited on 2026-12-01 by owner decision after two independent audits.
- Dated statements below describe their own checkpoints, including any that call `.04` uncredited or held.
- Tags such as `plan N1` or `plan 1.7a` in code comments name items of the project's private plans; the rules they mark are stated in full in this document.

The current event-sink, uinput and private X11 pad services require Linux. The acknowledgement validator uses only the saved payload, server and process facts. Windows controller qualification requires a supported device backend, bounded input and neutralization, and a verified single-owner policy. On Windows the `vigem-x360` backend drives one ViGEmBus X360 target (driver 1.21.442.0, from the 1.22.0 release setup) through the pinned ViGEmClient.dll (`windows.vigem_client` in the profile), served in process (no socket); it refuses a known controller consumer, any other controller and a different bus version, publishes `pad-device.json`, and ends every action neutral. It is not isolation: the single-owner policy keeps the pad to PCSX2. Windows STOP posts WM_CLOSE to the one visible unowned main window of the pinned class. When it cannot (none or several such windows), the cleanup record says why under `close_skipped` and STOP goes straight to the forced end; otherwise it waits until the last second (at most) before the deadline. A forced end ends the process through its held handle. The cleanup record then carries `forced_end: true`, and the stop step and the report carry `forced_end_unknown`, which lists what the forced end leaves unproven: always `PCSX2.ini` and `playtime.dat`, and `card` unless the flushed card still holds its last stable bytes (the previous postflush, or the verified source card in the first epoch). Any forced end, even one whose card is proven, makes the step UNKNOWN (its status, not REFUSED) and ends the run, because a next epoch would relaunch on a PCSX2.ini that may be cut short: a stop still publishes its remaining effects, no later epoch starts, the timing receipt is still published, and the run is INCOMPLETE, so it credits no criterion (`windows.02` included). Record admission and the resume-source evidence refuse a step or run with `forced_end_unknown`. Failure cleanup applies the same list to the card as read. A Windows launch block is judged on any platform (record admission, launch plans and the criteria verdict); a lifecycle run with it is refused off Windows before any side effect.
Windows testers can [run the file component check and return its reports](windows-file-check.md).

Card questions preserve the raw `headers.yesno` word. The UI reader separately records `yesno` with an effective `selection` and explicit `source`: a supported, visible `YesNo` widget with a cursor in0..1 takes precedence; otherwise the current header is the source. New prompt witnesses carry that same-read observation in `prompt_yesno`, including the widget snapshot when applicable. The saved-evidence verifier validates these facts before using the effective choice for overwrite credit. Historical witnesses that omit `prompt_yesno` retain their header-only contract.

An acknowledged file selection may repeat Circle at most five times while the current menu still points to the requested slot and no dialog has appeared. Cursor drift, a returned dialog, an expired transaction or an uncertain input acknowledgement prevents another selection. A fresh acknowledged selection resets its dialog/retry state. These rules are shared across platforms; they do not qualify native Windows or Linux runtime behavior.

`--probe-records bundle.json` reads one immutable bundle (maximum1MiB) and emits a deterministic linkage report. It rejects all other operation, input and write arguments. It never opens the paths claimed inside records, reads process memory or controls a runtime.

Import version1, `text-probe-legacy-2026-11-13`, pins `text_probe_run.py` source5439db31097c19d3b92969d5403c2c19dc3518cea4ed4c075df1a3830b8ef56f. This versions the offline import format, not a field in historical Python records. `testdata/probe-records.json` is the complete sanitized example and independent expected-case table. The legacy importer interprets paths in the bundle using the Linux producer’s slash syntax on every host. Current memory and capture admission validates paths using host-native rules.

A bundle contains project/working/run roots, a context, raw role records, five saved file observations (ISO, private card, source card, settings, BIOS), and process snapshots. Initial admission requires run/profile/config/owned roles. Cold admission adds previous_owned/request/ready ack; previous_ack is optional but must be linked if supplied. Full record digests and input order remain in the report, including opaque legacy diagnostic fields.

`boot_checkpoint` preserves source guard order and rejects replayed nonces. `outer_requested` recognizes the source caller's already-acknowledged matching tuple without a new transition. Decimal nonces must increase at boot but need not be contiguous or fit a machine integer. Cold epochs must change the PID/starttime pair; warm-reset semantics are outside this receipt slice.

Saved readonly/exclusive/path/hash/process observations are evidence claims, not proof of live ownership. Reports always declare `live_ownership:false`. No process signal, file/card/BIOS access, PINE, capture, runtime handover or gameplay acceptance follows. Missing/unsupported evidence is refused; existing Python and the independent card/timeline follower keep their production ownership.

`--probe-evidence bundle.json` accepts a bounded saved-evidence bundle (maximum4MiB), reuses record admission and emits deterministic comparison rows and checkpoint coverage. Fixed fields, narrative, ordered positional observations, code/capacity and full RGBA images preserve native slots, fingerprints and source evidence order. Warm/cold verification and changed progress must precede resumed coverage. Missing, SKIPPED and UNKNOWN observations retain reasons and never count as passing coverage. This remains an offline report, not a live observer or runtime controller.

Optional `frame_comparisons` rows select saved `capture_id` / `previous_capture_id` pairs for numerical analysis only. The report validates raw captures first, discards alpha as the current source RGB conversion does, then shares BICUBIC640x480→64x48 resizing and RGB3 stage hashes. Pair facts sum integer absolute channel differences and divide once by9216. Explicit missing-selected-predecessor rows return999 only after successful current normalization. Same run/session/epoch/PID/starttime/ISO/build/provenance and an earlier capture-array predecessor are required; equal event IDs remain valid source order.

Requests reuse the report256-comparison bound, require unique current IDs and cannot outnumber captures. Only referenced compact64x48 samples and hashes are cached. Unsupported reference PNG modes (anything beyond8-bit Gray/RGB/RGBA), resize-capacity failures or unavailable captures yield analysisUNKNOWN with no numerical sum/mean. Raw accepted capture links, report status and checkpoint requirements remain unchanged. Invalid references/order/identity refuse the request. Omitted requests add no JSON field, normalization work or changed saved-report output.

These numerical facts bind current `text_probe_run.py` b2bbad7a and the independent Pillow12.3 reference, separately from the archived5439 capture-import schema. They do not implement acquisition, JPEG encoding, retention selection, thresholds or native qualification. An empty predecessor is caller-selected absence, not proof of the first native/retained frame.

Ordinary acquisition keeps profile/receipt version1. It derives the role from the already hashed source-log slice, with no separate purpose field. The exact new Go event is `go-frame-capture` with positive `event_id`, explicit `checkpoint:0`, the matching `capture_id` and a valid existing source timestamp. The profile must also explicitly provide non-null zero. Missing/null zero, a different kind/ID/time or the reserved ordinary kind with a positive checkpoint refuses before lock creation, memory packets, GUIDE or output writes. Old positive checkpoint events retain their prior header-only parsing, including ignored extra field types. The shared log identity is `ProbeCaptureEvent`; positive checkpoint validation remains unchanged.

The `go-frame-only-v1` report cohort requires Go record admission and a nonempty one-to-one set of selected ordinary event IDs/capture IDs and receipts. Events are immutable selected log slices, with their original IDs, offsets and timestamps; gaps are permitted. They are not a relabelled complete session log. Members, checkpoint comparisons, story and resume data are absent in this scope. Actual event-map membership is mandatory, so missing/default zero cannot satisfy linkage. Accepted source receipts yield integrity-only `PASS`; unavailable attempts yield `UNKNOWN`. Checkpoints and covered areas remain empty, live ownership stays false, and visible limits exclude checkpoint/gameplay/native/retention coverage. Other cohorts retain the original zero-checkpoint `UNKNOWN` behavior. Optional frame mathematics can annotate the selected receipts.

This is a new Go input contract, not a claim that legacy ordinary captures emitted JSONL events. Historical CSV `kind=capture` continues to mean a selected JPEG. The collector still preserves original PNGs and enforces existing caps. Legacy successful input-PNG deletion, selected JPEG82 output, retention selection, last-selected health, cadence and all wait-loop hooks remain unimplemented. PNG-only retirement and native handover remain unaccepted.

The optional lifecycle `observe-frame` action uses the existing ready-state owner admission, then reads the source current-player selector (0..3) without requiring a save scenario. It publishes a unique `frame-<nonce>` capture ID before appending its ordinary event. The shared journal retains all IDs and byte offsets; checkpoint bundles select only checkpoint events, without renumbering. A directory identity recorded when the lifecycle creates `captures/` admits later ordinary and checkpoint files; receipt counts do not establish directory ownership. The shared report uses the actual receipt offset, including a first save after ordinary capture.

The capture memory plan includes the selector before and after acquisition with the existing player/tag reads. This is sampled integrity, not atomic correspondence between a screenshot and game state. A stable capture of a different player preserves its CAPTURED receipt and raw integrity report but leaves the lifecycle step UNKNOWN. A valid unavailable receipt produces a saved input bundle and UNKNOWN report with no image read. `Step.Evidence` identifies that input bundle, `Step.Capture` retains the receipt, and `Step.Checkpoint` stays absent. Failed ordinary observations enter the existing read-failure/unknown phase; they do not terminate the emulator automatically, and recovery still requires explicit stop and card proof. The collector caps count its PNG and receipt files, not the journal, effect receipts, input bundles or reports; these are not whole-session quotas.

The frame-policy foundations separate exact RGB normalization and fixed9216-byte pair differences from the report, preserving its mode/identity guards, explicit first999, unavailable outcomes and omitted-request outputs. Normalization consumes its owned decoded raster, drops alpha without compositing hidden RGB, and returns RGB640 plus the RGB64 sample and three hashes. The report releases RGB640 immediately; a managed JPEG consumer is not yet implemented.

The journal publisher checks the next all-event ordinal and the4MiB total before writing, including a first event. Parent-directory sync and exact file readback precede acknowledgement, and Bytes/Info/Events remain unchanged on failed acknowledgement. These are intentional new refusal/durability rules, beyond preserving valid event bytes and offsets. The focused tests cover guarded refusal without memory or disk advancement; partial-write and directory-sync failure injection are not proved. A partial write or uncertain sync is fatal/unknown, with no retry using the unacknowledged ordinal.

The internal managed collector argument is not a public CLI/JSON mode. All existing raw callers pass nil and retain their original PNG, receipt, UI requirements and output JSON. Managed calls require the exact ordinary event/checkpoint-zero identity and the ordered mode/story/week requests with one frame-tags decoder. Production requires Go owner/epoch admission; controlled tests reuse existing strict legacy admission with explicit synthetic provenance. No current-player or decoded-player requirement excludes title/loading/transition frames.

`ProbeFrameSample` contains normalized RGB640, the RGB64 sample and numerical facts. It is cleared on entry and populated only after the shared final guard chain, private-root/parent UID and0700 checks, exact single-link source identity/bytes, unlink and directory sync succeed. Only8-bit Gray/RGB/RGBA are qualified for normalization. A successful call returns SAMPLED/transient-rgb640, empty ImagePath and SnapshotPreserved:false; it skips raw two-file reservation and publication. If unlink succeeds but sync fails, SnapshotPreserved remains truthfully false while the carrier remains empty. This result is not a retained raw receipt accepted by saved capture reporting.

The internal ManagedFailure enum is excluded from JSON. Unverified memory/GUIDE errors and early lock/no-image/decode timeouts default to AUTHORITY, without parsing reason text or implying source-compatible retry. Verified normalization/native pixel capacity is RESOURCE; verified mode/tag-change observations and a late fully guarded timeout can be OBSERVATION. Authority checks precede that classification, and a known resource issue is not downgraded by a later timeout. Only the caller can reserve aggregate native/working bytes before invoking this primitive; native per-call caps are not whole-session quotas. No sampler, JPEG output/parity, retention selection, rotation or native managed run is implemented here.

## Experimental Linux frame sampling

The earlier capture and foundation descriptions above document their pre-sampler scope. The optional `frame_sampling` object on the existing lifecycle profile now requires explicit positive `max_run_seconds`, `max_retained_frames`, `max_managed_files`, `max_managed_bytes` and `max_journal_bytes` budgets. Omission keeps the ordinary raw capture route. This is an experimental Linux software increment. Windows probe support is planned under the current requirement, with no Windows API implemented or qualified by this increment.

These fields have no automatic defaults. The following validation bounds use
integer seconds, counts or bytes (KiB=2^10, MiB=2^20, GiB=2^30, TiB=2^40). They are
admission ceilings, not recommended settings or accepted owner resource limits.
The [lifecycle owner](../probe_lifecycle.go) validates these fields; the shared
[artifact accountant](../probe_artifact_budget.go) enforces observed/reserved exposure.

| Field | Unit | Inclusive validation range |
|---|---|---|
| `max_run_seconds` | seconds | 1 to 604,800 (seven days) |
| `max_retained_frames` | selected timeline plus checkpoint JPEG count | 1 to 1,048,576 |
| `max_managed_files` | all accounted managed files | 64 to 1,048,576 |
| `max_managed_bytes` | accounted observed/reserved artifact bytes | 128 MiB to 1 TiB |
| `max_journal_bytes` | event-journal bytes | 1 KiB to 1 GiB, and at most half `max_managed_bytes` |

Three optional fields tune the cadence. Omitted, each keeps the earlier behavior.

| Field | Unit | Range | Omitted |
|---|---|---|---|
| `capture_interval_ms` | milliseconds between capture attempts | 0 to 60,000 | 0: four seconds |
| `min_change` | mean channel change that selects a retained frame | 0 to 255 | 2 |
| `frames_per_part` | selected frames per `part-NNN/` folder, numbered by the global frame count | 0 to 65,536 | 0: frames in the root |

Reaching `max_retained_frames` ends sampling cleanly (`sampling_ended`); the
lifecycle continues, and a later checkpoint is still captured and journaled
but its frame is not retained. On Windows, `frame_sampling` above 30 h or 60,000
retained frames is refused (the owner campaign limits).

Artifact accounting in a frame run is incremental. A full walk of the run root
(the audit) runs every 10 s, at the start of an epoch, once at the start of
STOP, for rotation and stop-path native releases, and at the next call after
any known folder's modification or change time moves (that folder check runs
at most every 50 ms). Calls in between check only the paths they name, the
snapshot folders and the native files. A new `part-NNN/` folder
(every 200 frames with the example profile) therefore forces one audit. The
audit recounts the running exposure totals (a mismatch is fatal) and rehashes
`events.jsonl` and `frames.csv` against their writers' running hashes. An
in-place edit of an existing file is found at the next audit at the latest.
On Linux the immutability check compares size, modification time, mode and
inode change time. On Windows it compares the same facts read from one
handle, with the NTFS change time (FileBasicInfo); a difference in the change
time alone is rehashed against the committed whole-file hash, and a volume
without change times refuses.

A Windows process record carries `windows` (creation FILETIME, image facts,
assurance) and its `starttime` is that creation FILETIME. A Linux record omits
`windows`, so Linux records and profile facts hashes are byte-identical. A
Windows profile carries `windows` (the pinned main-window class and BIOS
companions) instead of `flatpak`.

Every name under the run root needs a claim, except under `profile/` (the
emulator's tree, where an exclusive owned file is admitted and charged) and
the snapshot folders. Files present before the budget, and `lifecycle.lock`,
are the baseline. An unclaimed name, a hard link, a file another user can
write, a non-regular file, a replaced inode, a changed immutable file or a
tampered `events.jsonl` or `frames.csv` (rules `append-*`) is refused once.
The refusal fails only a call that acts on that path; otherwise it is queued
and the next lifecycle drain turns it into the failure (an event that cannot
be published yet stays queued for the STOP drain): the run writes a `go-artifact-refusal` event (`rule`, `path`,
`size`, `mode`, `uid`, `mtime`, `ctime_ns`, `nlink` and `detected`, the type
read from the first 16 bytes of a regular file), puts the same facts in
`frame_sampling.failure`, charges the file and still finalizes. Each
`go-frame-health` event carries `artifact_audits`, `forced_audits` and
`longest_audit_ms`.

A watch with `go_policy.until_story` is a story campaign; see the
[README](../README.md#story-campaign-runs).

The request list also reserves stop/finalization capacity before ordinary work:
two files plus `2 * stop_effect_count + 2` files for every explicit stop request,
with 16 MiB reserved per file. The current stop table has two effects, so one stop
reserves eight files/128MiB. Both total caps must exceed the resulting reserve;
the 128 MiB validation minimum alone cannot admit that one-stop profile. This
reserve is unavailable to ordinary capture work. Budget selection therefore
requires the actual request/artifact footprint and explicit owner agreement.

Selected JPEGs, checkpoint JPEGs, CSV and journals remain preserved. Reaching a
duration, frame, file or byte cap refuses the affected sampling/publication work and keeps failed
or uncertain evidence/reservations; reserved finalization may remain available.
Pad shutdown supplies its exact inode only after checked unlink, parent sync
and confirmed absence. The serialized finalizer retires that matching socket
claim before writing cleanup evidence. Missing or replaced sockets without this
proof still refuse; zero-byte retirement does not clear unrelated overage.
This is not rolling deletion or automatic normal completion. Native capture,
stalled/partial behavior and the chosen resource/retention limits still need
owner-operated qualification; the software accounting is not a kernel quota.

One cooperative tick serves the existing lifecycle waits and action hook. The sampler run clock starts after the first owned-ready epoch admission and publication, with bootstrap governed by its separate profile deadlines. In-flight work can finish after the elapsed cap; enforcement occurs at cooperative ticks, not through a kernel timer. Each completed acquisition/publication attempt schedules its next attempt after four seconds, preserving the enclosing wait's deadline. Health and storage observations have separate clocks; free-space checks include the run root, snapshot root and card parent. Successful managed capture gaps exceeding120 seconds fail the sampler. A cold owned-ready epoch resets its comparison predecessor while run time, retained ordinals and budgets continue. These are source-defined software policies, not an accepted native soak or resource agreement.

An owned pause toggle inhibits ordinary F8 until fresh owned RUNNING status is verified. Its ACK alone cannot establish renderer progress. The overdue attempt remains pending for resume and is excluded from wake selection while inhibited; health, storage, run time and the120-second successful-capture gap remain enforced. The first-save route retains its resume, verified RUNNING, Save and checkpoint-capture authority checks.

Final completion also requires a successful capture in the final owned epoch. Lifetime captures from an earlier epoch cannot satisfy that condition. The same tick owner checks the final120-second capture gap after stop/flush and before saving the completed stop's frame facts. Its `final_capture_gap_seconds` observation is preserved for replay; a saved summary without that observation cannot establish final capture health. A health failure preserves the original failure reason and permits guarded owned cleanup. This does not change early missing-PNG, decode or lock failures into retryable observations: a GUIDE acknowledgement does not establish screenshot completion or rule out a late native file.

The shared managed capture owner normalizes a verified transient input to RGB640x480 and a64x48 comparison sample. Ordinary change metrics compare with the last successfully committed selected frame: mean channel change at least1 updates visual health and at least2 selects a retained frame; an absent predecessor has the explicit999 sentinel. Selected timeline output is nominal JPEG quality82 with `frames.csv`. Checkpoints bypass ordinary filtering and use nominal quality75 under `checkpoint-frames/`, with unique parent event/capture linkage, without changing the ordinary comparison or CSV baseline. The default encoder uses Go `image/jpeg` and reports `go-image-jpeg-unqualified`. The optional [Linux retained JPEG encoder](#linux-retained-jpeg-encoder) selects a pinned libjpeg-turbo deployment. Native acceptance compares exact JPEG bytes from the same source frame.

The existing exclusive writer now returns verified file facts and can use a caller-owned directory descriptor. The lifecycle wrapper owns reservation, parent-directory sync and budget commit. Journal creation uses the generic writer and one journal commit. Selected-frame state advances only after JPEG, CSV and event-journal acknowledgements. Failed or uncertain writes retain reservations and pending facts; no retry may silently replace a partial transaction. Verified managed tag-drift observation failures unlink their verified PNG under `capture.lock` and release the native slot (preventing unbounded `snaps/` growth during long runs), while other verified observation failures (such as an unsupported palette or cleanup deadline expiry) retain an accounted native input, and authority/resource failures remain fatal to the sampler. Managed success unlinks only its verified native input; the public raw capture operation retains its original PNG contract.

For a sampled lifecycle, `frames.max_run_seconds` covers the controller from CLI entry through owned cleanup. The controller reserves 5% of that duration for STOP, up to 30 seconds. The 600-second profile therefore stops admitting work at 570 seconds. A53b's last File observation through durable STOP took 14.52 seconds, including the final source rehash, TERM and card flush. Each admitted write retains its acknowledgement and the original STOP verifies the stable private card after exit. Blocking OS reads, syncs and reaping can overrun the limit. The controller reports an incomplete run if work expires or the total limit is reached.

The optional profile `wall_deadline` (RFC 3339 time) is the outer wall-clock deadline for one session, measured from CLI entry. It uses the same timing: the controller limit becomes the earlier of `max_run_seconds` and the whole seconds left before the deadline. When the wall deadline sets the limit, the STOP reserve is the full `min(30s, limit)`, and ordinary work also stops once the wall clock (without the monotonic reading, so host sleep counts) reaches the deadline minus that reserve. It also applies without frame sampling, where ordinary waits then stop at the cutoff instead of running to their own timeouts. A deadline more than 7 days after controller start is refused before any effect. A deadline that has already passed is admitted with no work window: only STOP and replay of already completed steps run. The deadline is not part of the profile facts hash (`profile_sha256`) or the timing receipt hash; `controller-timing.json` records it beside the hash, and a full replay takes `limit_seconds` and `stop_reserve_ns` from that receipt, so a later invocation with a new deadline still replays. A full replay never rewrites the receipt, with or without frame sampling. STOP and disposal are never cut short; lateness is reported as `overall_deadline_reached`.

The report's `controller_timing` measures the current invocation, including timing-receipt publication and lock release. `recorded_disposal_timing` measures the original invocation after pad and process cleanup, before that receipt is written. A replay restores the recorded disposal observation. A new-format replay reports INCOMPLETE with `original_return_timing_unknown` because the saved observation precedes receipt publication and lock release. Use the original returned report to qualify its full duration. Legacy replays retain their historical disposition. CLI report encoding, caller-side output synchronization and external display setup are outside the controller measurement.

Managed artifact accounting observes owned identities and reserves native/working exposure plus request-derived finalizer headroom. It is a conservative software ledger, not a kernel quota or a bound on unrelated processes and files. Storage is checked at initial, launch, periodic, JPEG and final boundaries. Cleanup publication failure must not prevent card flush once native exit and launcher reap are independently proven. Same-invocation repeated watch/cold execution is supported. A new invocation can restore an entirely completed summary without new sampling, but partial sampled continuation refuses rather than reconstructing a lossy predecessor.

Some capture failures are transient: a long run outlives them, they count as `capture_errors`, and only the 120 s successful-capture gap ends the run. They are a lock timeout, a PINE refusal of the pre-read (`probe memory read failed`), missing source frame tags, a failed backend connection, and a pre-read reply that missed its read deadline (`capture pre-read timed out`, matched on the wrapped deadline error, never on text alone). Each memory read uses its own connection, so a timed-out read leaves nothing half-read. A short reply without a timeout stays fatal, because it may be protocol corruption. The frame summary counts the timeouts (`pre_read_timeouts`) and the longest successful-capture gap that held one (`longest_timeout_gap_seconds`), both omitted when zero.

Controlled fixture children and synthetic peers are software evidence, not a real emulator run. Native capture/JPEG parity, complete stories, soak, owner policy and production handover remain unqualified.

## Offline previews, no additional criterion credit

`--probe-memory` adds saved typed-read decoding and an explicit read-only local transport. Independent saved records and owned synthetic peers verify packet fragmentation, unsigned scalar widths, bounded source decoders and stale/partial/malformed refusals. Saved replies are framed by the same `exchangeProbeFrame` as live ones: a reply cut short is refused "incomplete probe packet: EOF" (no byte of a read) or "...: unexpected EOF", a wrong length field or a trailing byte "unexpected probe packet length", and a failed status "probe memory read failed" (checked before trailing bytes). A saved replay may carry `recorded_requests`, one per read, compared byte for byte with the requests it sends ("replayed request differs from the recorded request"); a live bundle may not carry them. Any bundle may name `image_sha256`, which must equal the admitted session's ISO hash ("probe memory plan image differs from the session image", refused before any packet) and is copied to the report. The native comparison is the `diagnostic-03` campaign segment. Historical v4 guards fail on the retained current source; its zero landing bytes do not establish installation or ownership.

`--probe-capture` adds one serialized transaction against an explicit backend, reusing typed reads and linking the original PNG, decoded UI, source log and checkpoint. The offline tests cover one GUIDE pulse, source-lock and capture deadlines, ambiguity, cross-session changes, bounded capacity and failure preservation. Pure reporting preserves accepted original-image links and explicit unavailable outcomes. This preview has no native capture/stalled comparison, owner-agreed retention/resource policy or Pillow resize/JPEG equivalence. The original PNG is the supported artifact.

Existing Python remains the sole production story controller. No current runtime descriptor or native command is recommended here. A future native window requires the owner's completed three-story sequence and verified cleanup, fresh process/session/build guards, and separate release. These previews leave `.03` and `.04` uncredited.

The first `--probe-lifecycle` preview covers initial private-profile setup, owned-ready, same-child warm, distinct-child cold with post-exit card stability, and safe stop. Shared process guards and framed transport retain the typed-reader contract. The Go pad backend has source-bound Linux event layouts and an explicit half-close protocol used by its owned clients. Tests use gated controlled children, local peers and an event sink; no actual emulator or input device is qualified. Durable pending/completed receipts prevent replay, and failed readiness still permits identity-checked cleanup of the established child.

The lifecycle profile optionally declares `pad_backend`: omitted/empty and `event-sink` retain the offline default; `uinput` selects the existing Linux amd64 device owner. Unsupported declarations fail before locks or receipts. Native preparation requires the fixed PCSX2 SDL3 positional contract from official commit `e4af1c424451c6b65c5c387404315cef77e9901b`, with per-button settings in `profiles/probe/pad-layout.json`. It requires SDL enabled, Pad1 DualShock2, both multitaps disabled and Pad2 through Pad8 NotConnected. Face buttons, shoulders, D-pad and positive triggers must match exactly. Guide is reserved for Screenshot, LeftStick for TogglePause and RightStick for ResetVM. All other nonempty controller/macro/hotkey consumers, enabled input sources and extra SDL consumers are refused; optional unbound entries may be empty. Duplicate keys, including empty-first duplicates, and native case aliases are refused before private profile copies. Legacy A/B/X/Y aliases need device-dependent SDL migration and are not accepted.

Sequences compare effective backends across every profile before any effect. Saved-owner profiles retain their literal backend declaration in the existing identity hash; unsupported declarations are refused. Offline tests stop native preparation at a precreated profile directory, before the pad/device/child actions. This validates configuration and reachability only. Installed PCSX2 identity/compatibility, actual SDL-0 association, button/hat/axis calibration, Guide capture, pause/reset and exclusive input consumption remain unqualified. Native execution, handover and criterion credit remain held.

Confirmed exit now has one shared meaning: the process observer wraps `os.ErrProcessDone` only for a prior identity with absent stat or matching PID/starttime in terminal state. Missing setup roots, reused identities, malformed/permission failures and later command/executable failures remain ordinary refusals. Live memory/UI/capture readers reject every error; the sequence owner accepts stopped disposal only with the explicit exit sentinel. Direct-child `Wait4` remains unchanged.

The optional `flatpak` profile preserves `program` as the emulator artifact authority and separately pins `launcher`, bounded `launcher_args`, explicit `project_root`, expected `runtime_argv0`, optional source portal `iso_alias` and same-stem `bios_companions`. Real approved argument prefixes are empty. The planner fixes the application, ISO/profile grants, batch/datapath/log flags and ordering; the expected runtime argv0 is an observation fact and is never appended as an application argument. Literal profile hashes remain unchanged by validation.

Prelaunch refuses any live source PCSX2 candidate, including foreign native processes, and bounds the Flatpak instance query to the source10s. Adoption requires one exact newly created native build/argv/birth identity, independent of the wrapper kernel image. Namespace PINE derives from the exact emulator's bounded environment through `/proc/<pid>/root`; the existing peer PID/UID guard remains. Real display/audio environment is inherited unchanged. Four complete startup directory lines must match the private data root before readonly epoch log/metadata snapshots admit reads; empty or partial active logs wait within the original deadline.

Optional `flatpak.pine_slot` selects a bounded stock PINE slot (1..65535).
Omission preserves28011; explicit28011 also uses `pcsx2.sock`. Other slots use
`pcsx2.sock.<decimal-slot>`, under the actual owned child's observed runtime
directory. Private INI preparation, saved admission and subsequent kernel checks
bind the same declared slot. This follows the [stock2.8.2 implementation](https://github.com/PCSX2/pcsx2/blob/v2.8.2/pcsx2/PINE.cpp#L280-L297).
It neither overrides XDG_RUNTIME_DIR nor weakens peer credentials or authorizes
concurrent/native execution. Private keyboard/display qualification is separate.

One termination owner signals native identities only through Linux-amd64 pidfds, refuses synthetic facts and unsupported stable signaling, and proves native exit separately from direct-launcher reaping. Ambiguous candidates are retained and never signaled. Flush requires both facts with no unresolved writer. Bootstrap failure cleanup applies only before durable readiness; later recoverable observation failures retain explicit stop/resume behavior. Explicit stop can finish partial cleanup from established launch authority.

### Abnormal-exit fault (`--probe-fault`)

The lifecycle crash scenario needs a real abnormal exit of the owned native emulator. `--probe-fault <request.json>` takes `{"version":1,"profile":{path,size,sha256},"epoch":N}`. It pins the exact lifecycle profile the running controller uses (with the controller's default deadlines, so `stop_timeout_ms` 0 means 10000) and names its startup epoch. It refuses with no signal in these cases:

| Check | Refusal |
| --- | --- |
| Profile is an owned Flatpak profile with an absolute root and 64-hex ISO and program hashes; the root is a private owned directory | profile or root refusal |
| No `startup-epoch-(N+1).json` exists | `fault epoch is not the current startup epoch` |
| `startup-epoch-N.json` opens through the root anchor without following symlinks, is regular, owner-only and owned by the caller | `fault startup receipt must be a private regular file` |
| No other fault holds that receipt (it stays flocked for the whole call) | `another fault already holds this startup receipt` |
| Receipt epoch, session, identity fields, private-profile `-datapath`, build and ISO match the profile | named refusal per field |
| `lifecycle.lock` is held by another process (a shared nonblocking flock must fail) | `fault requires a running lifecycle controller` |
| A completed step of epoch N carries this receipt's hash and the profile facts hash | `no completed step of this profile names the fault startup receipt` |
| The newest pending effect receipt is an unfinished `watch-progress` (no step or effect completion and nothing after it). The check runs again immediately before the signal, so a STOP the controller has already made durable refuses; one that starts after that last check is not excluded | `fault requires the controller's newest effect to be watch-progress` |
| The private working card is readable | card refusal |

It then calls the shared `stopProbeProcess` with SIGKILL. That opens a pidfd first and revalidates the start ticks, argv, executable identity and hash, environment hash and PINE socket against `/proc`, and refuses if SIGKILL or SIGTERM is already pending in `SigPnd` or `ShdPnd`. It then repeats the controller and phase checks as the last step before the send. It sends at most one signal through the pidfd, then waits for POLLIN on the pidfd up to `stop_timeout_ms`. There is no numeric-PID fallback. A zombie, reaped or reused target, or an ESRCH at send, reports "exited before signal" with nothing sent, so a repeated request cannot signal again. The command never reaps, flushes or writes under the runtime root. The running controller detects the exit on its next process observation (a `watch` becomes UNKNOWN), and its own STOP records `exited_before_stop`, reaps the launcher and flushes the card before any bounded `recover`. The report gives the proved identity and the card hash before the signal. `signal` is set only when the kernel accepted the signal. `exit_confirmed_at` is set only when the exit was seen; an error wrapping "owned native exit remains unconfirmed" comes with `signal` SIGKILL and no exit time.

Controlled known-PID tests cover split lifetimes, namespace reads with correct/wrong peer credentials, graceful flush, controller-loss noflush and remaining-launcher reaping. Literal offline tables cover mapping, saved identity, startup prefix and synthetic selector refusals. Full lifecycle Flatpak/global discovery and actual startup production remain unexecuted: a fake CLI alone would still require inspecting unrelated protected host processes. Neither Flatpak `ps` PID nor `child-pid` is the native application identity. No native/device/version/slot/Guide/pause-reset/resource/retention or handover acceptance follows.

The current offline batch adds guarded pause/resume, bounded watch/recovery/attempt/skip policy and source-bound saved-resume linkage. Recovery consumes its failure eligibility; qualified resume preserves the entire cadence prefix on ordinary watches. Shared pure decoding and checkpoint cadence retain the original reader's admission rules. Cadence matches an independent CPython reference within the explicit uint64/count bounds, with no product Python dependency.

A later invocation on the same root is a continuation. Before any request runs, `rebuildProbeLifecycleRoot` rebuilds its recovery state from the root alone: every step completion receipt and pending effect receipt in nonce order, and every `cleanup-epoch-*.json`. A completed stop sets the phase to stopped with its flushed card; a completed recover clears the read-only failure; the attempt count is the largest any completed step carries, so deleting a spent recover's receipts does not refund it; any other durable step leaves the phase unknown, so only a stop is admitted. An unfinished watch or frame read is the read-only failure a recover may follow; any other unfinished effect (and an unfinished Windows stop) makes recovery ambiguous. A forced end, in a completed stop or a cleanup record, or an unreadable cleanup record, refuses every launch on the root for good. The requests must carry every durable nonce, in nonce order. The continuation is refused as a whole, with no step run, when it leaves one out or reorders them, when two durable nonces share an ordinal, when a completed receipt belongs to another profile, when a pending receipt is not this session's effect for its own nonce, action, segment and request hash, or when a startup receipt is newer than the rebuilt epoch.

Saved artifacts and card restoration into a fresh owned root/epoch are not actual Continue, restored gameplay or a `.06` scenario producer. Native device/profile/material acceptance, owner resource/soak/retention agreement, `.03` diagnostic/native qualification and `.04` native/derivative gaps remain held. Go policy caps are explicit, not a claimed legacy24-skip cap or automatic-restart default. No native command or handover is supplied here; `.05` remains uncredited.

A Go story run can also be the saved-facts source (evidence `source_schema` `probe-evidence-go-v1`, cohort `go-story-checkpoints-v1`). The receipt names only the `run` (the source's lifecycle report) and `card` artifacts. There is no sequence, event stream or screenshot role, and legacy-only receipt fields must be absent. The evidence file must be byte-identical to the accepting `restore` step's `evidence` record: the loader compares its size and SHA-256 with that record, then sets `resume` and `loaded_run` itself. The qualifier refuses:

- a source that is not a passing story checkpoint run, or a run that is not COMPLETED or names another session or ISO;
- a first step other than `initial`, any step with `resume_evidence_sha256`, and any replayed or non-COMPLETED step;
- any step but the final `stop` after the accepting `restore`, a STOP epoch other than the evidence epoch, and a STOP card that differs from the checkpoint's `cold-load` card or the receipt card;
- accepted checkpoints other than exactly 1..N, a schedule that is not the restore's N+1 uncalibrated draws, and a slot, owner or state that differs from the last `save-complete` of checkpoint N.

The resumed run continues with draw N+2. The source's seed and calibration are not in its lifecycle report: the receipt supplies the seed, and a calibrated schedule is refused only because its draws differ.

The guarded saved-card lifecycle extends a qualified `resume` without treating
its archived fingerprint as current RAM. Set `resume` to the pinned receipt and
evidence under a readonly source root, keep the admitted seed, use a different
session and fresh private destination, and supply the existing `scenario`
glyphmap/read bounds. The admitted resume receipt owns the native file index
(including index0/File1); the first-Save recipe's default File2 does not override it.
The private backend also admits the existing `pause` and `unpause` operations.

| Operation | Required current evidence and behavior |
| --- | --- |
| `load-saved` | Follows durable `resume`, `recover`, `warm` or `cold` for the same current owner. After `resume` or `recover` it is a boot Load; a recover clears earlier warm, cold and restore facts. Drives Continue, preview of the declared file,40 successful250ms dwell reads, acknowledged selection and the exact numbered Load confirmation. Then it waits without input for supported Move and checks the complete saved fingerprint, human actor and other controls. Boot Load establishes current saved context; only actual warm/cold transitions can establish their respective reload facts. |
| `select-saved-file` | Requires that current restored context. Rechecks the full payload before navigation, reaches Data/Save FILE and the declared selection, then stops without confirming Save. Every dialog is refused. |
| `restore-saved` | Requires both real warm and cold Load verification in this lineage. Reuses Data MAIN validation, the single original-control write with ACK/readback, and bounded changed advancement. |

A typical preservation sequence is `resume → pause → unpause → load-saved →
select-saved-file → warm → load-saved → cold → load-saved → restore-saved → stop`.
Warm reset requires the selected Save FILE state and stable private card; cold
requires exact old-process disposal, flush and a newly verified epoch. Source
card bytes remain readonly, and the private card must preserve the admitted hash
through these saved lifecycle operations and stop. Load refuses premature or
wrong-file questions and Create, Creating, Overwrite and Save prompts; the
existing actual Save operation retains its separate confirmation contract.

Each completed saved operation links its own `nonce.saved-lifecycle.json` receipt
to the current session, epoch, native identity, admitted source, full observed
payload, declared native file and before/after card hashes. It does not set
`saveCompleted`, create a checkpoint or substitute archival facts for a new Save,
paired `.06` captures or native acceptance. Native lifecycle, crash/recovery,
resource-policy and preservation qualification still require actual owned-run
evidence; adding these routes alone earns no criterion credit.

The first `.06` offline producer now drives a controlled fake VM through board, Data MAIN and Save to nondefault File2 (selection index1, separate from hardware card Slot1). Source-bound UI acquisition shares the observer, framing and pure decoder; it preserves public read limits. Named private Write8/readback, genuine Go-produced record linkage, actual original-PNG capture and full player fingerprints feed the existing `.02` report. Tests retain the qualified Move tuple after unpause and distinguish busy500ms from other nonready250ms source dwell.

For that first-Save source epoch, save and capture evidence are positive, while its actual full checkpoint stays **UNKNOWN** with no passing coverage until paired warm/cold verification and changed advancement exist. Continue, restored gameplay, broader scenarios/stories, native/device acceptance, owner resource/soak limits and handover remain held. This is original PNG only, without Pillow/JPEG equivalence.

The reviewed paired extension now produces one complete **offline** checkpoint PASS through actual controlled File2 Save/Continue/warm+cold Load, complete fingerprints, guarded original-control restoration, changed progress and seven linked captures. Quiescence follows explicit Go/test policy, not claimed source/native timing parity. This adds no criterion credit or native/device/three-story/broader-cohort/owner-policy/handover acceptance.

The reviewed NewGame/preparation extension infers a nonzero human actor, performs the guarded intro handoff and board takeover, then prepares an unseen tutorial through real controlled Save/Load. The flag is initialized before the exact help image is captured and reread; one acknowledgement changes no record bytes. Final resave and the ordinary pair yield the exact independent17-event/10-capture report PASS. Image construction waits without input until source readiness; ordinary-load image refusal stays intact. This remains offline software, not native gameplay, three sequential stories, broader cohorts, owner-agreed unattended bounds or handover.

Current `newgame` completes after verified COM boot handoff, not board acquisition.
`scenario` and `prepare-scenario` start a fresh, once-only bounded
`scenario.wait_timeout_ms` watch. The wait that opens a held acquisition reads the internal `board-turn`
projection of `readProbeUI`: the headers, the 20 board AI queue words
(`board_ai_ready`) and the 4 tutorial-flag bytes, with no player records or Move
widget. For `prepare-scenario` (preparation-only), a candidate needs the eligible
headers with cursor 0, the AI menu producer installed and a current player whose
tutorial bit is clear, so CPU turns and the movement phase cost no pause. A
preparation wait that sees only CPU-owned ready boards ends with "board acquisition
wait saw no uninitialized human turn" and the last tutorial flags unless earlier
paused-candidate skips were already recorded, in which case the deadline reason
preserves those skips.

For `scenario`, acquisition uses pre-emptive turn-boundary takeover when the action
includes `wait-human-board`: any `mode == 0x1b0` board with an initialized player
other than `current` (chosen clockwise from `(current+1)%4` with tutorial bit 0
set) is eligible to pause without requiring `board_handle == 1`, `board_options == 5`,
`board_cursor == 0`, `board_ai_ready`, or a `Move` widget on the current COM player's
board. After `takeover-control` flips that target player from `1..3` to `0` and
`toggle-pause`/`status-running` resumes the VM (with ordinary frame capture
re-enabled), `wait-human-board` polls under its own `scenario.wait_timeout_ms`
deadline until the target player's turn opens the 5-option `Move` menu as human
(`control == 0`, other 3 controls unchanged). Two consecutive reads showing a
non-5-option board menu (`board_handle == 1` and `board_options != 5`) or deadline
expiry fail closed as `UNKNOWN` with no blind COM restore. A `scenario` following a
completed `newgame` with `boot-handoff` strips the 7-effect `handoff-human` prefix
even without a story recipe, enabling the 9-step direct `bundle-s0` recipe
(`initial`, `newgame`, `scenario`, `warm-load`, `load`, `cold-load`, `load`,
`restore`, `stop`) alongside the 12-step preparation recipe. The pause tap is 50 ms
(60 of 60 registered on step15 under load, as many as 100 ms). Other waits keep the
`headers-only` projection. A candidate authorizes the existing owned pause, then
full UI acquisition validates the paused board before takeover. A known prewrite
candidate miss uses checked resume before retrying within the same deadline;
ambiguous pause, ownership or write outcomes stop. The separate Save transaction
clock starts after held acquisition (and resets after `wait-human-board` validates
the human `Move` board); frontend and whole-run sampler bounds do not reset.

Saved reports retain the exact historical action vectors in
`lifecycle-actions.json#saved_effect_vectors` (`pre-held-acquisition-v1`,
`held-acquisition-v2`, and `held-acquisition-v2-stripped`). Only the internal saved
consumer accepts those complete vectors; live consumers require the exact current
vector. Partial or superset matches never qualify producer completion. This purpose
is not a CLI option or record-schema field, and header candidates earn no held-UI
or native criterion credit.

Startup selection retains the frozen Python ready-to-CIRCLE contract for the
complete normalized registry0x488780 slot1 checking message. The sole partial
glyph exception requires movie mode588, widget0/source0x5358a0, flags1/kind0/page0,
an idle card tuple, one active widget and only its out-of-range-pointer warning.
The early widget scan refuses that exact unsupported message in a different
context before movie/title fallback input. Unsupported evidence remains intact;
the decoder and all other unsupported or destructive prompt refusals are unchanged.
Ready1 uses the existing CIRCLE acknowledgement/release path; unready or supported
empty construction waits250ms and rereads. The600-attempt bound, newgame maximum20m
front-end and Continue150s deadline are unchanged. R5 verified the prior cache
fix, readiness and owned stop but ended at this classifier; the new exception
still needs a separately admitted native run, with no save/checkpoint credit yet.

The reviewed `--probe-sequence` prototype composes three immutable recipes through the same lifecycle owner. Controlled creation, overwrite and alternating File1/File2 saves produce four independent checkpoint memberships across three runs, with story50 terminal observations and verified cleanup/postflush before synthetic card carry. The test card is GOPCARD1, not a PS2 card format. Selected `randint(0,0)` calibration consumes actual generator draws; normal cadence defaults remain unchanged. No native stories, broader producer coverage, owner resource/soak agreement or handover is accepted.

The optional lifecycle `observe-storage` action now acquires one source-qualified fixed field through two ordered Read64 replies and the existing memory decoder/report comparator. Registry wording and recipe/glyph facts remain canonical inputs; actual bytes and their hash-linked memory evidence are acquired. This is a non-atomic storage observation, not displayed UI or installed-RAM attestation. The exact83cb input guard and portable controlled tests are separate. A fixed comparison may PASS while the report without checkpoints remains UNKNOWN. Native/owner gates remain unchanged.

The lifecycle `observe-diagnostic` action is the L-03 oracle read, allowed only in a `diagnostic-03` segment (spec load refuses it elsewhere) and only with a scenario glyph map and a zone policy. It reopens the pinned ISO with the same identity and full-hash check as the storage rows, requires its hash to be the embedded hook recipe's `output_sha256` and the scenario glyph map to be the recipe's pinned glyph map, plans the recipe without a source image (one edit per recipe entry, else refused) and reads the edits back from the ISO one at a time: each must be "already patched", and the first that is not ends the step "hook image words differ from the recipe: <edit>: <state>". It then reads the guards and zone words (one u32 read each, ascending, IDs `0x%08x`) through the typed reader, every word but the rising counter guarded at the recipe's hook word, versioned by the recipe's hash and bound to the session's ISO hash (`image_sha256`, refused before any packet when it differs). The report is written as `diagnostic-<nonce>.memory.json` and pinned as the step's evidence. The saved framing, `recorded_requests` and `image_sha256` rules are those of `--probe-memory` (see "Offline previews" above).

The `refuse-read-image` and `refuse-read-stale` actions are request-level refusals, as lifecycle D: they write no effect receipt, artifact or event, and leave the report INCOMPLETE. Each replays the admission of the last completed `observe-diagnostic` step (`go-records-<nonce>.json`) with a diagnostic plan: `refuse-read-image` binds it to the recipe's `source_sha256` (the release image), so the image guard refuses it; `refuse-read-stale` runs after a `cold` relaunch with the session image, so the reader's process check refuses the old identity before it dials. The step is REFUSED with "other image read refused: " or "stale session read refused: " and the reader's error when that error is one `probeDiagnosticRefusals` lists for the host (Linux: the image guard; "probe runtime process stat unavailable: os: process already finished" or "probe runtime process identity is stale", never the bare stat refusal. Windows: the image guard; "Windows process handle unavailable: OpenProcess: The parameter is incorrect." or "Windows process creation identity changed"; access denied and localised messages are known residuals), UNKNOWN "refused for a cause outside the <platform> refusal table: ..." for any other error, UNKNOWN "no diagnostic admission to replay" without a completed oracle read, and COMPLETED "a stale or other-image read was admitted" if the read succeeds, which the segment expect FAILs. "No packet sent" rests on both refusals coming before the PINE dial; the PINE side is not observed. Spec load also requires a `diagnostic-03` segment's scenario glyph map to be the hook recipe's pinned glyph map, so a wrong one is refused before a native run.

One source-bound stored narrative row (registry0x4755f0, current83cb26B/END24) now uses explicit stream decoding in the existing storage action. Shared controls retain ordered tokens and literal prefix syntax; A000 expansion remains opaque, and the existing narrow normalizer compares only the stored wording. Fixed16B decoding is unchanged. Complete raw acquisition survives a subsequent grammar refusal without comparison PASS, as asserted before ordinary test cleanup; removed TempDir outputs are not independently rehashable. This non-atomic stored-body proof supplies no widget, actor/name expansion, native or checkpoint credit.

The one-row stored grid (registry0x47ea90) reuses unchanged stream decoding and the existing positional comparator. Nine4-word cells retain glyph/SPACE positions and END; registry labels supply Expected, acquired tokens supply Actual. Static pen X/Y remain separate source evidence, never acquired coordinates. The non-atomic74B observation adds no native/UI/fit/script/checkpoint credit. Raw refusal assertions precede ordinary TempDir cleanup.

The capacity observation reuses strict read-only `inspect` from the lifecycle owner. Acquired13-word facts derive configured loader/translation capacity; independently inspected serialized bytes derive artifact nonzero extent and the shared aligned append cursor. Runtime allocation and usage remain UNKNOWN, and zero tail implies no ownership. Ordinary consumer gates and all planning/apply/write refusals are retained; there is no new public CLI dispatch. Source/hash qualification remains caller duty. Historical SUBST comparisons remain separate.

One approved mini_g02 native-asset artifact now supplies actual fullRGBA and rawCLUT through the existing ISO/CMB/texture owners, with strict current8772 index/source/selector checks. Expected geometry/pixels/palette come from independent approvedPNG/native-envelope facts. Standard byte-array/base64 fields coexist exclusively with historical hex, keeping full byte equality and the same4MiB complete-bundle bound. Known failures remain FAIL when evidence is missing; case aliases cannot bypass representation exclusivity. A matching artifact row leaves overallUNKNOWN and zero checkpoints, without installed-RAM/UI/display/nativeCLUT-link or fullcriterion credit.
### Private X11 first-save qualification route

Linux builds with CGO and `-tags nativex11` can select `pad_backend: "private-x11"`.
The optional SDK uses `pkg-config` packages `xcb`, `xcb-res`, `xcb-xinput`,
`xcb-xtest` and `x11`; the default build refuses this backend before effects.
R3 completed native private-pad setup and emulator launch; its log reached game
boot, but Go readiness, keys, F8 and capture remained unqualified.
R4 subsequently completed Go readiness and retained its first ordinary sampled
F8 witness. Native qualification is the final campaign's (rows `.05`, `.06`); this paragraph records the R3 and R4 checkpoints.

`private_x11` pins `display`, `authority` (path/size/SHA256), `server_program`
(path/size/SHA256) and `server` (the actual Xephyr PID/start/argv observation).
The exact server argv is `Xephyr :N -screen 1024x768 -auth AUTH -nolisten tcp
-no-host-grab -noreset`. The display must differ from the controller's host
display. This fresh Flatpak profile requires a nondefault PINE slot. Warm/cold,
qualified saved resume and explicitly budgeted recovery use the existing lifecycle
contracts alongside the first-save route; their native qualification is the final campaign's (rows `.05`, `.06`).
Loading a copied card alone does not bypass the same-run scenario save condition.

The pinned PCSX2 2.8.2 Flatpak needs `UI.SettingsVersion=1`. Private preparation
inserts a genuinely missing key into its generated INI, preserving the verified
seed and other bytes/line endings. Explicit supported version1 remains identical;
blank, unsupported or ambiguous version keys refuse before profile creation.
The prepare effect records the generated INI's acknowledged writer size/hash;
the original seed identity remains separate. At sampled Flatpak launch, the
exact prepared INI and its private parent pass to a bounded native writer role.
PCSX2 saves through `PCSX2.ini.XXXXXX` and atomic rename. Stable exclusive0600
readback must preserve every prepared section/key/value, including empty bindings;
only `UI.MainWindowGeometry`, `UI.MainWindowState` and
`GameListTableView.HeaderState` may be added. Case aliases and foreign keys refuse.
The destination and one concurrent six-alphanumeric save temporary each reserve
one file/one MiB before launch. A live temporary uses that slot once; every
observed disappeared temporary retains its measured high-water exposure until
the bounded run ends, so repeated saves can exhaust the configured cap.
Unstable reads, preexisting staging files and changed parent authority refuse.
This is a cooperative exact-path contract, not proof of which process wrote an
inode. Other native pins, immutable outputs and screenshot baselines stay strict.
R3's prior INI guard and cascading socket publication refusal are preserved
historical failures. R4 recorded its actual prepared writer digest and admitted
the normalized runtime INI through readiness and the first ordinary sample.

Sampled Flatpak launch also reserves exactly `vulkan_shaders.bin`,
`vulkan_shaders.idx` and `vulkan_pipelines.bin` below the prepared private cache
parent. PCSX2 2.8.2 appends shader/index records and truncates pipeline data in
place. Each existing native reservation precharges16MiB (48MiB together), which
is not a per-file limit; observed high-water bytes and the total run cap remain
authoritative. Birth requires an owned exclusive regular file under the saved0700
parent. Same-inode append/truncate is admitted; sockets, directories, replaced
parents/inodes and changes to unrelated siblings refuse. Invalid-cache rebuilding
that deletes/recreates an already pinned file remains refused. No renderer/cache
setting is changed. R4's cache refusal and resulting stop-publication cascade stay
historical evidence; the new exact grants still need a separately admitted native run.

The 16 MiB reserve does not cap the emulator log. A log that grows past it is
charged at its true measured size against `frames.max_managed_bytes`, never
hidden. A Go run writes about 250 B/s of PINE connect lines plus 497 B per frame,
which projects to about 58 MB for a 30 h, 60,000-frame soak. The example
campaign cap is 32 GiB, so that log is about 0.2% of it; the family contract
value is 2 GiB.

Before launch, the authenticated private-server connection disables the exact
Xephyr physical keyboard/mouse forwarders. Setup binds their distinct IDs by
keyboard/mouse role only after both change from enabled attached slaves to
disabled floating slaves with attachment zero, as Xserver21.1.24 requires.
The service retains those two IDs outside immutable profile configuration;
every later press/release and cleanup verifies the same IDs/names/state and the
enabled canonical master/XTEST hierarchy. Reordered inventories do not change
roles; replaced, re-enabled or foreign devices refuse. Failed partial setup
publishes no IDs and leaves server state unqualified for retry. A bounded private-server grab
fences XRes local-client PID/focus verification and XTEST delivery. The server
must share the controller's PID namespace, and the focused client must be the
freshly verified owned emulator. These checks do not grab or inject the host
display. Cancellation interrupts SDK I/O and releases the private server grab;
held keys receive a separately bounded release attempt before native disposal.
Primary and release failures both remain failures.

The shared layout binds CROSS/X, CIRCLE/C, START/Return, UP/Up, DOWN/Down,
L3/TogglePause/F6 and logical GUIDE/Screenshot/F8. SDL and mouse sources are
disabled, other pads are disconnected, and extra/folded duplicate consumers refuse.
Only a requested reset effect adds the recipe-bound R3/ResetVM/Keyboard/F7
supplement to the private device plan and generated INI; other routes leave reset
unbound. Its committed `pad-device.json` writer identity/hash is required even
without frame sampling. The seven-key base layout and its capture SHA stay
unchanged. This is no general keyboard mapper; the existing input parser/hold/ack
owner serves both transports. `emitProbeX11` retains the service-owned pair of
forwarder IDs for setup, effects and cleanup.

Cold/recovery transitions release keys against the old bound native target before
clearing that target for the epoch gap. The service/socket survives only a proved
eligible transition; a new target binds after its completed boot evidence is
durable. Final stop releases/cancels the service and disposes owned processes.
Sampled cold transitions preserve final-epoch capture and accounting requirements.
After prior native/launcher disposal, `emulog.txt` rotates to an exclusive
`emulog-epoch-N.txt` through the pinned parent with no replacement. Stable
inode/hash readback, directory sync and archive high-water accounting must succeed
before the live log reservation can accept a new inode. No copy/unlink or overwrite
fallback exists. Linux amd64 renames with `renameat2` without replace, Windows
with `FileRenameInfo` without replace (`probe_artifact_windows.go`
`renameProbeArtifact`, commits 6a4d9c2 and 7968650), and other Linux
architectures refuse. These contracts add no native lifecycle,
Windows, save/checkpoint or milestone acceptance.

Private capture receipts explicitly name `trigger_backend: "private-x11"`, pin
the Go layout bytes, and retain an `x11_effect` acknowledgement with its capture
ID, private display/auth/server, XRes window/client PID and native identity.
Live acquisition and saved reporting use the same pure ACK admission gate.
This is an F8 key-release acknowledgement, not screenshot completion; the
existing bounded PNG transaction, PINE peer, epoch/log/root guards and source
positive-checkpoint save conditions still apply. Legacy SDL receipt fields,
source pins and command/ACK semantics remain unchanged.
### Optional first ordinary raw witness

`frame_sampling.retain_first_raw_witness` defaults to false. When enabled, only
the first selected ordinary frame in the whole run also writes
`f0001.source.png` and `f0001.source.json`. Cold epochs do not reset the existing
run-wide selected count. The PNG is the exact bounded input buffer used by that
managed acquisition, transferred only after its final guards and durable native
snapshot unlink. It is not another capture, a hardlink or a snapshot-directory
copy. The sidecar preserves the complete original SAMPLED/transient-rgb640
receipt, including empty ImagePath and SnapshotPreserved:false.

After the existing PendingJPEG marker, the publisher reserves both files before
their guarded writes (PNG at most16MiB, receipt at most4MiB). The acknowledged
ordinary Q82 event links both canonical paths, SHA256 values and sizes to its
source capture/event/session/epoch, tags, normalization hashes and JPEG. Failure
keeps the transaction partial and conservatively charged; another frame cannot
retry or replace that first witness. The default native unlink and file outputs
remain unchanged when the option is false. Positive Q75 checkpoints are separate.

Saved `ProbeCaptureObservation` may supply `witness_event` (the actual retained
journal slice/offset) and `witness_jpeg_hex` alongside its existing typed receipt
and original `image_hex`. Only one opted-in first-ordinal SAMPLED witness is
accepted in the ordinary cohort. Its canonical sidecar digest, exact three-tag
observations, source and selected events, PNG and actual Q82 JPEG must agree.
The selected acknowledgement must immediately follow the exact parent log line
in both event ID and byte offset. The saved memory owner revalidates the actual
u16/u16/u8 source request/reply packets against the admitted executable build.
The verifier normalizes that PNG and reproduces the exact Q82 JPEG using the
encoder in the admitted profile. It checks the event codec before encoding and
compares the full JPEG bytes. Existing profiles without a JPEG selector replay
through Go `image/jpeg` on machines without the Linux encoder.
The existing4MiB total saved-bundle limit still applies and may refuse a large
witness payload. No UI from a different image is attached; positive CAPTURED
save receipts retain their own typed UI/log/outcome requirements.

### Linux retained JPEG encoder

On Linux amd64, set `frame_sampling.jpeg_encoder` to the following object to
publish ordinary Q82 and checkpoint Q75 JPEGs with the verified host encoder.
The three values are recorded in the hashed profile. Each retained event
records the preset, quality and final JPEG digest.

```json
{
  "preset": "libjpeg-turbo-3.1.4.1-linux-amd64-rgb420-islow-v1",
  "executable_sha256": "de1adff48542ced283eb494824f7c7e616b7bb39b2272f7aca4244b185c5ca7a",
  "library_sha256": "0421434efe730cbb8fda42085ca8f30f2d57e6c0e7e2421706836c6c4425ebad"
}
```

Both live publication and saved replay use the system KDE Platform 6.10
deployment `d0d8f7888350e93c0e6d009d79c5b143f6f6dde09de28ff93a7dc8a14a848c16`.
Go verifies the installed cjpeg and libjpeg artifacts before passing a 640×480 RGB
raster to cjpeg with 4:2:0 sampling and integer slow DCT. An unavailable package
or unrecognized identity returns an error. The historical Go profile is selected
by omitting `jpeg_encoder`.

For Windows packaging, ship and pin the Windows cjpeg executable and its actual
libjpeg dependency in a trusted release location. Bind those identities to a
distinct supported preset, preserve legacy replay, and verify identical Pillow
Q82 and Q75 bytes on a Windows machine before enabling it. A real Save checkpoint
must still bind its own native source PNG and retained JPEG.

### Campaign segment tags

A campaign run declares its segment in the lifecycle profile: `"segment": {"id", "kind", "platform"}`. `profiles/probe/criteria.json` maps each `<platform>/<kind>` to the roadmap criteria that segment gives evidence for, and each `<platform>/<event kind>` the controller writes to extra ids (all empty today). The segment is part of the profile facts hash. The controller refuses a platform other than the host's, or a kind missing from the map, before any lock, receipt or launch.

A tagged run stamps every `events.jsonl` line, effect receipt and step (complete receipt and stdout report) with `segment` and `criteria`. The journal builds its per-event-kind tag bytes once, with `json.Marshal` of the tag values, and splices `,"segment":…,"criteria":…` before each event's closing brace; callers never supply the tags. An event kind missing from the map carries the segment kind's ids only; the criteria verdict fails closed on it. Untagged runs write the same bytes as before.

`--probe-evidence` admits tags all or nothing: every event names the same segment, its kind is in the map for the recorded platform, and its sorted `criteria` equal the map's union for that segment and event kind. Record admission (`admitProbeRecords`) does not read the tags.

### Segment checks and the criteria verdict

`probe_segment_checks.go` holds the one set of segment checks the campaign scheduler and the verdict both call (`checkProbeSegment`, a switch on the segment kind). Each step is compared with its expected status and reason prefix:

- The kinds with a fixed recipe have their request order pinned in `probeSegmentOperations` (the .05 Part 4 scenarios, the Part 2 S0 recipe, the .06 smoke, and the two cohort forms).
- The .05 scenarios D, B and C have their expect pinned in `probeSegmentExpect`. A spec may repeat that expect but never change it. C's watch reason is left to the C check, which refuses an empty reason and the reasons that are not an exit (the stall, the skip budget, a checkpoint prefix difference, a failed re-flip write, the controller cutoff), because the exit reason comes from whichever read sees the exit first.
- The refused capture is `initial`, one `refuse-capture`, `stop`, with its expect pinned too: the capture ends UNKNOWN with "ordinary frame is unavailable:" and the stop completes (the owner's "keep fatal"). Every other kind expects every step COMPLETED and refuses an `expect` at spec load.
- A step that never ran, or an UNKNOWN where another status was expected, makes the segment UNKNOWN. Any other mismatch makes it FAIL, including a wrong reason on an expected UNKNOWN. FAIL beats UNKNOWN.
- Lifecycle B is the one exception the .05 packet sets: a watch that ends COMPLETED with OBSERVED, or a `load-saved` that ends UNKNOWN, leaves B UNKNOWN, and every later mismatch is its consequence, also UNKNOWN.
- A blocked segment is UNKNOWN. A halt before the segment ran (disk floor, display start, image refused at run time) is UNKNOWN with the halt reason; a halt the segment caused is FAIL.
- A kind without an encoded check is UNKNOWN: no check, no credit.

| Kind | Check |
| --- | --- |
| every lifecycle kind | when every step ran and matched its expect, the report `status` is `COMPLETED` for an all-COMPLETED expect and `INCOMPLETE` otherwise (else FAIL; a mismatched step is judged by its own reason). `checkLifecycleCommon`, on both platforms: no step and no run-level `forced_end_unknown` (cleanup included; a forced end means STOP was not graceful, and only the Windows termination path writes it), no `frame_sampling.failure`, no `interruption` and no `controller_timing_publication_error` (`original_return_timing_unknown` is a replay-only fact and is not judged); no `recover` step in a kind whose pinned recipe has none (the campaign allows only the recoveries of the .05 scenarios B and C; the spec check refuses it at load); no controller error; Flatpak startup receipts on `-datapath <root>/profile` with the pinned program hash; every input role, the program and the pad layout equal their pins; sources unchanged; no residual process or socket; no work cutoff or overall deadline, and for `lifecycle-a/b/c/d` a limit of at most 400 s |
| `lifecycle-a`, `-d`, `-b`, `-c` | the .05 packet Part 5 rows; C compares the fault's `exit_confirmed_at` with the `at` time recorded inside stop's first pending receipt |
| `bundle-s0` | the Part 2 S0 recipe, no frame sampling, no recovery budget |
| `bundle-s0b` | the bundle qualifier reports `QUALIFIED_SAVED_FACTS` and the next interval |
| `story` | `checkProbeStory`: every step COMPLETED, the finish checkpoint passes and replays to a report bound to the profile's session and ISO, the last cleanup receipt of the stop's epoch records the native exit and the reaped launcher (the scheduler and the story sequence also observe the stopped process itself), and the private card (one link) equals stop's hash |
| `smoke` | .06 packet 5.1 (initial, frame, `dismiss-notice`, warm, frame, cold, frame, stop): `dismiss-notice` waits for the boot Multitap notice (mode 608), taps Cross and waits for the intro movie (588); in a smoke segment, warm then resets from a boot width (608 or 588) after the card-quiet wait and counts the reset only after the reboot's cleared mode word (0) is read and a boot width follows (measured on step15: every reset reads 0 for 5.9 to 8.7 s, no screen change without a reset does), tolerating the VM status 2 the reset reports for up to 0.9 s; every other segment, cold-load included, keeps the saved-card UI (0x2e0) or board (0x1b0) rule. Every frame report linked to the session and its epoch, warm and cold in different epochs, the card unchanged (a graceful STOP is the common row's forced-end rule); on Windows (W-1) the smoke also carries its rig's preflight pin, whose `profile_sha256` must equal the hash of the profile the smoke ran (UNKNOWN without it). The spec makes it depend on the rig (W-0), whose native test run carries the refusals. The PINE tuple match is enforced at connection, not recorded per session |
| `cohort` | .06 packet 5.2: the run names its storage row, the storage read passes its single row and replays to the same session-bound report, only the image row takes a frame, the card unchanged |
| `soak` | port packet gate 4 rules 1 to 6 (no recover step, by the common row's recovery rule); rule 2 also needs the newgame step's `boot-handoff` effect (control 1 written with readback). Rule 5 for the 60,000-frame cap (bounds accepted by the owner on 2026-12-07): 43,000 to 60,000 frames after the COM handoff (story column at least 1), a mean gap of at most 2.5 s, and a late mean gap at most 10 percent above the early one. A gap is the difference between two consecutive frame times; the mean gap is the whole span over the number of gaps; the early and late means are taken over the first and the last tenth of the gaps (the frame count divided by 10, rounded down). A value exactly on a bound passes and each broken bound is a FAIL, on Linux and Windows alike; so is a time column that goes back anywhere in `frames.csv`, or that does not advance at all over those frames. A soak profile with another frame cap, such as a rehearsal soak, is UNKNOWN for rule 5. Each listed frame must be a regular file of 1 B to 16 MiB, neither it nor its part folder a link, and the file read must be the one checked. Accepted residual: on Linux a frame swapped for a FIFO between the Lstat and the open makes that open wait (SameFile refuses it once it returns); it needs someone writing to the root while the verdict reads it. Rule 3 binds the frames to the pinned journal: `frames.csv` must equal its pin (no `frames.csv` is UNKNOWN), and row i must be the i-th `go-frame-retained` event (the same `jpeg` name, `t` to two decimals, mode, story and week), with as many events as rows; a journal line that does not decode, or a non-checkpoint `go-frame-retained` event (`checkpoint` 0) with no `jpeg_sha256` ("the journal has a retained frame event with no hash"), is UNKNOWN. The rows must equal the report's `frame_sampling.selected_commits` and the `go-checkpoint-jpeg` events its `checkpoint_commits` (a report without a frame summary FAILs), so the length credit counts verified frames: a passing soak is credited for length when it ran 30 h or retained 60,000 frames, checkpoints included (see Criteria below). Every frame is read whole on both systems and must hash to its event's `jpeg_sha256`; on Linux its header is then decoded from those bytes. Rule 6 reads every emulator log the lifecycle wrote, `profile/emulog.txt` and each `profile/emulog-epoch-N.txt` (N a decimal epoch from 0; the Flatpak and the Windows launch both pass `-logfile <root>/profile/emulog.txt`), in one streaming pass that checks the log against its pin: a log of another size or hash FAILs ("changed after it was pinned"), a soak without a live log is UNKNOWN, and a line over 1 MiB is UNKNOWN. The rest of the log is hashed before a scanner error is read, so a replaced log whose new bytes hold a line over 1 MiB still reads as changed after it was pinned (FAIL), not as unreadable. A line FAILs when it is one of seven fault messages read from the PCSX2 v2.8.2 binary, with or without its timestamp and indentation: `TLB Miss, pc=0x... addr=0x... [`, `Address Error, addr=0x`, `Bus Error, addr=0x`, `Jump to unmapped recLUT page (PC: 0x`, `cpuTlbMiss pc:`, `cpuException: Status.EXL = 1 cause ` and `*PCSX2* FIX ME: Level 2 cpuException`; the reason gives the count and the first line. Benign lines such as `EE/iR5900 Recompiler Reset` do not match. A new pinned emulator build means reading these strings again. The settings contract refuses `[Logging] EnableTimestamps` other than `true`. On Windows (windows.06) every frame also passes the decode check; a frame is blank when its luma standard deviation is at most 4 or 90 percent of its pixels lie within 8 luma levels of the median (both provisional, re-measured on real Windows frames in the rehearsal); a blank span runs from the last frame with content to the next one (or the end) and must not exceed 120 s. The uniform count and longest span are reported |
| `refused-capture` | the pinned journal holds exactly `open`, `applied`, `restored` for the one `refuse-capture` step on one snaps folder under the run root (`restored` is journaled only after the restore confirmed the folder private again, so a copied root is never re-inspected; a restriction that was not applied journals `apply-failed` and never `restored`), the capture took no frame, the card unchanged |
| `rig` | at least 40 GiB free and no residual process. On Windows (W-0) also: the pinned preflight (`<id>.preflight.json`, run on the run-time profile of the smoke that depends on the rig) is PASS on Windows with every item of the Windows preflight list and the ViGEm pair, each check PASS, and each owner_confirm item named in the owner's `owner-confirm.json` (`{"version": 1, "confirmed": [names]}`, pinned; an unnamed item is UNKNOWN, a name that is not an owner item FAIL); the native test binary hash equals the segment's `test_binary` pin. The scheduler reads the binary (at most 64 MiB; the binary is 30 to 40 MB), checks that pin and that it is a PE file, copies it into the root (`<id>.test.exe`, pinned in the entry's evidence so the verdict re-hashes it), and runs that copy itself, re-hashed before each run, from the kit's `tests` folder with `-test.v=test2json` and a fixed environment, and pins each output (`<id>.native-tests.txt`, `<id>.scale-test.txt`). The runs are bounded (`-test.timeout` 30m and 4h). A binary still running 10 minutes past its timeout is killed, one that prints more than 64 MiB is killed at once, and one that prints nothing is refused; each leaves its output unpinned, the rig UNKNOWN and the campaign halted. A binary that exits 0 while a leftover child process still holds the output pipe is waited for 10 s more and then counts, with a note in `test_run_notes`; the verdict shows each note as a reason, and on a `final` root it leaves the rig UNKNOWN (a clean rig leaves no process behind), while a rehearsal only reports it. The copy must be pinned exactly once at `<root>/<id>.test.exe` with the hash and size of the spec's `test_binary`: a missing copy is UNKNOWN, another or a second one FAIL. Only framed result lines count. Each run must end in PASS and run only its required tests: the eight W-0 native tests, each with its known count of passing first-level subtests (deeper subtests are not counted), and TestProbeCampaignScale with `DOKAPON_CAMPAIGN_SCALE_FRAMES=60000`, logging `frames=60000`. A fail is sticky, any skip fails, and both runs must log `test binary sha256=` with the pinned hash. A run stopped by its timeout is UNKNOWN, unless what it did print already fails: a required test that failed or skipped, a test that is not required, or a required line with another value. Missing evidence is UNKNOWN. Accepted residuals: the copy can change between its re-hash and the start of the run (the root is private and the copy read-only, and the scale test logs the hash of the executable that actually runs); and a parent test that hangs hides its subtests' FAIL lines, which test2json prints only when the parent finishes, so such a run shows only the timeout (UNKNOWN) |
| `diagnostic-03` | the recipe `initial, newgame, watch, observe-diagnostic, refuse-read-image, cold, refuse-read-stale, stop` with steps 5 and 7 expected REFUSED ("other image read refused", "stale session read refused"); the watch zone clean with the counter above 0, the first compared counter read, the pinned zone battery, the card; the oracle reads from the memory report of the last completed `observe-diagnostic` step (UNKNOWN when there is none) (`judgeProbeDiagnosticReads`): the pinned file equals the step's report, which is `owned_go`, process-guarded, bound to the session, the epoch, the hook image (`image_sha256` equal to `iso_sha256`) the embedded recipe hash, the reader source and the program build, and named `diagnostic-<nonce>.memory.json` for its own `observe-diagnostic` step (each failing term named in the FAIL), covers exactly the guards and zone words in ascending order with u32 reads, holds every non-rising zone word, and reads the counter above 0 and not below the watch's last read (a reader cross-check). The native refusals: neither refusal step has effects or a memory report, each cause is in `probeDiagnosticRefusals` for the segment's platform (else FAIL naming the platform's table), a completed `cold` between the oracle read and the stale read gave a new process at a higher epoch, and the stop ended that process; a refusal step not REFUSED, no `cold` before the stale read, or a `cold` that did not complete leaves the rule UNKNOWN. The truncated-packet replay: the read's packets, replayed through the saved reader under its `go-records-<nonce>.json` admission (whose hash the report pins) and the plan the step built, give the same observations and decoded values, and each packet cut at every read boundary of the framing (`probeReplayCuts`: empty, inside the length, length only, status only, one byte short, a partial packet with its own length field, one byte long), the others whole, is refused with its exact text and no report; a missing or other admission, one this host cannot admit, or one whose own nonce, epoch or ISO hash is not that of the last completed owned step before the read (the step the lifecycle builds the admission from), the read's epoch and the session image, leaves it UNKNOWN. The segment passes only when every leg passes |

`--probe-criteria-verdict <root> [<root>]` reads one campaign root per platform: its `sequence.pending.json` and `campaign-index.jsonl`. It judges the roots where they are now: recorded paths are absolute, as they were on the machine that ran the campaign, and each one under the recorded root is moved under the root's current location (`localPath`), so a Windows root copied back can be judged on Linux, and nothing is read from the live host. Saved Go records (the typed-read admissions the oracle replay and the cohort evidence replay use) are judged by the lexical path rules of the platform their profile's segment tag names (`probeRecordedPaths`): a Windows root keeps its drive letter and backslashes and is admitted on Linux, and a root whose form does not match its platform is refused. It refuses when:

- a spec does not load or pins another criteria map;
- an index output no longer matches its hash (outputs read whole, such as the journal, are bounded by 128 MiB, which the spec check also sets as the most `frames.max_journal_bytes` may be; evidence pins are checked by a streaming hash, so a large emulator log is never loaded);
- the index names a segment the spec lacks;
- an entry was written for another spec (its `spec_sha256` is not the root's `sequence.pending.json`), so a rehearsal index cannot be relabelled final;
- one root's entries were written by different controllers (executable hash and VCS revision), or two final roots were built from different or modified revisions (their executable hashes differ by platform; for two rehearsal roots it is a gate reason on both instead);
- the two roots pin different game images (release or hook image): both platforms run the same images;
- the roots mix a rehearsal and a final campaign;
- a `final` root's controller has no clean VCS revision, or its `program_sha256` is not in the criteria map's `emulators` list (the PCSX2 2.8.2 Windows `pcsx2-qt.exe`); a rehearsal root instead fails its credit gate (below);
- an index line follows, in spec order, a line marked `stop_after` (whatever the line order);
- a `final` root has a line marked `stop_after`: only a rehearsal may stop early.
- a journal holds an event kind, or an empty kind, missing from the map.

Otherwise each segment is re-checked from its pinned outputs. Its status is the worse of the recomputed and the recorded status, with the reasons sorted. The segment also fails when:

- the run-time profile differs from the spec segment beyond the scheduler's fields (segment tag, card, resume, seed, private display);
- it does not pin the campaign image (the hook image for `diagnostic-03`);
- a carried story card is not the pinned carry of the story before it, equal to that story's stopped card;
- a skipped segment names a dependency that passed, or a run segment's dependency did not pass;
- a step, receipt or journal line lacks the segment's tags (mis-tagged event ids are listed).
- a startup or cleanup receipt in the run root, or for a soak its `frames.csv` or an emulator log (`profile/emulog.txt`, `profile/emulog-epoch-N.txt`), is not pinned in the index entry.
- for a Windows rig, its index owner confirmations differ from the pinned `owner-confirm.json` at the campaign root, or the entry pins another or a second `owner-confirm.json`.
- for a Windows rig, the entry pins its test binary copy (`<root>/<id>.test.exe`) with another hash or size than the spec's `test_binary`, or pins it twice (no copy at all is UNKNOWN).

A kind that writes events without a pinned journal is UNKNOWN.

Criteria: a criterion FAILs when a final segment serving it failed. It PASSes only when every serving segment passed and the passing final segments meet its `required` evidence in the criteria map: counts per kind (a bundle assembly or rig counts without a lifecycle report), one passing story per recipe, one passing cohort per storage row, and a soak that reached either the 30 h or the 60,000-frame cap. The soak length rule reads two report fields, and either suffices: `controller_timing.elapsed_ns` of at least `min_seconds` (108,000 s, 30 h), or `frame_sampling.selected_commits` plus `checkpoint_commits` of at least `min_frames` (60,000), both numbers from the soak requirement in `profiles/probe/criteria.json`. The sum is what the retained-frame cap counts, and the soak check passes only when both counts equal the rows and checkpoint events it verified, so the frame bound counts verified frames. Length is not gate 4 rule 5: the length counts every retained frame, while rule 5 counts the frames after the COM handoff (43,000 to 60,000), so a 30 h soak with too few frames after the handoff still FAILs rule 5. Otherwise it is UNKNOWN with the first missing item.

Rehearsal credit (the `rehearsal-1h` event). Segments are judged first and credited second. Each rehearsal root then passes a gate, or credits nothing: every spec segment has an index line, no line is marked `stop_after` or `halt`, no segment FAILed, every segment but a soak or story PASSed, `program_sha256` is in `emulators`, and the controller revision is clean (two rehearsal roots also share it). A root that fails the gate marks every segment `non_credit` and records `none: <first reason>` as its `credit`; each root is gated on its own, so a Linux root that fails does not stop the Windows root from crediting. In a root that passes, the soak and story segments stay `non_credit`. A criterion then PASSes only from its `rehearsal_required` entries in the criteria map; a criterion without them (`.06`, `windows.08`) is UNKNOWN, held for the full campaign (soak or stories). The map loader refuses a `rehearsal_required` entry that is a soak or story, or that is not one of the criterion's own `required` entries, and any on a criterion that needs stories. The soak legs of `windows.01`, `.02` and `.06` are judged by the `windows.08` soak. The tripwire leg reads every segment, `non_credit` ones too, so a zone trip anywhere still FAILs `.03` and `windows.05`. The kit lets a rehearsal soak declare as little as 3,600 s of `max_run_seconds` (`probeRehearsalSoakSeconds`); the verdict credits length only from the measured `elapsed_ns` or verified frames, and a rehearsal soak never credits. Which image a 1 h credit needs is a ledger rule: `.03`, `.05`, `windows.05` and `windows.07` take it only from a root on the frozen images, `windows.01` to `.04` and `.06` from any image.

The verdict JSON carries its `event` (`campaign` or `rehearsal-1h`), an overall `status` (the worst criterion status; a `rehearsal-1h` verdict is never PASS, as its held rows stay UNKNOWN) and, per root, the sha256 of `sequence.pending.json` and `campaign-index.jsonl` as read and its `credit` (`campaign`, `rehearsal-1h` or `none: <reason>`).

Freeze checklist. Each item below must be re-measured on real Windows frames from the rehearsal campaign (`purpose: rehearsal`) and then kept or changed in code before the freeze:

- must re-measure: the `windows.06` 90 percent blank rule, a frame is blank when 90 percent of its pixels lie within 8 luma levels of the median (`probeFrameBlankShare`, `probeFrameBlankBand` in `probe_frame_criterion.go`);
- must re-measure: the `windows.06` deviation rule, a frame is blank when its luma standard deviation is at most 4 (`probeFrameMinLumaDeviation`).

### Campaign scheduler (`go-probe-sequence-v2`)

`-probe-sequence` runs a version 2 spec as a campaign; version 1 specs keep the three-story sequence. `-stop-after <id>` ends a rehearsal campaign cleanly after that segment (see `STOPPED` below). A v2 spec has these fields:

| Field | Meaning |
| --- | --- |
| `version`, `source_format` | 2 and `go-probe-sequence-v2` |
| `root` | the campaign root (absolute for the spec's platform) |
| `platform` | `linux` or `windows` |
| `purpose` | `final` for campaign credit, `rehearsal` for the 1 h credit of the rows with `rehearsal_required` (see the verdict) |
| `criteria_sha256` | the sha256 of the criteria map it was written against |
| `program_sha256` | the emulator every lifecycle segment pins |
| `release_image_sha256`, `hook_image_sha256` | the release image, and the optional `.03` hook image |
| `guarded` | files whose hash must not change (for example the global emulator settings) |
| `segments` | up to 64 entries: `id`, `kind`, `profile`, `depends_on`, `expect`, `display`, and for a Windows rig `test_binary` |

Spec load refuses, before any effect:

- a kind missing from the criteria map for the platform, a repeated id, or a dependency that is not an earlier segment;
- a `test_binary` on anything but a Windows rig, a Windows rig without one, or a Windows smoke that does not depend on the rig;
- a profile with another emulator than `program_sha256`;
- a hook image pinned by any kind other than `diagnostic-03`, or a `diagnostic-03` segment without it (R1); any other lifecycle segment must pin the release image;
- an `expect` that changes a pinned one or appears on a kind that takes none;
- a `refuse-capture` request outside a `refused-capture` segment;
- an S0b assembly that does not depend on exactly one `bundle-s0`, or a `.05` scenario that does not depend on an S0b assembly or that carries its own resume or seed;
- a story that depends on a story but names its own card (its card is the carry, so it must leave the card empty);
- stories out of the built-in order: `first-create` from a named card, then `new-game-overwrite` carrying from it, then `alternate-slots` carrying from that;
- a story that repeats the recipe of an earlier story (checked after the order rule, so a story out of order keeps that refusal): the campaign runs no story reruns;
- a `frames.max_journal_bytes` above 128 MiB, the most the verdict reads of the journal and `frames.csv`;
- a `recover` request or a nonzero `max_recoveries` on a kind whose pinned recipe has no recover (only `lifecycle-b` and `lifecycle-c` have one, the recoveries of the .05 scenarios); a profile without a policy has a zero budget;
- a private-x11 pad without a `display` entry (or with a server of its own), a lease below the kind's minimum (S0 4 h, A/B/C/D 1 h), a display reused after its teardown, or segments sharing a display that declare it differently.
- on a fresh campaign (no `campaign-index.jsonl` yet), a lifecycle segment root that does not exist or is not empty. The owner makes each root by hand, private and empty, so a reused rehearsal root cannot replay its receipts as a continuation.

Run option refusals, also before any effect: `-stop-after` with a version 1 spec, with a `final` spec, naming a segment the spec lacks, or naming the last segment.

Segments run in order on the locked root. A segment whose dependency did not PASS is skipped and recorded UNKNOWN (`blocked`); independent segments continue. Each lifecycle segment runs from its completed run-time profile (`<id>.profile.json`: the segment tag, a story card carried from the story it depends on, the S0b resume and seed, the private display), and writes `<id>.stdout.json`.

- For `lifecycle-c` the scheduler waits for the first watch-progress pending receipt of that watch. It parses the receipt and checks its nonce, session, segment and request hash, then sends `--probe-fault` for the newest startup epoch and pins `<id>.fault.json`.
- A passing story publishes its stopped card as `carry-<id>.ps2` (one link, equal to stop's hash) and pins it as the index `carry`.
- S0b writes `run.json`, `card.ps2`, `resume-evidence.json` and `resume-receipt.json` into `<root>/<id>/` from the S0 run, taking only the checkpoint 1 save facts, and pins the qualifier report `<id>.qualifier.json`.

`campaign-index.jsonl` gets one line per segment with these fields:

| Field | Meaning |
| --- | --- |
| `version`, `segment` | 1 and the segment tag |
| `spec_sha256` | the sha256 of the `sequence.pending.json` the segment ran under |
| `verdict` | the segment status (`PASS`, `FAIL` or `UNKNOWN`) and its reasons |
| `profile`, `report`, `journal`, `receipts`, `fault`, `qualifier`, `preflight`, `native_tests`, `scale_test` | the pinned outputs |
| `evidence` | the startup receipts, storage evidence and step evidence the checks read |
| `carry` | a passing story's carried card |
| `controller` | the controller executable hash, VCS revision and modified flag |
| `run` | the source and guarded file hashes before and after, the residue after the segment (on Linux: every PCSX2 process, and every Flatpak launcher or bwrap process whose argv names the PCSX2 app id, each with pid, name and argv; every listening PINE socket; the root's pad and peer sockets), free disk, and the scheduler-only facts (`blocked`, `halt`, `halt_before_run`, `stop_after`, `fault_error`) |

A halt stops the machine with status `HALTED`: a rig failure, free disk below 40 GiB, a residual emulator process or socket, a changed source or guarded file, the game image refused at run time, a display that fails to start or tear down, or a lost root. Segments after a halt get no line and stay UNKNOWN in the verdict. The run report status is otherwise the worst segment status. The residue scan reuses the lifecycle's process selector, with no build or argument filter.

`-stop-after <id>` ends a rehearsal with status `STOPPED`. The named segment runs (or is blocked) as usual, its residue and source hashes are checked and its display is torn down, and its line carries `stop_after`. A halt on that segment still gives `HALTED`. The report reason names the segments not run; they get no line, and the verdict gives each one UNKNOWN "segment did not run: the run stopped after <id> (-stop-after)". The `STOPPED` status hides any earlier FAIL, so read `segments` for each segment's own status. The root keeps the full spec as `sequence.pending.json`, so it can never continue: the next practice step needs a fresh root.

The scheduler starts a private Xephyr with the one command the launch planner also admits (`probeXephyrArgv`), exactly as the .05 packet step 3 does (`timeout --foreground` with the lease, `prlimit`, `nice -n 19`), and checks the server identity. It shares the server across consecutive segments that name the same display and pass. It restarts the server after any segment that did not pass, and stops it after the last segment or the `-stop-after` segment. Pad backends may differ per segment. `vigem-x360` is accepted on Windows only; the Linux pad services refuse where they are unavailable.
