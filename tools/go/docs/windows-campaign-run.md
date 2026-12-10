# Run the Windows campaign

This guide covers the Windows half of the final campaign: its Windows segments, from the W-0 rig to the W-SOAK soak, as the campaign spec in the kit lists them. It runs on the owner's Windows x64 PC, in the owner's normal, non-elevated account. The supplied `dokapon-windows-campaign.zip` needs no Go installation and no SDK. Linux judges the result after the run (step 10).

The bundle's profiles and spec pin the exact paths below. Use them as written. If a path has to change, the spec has to be rebuilt.

| Path | Holds |
| --- | --- |
| `C:\Dokapon\kit` | the unpacked bundle |
| `C:\Dokapon\pcsx2` | the pinned PCSX2 build (`pcsx2-qt.exe`) |
| `C:\Dokapon\inputs` | the game image and BIOS, copied from the owner's Linux machine |
| `C:\Dokapon\runs` | campaign roots, one per run |
| `C:\Dokapon\logs` | the scheduled task's output |

## 1. Prepare the PC

Do these once, as the owner. Administrator rights are needed only where a step says so. The controller itself always runs non-elevated.

- Put `C:\Dokapon` on an NTFS drive outside OneDrive, with at least 40 GiB free.
- **Power:** keep the PC on AC power. Set sleep and hibernate on AC to Never. Turn off the screen saver lock and any machine inactivity limit, so the session is never locked.
- **Updates and Defender:** pause Windows Update for longer than the campaign. Add a Defender exclusion for `C:\Dokapon\runs`; this needs administrator rights.
- **Crash dialogs:** set `HKCU\Software\Microsoft\Windows\Windows Error Reporting` value `DontShowUI` (DWORD) to `1`, so a crash never waits for a click.
- **Controllers:** unplug every real game controller. Quit Steam, DS4Windows, DSX and reWASD. The preflight refuses while any of them is running, but it only knows these image names.
- **PCSX2:** check that PCSX2 Settings, Interface, Pause on focus loss is off (`PauseOnFocusLoss = false` in PCSX2.ini). PCSX2 2.8.2 has no separate background input option; W-1's pad action proves the pad is read while PCSX2 is not focused.

The preflight (step 6) checks all of these. It never changes a setting.

## 2. Install ViGEmBus and check its version

The virtual pad needs the ViGEmBus driver from the official ViGEmBus 1.22.0 release setup, `ViGEmBus_1.22.0_x64_x86_arm64.exe` from the nefarius/ViGEmBus GitHub release v1.22.0 (signed by Nefarius Software Solutions e.U.). That setup carries driver `ViGEmBus.sys` 1.21.442.0 (its INF says `DriverVer = 08/30/2022,1.21.442.0`), so the driver version is 1.21.442.0, not 1.22.0. Install it with the setup named in the bundle's `vigem\PROVENANCE.md` (administrator rights). First check the setup file's hash. It must be `89220A7865076B342892F98865F3499FB7C4CFD673159E89D352C360FD014C6A`, the one recorded there:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\ViGEmBus_1.22.0_x64_x86_arm64.exe'
```

After installing, read the numeric driver file version back. It must print `1.21.442.0`:

```powershell
(Get-Item "$env:SystemRoot\System32\drivers\ViGEmBus.sys").VersionInfo.FileVersionRaw.ToString()
```

The preflight reads the same numeric version fields (not the free-text `FileVersion` string, which can differ) and fails on any other version.

## 3. Unpack the bundle and check the client DLL

Save the ZIP in `C:\Dokapon`. Open Windows PowerShell there and paste this block. Replace `<zip sha256>` with the hash sent with the ZIP.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $zip = Get-Item -LiteralPath 'C:\Dokapon\dokapon-windows-campaign.zip'
    if ((Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash -ne '<zip sha256>') {
        throw 'ZIP checksum mismatch. Request a fresh copy of the supplied file.'
    }
    if (Test-Path -LiteralPath 'C:\Dokapon\kit') { throw 'C:\Dokapon\kit already exists. Move it away first.' }
    Expand-Archive -LiteralPath $zip.FullName -DestinationPath 'C:\Dokapon\kit'
    Push-Location -LiteralPath 'C:\Dokapon\kit'
    try {
        Get-Content -LiteralPath '.\SHA256SUMS.txt' | ForEach-Object {
            $hash, $name = $_ -split '\s+\*?', 2
            if ((Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash -ne $hash) { throw "Hash mismatch: $name" }
        }
        Write-Host 'Every bundle file matches SHA256SUMS.txt'
    }
    finally {
        Pop-Location
    }
}
```

`vigem\ViGEmClient.dll` is built from the archived ViGEmClient source. `vigem\PROVENANCE.md` records the commit, the build host, the toolchain, the flags and the hash. Its licence files sit beside it: `LICENSE-ViGEmBus.txt`, `LICENSE-ViGEmClient.txt` and `NOTICE-ViGEmClient.txt`, which records the copyright line the DLL and its sources carry. Check that the DLL hash matches both of these:

- the hash in `PROVENANCE.md`;
- the `vigem_client` `sha256` in every profile under `profiles\`.

The controller hashes the DLL again each time it opens it, and refuses a different file.

## 4. Create the run root

Each campaign run gets a fresh root. The root must belong to the owner and grant access only to the owner, SYSTEM and Administrators. Anything else makes the controller refuse it as foreign. Create it with the name the spec pins: `windows-final` for the final campaign, `windows-rehearsal` for a rehearsal. The commands in this guide show the final name; for a rehearsal, use `windows-rehearsal` in its place (also in steps 6, 7 and 9):

```powershell
$root = 'C:\Dokapon\runs\windows-final'   # C:\Dokapon\runs\windows-rehearsal for a rehearsal
New-Item -ItemType Directory -Path $root | Out-Null
icacls $root /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
```

Then create one empty folder for each lifecycle segment, named as listed in the kit's `campaign\segment-roots.txt`. The folders inherit the root's private access list:

```powershell
Get-Content -LiteralPath 'C:\Dokapon\kit\campaign\segment-roots.txt' | ForEach-Object { New-Item -ItemType Directory -Path (Join-Path $root $_) | Out-Null }
```

Put nothing else in the root except `owner-confirm.json` (step 6). The campaign spec stays in the kit (`campaign\windows-final.json`, or `campaign\windows-rehearsal.json` in a rehearsal kit). The scheduler publishes its own copy into the root as `sequence.pending.json`. A root that has run once never runs again: before the next rehearsal practice step, rename it and create the root afresh (step 8, "Practice runs").

## 5. The native tests: the scheduler runs them

The owner runs no tests by hand. The rig segment (W-0) runs them itself at the start of the campaign (step 8), from the kit's `tests` folder:

- `tests\dokapon-go-tools.test.exe`, the test binary. The spec pins its hash, and the rig refuses any other file.
- `tests\testdata\`, the files the tests read. The rig runs the binary with `tests` as its working folder, so keep both exactly where the bundle put them.

The rig first checks the binary's hash (it reads at most 64 MiB; the binary is 30 to 40 MB) and that it is a Windows program, copies it into the campaign root (Linux re-checks that copy's hash later), and runs that copy twice with `-test.v=test2json` (the testing package's own framed output) and a fixed set of environment variables:

1. the eight W-0 native tests: TestProbeRecords, TestProbeArtifactIncremental, TestPlatformFiles, TestProbeLocalPadTransport, TestProbeVirtualPad, TestWindowsProcessObservation, TestWindowsPINEPeer and TestProbePreflight;
2. the gate 2 scale test, TestProbeCampaignScale, with `DOKAPON_CAMPAIGN_SCALE_FRAMES=60000`, which the rig sets itself.

It saves each output in the root (`<rig id>.native-tests.txt`, `<rig id>.scale-test.txt`) and pins it. W-0 passes only if each run ends in PASS, runs only those tests, passes every one with all its first-level subtests, skips nothing, names the pinned binary's hash, and the scale test ran 60,000 frames. The scale test runs for one to two hours (it is stopped at 4 hours, and the native tests at 30 minutes; a stopped run leaves W-0 UNKNOWN, or FAIL when a test it already finished failed or skipped), so the campaign spends its first hours there. Close other heavy programs before step 8.

## 6. Run the preflight

The preflight runs the same start validation the controller uses before a launch. It checks:

- the source `PCSX2.ini` against the settings contract, including the Windows pins: confirm-shutdown and save-state-on-shutdown off, no update check, no pause on focus loss, and only SDL reading the pad, and on any platform `[Logging] EnableTimestamps` left out or `true`;
- that the game image, BIOS, memory card, `PCSX2.ini`, `pcsx2-qt.exe` and `ViGEmClient.dll` are at their pinned paths and match their pinned hashes (a multi-GiB image takes a few seconds);
- the rig settings from step 1;
- the run root and its free space;
- that no PCSX2 process or PINE port is left over;
- for the ViGEm pad: no real controller, no known pad consumer, and ViGEmBus driver 1.21.442.0.

It writes nothing.

`preflight.profile.json` is the W-1 smoke profile exactly as W-0 preflights it, so both report the same `profile_sha256`. Its root is the W-1 folder from step 4.

```powershell
C:\Dokapon\kit\dokapon-go-tools.exe -probe-preflight C:\Dokapon\kit\profiles\preflight.profile.json > C:\Dokapon\logs\preflight.json
Get-Content C:\Dokapon\logs\preflight.json
```

Every entry under `checks` must say `PASS`. Fix each `FAIL` and run the preflight again. `UNOBSERVED` means the fact could not be read: fix it or report it. Do not start the campaign until `status` is `PASS`.

`owner_confirm` lists what the program cannot read by itself, for example background pad input, or the Defender exclusion when it is not readable without administrator rights. These items never change `status`, but W-0 cannot pass until the owner confirms each one in `owner-confirm.json` in the campaign root. Check each item by hand. Then write the file, naming exactly the items you confirmed, spelled as under `owner_confirm` in `preflight.json`. For example, when background pad input is the only item:

```powershell
'{"version": 1, "confirmed": ["PCSX2 reads the pad in the background"]}' | Set-Content -Encoding ascii -LiteralPath 'C:\Dokapon\runs\windows-final\owner-confirm.json'
```

For a rehearsal, write it to `C:\Dokapon\runs\windows-rehearsal\owner-confirm.json`. The rig pins the file when the campaign starts. An item the file does not name leaves W-0 UNKNOWN, and a name that is not an `owner_confirm` item fails W-0. Do not change the file after step 8.

## 7. Register the scheduled task

The campaign runs as a scheduled task in the owner's logged-on session. It never runs inside an SSH session. Register the task once, from a normal (non-elevated) prompt:

```bat
schtasks /Create /TN "Dokapon campaign" /SC ONCE /ST 23:59 /IT /RL LIMITED /F /TR "cmd.exe /d /c C:\Dokapon\kit\dokapon-go-tools.exe -probe-sequence C:\Dokapon\kit\campaign\windows-final.json > C:\Dokapon\logs\campaign.stdout.json 2> C:\Dokapon\logs\campaign.stderr.txt"
```

- `/IT` runs the task only in the logged-on session.
- `/RL LIMITED` keeps the task non-elevated.
- The 23:59 time only satisfies the required schedule; step 8 starts the task by hand.

For a rehearsal kit, the task runs `windows-rehearsal.json`. To practise only the start of the campaign, add `-stop-after` and the last segment to run (here W-0). The run then ends cleanly once that segment is recorded, and later segments do not run. `-stop-after` is refused for a final spec.

```bat
schtasks /Create /TN "Dokapon campaign" /SC ONCE /ST 23:59 /IT /RL LIMITED /F /TR "cmd.exe /d /c C:\Dokapon\kit\dokapon-go-tools.exe -probe-sequence C:\Dokapon\kit\campaign\windows-rehearsal.json -stop-after W-0 > C:\Dokapon\logs\campaign.stdout.json 2> C:\Dokapon\logs\campaign.stderr.txt"
```

`/Create /F` replaces the task's settings, so after every `/Create`, run the three PowerShell lines below again and read both values back.

The soak runs to its story target; it is credited for length when it ran 30 hours or retained 60,000 frames. A rehearsal kit may carry a 1 h practice soak instead (see "Build the kit"); the soak itself earns no credit, but a complete 1 h rehearsal credits the rows a short run can serve (step 10). A task created this way is stopped after 72 hours, which would cut the campaign short. It also runs below normal priority (7), so other programs can slow it down, and the soak's pace rule (gate 4 rule 5) measures the gaps between frames, which is sensitive to that. Remove the time limit and set normal priority (4) in Windows PowerShell, then read both back. The second line must print `PT0S` (no limit), the third `4`:

```powershell
Set-ScheduledTask -TaskName 'Dokapon campaign' -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -Priority 4)
(Get-ScheduledTask -TaskName 'Dokapon campaign').Settings.ExecutionTimeLimit
(Get-ScheduledTask -TaskName 'Dokapon campaign').Settings.Priority
```

Check the registration:

```bat
schtasks /Query /TN "Dokapon campaign" /V /FO LIST
```

## 8. Start and watch the run

```bat
schtasks /Run /TN "Dokapon campaign"
schtasks /Query /TN "Dokapon campaign" /FO LIST
```

While the task runs:

- keep the session logged on and the PC on AC power;
- leave PCSX2 alone and do not attach a controller.

The controller starts PCSX2 with `-datapath <segment root>\profile -logfile <segment root>\profile\emulog.txt -batch <image>`, so each segment keeps its own emulator log; an earlier epoch's log is kept as `emulog-epoch-N.txt` beside it, and the soak's rule 6 reads them all.

`Status: Running` means the campaign is in progress. When the task ends, `campaign.stdout.json` holds the run report.

A rehearsal run with `-stop-after` ends with `"status": "STOPPED"`: a clean end, and `reason` names the segments that did not run. That status does not show an earlier failure, so read each segment's own status under `segments`.

Do not use `schtasks /End` while the campaign runs. It ends the controller abruptly. The segments that have not finished then have no index line, and the verdict marks them UNKNOWN. If you have to end it, say so in your notes from the run. To practise only part of the campaign, use a rehearsal kit with `-stop-after` (step 7) instead.

Remove the task after the run:

```bat
schtasks /Delete /TN "Dokapon campaign" /F
```

### Practice runs (rehearsal only)

A stopped rehearsal root never continues. To practise the next part (for example up to W-1):

1. Rename the stopped root and its logs, so the next run cannot overwrite them:

   ```powershell
   Rename-Item -LiteralPath 'C:\Dokapon\runs\windows-rehearsal' -NewName 'windows-rehearsal-W0'
   Rename-Item -LiteralPath 'C:\Dokapon\logs\campaign.stdout.json' -NewName 'campaign-W0.stdout.json'
   Rename-Item -LiteralPath 'C:\Dokapon\logs\campaign.stderr.txt' -NewName 'campaign-W0.stderr.txt'
   ```

2. Create the root again at the same path, with the same access list and empty segment folders (step 4), and copy `owner-confirm.json` into it:

   ```powershell
   Copy-Item -LiteralPath 'C:\Dokapon\runs\windows-rehearsal-W0\owner-confirm.json' -Destination 'C:\Dokapon\runs\windows-rehearsal\owner-confirm.json'
   ```

3. Repeat step 7 in full with the new `-stop-after` value (for example `-stop-after W-1`): the task was deleted above, and `/Create` resets its settings.
4. Start the run (step 8). Every run starts again at W-0, including its 1 to 2 hour native and scale tests.

## 9. Copy the root back

The campaign root is the evidence. Copy the whole folder, unchanged, to the Linux machine, for example over the owner's SSH from Linux:

```sh
scp -r 'owner@pc:C:/Dokapon/runs/windows-final' ~/campaign/
chmod -R a-w ~/campaign/windows-final
```

Also send:

- `C:\Dokapon\logs\preflight.json`;
- `campaign.stdout.json` and `campaign.stderr.txt`;
- your notes from the run: anything unusual, such as an ended task.

For a rehearsal, copy `windows-rehearsal` and each renamed practice root (with its renamed logs) the same way, for example `scp -r 'owner@pc:C:/Dokapon/runs/windows-rehearsal-W0' ~/campaign/`.

Copy, never move: the PC keeps its root until the verdict is accepted.

## 10. How Linux judges the roots

On Linux, the same Go commit judges both roots together, read-only:

```sh
dokapon-go-tools -probe-criteria-verdict ~/campaign/linux-final ~/campaign/windows-final
```

The verdict reads each root where it is now. The index records absolute paths as they were on the PC. The verdict moves each path under the recorded root to the same place under the root's current folder, so a Windows root copied back is judged as written. It refuses the pair when any of these holds:

- one root is a rehearsal and the other a final campaign;
- two final roots were built from different or modified revisions;
- a final root's controller has no clean revision;
- a final root's program is not in the criteria map's `emulators` list (the PCSX2 2.8.2 `pcsx2-qt.exe`);
- an index entry was written for another spec;
- the two roots pin different game images;
- a spec pins another criteria map;
- any pinned output no longer matches its hash;
- an index line follows the segment a run stopped at (`stop_after`), or a final root records such a stop.

A rehearsal root is judged the same way, and the verdict's event is `rehearsal-1h`. It credits only when complete: no `-stop-after`, an index line for every segment, no halt, no FAIL, every segment but the soak and stories PASS, a pinned program and a clean revision (shared by both roots). Otherwise its `credit` reads `none:` and the first reason, for example `none: stopped after W-0`, and the segments after a stop are UNKNOWN, "segment did not run: the run stopped after W-0 (-stop-after)". Each root is gated on its own. A complete Windows rehearsal can PASS `windows.01` to `.07` from the rig, smoke, cohorts, refused capture and W-03; their soak legs, and all of `windows.08`, stay with the 30 h campaign and read UNKNOWN, "held for the full campaign (soak or stories)". A zone trip in any segment, the soak and stories included, still FAILs `windows.05`.

Otherwise it re-checks each segment from its pinned outputs and reports PASS, FAIL or UNKNOWN for every criterion (`docs/probe-records.md`, "Segment checks and the criteria verdict"). Both runs must pin the same game image hash, Go commit and criteria map hash.

## Build the kit

This section is for the developer who prepares the kit on Linux. The owner skips it.

Build both binaries from a clean checkout of the campaign commit, with no network:

```sh
GOFLAGS=-mod=readonly GOPROXY=off CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=true -o kit-build/dokapon-go-tools.exe .
GOFLAGS=-mod=readonly GOPROXY=off CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go test -c -trimpath -o kit-build/dokapon-go-tools.test.exe .
```

Write a kit profile (`source_format` `go-probe-kit-v1`, `platform` `windows`, `purpose` `rehearsal` or `final`) that pins, by path, size and sha256: both binaries, the spec, the source `PCSX2.ini`, this guide, the W-0 `testdata` files, `ViGEmClient.dll`, its filled build record and the licence and notice files (`LICENSE-ViGEmBus.txt`, `LICENSE-ViGEmClient.txt` and `NOTICE-ViGEmClient.txt`). It also records the ViGEmBus 1.22.0 release setup name and hash (step 2), the `pcsx2-qt.exe` hash and the release image hash. Then run `-probe-kit` ([Campaign kits](../README.md#campaign-kits)) with an `--output` outside the repository, named `dokapon-windows-campaign.zip`. Fields that need this PC (the DLL, its record, the ViGEmBus setup, the PCSX2 hash) or the image freeze are refused by name until they are filled. A final kit also needs the PCSX2 hash in the criteria map's `emulators`.

The profile's fields, with every value still to fill:

- `commit`: the controller's full 40-hex revision.
- `controller`, `test_binary`, `spec`, `settings`, `guide`, `vigem_client` (the DLL) and `vigem_record` (its filled build record): each a file pin `{"path", "size", "sha256"}`.
- `testdata`: a file pin for each W-0 file, keyed by file name.
- `vigem_licenses`: a file pin for each licence and notice file, keyed by its exact file name.
- `vigem_bus_setup`: `{"name", "sha256"}` of the ViGEmBus release setup, which the kit does not ship.
- `pcsx2_program_sha256` and `release_image_sha256`: the two hashes.

Every sha256 is 64 lowercase hex characters. `-probe-kit` refuses unknown fields and any missing or extra `testdata` or `vigem_licenses` name.

```json
{
  "source_format": "go-probe-kit-v1",
  "platform": "windows",
  "purpose": "rehearsal",
  "commit": "FILL",
  "controller": {"path": "kit-build/dokapon-go-tools.exe", "size": 0, "sha256": "FILL"},
  "test_binary": {"path": "kit-build/dokapon-go-tools.test.exe", "size": 0, "sha256": "FILL"},
  "spec": {"path": "kit-build/windows-rehearsal.json", "size": 0, "sha256": "FILL"},
  "settings": {"path": "kit-build/PCSX2.ini", "size": 0, "sha256": "FILL"},
  "testdata": {
    "probe-capture.json": {"path": "testdata/probe-capture.json", "size": 0, "sha256": "FILL"},
    "probe-evidence.json": {"path": "testdata/probe-evidence.json", "size": 0, "sha256": "FILL"},
    "probe-flatpak.json": {"path": "testdata/probe-flatpak.json", "size": 0, "sha256": "FILL"},
    "probe-frame-normalization.zip": {"path": "testdata/probe-frame-normalization.zip", "size": 0, "sha256": "FILL"},
    "probe-lifecycle-policy.json": {"path": "testdata/probe-lifecycle-policy.json", "size": 0, "sha256": "FILL"},
    "probe-lifecycle.json": {"path": "testdata/probe-lifecycle.json", "size": 0, "sha256": "FILL"},
    "probe-memory.json": {"path": "testdata/probe-memory.json", "size": 0, "sha256": "FILL"},
    "probe-paired.json": {"path": "testdata/probe-paired.json", "size": 0, "sha256": "FILL"},
    "probe-records.json": {"path": "testdata/probe-records.json", "size": 0, "sha256": "FILL"}
  },
  "guide": {"path": "docs/windows-campaign-run.md", "size": 0, "sha256": "FILL"},
  "vigem_client": {"path": "kit-build/vigem/ViGEmClient.dll", "size": 0, "sha256": "FILL"},
  "vigem_record": {"path": "kit-build/vigem/PROVENANCE.md", "size": 0, "sha256": "FILL"},
  "vigem_licenses": {
    "LICENSE-ViGEmBus.txt": {"path": "kit-build/vigem/LICENSE-ViGEmBus.txt", "size": 0, "sha256": "FILL"},
    "LICENSE-ViGEmClient.txt": {"path": "kit-build/vigem/LICENSE-ViGEmClient.txt", "size": 0, "sha256": "FILL"},
    "NOTICE-ViGEmClient.txt": {"path": "kit-build/vigem/NOTICE-ViGEmClient.txt", "size": 0, "sha256": "FILL"}
  },
  "vigem_bus_setup": {"name": "FILL", "sha256": "FILL"},
  "pcsx2_program_sha256": "FILL",
  "release_image_sha256": "FILL"
}
```

A rehearsal kit may carry a 1 h practice soak: its spec may give the soak as little as 3,600 s of `max_run_seconds` (a final kit needs 108,000 s). Give that soak an `until_story` it reaches within the hour, `max_polls` of at most 4,096 (the lifecycle start refuses more for a 1 h run unless `poll_ms` is under 879) and `max_retained_frames` below 60,000 (gate 4 rule 5 then reports UNKNOWN instead of judging a 1 h run by the 60,000-frame pace). Length is credited only from measured time or verified frames, and a rehearsal soak is never credited: its FAIL blocks the root's whole 1 h credit, its UNKNOWN does not.

Build the binaries a second time from another clean checkout of the same commit and run `-probe-kit` again. The printed `kit_sha256` must match. Send the owner that hash as the `<zip sha256>` of step 3. The kit's `kit-provenance.json` records the commit, the Go version and every pin.
