# Run the Windows campaign

This guide covers the Windows half of the final campaign (plan sections 3.2 and 5). It runs on the owner's Windows x64 PC, in the owner's normal, non-elevated account. The supplied `dokapon-windows-campaign.zip` needs no Go installation and no SDK. Linux judges the result after the run (step 10).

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
- **PCSX2:** in PCSX2 Settings, Controllers, turn on background input.

The preflight (step 6) checks all of these. It never changes a setting.

## 2. Install ViGEmBus and check its version

The virtual pad needs the ViGEmBus 1.22.0 driver. Install it with the ViGEmBus 1.22.0 setup named in the bundle's `vigem\PROVENANCE.md` (administrator rights). First compare the setup file's hash with the one recorded there:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\ViGEmBus_1.22.0_x64_x86_arm64.exe'
```

After installing, read the driver version back. It must print `1.22.0`:

```powershell
(Get-Item "$env:SystemRoot\System32\drivers\ViGEmBus.sys").VersionInfo.FileVersion
```

The preflight reads the same file version and fails on any other version.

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

`vigem\ViGEmClient.dll` is built from the archived ViGEmClient source. `vigem\PROVENANCE.md` records the commit, the build host, the toolchain, the flags and the hash. Its licence files sit beside it. Check that the DLL hash matches both of these:

- the hash in `PROVENANCE.md`;
- the `vigem_client` `sha256` in every profile under `profiles\`.

The controller hashes the DLL again each time it opens it, and refuses a different file.

## 4. Create the run root

Each campaign run gets a fresh root. The root must belong to the owner and grant access only to the owner, SYSTEM and Administrators. Anything else makes the controller refuse it as foreign. Create it with the name the spec pins (here `windows-final`):

```powershell
$root = 'C:\Dokapon\runs\windows-final'
New-Item -ItemType Directory -Path $root | Out-Null
icacls $root /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
```

Then create one empty folder for each lifecycle segment, named as listed in the kit's `campaign\segment-roots.txt`. The folders inherit the root's private access list:

```powershell
Get-Content -LiteralPath 'C:\Dokapon\kit\campaign\segment-roots.txt' | ForEach-Object { New-Item -ItemType Directory -Path (Join-Path $root $_) | Out-Null }
```

Put nothing else in the root except the two test runs of step 5. The campaign spec stays in the kit (`campaign\windows-final.json`). The scheduler publishes its own copy into the root as `sequence.pending.json`.

## 5. Run the native tests into the root

W-0 needs two test runs in the campaign root. The rig segment pins them, and the verdict reads them:

- `w0-tests.json`: the native Windows tests;
- `w0-scale.json`: the gate 2 scale test.

The kit's `tests` folder holds the test binary `dokapon-go-tools.test.exe`, `test2json.exe` and the files the tests read. `test2json.exe` turns the test output into the JSON lines the verdict reads. The spec pins the test binary's hash, and the rig compares it.

Run both from a normal prompt (not PowerShell, whose `>` would write UTF-16):

```bat
cd /d C:\Dokapon\kit\tests
test2json.exe -t -p dokapon/tools dokapon-go-tools.test.exe -test.v=test2json -test.run "^(TestProbeRecords|TestProbeArtifactIncremental|TestPlatformFiles|TestProbeLocalPadTransport|TestProbeVirtualPad|TestWindowsProcessObservation|TestWindowsPINEPeer|TestProbePreflight)$" > C:\Dokapon\runs\windows-final\w0-tests.json
set DOKAPON_CAMPAIGN_SCALE_FRAMES=60000
test2json.exe -t -p dokapon/tools dokapon-go-tools.test.exe -test.v=test2json -test.timeout 0 -test.run "^TestProbeCampaignScale$" > C:\Dokapon\runs\windows-final\w0-scale.json
set DOKAPON_CAMPAIGN_SCALE_FRAMES=
```

The scale test runs for hours. Close other heavy programs while it runs. Every listed test must pass, and the scale test must not be skipped. If one fails, report it, and do not start the campaign. To run again, delete both files first.

## 6. Run the preflight

The preflight runs the same start validation the controller uses before a launch. It checks:

- the source `PCSX2.ini` against the settings contract, including the Windows pins: confirm-shutdown and save-state-on-shutdown off, no update check, no pause on focus loss, and only SDL reading the pad;
- the rig settings from step 1;
- the run root and its free space;
- that no PCSX2 process or PINE port is left over;
- for the ViGEm pad: no real controller, no known pad consumer, and ViGEmBus 1.22.0.

It writes nothing.

`preflight.profile.json` is the W-1 smoke profile with its root set to the campaign root, so the root checks see the folder from step 4.

```powershell
C:\Dokapon\kit\dokapon-go-tools.exe -probe-preflight C:\Dokapon\kit\profiles\preflight.profile.json > C:\Dokapon\logs\preflight.json
Get-Content C:\Dokapon\logs\preflight.json
```

Every entry under `checks` must say `PASS`. Fix each `FAIL` and run the preflight again. `UNOBSERVED` means the fact could not be read: fix it or report it. Do not start the campaign until `status` is `PASS`.

`owner_confirm` lists what the program cannot read by itself, for example background pad input, or the Defender exclusion when it is not readable without administrator rights. Check each item by hand, and copy the list with a yes or no for each into the W-0 record. These items never change `status`.

## 7. Register the scheduled task

The campaign runs as a scheduled task in the owner's logged-on session. It never runs inside an SSH session. Register the task once, from a normal (non-elevated) prompt:

```bat
schtasks /Create /TN "Dokapon campaign" /SC ONCE /ST 23:59 /IT /RL LIMITED /F /TR "cmd.exe /d /c C:\Dokapon\kit\dokapon-go-tools.exe -probe-sequence C:\Dokapon\kit\campaign\windows-final.json > C:\Dokapon\logs\campaign.stdout.json 2> C:\Dokapon\logs\campaign.stderr.txt"
```

- `/IT` runs the task only in the logged-on session.
- `/RL LIMITED` keeps the task non-elevated.
- The 23:59 time only satisfies the required schedule; step 8 starts the task by hand.

A task created this way is stopped after 72 hours, which would cut the campaign short. Remove that limit in Windows PowerShell, then read it back. The second line must print `PT0S` (no limit):

```powershell
Set-ScheduledTask -TaskName 'Dokapon campaign' -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0)
(Get-ScheduledTask -TaskName 'Dokapon campaign').Settings.ExecutionTimeLimit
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

`Status: Running` means the campaign is in progress. When the task ends, `campaign.stdout.json` holds the run report.

Do not use `schtasks /End` while the campaign runs. It ends the controller abruptly. The segments that have not finished then have no index line, and the verdict marks them UNKNOWN. If you have to end it, say so in the W-0 record.

Remove the task after the run:

```bat
schtasks /Delete /TN "Dokapon campaign" /F
```

## 9. Copy the root back

The campaign root is the evidence. Copy the whole folder, unchanged, to the Linux machine, for example over the owner's SSH from Linux:

```sh
scp -r 'owner@pc:C:/Dokapon/runs/windows-final' ~/campaign/
chmod -R a-w ~/campaign/windows-final
```

Also send:

- `C:\Dokapon\logs\preflight.json`;
- `campaign.stdout.json` and `campaign.stderr.txt`;
- the W-0 record.

Copy, never move: the PC keeps its root until the verdict is accepted.

## 10. How Linux judges the roots

On Linux, the same Go commit judges both roots together, read-only:

```sh
dokapon-go-tools -probe-criteria-verdict ~/campaign/linux-final ~/campaign/windows-final
```

The verdict reads each root where it is now. The index records absolute paths as they were on the PC. The verdict moves each path under the recorded root to the same place under the root's current folder, so a Windows root copied back is judged as written. It refuses the pair when any of these holds:

- the two roots were built from different or modified revisions;
- a final root's controller has no clean revision;
- a final root's program is not in the criteria map's `emulators` list (that list stays empty until the campaign freeze, so every final verdict refuses until then);
- an index entry was written for another spec;
- the two roots pin different game images;
- a spec pins another criteria map;
- any pinned output no longer matches its hash.

Otherwise it re-checks each segment from its pinned outputs and reports PASS, FAIL or UNKNOWN for every criterion (`docs/probe-records.md`, "Segment checks and the criteria verdict"). Both runs must pin the same game image hash, Go commit and criteria map hash (plan section 5.3).
