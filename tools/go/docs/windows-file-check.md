# Run the Windows file check

Use the supplied `dokapon-windows-file-check.zip` on a Windows x64 PC with a standard account and Windows PowerShell 5.1. The bundle includes the reviewed platform-core-v2 file test. It uses its own temporary files and needs no Go installation, emulator or game files.

Save the ZIP in a writable folder. Open Windows PowerShell in that folder and paste this block. Each attempt checks the archive and extracts it into a fresh folder so that all returned files belong to that attempt.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $zip = Get-Item -LiteralPath '.\dokapon-windows-file-check.zip'
    $expected = 'd4cb6c2f10c0e1c5e9e808475a71a2d998c7dba882edc93ba48173170764b8a3'
    if ((Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash -ne $expected) {
        throw 'ZIP checksum mismatch. Request a fresh copy of the supplied file.'
    }

    $folder = Join-Path $zip.DirectoryName ('file-check-' + [guid]::NewGuid().ToString())
    Expand-Archive -LiteralPath $zip.FullName -DestinationPath $folder
    Push-Location -LiteralPath $folder
    try {
        cmd.exe /d /c '.\Run-FileCheck.cmd > file-check-launcher.txt 2>&1'
        Write-Host "Launcher exit code $LASTEXITCODE"
        Write-Host "Results folder: $folder"
    }
    finally {
        Pop-Location
    }
}
```

Return `file-check-results.txt`, `file-check-summary.json` and `file-check-launcher.txt` from the printed folder to the person who supplied the bundle, including when the exit code is nonzero. If the launcher stopped before creating both reports, return the files present and the exit code. If PowerShell stopped before printing a results folder, send the error text.

The summary records the executable hash, source snapshot and component status. Keep the raw capability observations with it. A component PASS can include an unsupported parent-directory flush or a held write. The result describes this file component on this machine. Whole-probe Windows qualification and crash durability remain pending.
