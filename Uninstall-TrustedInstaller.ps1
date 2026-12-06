<#
    Uninstall-TrustedInstaller.ps1

    Removes everything Install-TrustedInstaller.ps1 created:
      * both scheduled tasks (logon shell + launcher agent)
      * the four context-menu verbs
      * the sethc.exe image-file-execution-options hook
      * the LSA account rights
      * the local account, its profile folder and its ProfileList entry
      * the desktop shortcut and the ProgramData working folder

    Finishes with a residue scan so you can see that nothing is left behind.
    Must run elevated.
#>
[CmdletBinding()]
param(
    [string]$AccountName = 'TrustedInstaller'
)

$ErrorActionPreference = 'Stop'

$dir        = Join-Path $env:ProgramData 'TrustedInstallerShell'
$logTask    = 'TrustedInstallerShell'
$agentTask  = 'TrustedInstallerLauncher'
$fullUser   = "$env:COMPUTERNAME\$AccountName"
$exe        = Join-Path $dir 'TIHelper.exe'
$profileDir = Join-Path $env:SystemDrive "Users\$AccountName"
$shortcut   = Join-Path $env:PUBLIC 'Desktop\TrustedInstaller Shell.lnk'
$ifeo       = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
$verbKeys   = @(
    '*\shell\RunAsTrustedInstaller',
    'Directory\shell\RunAsTrustedInstaller',
    'Drive\shell\RunAsTrustedInstaller',
    'Directory\Background\shell\RunAsTrustedInstaller'
)

New-Item -ItemType Directory -Path $dir -Force | Out-Null
try { Start-Transcript -Path (Join-Path $dir 'uninstall-transcript.txt') -Force | Out-Null } catch { }

$result = [ordered]@{ ok = $false; steps = @(); warnings = @(); residue = @(); error = $null }

function Save-Result {
    try { $result | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $dir 'uninstall-result.json') -Encoding UTF8 } catch { }
}

function Step([string]$text) {
    Write-Host ''
    Write-Host "==> $text" -ForegroundColor Cyan
    $result['steps'] = @($result['steps']) + $text
    Save-Result
}

function Warn([string]$text) {
    Write-Host "    WARN: $text" -ForegroundColor Yellow
    $result['warnings'] = @($result['warnings']) + $text
}

$exitCode = 1
try {
    Save-Result

    Step 'Check elevation'
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Not elevated.'
    }

    Step 'Stop the launcher agent and every helper instance'
    foreach ($t in @($agentTask, $logTask)) {
        try { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue } catch { }
    }
    Get-Process -Name TIHelper -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 600

    Step 'Unregister the scheduled tasks'
    foreach ($t in @($logTask, $agentTask)) {
        try {
            if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
                Unregister-ScheduledTask -TaskName $t -Confirm:$false
                Write-Host "    removed task $t"
            }
        } catch { Warn "Could not remove task ${t}: $($_.Exception.Message)" }
    }

    Step 'Remove the context-menu verbs'
    try {
        $classes = [Microsoft.Win32.Registry]::ClassesRoot
        foreach ($key in $verbKeys) {
            try { $classes.DeleteSubKeyTree($key, $false) } catch { }
        }
        Write-Host '    verbs removed'
    } catch { Warn "Could not remove the verbs: $($_.Exception.Message)" }

    Step 'Remove the sticky-keys hook'
    try {
        if (Test-Path -LiteralPath $ifeo) {
            Remove-ItemProperty -Path $ifeo -Name Debugger -ErrorAction SilentlyContinue
            $left = @(Get-Item -Path $ifeo | Select-Object -ExpandProperty Property)
            if ($left.Count -eq 0) { Remove-Item -Path $ifeo -Force }
            Write-Host '    sethc.exe debugger hook removed'
        }
    } catch { Warn "Could not remove the hook: $($_.Exception.Message)" }

    Step 'Revoke the granted privileges'
    $user = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
    if ($null -ne $user) {
        if (Test-Path -LiteralPath $exe) {
            & $exe --revoke $fullUser
            for ($i = 0; $i -lt 20; $i++) {
                Start-Sleep -Milliseconds 300
                $logPath = Join-Path $dir 'TIHelper.log'
                if (Test-Path -LiteralPath $logPath) {
                    if (Select-String -LiteralPath $logPath -Pattern 'revoke: .* status=0' -Quiet) { break }
                }
            }
            if (Test-Path -LiteralPath (Join-Path $dir 'TIHelper.log')) {
                Get-Content -LiteralPath (Join-Path $dir 'TIHelper.log') -Tail 3 | ForEach-Object { Write-Host "    $_" }
            }
        } else {
            Warn 'TIHelper.exe missing; LSA rights will be orphaned'
        }

        Step "Delete the local account '$AccountName'"
        Remove-LocalUser -Name $AccountName
        Write-Host '    account removed'
    } else {
        Write-Host '    account not present'
    }

    Step 'Close sessions and delete the user profile'
    try {
        $lines = (quser 2>$null) -split "`r?`n"
        foreach ($line in $lines) {
            if ($line -match "^\s*$([regex]::Escape($AccountName))\s+\S*\s+(\d+)") {
                $sid = [int]$Matches[1]
                Write-Host "    logging off session $sid"
                & logoff.exe $sid 2>$null | Out-Null
                Start-Sleep -Seconds 2
            }
        }
    } catch { }
    try {
        $escaped = $profileDir -replace '\\', '\\'
        $profile = Get-CimInstance Win32_UserProfile -Filter "LocalPath='$escaped'" -ErrorAction SilentlyContinue
        if ($profile) { $profile | Remove-CimInstance -ErrorAction SilentlyContinue }
    } catch { }
    try {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
            $v = (Get-ItemProperty -Path $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($v -and ($v -ieq $profileDir)) { Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue }
        }
    } catch { }
    if (Test-Path -LiteralPath $profileDir) {
        Remove-Item -LiteralPath $profileDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $profileDir) { Warn "Profile folder still exists: $profileDir" }
    else { Write-Host '    profile removed' }

    Step 'Remove the desktop shortcut and the program folder'
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
    Start-Sleep -Milliseconds 300
    for ($i = 0; $i -lt 12; $i++) {
        try {
            if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop }
            break
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Path -LiteralPath $dir) { Warn "Could not remove $dir completely" }

    Step 'Residue scan'
    $residue = @()
    if (Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue) { $residue += "account $fullUser" }
    foreach ($t in @($logTask, $agentTask)) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { $residue += "task $t" }
    }
    $classes = [Microsoft.Win32.Registry]::ClassesRoot
    foreach ($k in $verbKeys) { if ($classes.OpenSubKey($k)) { $residue += "registry $k" } }
    if (Test-Path -LiteralPath $ifeo) {
        $dbg = (Get-ItemProperty -Path $ifeo -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg) { $residue += "IFEO Debugger=$dbg" }
    }
    if (Test-Path -LiteralPath $shortcut) { $residue += "shortcut" }
    if (Test-Path -LiteralPath $dir) { $residue += "folder $dir" }
    if (Test-Path -LiteralPath $profileDir) { $residue += "profile $profileDir" }
    $inf = Join-Path $env:TEMP ("rt-" + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        & secedit /export /cfg $inf /areas USER_RIGHTS | Out-Null
        if ((Get-Content -LiteralPath $inf -Raw) -match [regex]::Escape($AccountName)) {
            $residue += 'LSA rights still reference the account'
        }
        Remove-Item -LiteralPath $inf -Force -ErrorAction SilentlyContinue
    } catch { }

    $result['residue'] = $residue
    if ($residue.Count -eq 0) { Write-Host '    clean: no residue found' }
    else { $residue | ForEach-Object { Write-Host "    RESIDUE: $_" -ForegroundColor Yellow } }

    $result['ok'] = ($residue.Count -eq 0)
    $exitCode = if ($residue.Count -eq 0) { 0 } else { 2 }
}
catch {
    $result['error'] = $_.Exception.Message
    Write-Host ''
    Write-Host "FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
}
finally {
    Save-Result
    try { Stop-Transcript | Out-Null } catch { }
}

exit $exitCode
