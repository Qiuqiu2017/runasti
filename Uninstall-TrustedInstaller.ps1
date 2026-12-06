<#
    Uninstall-TrustedInstaller.ps1

    Removes everything Install-TrustedInstaller.ps1 created:
      * both scheduled tasks (logon shell + launcher agent)
      * the four context-menu verbs
      * the sethc.exe image-file-execution-options hook
      * the LSA account rights
      * the local account, its profile folder and its ProfileList entry
      * the desktop shortcut and the ProgramData working folder

    Finishes with a residue scan. Logs go to %TEMP% so the working folder itself can
    be deleted. Must run elevated.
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

$logPath    = Join-Path $env:TEMP 'runasti-uninstall-transcript.txt'
$resultPath = Join-Path $env:TEMP 'runasti-uninstall-result.json'
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

$result = [ordered]@{ ok = $false; steps = @(); warnings = @(); residue = @(); error = $null }

function Save-Result {
    try { $result | ConvertTo-Json -Depth 5 | Set-Content -Path $resultPath -Encoding UTF8 } catch { }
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

function Remove-Folder([string]$path, [int]$tries = 20) {
    for ($i = 0; $i -lt $tries; $i++) {
        if (-not (Test-Path -LiteralPath $path)) { return $true }
        try { Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop } catch { }
        Start-Sleep -Milliseconds 400
    }
    return (-not (Test-Path -LiteralPath $path))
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
    Start-Sleep -Milliseconds 800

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

    Step 'Close every session of the account'
    $sessions = @()
    foreach ($proc in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        try {
            $o = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
            if ($o.User -and ($o.User -ieq $AccountName)) { $sessions += [int]$proc.SessionId }
        } catch { }
    }
    $sessions = @($sessions | Sort-Object -Unique)
    if ($sessions.Count -eq 0) {
        Write-Host '    no active session'
    } else {
        foreach ($s in $sessions) {
            Write-Host "    logging off session $s"
            & logoff.exe $s 2>$null | Out-Null
        }
        Start-Sleep -Seconds 3
    }

    Step 'Revoke the granted privileges'
    $user = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
    if ($null -ne $user) {
        if (Test-Path -LiteralPath $exe) {
            & $exe --revoke $fullUser
            for ($i = 0; $i -lt 25; $i++) {
                Start-Sleep -Milliseconds 300
                $helperLog = Join-Path $dir 'TIHelper.log'
                if (Test-Path -LiteralPath $helperLog) {
                    if (Select-String -LiteralPath $helperLog -Pattern 'revoke: .*status=0' -Quiet) { break }
                }
            }
            if (Test-Path -LiteralPath (Join-Path $dir 'TIHelper.log')) {
                Get-Content -LiteralPath (Join-Path $dir 'TIHelper.log') -Tail 3 | ForEach-Object { Write-Host "    $_" }
            }
        } else {
            Warn 'TIHelper.exe missing; LSA rights will be orphaned'
        }
    } else {
        Write-Host '    account not present'
    }

    Step 'Delete the user profile'
    try {
        $escaped = $profileDir -replace '\\', '\\'
        $profile = Get-CimInstance Win32_UserProfile -Filter "LocalPath='$escaped'" -ErrorAction SilentlyContinue
        if ($profile) {
            $profile | Remove-CimInstance -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    } catch { }
    try {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
            $v = (Get-ItemProperty -Path $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($v -and ($v -ieq $profileDir)) { Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue }
        }
    } catch { }
    if (Remove-Folder $profileDir) { Write-Host '    profile removed' }
    else { Warn "Profile folder still exists: $profileDir" }

    Step "Delete the local account '$AccountName'"
    if ($null -ne $user) {
        Remove-LocalUser -Name $AccountName
        Write-Host '    account removed'
    }

    Step 'Remove the desktop shortcut and the program folder'
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
    if (Remove-Folder $dir) { Write-Host '    program folder removed' }
    else { Warn "Could not remove $dir completely" }

    Step 'Residue scan'
    $residue = @()
    if (Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue) { $residue += "account $fullUser" }
    foreach ($t in @($logTask, $agentTask)) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { $residue += "task $t" }
    }
    $classes = [Microsoft.Win32.Registry]::ClassesRoot
    foreach ($k in $verbKeys) { $key = $classes.OpenSubKey($k); if ($key) { $residue += "registry $k"; $key.Close() } }
    if (Test-Path -LiteralPath $ifeo) {
        $dbg = (Get-ItemProperty -Path $ifeo -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg) { $residue += "IFEO Debugger=$dbg" }
    }
    if (Test-Path -LiteralPath $shortcut) { $residue += 'shortcut' }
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
    try {
        $pl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        foreach ($k in (Get-ChildItem $pl -ErrorAction SilentlyContinue)) {
            $v = (Get-ItemProperty -Path $k.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($v -and ($v -ieq $profileDir)) { $residue += 'ProfileList entry' }
        }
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
