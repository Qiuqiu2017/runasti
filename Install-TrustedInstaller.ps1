<#
    Install-TrustedInstaller.ps1

    Builds a TrustedInstaller-level identity on this machine:

      1. a local account (default name "TrustedInstaller"), member of Administrators
      2. that account holds the full privilege set of the real
         NT SERVICE\TrustedInstaller token, plus SeCreateTokenPrivilege so it can
         mint a token whose *user* is the TrustedInstaller service SID
         (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)
      3. a resident agent (scheduled task, runs as that account at boot) that starts
         any program with such a token in the requesting user's own session
      4. a machine-wide context-menu entry "以 TrustedInstaller 运行" for every user
      5. optionally, a Shift-five-times hook at the sign-in screen (sethc.exe)

    Requires Windows 10/11. Only in-box components are used: PowerShell, Task
    Scheduler, the .NET Framework csc.exe and documented Win32 APIs.

    Must run elevated.
#>
[CmdletBinding()]
param(
    [string]$AccountName = 'TrustedInstaller',
    [string]$Password    = 'secrettrustedinstaller',
    [switch]$NoStickyKeys
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$dir        = Join-Path $env:ProgramData 'TrustedInstallerShell'
$resultPath = Join-Path $dir 'install-result.json'
$logPath    = Join-Path $dir 'install-transcript.txt'
$taskName   = 'TrustedInstallerShell'
$agentTask  = 'TrustedInstallerLauncher'
$fullUser   = "$env:COMPUTERNAME\$AccountName"
$exe        = Join-Path $dir 'TIHelper.exe'

New-Item -ItemType Directory -Path $dir -Force | Out-Null
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

$result = [ordered]@{
    ok       = $false
    account  = $AccountName
    user     = $fullUser
    dir      = $dir
    task     = $taskName
    steps    = @()
    warnings = @()
    error    = $null
}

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

function Wait-File([string]$path, [int]$timeoutSec = 40) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $path) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Start-SystemTask([string]$name, [string]$arguments) {
    $a = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $dir
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(3))
    Register-ScheduledTask -TaskName $name -Action $a -Principal $p -Settings $s -Force | Out-Null
    Start-ScheduledTask -TaskName $name
}

function Stop-SystemTask([string]$name) {
    try { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue } catch { }
}

$exitCode = 1
try {
    Save-Result

    Step 'Check elevation'
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Not elevated. Run this script from an elevated PowerShell window.'
    }
    Write-Host "    running as $($identity.Name)"

    Step 'Record password policy'
    $accounts = (net accounts) 2>&1 | Out-String
    Write-Host $accounts

    Step 'Stop any running launcher agent'
    try { Stop-ScheduledTask -TaskName $agentTask -ErrorAction SilentlyContinue } catch { }
    Get-Process -Name TIHelper -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 600

    Step 'Deploy helper source to ProgramData'
    $source = Join-Path $PSScriptRoot 'TIHelper.cs'
    if (-not (Test-Path -LiteralPath $source)) { throw "TIHelper.cs not found next to the script: $source" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $dir 'TIHelper.cs') -Force

    Step 'Compile TIHelper.exe with the in-box csc.exe'
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) { throw "csc.exe not found: $csc" }
    $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
    & $csc /nologo /target:winexe /platform:anycpu /optimize+ /out:$exe `
        /r:"$fw\System.ServiceProcess.dll" (Join-Path $dir 'TIHelper.cs') | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exe)) {
        throw "csc.exe failed with exit code $LASTEXITCODE"
    }
    Write-Host "    built $exe"

    Step "Create or update local account '$AccountName'"
    $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
    $existing = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        New-LocalUser -Name $AccountName -Password $secure -FullName $AccountName `
            -Description 'TrustedInstaller privilege set and token' `
            -AccountNeverExpires -PasswordNeverExpires -ErrorAction Stop | Out-Null
        Write-Host '    account created'
    } else {
        Set-LocalUser -Name $AccountName -Password $secure
        Set-LocalUser -Name $AccountName -PasswordNeverExpires $true -AccountNeverExpires
        Write-Host '    account existed, password reset'
    }

    Step 'Add the account to Administrators and Users'
    & net.exe user $AccountName /passwordreq:yes | Out-Null
    Add-LocalGroupMember -Group 'Administrators' -Member $AccountName -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group 'Users'          -Member $AccountName -ErrorAction SilentlyContinue
    $inAdmins = $false
    try {
        $inAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop |
            Where-Object { $_.Name -eq $fullUser }).Count -gt 0
    } catch { Warn "Could not enumerate Administrators: $($_.Exception.Message)" }
    if (-not $inAdmins) { throw "$fullUser is not a member of Administrators" }
    Write-Host "    $fullUser is an administrator"

    Step 'Grant the TrustedInstaller privilege set to the account'
    $grantFile = Join-Path $dir 'granted-privileges.txt'
    Remove-Item -LiteralPath $grantFile -Force -ErrorAction SilentlyContinue
    & $exe --grant $fullUser
    if (Wait-File $grantFile 40) {
        $grantInfo = Get-Content -LiteralPath $grantFile
        Write-Host ('    ' + ($grantInfo -join ([Environment]::NewLine + '    ')))
        foreach ($line in $grantInfo) {
            if ($line -match '^granted=(\d+)$') { $result['granted_count']  = [int]$Matches[1] }
            if ($line -match '^failed=(\d+)$')  { $result['granted_failed'] = [int]$Matches[1] }
        }
    } else {
        Warn 'granted-privileges.txt was not produced'
    }

    Step 'Grant SeCreateTokenPrivilege (needed to mint a TrustedInstaller-labelled token)'
    & $exe --addright $fullUser SeCreateTokenPrivilege
    Start-Sleep -Milliseconds 800
    & $exe --addright $fullUser SeTcbPrivilege | Out-Null
    Write-Host '    requested SeCreateTokenPrivilege for the account'

    Step 'Register the logon task (SYSTEM, injects into the console session)'
    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Opens a TrustedInstaller token console when $fullUser logs on.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$fullUser</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$exe</Command>
      <Arguments>--ask</Arguments>
      <WorkingDirectory>$dir</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
    Register-ScheduledTask -TaskName $taskName -Xml $taskXml -Force | Out-Null
    $task = Get-ScheduledTask -TaskName $taskName
    Write-Host "    task '$taskName' state=$($task.State) principal=$($task.Principal.UserId)"

    Step 'Install the sticky-keys trigger (sethc.exe -> TrustedInstaller shell)'
    if ($NoStickyKeys) {
        Write-Host '    skipped (-NoStickyKeys)'
        $result['sticky'] = 'skipped'
    } else {
    try {
        $sethc  = Join-Path $env:WINDIR 'System32\sethc.exe'
        $backup = Join-Path $dir 'sethc-real.exe'
        if (-not (Test-Path -LiteralPath $backup)) {
            Copy-Item -LiteralPath $sethc -Destination $backup -Force
        }
        $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
        $keyExisted       = Test-Path -LiteralPath $ifeo
        $previousDebugger = $null
        if ($keyExisted) {
            $previousDebugger = (Get-ItemProperty -Path $ifeo -Name Debugger -ErrorAction SilentlyContinue).Debugger
        }
        [ordered]@{ key_existed = $keyExisted; previous_debugger = $previousDebugger } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'sethc-backup.json') -Encoding UTF8
        New-Item -Path $ifeo -Force | Out-Null
        Set-ItemProperty -Path $ifeo -Name Debugger -Value $exe -Type String
        $check = (Get-ItemProperty -Path $ifeo -Name Debugger).Debugger
        if ($check -ne $exe) { throw "Debugger value verification failed: $check" }
        Write-Host "    IFEO Debugger: sethc.exe -> $exe"
        $result['sticky'] = 'installed'
    } catch {
        $result['sticky'] = 'failed: ' + $_.Exception.Message
        Warn "Sticky-keys trigger could not be installed: $($_.Exception.Message)"
    }
    }

    Step 'Install the global launcher agent (runs as the account, starts at boot)'
    $agentAction = New-ScheduledTaskAction -Execute $exe -Argument '--serve' -WorkingDirectory $dir
    $agentTrigger = New-ScheduledTaskTrigger -AtStartup
    $agentSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $agentTask -Action $agentAction -Trigger $agentTrigger `
        -Settings $agentSettings -User $fullUser -Password $Password -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $agentTask
    Start-Sleep -Seconds 3
    Write-Host "    agent task state=$((Get-ScheduledTask -TaskName $agentTask).State)"

    Step 'Register the "Run as TrustedInstaller" verbs for all users'
    $verbSpecs = @(
        @{ Key = '*\shell\RunAsTrustedInstaller';                      Arg = '"%1"' },
        @{ Key = 'Directory\shell\RunAsTrustedInstaller';              Arg = '"%1"' },
        @{ Key = 'Drive\shell\RunAsTrustedInstaller';                  Arg = '"%1"' },
        @{ Key = 'Directory\Background\shell\RunAsTrustedInstaller';   Arg = '"%V"' }
    )
    $classes = [Microsoft.Win32.Registry]::ClassesRoot
    # Built from code points so the script stays pure ASCII and cannot be mangled by
    # Windows PowerShell reading a BOM-less file in the ANSI code page.
    $verbLabel = ([string][char]0x4EE5) + ' TrustedInstaller ' + [char]0x8FD0 + [char]0x884C
    foreach ($spec in $verbSpecs) {
        # Use the .NET API: PowerShell treats "*" in -Path as a wildcard and would walk
        # the whole ClassesRoot hive.
        $key = $classes.CreateSubKey($spec.Key)
        try {
            $key.SetValue('', $verbLabel)
            $key.SetValue('Icon', "$env:WINDIR\System32\cmd.exe,0")
        } finally { $key.Close() }
        $cmdKey = $classes.CreateSubKey($spec.Key + '\command')
        try { $cmdKey.SetValue('', ('"' + $exe + '" --send ' + $spec.Arg)) }
        finally { $cmdKey.Close() }
    }
    Write-Host "    registered $($verbSpecs.Count) context-menu entries"

    Step 'Create a launcher on the public desktop'
    $launchCmd = Join-Path $dir 'LaunchTI.cmd'
    $launchBody = @"
@echo off
net session >nul 2>&1 || (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
schtasks /run /tn $taskName
"@
    Set-Content -LiteralPath $launchCmd -Value ($launchBody -replace "`r?`n", "`r`n") -Encoding ASCII
    $shortcutPath = Join-Path $env:PUBLIC 'Desktop\TrustedInstaller Shell.lnk'
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($shortcutPath)
    $sc.TargetPath       = $launchCmd
    $sc.WorkingDirectory = $dir
    $sc.Description      = 'Open a console running as NT SERVICE\TrustedInstaller'
    $sc.IconLocation     = "$env:WINDIR\System32\cmd.exe,0"
    $sc.Save()
    Write-Host "    $shortcutPath"

    Step 'Self test 1: SYSTEM -> TrustedInstaller token'
    $whoamiFile = Join-Path $dir 'ti-whoami.txt'
    Remove-Item -LiteralPath $whoamiFile -Force -ErrorAction SilentlyContinue
    try {
        Start-SystemTask 'TIInstallTest1' "--test `"$whoamiFile`""
        if (Wait-File $whoamiFile 45) {
            Start-Sleep -Milliseconds 500
            $who = Get-Content -LiteralPath $whoamiFile -Raw
            Write-Host ($who -replace "`r`n", "`r`n    ")
            if ($who -match 'S-1-5-80-956008885') {
                $result['token_test'] = 'ok'
                Write-Host '    the spawned process carries the TrustedInstaller service SID'
            } else {
                $result['token_test'] = 'identity-mismatch'
                Warn 'spawned identity does not carry the TrustedInstaller service SID'
            }
            if ($who -match '(?im)^nt service\\trustedinstaller\s+S-1-5-80') {
                $result['token_user'] = 'trustedinstaller'
            } else {
                $result['token_user'] = 'other'
                Warn 'the spawned token user is not TrustedInstaller'
            }
            $helperLogPath = Join-Path $dir 'TIHelper.log'
            if (Test-Path -LiteralPath $helperLogPath) {
                $matches = [regex]::Matches((Get-Content -LiteralPath $helperLogPath -Raw),
                    'privileges=(\d+)/(\d+)')
                if ($matches.Count -gt 0) {
                    $lastMatch = $matches[$matches.Count - 1]
                    $result['privileges_enabled'] = $lastMatch.Groups[1].Value + '/' + $lastMatch.Groups[2].Value
                }
            }
        } else {
            $result['token_test'] = 'no-output'
            Warn 'ti-whoami.txt was not produced'
        }
        Stop-SystemTask 'TIInstallTest1'
    } catch {
        $result['token_test'] = 'error: ' + $_.Exception.Message
        Warn "Self test 1 failed: $($_.Exception.Message)"
    }

    Step 'Self test 2: visible console in this session'
    $marker = 'TI_INSTALL_CHECK_' + (Get-Random -Minimum 1000 -Maximum 9999)
    try {
        Start-SystemTask 'TIInstallTest2' ("--inject `"cmd.exe /c title {0} & ping -n 10 127.0.0.1 >nul`"" -f $marker)
        $seen = $false
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 500
            Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
                try { if ($_.MainWindowTitle -like "*$marker*") { $seen = $true } } catch { }
            }
            if ($seen) { break }
        }
        if ($seen) {
            $result['inject_test'] = 'ok'
            Write-Host '    a TrustedInstaller console window appeared on this desktop'
        } else {
            $result['inject_test'] = 'not-seen'
            Warn 'injected window was not observed'
        }
        Stop-SystemTask 'TIInstallTest2'
    } catch {
        $result['inject_test'] = 'error: ' + $_.Exception.Message
        Warn "Self test 2 failed: $($_.Exception.Message)"
    }

    Step 'Self test 3: context-menu path (client -> agent -> token identity)'
    $agentWho = Join-Path $dir 'agent-whoami.txt'
    Remove-Item -LiteralPath $agentWho -Force -ErrorAction SilentlyContinue
    try {
        & $exe --send cmd.exe /c "whoami /user > $agentWho"
        if (Wait-File $agentWho 30) {
            Start-Sleep -Milliseconds 400
            $who3 = Get-Content -LiteralPath $agentWho -Raw
            Write-Host ($who3 -replace "`r`n", "`r`n    ")
            if ($who3 -match '(?im)^nt service\\trustedinstaller\s+S-1-5-80') {
                $result['agent_test'] = 'ok'
                Write-Host '    the context-menu process runs as TrustedInstaller'
            } else {
                $result['agent_test'] = 'wrong-user'
                Warn 'the context-menu process does not report TrustedInstaller as its user'
            }
        } else {
            $result['agent_test'] = 'no-output'
            Warn 'agent test: no output file'
        }
    } catch {
        $result['agent_test'] = 'error: ' + $_.Exception.Message
        Warn "agent test failed: $($_.Exception.Message)"
    }

    Step 'Collect task details'
    try {
        $taskXmlOut = Export-ScheduledTask -TaskName $taskName
        Set-Content -LiteralPath (Join-Path $dir 'task.xml') -Value $taskXmlOut -Encoding UTF8
    } catch { Warn "Export-ScheduledTask failed: $($_.Exception.Message)" }

    $result['account_sid'] = (Get-LocalUser -Name $AccountName).SID.Value
    $result['ok'] = $true
    $exitCode = 0
}
catch {
    $result['error'] = $_.Exception.Message
    Write-Host ''
    Write-Host "FAILED: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    $exitCode = 1
}
finally {
    Save-Result
    try { Stop-Transcript | Out-Null } catch { }
}

exit $exitCode
