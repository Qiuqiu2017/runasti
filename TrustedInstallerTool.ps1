<#
    RunAsTI · TrustedInstaller 工具（单文件入口）

    用法：
      .\TrustedInstallerTool.ps1 -Install                      安装（自动请求管理员权限）
      .\TrustedInstallerTool.ps1 -Install -NoStickyKeys        安装但不要锁屏 Shift×5 钩子
      .\TrustedInstallerTool.ps1 -Install -Password "YourPass" 自定义账户密码
      .\TrustedInstallerTool.ps1 -Status                       查看当前状态
      .\TrustedInstallerTool.ps1 -Uninstall                    完全卸载（含配置目录与用户配置文件）

    需要 Windows 10/11，PowerShell 5.1+。
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Status,
    [string]$AccountName = 'TrustedInstaller',
    [string]$Password    = 'secrettrustedinstaller',
    [switch]$NoStickyKeys
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Show-Status {
    Write-Host ''
    Write-Host 'RunAsTI 状态' -ForegroundColor Cyan
    $user = Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue
    Write-Host ("  账户       : " + $(if ($user) { "存在 ($($user.SID.Value))" } else { '未安装' }))
    foreach ($t in @('TrustedInstallerShell', 'TrustedInstallerLauncher')) {
        $state = '未知'
        try {
            $task = Get-ScheduledTask -TaskName $t -ErrorAction Stop
            $state = $task.State
        } catch { $state = '不存在（或需要管理员权限查看）' }
        Write-Host ("  计划任务   : $t -> $state")
    }
    $classes = [Microsoft.Win32.Registry]::ClassesRoot
    $verbs = @('*\shell\RunAsTrustedInstaller', 'Directory\shell\RunAsTrustedInstaller',
               'Drive\shell\RunAsTrustedInstaller', 'Directory\Background\shell\RunAsTrustedInstaller')
    $found = 0
    foreach ($k in $verbs) { $key = $classes.OpenSubKey($k); if ($key) { $found++; $key.Close() } }
    Write-Host ("  右键菜单   : $found / 4")
    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
    $dbg = $null
    try { $dbg = (Get-ItemProperty -Path $ifeo -Name Debugger -ErrorAction SilentlyContinue).Debugger } catch { }
    Write-Host ("  锁屏 Shift×5: " + $(if ($dbg) { "已安装 -> $dbg" } else { '未安装' }))
    Write-Host ''
}

if ($Status) { Show-Status; exit 0 }

if (-not ($Install -or $Uninstall)) {
    Write-Host '用法: .\TrustedInstallerTool.ps1 -Install | -Uninstall | -Status' -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Admin)) {
    Write-Host '需要管理员权限，正在请求提升...' -ForegroundColor Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Install) {
        $argList += '-Install', '-AccountName', "`"$AccountName`"", '-Password', "`"$Password`""
        if ($NoStickyKeys) { $argList += '-NoStickyKeys' }
    }
    if ($Uninstall) { $argList += '-Uninstall', '-AccountName', "`"$AccountName`"" }
    try {
        Start-Process -FilePath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') `
            -Verb RunAs -ArgumentList $argList -Wait
    } catch {
        Write-Host "提升失败: $($_.Exception.Message)" -ForegroundColor Red
    }
    exit 0
}

if ($Install) {
    $script = Join-Path $root 'Install-TrustedInstaller.ps1'
    & $script -AccountName $AccountName -Password $Password -NoStickyKeys:$NoStickyKeys
    exit $LASTEXITCODE
}

$script = Join-Path $root 'Uninstall-TrustedInstaller.ps1'
& $script -AccountName $AccountName
exit $LASTEXITCODE
