<#
.SYNOPSIS
    Switch Windows between "WSL mode" (hypervisor ON) and "VirtualBox mode" (hypervisor OFF).

.DESCRIPTION
    WSL2 runs on the Windows hypervisor (Hyper-V / Virtual Machine Platform). While that hypervisor
    is running, Oracle VirtualBox either runs very slowly (green "turtle" icon, it falls back to the
    Windows Hypervisor Platform API) or refuses to start VMs (VERR_VMX_NO_VMX, VERR_NEM_*, ...).
    When the hypervisor is off, WSL2 fails instead (error 0x80370102).

    This script shows what is going on and switches the hypervisor with bcdedit:
        WSL mode        -> hypervisorlaunchtype auto
        VirtualBox mode -> hypervisorlaunchtype off
    A reboot is required after every switch.

    Before every change the boot configuration (BCD) is exported to a timestamped backup in
    %ProgramData%\HypervisorSwitcher, and every action is logged there.

.PARAMETER Mode
    Status      Show the current state (read-only).
    WSL         Turn the hypervisor on (for WSL2, Docker Desktop, Hyper-V, Windows Sandbox).
    VirtualBox  Turn the hypervisor off (for VirtualBox at full speed).
    Omit to get an interactive menu.

.PARAMETER Reboot
    Reboot automatically after a switch, without asking.

.PARAMETER NoPrompt
    Never ask questions (no reboot unless -Reboot; optional features are not enabled).

.EXAMPLE
    .\Switch-Hypervisor.ps1
    .\Switch-Hypervisor.ps1 -Mode Status
    .\Switch-Hypervisor.ps1 -Mode VirtualBox -Reboot
    .\Switch-Hypervisor.ps1 -Mode WSL -NoPrompt

.NOTES
    Requires Windows 10/11 and administrator rights (the script asks for elevation itself).
    Compatible with Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [ValidateSet('Status', 'WSL', 'VirtualBox')]
    [string]$Mode,
    [switch]$Reboot,
    [switch]$NoPrompt,
    [Parameter(DontShow)]
    [switch]$PauseAtEnd
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HypervisorSwitcher'
$script:LogFile = Join-Path $script:DataDir 'HypervisorSwitcher.log'
$script:DataDirReady = $false
$script:DataDirError = $null

# ---------------------------------------------------------------------------
# Elevation
# ---------------------------------------------------------------------------
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Host 'Administrator rights are required. Requesting elevation...' -ForegroundColor Yellow
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Mode)     { $argList += @('-Mode', $Mode) }
    if ($Reboot)   { $argList += '-Reboot' }
    if ($NoPrompt) { $argList += '-NoPrompt' }
    if ($Mode)     { $argList += '-PauseAtEnd' }   # keep the new window open so the output can be read
    try {
        Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs | Out-Null
        exit 0
    } catch {
        Write-Host 'Elevation was cancelled or failed. Run this script as Administrator.' -ForegroundColor Red
        exit 1
    }
}

# ---------------------------------------------------------------------------
# Data folder protection
# ---------------------------------------------------------------------------
# By default any user can create folders under C:\ProgramData. If another (non-admin) user created
# the HypervisorSwitcher folder first, they would own it and could replace a BCD backup (which you
# might later restore with bcdedit /import as admin) or turn the folder/log into a link so that this
# elevated script writes somewhere else. So before anything is written there, the folder must:
#   - not be a junction / symbolic link,
#   - be owned by Administrators, SYSTEM, TrustedInstaller or the admin running this script,
#   - have a locked ACL: only Administrators and SYSTEM, no inherited permissions,
#   - contain only files (no sub-folders, no links) with a trusted owner.
$script:SidAdmins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
$script:SidSystem = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
$script:TrustedOwnerSids = @(
    'S-1-5-32-544',                                                    # BUILTIN\Administrators
    'S-1-5-18',                                                        # NT AUTHORITY\SYSTEM
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',  # NT SERVICE\TrustedInstaller
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value      # the (elevated) admin running this
)

function Test-IsReparsePoint {
    param($Item)
    return [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Get-OwnerSid {
    param([string]$Path)
    return (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
}

function Resolve-SidName {
    param([string]$Sid)
    try { return (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

function New-DataDirSecurity {
    param([switch]$WithOwner)
    $sec = New-Object Security.AccessControl.DirectorySecurity
    if ($WithOwner) { $sec.SetOwner($script:SidAdmins) }
    $sec.SetAccessRuleProtection($true, $false)   # no inherited permissions from C:\ProgramData
    foreach ($sid in $script:SidAdmins, $script:SidSystem) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $sec.AddAccessRule($rule)
    }
    return $sec
}

function Set-DirectorySecurity {
    # Writes only the sections set in $Security (Set-Acl would also try to write the audit
    # section, which needs SeSecurityPrivilege). Works on .NET Framework and .NET (PS 7).
    param([string]$Path, [Security.AccessControl.DirectorySecurity]$Security)
    $di = New-Object IO.DirectoryInfo $Path
    if ($PSVersionTable.PSVersion.Major -le 5) { $di.SetAccessControl($Security) }
    else { [IO.FileSystemAclExtensions]::SetAccessControl($di, $Security) }
}

function New-SecureDirectory {
    # Create the folder with the locked ACL already applied, so there is no window in which
    # other users could write into it. Falls back to create-then-lock on old .NET versions
    # (any item planted in that short window is caught by the content check afterwards).
    param([string]$Path)
    $sec = New-DataDirSecurity -WithOwner
    if ($PSVersionTable.PSVersion.Major -le 5) {
        [IO.Directory]::CreateDirectory($Path, $sec) | Out-Null
        return
    }
    $ext = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($ext -and $ext.GetMethod('Create', [type[]]@([IO.DirectoryInfo], [Security.AccessControl.DirectorySecurity]))) {
        $ext::Create((New-Object IO.DirectoryInfo $Path), $sec)
    } else {
        New-Item -ItemType Directory -Path $Path | Out-Null
        Set-DirectorySecurity $Path $sec
    }
}

function Assert-TrustedItem {
    param([string]$Path, [string]$What)
    $item = Get-Item -LiteralPath $Path -Force
    if (Test-IsReparsePoint $item) {
        throw "$What '$Path' is a junction or symbolic link. It may have been planted to redirect this script's writes. Check it, delete it, and run the script again."
    }
    $owner = Get-OwnerSid $Path
    if ($script:TrustedOwnerSids -notcontains $owner) {
        throw "$What '$Path' is owned by '$(Resolve-SidName $owner)', not by an administrator. Another user may have created it to tamper with the backups. Check it, delete it, and run the script again."
    }
    return $item
}

function Initialize-DataDir {
    # Verifies (and creates/locks) the backup & log folder. Throws if it cannot be trusted.
    if ($script:DataDirReady) { return }
    if ($script:DataDirError) { throw $script:DataDirError }
    try {
        $dir = $script:DataDir
        if (Test-Path -LiteralPath $dir) {
            $item = Assert-TrustedItem $dir 'The data folder'
            if (-not $item.PSIsContainer) { throw "'$dir' exists but is not a folder. Check it, delete it, and run the script again." }
            # Lock the ACL (also upgrades folders created by older versions of this script).
            Set-DirectorySecurity $dir (New-DataDirSecurity)
        } else {
            New-SecureDirectory $dir
        }

        # Verify again now that nobody else can write here.
        Assert-TrustedItem $dir 'The data folder' | Out-Null
        foreach ($child in @(Get-ChildItem -LiteralPath $dir -Force)) {
            if ($child.PSIsContainer -and -not (Test-IsReparsePoint $child)) {
                throw "Unexpected sub-folder '$($child.FullName)' in the data folder. Check it, delete it, and run the script again."
            }
            Assert-TrustedItem $child.FullName 'The item' | Out-Null
        }
        $script:DataDirReady = $true
    } catch {
        $script:DataDirError = "Data folder check failed: $($_.Exception.Message)"
        throw $script:DataDirError
    }
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-Log {
    param([string]$Message)
    try {
        if (-not $script:DataDirReady) { return }   # never write into an untrusted folder
        $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
        Add-Content -Path $script:LogFile -Value $line -Encoding UTF8
    } catch { }   # logging must never break the script
}

function Write-Info  { param([string]$m) Write-Host "  $m" }
function Write-Good  { param([string]$m) Write-Host "  [OK]   $m" -ForegroundColor Green }
function Write-Warn  { param([string]$m) Write-Host "  [WARN] $m" -ForegroundColor Yellow }
function Write-Bad   { param([string]$m) Write-Host "  [FAIL] $m" -ForegroundColor Red }
function Write-Title { param([string]$m) Write-Host ''; Write-Host "== $m ==" -ForegroundColor Cyan }

function Confirm-Action {
    param([string]$Question)
    if ($NoPrompt) { return $false }
    while ($true) {
        $a = Read-Host "$Question (Y/N)"
        if ($a -match '^(y|yes|s|sim)$') { return $true }
        if ($a -match '^(n|no|nao)$')    { return $false }
    }
}

function Test-WslInstalled {
    return [bool](Get-Command wsl.exe -ErrorAction SilentlyContinue)
}

function Invoke-Wsl {
    # wsl.exe prints UTF-16 by default; WSL_UTF8=1 makes the output readable in PowerShell.
    param([string[]]$Arguments)
    $old = $env:WSL_UTF8
    $env:WSL_UTF8 = '1'
    try {
        $out = & wsl.exe @Arguments 2>&1 | Out-String
        return ($out -replace "`0", '').TrimEnd()
    } finally {
        $env:WSL_UTF8 = $old
    }
}

# ---------------------------------------------------------------------------
# State gathering (read-only)
# ---------------------------------------------------------------------------
function Get-HypervisorLaunchType {
    # Element names in bcdedit output are not localized, so this works on any Windows language.
    $out = & bcdedit.exe /enum '{current}' 2>&1
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $($out -join ' ')" }
    foreach ($line in $out) {
        if ($line -match '^\s*hypervisorlaunchtype\s+(\S+)') { return $Matches[1] }
    }
    return 'NotSet'   # not present = Windows default (Auto when Hyper-V/VMP is installed)
}

function Get-OptionalFeatureState {
    param([string]$Name)
    try {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop
        if ($null -eq $f) { return 'NotAvailable' }
        return [string]$f.State
    } catch {
        return 'NotAvailable'
    }
}

function Get-VbsInfo {
    $info = [pscustomobject]@{ VbsRunning = $false; HvciRunning = $false; CredGuardRunning = $false; Known = $false }
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $info.Known = $true
        $info.VbsRunning = ($dg.VirtualizationBasedSecurityStatus -eq 2)
        $running = @($dg.SecurityServicesRunning)
        $info.CredGuardRunning = ($running -contains 1)
        $info.HvciRunning      = ($running -contains 2)
    } catch { }
    return $info
}

function Get-VirtualBoxVersion {
    foreach ($key in 'HKLM:\SOFTWARE\Oracle\VirtualBox', 'HKLM:\SOFTWARE\WOW6432Node\Oracle\VirtualBox') {
        try {
            $p = Get-ItemProperty -Path $key -ErrorAction Stop
            if ($p.PSObject.Properties['VersionExt']) { return [string]$p.VersionExt }
            if ($p.PSObject.Properties['Version'])    { return [string]$p.Version }
            return 'installed (version unknown)'
        } catch { }
    }
    return $null
}

function Get-SystemState {
    $cs  = Get-CimInstance Win32_ComputerSystem
    $cpu = @(Get-CimInstance Win32_Processor)[0]
    $fw  = $null
    if ($cpu.PSObject.Properties['VirtualizationFirmwareEnabled']) { $fw = $cpu.VirtualizationFirmwareEnabled }

    [pscustomobject]@{
        LaunchType        = Get-HypervisorLaunchType
        HypervisorRunning = [bool]$cs.HypervisorPresent
        FirmwareVirt      = $fw
        CpuName           = ([string]$cpu.Name).Trim()
        FeatWSL           = Get-OptionalFeatureState 'Microsoft-Windows-Subsystem-Linux'
        FeatVMP           = Get-OptionalFeatureState 'VirtualMachinePlatform'
        FeatHyperV        = Get-OptionalFeatureState 'Microsoft-Hyper-V-All'
        FeatWHP           = Get-OptionalFeatureState 'HypervisorPlatform'
        FeatSandbox       = Get-OptionalFeatureState 'Containers-DisposableClientVM'
        Vbs               = Get-VbsInfo
        VBoxVersion       = Get-VirtualBoxVersion
        WslInstalled      = Test-WslInstalled
    }
}

# ---------------------------------------------------------------------------
# Status / diagnose
# ---------------------------------------------------------------------------
function Show-Status {
    Write-Title 'Collecting information (this can take a few seconds)'
    $s = Get-SystemState

    $configuredOn = ($s.LaunchType -ne 'Off')

    Write-Title 'Hypervisor'
    Write-Info ("Boot setting (hypervisorlaunchtype): {0}" -f $s.LaunchType)
    Write-Info ("Hypervisor running right now      : {0}" -f $(if ($s.HypervisorRunning) { 'YES' } else { 'NO' }))
    Write-Info ("CPU                                : {0}" -f $s.CpuName)
    if ($s.HypervisorRunning) {
        Write-Info 'CPU virtualization in BIOS/UEFI   : (cannot be read while the hypervisor runs; it is clearly enabled)'
    } elseif ($null -ne $s.FirmwareVirt) {
        Write-Info ("CPU virtualization in BIOS/UEFI   : {0}" -f $(if ($s.FirmwareVirt) { 'Enabled' } else { 'DISABLED' }))
    }

    Write-Title 'Windows optional features'
    Write-Info ("Windows Subsystem for Linux        : {0}" -f $s.FeatWSL)
    Write-Info ("Virtual Machine Platform (WSL2)    : {0}" -f $s.FeatVMP)
    Write-Info ("Hyper-V                            : {0}" -f $s.FeatHyperV)
    Write-Info ("Windows Hypervisor Platform        : {0}" -f $s.FeatWHP)
    Write-Info ("Windows Sandbox                    : {0}" -f $s.FeatSandbox)

    Write-Title 'Virtualization-based security'
    if ($s.Vbs.Known) {
        Write-Info ("VBS running                        : {0}" -f $s.Vbs.VbsRunning)
        Write-Info ("Memory Integrity (HVCI) running    : {0}" -f $s.Vbs.HvciRunning)
        Write-Info ("Credential Guard running           : {0}" -f $s.Vbs.CredGuardRunning)
    } else {
        Write-Info 'Not available on this Windows edition / could not be read.'
    }

    Write-Title 'Software'
    Write-Info ("VirtualBox                         : {0}" -f $(if ($s.VBoxVersion) { $s.VBoxVersion } else { 'not found' }))
    Write-Info ("WSL                                : {0}" -f $(if ($s.WslInstalled) { 'wsl.exe found' } else { 'not found' }))
    if ($s.WslInstalled) {
        Write-Host ''
        Write-Info 'wsl --list --verbose:'
        (Invoke-Wsl @('--list', '--verbose')) -split "`r?`n" | ForEach-Object { Write-Info "    $_" }
    }

    # ---- Summary ----
    Write-Title 'Summary'
    if ($s.HypervisorRunning -and $configuredOn)          { Write-Good 'Current mode: WSL (hypervisor ON). WSL2 works; VirtualBox will be slow or fail.' }
    elseif (-not $s.HypervisorRunning -and -not $configuredOn) { Write-Good 'Current mode: VirtualBox (hypervisor OFF). VirtualBox runs at full speed; WSL2 will NOT start.' }
    elseif ($s.HypervisorRunning -and -not $configuredOn) {
        Write-Warn 'Boot setting is OFF but the hypervisor is still running.'
        if ($s.Vbs.VbsRunning) {
            Write-Warn 'Virtualization-based security (Memory Integrity / Credential Guard) is keeping it on.'
        } else {
            Write-Warn 'A reboot is probably pending. Reboot to enter VirtualBox mode.'
        }
    } else {
        Write-Warn 'Boot setting is ON but the hypervisor is not running. A reboot is pending (or virtualization is disabled in BIOS).'
    }

    # ---- Warnings / advice ----
    if ($null -ne $s.FirmwareVirt -and -not $s.FirmwareVirt -and -not $s.HypervisorRunning) {
        Write-Bad 'CPU virtualization (Intel VT-x / AMD-V / SVM) is disabled in BIOS/UEFI. Neither WSL2 nor VirtualBox 64-bit VMs will work until you enable it.'
    }
    if ($s.Vbs.HvciRunning) {
        Write-Warn 'Memory Integrity is ON. It forces the hypervisor to run, so VirtualBox mode cannot fully work.'
        Write-Info '       To turn it off: Windows Security > Device security > Core isolation details > Memory integrity = Off, then reboot.'
    }
    if ($s.Vbs.CredGuardRunning) {
        Write-Warn 'Credential Guard is ON. It forces the hypervisor to run (usually set by company policy).'
    }
    if ($s.WslInstalled -and $s.FeatVMP -ne 'Enabled' -and $s.FeatVMP -ne 'NotAvailable') {
        Write-Warn 'Virtual Machine Platform is not enabled: WSL2 will not work even in WSL mode. Use the "Switch to WSL mode" option to enable it.'
    }
    if ($s.FeatWHP -eq 'Enabled') {
        Write-Info 'Note: Windows Hypervisor Platform is enabled. It only lets VirtualBox run (slowly) on top of the hypervisor; it is harmless.'
    }

    Write-Log ("STATUS launchtype={0} running={1} vbs={2} hvci={3}" -f $s.LaunchType, $s.HypervisorRunning, $s.Vbs.VbsRunning, $s.Vbs.HvciRunning)
    return $s
}

# ---------------------------------------------------------------------------
# Switching
# ---------------------------------------------------------------------------
function Backup-Bcd {
    Initialize-DataDir   # throws (and nothing is changed) if the folder cannot be trusted
    $file = Join-Path $script:DataDir ("bcd-backup-{0}.bak" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $out = & bcdedit.exe /export "$file" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not back up the boot configuration: $($out -join ' ')" }
    Write-Good "Boot configuration backed up to: $file"
    Write-Info  "(restore with:  bcdedit /import `"$file`" )"
    Write-Log "BACKUP $file"
}

function Set-HypervisorLaunchType {
    param([ValidateSet('auto', 'off')][string]$Value)
    $out = & bcdedit.exe /set '{current}' hypervisorlaunchtype $Value 2>&1
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $($out -join ' ')" }
    Write-Good "hypervisorlaunchtype set to '$Value'."
    Write-Log "SET hypervisorlaunchtype=$Value"
}

function Request-Reboot {
    Write-Host ''
    Write-Warn 'A reboot is required for the change to take effect.'
    if ($Reboot -or (Confirm-Action 'Reboot now?')) {
        Write-Log 'REBOOT requested'
        Write-Info 'Rebooting in 5 seconds... (close this window to cancel)'
        Start-Sleep -Seconds 5
        Restart-Computer -Force
    } else {
        Write-Info 'OK. Remember to reboot before using WSL / VirtualBox.'
    }
}

function Switch-ToWsl {
    Write-Title 'Switching to WSL mode (hypervisor ON)'
    Initialize-DataDir   # check the backup folder before changing anything
    $current = Get-HypervisorLaunchType
    $needReboot = $false

    if ($current -eq 'Auto') {
        Write-Good 'Boot setting is already Auto.'
    } else {
        Backup-Bcd
        Set-HypervisorLaunchType 'auto'
        $needReboot = $true
    }

    # WSL2 needs these features; offer to enable missing ones.
    foreach ($feat in 'VirtualMachinePlatform', 'Microsoft-Windows-Subsystem-Linux') {
        $state = Get-OptionalFeatureState $feat
        if ($state -eq 'Enabled' -or $state -eq 'NotAvailable') { continue }
        Write-Warn "Windows feature '$feat' is $state (WSL2 needs it)."
        if (Confirm-Action "Enable '$feat' now?") {
            try {
                $r = Enable-WindowsOptionalFeature -Online -FeatureName $feat -All -NoRestart -ErrorAction Stop
                Write-Good "'$feat' enabled."
                Write-Log "FEATURE enabled $feat"
                if ($r.RestartNeeded) { $needReboot = $true }
            } catch {
                Write-Bad "Could not enable '$feat': $($_.Exception.Message)"
            }
        }
    }

    if (-not $needReboot -and (Get-CimInstance Win32_ComputerSystem).HypervisorPresent) {
        Write-Good 'Already in WSL mode. Nothing to do.'
        return
    }
    Request-Reboot
}

function Switch-ToVirtualBox {
    Write-Title 'Switching to VirtualBox mode (hypervisor OFF)'
    Initialize-DataDir   # check the backup folder before changing anything (or shutting down WSL)

    if (Test-WslInstalled) {
        Write-Info 'Shutting down WSL...'
        try { Invoke-Wsl @('--shutdown') | Out-Null; Write-Good 'WSL shut down.' }
        catch { Write-Warn "Could not shut down WSL: $($_.Exception.Message)" }
    }

    $current = Get-HypervisorLaunchType
    $needReboot = $false
    if ($current -eq 'Off') {
        Write-Good 'Boot setting is already Off.'
    } else {
        Backup-Bcd
        Set-HypervisorLaunchType 'off'
        $needReboot = $true
    }

    $vbs = Get-VbsInfo
    if ($vbs.HvciRunning) {
        Write-Warn 'Memory Integrity (Core isolation) is ON and will keep the hypervisor running.'
        Write-Info '       Turn it off in: Windows Security > Device security > Core isolation details > Memory integrity.'
    }
    if ($vbs.CredGuardRunning) {
        Write-Warn 'Credential Guard is ON and will keep the hypervisor running (often enforced by company policy).'
    }
    if ((Get-OptionalFeatureState 'Containers-DisposableClientVM') -eq 'Enabled') {
        Write-Info 'Note: Windows Sandbox will not work while in VirtualBox mode.'
    }
    if ((Get-OptionalFeatureState 'Microsoft-Hyper-V-All') -eq 'Enabled') {
        Write-Info 'Note: Hyper-V VMs and Docker Desktop (WSL2 backend) will not work while in VirtualBox mode.'
    }

    if (-not $needReboot -and -not (Get-CimInstance Win32_ComputerSystem).HypervisorPresent) {
        Write-Good 'Already in VirtualBox mode. Nothing to do.'
        return
    }
    Request-Reboot
}

function Open-DataFolder {
    Initialize-DataDir
    Write-Info "Backups and log: $script:DataDir"
    Start-Process explorer.exe -ArgumentList "`"$script:DataDir`""
}

# ---------------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------------
function Show-Menu {
    while ($true) {
        $lt = 'unknown'; $run = 'unknown'
        try { $lt = Get-HypervisorLaunchType } catch { }
        try { $run = if ((Get-CimInstance Win32_ComputerSystem).HypervisorPresent) { 'ON' } else { 'OFF' } } catch { }

        Write-Host ''
        Write-Host '============================================' -ForegroundColor Cyan
        Write-Host '   WSL  <->  VirtualBox  hypervisor switch'   -ForegroundColor Cyan
        Write-Host '============================================' -ForegroundColor Cyan
        Write-Host ("   Boot setting: {0,-8} Running now: {1}" -f $lt, $run)
        Write-Host ''
        Write-Host '   1) Show status / diagnose'
        Write-Host '   2) Switch to WSL mode        (hypervisor ON)'
        Write-Host '   3) Switch to VirtualBox mode (hypervisor OFF)'
        Write-Host '   4) Open backup/log folder'
        Write-Host '   5) Reboot now'
        Write-Host '   Q) Quit'
        Write-Host ''
        $choice = Read-Host 'Choose an option'

        try {
            switch -Regex ($choice) {
                '^1$'    { Show-Status | Out-Null }
                '^2$'    { Switch-ToWsl }
                '^3$'    { Switch-ToVirtualBox }
                '^4$'    { Open-DataFolder }
                '^5$'    { if (Confirm-Action 'Reboot the computer now?') { Write-Log 'REBOOT (menu)'; Restart-Computer -Force } }
                '^[qQ]$' { return }
                default  { Write-Warn 'Invalid option.' }
            }
        } catch {
            Write-Bad $_.Exception.Message
            Write-Log "ERROR $($_.Exception.Message)"
        }
    }
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
try {
    Initialize-DataDir
} catch {
    Write-Bad $_.Exception.Message
    Write-Warn 'Logging, backups and switching are disabled until this is fixed. Status still works.'
}

try {
    switch ($Mode) {
        'Status'     { Show-Status | Out-Null }
        'WSL'        { Switch-ToWsl }
        'VirtualBox' { Switch-ToVirtualBox }
        default      { Show-Menu }
    }
    $exitCode = 0
} catch {
    Write-Bad $_.Exception.Message
    Write-Log "ERROR $($_.Exception.Message)"
    $exitCode = 1
}
if ($PauseAtEnd) { Write-Host ''; Read-Host 'Press Enter to close' | Out-Null }
exit $exitCode
