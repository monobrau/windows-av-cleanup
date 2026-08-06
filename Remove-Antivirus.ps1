#Requires -Version 5.1
<#
.SYNOPSIS
    Detects and removes legacy antivirus agents (Cylance, Webroot) from Windows endpoints.

.DESCRIPTION
    MSP-oriented cleanup for migrating off CylancePROTECT/OPTICS and Webroot SecureAnywhere
    (OpenText Core Endpoint Protection). Attempts vendor silent uninstall first, then sweeps
    services, drivers, processes, registry keys, scheduled tasks, Run keys, and leftover folders.
    Dry-run by default.

.PARAMETER Delete
    Actually remove/uninstall matched items. Without this switch, only reports findings.

.PARAMETER Vendor
    Which product(s) to target. Accepts Cylance, Webroot, or All (default).

.PARAMETER SkipUninstaller
    Skip vendor uninstallers and only perform residual cleanup (services/files/registry).

.PARAMETER CylancePassword
    Optional uninstall password when Cylance self-protection / password protection is enabled.
    Passed to msiexec as UNINSTALL_PASSWORD=... when provided.

.PARAMETER WebrootKeyCode
    Optional Webroot keycode (XXXX-XXXX-XXXX-XXXX-XXXX). When omitted, the script attempts to
    discover the machine's own keycode from local WR* registry hives.

.PARAMETER Force
    Continue aggressive residual cleanup even when the vendor uninstaller fails or is missing.
#>
[CmdletBinding()]
param(
    [switch]$Delete,
    [ValidateSet('All', 'Cylance', 'Webroot')]
    [string]$Vendor = 'All',
    [switch]$SkipUninstaller,
    [string]$CylancePassword,
    [string]$WebrootKeyCode,
    [switch]$Force
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'
$WarningPreference = 'Continue'

# Safe for ScreenConnect Backstage (SYSTEM), #!ps command console, and local shells:
# never prompt, never pop UI, tolerate missing $IsWindows on Windows PowerShell 5.1.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch { }

$ScriptVersion = '1.1.0'

$isWindowsOs = $false
if ($env:OS -like '*Windows*') {
    $isWindowsOs = $true
}
elseif (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) {
    $isWindowsOs = [bool]$IsWindows
}

if (-not $isWindowsOs) {
    Write-Output 'ERROR: This script supports Windows endpoints only.'
    return
}

#region Helpers

function Write-Result {
    param(
        [string]$Type,
        [string]$Status,
        [string]$Path,
        [string]$Detail = ''
    )

    $line = "[$Type] $Status : $Path"
    if ($Detail) {
        $line += " ($Detail)"
    }

    Write-Output $line
}

function Get-RuntimeIdentity {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $sid = $identity.User.Value
    $isSystem = ($sid -eq 'S-1-5-18') -or ($identity.Name -eq 'NT AUTHORITY\SYSTEM')
    $isAdmin = $isSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    [pscustomobject]@{
        Account     = $identity.Name
        Sid         = $sid
        IsSystem    = $isSystem
        IsElevated  = $isAdmin
        HostName    = $Host.Name
        # ScriptBlock download (SC #!ps / Backstage paste) has no PSCommandPath
        InvokeMode  = $(if ($PSCommandPath) { 'File' } else { 'ScriptBlock' })
    }
}

function Test-IsAdministrator {
    return [bool]((Get-RuntimeIdentity).IsElevated)
}

function New-ActionStats {
    [pscustomobject]@{
        WouldRunUninstallers = 0
        RanUninstallers      = 0
        FailedUninstallers   = 0
        WouldStopProcesses   = 0
        StoppedProcesses     = 0
        FailedProcesses      = 0
        WouldRemoveServices  = 0
        RemovedServices      = 0
        FailedServices       = 0
        WouldRemoveTasks     = 0
        RemovedTasks         = 0
        FailedTasks          = 0
        WouldRemoveDrivers   = 0
        RemovedDrivers       = 0
        FailedDrivers        = 0
        WouldRemoveFolders   = 0
        RemovedFolders       = 0
        FailedFolders        = 0
        WouldRemoveFiles     = 0
        RemovedFiles         = 0
        FailedFiles          = 0
        WouldRemoveRegKeys   = 0
        RemovedRegKeys       = 0
        FailedRegKeys        = 0
        WouldRemoveRegValues = 0
        RemovedRegValues     = 0
        FailedRegValues      = 0
        WouldDisableSelfProt = 0
        DisabledSelfProt     = 0
        FailedSelfProt       = 0
        RebootRecommended    = $false
    }
}

function Get-UninstallEntriesByPattern {
    param([string]$DisplayNamePattern)

    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($path in $paths) {
        Get-ItemProperty -Path $path -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and $_.DisplayName -match $DisplayNamePattern }
    }
}

function Get-ServicesByPattern {
    param(
        [string[]]$ExactNames = @(),
        [string]$NamePattern = '',
        [string]$DisplayNamePattern = '',
        [string]$PathPattern = ''
    )

    Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
        Where-Object {
            ($ExactNames -and ($ExactNames -contains $_.Name)) -or
            ($NamePattern -and $_.Name -match $NamePattern) -or
            ($DisplayNamePattern -and $_.DisplayName -match $DisplayNamePattern) -or
            ($PathPattern -and $_.PathName -and $_.PathName -match $PathPattern)
        }
}

function Get-ScheduledTasksByPattern {
    param([string]$Pattern)

    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        return @()
    }

    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object {
            $_.TaskName -match $Pattern -or
            $_.TaskPath -match $Pattern
        }
}

function Invoke-ProcessStopAction {
    param(
        [string[]]$ProcessNames,
        [ref]$Stats
    )

    foreach ($name in $ProcessNames) {
        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($proc in $procs) {
            $detail = "PID $($proc.Id)"
            if (-not $Delete) {
                Write-Result -Type 'Process' -Status 'WOULD STOP' -Path $proc.ProcessName -Detail $detail
                $Stats.Value.WouldStopProcesses++
                continue
            }

            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction Stop
                Write-Result -Type 'Process' -Status 'STOPPED' -Path $proc.ProcessName -Detail $detail
                $Stats.Value.StoppedProcesses++
            }
            catch {
                Write-Result -Type 'Process' -Status 'FAILED' -Path $proc.ProcessName -Detail $_.Exception.Message
                $Stats.Value.FailedProcesses++
            }
        }
    }
}

function Invoke-ServiceRemoveAction {
    param(
        [object]$Service,
        [ref]$Stats
    )

    $name = $Service.Name
    $detail = "{0}, state {1}" -f $Service.DisplayName, $Service.State

    if (-not $Delete) {
        Write-Result -Type 'Service' -Status 'WOULD STOP/DELETE' -Path $name -Detail $detail
        $Stats.Value.WouldRemoveServices++
        return
    }

    try {
        if ($Service.State -eq 'Running') {
            Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
            & sc.exe stop $name 2>&1 | Out-Null
            Start-Sleep -Seconds 2
        }

        & sc.exe delete $name 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1060) {
            Write-Result -Type 'Service' -Status 'DELETED' -Path $name -Detail $detail
            $Stats.Value.RemovedServices++
            $Stats.Value.RebootRecommended = $true
        }
        else {
            Write-Result -Type 'Service' -Status 'FAILED' -Path $name -Detail ("sc delete exit {0}" -f $LASTEXITCODE)
            $Stats.Value.FailedServices++
            $Stats.Value.RebootRecommended = $true
        }
    }
    catch {
        Write-Result -Type 'Service' -Status 'FAILED' -Path $name -Detail $_.Exception.Message
        $Stats.Value.FailedServices++
    }
}

function Invoke-ScheduledTaskRemoveAction {
    param(
        [object]$Task,
        [ref]$Stats
    )

    $path = "$($Task.TaskPath)$($Task.TaskName)"

    if (-not $Delete) {
        Write-Result -Type 'ScheduledTask' -Status 'WOULD REMOVE' -Path $path
        $Stats.Value.WouldRemoveTasks++
        return
    }

    try {
        Unregister-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -Confirm:$false -ErrorAction Stop
        Write-Result -Type 'ScheduledTask' -Status 'REMOVED' -Path $path
        $Stats.Value.RemovedTasks++
    }
    catch {
        Write-Result -Type 'ScheduledTask' -Status 'FAILED' -Path $path -Detail $_.Exception.Message
        $Stats.Value.FailedTasks++
    }
}

function Invoke-FolderRemoveAction {
    param(
        [string]$Path,
        [ref]$Stats
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    if (-not $Delete) {
        Write-Result -Type 'Folder' -Status 'WOULD REMOVE' -Path $Path
        $Stats.Value.WouldRemoveFolders++
        return
    }

    try {
        Take-OwnershipRecursive -Path $Path -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Write-Result -Type 'Folder' -Status 'REMOVED' -Path $Path
        $Stats.Value.RemovedFolders++
    }
    catch {
        Write-Result -Type 'Folder' -Status 'FAILED' -Path $Path -Detail $_.Exception.Message
        $Stats.Value.FailedFolders++
        $Stats.Value.RebootRecommended = $true
    }
}

function Invoke-FileRemoveAction {
    param(
        [string]$Path,
        [ref]$Stats
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    if (-not $Delete) {
        Write-Result -Type 'File' -Status 'WOULD REMOVE' -Path $Path
        $Stats.Value.WouldRemoveFiles++
        return
    }

    try {
        Take-OwnershipRecursive -Path $Path -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        Write-Result -Type 'File' -Status 'REMOVED' -Path $Path
        $Stats.Value.RemovedFiles++
    }
    catch {
        Write-Result -Type 'File' -Status 'FAILED' -Path $Path -Detail $_.Exception.Message
        $Stats.Value.FailedFiles++
        $Stats.Value.RebootRecommended = $true
    }
}

function Invoke-RegistryKeyRemoveAction {
    param(
        [string]$Path,
        [ref]$Stats
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    if (-not $Delete) {
        Write-Result -Type 'RegistryKey' -Status 'WOULD REMOVE' -Path $Path
        $Stats.Value.WouldRemoveRegKeys++
        return
    }

    try {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        Write-Result -Type 'RegistryKey' -Status 'REMOVED' -Path $Path
        $Stats.Value.RemovedRegKeys++
    }
    catch {
        # Retry after taking ownership of stubborn AV-protected keys
        try {
            Take-RegistryOwnership -Path $Path
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            Write-Result -Type 'RegistryKey' -Status 'REMOVED' -Path $Path -Detail 'after ownership take'
            $Stats.Value.RemovedRegKeys++
        }
        catch {
            Write-Result -Type 'RegistryKey' -Status 'FAILED' -Path $Path -Detail $_.Exception.Message
            $Stats.Value.FailedRegKeys++
        }
    }
}

function Invoke-RegistryValueRemoveAction {
    param(
        [string]$Path,
        [string]$Name,
        [ref]$Stats
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    $props = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $props -or -not ($props.PSObject.Properties.Name -contains $Name)) {
        return
    }

    $display = "$Path\$Name"
    if (-not $Delete) {
        Write-Result -Type 'RegistryValue' -Status 'WOULD REMOVE' -Path $display
        $Stats.Value.WouldRemoveRegValues++
        return
    }

    try {
        Remove-ItemProperty -LiteralPath $Path -Name $Name -Force -ErrorAction Stop
        Write-Result -Type 'RegistryValue' -Status 'REMOVED' -Path $display
        $Stats.Value.RemovedRegValues++
    }
    catch {
        Write-Result -Type 'RegistryValue' -Status 'FAILED' -Path $display -Detail $_.Exception.Message
        $Stats.Value.FailedRegValues++
    }
}

function Take-OwnershipRecursive {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    & takeown.exe /F $Path /R /D Y 2>&1 | Out-Null
    & icacls.exe $Path /grant Administrators:F /T /C /Q 2>&1 | Out-Null
}

function Take-RegistryOwnership {
    param([string]$Path)

    # Convert PS path to reg.exe path
    $regPath = $Path -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\' -replace '^HKCR:\\', 'HKCR\'
    if ($regPath -eq $Path) {
        return
    }

    # Best-effort ACL grant via PowerShell for the Administrators group
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $admin = New-Object System.Security.Principal.NTAccount('BUILTIN', 'Administrators')
        $acl.SetOwner($admin)
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
            $admin,
            'FullControl',
            'ContainerInherit,ObjectInherit',
            'None',
            'Allow'
        )
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    }
    catch {
        # Non-fatal; caller may still fail on delete
    }
}

function Invoke-UninstallCommandLine {
    param(
        [string]$CommandLine,
        [int]$TimeoutSeconds = 300
    )

    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        throw 'Empty uninstall command line'
    }

    if ($CommandLine -match '^\s*"(?<exe>[^"]+)"\s*(?<args>.*)$') {
        $exe = $Matches['exe']
        $arguments = $Matches['args']
    }
    elseif ($CommandLine -match '^\s*(?<exe>\S+)\s*(?<args>.*)$') {
        $exe = $Matches['exe']
        $arguments = $Matches['args']
    }
    else {
        throw "Unable to parse uninstall command line: $CommandLine"
    }

    if (-not (Test-Path -LiteralPath $exe) -and $exe -notmatch '(?i)msiexec(\.exe)?$') {
        # Resolve msiexec without full path
        if ($exe -match '(?i)^msiexec') {
            $exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        }
        else {
            throw "Uninstaller not found: $exe"
        }
    }

    # Hidden + no new window: required for SC Backstage/SYSTEM and unattended #!ps runs
    $startParams = @{
        FilePath               = $exe
        ArgumentList           = $arguments
        Wait                   = $true
        PassThru               = $true
        WindowStyle            = 'Hidden'
        ErrorAction            = 'Stop'
    }

    # -NoNewWindow can break msiexec in some hosts; only use for non-msi when possible
    if ($exe -notmatch '(?i)msiexec(\.exe)?$') {
        # Keep Hidden; avoid attaching to SC console stdin
    }

    $proc = Start-Process @startParams
    if ($null -ne $proc.ExitCode -and $proc.ExitCode -ne 0 -and $proc.ExitCode -ne 1605 -and $proc.ExitCode -ne 3010) {
        throw "Uninstaller exited with code $($proc.ExitCode)"
    }

    if ($proc.ExitCode -eq 3010) {
        return 'reboot'
    }

    return 'ok'
}

function Get-ExistingPaths {
    param([string[]]$Paths)

    foreach ($path in $Paths) {
        if ($path -and (Test-Path -LiteralPath $path)) {
            $path
        }
    }
}

function Get-DriverStoreFoldersByPattern {
    param([string]$Pattern)

    $drvStore = Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'
    if (-not (Test-Path -LiteralPath $drvStore)) {
        return @()
    }

    Get-ChildItem -LiteralPath $drvStore -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $Pattern } |
        Select-Object -ExpandProperty FullName
}

function Get-MatchingRunValues {
    param([string]$Pattern)

    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($root in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        )) {
        [void]$roots.Add($root)
    }

    # Under ScreenConnect Backstage the process is often NT AUTHORITY\SYSTEM, so HKCU is
    # SYSTEM's hive (useless for user Run keys). Scan loaded user hives under HKU instead.
    try {
        if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) {
            New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue | Out-Null
        }

        Get-ChildItem -Path 'HKU:\' -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' } |
            ForEach-Object {
                [void]$roots.Add(("HKU:\{0}\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -f $_.PSChildName))
                [void]$roots.Add(("HKU:\{0}\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" -f $_.PSChildName))
            }
    }
    catch { }

    foreach ($root in ($roots | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root)) {
            continue
        }

        $item = Get-ItemProperty -LiteralPath $root -ErrorAction SilentlyContinue
        if (-not $item) {
            continue
        }

        foreach ($prop in $item.PSObject.Properties) {
            if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') {
                continue
            }

            if ($prop.Name -match $Pattern -or ([string]$prop.Value -match $Pattern)) {
                [pscustomobject]@{
                    Path  = $root
                    Name  = $prop.Name
                    Value = [string]$prop.Value
                }
            }
        }
    }
}

#endregion Helpers

#region Cylance

function Disable-CylanceSelfProtection {
    param([ref]$Stats)

    $desktopKey = 'HKLM:\SOFTWARE\Cylance\Desktop'
    if (-not (Test-Path -LiteralPath $desktopKey)) {
        return
    }

    if (-not $Delete) {
        Write-Result -Type 'SelfProtection' -Status 'WOULD DISABLE' -Path $desktopKey -Detail 'SelfProtectionLevel=1, remove LastStateRestorePoint'
        $Stats.Value.WouldDisableSelfProt++
        return
    }

    try {
        Take-RegistryOwnership -Path $desktopKey
        Take-RegistryOwnership -Path 'HKLM:\SOFTWARE\Cylance'

        if (Get-ItemProperty -LiteralPath $desktopKey -Name 'LastStateRestorePoint' -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $desktopKey -Name 'LastStateRestorePoint' -Force -ErrorAction SilentlyContinue
        }

        New-ItemProperty -LiteralPath $desktopKey -Name 'SelfProtectionLevel' -PropertyType DWord -Value 1 -Force -ErrorAction Stop | Out-Null

        # Also lower Protect service start type so stop/delete can succeed
        foreach ($svc in @('CylanceSvc', 'CyOptics')) {
            & sc.exe config $svc start= disabled 2>&1 | Out-Null
        }

        Write-Result -Type 'SelfProtection' -Status 'DISABLED' -Path $desktopKey -Detail 'SelfProtectionLevel=1'
        $Stats.Value.DisabledSelfProt++
        $Stats.Value.RebootRecommended = $true
    }
    catch {
        Write-Result -Type 'SelfProtection' -Status 'FAILED' -Path $desktopKey -Detail $_.Exception.Message
        $Stats.Value.FailedSelfProt++
    }
}

function Get-CylanceUninstallCommands {
    param([string]$Password)

    $commands = New-Object System.Collections.Generic.List[string]
    $entries = @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Cylance')

    foreach ($entry in $entries) {
        $quiet = $entry.QuietUninstallString
        $normal = $entry.UninstallString
        $cmd = if ($quiet) { $quiet } else { $normal }
        if (-not $cmd) {
            continue
        }

        if ($cmd -match '(?i)msiexec') {
            if ($cmd -notmatch '(?i)/qn|/quiet') {
                if ($cmd -match '(?i)/I\{') {
                    $cmd = $cmd -replace '(?i)/I', '/X'
                }
                if ($cmd -notmatch '(?i)/x') {
                    # leave as-is
                }
                $cmd = "$cmd /qn /norestart"
            }
            elseif ($cmd -notmatch '(?i)/norestart') {
                $cmd = "$cmd /norestart"
            }

            if ($Password) {
                $cmd = "$cmd UNINSTALL_PASSWORD=`"$Password`""
            }
        }
        elseif ($cmd -match '(?i)CylanceProtectSetup\.exe|CylanceOPTICSSetup\.exe|Package Cache') {
            if ($cmd -match '(?i)/modify') {
                $cmd = $cmd -replace '(?i)\s*/modify.*$', ' /uninstall /quiet'
            }
            elseif ($cmd -notmatch '(?i)/uninstall') {
                $cmd = "$cmd /uninstall /quiet"
            }
            elseif ($cmd -notmatch '(?i)/quiet|/silent|/qn') {
                $cmd = "$cmd /quiet"
            }
        }

        [void]$commands.Add($cmd.Trim())
    }

    # Known historical Protect product code (still common)
    $knownGuids = @(
        '{2E64FC5C-9286-4A31-916B-0D8AE4B22954}'
    )

    foreach ($guid in $knownGuids) {
        $msiCmd = "msiexec.exe /x $guid /qn /norestart"
        if ($Password) {
            $msiCmd = "$msiCmd UNINSTALL_PASSWORD=`"$Password`""
        }

        if (-not ($commands | Where-Object { $_ -match [regex]::Escape($guid) })) {
            # Only queue known GUID if an uninstall entry or Cylance presence exists
            if ($entries.Count -gt 0 -or (Test-Path 'HKLM:\SOFTWARE\Cylance') -or (Get-Service -Name 'CylanceSvc' -ErrorAction SilentlyContinue)) {
                [void]$commands.Add($msiCmd)
            }
        }
    }

    # Bundle cache setup exes
    $cacheRoot = Join-Path $env:ProgramData 'Package Cache'
    if (Test-Path -LiteralPath $cacheRoot) {
        Get-ChildItem -LiteralPath $cacheRoot -Recurse -Filter 'Cylance*Setup.exe' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $cmd = "`"$($_.FullName)`" /uninstall /quiet"
                if ($commands -notcontains $cmd) {
                    [void]$commands.Add($cmd)
                }
            }
    }

    return @($commands | Select-Object -Unique)
}

function Get-CylanceTargetFolders {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Cylance'),
        (Join-Path ${env:ProgramFiles(x86)} 'Cylance'),
        (Join-Path $env:ProgramData 'Cylance'),
        (Join-Path $env:ProgramData 'CylanceOptics')
    )

    $userRoots = @()
    try {
        $userRoots = @(
            Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { Join-Path $_.FullName 'AppData\Local\Cylance' }
        )
    }
    catch { }

    Get-ExistingPaths -Paths ($candidates + $userRoots)
}

function Get-CylanceDriverFiles {
    $drivers = @(
        (Join-Path $env:SystemRoot 'System32\drivers\CyProtectDrv64.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\CyProtectDrv.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\CyOpticsDrv.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\CyOpticsDrv.bak'),
        (Join-Path $env:SystemRoot 'System32\drivers\CyDevFlt64.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\CyDevFlt.sys')
    )

    Get-ExistingPaths -Paths $drivers
}

function Get-CylanceRegistryKeys {
    $keys = @(
        'HKLM:\SOFTWARE\Cylance',
        'HKLM:\SOFTWARE\WOW6432Node\Cylance',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CylanceSvc',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CyProtectDrv',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CyOpticsDrv',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CyOptics',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CyDevFlt64',
        'HKLM:\SYSTEM\CurrentControlSet\Services\CyDevFlt'
    )

    # Mirrored control sets
    Get-ChildItem 'HKLM:\SYSTEM' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^ControlSet\d+$' } |
        ForEach-Object {
            foreach ($svc in @('CylanceSvc', 'CyProtectDrv', 'CyOpticsDrv', 'CyOptics', 'CyDevFlt64', 'CyDevFlt')) {
                $keys += Join-Path $_.PSPath "Services\$svc"
            }
        }

    # Installer product keys that mention Cylance (best-effort name match via uninstall entries already handled)
    Get-ExistingPaths -Paths $keys
}

function Invoke-CylanceCleanup {
    param([ref]$Stats)

    Write-Output ''
    Write-Output '--- Cylance ---'

    $serviceNames = @(
        'CylanceSvc', 'CyOptics', 'CyProtectDrv', 'CyOpticsDrv', 'CyDevFlt64', 'CyDevFlt'
    )
    $processNames = @('CylanceSvc', 'CylanceUI', 'CyOptics', 'CylanceOptics')

    $services = @(Get-ServicesByPattern -ExactNames $serviceNames -NamePattern '(?i)^Cy(lance|Optics|Protect|DevFlt)' -PathPattern '(?i)Cylance')
    $tasks = @(Get-ScheduledTasksByPattern -Pattern '(?i)Cylance')
    $folders = @(Get-CylanceTargetFolders)
    $driverFiles = @(Get-CylanceDriverFiles)
    $driverStore = @(Get-DriverStoreFoldersByPattern -Pattern '(?i)^Cy(Protect|Optics|DevFlt)')
    $regKeys = @(Get-CylanceRegistryKeys)
    $runValues = @(Get-MatchingRunValues -Pattern '(?i)Cylance')
    $uninstallEntries = @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Cylance')
    $present = ($services.Count + $folders.Count + $regKeys.Count + $uninstallEntries.Count + $driverFiles.Count) -gt 0

    Write-Output ("Services found: {0}" -f $services.Count)
    Write-Output ("Uninstall entries found: {0}" -f $uninstallEntries.Count)
    Write-Output ("Scheduled tasks found: {0}" -f $tasks.Count)
    Write-Output ("Install folders found: {0}" -f $folders.Count)
    Write-Output ("Driver files found: {0}" -f $driverFiles.Count)
    Write-Output ("DriverStore folders found: {0}" -f $driverStore.Count)
    Write-Output ("Registry keys found: {0}" -f $regKeys.Count)
    Write-Output ("Run values found: {0}" -f $runValues.Count)

    if (-not $present) {
        Write-Output 'No Cylance presence detected.'
        return
    }

    Disable-CylanceSelfProtection -Stats $Stats
    Invoke-ProcessStopAction -ProcessNames $processNames -Stats $Stats

    if (-not $SkipUninstaller) {
        $commands = @(Get-CylanceUninstallCommands -Password $CylancePassword)
        foreach ($cmd in $commands) {
            if (-not $Delete) {
                Write-Result -Type 'Uninstaller' -Status 'WOULD RUN' -Path $cmd
                $Stats.Value.WouldRunUninstallers++
                continue
            }

            try {
                $result = Invoke-UninstallCommandLine -CommandLine $cmd
                Write-Result -Type 'Uninstaller' -Status 'RAN' -Path $cmd -Detail $result
                $Stats.Value.RanUninstallers++
                if ($result -eq 'reboot') {
                    $Stats.Value.RebootRecommended = $true
                }
            }
            catch {
                Write-Result -Type 'Uninstaller' -Status 'FAILED' -Path $cmd -Detail $_.Exception.Message
                $Stats.Value.FailedUninstallers++
                if (-not $Force) {
                    Write-Output 'Continuing residual cleanup (use -Force to acknowledge failed uninstallers).'
                }
            }
        }
    }

    # Re-query services after uninstall attempt
    $services = @(Get-ServicesByPattern -ExactNames $serviceNames -NamePattern '(?i)^Cy(lance|Optics|Protect|DevFlt)' -PathPattern '(?i)Cylance')
    foreach ($svc in $services) {
        Invoke-ServiceRemoveAction -Service $svc -Stats $Stats
    }

    foreach ($task in $tasks) {
        Invoke-ScheduledTaskRemoveAction -Task $task -Stats $Stats
    }

    foreach ($file in $driverFiles) {
        Invoke-FileRemoveAction -Path $file -Stats $Stats
    }

    foreach ($folder in ($folders + $driverStore | Select-Object -Unique)) {
        Invoke-FolderRemoveAction -Path $folder -Stats $Stats
    }

    foreach ($run in $runValues) {
        Invoke-RegistryValueRemoveAction -Path $run.Path -Name $run.Name -Stats $Stats
    }

    # Remove uninstall entries that still mention Cylance
    foreach ($entry in @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Cylance')) {
        if ($entry.PSPath) {
            Invoke-RegistryKeyRemoveAction -Path $entry.PSPath -Stats $Stats
        }
    }

    foreach ($key in @(Get-CylanceRegistryKeys)) {
        Invoke-RegistryKeyRemoveAction -Path $key -Stats $Stats
    }
}

#endregion Cylance

#region Webroot

function Get-WebrootKeyCodeFromRegistry {
    param([string]$Explicit)

    if ($Explicit) {
        return $Explicit.Trim()
    }

    $roots = @(
        'HKLM:\SOFTWARE\WRData',
        'HKLM:\SOFTWARE\WRCore',
        'HKLM:\SOFTWARE\WRMIDData',
        'HKLM:\SOFTWARE\webroot',
        'HKLM:\SOFTWARE\WOW6432Node\WRData',
        'HKLM:\SOFTWARE\WOW6432Node\WRCore',
        'HKLM:\SOFTWARE\WOW6432Node\WRMIDData',
        'HKLM:\SOFTWARE\WOW6432Node\webroot'
    )

    $keycodePattern = '^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){4}$'

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) {
            continue
        }

        # Search this key and immediate children for keycode-shaped values
        $paths = @($root) + @(Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSPath)
        foreach ($path in $paths) {
            $item = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
            if (-not $item) {
                continue
            }

            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$') {
                    continue
                }

                $value = ([string]$prop.Value).Trim().ToUpperInvariant()
                if ($value -match $keycodePattern) {
                    return [pscustomobject]@{
                        KeyCode = $value
                        Source  = "$path\$($prop.Name)"
                    }
                }
            }
        }
    }

    return $null
}

function Get-WebrootWrsaPath {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Webroot\WRSA.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Webroot\WRSA.exe')
    )

    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path) {
            return $path
        }
    }

    Get-ChildItem -Path @($env:ProgramFiles, ${env:ProgramFiles(x86)}) -Filter 'WRSA.exe' -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}

function Get-WebrootUninstallCommands {
    param([string]$KeyCode)

    $commands = New-Object System.Collections.Generic.List[string]

    foreach ($entry in @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Webroot|OpenText\s*Core\s*Endpoint\s*Protection')) {
        $cmd = if ($entry.QuietUninstallString) { $entry.QuietUninstallString } else { $entry.UninstallString }
        if ($cmd) {
            [void]$commands.Add($cmd.Trim())
        }
    }

    $wrsa = Get-WebrootWrsaPath
    if ($wrsa) {
        if ($KeyCode) {
            [void]$commands.Add("`"$wrsa`" -uninstall -silent -keycode $KeyCode")
            [void]$commands.Add("`"$wrsa`" -uninstall -keycode=$KeyCode -silent")
            [void]$commands.Add("`"$wrsa`" /uninstall /silent /keycode=$KeyCode")
        }

        [void]$commands.Add("`"$wrsa`" -uninstall -silent")
        [void]$commands.Add("`"$wrsa`" -uninstall -quiet")
        [void]$commands.Add("`"$wrsa`" /uninstall /silent")
    }

    return @($commands | Select-Object -Unique)
}

function Get-WebrootTargetFolders {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Webroot'),
        (Join-Path ${env:ProgramFiles(x86)} 'Webroot'),
        (Join-Path $env:ProgramFiles 'Common Files\Webroot'),
        (Join-Path ${env:ProgramFiles(x86)} 'Common Files\Webroot'),
        (Join-Path $env:ProgramData 'WRData'),
        (Join-Path $env:ProgramData 'WRCore'),
        (Join-Path $env:ProgramData 'Webroot'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Webroot SecureAnywhere'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\OpenText Core Endpoint Protection')
    )

    Get-ExistingPaths -Paths $candidates
}

function Get-WebrootDriverFiles {
    $drivers = @(
        (Join-Path $env:SystemRoot 'System32\drivers\WRkrn.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\WRCore.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\wrUrlFlt.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\WRBoot.sys')
    )

    Get-ExistingPaths -Paths $drivers
}

function Get-WebrootRegistryKeys {
    $keys = @(
        'HKLM:\SOFTWARE\WRData',
        'HKLM:\SOFTWARE\WRMIDData',
        'HKLM:\SOFTWARE\WRCore',
        'HKLM:\SOFTWARE\webroot',
        'HKLM:\SOFTWARE\WOW6432Node\WRData',
        'HKLM:\SOFTWARE\WOW6432Node\WRMIDData',
        'HKLM:\SOFTWARE\WOW6432Node\WRCore',
        'HKLM:\SOFTWARE\WOW6432Node\webroot',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WRUNINST',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\WRUNINST'
    )

    $serviceNames = @('WRSVC', 'WRCoreService', 'WRkrn', 'WRBoot', 'wrUrlFlt', 'WRSkyClient')
    foreach ($svc in $serviceNames) {
        $keys += "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    }

    Get-ChildItem 'HKLM:\SYSTEM' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^ControlSet\d+$' } |
        ForEach-Object {
            foreach ($svc in $serviceNames) {
                $keys += Join-Path $_.PSPath "Services\$svc"
            }
        }

    Get-ExistingPaths -Paths $keys
}

function Test-WebrootStillPresent {
    $signals = 0
    if (Get-Service -Name 'WRSVC' -ErrorAction SilentlyContinue) { $signals++ }
    if (Get-Process -Name 'WRSA' -ErrorAction SilentlyContinue) { $signals++ }
    if (Get-WebrootWrsaPath) { $signals++ }
    if (Test-Path 'HKLM:\SOFTWARE\WRData') { $signals++ }
    if (Test-Path (Join-Path $env:ProgramData 'WRData')) { $signals++ }
    return $signals -gt 0
}

function Invoke-WebrootCleanup {
    param([ref]$Stats)

    Write-Output ''
    Write-Output '--- Webroot / OpenText Core Endpoint Protection ---'

    $serviceNames = @('WRSVC', 'WRCoreService', 'WRkrn', 'WRBoot', 'wrUrlFlt', 'WRSkyClient')
    $processNames = @('WRSA', 'WRSVC', 'WRCore', 'WRSkyClient', 'WRConsumerService')

    $keycodeInfo = Get-WebrootKeyCodeFromRegistry -Explicit $WebrootKeyCode
    $keycode = if ($keycodeInfo -is [string]) { $keycodeInfo } elseif ($keycodeInfo) { $keycodeInfo.KeyCode } else { $null }

    if ($keycodeInfo -and $keycodeInfo.Source) {
        Write-Output ("Keycode source: {0}" -f $keycodeInfo.Source)
        Write-Output ("Keycode: {0}" -f ($keycode -replace '^([A-Z0-9]{4}-[A-Z0-9]{4}-).*', '$1****-****-****'))
    }
    elseif ($keycode) {
        Write-Output ("Keycode: {0} (provided)" -f ($keycode -replace '^([A-Z0-9]{4}-[A-Z0-9]{4}-).*', '$1****-****-****'))
    }
    else {
        Write-Output 'Keycode: not found (will try keycode-less silent uninstall, then residual sweep)'
    }

    $services = @(Get-ServicesByPattern -ExactNames $serviceNames -NamePattern '(?i)^WR' -PathPattern '(?i)Webroot|WRSA|WRCore|WRData')
    $tasks = @(Get-ScheduledTasksByPattern -Pattern '(?i)Webroot|WRSA|OpenText\s*Core\s*Endpoint')
    $folders = @(Get-WebrootTargetFolders)
    $driverFiles = @(Get-WebrootDriverFiles)
    $driverStore = @(Get-DriverStoreFoldersByPattern -Pattern '(?i)^wr')
    $regKeys = @(Get-WebrootRegistryKeys)
    $runValues = @(Get-MatchingRunValues -Pattern '(?i)Webroot|WRSA')
    $uninstallEntries = @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Webroot|OpenText\s*Core\s*Endpoint\s*Protection')
    $wrsa = Get-WebrootWrsaPath
    $present = ($services.Count + $folders.Count + $regKeys.Count + $uninstallEntries.Count + [bool]$wrsa) -gt 0

    Write-Output ("WRSA.exe: {0}" -f $(if ($wrsa) { $wrsa } else { '(not found)' }))
    Write-Output ("Services found: {0}" -f $services.Count)
    Write-Output ("Uninstall entries found: {0}" -f $uninstallEntries.Count)
    Write-Output ("Scheduled tasks found: {0}" -f $tasks.Count)
    Write-Output ("Install folders found: {0}" -f $folders.Count)
    Write-Output ("Driver files found: {0}" -f $driverFiles.Count)
    Write-Output ("DriverStore folders found: {0}" -f $driverStore.Count)
    Write-Output ("Registry keys found: {0}" -f $regKeys.Count)
    Write-Output ("Run values found: {0}" -f $runValues.Count)

    if (-not $present) {
        Write-Output 'No Webroot presence detected.'
        return
    }

    Invoke-ProcessStopAction -ProcessNames $processNames -Stats $Stats

    if (-not $SkipUninstaller) {
        $commands = @(Get-WebrootUninstallCommands -KeyCode $keycode)
        $uninstalled = $false

        foreach ($cmd in $commands) {
            if (-not $Delete) {
                Write-Result -Type 'Uninstaller' -Status 'WOULD RUN' -Path $cmd
                $Stats.Value.WouldRunUninstallers++
                # In dry-run only show the planned commands; don't pretend success chaining
                continue
            }

            if ($uninstalled) {
                break
            }

            try {
                $result = Invoke-UninstallCommandLine -CommandLine $cmd
                Write-Result -Type 'Uninstaller' -Status 'RAN' -Path $cmd -Detail $result
                $Stats.Value.RanUninstallers++
                if ($result -eq 'reboot') {
                    $Stats.Value.RebootRecommended = $true
                }

                Start-Sleep -Seconds 5
                if (-not (Test-WebrootStillPresent)) {
                    $uninstalled = $true
                }
            }
            catch {
                Write-Result -Type 'Uninstaller' -Status 'FAILED' -Path $cmd -Detail $_.Exception.Message
                $Stats.Value.FailedUninstallers++
            }
        }
    }

    $services = @(Get-ServicesByPattern -ExactNames $serviceNames -NamePattern '(?i)^WR' -PathPattern '(?i)Webroot|WRSA|WRCore|WRData')
    foreach ($svc in $services) {
        Invoke-ServiceRemoveAction -Service $svc -Stats $Stats
    }

    foreach ($task in $tasks) {
        Invoke-ScheduledTaskRemoveAction -Task $task -Stats $Stats
    }

    foreach ($file in $driverFiles) {
        Invoke-FileRemoveAction -Path $file -Stats $Stats
    }

    foreach ($folder in ($folders + $driverStore | Select-Object -Unique)) {
        Invoke-FolderRemoveAction -Path $folder -Stats $Stats
    }

    foreach ($run in $runValues) {
        Invoke-RegistryValueRemoveAction -Path $run.Path -Name $run.Name -Stats $Stats
    }

    foreach ($entry in @(Get-UninstallEntriesByPattern -DisplayNamePattern '(?i)Webroot|OpenText\s*Core\s*Endpoint\s*Protection')) {
        if ($entry.PSPath) {
            Invoke-RegistryKeyRemoveAction -Path $entry.PSPath -Stats $Stats
        }
    }

    foreach ($key in @(Get-WebrootRegistryKeys)) {
        Invoke-RegistryKeyRemoveAction -Path $key -Stats $Stats
    }
}

#endregion Webroot

#region Main

$stats = New-ActionStats
$runtime = Get-RuntimeIdentity
$isAdmin = [bool]$runtime.IsElevated
$vendors = switch ($Vendor) {
    'Cylance' { @('Cylance') }
    'Webroot' { @('Webroot') }
    default { @('Cylance', 'Webroot') }
}

Write-Output "=== Windows AV Cleanup v$ScriptVersion ==="
Write-Output ("Mode: {0}" -f $(if ($Delete) { 'DELETE' } else { 'DRY-RUN' }))
Write-Output ("Vendor(s): {0}" -f ($vendors -join ', '))
Write-Output ("Account: {0}" -f $runtime.Account)
Write-Output ("SYSTEM context: {0}" -f $runtime.IsSystem)
Write-Output ("Elevated: {0}" -f $isAdmin)
Write-Output ("Invoke mode: {0}" -f $runtime.InvokeMode)
Write-Output ("SkipUninstaller: {0}" -f [bool]$SkipUninstaller)
Write-Output ("Force: {0}" -f [bool]$Force)

if ($Delete -and -not $isAdmin) {
    Write-Output 'WARNING: Not elevated. Service/driver/file/registry removals are likely to FAIL.'
    Write-Output 'Re-run elevated (Administrator PowerShell, SC #!ps elevated session, or SC Backstage as SYSTEM).'
}

if ($vendors -contains 'Cylance') {
    Invoke-CylanceCleanup -Stats ([ref]$stats)
}

if ($vendors -contains 'Webroot') {
    Invoke-WebrootCleanup -Stats ([ref]$stats)
}

Write-Output ''
Write-Output '=== Summary ==='
if (-not $Delete) {
    Write-Output ("Uninstallers would run: {0}" -f $stats.WouldRunUninstallers)
    Write-Output ("Self-protection would disable: {0}" -f $stats.WouldDisableSelfProt)
    Write-Output ("Processes would stop: {0}" -f $stats.WouldStopProcesses)
    Write-Output ("Services would remove: {0}" -f $stats.WouldRemoveServices)
    Write-Output ("Scheduled tasks would remove: {0}" -f $stats.WouldRemoveTasks)
    Write-Output ("Drivers/files would remove: {0}" -f ($stats.WouldRemoveDrivers + $stats.WouldRemoveFiles))
    Write-Output ("Folders would remove: {0}" -f $stats.WouldRemoveFolders)
    Write-Output ("Registry keys would remove: {0}" -f $stats.WouldRemoveRegKeys)
    Write-Output ("Registry values would remove: {0}" -f $stats.WouldRemoveRegValues)
    Write-Output 'No changes made. Re-run with -Delete to remove matched items.'
}
else {
    Write-Output ("Uninstallers ran: {0} (failed: {1})" -f $stats.RanUninstallers, $stats.FailedUninstallers)
    Write-Output ("Self-protection disabled: {0} (failed: {1})" -f $stats.DisabledSelfProt, $stats.FailedSelfProt)
    Write-Output ("Processes stopped: {0} (failed: {1})" -f $stats.StoppedProcesses, $stats.FailedProcesses)
    Write-Output ("Services removed: {0} (failed: {1})" -f $stats.RemovedServices, $stats.FailedServices)
    Write-Output ("Scheduled tasks removed: {0} (failed: {1})" -f $stats.RemovedTasks, $stats.FailedTasks)
    Write-Output ("Files removed: {0} (failed: {1})" -f $stats.RemovedFiles, $stats.FailedFiles)
    Write-Output ("Folders removed: {0} (failed: {1})" -f $stats.RemovedFolders, $stats.FailedFolders)
    Write-Output ("Registry keys removed: {0} (failed: {1})" -f $stats.RemovedRegKeys, $stats.FailedRegKeys)
    Write-Output ("Registry values removed: {0} (failed: {1})" -f $stats.RemovedRegValues, $stats.FailedRegValues)

    if ($stats.RebootRecommended) {
        Write-Output 'REBOOT RECOMMENDED to finish driver/service removal and release locked files.'
    }
}

# Do NOT call exit — that closes ScreenConnect Backstage PowerShell and can tear down #!ps hosts.
# Emit a parseable code for RMM; callers using powershell.exe -File still see process exit 0 unless they check this line.
$failed = $stats.FailedUninstallers + $stats.FailedServices + $stats.FailedFolders + $stats.FailedFiles + $stats.FailedRegKeys
$script:AvCleanupExitCode = 0
if ($Delete -and $failed -gt 0) {
    $script:AvCleanupExitCode = 2
}

Write-Output ("ExitCode: {0}" -f $script:AvCleanupExitCode)
# Bare return (no pipeline object) keeps SC Backstage / #!ps hosts open and avoids a trailing "0".
return

#endregion Main
