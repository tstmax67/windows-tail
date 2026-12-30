<#
.SYNOPSIS
  Configure Windows OpenSSH Server for access over Tailscale and install a
  watchdog that attempts recovery after a sustained Tailscale outage.

.DESCRIPTION
  - Installs the Windows OpenSSH Server and Client capabilities.
  - Starts sshd automatically.
  - Creates a TCP/22 allow rule scoped to Tailscale IPv4/IPv6 source ranges.
  - Installs Tailscale if needed and enables Windows unattended mode.
  - Best-effort suppression of common Tailscale UI/tray auto-start entries.
  - Removes Tailscale Start Menu entries and pinned taskbar icons.
  - Installs a SYSTEM scheduled task that checks Tailscale every minute.

  The watchdog checks only the local Tailscale service and backend state.

  If -HealthCheckPeer is supplied, one POST request is sent to it on port 1821
  at the end of setup. It is not pinged, saved, or used for anything else.

.REQUIREMENTS
  Windows 10/11 or Windows Server 2016+, 64-bit Windows PowerShell 5.1+, and
  Administrator privileges. Internet access is required for installation.

.EXAMPLES
  .\Setup-SSH-Tailscale.ps1
  .\Setup-SSH-Tailscale.ps1 -AuthKey 'tskey-auth-xxxxxxxxxxxx'
  .\Setup-SSH-Tailscale.ps1 -AuthKey 'tskey-auth-xxxxxxxxxxxx' -HealthCheckPeer '100.90.80.70'
  .\Setup-SSH-Tailscale.ps1 -DownMinutes 5 -RetryMinutes 10

.NOTES
  Pass -AuthKey to provide a pre-authentication key non-interactively. If omitted,
  the script prompts securely and accepts Enter for browser sign-in. A key supplied
  on the command line may be visible in shell history and process command-line
  inspection. Prefer a short-lived, one-off key. The key is not written to disk.

  A Tailscale machine key can still expire. Disable key expiry in the Tailscale
  admin console only for a trusted machine that should remain enrolled.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$AuthKey = '',

    [Parameter()]
    [string]$HealthCheckPeer = '',

    [Parameter()]
    [ValidateRange(1, 60)]
    [int]$DownMinutes = 5,

    [Parameter()]
    [ValidateRange(5, 1440)]
    [int]$RetryMinutes = 10
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:TailscaleExe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
$script:WatchdogDir = Join-Path $env:ProgramData 'TailscaleWatchdog'
$script:WatchdogScript = Join-Path $script:WatchdogDir 'watchdog.ps1'
$script:WatchdogConfig = Join-Path $script:WatchdogDir 'config.json'
$script:WatchdogLog = Join-Path $script:WatchdogDir 'watchdog.log'
$script:WatchdogState = Join-Path $script:WatchdogDir 'state.json'
$script:TaskName = 'TailscaleWatchdog'
$script:FirewallRuleName = 'OpenSSH-Over-Tailscale'

function Write-Step {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [Parameter(Mandatory)][string]$FailureMessage
    )

    & $FilePath @ArgumentList
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "$FailureMessage (exit code: $exitCode)"
    }
}

function Get-TailscaleStatus {
    $ErrorActionPreference = 'Continue'  # native stderr must not throw
    if (-not (Test-Path -LiteralPath $script:TailscaleExe)) {
        return $null
    }

    $output = & $script:TailscaleExe status --json 2>$null
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0 -or -not $output) {
        return $null
    }

    try {
        $json = ($output -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
        return $json
    }
    catch {
        return $null
    }
}

function Wait-TailscaleBackend {
    param(
        [ValidateRange(1, 120)][int]$TimeoutSeconds = 60
    )

    $attempts = [Math]::Ceiling($TimeoutSeconds / 2)
    for ($i = 0; $i -lt $attempts; $i++) {
        $status = Get-TailscaleStatus
        if ($status -and $status.BackendState -eq 'Running') {
            return $status
        }
        Start-Sleep -Seconds 2
    }
    return $null
}

function Get-SecureStringPlainText {
    param([Parameter(Mandatory)][Security.SecureString]$SecureString)

    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Install-OpenSshCapability {
    param([Parameter(Mandatory)][string]$CapabilityName)

    $capability = Get-WindowsCapability -Online -Name $CapabilityName -ErrorAction Stop
    if (-not $capability) {
        throw "Windows capability '$CapabilityName' was not found."
    }

    if ($capability.State -ne 'Installed') {
        Write-Host "Installing $CapabilityName ..."
        Add-WindowsCapability -Online -Name $CapabilityName -ErrorAction Stop | Out-Null
    }

    $verified = Get-WindowsCapability -Online -Name $CapabilityName -ErrorAction Stop
    if ($verified.State -ne 'Installed') {
        throw "Windows capability '$CapabilityName' did not reach the Installed state. Current state: $($verified.State)"
    }
}

function Wait-TailscaleInstallation {
    param([ValidateRange(1, 120)][int]$TimeoutSeconds = 60)

    for ($i = 0; $i -lt $TimeoutSeconds; $i++) {
        if ((Test-Path -LiteralPath $script:TailscaleExe) -and
            (Get-Service -Name 'Tailscale' -ErrorAction SilentlyContinue)) {
            return
        }
        Start-Sleep -Seconds 1
    }

    throw 'Tailscale installation did not produce the expected executable and Windows service.'
}

function Install-Tailscale {
    if (Test-Path -LiteralPath $script:TailscaleExe) {
        Write-Host 'Tailscale executable already exists.'
        Wait-TailscaleInstallation -TimeoutSeconds 30
        return
    }

    $winget = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Host 'Installing Tailscale with winget ...'
        & $winget.Source install --id Tailscale.Tailscale -e --silent --accept-package-agreements --accept-source-agreements
        $wingetExitCode = $LASTEXITCODE

        if ($wingetExitCode -ne 0 -and -not (Test-Path -LiteralPath $script:TailscaleExe)) {
            throw "winget failed to install Tailscale (exit code: $wingetExitCode)."
        }
    }
    else {
        Write-Host 'winget was not found; downloading the official Tailscale installer ...'
        $installerPath = Join-Path $env:TEMP 'tailscale-setup-latest.exe'

        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri 'https://pkgs.tailscale.com/stable/tailscale-setup-latest.exe' `
                -OutFile $installerPath -UseBasicParsing -ErrorAction Stop

            $signature = Get-AuthenticodeSignature -FilePath $installerPath
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Tailscale') {
                throw 'The downloaded Tailscale installer does not have a valid Tailscale Authenticode signature.'
            }

            $installer = Start-Process -FilePath $installerPath -ArgumentList '/quiet' -Wait -PassThru
            if ($installer.ExitCode -notin @(0, 3010) -and -not (Test-Path -LiteralPath $script:TailscaleExe)) {
                throw "Tailscale installer failed (exit code: $($installer.ExitCode))."
            }
            if ($installer.ExitCode -eq 3010) {
                Write-Warning 'The Tailscale installer requested a restart to finish installation.'
            }
        }
        finally {
            Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
        }
    }

    Wait-TailscaleInstallation -TimeoutSeconds 90
}

function Set-TailscaleUnattended {
    param(
        [Parameter()]
        [string]$AuthKey = ''
    )

    $service = Get-Service -Name 'Tailscale' -ErrorAction Stop
    Set-Service -Name 'Tailscale' -StartupType Automatic -ErrorAction Stop

    if ($service.Status -ne 'Running') {
        Start-Service -Name 'Tailscale' -ErrorAction Stop
    }

    $service = Get-Service -Name 'Tailscale' -ErrorAction Stop
    if ($service.Status -ne 'Running') {
        throw 'The Tailscale service did not start.'
    }

    $status = Get-TailscaleStatus
    if (-not ($status -and $status.BackendState -eq 'Running')) {
        Write-Host 'Tailscale is not authenticated yet. Choose an auth key or browser sign-in.' -ForegroundColor Yellow

        if ([string]::IsNullOrWhiteSpace($AuthKey)) {
            $secureKey = Read-Host 'Tailscale pre-authentication key (press Enter for browser sign-in)' -AsSecureString
            $plainKey = Get-SecureStringPlainText -SecureString $secureKey
            $secureKey.Dispose()
        }
        else {
            $plainKey = $AuthKey
        }

        if ([string]::IsNullOrWhiteSpace($plainKey)) {
            # Windows accepts advertised subnet routes by default; avoid passing
            # extra `up` flags that could conflict with an existing profile.
            Invoke-NativeCommand -FilePath $script:TailscaleExe `
                -ArgumentList @('up', '--unattended=true') `
                -FailureMessage 'Tailscale initial connection failed.'

            Write-Host 'Complete the browser authentication using the URL shown above.' -ForegroundColor Yellow
            [void](Read-Host 'After approving this device, press Enter to continue')
        }
        else {
            try {
                # The key is passed directly to tailscale.exe for initial enrollment.
                # Because it is a process argument, local administrators/process
                # inspection tools may be able to see it while the command runs.
                Invoke-NativeCommand -FilePath $script:TailscaleExe `
                    -ArgumentList @('up', '--unattended=true', "--auth-key=$plainKey") `
                    -FailureMessage 'Tailscale authentication failed.'
            }
            finally {
                $plainKey = $null
            }
        }

        $status = Wait-TailscaleBackend -TimeoutSeconds 90
        if (-not $status) {
            throw 'Tailscale has not reached BackendState=Running. Finish authentication and run this script again.'
        }
    }

    # Set only this preference; do not re-run `tailscale up` and accidentally
    # overwrite other existing Tailscale settings.
    Invoke-NativeCommand -FilePath $script:TailscaleExe `
        -ArgumentList @('set', '--unattended=true') `
        -FailureMessage 'Could not enable Tailscale unattended mode.'

    $status = Get-TailscaleStatus
    if (-not ($status -and $status.BackendState -eq 'Running')) {
        throw 'Tailscale is not connected after unattended mode was configured.'
    }
}

function Set-OpenSshFirewall {
    Write-Step 'Restricting SSH firewall access to Tailscale addresses'

    # Recreate our rule so rerunning this script also repairs its scope.
    Get-NetFirewallRule -Name $script:FirewallRuleName -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue

    New-NetFirewallRule -Name $script:FirewallRuleName `
        -DisplayName 'OpenSSH Server (Tailscale only)' `
        -Enabled True `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort 22 `
        -RemoteAddress @('100.64.0.0/10', 'fd7a:115c:a1e0::/48') `
        -Action Allow `
        -Profile Any | Out-Null

    # Windows may create this broad rule during OpenSSH installation. Disable it
    # so it does not independently allow SSH from LAN/public interfaces.
    $defaultRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($defaultRule) {
        $defaultRule | Disable-NetFirewallRule -ErrorAction Stop
    }

    $verifiedRule = Get-NetFirewallRule -Name $script:FirewallRuleName -ErrorAction Stop
    if ([string]$verifiedRule.Enabled -ne 'True') {
        throw 'The Tailscale-only SSH firewall rule is not enabled.'
    }
}

function Hide-TailscaleUI {
    Write-Step 'Suppressing Tailscale UI/tray startup (best effort)'

    # Hide the newer windowed UI on Tailscale versions that support this policy.
    # This policy does NOT itself hide the classic tray icon; startup cleanup below
    # removes common tray auto-start entries and stops the current tray process.
    $policyPath = 'HKLM:\SOFTWARE\Policies\Tailscale'
    if (-not (Test-Path -LiteralPath $policyPath)) {
        New-Item -Path $policyPath -Force | Out-Null
    }
    New-ItemProperty -Path $policyPath -Name 'HideWindowedUI' -Value 1 -PropertyType DWord -Force | Out-Null

    $runKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )

    foreach ($runKey in $runKeys) {
        if (-not (Test-Path -LiteralPath $runKey)) { continue }

        $properties = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue).PSObject.Properties
        foreach ($property in $properties) {
            if ($property.Name -like 'PS*') { continue }
            $valueText = [string]$property.Value
            if ($property.Name -match 'Tailscale' -or $valueText -match '(?i)Tailscale') {
                Remove-ItemProperty -Path $runKey -Name $property.Name -ErrorAction SilentlyContinue
            }
        }
    }

    $startupFolders = @(
        [Environment]::GetFolderPath('Startup'),
        [Environment]::GetFolderPath('CommonStartup')
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    foreach ($folder in ($startupFolders | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '(?i)Tailscale' } |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }

    Get-Process -Name 'tailscale-ipn' -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue

    Write-Host 'Tailscale service remains enabled; only common UI auto-start entries were removed.'
    Write-Warning 'A future Tailscale update or alternate startup mechanism may restore the tray process.'
}

function Remove-TailscaleShortcuts {
    Write-Step 'Removing Tailscale Start Menu entries and taskbar pins'

    # Cover the all-users Start Menu and every local user profile.
    $startMenus = @([Environment]::GetFolderPath('CommonPrograms'))
    $pinFolders = @()
    $profiles = Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue
    foreach ($userProfile in $profiles) {
        $roaming = Join-Path $userProfile.FullName 'AppData\Roaming\Microsoft'
        $startMenus += Join-Path $roaming 'Windows\Start Menu\Programs'
        $pinFolders += Join-Path $roaming 'Internet Explorer\Quick Launch\User Pinned\TaskBar'
    }

    # Unpin first: the shortcut must still exist for the shell to act on it.
    $shell = New-Object -ComObject Shell.Application
    foreach ($folder in $pinFolders) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        $pins = Get-ChildItem -LiteralPath $folder -Filter '*Tailscale*.lnk' -Force -ErrorAction SilentlyContinue
        foreach ($pin in $pins) {
            try {
                $shell.Namespace($folder).ParseName($pin.Name).InvokeVerb('taskbarunpin')
                Start-Sleep -Seconds 1
            }
            catch {
                Write-Warning "Could not unpin $($pin.FullName): $($_.Exception.Message)"
            }
            if (Test-Path -LiteralPath $pin.FullName) {
                Remove-Item -LiteralPath $pin.FullName -Force -ErrorAction SilentlyContinue
                Write-Warning 'A taskbar icon may remain until you sign out or restart Explorer. If it still remains, right-click it and unpin it.'
            }
        }
    }

    foreach ($folder in $startMenus) {
        if (-not (Test-Path -LiteralPath $folder)) { continue }
        Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match 'Tailscale' } |
            Sort-Object { $_.FullName.Length } -Descending |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Install-Watchdog {
    Write-Step 'Installing watchdog script and scheduled task'

    New-Item -Path $script:WatchdogDir -ItemType Directory -Force | Out-Null

    $config = [ordered]@{
        DownMinutes  = $DownMinutes
        RetryMinutes = $RetryMinutes
    }
    $config | ConvertTo-Json | Set-Content -LiteralPath $script:WatchdogConfig -Encoding UTF8

    $watchdogContent = @'
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$baseDir = 'C:\ProgramData\TailscaleWatchdog'
$tailscaleExe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
$configPath = Join-Path $baseDir 'config.json'
$statePath = Join-Path $baseDir 'state.json'
$logPath = Join-Path $baseDir 'watchdog.log'

function Write-Log {
    param([string]$Message)
    try {
        if (Test-Path -LiteralPath $logPath) {
            $log = Get-Item -LiteralPath $logPath -ErrorAction SilentlyContinue
            if ($log -and $log.Length -gt 5MB) {
                Move-Item -LiteralPath $logPath -Destination ($logPath + '.1') -Force -ErrorAction SilentlyContinue
            }
        }
        $line = '{0}Z  {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'), $Message
        Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    }
    catch {
        # Logging must not prevent the watchdog from attempting recovery.
    }
}

function Get-BackendStatus {
    $ErrorActionPreference = 'Continue'  # native stderr must not throw
    if (-not (Test-Path -LiteralPath $tailscaleExe)) { return $null }
    $output = & $tailscaleExe status --json 2>$null
    $code = $LASTEXITCODE
    if ($code -ne 0 -or -not $output) { return $null }
    try {
        return (($output -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop)
    }
    catch { return $null }
}

function Test-TailscaleHealth {
    $ErrorActionPreference = 'Continue'  # native stderr must not throw
    $script:LastBackendState = 'Unknown'

    $service = Get-Service -Name 'Tailscale' -ErrorAction SilentlyContinue
    if (-not $service -or $service.Status -ne 'Running') {
        $script:LastBackendState = 'ServiceStopped'
        return $false
    }

    $status = Get-BackendStatus
    if (-not $status) {
        $script:LastBackendState = 'StatusUnavailable'
        return $false
    }

    $script:LastBackendState = [string]$status.BackendState
    if ($script:LastBackendState -ne 'Running') { return $false }

    return $true
}

try {
    if (-not (Test-Path -LiteralPath $configPath)) {
        Write-Log 'Configuration file is missing; watchdog cannot continue.'
        exit 2
    }

    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $healthy = Test-TailscaleHealth

    if ($healthy) {
        if (Test-Path -LiteralPath $statePath) {
            Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
            Write-Log 'Tailscale health restored; outage timer cleared.'
        }
        exit 0
    }

    $nowUtc = (Get-Date).ToUniversalTime()
    $state = $null
    if (Test-Path -LiteralPath $statePath) {
        try {
            $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json -ErrorAction Stop
        }
        catch { $state = $null }
    }

    if (-not $state -or [string]::IsNullOrWhiteSpace([string]$state.DownSinceUtc)) {
        $state = [pscustomobject]@{
            DownSinceUtc   = $nowUtc.ToString('o')
            LastAttemptUtc = ''
            Attempts       = 0
        }
        Write-Log "Tailscale unhealthy ($script:LastBackendState). Starting outage timer."
    }

    try {
        $downSinceUtc = [datetime]::Parse([string]$state.DownSinceUtc).ToUniversalTime()
    }
    catch {
        $state.DownSinceUtc = $nowUtc.ToString('o')
        $state.LastAttemptUtc = ''
        $state.Attempts = 0
        $downSinceUtc = $nowUtc
    }

    $downFor = $nowUtc - $downSinceUtc
    if ($downFor.TotalMinutes -lt [int]$config.DownMinutes) {
        $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
        exit 0
    }

    if (-not [string]::IsNullOrWhiteSpace([string]$state.LastAttemptUtc)) {
        try {
            $lastAttemptUtc = [datetime]::Parse([string]$state.LastAttemptUtc).ToUniversalTime()
            if (($nowUtc - $lastAttemptUtc).TotalMinutes -lt [int]$config.RetryMinutes) {
                $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
                exit 0
            }
        }
        catch { }
    }

    # Do not repeatedly restart a device that needs a human to re-authenticate.
    if ($script:LastBackendState -in @('NeedsLogin', 'NeedsMachineAuth')) {
        $state.LastAttemptUtc = $nowUtc.ToString('o')
        $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
        Write-Log "Tailscale state is $script:LastBackendState; manual authentication/approval is required."
        exit 0
    }

    $state.LastAttemptUtc = $nowUtc.ToString('o')
    $state.Attempts = [int]$state.Attempts + 1
    $state | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8

    try {
        $service = Get-Service -Name 'Tailscale' -ErrorAction Stop
        if ($service.Status -eq 'Running') {
            Write-Log "Unhealthy for $([int]$downFor.TotalMinutes) minutes; restarting Tailscale service. Attempt $($state.Attempts)."
            Restart-Service -Name 'Tailscale' -Force -ErrorAction Stop
        }
        else {
            Write-Log "Unhealthy for $([int]$downFor.TotalMinutes) minutes; starting Tailscale service. Attempt $($state.Attempts)."
            Start-Service -Name 'Tailscale' -ErrorAction Stop
        }

        $recovered = $false
        for ($wait = 0; $wait -lt 30; $wait += 2) {
            if (Test-TailscaleHealth) {
                $recovered = $true
                break
            }
            Start-Sleep -Seconds 2
        }

        if ($recovered) {
            Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
            Write-Log 'Tailscale recovered after service recovery.'
        }
        else {
            Write-Log "Recovery attempt did not restore health; current state: $script:LastBackendState. Will retry after configured backoff."
        }
    }
    catch {
        Write-Log "Recovery error: $($_.Exception.Message)"
    }
}
catch {
    Write-Log "Watchdog error: $($_.Exception.Message)"
    exit 1
}
'@

    Set-Content -LiteralPath $script:WatchdogScript -Value $watchdogContent -Encoding UTF8

    $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'powershell.exe') `
        -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$($script:WatchdogScript)`""

    $startupTrigger = New-ScheduledTaskTrigger -AtStartup
    # No repetition duration is specified: Task Scheduler repeats this trigger
    # indefinitely. The startup trigger also runs the watchdog shortly after boot.
    $minuteTrigger = New-ScheduledTaskTrigger -Once `
        -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 1)

    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -Hidden `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 2)

    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $script:TaskName `
        -Action $action `
        -Trigger @($startupTrigger, $minuteTrigger) `
        -Principal $principal `
        -Settings $settings `
        -Description 'Checks Tailscale health and attempts service recovery after a sustained outage.' `
        -ErrorAction Stop | Out-Null

    Start-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop
}

# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

if (-not (Test-Administrator)) {
    throw 'Run this script from an elevated (Administrator) 64-bit PowerShell prompt.'
}

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit PowerShell on this 64-bit Windows installation.'
}

if (-not [string]::IsNullOrWhiteSpace($HealthCheckPeer) -and $HealthCheckPeer -match '[\s;|]') {
    throw 'HealthCheckPeer must be one Tailscale IP address or MagicDNS/device name.'
}

Write-Step 'Installing OpenSSH Server and Client'
Install-OpenSshCapability -CapabilityName 'OpenSSH.Server~~~~0.0.1.0'
Install-OpenSshCapability -CapabilityName 'OpenSSH.Client~~~~0.0.1.0'

Write-Step 'Configuring OpenSSH Server'
Set-Service -Name 'sshd' -StartupType Automatic -ErrorAction Stop
$sshd = Get-Service -Name 'sshd' -ErrorAction Stop
if ($sshd.Status -ne 'Running') {
    Start-Service -Name 'sshd' -ErrorAction Stop
}

Set-OpenSshFirewall

Write-Step 'Installing Tailscale'
Install-Tailscale

Write-Step 'Configuring Tailscale service and unattended mode'
Set-TailscaleUnattended -AuthKey $AuthKey
# Avoid keeping the supplied key in the main script scope longer than needed.
$AuthKey = $null

Hide-TailscaleUI
Remove-TailscaleShortcuts

Install-Watchdog

Write-Step 'Verifying final state'
$sshdFinal = Get-Service -Name 'sshd' -ErrorAction Stop
$tailscaleServiceFinal = Get-Service -Name 'Tailscale' -ErrorAction Stop
$tailscaleStatusFinal = Get-TailscaleStatus
$firewallFinal = Get-NetFirewallRule -Name $script:FirewallRuleName -ErrorAction Stop
$taskFinal = Get-ScheduledTask -TaskName $script:TaskName -ErrorAction Stop

if ($sshdFinal.Status -ne 'Running') { throw 'Final verification failed: sshd is not running.' }
if ($tailscaleServiceFinal.Status -ne 'Running') { throw 'Final verification failed: Tailscale service is not running.' }
if (-not ($tailscaleStatusFinal -and $tailscaleStatusFinal.BackendState -eq 'Running')) {
    throw 'Final verification failed: Tailscale backend is not Running.'
}
if ([string]$firewallFinal.Enabled -ne 'True') { throw 'Final verification failed: SSH firewall rule is disabled.' }
if (-not $taskFinal) { throw 'Final verification failed: watchdog scheduled task is missing.' }

Write-Host ''
Write-Host 'Setup completed successfully.' -ForegroundColor Green
Write-Host "OpenSSH service:  $($sshdFinal.Status) (Automatic)"
Write-Host "Tailscale service: $($tailscaleServiceFinal.Status) (Automatic)"
Write-Host "Tailscale state:   $($tailscaleStatusFinal.BackendState)"
Write-Host "SSH firewall:      TCP/22 allowed only from Tailscale address ranges"
Write-Host "Watchdog task:     $script:TaskName"
Write-Host "Watchdog log:      $script:WatchdogLog"
if (-not [string]::IsNullOrWhiteSpace($HealthCheckPeer)) {
    Write-Step "Sending POST request to $HealthCheckPeer on port 1821"
    # IPv6 addresses need brackets in a URL.
    $peerHost = if ($HealthCheckPeer.Contains(':')) { "[$HealthCheckPeer]" } else { $HealthCheckPeer }
    $body = @{ cmd = 'copy-to-clip'; content = 'Hello!' } | ConvertTo-Json -Compress
    try {
        Invoke-RestMethod -Uri "http://${peerHost}:1821/" -Method Post -Body $body `
            -ContentType 'application/json' -TimeoutSec 10 | Out-Null
        Write-Host 'POST request succeeded.'
    }
    catch {
        Write-Warning "POST request to $HealthCheckPeer failed: $($_.Exception.Message)"
    }
}

Write-Host ''
Write-Host 'From another tailnet device, connect with: ssh <WindowsUser>@<Tailscale-IP-or-MagicDNS-name>' -ForegroundColor Gray
Write-Warning 'Review any pre-existing custom inbound firewall rules that may independently allow TCP/22.'
Write-Host 'Check Tailscale with: & "C:\Program Files\Tailscale\tailscale.exe" status' -ForegroundColor Gray
