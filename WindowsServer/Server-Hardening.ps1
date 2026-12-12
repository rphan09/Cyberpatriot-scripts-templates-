#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CyberPatriot hardening script for Windows SERVER images (Server 2016 / 2019 / 2022 / 2025).

.DESCRIPTION
    Stand-alone companion to the Windows client script in this repository. It applies the items
    that are scored on BOTH client and server images (password policy, audit policy, user rights,
    users, firewall, services, Defender, updates, registry security options) with server-safe
    values, and adds server-only items: roles and features, IIS, FTP, DNS, DHCP, Active Directory,
    domain controller policy, SMB share permissions, print server, IE Enhanced Security
    Configuration, Best Practices Analyzer, and server-specific persistence checks.

    READ WindowsServer\README.md BEFORE THE FIRST RUN.

    Before every run:
      1. Answer EVERY forensic question.
      2. Fill in server-config.json from the competition README.
      3. Run once with -DryRun and read the output.

.PARAMETER ConfigFile
    Path to server-config.json. Default: the file next to this script.

.PARAMETER DryRun
    Show every change that would be made. Nothing is changed.

.PARAMETER Force
    No confirmation prompts. Destructive actions (user, share, task, firewall-rule removal) run without asking.

.PARAMETER Only
    Run only these steps, for example: -Only IIS,DNS

.PARAMETER Skip
    Skip these steps, for example: -Skip Features,Files

.PARAMETER OutputPath
    Folder for logs, backups and reports. Default: C:\CP-Server\<date-time>

.EXAMPLE
    .\Server-Hardening.ps1 -DryRun
.EXAMPLE
    .\Server-Hardening.ps1
.EXAMPLE
    .\Server-Hardening.ps1 -Only Shares,IIS
.EXAMPLE
    .\Server-Hardening.ps1 -ListSteps
#>
[CmdletBinding()]
param(
    [string]$ConfigFile = (Join-Path $PSScriptRoot 'server-config.json'),
    [switch]$DryRun,
    [switch]$Force,
    [string[]]$Only,
    [string[]]$Skip,
    [switch]$ListSteps,
    [string]$OutputPath = (Join-Path $env:SystemDrive ('CP-Server\' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$script:Version = '1.0'

# =====================================================================================================
#  STEP LIST  (name -> function, description). Order matters.
# =====================================================================================================
$script:Steps = [ordered]@{
    Backup         = @('Invoke-SBackup',          'Back up security policy, audit policy, firewall, services, users, shares, features, IIS, DNS, GPOs')
    Inventory      = @('Invoke-SInventory',       'Report installed roles/features, rogue roles, listening ports, local GPO settings')
    AccountPolicy  = @('Invoke-SAccountPolicy',   'Password and lockout policy (secedit, or Default Domain Policy on a DC)')
    AuditPolicy    = @('Invoke-SAuditPolicy',     'Advanced audit policy (auditpol)')
    UserRights     = @('Invoke-SUserRights',      'User rights assignment (local on member servers, Default Domain Controllers Policy on a DC)')
    LocalUsers     = @('Invoke-SLocalUsers',      'Local users, admins, Guest, built-in Administrator, groups (member/standalone servers)')
    DomainUsers    = @('Invoke-SDomainUsers',     'Active Directory users, privileged groups, account flags (domain controllers)')
    ADHardening    = @('Invoke-SADHardening',     'Pre-Windows 2000 group, anonymous LDAP, MachineAccountQuota, OU protection, GPP passwords, DSRM, PSOs')
    Registry       = @('Invoke-SRegistry',        'Security options, UAC, LSA, SMB signing, NTLM, Netlogon, LDAP, WinRM, RDP, logging, IE ESC, TLS')
    Firewall       = @('Invoke-SFirewall',        'Firewall profiles, logging, rule groups, block rules, critical-service allow rules, rogue rules')
    PrintServer    = @('Invoke-SPrintServer',     'Print server / spooler hardening (PrintNightmare), printer removal when not critical')
    Services       = @('Invoke-SServices',        'Disable insecure/non-critical services, keep core server services running, unquoted paths')
    Shares         = @('Invoke-SShares',          'Remove unneeded shares, fix share permissions, report NTFS permissions')
    SMB            = @('Invoke-SSmb',             'SMB server/client configuration (SMB1 off, signing on)')
    IIS            = @('Invoke-SIis',             'IIS: directory browsing, logging, headers, TRACE, ASP.NET debug, app pool identity, web shells')
    FTP            = @('Invoke-SFtp',             'IIS FTP: anonymous logon, logging, logon attempt restrictions, anonymous write')
    DNS            = @('Invoke-SDns',             'DNS server: zone transfers, dynamic updates, cache, logging, root hints, plugin DLL')
    DHCP           = @('Invoke-SDhcp',            'DHCP server: audit log, DNS update settings, scope report')
    RemoteAccess   = @('Invoke-SRemoteAccess',    'RDP group membership and port check, OpenSSH sshd_config, Server Manager remoting')
    Features       = @('Invoke-SFeatures',        'Remove SMB1, PowerShell 2.0, Telnet/TFTP, and (optionally) non-critical roles')
    Defender       = @('Invoke-SDefender',        'Microsoft Defender: real-time, cloud, PUA, exclusions, signatures, scan')
    WindowsUpdate  = @('Invoke-SWindowsUpdate',   'Windows Update services, policy, WSUS redirect, deferral policies, scan')
    Tasks          = @('Invoke-STasks',           'Scheduled tasks: report all non-Microsoft tasks, disable suspicious ones')
    Hosts          = @('Invoke-SHosts',           'Hosts file report/reset, netsh portproxy report')
    GroupPolicy    = @('Invoke-SGroupPolicy',     'Local GPO registry.pol report, domain GPO HTML reports, gpresult')
    Persistence    = @('Invoke-SPersistence',     'Report-only backdoor checks: run keys, IFEO, LSA packages, netsh helpers, print monitors, WMI, services')
    Software       = @('Invoke-SSoftware',        'Report prohibited programs and hacking-tool executables')
    Files          = @('Invoke-SFiles',           'Report media files, credential dumps, password files, unusual folders on C:\')
    BPA            = @('Invoke-SBpa',             'Run Microsoft Best Practices Analyzer for installed roles and export non-compliant results')
    Checklist      = @('Invoke-SChecklist',       'Write MANUAL-CHECKLIST.txt tailored to the roles on this server')
}

if ($ListSteps) {
    foreach ($k in $script:Steps.Keys) { '{0,-14} {1}' -f $k, $script:Steps[$k][1] }
    return
}

# =====================================================================================================
#  CRITICAL SERVICE MAP
#  services       : Windows service names (wildcards allowed) that are kept running and never disabled
#  ports          : inbound ports opened when the tag is critical
#  firewallGroups : built-in firewall groups enabled when critical (and never disabled)
#  features       : Windows features that belong to the tag (never removed when critical)
# =====================================================================================================
$script:CriticalMap = @{
    AD       = @{ services = @('NTDS', 'Netlogon', 'Kdc', 'DFSR', 'IsmServ', 'ADWS', 'W32Time', 'LanmanServer', 'LanmanWorkstation', 'RpcSs', 'SamSs')
                  ports = @(@{p = 'TCP'; n = '88,135,389,445,464,636,3268,3269,9389' }, @{p = 'UDP'; n = '88,123,389,464' })
                  firewallGroups = @('Active Directory Domain Services', 'Active Directory Web Services', 'Kerberos Key Distribution Center', 'DFS Replication', 'Netlogon Service', 'File and Printer Sharing', 'Windows Time')
                  features = @('AD-Domain-Services', 'RSAT-AD-Tools', 'RSAT-ADDS', 'GPMC', 'RSAT-AD-PowerShell') }
    DNS      = @{ services = @('DNS'); ports = @(@{p = 'TCP'; n = '53' }, @{p = 'UDP'; n = '53' }); firewallGroups = @('DNS Service'); features = @('DNS', 'RSAT-DNS-Server') }
    DHCP     = @{ services = @('DHCPServer'); ports = @(@{p = 'UDP'; n = '67' }); firewallGroups = @('DHCP Server', 'DHCP Server Management'); features = @('DHCP', 'RSAT-DHCP') }
    HTTP     = @{ services = @('W3SVC', 'WAS', 'IISADMIN', 'Apache*', 'nginx'); ports = @(@{p = 'TCP'; n = '80,443' }); firewallGroups = @('World Wide Web Services (HTTP)', 'Secure World Wide Web Services (HTTPS)'); features = @('Web-Server', 'Web-WebServer', 'Web-Mgmt-Console') }
    FTP      = @{ services = @('ftpsvc', 'FileZilla Server', 'filezilla-server'); ports = @(@{p = 'TCP'; n = '20,21' }); firewallGroups = @('FTP Server'); features = @('Web-Ftp-Server', 'Web-Ftp-Service', 'Web-Server', 'Web-WebServer') }
    SMB      = @{ services = @('LanmanServer', 'LanmanWorkstation'); ports = @(@{p = 'TCP'; n = '445' }); firewallGroups = @('File and Printer Sharing', 'File Server Remote Management'); features = @('FS-FileServer', 'File-Services') }
    Printing = @{ services = @('Spooler', 'LPDSVC'); ports = @(); firewallGroups = @('File and Printer Sharing'); features = @('Print-Services', 'Print-Server', 'Print-LPD-Service', 'Print-Internet') }
    RDP      = @{ services = @('TermService', 'SessionEnv', 'UmRdpService'); ports = @(@{p = 'TCP'; n = '3389' }, @{p = 'UDP'; n = '3389' }); firewallGroups = @('Remote Desktop'); features = @('Remote-Desktop-Services', 'RDS-RD-Server') }
    WinRM    = @{ services = @('WinRM'); ports = @(@{p = 'TCP'; n = '5985,5986' }); firewallGroups = @('Windows Remote Management'); features = @() }
    SSH      = @{ services = @('sshd'); ports = @(@{p = 'TCP'; n = '22' }); firewallGroups = @('OpenSSH Server (sshd)'); features = @() }
    SNMP     = @{ services = @('SNMP'); ports = @(@{p = 'UDP'; n = '161' }); firewallGroups = @('SNMP Service'); features = @('SNMP-Service', 'SNMP-WMI-Provider') }
    SMTP     = @{ services = @('SMTPSVC'); ports = @(@{p = 'TCP'; n = '25' }); firewallGroups = @(); features = @('SMTP-Server') }
    SQL      = @{ services = @('MSSQLSERVER', 'MSSQL$*', 'SQLSERVERAGENT', 'SQLAgent$*', 'SQLBrowser', 'MySQL*', 'postgresql*', 'MariaDB*'); ports = @(@{p = 'TCP'; n = '1433,3306,5432' }); firewallGroups = @(); features = @() }
    Telnet   = @{ services = @('TlntSvr'); ports = @(@{p = 'TCP'; n = '23' }); firewallGroups = @('Telnet Server'); features = @('Telnet-Server') }
    VNC      = @{ services = @('tvnserver', 'uvnc_service', 'vncserver'); ports = @(@{p = 'TCP'; n = '5900' }); firewallGroups = @(); features = @() }
    WebDAV   = @{ services = @('WebClient'); ports = @(); firewallGroups = @(); features = @('Web-DAV-Publishing') }
    VPN      = @{ services = @('RemoteAccess', 'RasMan', 'RasAuto', 'SstpSvc'); ports = @(@{p = 'TCP'; n = '1723,443' }, @{p = 'UDP'; n = '500,4500,1701' }); firewallGroups = @('Routing and Remote Access', 'Secure Socket Tunneling Protocol'); features = @('RemoteAccess', 'DirectAccess-VPN', 'Routing') }
    WDS      = @{ services = @('WDSServer'); ports = @(@{p = 'UDP'; n = '67,69,4011' }); firewallGroups = @('Windows Deployment Services'); features = @('WDS', 'WDS-Deployment', 'WDS-Transport') }
    NFS      = @{ services = @('NfsService', 'NfsServer'); ports = @(@{p = 'TCP'; n = '111,2049' }, @{p = 'UDP'; n = '111,2049' }); firewallGroups = @('Server for NFS'); features = @('FS-NFS-Service') }
    WINS     = @{ services = @('WINS'); ports = @(@{p = 'TCP'; n = '42' }, @{p = 'UDP'; n = '137' }); firewallGroups = @('WINS Service'); features = @('WINS') }
}

# =====================================================================================================
#  HELPERS
# =====================================================================================================
function Write-SLog {
    param(
        [Parameter(Mandatory = $true, Position = 0)][string]$Message,
        [Parameter(Position = 1)][ValidateSet('INFO', 'WARN', 'ERROR', 'CHANGE', 'DRYRUN', 'REPORT', 'STEP', 'RISK')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $color = switch ($Level) {
        'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'CHANGE' { 'Green' } 'DRYRUN' { 'Cyan' }
        'REPORT' { 'Magenta' } 'STEP' { 'White' } 'RISK' { 'DarkYellow' } default { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
    if ($script:S) {
        if ($script:S.LogFile) { Add-Content -LiteralPath $script:S.LogFile -Value $line -ErrorAction SilentlyContinue }
        $script:S.Counts[$Level] = [int]$script:S.Counts[$Level] + 1
        if ($Level -eq 'REPORT' -or $Level -eq 'RISK') { $script:S.Findings.Add($line) | Out-Null }
    }
}

function Invoke-SChange {
    # Runs a change, logs the result, honours -DryRun. Sets $script:S.LastOk.
    param(
        [Parameter(Mandatory = $true, Position = 0)][string]$SChangeText,
        [Parameter(Mandatory = $true, Position = 1)][scriptblock]$SChangeBlock
    )
    if ($script:S.DryRun) {
        Write-SLog "Would: $SChangeText" DRYRUN
        $script:S.LastOk = $true
        return
    }
    $ErrorActionPreference = 'Stop'
    try {
        & $SChangeBlock | Out-Null
        Write-SLog $SChangeText CHANGE
        $script:S.LastOk = $true
    }
    catch {
        Write-SLog "$SChangeText - FAILED: $($_.Exception.Message)" ERROR
        $script:S.LastOk = $false
    }
}

function Invoke-SNative {
    param([string]$FilePath, [string[]]$ArgumentList)
    $output = & $FilePath @ArgumentList 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$FilePath exited with code $LASTEXITCODE. $($output -join ' ')" }
    return $output
}

function Get-SProp {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($p -and $null -ne $p.Value) { return $p.Value }
    return $Default
}

function Get-SOpt {
    # Get-SOpt 'iis' 'disableDirectoryBrowsing' $true
    param([string]$Section, [string]$Name, $Default = $null)
    return (Get-SProp (Get-SProp $script:S.Config $Section) $Name $Default)
}

function Test-SCritical { param([string]$Tag) return ($script:S.Critical -contains $Tag) }

function Test-SAnyCritical { param([string[]]$Tags) foreach ($t in $Tags) { if (Test-SCritical $t) { return $true } } return $false }

function Confirm-SAction {
    param([string]$Prompt)
    if ($script:S.Force -or $script:S.DryRun) { return $true }
    $answer = Read-Host "$Prompt [y/N]"
    return ($answer -match '^(y|yes)$')
}

function Export-SReport {
    param([string]$Name, $Data, [string]$Hint = 'Review manually.')
    $items = @($Data | Where-Object { $_ })
    if ($items.Count -eq 0) { Write-SLog "$Name - no findings." INFO; return }
    $path = Join-Path $script:S.ReportDir "$Name.csv"
    $items | Export-Csv -LiteralPath $path -NoTypeInformation -Force -Encoding UTF8
    Write-SLog "$Name - $($items.Count) finding(s) -> reports\$Name.csv. $Hint" REPORT
}

function Set-SReg {
    # Type: DWord, QWord, String, ExpandString, MultiString, Delete
    param([string]$Path, [string]$Name, [string]$Type, $Value, [string]$Label)
    if (-not $Label) { $Label = "$Path\$Name" }
    if ($Type -eq 'Delete') {
        $existing = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $existing) { Write-SLog "$Label - already absent." INFO; return }
        Invoke-SChange "$Label - deleted $Path\$Name (was $(@($existing.$Name) -join ','))" { Remove-ItemProperty -LiteralPath $Path -Name $Name -Force }
        return
    }
    if ($Type -eq 'MultiString') { $Value = [string[]]@($Value | ForEach-Object { "$_" }) }
    $current = $null
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item) { $current = $item.$Name }
    $currentText = if ($null -eq $current) { '<not set>' } else { (@($current) -join ',') }
    $newText = (@($Value) -join ',')
    if ($null -ne $current -and $currentText -eq $newText) { Write-SLog "$Label - already $newText." INFO; return }
    Invoke-SChange "$Label - $Path\$Name : $currentText -> $newText" {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
    }
}

function Get-SBuiltinLocalAccount { param([int]$Rid) return (Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -match "-$Rid$" } | Select-Object -First 1) }

function ConvertTo-SShortName { param([string]$Name) if (-not $Name) { return $Name } return (($Name -split '\\')[-1]).Trim() }

function Get-SServiceState {
    param([string]$Name)
    return (Get-CimInstance Win32_Service -Filter "Name='$($Name -replace "'", "''")'" -ErrorAction SilentlyContinue)
}

function Set-SServiceStartup {
    param([string]$Name, [ValidateSet('Automatic', 'Manual', 'Disabled')][string]$StartupType)
    $map = @{ Automatic = 2; Manual = 3; Disabled = 4 }
    try { Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop }
    catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name Start -Value $map[$StartupType] -Type DWord -ErrorAction Stop }
}

function Test-SFeatureInstalled { param([string]$Name) return ($script:S.InstalledFeatures -contains $Name) }

function Test-SPasswordComplex {
    param([string]$Password, [int]$MinLength)
    if (-not $Password -or $Password.Length -lt $MinLength) { return $false }
    $classes = 0
    if ($Password -cmatch '[a-z]') { $classes++ }
    if ($Password -cmatch '[A-Z]') { $classes++ }
    if ($Password -match '\d') { $classes++ }
    if ($Password -match '[^a-zA-Z0-9]') { $classes++ }
    return ($classes -ge 3)
}

function Get-SPassword {
    # Returns a SecureString for authorized users, or $null. Prompts once and caches.
    if ($script:S.ContainsKey('Password')) { return $script:S.Password }
    $script:S.Password = $null
    if ($script:S.DryRun) { return $null }
    $min = [int](Get-SOpt 'accountPolicy' 'MinimumPasswordLength' 14)
    $plain = [string](Get-SProp $script:S.Config 'defaultPassword' '')
    if (-not $plain -and -not $script:S.Force) {
        $sec = Read-Host "Password to give authorized users (min $min chars, 3 of: upper/lower/digit/symbol). Your own account is not changed" -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
    if (-not $plain) { Write-SLog 'No password supplied. User passwords will not be changed.' WARN; return $null }
    if (-not (Test-SPasswordComplex $plain $min)) {
        Write-SLog "The supplied password is shorter than $min characters or not complex enough. Passwords will NOT be changed (Windows would reject it)." ERROR
        return $null
    }
    $script:S.Password = ConvertTo-SecureString -String $plain -AsPlainText -Force
    return $script:S.Password
}

function Get-SServiceAccountNames {
    # Accounts used by services, scheduled tasks and IIS app pools. These are never deleted.
    $names = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        if ($s.StartName -and $s.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { [void]$names.Add((ConvertTo-SShortName ($s.StartName -replace '@.*$', ''))) }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $u = $t.Principal.UserId
        if ($u -and $u -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|S-1-5-1[89]|S-1-5-20)$') { [void]$names.Add((ConvertTo-SShortName $u)) }
    }
    if (Get-Module -ListAvailable WebAdministration) { Import-Module WebAdministration -ErrorAction SilentlyContinue }
    if (Test-Path 'IIS:\') {
        foreach ($p in @(Get-ChildItem 'IIS:\AppPools' -ErrorAction SilentlyContinue)) {
            if ($p.processModel.identityType -eq 'SpecificUser' -and $p.processModel.userName) { [void]$names.Add((ConvertTo-SShortName $p.processModel.userName)) }
        }
    }
    return $names
}

function Initialize-SContext {
    $ctx = @{
        OutputPath = $OutputPath
        WorkDir    = Join-Path $OutputPath 'work'
        BackupDir  = Join-Path $OutputPath 'backup'
        ReportDir  = Join-Path $OutputPath 'reports'
        LogFile    = Join-Path $OutputPath 'hardening.log'
        DryRun     = [bool]$DryRun
        Force      = [bool]$Force
        Counts     = @{}
        Findings   = New-Object System.Collections.ArrayList
        RebootNeeded = $false
    }
    foreach ($d in @($ctx.OutputPath, $ctx.WorkDir, $ctx.BackupDir, $ctx.ReportDir)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $script:S = $ctx

    if (-not (Test-Path -LiteralPath $ConfigFile)) { Write-SLog "Config file not found: $ConfigFile" ERROR; return $null }
    try { $ctx.Config = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json }
    catch { Write-SLog "server-config.json is not valid JSON: $($_.Exception.Message). Check for a missing comma or quote." ERROR; return $null }

    # ---- Machine facts ---------------------------------------------------------------------------
    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $ctx.OsCaption = $os.Caption
    $ctx.OsBuild = [int]$os.BuildNumber
    $ctx.IsServer = ($os.ProductType -ne 1)
    $ctx.IsDC = ($cs.DomainRole -ge 4)
    $ctx.DomainJoined = [bool]$cs.PartOfDomain
    $ctx.IsMemberServer = ($ctx.DomainJoined -and -not $ctx.IsDC)
    $ctx.CurrentSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $ctx.CurrentUser = $env:USERNAME
    $ctx.IsServerCore = -not (Test-Path (Join-Path $env:SystemRoot 'explorer.exe'))

    $ctx.InstalledFeatures = @()
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        try { $ctx.InstalledFeatures = @(Get-WindowsFeature -ErrorAction Stop | Where-Object { $_.Installed } | ForEach-Object { $_.Name }) } catch { }
    }

    if ($ctx.IsDC) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $ctx.Domain = Get-ADDomain
            $ctx.DomainSid = $ctx.Domain.DomainSID.Value
        }
        catch { Write-SLog "This is a domain controller but the ActiveDirectory module could not load: $($_.Exception.Message). AD steps will be skipped." ERROR }
    }

    # ---- Critical tags, plus tags implied by a domain controller ------------------------------
    $crit = @(@(Get-SProp $ctx.Config 'criticalServices' @()) | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    foreach ($t in $crit) {
        if (-not $script:CriticalMap.ContainsKey($t)) {
            Write-SLog "Unknown critical service tag '$t'. Valid tags: $(($script:CriticalMap.Keys | Sort-Object) -join ', ')" ERROR
            return $null
        }
    }
    $ctx.ImpliedCritical = @()
    if ($ctx.IsDC) {
        $ctx.ImpliedCritical += 'AD', 'SMB'
        if (Get-Service -Name DNS -ErrorAction SilentlyContinue) { $ctx.ImpliedCritical += 'DNS' }
    }
    $ctx.Critical = @(($crit + $ctx.ImpliedCritical) | Sort-Object -Unique)

    $prot = @()
    foreach ($t in $ctx.Critical) { $prot += $script:CriticalMap[$t].services }
    $ctx.ProtectedServices = @($prot | Where-Object { $_ })
    $ctx.ProtectedFeatures = @()
    foreach ($t in $ctx.Critical) { $ctx.ProtectedFeatures += $script:CriticalMap[$t].features }
    $ctx.ProtectedFeatures += @(@(Get-SProp $ctx.Config 'requiredFeatures' @()) | Where-Object { $_ })

    # Names of the CyberPatriot scoring engine. Never touched.
    $ctx.ScoringPattern = '(?i)^CCS|CyberPatriot|ScoringEngine'

    Write-SLog "Server-Hardening v$($script:Version). Output folder: $OutputPath" INFO
    Write-SLog "OS: $($ctx.OsCaption) (build $($ctx.OsBuild)). Domain controller: $($ctx.IsDC). Domain member: $($ctx.DomainJoined). Server Core: $($ctx.IsServerCore)." INFO
    if (-not $ctx.IsServer) { Write-SLog 'This machine is NOT a Windows Server. Use the client script (Run-Hardening.ps1) in the repository root instead.' WARN }
    if ($ctx.ImpliedCritical.Count) { Write-SLog "Added automatically because this is a domain controller: $($ctx.ImpliedCritical -join ', ')" INFO }
    Write-SLog "Critical services: $(if ($ctx.Critical.Count) { $ctx.Critical -join ', ' } else { 'none' })" INFO
    if ($ctx.DryRun) { Write-SLog 'DRY RUN. Nothing will be changed.' WARN }
    return $ctx
}

function Get-SNonCriticalRoleServices {
    # Services that belong to installed roles which are not critical. Used by preflight and Services.
    $rows = @()
    foreach ($tag in $script:CriticalMap.Keys) {
        if (Test-SCritical $tag) { continue }
        if ($tag -in @('AD', 'SMB', 'WinRM', 'SQL')) { continue }   # never auto-disabled by this rule (see Services step)
        foreach ($svcName in $script:CriticalMap[$tag].services) {
            foreach ($svc in @(Get-Service -Name $svcName -ErrorAction SilentlyContinue)) {
                if ($script:S.ProtectedServices -contains $svc.Name) { continue }
                $rows += [pscustomobject]@{ Tag = $tag; Service = $svc.Name; Display = $svc.DisplayName; Status = [string]$svc.Status }
            }
        }
    }
    return $rows
}

function Confirm-SPreflight {
    $c = $script:S.Config
    Write-Host ''
    Write-Host '================================================================================' -ForegroundColor Yellow
    Write-Host ' BEFORE CONTINUING, CONFIRM:' -ForegroundColor Yellow
    Write-Host '  1. Every forensic question is answered (users, files, shares and tasks may change).' -ForegroundColor Yellow
    Write-Host '  2. server-config.json matches the README (users, admins, critical services).' -ForegroundColor Yellow
    Write-Host '  3. You ran -DryRun first and read it. Take a VM snapshot if you can.' -ForegroundColor Yellow
    Write-Host '================================================================================' -ForegroundColor Yellow
    Write-Host ("Authorized administrators : {0}" -f ((@($c.authorizedAdministrators) | Where-Object { $_ }) -join ', '))
    Write-Host ("Authorized users          : {0}" -f ((@($c.authorizedUsers) | Where-Object { $_ }) -join ', '))
    Write-Host ("Critical services         : {0}" -f ($script:S.Critical -join ', '))
    $roles = @()
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $roles = @(Get-WindowsFeature | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' } | ForEach-Object { "$($_.Name)" })
    }
    Write-Host ("Installed roles           : {0}" -f ($roles -join ', '))
    $nc = @(Get-SNonCriticalRoleServices)
    if ($nc.Count -and [bool](Get-SOpt 'roles' 'disableNonCriticalRoleServices' $true)) {
        Write-Host ''
        Write-Host 'These installed role services are NOT critical and WILL BE STOPPED AND DISABLED:' -ForegroundColor Red
        foreach ($r in $nc) { Write-Host ("   {0,-8} {1,-22} {2}" -f $r.Tag, $r.Service, $r.Display) -ForegroundColor Red }
        Write-Host 'If the README needs any of them, add its tag to criticalServices and re-run.' -ForegroundColor Red
    }
    if (-not @($c.authorizedAdministrators | Where-Object { $_ }).Count -and -not @($c.authorizedUsers | Where-Object { $_ }).Count) {
        Write-Host ''
        Write-Host 'No authorized users/admins listed: the user steps will be SKIPPED.' -ForegroundColor Yellow
    }
    Write-Host ''
    if ($script:S.Force -or $script:S.DryRun) { return $true }
    return ((Read-Host 'Type YES to continue') -ceq 'YES')
}

# =====================================================================================================
#  BACKUP
# =====================================================================================================
function Invoke-SBackup {
    $dir = $script:S.BackupDir
    if ($script:S.DryRun) { Write-SLog "Would save backups to $dir" DRYRUN; return }

    Invoke-SChange 'Backed up local security policy (secpol.inf)' { Invoke-SNative 'secedit.exe' @('/export', '/cfg', (Join-Path $dir 'secpol.inf'), '/quiet') | Out-Null }
    Invoke-SChange 'Backed up audit policy (auditpol.csv)' { Invoke-SNative 'auditpol.exe' @('/backup', "/file:$(Join-Path $dir 'auditpol.csv')") | Out-Null }
    Invoke-SChange 'Backed up firewall policy (firewall.wfw)' { Invoke-SNative 'netsh.exe' @('advfirewall', 'export', (Join-Path $dir 'firewall.wfw')) | Out-Null }
    Invoke-SChange 'Backed up services (services.csv)' {
        Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName | Export-Csv -LiteralPath (Join-Path $dir 'services.csv') -NoTypeInformation
    }
    if (-not $script:S.IsDC) {
        Invoke-SChange 'Backed up local users and groups (users.csv, groups.csv)' {
            Get-LocalUser | Select-Object Name, Enabled, SID, PasswordRequired, PasswordExpires, LastLogon, Description | Export-Csv -LiteralPath (Join-Path $dir 'users.csv') -NoTypeInformation
            $rows = foreach ($g in Get-LocalGroup) {
                $m = @(); try { $m = @(Get-LocalGroupMember -Group $g -ErrorAction Stop | ForEach-Object { $_.Name }) } catch { $m = @('<could not read>') }
                [pscustomobject]@{ Group = $g.Name; Members = ($m -join '; ') }
            }
            $rows | Export-Csv -LiteralPath (Join-Path $dir 'groups.csv') -NoTypeInformation
        }
    }
    elseif ($script:S.Domain) {
        Invoke-SChange 'Backed up AD users and group membership (ad-users.csv, ad-groups.csv)' {
            Get-ADUser -Filter * -Properties Enabled, PasswordNeverExpires, LastLogonDate, Description, MemberOf |
                Select-Object SamAccountName, Enabled, PasswordNeverExpires, LastLogonDate, Description, @{n = 'MemberOf'; e = { ($_.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } } |
                Export-Csv -LiteralPath (Join-Path $dir 'ad-users.csv') -NoTypeInformation
            Get-ADGroup -Filter * -Properties Members | Select-Object SamAccountName, GroupScope, @{n = 'Members'; e = { ($_.Members | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } } |
                Export-Csv -LiteralPath (Join-Path $dir 'ad-groups.csv') -NoTypeInformation
        }
        if (Get-Command Backup-GPO -ErrorAction SilentlyContinue) {
            $gpoDir = Join-Path $dir 'GPOs'
            Invoke-SChange "Backed up all domain GPOs to $gpoDir" { New-Item -ItemType Directory -Path $gpoDir -Force | Out-Null; Backup-GPO -All -Path $gpoDir | Out-Null }
        }
    }
    Invoke-SChange 'Backed up SMB shares and share permissions (shares.csv)' {
        $rows = foreach ($s in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
            foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) {
                [pscustomobject]@{ Share = $s.Name; Path = $s.Path; Account = $a.AccountName; Right = $a.AccessRight; Type = $a.AccessControlType }
            }
        }
        $rows | Export-Csv -LiteralPath (Join-Path $dir 'shares.csv') -NoTypeInformation
    }
    if ($script:S.InstalledFeatures.Count) {
        Invoke-SChange 'Backed up installed features (features.txt)' { $script:S.InstalledFeatures | Set-Content -LiteralPath (Join-Path $dir 'features.txt') }
    }
    if ((Get-Service W3SVC -ErrorAction SilentlyContinue) -and (Get-Module -ListAvailable WebAdministration)) {
        Invoke-SChange 'Backed up IIS configuration (Backup-WebConfiguration CP-Server-Backup, plus applicationHost.config copy)' {
            Import-Module WebAdministration -ErrorAction Stop
            $name = 'CP-Server-' + (Get-Date -Format 'yyyyMMddHHmmss')
            Backup-WebConfiguration -Name $name | Out-Null
            Copy-Item (Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config') -Destination $dir -Force
        }
    }
    if ((Get-Service DNS -ErrorAction SilentlyContinue) -and (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) {
        Invoke-SChange 'Backed up DNS zones and records (dns-records.csv)' {
            $rows = foreach ($z in @(Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated })) {
                foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -ErrorAction SilentlyContinue)) {
                    $data = ($r.RecordData.CimInstanceProperties | Where-Object { $_.Value } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
                    [pscustomobject]@{ Zone = $z.ZoneName; Name = $r.HostName; Type = $r.RecordType; Data = $data }
                }
            }
            $rows | Export-Csv -LiteralPath (Join-Path $dir 'dns-records.csv') -NoTypeInformation
        }
    }
    $keys = @(
        'HKLM\SYSTEM\CurrentControlSet\Control\Lsa',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies',
        'HKLM\SOFTWARE\Policies',
        'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
        'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters',
        'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters',
        'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters',
        'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server',
        'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL',
        'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    )
    $i = 0
    foreach ($key in $keys) {
        $i++
        $file = Join-Path $dir "registry-$i.reg"
        $k = $key
        if (Test-Path "Registry::$k") { Invoke-SChange "Backed up registry key $k" { Invoke-SNative 'reg.exe' @('export', $k, $file, '/y') | Out-Null } }
    }
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) { Copy-Item -LiteralPath $hosts -Destination (Join-Path $dir 'hosts') -Force -ErrorAction SilentlyContinue }
    foreach ($pol in @('Machine', 'User')) {
        $p = Join-Path $env:SystemRoot "System32\GroupPolicy\$pol\Registry.pol"
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination (Join-Path $dir "LocalGPO-$pol-Registry.pol") -Force -ErrorAction SilentlyContinue }
    }
}

# =====================================================================================================
#  INVENTORY
# =====================================================================================================
function Read-SRegistryPol {
    # Parses a Group Policy Registry.pol (PReg) file. Returns Key, ValueName, Type, Data.
    param([string]$Path)
    $out = @()
    if (-not (Test-Path -LiteralPath $Path)) { return $out }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8 -or $b[0] -ne 0x50 -or $b[1] -ne 0x52 -or $b[2] -ne 0x65 -or $b[3] -ne 0x67) { return $out }
    $i = 8
    $readStr = {
        $start = $script:polI
        while ($script:polI + 1 -lt $b.Length -and -not ($b[$script:polI] -eq 0 -and $b[$script:polI + 1] -eq 0)) { $script:polI += 2 }
        $s = [Text.Encoding]::Unicode.GetString($b, $start, $script:polI - $start)
        $script:polI += 2
        return $s
    }
    $script:polI = $i
    try {
        while ($script:polI + 2 -lt $b.Length) {
            if (-not ($b[$script:polI] -eq 0x5B -and $b[$script:polI + 1] -eq 0)) { $script:polI += 2; continue }
            $script:polI += 2
            $key = & $readStr; $script:polI += 2
            $val = & $readStr; $script:polI += 2
            $type = [BitConverter]::ToUInt32($b, $script:polI); $script:polI += 4 + 2
            $size = [BitConverter]::ToUInt32($b, $script:polI); $script:polI += 4 + 2
            $data = ''
            if ($size -gt 0 -and $script:polI + $size -le $b.Length) {
                switch ($type) {
                    { $_ -in 1, 2, 7 } { $data = ([Text.Encoding]::Unicode.GetString($b, $script:polI, $size)).TrimEnd([char]0) -replace "`0", ' | ' }
                    4 { $data = [BitConverter]::ToUInt32($b, $script:polI) }
                    11 { $data = [BitConverter]::ToUInt64($b, $script:polI) }
                    default { $data = ([BitConverter]::ToString($b, $script:polI, [Math]::Min($size, 64))) }
                }
            }
            $script:polI += [int]$size + 2
            $out += [pscustomobject]@{ Key = $key; ValueName = $val; Type = $type; Data = $data }
        }
    }
    catch { }
    return $out
}

function Invoke-SInventory {
    # ---- Roles and features ---------------------------------------------------------------------
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $all = @(Get-WindowsFeature | Where-Object { $_.Installed })
        Export-SReport 'installed-roles-features' ($all | Select-Object Name, DisplayName, FeatureType, Path) 'Compare with the README. Any role the README does not mention is a likely scored "rogue role".'
        $rogue = @()
        foreach ($f in $all | Where-Object { $_.FeatureType -eq 'Role' }) {
            $owner = $null
            foreach ($tag in $script:CriticalMap.Keys) { if ($script:CriticalMap[$tag].features -contains $f.Name) { $owner = $tag } }
            $isCrit = ($script:S.ProtectedFeatures -contains $f.Name)
            if (-not $isCrit -and $f.Name -notin @('FileAndStorage-Services', 'Storage-Services', 'File-Services')) {
                $rogue += [pscustomobject]@{ Role = $f.Name; DisplayName = $f.DisplayName; Tag = $owner; Note = 'Installed but not covered by criticalServices/requiredFeatures. Check the README; remove it in Server Manager > Manage > Remove Roles and Features if not needed.' }
            }
        }
        Export-SReport 'possible-rogue-roles' $rogue 'Each one is probably a scored item IF the README does not require it.'
    }
    else { Write-SLog 'Get-WindowsFeature is not available (not a server, or ServerManager module missing).' WARN }

    # ---- Listening ports --------------------------------------------------------------------------
    $rows = @()
    foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
        $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        $rows += [pscustomobject]@{ Protocol = 'TCP'; Address = $c.LocalAddress; Port = $c.LocalPort; PID = $c.OwningProcess; Process = $p.ProcessName; Path = $p.Path }
    }
    foreach ($u in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
        $p = Get-Process -Id $u.OwningProcess -ErrorAction SilentlyContinue
        $rows += [pscustomobject]@{ Protocol = 'UDP'; Address = $u.LocalAddress; Port = $u.LocalPort; PID = $u.OwningProcess; Process = $p.ProcessName; Path = $p.Path }
    }
    Export-SReport 'listening-ports' ($rows | Sort-Object Protocol, Port, Process -Unique) 'Look for nc/ncat, unknown programs and programs in user or temp folders.'

    # ---- Processes outside Windows/Program Files ---------------------------------------------------
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -notmatch '(?i)^[A-Z]:\\(Windows|Program Files|Program Files \(x86\))\\' } |
        Select-Object ProcessId, Name, ExecutablePath, CommandLine)
    Export-SReport 'processes-unusual-location' $procs 'Programs running from Users, Temp, ProgramData or the drive root are suspicious.'
}

# =====================================================================================================
#  SECEDIT HELPERS
# =====================================================================================================
function Set-SInfValue {
    param([System.Collections.Generic.List[string]]$Lines, [string]$Section, [string]$Key, [string]$Value)
    $header = "[$Section]"
    $start = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) { if ($Lines[$i].Trim() -eq $header) { $start = $i; break } }
    if ($start -lt 0) { $Lines.Add($header); $Lines.Add("$Key = $Value"); return $null }
    $end = $Lines.Count
    for ($j = $start + 1; $j -lt $Lines.Count; $j++) { if ($Lines[$j].Trim().StartsWith('[')) { $end = $j; break } }
    $pattern = '^\s*' + [regex]::Escape($Key) + '\s*='
    for ($k = $start + 1; $k -lt $end; $k++) {
        if ($Lines[$k] -match $pattern) { $old = ($Lines[$k] -split '=', 2)[1].Trim(); $Lines[$k] = "$Key = $Value"; return $old }
    }
    $Lines.Insert($end, "$Key = $Value")
    return $null
}

function Get-SInfSection {
    # Returns an ordered hashtable Key -> Value for one INF section.
    param([System.Collections.Generic.List[string]]$Lines, [string]$Section)
    $h = [ordered]@{}
    $in = $false
    foreach ($l in $Lines) {
        $t = $l.Trim()
        if ($t.StartsWith('[')) { $in = ($t -eq "[$Section]"); continue }
        if ($in -and $t -match '^([^=;]+?)\s*=\s*(.*)$') { $h[$Matches[1]] = $Matches[2] }
    }
    return $h
}

function Get-SSeceditExport {
    $exported = Join-Path $script:S.WorkDir ('secpol-' + [guid]::NewGuid().ToString('N') + '.inf')
    Invoke-SNative 'secedit.exe' @('/export', '/cfg', $exported, '/quiet') | Out-Null
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($l in (Get-Content -LiteralPath $exported)) { $lines.Add($l) }
    return $lines
}

function Invoke-SSeceditApply {
    param([System.Collections.Generic.List[string]]$Lines, [string[]]$Areas, [string[]]$Planned)
    if ($Planned.Count -eq 0) { Write-SLog 'Already compliant.' INFO; return }
    if ($script:S.DryRun) { foreach ($p in $Planned) { Write-SLog "Would set $p" DRYRUN }; return }
    $inf = Join-Path $script:S.WorkDir ('secpol-new-' + [guid]::NewGuid().ToString('N') + '.inf')
    $db = Join-Path $script:S.WorkDir ('secpol-' + [guid]::NewGuid().ToString('N') + '.sdb')
    Set-Content -LiteralPath $inf -Value $Lines -Encoding Unicode
    $out = & secedit.exe /configure /db $db /cfg $inf /areas @Areas /quiet 2>&1
    if ($LASTEXITCODE -eq 0) { foreach ($p in $Planned) { Write-SLog $p CHANGE } }
    else {
        foreach ($p in $Planned) { Write-SLog "Attempted: $p" INFO }
        Write-SLog "secedit returned $LASTEXITCODE. Some values may not have applied. See $env:SystemRoot\security\logs\scesrv.log. $($out -join ' ')" WARN
    }
}

# =====================================================================================================
#  ACCOUNT POLICY
# =====================================================================================================
function Invoke-SAccountPolicy {
    $ap = $script:S.Config.accountPolicy
    $minLen = [int]$ap.MinimumPasswordLength; $maxAge = [int]$ap.MaximumPasswordAgeDays; $minAge = [int]$ap.MinimumPasswordAgeDays
    $hist = [int]$ap.PasswordHistorySize; $thr = [int]$ap.LockoutThreshold; $dur = [int]$ap.LockoutDurationMinutes; $reset = [int]$ap.ResetLockoutCounterMinutes
    if ($maxAge -gt 0 -and $minAge -ge $maxAge) { Write-SLog "MinimumPasswordAgeDays ($minAge) must be lower than MaximumPasswordAgeDays ($maxAge). Fix server-config.json." ERROR; return }
    if ($dur -ge 0 -and $reset -gt $dur) { Write-SLog "ResetLockoutCounterMinutes cannot exceed LockoutDurationMinutes. Using $dur." WARN; $reset = $dur }
    if ($minLen -gt 14) {
        Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM' 'RelaxMinimumPasswordLengthLimits' DWord 1 'Relax minimum password length limits (needed above 14)'
    }

    if ($script:S.IsDC) {
        if (-not $script:S.Domain) { Write-SLog 'ActiveDirectory module unavailable; set the Default Domain Policy password policy manually in gpmc.msc.' ERROR; return }
        $cur = Get-ADDefaultDomainPasswordPolicy
        Write-SLog ("Current domain policy: length {0}, history {1}, max age {2}, min age {3}, complexity {4}, reversible {5}, lockout {6}/{7}/{8}" -f $cur.MinPasswordLength, $cur.PasswordHistoryCount, $cur.MaxPasswordAge, $cur.MinPasswordAge, $cur.ComplexityEnabled, $cur.ReversibleEncryptionEnabled, $cur.LockoutThreshold, $cur.LockoutDuration, $cur.LockoutObservationWindow) INFO
        $dom = $script:S.Domain.DNSRoot
        Invoke-SChange "Default Domain Policy: min length $minLen, history $hist, max age $maxAge d, min age $minAge d, complexity $($ap.PasswordComplexity), reversible $($ap.ReversibleEncryption), lockout $thr attempts / $dur min / reset $reset min" {
            Set-ADDefaultDomainPasswordPolicy -Identity $dom -MinPasswordLength $minLen -PasswordHistoryCount $hist `
                -MaxPasswordAge (New-TimeSpan -Days $maxAge) -MinPasswordAge (New-TimeSpan -Days $minAge) `
                -ComplexityEnabled ([bool]$ap.PasswordComplexity) -ReversibleEncryptionEnabled ([bool]$ap.ReversibleEncryption) `
                -LockoutThreshold $thr -LockoutDuration (New-TimeSpan -Minutes $dur) -LockoutObservationWindow (New-TimeSpan -Minutes $reset)
        }
        Write-SLog 'On a DC the password policy lives in the Default Domain Policy GPO (gpmc.msc > Default Domain Policy > Computer > Policies > Windows Settings > Security Settings > Account Policies). The change above edits that GPO. Run "gpupdate /force" if secpol.msc still shows old values.' INFO
        Write-SLog 'Fine-grained password policies (PSOs) override this for the users they apply to. The ADHardening step reports them.' INFO
    }

    $lines = Get-SSeceditExport
    $planned = New-Object System.Collections.Generic.List[string]
    $sa = [ordered]@{}
    if (-not $script:S.IsDC) {
        $sa.MinimumPasswordAge = $minAge; $sa.MaximumPasswordAge = $maxAge; $sa.MinimumPasswordLength = $minLen
        $sa.PasswordComplexity = [int][bool]$ap.PasswordComplexity; $sa.PasswordHistorySize = $hist; $sa.ClearTextPassword = [int][bool]$ap.ReversibleEncryption
        $sa.LockoutBadCount = $thr; $sa.LockoutDuration = $dur; $sa.ResetLockoutCount = $reset
    }
    $sa.LSAAnonymousNameLookup = 0
    $sa.ForceLogoffWhenHourExpire = 1
    $sa.EnableGuestAccount = 0
    $rn = [string](Get-SOpt 'users' 'renameAdministratorTo' ''); if ($rn -and -not $script:S.IsDC) { $sa.NewAdministratorName = '"' + $rn + '"' }
    $rg = [string](Get-SOpt 'users' 'renameGuestTo' ''); if ($rg -and -not $script:S.IsDC) { $sa.NewGuestName = '"' + $rg + '"' }
    foreach ($k in $sa.Keys) {
        $old = Set-SInfValue $lines 'System Access' $k ([string]$sa[$k])
        if ("$old" -ne [string]$sa[$k]) { $planned.Add("System Access: $k $(if ($null -eq $old) { '<not set>' } else { $old }) -> $($sa[$k])") }
    }
    Invoke-SSeceditApply $lines @('SECURITYPOLICY') $planned
}

# =====================================================================================================
#  AUDIT POLICY
# =====================================================================================================
function Invoke-SAuditPolicy {
    $sf = 'Success and Failure'
    $sub = [ordered]@{
        'Credential Validation' = $sf; 'Kerberos Authentication Service' = $sf; 'Kerberos Service Ticket Operations' = $sf; 'Other Account Logon Events' = $sf
        'Application Group Management' = $sf; 'Computer Account Management' = $sf; 'Distribution Group Management' = $sf; 'Other Account Management Events' = $sf
        'Security Group Management' = $sf; 'User Account Management' = $sf
        'DPAPI Activity' = $sf; 'Plug and Play Events' = 'Success'; 'Process Creation' = 'Success'; 'Process Termination' = 'Success'; 'RPC Events' = $sf
        'Directory Service Access' = $sf; 'Directory Service Changes' = $sf; 'Directory Service Replication' = 'Failure'
        'Account Lockout' = $sf; 'Group Membership' = 'Success'; 'Logoff' = 'Success'; 'Logon' = $sf; 'Other Logon/Logoff Events' = $sf; 'Special Logon' = $sf; 'Network Policy Server' = $sf
        'Certification Services' = $sf; 'Detailed File Share' = 'Failure'; 'File Share' = $sf; 'File System' = $sf; 'Other Object Access Events' = $sf
        'Registry' = $sf; 'Removable Storage' = $sf; 'SAM' = $sf; 'Kernel Object' = 'Failure'; 'Handle Manipulation' = 'Failure'
        'Audit Policy Change' = $sf; 'Authentication Policy Change' = $sf; 'Authorization Policy Change' = $sf; 'MPSSVC Rule-Level Policy Change' = $sf; 'Other Policy Change Events' = $sf
        'Sensitive Privilege Use' = $sf; 'Non Sensitive Privilege Use' = 'Failure'
        'IPsec Driver' = $sf; 'Other System Events' = $sf; 'Security State Change' = $sf; 'Security System Extension' = $sf; 'System Integrity' = $sf
    }
    $map = @{ 'Success and Failure' = @('enable', 'enable'); 'Success' = @('enable', 'disable'); 'Failure' = @('disable', 'enable') }
    foreach ($name in $sub.Keys) {
        $s = $map[$sub[$name]][0]; $f = $map[$sub[$name]][1]; $n = $name
        Invoke-SChange "Audit '$n' = $($sub[$n])" { Invoke-SNative 'auditpol.exe' @('/set', "/subcategory:$n", "/success:$s", "/failure:$f") | Out-Null }
    }
    # Make sure the subcategory settings win over legacy category settings.
    Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' DWord 1 'Audit: force audit policy subcategory settings to override category settings'
    Set-SReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' DWord 1 'Include command line in process creation events'
    # Legacy categories too, because some scoring checks read secpol "Audit Policy" (Success,Failure = 3).
    $lines = Get-SSeceditExport
    $planned = New-Object System.Collections.Generic.List[string]
    foreach ($k in @('AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange', 'AuditAccountManage', 'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon')) {
        $old = Set-SInfValue $lines 'Event Audit' $k '3'
        if ("$old" -ne '3') { $planned.Add("Event Audit: $k $(if ($null -eq $old) { '<not set>' } else { $old }) -> 3 (Success, Failure)") }
    }
    Invoke-SSeceditApply $lines @('SECURITYPOLICY') $planned
    if ($script:S.IsDC) { Write-SLog 'DC note: if a domain GPO defines audit policy, it overrides local auditpol settings. Check Default Domain Controllers Policy > Advanced Audit Policy Configuration in gpmc.msc.' INFO }
}

# =====================================================================================================
#  USER RIGHTS
# =====================================================================================================
$script:DangerousSidsBase = @('*S-1-1-0', '*S-1-5-7', '*S-1-5-32-545', '*S-1-5-32-546', 'Everyone', 'Guests', 'Users', 'ANONYMOUS LOGON', 'Guest')
$script:RightsKeepDefault = @('SeChangeNotifyPrivilege', 'SeIncreaseWorkingSetPrivilege', 'SeTimeZonePrivilege', 'SeUndockPrivilege')

function Get-SDangerousSids {
    $list = @($script:DangerousSidsBase)
    if ($script:S.DomainSid) { $list += "*$($script:S.DomainSid)-513", "*$($script:S.DomainSid)-514", "*$($script:S.DomainSid)-501", "*$($script:S.DomainSid)-515", 'Domain Users', 'Domain Guests' }
    return $list
}

function Remove-SDangerousFromRights {
    # Removes dangerous principals from every right except deny rights and harmless defaults.
    param([System.Collections.Generic.List[string]]$Lines, [string[]]$SkipRights, [string[]]$ExtraDangerous)
    $planned = @()
    $dangerous = @(Get-SDangerousSids) + @($ExtraDangerous)
    $rights = Get-SInfSection $Lines 'Privilege Rights'
    foreach ($r in @($rights.Keys)) {
        if ($r -like 'SeDeny*' -or $script:RightsKeepDefault -contains $r -or $SkipRights -contains $r) { continue }
        $members = @(([string]$rights[$r]) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $bad = @($members | Where-Object { $dangerous -contains $_ })
        if ($bad.Count -eq 0) { continue }
        $keep = @($members | Where-Object { $dangerous -notcontains $_ })
        Set-SInfValue $Lines 'Privilege Rights' $r ($keep -join ',') | Out-Null
        $planned += "Privilege Rights: removed $($bad -join ',') from $r"
    }
    return $planned
}

function Invoke-SUserRights {
    if ($script:S.IsDC) { Invoke-SDcPolicyRights; return }
    $A = '*S-1-5-32-544'
    $desired = [ordered]@{
        SeTrustedCredManAccessPrivilege = @(); SeTcbPrivilege = @(); SeCreateTokenPrivilege = @(); SeCreatePermanentPrivilege = @(); SeLockMemoryPrivilege = @(); SeEnableDelegationPrivilege = @()
        SeNetworkLogonRight = @($A, '*S-1-5-11')
        SeInteractiveLogonRight = @($A, '*S-1-5-32-545')
        SeRemoteInteractiveLogonRight = @($A, '*S-1-5-32-555')
        SeBackupPrivilege = @($A); SeRestorePrivilege = @($A); SeDebugPrivilege = @($A); SeRemoteShutdownPrivilege = @($A); SeShutdownPrivilege = @($A)
        SeLoadDriverPrivilege = @($A); SeSecurityPrivilege = @($A); SeSystemEnvironmentPrivilege = @($A); SeManageVolumePrivilege = @($A)
        SeProfileSingleProcessPrivilege = @($A); SeTakeOwnershipPrivilege = @($A); SeCreatePagefilePrivilege = @($A)
        SeSystemtimePrivilege = @($A, '*S-1-5-19')
        SeIncreaseBasePriorityPrivilege = @($A, '*S-1-5-90-0')
        SeCreateGlobalPrivilege = @($A, '*S-1-5-19', '*S-1-5-20', '*S-1-5-6')
        SeImpersonatePrivilege = @($A, '*S-1-5-19', '*S-1-5-20', '*S-1-5-6', '*S-1-5-32-568')
        SeDenyNetworkLogonRight = @('*S-1-5-32-546'); SeDenyBatchLogonRight = @('*S-1-5-32-546'); SeDenyServiceLogonRight = @('*S-1-5-32-546')
        SeDenyInteractiveLogonRight = @('*S-1-5-32-546'); SeDenyRemoteInteractiveLogonRight = @('*S-1-5-32-546')
    }
    $lines = Get-SSeceditExport
    $planned = New-Object System.Collections.Generic.List[string]
    foreach ($k in $desired.Keys) {
        $v = ($desired[$k] -join ',')
        $old = Set-SInfValue $lines 'Privilege Rights' $k $v
        if ("$old" -ne $v) { $planned.Add("Privilege Rights: $k $(if ($old) { $old } else { '<no one>' }) -> $(if ($v) { $v } else { '<no one>' })") }
    }
    # Rights this script does not set explicitly (service logon, batch logon, quotas, audits ...): only strip dangerous principals.
    foreach ($p in @(Remove-SDangerousFromRights $lines @($desired.Keys) @())) { $planned.Add($p) }
    Write-SLog 'Not changed on purpose (IIS/SQL app pools need them): Replace a process level token, Generate security audits, Adjust memory quotas, Log on as a service, Log on as a batch job. Only Everyone/Guests/Users/Anonymous are removed from those.' INFO
    Invoke-SSeceditApply $lines @('USER_RIGHTS') $planned
}

function Invoke-SDcPolicyRights {
    if (-not [bool](Get-SOpt 'activeDirectory' 'fixDomainControllerPolicyRights' $true)) {
        Write-SLog 'fixDomainControllerPolicyRights is off. Review user rights in gpmc.msc > Default Domain Controllers Policy > Computer > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment.' WARN
        return
    }
    $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    if (-not $sysvol -or -not $script:S.Domain) { Write-SLog 'Could not locate SYSVOL or the AD module. Fix DC user rights manually in gpmc.msc.' ERROR; return }
    $guid = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'
    $gpoPath = Join-Path $sysvol "$($script:S.Domain.DNSRoot)\Policies\$guid"
    if (-not (Test-Path $gpoPath)) { $gpoPath = Join-Path $sysvol "domain\Policies\$guid" }
    $inf = Join-Path $gpoPath 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    if (-not (Test-Path -LiteralPath $inf)) { Write-SLog "Default Domain Controllers Policy template not found at $inf. Fix DC user rights manually in gpmc.msc." WARN; return }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($l in (Get-Content -LiteralPath $inf)) { $lines.Add($l) }
    # Authenticated Users is also removed from "Add workstations to domain" (pairs with MachineAccountQuota = 0).
    $planned = @(Remove-SDangerousFromRights $lines @('SeNetworkLogonRight') @())
    $rights = Get-SInfSection $lines 'Privilege Rights'
    if ($rights.Contains('SeMachineAccountPrivilege') -and $rights['SeMachineAccountPrivilege'] -match '\*S-1-5-11') {
        $keep = @(($rights['SeMachineAccountPrivilege'] -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne '*S-1-5-11' })
        if ($keep.Count -eq 0) { $keep = @('*S-1-5-32-544') }
        Set-SInfValue $lines 'Privilege Rights' 'SeMachineAccountPrivilege' ($keep -join ',') | Out-Null
        $planned += 'Privilege Rights: Add workstations to domain -> Administrators only (removed Authenticated Users)'
    }
    if ($rights.Contains('SeNetworkLogonRight')) {
        $members = @(($rights['SeNetworkLogonRight'] -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $bad = @($members | Where-Object { $_ -in @('*S-1-1-0', '*S-1-5-7', '*S-1-5-32-546', 'Everyone') })
        if ($bad.Count) {
            Set-SInfValue $lines 'Privilege Rights' 'SeNetworkLogonRight' (($members | Where-Object { $bad -notcontains $_ }) -join ',') | Out-Null
            $planned += "Privilege Rights: removed $($bad -join ',') from Access this computer from the network"
        }
    }
    if ($planned.Count -eq 0) { Write-SLog 'Default Domain Controllers Policy user rights have no dangerous assignments.' INFO; return }
    if ($script:S.DryRun) { foreach ($p in $planned) { Write-SLog "Would set (Default Domain Controllers Policy) $p" DRYRUN }; return }

    Invoke-SChange "Updated Default Domain Controllers Policy user rights ($($planned.Count) change(s)); original saved to backup\DDCP-GptTmpl.inf" {
        Copy-Item -LiteralPath $inf -Destination (Join-Path $script:S.BackupDir 'DDCP-GptTmpl.inf') -Force
        Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode
        # Bump the computer-side version in GPT.INI and in AD so the change is applied.
        $gptIni = Join-Path $gpoPath 'GPT.INI'
        $ini = Get-Content -LiteralPath $gptIni
        $ver = 0
        foreach ($l in $ini) { if ($l -match '^\s*Version\s*=\s*(\d+)') { $ver = [int]$Matches[1] } }
        $newVer = $ver + 1
        $ini = $ini | ForEach-Object { if ($_ -match '^\s*Version\s*=') { "Version=$newVer" } else { $_ } }
        Set-Content -LiteralPath $gptIni -Value $ini -Encoding Ascii
        $dn = "CN=$guid,CN=Policies,CN=System,$($script:S.Domain.DistinguishedName)"
        Set-ADObject -Identity $dn -Replace @{ versionNumber = $newVer }
    }
    foreach ($p in $planned) { Write-SLog "  $p" CHANGE }
    Invoke-SChange 'Ran gpupdate /target:computer /force' { & gpupdate.exe /target:computer /force | Out-Null }
}

# =====================================================================================================
#  LOCAL USERS (member / standalone servers)
# =====================================================================================================
function Get-SLocalGroupMembers {
    param([string]$GroupName)
    $computer = $env:COMPUTERNAME
    try {
        return @(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ Name = ($_.Name -split '\\')[-1]; FullName = $_.Name; ObjectClass = [string]$_.ObjectClass; IsLocal = ([string]$_.PrincipalSource -eq 'Local') -or ($_.Name -like "$computer\*"); Sid = $_.SID.Value }
            })
    }
    catch {
        # Get-LocalGroupMember fails on orphaned SIDs. Fall back to ADSI.
        $result = @()
        $group = [ADSI]"WinNT://$computer/$GroupName,group"
        foreach ($m in @($group.psbase.Invoke('Members'))) {
            $path = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
            $name = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null)
            $class = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
            $result += [pscustomobject]@{ Name = $name; FullName = $path; ObjectClass = $class; IsLocal = ($path -like "WinNT://$computer/*") -or ($path -like "WinNT://*/$computer/*"); Sid = $null }
        }
        return $result
    }
}

function Invoke-SLocalUsers {
    if ($script:S.IsDC) { Write-SLog 'Domain controller: local SAM accounts do not exist. See the DomainUsers step.' INFO; return }
    $c = $script:S.Config; $u = $c.users
    $admins = @(@($c.authorizedAdministrators) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
    $users = @(@($c.authorizedUsers) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
    if (-not $admins.Count -and -not $users.Count) { Write-SLog 'No authorized users/admins in server-config.json. Local user management skipped.' WARN; return }

    $me = $script:S.CurrentUser; $meSid = $script:S.CurrentSid
    $auth = @($admins + $users + $me | Sort-Object -Unique)
    $svcAccounts = Get-SServiceAccountNames
    $local = @(Get-LocalUser)
    $regular = @($local | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' })

    # ---- Report: hidden users, descriptions, flags ---------------------------------------------
    $rows = @()
    $hidden = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -ErrorAction SilentlyContinue
    foreach ($x in $local) {
        $isHidden = ($hidden -and $hidden.PSObject.Properties[$x.Name] -and $hidden.($x.Name) -eq 0)
        $rows += [pscustomobject]@{ User = $x.Name; Enabled = $x.Enabled; Authorized = ($auth -contains $x.Name); HiddenFromLogon = $isHidden; PasswordRequired = $x.PasswordRequired; PasswordExpires = $x.PasswordExpires; LastLogon = $x.LastLogon; Description = $x.Description; UsedByService = $svcAccounts.Contains($x.Name) }
    }
    Export-SReport 'local-users' $rows 'Descriptions sometimes contain passwords or forensic answers.'
    if ($hidden) {
        foreach ($p in $hidden.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
            $n = $p.Name
            Invoke-SChange "Removed hidden-user entry '$n' from Winlogon\SpecialAccounts\UserList (user was hidden from the logon screen)" { Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name $n -Force }
        }
    }

    # ---- Unauthorized users ---------------------------------------------------------------------
    foreach ($x in @($regular | Where-Object { $auth -notcontains $_.Name })) {
        if ($svcAccounts.Contains($x.Name)) { Write-SLog "User '$($x.Name)' is not in the README lists but a service/task/app pool runs as it. NOT removed. Check the README." RISK; continue }
        switch ($u.unauthorizedUserAction) {
            'Remove' {
                if (Confirm-SAction "Remove unauthorized local user '$($x.Name)'?") { $sid = $x.SID; Invoke-SChange "Removed unauthorized user '$($x.Name)'" { Remove-LocalUser -SID $sid } }
                else { Write-SLog "Kept '$($x.Name)' (operator choice)." INFO }
            }
            'Disable' { $sid = $x.SID; Invoke-SChange "Disabled unauthorized user '$($x.Name)'" { Disable-LocalUser -SID $sid } }
            default { Write-SLog "Unauthorized user: '$($x.Name)'." REPORT }
        }
    }

    # ---- Missing users ----------------------------------------------------------------------------
    $names = @($local | ForEach-Object { $_.Name })
    foreach ($n in @($auth | Where-Object { $names -notcontains $_ })) {
        if ($u.createMissingUsers) {
            $pw = Get-SPassword
            if ($pw -or $script:S.DryRun) { $nn = $n; Invoke-SChange "Created missing authorized user '$nn'" { New-LocalUser -Name $nn -Password $pw -PasswordNeverExpires:$false | Out-Null } }
        }
        else { Write-SLog "Authorized user '$n' does not exist. Create it if the README requires it (createMissingUsers)." REPORT }
    }

    # ---- Administrators ---------------------------------------------------------------------------
    $adminGroup = (Get-LocalGroup -SID 'S-1-5-32-544').Name
    $members = @(Get-SLocalGroupMembers $adminGroup)
    foreach ($m in $members) {
        if ($m.Sid -match '-500$') { continue }
        if ($m.IsLocal -and ($local | Where-Object { $_.Name -eq $m.Name -and $_.SID.Value -match '-500$' })) { continue }
        if (-not $m.IsLocal) {
            if ($m.FullName -match '\\Domain Admins$') { continue }
            Write-SLog "Administrators contains non-local member '$($m.FullName)'. Review it (domain groups may be legitimate)." REPORT
            continue
        }
        if ($admins -contains $m.Name -or $m.Name -eq $me) { continue }
        if ($u.unauthorizedAdminAction -eq 'Demote') { $mn = $m.Name; Invoke-SChange "Removed '$mn' from $adminGroup" { Invoke-SNative 'net.exe' @('localgroup', $adminGroup, $mn, '/delete') | Out-Null } }
        else { Write-SLog "'$($m.Name)' is an administrator but not authorized." REPORT }
    }
    if ($u.addMissingAdministrators) {
        $mnames = @($members | ForEach-Object { $_.Name })
        foreach ($n in @($admins | Where-Object { $mnames -notcontains $_ })) {
            if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) -and -not $script:S.DryRun) { Write-SLog "Cannot add '$n' to $adminGroup : account missing." WARN; continue }
            $nn = $n; Invoke-SChange "Added authorized administrator '$nn' to $adminGroup" { Invoke-SNative 'net.exe' @('localgroup', $adminGroup, $nn, '/add') | Out-Null }
        }
    }

    # ---- Other privileged local groups: standard users should not be in them ---------------------
    foreach ($gsid in @('S-1-5-32-551', 'S-1-5-32-547', 'S-1-5-32-556', 'S-1-5-32-569', 'S-1-5-32-562', 'S-1-5-32-578', 'S-1-5-32-580', 'S-1-5-32-573', 'S-1-5-32-550', 'S-1-5-32-549', 'S-1-5-32-548')) {
        $g = Get-LocalGroup -SID $gsid -ErrorAction SilentlyContinue
        if (-not $g) { continue }
        $cfgMembers = @(Get-SProp $c.groups $g.Name @())
        foreach ($m in @(Get-SLocalGroupMembers $g.Name)) {
            if ($admins -contains $m.Name -or $cfgMembers -contains $m.Name -or -not $m.IsLocal) { continue }
            if ($gsid -eq 'S-1-5-32-580' -and (Test-SCritical 'WinRM')) { Write-SLog "Remote Management Users contains '$($m.Name)' (WinRM is critical, not changed)." REPORT; continue }
            $gn = $g.Name; $mn = $m.Name
            Invoke-SChange "Removed '$mn' from privileged group '$gn' (not an authorized admin, not listed for this group)" { Invoke-SNative 'net.exe' @('localgroup', $gn, $mn, '/delete') | Out-Null }
        }
    }

    # ---- Account properties ----------------------------------------------------------------------
    $pw = $null
    if ($u.setPasswords) { $pw = Get-SPassword }
    foreach ($n in $auth) {
        $x = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
        if (-not $x) { continue }
        $isMe = ($x.SID.Value -eq $meSid); $sid = $x.SID
        if ($pw -and -not $isMe) { Invoke-SChange "Set a new password for '$n'" { Set-LocalUser -SID $sid -Password $pw } }
        if ($null -eq $x.PasswordExpires) { Invoke-SChange "Cleared 'Password never expires' for '$n'" { Set-LocalUser -SID $sid -PasswordNeverExpires $false } }
        if (-not $x.PasswordRequired) { $nn = $n; Invoke-SChange "Required a password for '$nn'" { Invoke-SNative 'net.exe' @('user', $nn, '/passwordreq:yes') | Out-Null } }
        if (-not $x.UserMayChangePassword) { Invoke-SChange "Allowed '$n' to change their password" { Set-LocalUser -SID $sid -UserMayChangePassword $true } }
        if (-not $x.Enabled) { Write-SLog "Authorized user '$n' is disabled. Enable it if the README expects it to work." REPORT }
    }

    # ---- Built-in accounts ---------------------------------------------------------------------
    $guest = Get-SBuiltinLocalAccount 501
    if ($u.disableGuest -and $guest -and $guest.Enabled) { $sid = $guest.SID; Invoke-SChange "Disabled the built-in Guest account ('$($guest.Name)')" { Disable-LocalUser -SID $sid } }
    $da = Get-SBuiltinLocalAccount 503
    if ($da -and $da.Enabled) { $sid = $da.SID; Invoke-SChange "Disabled DefaultAccount" { Disable-LocalUser -SID $sid } }
    $adm = Get-SBuiltinLocalAccount 500
    if ($u.disableBuiltinAdministrator -and $adm -and $adm.Enabled) {
        if ($adm.SID.Value -eq $meSid) { Write-SLog "You are logged in as the built-in Administrator; it was NOT disabled. Log in as an authorized admin and disable it later." WARN }
        elseif ($admins -contains $adm.Name) { Write-SLog "The built-in Administrator ('$($adm.Name)') is listed as an authorized admin in the README; not disabled." INFO }
        else { $sid = $adm.SID; Invoke-SChange "Disabled the built-in Administrator account ('$($adm.Name)')" { Disable-LocalUser -SID $sid } }
    }

    # ---- README groups ------------------------------------------------------------------------
    foreach ($gp in @($c.groups.PSObject.Properties | Where-Object { $_.Name -notlike '_*' })) {
        $gn = $gp.Name; $want = @(@($gp.Value) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
        if (-not (Get-LocalGroup -Name $gn -ErrorAction SilentlyContinue)) { Invoke-SChange "Created local group '$gn'" { New-LocalGroup -Name $gn | Out-Null } }
        $cur = @(); if (Get-LocalGroup -Name $gn -ErrorAction SilentlyContinue) { $cur = @(Get-SLocalGroupMembers $gn | ForEach-Object { $_.Name }) }
        foreach ($n in @($want | Where-Object { $cur -notcontains $_ })) { $nn = $n; Invoke-SChange "Added '$nn' to group '$gn'" { Invoke-SNative 'net.exe' @('localgroup', $gn, $nn, '/add') | Out-Null } }
        foreach ($n in @($cur | Where-Object { $want -notcontains $_ })) {
            if ($u.removeExtraGroupMembers) { $nn = $n; Invoke-SChange "Removed '$nn' from group '$gn'" { Invoke-SNative 'net.exe' @('localgroup', $gn, $nn, '/delete') | Out-Null } }
            else { Write-SLog "Group '$gn' contains '$n', who is not listed for it." REPORT }
        }
    }
}

# =====================================================================================================
#  DOMAIN USERS (domain controllers)
# =====================================================================================================
function Get-SAdGroupMemberDns {
    param($Group)
    return @((Get-ADGroup -Identity $Group -Properties member).member)
}

function Invoke-SDomainUsers {
    if (-not $script:S.IsDC) { Write-SLog 'Not a domain controller. Skipped.' INFO; return }
    if (-not $script:S.Domain) { Write-SLog 'ActiveDirectory module unavailable. Manage users in dsa.msc manually.' ERROR; return }
    $c = $script:S.Config; $u = $c.users; $ad = $c.activeDirectory
    $dsid = $script:S.DomainSid
    $admins = @(@($c.authorizedAdministrators) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
    $users = @(@($c.authorizedUsers) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
    $me = $script:S.CurrentUser
    $svcAccounts = Get-SServiceAccountNames
    $haveLists = ($admins.Count -gt 0 -or $users.Count -gt 0)
    $auth = @($admins + $users + $me | Sort-Object -Unique)
    $protectedRids = '-(500|501|502|503)$'   # Administrator, Guest, krbtgt, DefaultAccount

    $all = @(Get-ADUser -Filter * -Properties Enabled, PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, TrustedForDelegation, TrustedToAuthForDelegation, CannotChangePassword, SIDHistory, AdminCount, ServicePrincipalName, Description, LastLogonDate, MemberOf)

    # ---- Report --------------------------------------------------------------------------------------
    $rows = foreach ($x in $all) {
        [pscustomobject]@{
            User = $x.SamAccountName; Enabled = $x.Enabled; Authorized = ($auth -contains $x.SamAccountName); NeverExpires = $x.PasswordNeverExpires; PasswordNotRequired = $x.PasswordNotRequired
            NoPreAuth = $x.DoesNotRequirePreAuth; ReversibleEncryption = $x.AllowReversiblePasswordEncryption; Unconstrained = $x.TrustedForDelegation; AdminCount = $x.AdminCount
            SIDHistory = (@($x.SIDHistory) -join ';'); SPNs = (@($x.ServicePrincipalName) -join ';'); LastLogon = $x.LastLogonDate; Description = $x.Description
            Groups = (@($x.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ')
        }
    }
    Export-SReport 'ad-users' $rows 'Check SIDHistory, SPNs on user accounts (Kerberoasting), AdminCount=1 on non-admins, and Descriptions.'

    # ---- Unauthorized users -------------------------------------------------------------------------
    if ($haveLists) {
        foreach ($x in @($all | Where-Object { $_.SID.Value -notmatch $protectedRids -and $auth -notcontains $_.SamAccountName -and $_.SamAccountName -notlike '*$' -and $_.SamAccountName -notlike 'HealthMailbox*' })) {
            $n = $x.SamAccountName
            if ($svcAccounts.Contains($n)) { Write-SLog "AD user '$n' is not in the README lists but a service/task/app pool runs as it. NOT removed." RISK; continue }
            if (@($x.ServicePrincipalName).Count) { Write-SLog "AD user '$n' is not in the README lists and has SPNs (may be a service account). Review it; not changed automatically." RISK; continue }
            $dn = $x.DistinguishedName
            switch ($u.domainUnauthorizedUserAction) {
                'Remove' {
                    if (Confirm-SAction "Remove unauthorized AD user '$n'?") { Invoke-SChange "Removed unauthorized AD user '$n'" { Set-ADObject -Identity $dn -ProtectedFromAccidentalDeletion $false; Remove-ADUser -Identity $dn -Confirm:$false } }
                }
                'Disable' { if ($x.Enabled) { Invoke-SChange "Disabled unauthorized AD user '$n'" { Disable-ADAccount -Identity $dn } } }
                default { Write-SLog "Unauthorized AD user: '$n'." REPORT }
            }
        }
        $existing = @($all | ForEach-Object { $_.SamAccountName })
        foreach ($n in @($auth | Where-Object { $existing -notcontains $_ })) {
            if ($u.createMissingUsers) {
                $pw = Get-SPassword
                if ($pw -or $script:S.DryRun) { $nn = $n; Invoke-SChange "Created missing AD user '$nn'" { New-ADUser -Name $nn -SamAccountName $nn -AccountPassword $pw -Enabled $true } }
            }
            else { Write-SLog "Authorized user '$n' does not exist in AD. Create it in dsa.msc if the README requires it." REPORT }
        }
    }
    else { Write-SLog 'No authorized users/admins listed: AD user removal and admin-group cleanup skipped. Account flags are still fixed.' WARN }

    # ---- Privileged groups ---------------------------------------------------------------------------
    if ($haveLists -and [bool]$ad.cleanPrivilegedGroups) {
        $adminDns = @{}
        foreach ($n in $admins) { $o = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue; if ($o) { $adminDns[$o.DistinguishedName] = $true } }
        $meObj = Get-ADUser -Filter "SamAccountName -eq '$me'" -ErrorAction SilentlyContinue; if ($meObj) { $adminDns[$meObj.DistinguishedName] = $true }
        $builtinAdmin = (Get-ADUser -Identity "$dsid-500").DistinguishedName
        $daDn = (Get-ADGroup -Identity "$dsid-512").DistinguishedName
        $eaDn = $null; try { $eaDn = (Get-ADGroup -Identity "$((Get-ADDomain (Get-ADForest).RootDomain).DomainSID.Value)-519" -ErrorAction Stop).DistinguishedName } catch { }

        $groups = @(
            @{ Id = "$dsid-512"; Admin = $true }, @{ Id = 'S-1-5-32-544'; Admin = $true }, @{ Id = "$dsid-518"; Admin = $true }, @{ Id = "$dsid-520"; Admin = $true },
            @{ Id = 'S-1-5-32-548'; Admin = $false }, @{ Id = 'S-1-5-32-549'; Admin = $false }, @{ Id = 'S-1-5-32-550'; Admin = $false }, @{ Id = 'S-1-5-32-551'; Admin = $false },
            @{ Id = "$dsid-526"; Admin = $false }, @{ Id = 'DnsAdmins'; Admin = $false }
        )
        if ($eaDn) { $groups += @{ Id = $eaDn; Admin = $true } }
        foreach ($g in $groups) {
            $grp = $null; try { $grp = Get-ADGroup -Identity $g.Id -ErrorAction Stop } catch { continue }
            $cfgMembers = @(Get-SProp $c.groups $grp.Name @())
            foreach ($mdn in @(Get-SAdGroupMemberDns $grp)) {
                if ($mdn -eq $builtinAdmin -or $adminDns.ContainsKey($mdn)) { continue }
                if ($grp.SID.Value -eq 'S-1-5-32-544' -and ($mdn -eq $daDn -or $mdn -eq $eaDn)) { continue }   # default nesting
                $obj = Get-ADObject -Identity $mdn -Properties sAMAccountName -ErrorAction SilentlyContinue
                $mname = if ($obj.sAMAccountName) { $obj.sAMAccountName } else { ($mdn -split ',')[0] -replace '^CN=' }
                if ($cfgMembers -contains $mname) { continue }
                if ($u.unauthorizedAdminAction -ne 'Demote') { Write-SLog "'$mname' is in privileged group '$($grp.Name)' but not authorized." REPORT; continue }
                $gdn = $grp.DistinguishedName; $m2 = $mdn
                Invoke-SChange "Removed '$mname' ($($obj.ObjectClass)) from privileged AD group '$($grp.Name)'" { Set-ADGroup -Identity $gdn -Remove @{ member = $m2 } }
            }
        }
        if ($u.addMissingAdministrators) {
            $daMembers = @(Get-SAdGroupMemberDns $daDn)
            foreach ($n in $admins) {
                $o = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue
                if ($o -and $daMembers -notcontains $o.DistinguishedName) { $odn = $o.DistinguishedName; Invoke-SChange "Added authorized administrator '$n' to Domain Admins" { Add-ADGroupMember -Identity $daDn -Members $odn } }
            }
        }
        # Authorized users and admins must be enabled-able; standard users in Remote Desktop/Management groups are reported.
        foreach ($gid in @('S-1-5-32-555', 'S-1-5-32-580')) {
            $grp = Get-ADGroup -Identity $gid -ErrorAction SilentlyContinue
            if ($grp) { foreach ($mdn in @(Get-SAdGroupMemberDns $grp)) { Write-SLog "AD group '$($grp.Name)' contains $(($mdn -split ',')[0] -replace '^CN=')." REPORT } }
        }
    }

    # ---- Dangerous account flags ------------------------------------------------------------------
    if ([bool]$ad.fixDangerousAccountFlags) {
        foreach ($x in $all) {
            if ($x.SID.Value -match '-502$') { continue }  # krbtgt
            $dn = $x.DistinguishedName; $n = $x.SamAccountName
            if ($x.PasswordNeverExpires) { Invoke-SChange "AD user '$n': cleared 'Password never expires'" { Set-ADUser -Identity $dn -PasswordNeverExpires $false } }
            if ($x.AllowReversiblePasswordEncryption) { Invoke-SChange "AD user '$n': cleared 'Store password using reversible encryption'" { Set-ADUser -Identity $dn -AllowReversiblePasswordEncryption $false } }
            if ($x.DoesNotRequirePreAuth) { Invoke-SChange "AD user '$n': cleared 'Do not require Kerberos preauthentication' (AS-REP roasting)" { Set-ADAccountControl -Identity $dn -DoesNotRequirePreAuth $false } }
            if ($x.PasswordNotRequired) { Invoke-SChange "AD user '$n': cleared 'Password not required'" { Set-ADUser -Identity $dn -PasswordNotRequired $false } }
            if ($x.TrustedForDelegation) { Invoke-SChange "AD user '$n': removed unconstrained Kerberos delegation" { Set-ADAccountControl -Identity $dn -TrustedForDelegation $false } }
            if ($x.CannotChangePassword -and $auth -contains $n) { Invoke-SChange "AD user '$n': allowed the user to change their password" { Set-ADUser -Identity $dn -CannotChangePassword $false } }
            if (@($x.SIDHistory).Count) { Write-SLog "AD user '$n' has SIDHistory ($(@($x.SIDHistory) -join ', ')). Possible privilege backdoor; clear it if not expected." REPORT }
        }
    }

    # ---- Passwords for authorized users ----------------------------------------------------------
    if ($u.setPasswords -and $haveLists) {
        $pw = Get-SPassword
        if ($pw) {
            foreach ($n in @($admins + $users | Sort-Object -Unique)) {
                if ($n -eq $me) { continue }
                $o = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue
                if ($o) { $odn = $o.DistinguishedName; Invoke-SChange "Set a new password for AD user '$n'" { Set-ADAccountPassword -Identity $odn -Reset -NewPassword $pw } }
            }
        }
    }
    foreach ($n in $auth) {
        $o = $all | Where-Object { $_.SamAccountName -eq $n } | Select-Object -First 1
        if ($o -and -not $o.Enabled) { Write-SLog "Authorized AD user '$n' is disabled. Enable it if the README expects it to work." REPORT }
    }

    # ---- Built-in accounts ----------------------------------------------------------------------
    $guest = Get-ADUser -Identity "$dsid-501" -Properties Enabled
    if ($u.disableGuest -and $guest.Enabled) { Invoke-SChange 'Disabled the domain Guest account' { Disable-ADAccount -Identity "$dsid-501" } }
    $adm = Get-ADUser -Identity "$dsid-500" -Properties Enabled
    if ($adm.Enabled -and [bool]$u.disableBuiltinAdministratorOnDC) {
        if ($adm.SID.Value -eq $script:S.CurrentSid) { Write-SLog 'You are logged in as the built-in domain Administrator; not disabled.' WARN }
        elseif ($admins -contains $adm.SamAccountName) { Write-SLog 'Built-in Administrator is an authorized admin in the README; not disabled.' INFO }
        else { Invoke-SChange 'Disabled the built-in domain Administrator account' { Disable-ADAccount -Identity "$dsid-500" } }
    }

    # ---- README groups ----------------------------------------------------------------------------
    foreach ($gp in @($c.groups.PSObject.Properties | Where-Object { $_.Name -notlike '_*' })) {
        $gn = $gp.Name; $want = @(@($gp.Value) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
        $grp = Get-ADGroup -Filter "Name -eq '$gn'" -ErrorAction SilentlyContinue
        if (-not $grp) { Invoke-SChange "Created AD group '$gn' (Global, Security) in the Users container" { New-ADGroup -Name $gn -GroupScope Global -GroupCategory Security }; $grp = Get-ADGroup -Filter "Name -eq '$gn'" -ErrorAction SilentlyContinue }
        if (-not $grp) { continue }
        $cur = @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName })
        foreach ($n in @($want | Where-Object { $cur -notcontains $_ })) { $nn = $n; $gdn = $grp.DistinguishedName; Invoke-SChange "Added '$nn' to AD group '$gn'" { Add-ADGroupMember -Identity $gdn -Members $nn } }
        foreach ($n in @($cur | Where-Object { $want -notcontains $_ })) {
            if ($u.removeExtraGroupMembers) { $nn = $n; $gdn = $grp.DistinguishedName; Invoke-SChange "Removed '$nn' from AD group '$gn'" { Remove-ADGroupMember -Identity $gdn -Members $nn -Confirm:$false } }
            else { Write-SLog "AD group '$gn' contains '$n', who is not listed for it." REPORT }
        }
    }
}

# =====================================================================================================
#  ACTIVE DIRECTORY HARDENING (domain controllers)
# =====================================================================================================
function Invoke-SAdAclCheck {
    # Finds non-default principals that can DCSync (replicate password hashes) or fully control the
    # domain root / AdminSDHolder. A leftover ACE like this is a classic backdoor after a migration.
    if (-not (Test-Path 'AD:\')) { Write-SLog 'AD: drive not available; ACL check skipped.' WARN; return }
    $dsid = $script:S.DomainSid
    $rootSid = $dsid; try { $rootSid = (Get-ADDomain (Get-ADForest).RootDomain).DomainSID.Value } catch { }
    $okSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', "$dsid-512", "$dsid-516", "$dsid-521", "$rootSid-519", "$rootSid-498", 'S-1-3-0', 'S-1-5-10')
    $repl = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set' }
    $rows = @()
    $dn = $script:S.Domain.DistinguishedName
    foreach ($target in @(@($dn, 'domain root'), @("CN=AdminSDHolder,CN=System,$dn", 'AdminSDHolder'))) {
        $tdn = $target[0]; $label = $target[1]
        $acl = $null; try { $acl = Get-Acl -Path "AD:\$tdn" -ErrorAction Stop } catch { Write-SLog "Could not read ACL of $label : $($_.Exception.Message)" WARN; continue }
        $remove = @()
        foreach ($ace in @($acl.Access)) {
            if ($ace.AccessControlType -ne 'Allow' -or $ace.IsInherited) { continue }
            $sid = $null; try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($ace.IdentityReference)" }
            if ($okSids -contains $sid) { continue }
            $rights = [string]$ace.ActiveDirectoryRights
            $what = $null
            if ($rights -match 'GenericAll|WriteDacl|WriteOwner') { $what = $rights }
            elseif ($rights -match 'ExtendedRight' -and $label -eq 'domain root') {
                $og = $ace.ObjectType.ToString()
                if ($repl.ContainsKey($og)) { $what = "$($repl[$og]) (DCSync)" } elseif ($ace.ObjectType -eq [guid]::Empty) { $what = 'All extended rights (includes DCSync)' }
            }
            if (-not $what) { continue }
            $rows += [pscustomobject]@{ Object = $label; Identity = "$($ace.IdentityReference)"; Sid = $sid; Right = $what }
            if ($what -match 'DCSync|GenericAll|WriteDacl|WriteOwner' -and $label -eq 'domain root' -and $what -notmatch 'Filtered Set') { $remove += , @($ace, $what) }
            elseif ($label -eq 'AdminSDHolder') { $remove += , @($ace, $what) }
        }
        foreach ($r in $remove) {
            $ace = $r[0]; $what = $r[1]
            Write-SLog "$label grants '$($ace.IdentityReference)' $what. This lets that account take over the domain." RISK
            if (Confirm-SAction "Remove '$($ace.IdentityReference)' $what from $label?") {
                $a = $ace; $tp = "AD:\$tdn"
                Invoke-SChange "Removed '$($ace.IdentityReference)' $what from $label" { $cur = Get-Acl -Path $tp; [void]$cur.RemoveAccessRuleSpecific($a); Set-Acl -Path $tp -AclObject $cur }
            }
        }
    }
    Export-SReport 'ad-dangerous-acls' $rows 'Non-default accounts with DCSync or full control on the domain root/AdminSDHolder (backdoors).'
}

function Invoke-SADHardening {
    if (-not $script:S.IsDC) { Write-SLog 'Not a domain controller. Skipped.' INFO; return }
    if (-not $script:S.Domain) { Write-SLog 'ActiveDirectory module unavailable.' ERROR; return }
    $ad = $script:S.Config.activeDirectory
    $dom = $script:S.Domain

    # ---- Pre-Windows 2000 Compatible Access ------------------------------------------------------
    if ([bool]$ad.fixPreWindows2000Group) {
        $g = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member
        foreach ($m in @($g.member)) {
            if ($m -match '^CN=(S-1-1-0|S-1-5-7),') {
                $who = if ($Matches[1] -eq 'S-1-1-0') { 'Everyone' } else { 'ANONYMOUS LOGON' }
                $mm = $m; Invoke-SChange "Removed $who from 'Pre-Windows 2000 Compatible Access' (allowed anonymous reads of AD)" { Set-ADGroup -Identity 'S-1-5-32-554' -Remove @{ member = $mm } }
            }
        }
    }

    # ---- Anonymous LDAP (dsHeuristics) ----------------------------------------------------------
    $cfgNC = (Get-ADRootDSE).configurationNamingContext
    $dsDn = "CN=Directory Service,CN=Windows NT,CN=Services,$cfgNC"
    $ds = Get-ADObject -Identity $dsDn -Properties dsHeuristics -ErrorAction SilentlyContinue
    if ($ds -and $ds.dsHeuristics) {
        $h = [string]$ds.dsHeuristics
        if ($h.Length -ge 7 -and $h[6] -eq '2') {
            if ([bool]$ad.disableAnonymousLdap) {
                $newH = $h.Substring(0, 6) + '0' + $h.Substring(7)
                Invoke-SChange "dsHeuristics '$h' -> '$newH' (disables anonymous LDAP operations)" { Set-ADObject -Identity $dsDn -Replace @{ dsHeuristics = $newH } }
            }
            else { Write-SLog "dsHeuristics '$h' allows anonymous LDAP operations." REPORT }
        }
    }

    # ---- MachineAccountQuota ----------------------------------------------------------------------
    $maq = (Get-ADObject -Identity $dom.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
    if ([bool]$ad.machineAccountQuotaZero -and $maq -ne 0) {
        Invoke-SChange "ms-DS-MachineAccountQuota $maq -> 0 (normal users can no longer join computers to the domain)" { Set-ADDomain -Identity $dom.DistinguishedName -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } }
    }

    # ---- OUs protected from accidental deletion --------------------------------------------------
    if ([bool]$ad.protectOUsFromDeletion) {
        foreach ($ou in @(Get-ADOrganizationalUnit -Filter * -Properties ProtectedFromAccidentalDeletion | Where-Object { -not $_.ProtectedFromAccidentalDeletion })) {
            $oudn = $ou.DistinguishedName; Invoke-SChange "Protected OU '$($ou.Name)' from accidental deletion" { Set-ADOrganizationalUnit -Identity $oudn -ProtectedFromAccidentalDeletion $true }
        }
    }

    # ---- DSRM administrator logon behaviour (backdoor if 1 or 2) --------------------------------
    $dsrm = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name DsrmAdminLogonBehavior -ErrorAction SilentlyContinue).DsrmAdminLogonBehavior
    if ($null -ne $dsrm -and $dsrm -ne 0) { Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'DsrmAdminLogonBehavior' DWord 0 'DSRM administrator can only log on in Directory Services Restore Mode (was a backdoor setting)' }

    # ---- Fine-grained password policies ----------------------------------------------------------
    $minLen = [int](Get-SOpt 'accountPolicy' 'MinimumPasswordLength' 14)
    $rows = foreach ($p in @(Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue)) {
        $weak = ($p.MinPasswordLength -lt $minLen -or -not $p.ComplexityEnabled -or $p.ReversibleEncryptionEnabled -or $p.MaxPasswordAge -eq [TimeSpan]::Zero -or $p.LockoutThreshold -eq 0)
        [pscustomobject]@{ Name = $p.Name; Precedence = $p.Precedence; AppliesTo = (@($p.AppliesTo) -join '; '); MinLength = $p.MinPasswordLength; Complexity = $p.ComplexityEnabled; Reversible = $p.ReversibleEncryptionEnabled; MaxAge = $p.MaxPasswordAge; Lockout = $p.LockoutThreshold; Weak = $weak }
    }
    Export-SReport 'ad-fine-grained-password-policies' $rows 'A weak PSO overrides the domain password policy for its users. Fix or delete weak ones in ADAC (dsac.exe) > System > Password Settings Container.'

    # ---- Group Policy Preferences passwords (cpassword) in SYSVOL ---------------------------------
    $sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    if ($sysvol -and (Test-Path $sysvol)) {
        $hits = @(Get-ChildItem -LiteralPath $sysvol -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Printers.xml', 'Drives.xml' -File -ErrorAction SilentlyContinue |
            Select-String -Pattern 'cpassword="[^"]+' -ErrorAction SilentlyContinue | Select-Object Path, LineNumber)
        Export-SReport 'sysvol-gpp-passwords' $hits 'These files store a decryptable password. Delete the preference item in gpmc.msc (or the XML file) and change that password.'
        $scripts = @(Get-ChildItem -LiteralPath $sysvol -Recurse -File -Include '*.bat', '*.cmd', '*.ps1', '*.vbs', '*.js', '*.exe' -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime)
        Export-SReport 'sysvol-scripts' $scripts 'Logon/startup scripts and programs in SYSVOL/NETLOGON. Look for malicious ones.'
    }

    # ---- DCSync rights and full-control ACEs on the domain root / AdminSDHolder ----------------------
    Invoke-SAdAclCheck

    # ---- Misc reports ------------------------------------------------------------------------------
    $krb = Get-ADUser -Identity "$($script:S.DomainSid)-502" -Properties PasswordLastSet
    Write-SLog "krbtgt password last set: $($krb.PasswordLastSet). (Not changed automatically.)" INFO
    $deleg = @(Get-ADComputer -Filter { TrustedForDelegation -eq $true } -Properties TrustedForDelegation, PrimaryGroupID | Where-Object { $_.PrimaryGroupID -ne 516 } | Select-Object Name, DistinguishedName)
    Export-SReport 'ad-computers-unconstrained-delegation' $deleg 'Non-DC computers with unconstrained delegation. Remove it in the computer''s Delegation tab unless required.'
    $acRows = @(Get-ADUser -Filter { AdminCount -eq 1 } -Properties AdminCount, MemberOf | Select-Object SamAccountName, @{n = 'MemberOf'; e = { ($_.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join '; ' } })
    Export-SReport 'ad-admincount-users' $acRows 'Users that are (or were) in protected admin groups. Any that should not be admins deserve a look.'
    $trusts = @(Get-ADTrust -Filter * -ErrorAction SilentlyContinue | Select-Object Name, Direction, TrustType, SIDFilteringQuarantined)
    Export-SReport 'ad-trusts' $trusts 'Unexpected trusts are a backdoor.'

    if ([bool]$ad.enableRecycleBin) {
        $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"
        if (-not $rb.EnabledScopes) { Invoke-SChange 'Enabled the AD Recycle Bin (irreversible)' { Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false } }
    }
}

# =====================================================================================================
#  REGISTRY SECURITY OPTIONS
#  Each entry: path, name, type, value, description. Filters:
#    Skip  = skip when any of these tags is critical      Only = apply only when one of these tags is critical
#    Role  = 'DC' (domain controllers only), 'MS' (not on DCs), 'Domain' (domain-joined incl. DC)
#    Opt   = 'section.option' that must be true
# =====================================================================================================
function New-SRegEntry {
    param([string]$P, [string]$N, [string]$T, $V, [string]$D, [string[]]$Skip = @(), [string[]]$Only = @(), [string]$Role = '', [string]$Opt = '')
    [pscustomobject]@{ Path = $P; Name = $N; Type = $T; Value = $V; Desc = $D; Skip = $Skip; Only = $Only; Role = $Role; Opt = $Opt }
}

function Get-SRegistryEntries {
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $wks = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $ts = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $rdpTcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $def = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $e = @()

    # ---- UAC --------------------------------------------------------------------------------------
    $e += New-SRegEntry $sys 'EnableLUA' DWord 1 'UAC: run all administrators in Admin Approval Mode'
    $e += New-SRegEntry $sys 'ConsentPromptBehaviorAdmin' DWord 2 'UAC: prompt administrators for consent on the secure desktop'
    $e += New-SRegEntry $sys 'ConsentPromptBehaviorUser' DWord 0 'UAC: automatically deny elevation requests for standard users'
    $e += New-SRegEntry $sys 'PromptOnSecureDesktop' DWord 1 'UAC: switch to the secure desktop when prompting'
    $e += New-SRegEntry $sys 'FilterAdministratorToken' DWord 1 'UAC: Admin Approval Mode for the built-in Administrator'
    $e += New-SRegEntry $sys 'EnableInstallerDetection' DWord 1 'UAC: detect application installations'
    $e += New-SRegEntry $sys 'EnableSecureUIAPaths' DWord 1 'UAC: only elevate UIAccess apps in secure locations'
    $e += New-SRegEntry $sys 'EnableVirtualization' DWord 1 'UAC: virtualize file and registry write failures'
    $e += New-SRegEntry $sys 'LocalAccountTokenFilterPolicy' DWord 0 'UAC remote restrictions for local accounts on network logons' -Role 'MS'

    # ---- Interactive logon / shutdown ----------------------------------------------------------------
    $e += New-SRegEntry $sys 'DontDisplayLastUserName' DWord 1 'Interactive logon: do not display last signed-in user'
    $e += New-SRegEntry $sys 'DisableCAD' DWord 0 'Interactive logon: require CTRL+ALT+DEL'
    $e += New-SRegEntry $sys 'InactivityTimeoutSecs' DWord 900 'Interactive logon: machine inactivity limit 900 s'
    $e += New-SRegEntry $sys 'ShutdownWithoutLogon' DWord 0 'Shutdown: do not allow shutdown without logon'
    $e += New-SRegEntry $sys 'LegalNoticeCaption' String 'Authorized use only' 'Interactive logon: message title'
    $e += New-SRegEntry $sys 'LegalNoticeText' String 'This system is for authorized users only. Activity may be monitored and reported.' 'Interactive logon: message text'
    $e += New-SRegEntry $wl 'CachedLogonsCount' String '4' 'Interactive logon: cache at most 4 previous logons' -Role 'MS'
    $e += New-SRegEntry $wl 'PasswordExpiryWarning' DWord 14 'Interactive logon: warn 14 days before password expires'
    $e += New-SRegEntry $wl 'ScRemoveOption' String '1' 'Interactive logon: smart card removal locks the workstation'
    $e += New-SRegEntry $wl 'AllocateDASD' String '0' 'Devices: only Administrators may format and eject removable media'
    $e += New-SRegEntry $wl 'AutoAdminLogon' String '0' 'Disable automatic logon'
    $e += New-SRegEntry $wl 'DefaultPassword' Delete $null 'Remove plain-text automatic logon password'
    $e += New-SRegEntry $wl 'Shell' String 'explorer.exe' 'Winlogon Shell is explorer.exe (backdoor check)'
    $e += New-SRegEntry $wl 'Userinit' String "$env:SystemRoot\system32\userinit.exe," 'Winlogon Userinit is the default (backdoor check)'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' DWord 1 'Shutdown: clear virtual memory pagefile'

    # ---- LSA / authentication ------------------------------------------------------------------------
    $e += New-SRegEntry $lsa 'NoLMHash' DWord 1 'Network security: do not store LAN Manager hash'
    $e += New-SRegEntry $lsa 'LmCompatibilityLevel' DWord 5 'Network security: send NTLMv2 only, refuse LM and NTLM'
    $e += New-SRegEntry $lsa 'RestrictAnonymous' DWord 1 'Network access: no anonymous enumeration of SAM accounts and shares'
    $e += New-SRegEntry $lsa 'RestrictAnonymousSAM' DWord 1 'Network access: no anonymous enumeration of SAM accounts'
    $e += New-SRegEntry $lsa 'EveryoneIncludesAnonymous' DWord 0 'Network access: Everyone permissions do not apply to anonymous users'
    $e += New-SRegEntry $lsa 'DisableDomainCreds' DWord 1 'Network access: do not store passwords/credentials for network authentication'
    $e += New-SRegEntry $lsa 'LimitBlankPasswordUse' DWord 1 'Accounts: limit local use of blank passwords to console logon only'
    $e += New-SRegEntry $lsa 'CrashOnAuditFail' DWord 0 'Audit: do not shut down if unable to log security audits'
    $e += New-SRegEntry $lsa 'ForceGuest' DWord 0 'Network access: sharing and security model = Classic'
    $e += New-SRegEntry $lsa 'UseMachineId' DWord 1 'Network security: Local System uses computer identity for NTLM'
    $e += New-SRegEntry $lsa 'RunAsPPL' DWord 1 'Run LSASS as a protected process (reboot)'
    $e += New-SRegEntry $lsa 'RestrictRemoteSAM' String 'O:BAG:BAD:(A;;RC;;;BA)' 'Network access: restrict remote SAM calls to Administrators' -Role 'MS'
    $e += New-SRegEntry $lsa 'SubmitControl' DWord 0 'Domain controller: server operators cannot schedule tasks' -Role 'DC'
    $e += New-SRegEntry "$lsa\MSV1_0" 'NTLMMinClientSec' DWord 537395200 'Network security: NTLM SSP clients require NTLMv2 + 128-bit'
    $e += New-SRegEntry "$lsa\MSV1_0" 'NTLMMinServerSec' DWord 537395200 'Network security: NTLM SSP servers require NTLMv2 + 128-bit'
    $e += New-SRegEntry "$lsa\MSV1_0" 'allownullsessionfallback' DWord 0 'Network security: no LocalSystem NULL session fallback'
    $e += New-SRegEntry "$lsa\pku2u" 'AllowOnlineID' DWord 0 'Network security: no PKU2U online identities'
    $e += New-SRegEntry "$sys\Kerberos\Parameters" 'SupportedEncryptionTypes' DWord 2147483640 'Network security: Kerberos encryption types AES128/AES256/future only'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' DWord 0 'Do not keep WDigest plain-text credentials in memory'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe' 'AuditLevel' DWord 8 'Audit LSASS access (credential theft detection)'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' DWord 1 'Remote host allows delegation of non-exportable credentials'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowDefaultCredentials' Delete $null 'Remove policy that delegates saved credentials to any server'

    # ---- Netlogon secure channel, LDAP ---------------------------------------------------------------
    $e += New-SRegEntry $nl 'RequireSignOrSeal' DWord 1 'Domain member: digitally encrypt or sign secure channel data (always)'
    $e += New-SRegEntry $nl 'SealSecureChannel' DWord 1 'Domain member: digitally encrypt secure channel data (when possible)'
    $e += New-SRegEntry $nl 'SignSecureChannel' DWord 1 'Domain member: digitally sign secure channel data (when possible)'
    $e += New-SRegEntry $nl 'RequireStrongKey' DWord 1 'Domain member: require strong session key'
    $e += New-SRegEntry $nl 'DisablePasswordChange' DWord 0 'Domain member: machine account password changes allowed'
    $e += New-SRegEntry $nl 'MaximumPasswordAge' DWord 30 'Domain member: maximum machine account password age 30 days'
    $e += New-SRegEntry $nl 'RefusePasswordChange' DWord 0 'Domain controller: do not refuse machine account password changes' -Role 'DC'
    $e += New-SRegEntry $nl 'FullSecureChannelProtection' DWord 1 'Domain controller: enforce secure RPC for Netlogon (ZeroLogon)' -Role 'DC'
    $e += New-SRegEntry $nl 'vulnerablechannelallowlist' Delete $null 'Domain controller: remove ZeroLogon vulnerable-channel allow list' -Role 'DC'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' DWord 1 'Network security: LDAP client signing = negotiate signing'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' DWord 2 'Domain controller: LDAP server signing = require signing' -Role 'DC' -Opt 'activeDirectory.ldapServerSigning'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' DWord 2 'Domain controller: LDAP channel binding = always' -Role 'DC' -Opt 'activeDirectory.ldapChannelBinding'
    $hp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
    $e += New-SRegEntry $hp '\\*\NETLOGON' String 'RequireMutualAuthentication=1, RequireIntegrity=1' 'Hardened UNC path for NETLOGON' -Role 'Domain'
    $e += New-SRegEntry $hp '\\*\SYSVOL' String 'RequireMutualAuthentication=1, RequireIntegrity=1' 'Hardened UNC path for SYSVOL' -Role 'Domain'

    # ---- SMB ---------------------------------------------------------------------------------------------
    $e += New-SRegEntry $srv 'RequireSecuritySignature' DWord 1 'Microsoft network server: digitally sign communications (always)'
    $e += New-SRegEntry $srv 'EnableSecuritySignature' DWord 1 'Microsoft network server: digitally sign communications (if client agrees)'
    $e += New-SRegEntry $srv 'RestrictNullSessAccess' DWord 1 'Network access: restrict anonymous access to named pipes and shares'
    $e += New-SRegEntry $srv 'NullSessionShares' MultiString @() 'Network access: no shares accessible anonymously'
    $e += New-SRegEntry $srv 'NullSessionPipes' MultiString @() 'Network access: no named pipes accessible anonymously' -Role 'MS'
    $e += New-SRegEntry $srv 'NullSessionPipes' MultiString @('LSARPC', 'NETLOGON', 'SAMR') 'Network access: named pipes accessible anonymously (DC default set only)' -Role 'DC'
    $e += New-SRegEntry $srv 'EnableForcedLogOff' DWord 1 'Microsoft network server: disconnect clients when logon hours expire'
    $e += New-SRegEntry $srv 'AutoDisconnect' DWord 15 'Microsoft network server: idle session timeout 15 min'
    $e += New-SRegEntry $srv 'SMB1' DWord 0 'Disable SMBv1 on the server'
    $e += New-SRegEntry $srv 'SmbServerNameHardeningLevel' DWord 1 'Microsoft network server: SPN target name validation = accept if provided' -Role 'MS'
    $e += New-SRegEntry $wks 'RequireSecuritySignature' DWord 1 'Microsoft network client: digitally sign communications (always)'
    $e += New-SRegEntry $wks 'EnableSecuritySignature' DWord 1 'Microsoft network client: digitally sign communications (if server agrees)'
    $e += New-SRegEntry $wks 'EnablePlainTextPassword' DWord 0 'Microsoft network client: never send unencrypted passwords'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' DWord 0 'Do not allow insecure guest logons to SMB servers'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg\AllowedExactPaths' 'Machine' MultiString @('System\CurrentControlSet\Control\ProductOptions', 'System\CurrentControlSet\Control\Server Applications', 'Software\Microsoft\Windows NT\CurrentVersion') 'Network access: remotely accessible registry paths (CIS default list)'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg\AllowedPaths' 'Machine' MultiString @('System\CurrentControlSet\Control\Print\Printers', 'System\CurrentControlSet\Services\Eventlog', 'Software\Microsoft\OLAP Server', 'Software\Microsoft\Windows NT\CurrentVersion\Print', 'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'System\CurrentControlSet\Control\ContentIndex', 'System\CurrentControlSet\Control\Terminal Server', 'System\CurrentControlSet\Control\Terminal Server\UserConfig', 'System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration', 'Software\Microsoft\Windows NT\CurrentVersion\Perflib', 'System\CurrentControlSet\Services\SysmonLog') 'Network access: remotely accessible registry paths and subpaths (CIS default list)'

    # ---- Remote Desktop / Remote Assistance ---------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' DWord 1 'Remote Desktop: deny connections (RDP not critical)' -Skip @('RDP')
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' DWord 0 'Remote Desktop: allow connections (RDP is critical)' -Only @('RDP')
    $e += New-SRegEntry $ts 'fDenyTSConnections' Delete $null 'Remove policy that overrides the Remote Desktop on/off setting'
    $e += New-SRegEntry $rdpTcp 'UserAuthentication' DWord 1 'Remote Desktop: require Network Level Authentication' -Only @('RDP')
    $e += New-SRegEntry $rdpTcp 'SecurityLayer' DWord 2 'Remote Desktop: require TLS security layer' -Only @('RDP')
    $e += New-SRegEntry $rdpTcp 'MinEncryptionLevel' DWord 3 'Remote Desktop: high encryption' -Only @('RDP')
    $e += New-SRegEntry $ts 'UserAuthentication' DWord 1 'RDS policy: require NLA' -Only @('RDP')
    $e += New-SRegEntry $ts 'SecurityLayer' DWord 2 'RDS policy: require TLS' -Only @('RDP')
    $e += New-SRegEntry $ts 'MinEncryptionLevel' DWord 3 'RDS policy: high encryption level' -Only @('RDP')
    $e += New-SRegEntry $ts 'fPromptForPassword' DWord 1 'RDS policy: always prompt for password upon connection'
    $e += New-SRegEntry $ts 'fEncryptRPCTraffic' DWord 1 'RDS policy: require secure RPC communication'
    $e += New-SRegEntry $ts 'DisablePasswordSaving' DWord 1 'RDS policy: do not allow passwords to be saved'
    $e += New-SRegEntry $ts 'fDisableCdm' DWord 1 'RDS policy: do not allow drive redirection'
    $e += New-SRegEntry $ts 'DeleteTempDirsOnExit' DWord 1 'RDS policy: delete temp folders on exit'
    $e += New-SRegEntry $ts 'PerSessionTempDir' DWord 1 'RDS policy: per-session temp folders'
    $e += New-SRegEntry $ts 'fAllowUnsolicited' DWord 0 'Offer Remote Assistance: off'
    $e += New-SRegEntry $ts 'fAllowToGetHelp' DWord 0 'Solicited Remote Assistance: off'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' DWord 0 'Remote Assistance: off'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl' DWord 0 'Remote Assistance: no remote control'

    # ---- WinRM -----------------------------------------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic' DWord 0 'WinRM service: no Basic authentication'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic' DWord 0 'WinRM service: no unencrypted traffic'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'DisableRunAs' DWord 1 'WinRM service: do not store RunAs credentials'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowBasic' DWord 0 'WinRM client: no Basic authentication'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowUnencryptedTraffic' DWord 0 'WinRM client: no unencrypted traffic'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' DWord 0 'WinRM client: no Digest authentication'

    # ---- Network ---------------------------------------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' DWord 0 'Turn off multicast name resolution (LLMNR)'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' DWord 0 'Turn off mDNS'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' DWord 2 'IPv4 source routing: highest protection'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' DWord 2 'IPv6 source routing: highest protection'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' DWord 0 'ICMP redirects cannot override routes'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'PerformRouterDiscovery' DWord 0 'IRDP router discovery off'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'KeepAliveTime' DWord 300000 'TCP keep-alive 5 minutes'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' DWord 1 'Ignore NetBIOS name release requests except from WINS'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' DWord 2 'NetBIOS node type P-node (no broadcasts)' -Skip @('WINS')

    # ---- Windows Installer, AutoPlay, Explorer, SmartScreen ------------------------------------------
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' DWord 0 'Windows Installer: never install with elevated privileges (machine)'
    $e += New-SRegEntry 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' DWord 0 'Windows Installer: never install with elevated privileges (user)'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' DWord 0 'Windows Installer: no user control over installs'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' DWord 255 'Turn off AutoPlay on all drives'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' DWord 1 'Do not execute AutoRun commands'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' DWord 1 'Disallow AutoPlay for non-volume devices'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoDataExecutionPrevention' DWord 0 'Explorer: keep Data Execution Prevention on'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoHeapTerminationOnCorruption' DWord 0 'Explorer: heap termination on corruption on'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'PreXPSP2ShellProtocolBehavior' DWord 0 'Shell protocol protected mode on'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' DWord 1 'SmartScreen for Explorer on'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' String 'Block' 'SmartScreen: warn and prevent bypass'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\cdrom' 'AutoRun' DWord 0 'CD-ROM AutoRun off'

    # ---- Anti-tamper policies an attacker leaves behind (current user) ------------------------------
    $e += New-SRegEntry 'HKCU:\Software\Policies\Microsoft\Windows\System' 'DisableCMD' Delete $null 'Remove policy that blocks Command Prompt'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableTaskMgr' Delete $null 'Remove policy that blocks Task Manager'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableRegistryTools' Delete $null 'Remove policy that blocks regedit'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoControlPanel' Delete $null 'Remove policy that blocks Control Panel'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoFolderOptions' Delete $null 'Remove policy that hides Folder Options'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableTaskMgr' Delete $null 'Remove machine policy that blocks Task Manager'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'Hidden' DWord 1 'Show hidden files (helps you find planted files; not scored)'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt' DWord 0 'Show file extensions (helps spot evil.txt.exe; not scored)'

    # ---- Kernel / system objects --------------------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' DWord 1 'System objects: strengthen default permissions of internal objects'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'ObCaseInsensitive' DWord 1 'System objects: require case insensitivity for non-Windows subsystems'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' DWord 1 'Safe DLL search mode'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' DWord 0 'SEHOP on'

    # ---- Printing (PrintNightmare) ----------------------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' DWord 1 'Devices: prevent users from installing printer drivers'
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' DWord 1 'Print spooler: require RPC packet privacy'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators' DWord 1 'Point and Print: only admins install drivers'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall' DWord 0 'Point and Print: show warning + elevation on install'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings' DWord 0 'Point and Print: show warning + elevation on update'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' DWord 2 'Print spooler: do not accept remote client connections (printing not critical)' -Skip @('Printing')

    # ---- Logging --------------------------------------------------------------------------------------
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' DWord 1 'PowerShell script block logging'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' DWord 1 'PowerShell module logging'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' String '*' 'PowerShell module logging for all modules'
    foreach ($log in @(@('Application', 32768), @('Security', 196608), @('System', 32768), @('Setup', 32768))) {
        $e += New-SRegEntry "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$($log[0])" 'MaxSize' DWord $log[1] "Event log: $($log[0]) maximum size $($log[1]) KB"
        $e += New-SRegEntry "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$($log[0])" 'Retention' String '0' "Event log: $($log[0]) overwrite as needed"
    }
    $e += New-SRegEntry 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' DWord 90 'Warn when the Security log is 90% full'

    # ---- Defender policies that turn protection off ---------------------------------------------------
    foreach ($n in @('DisableAntiSpyware', 'DisableAntiVirus', 'DisableRoutinelyTakingAction', 'ServiceKeepAlive')) { $e += New-SRegEntry $def $n Delete $null "Remove Defender policy $n" }
    foreach ($n in @('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableIOAVProtection', 'DisableScanOnRealtimeEnable', 'DisableScriptScanning')) { $e += New-SRegEntry "$def\Real-Time Protection" $n Delete $null "Remove Defender policy $n" }
    $e += New-SRegEntry "$def\Spynet" 'SpynetReporting' Delete $null 'Remove policy that disables Defender cloud protection'
    $e += New-SRegEntry "$def\Spynet" 'SubmitSamplesConsent' Delete $null 'Remove policy that blocks sample submission'
    $e += New-SRegEntry $def 'PUAProtection' DWord 1 'Defender: block potentially unwanted applications'
    $e += New-SRegEntry "$def\Exclusions" 'Exclusions_Paths' Delete $null 'Remove policy-defined Defender path exclusions switch'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' 'DisableNotifications' Delete $null 'Remove policy that hides Defender notifications'

    # ---- Windows Update policies -----------------------------------------------------------------------
    $e += New-SRegEntry "$wu\AU" 'NoAutoUpdate' DWord 0 'Windows Update: automatic updates on'
    $e += New-SRegEntry "$wu\AU" 'AUOptions' DWord 4 'Windows Update: auto download and schedule install'
    $e += New-SRegEntry "$wu\AU" 'ScheduledInstallDay' DWord 0 'Windows Update: install every day'
    $e += New-SRegEntry "$wu\AU" 'ScheduledInstallTime' DWord 3 'Windows Update: install at 03:00'
    foreach ($n in @('DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations', 'SetDisableUXWUAccess', 'DeferQualityUpdates', 'DeferQualityUpdatesPeriodInDays', 'DeferFeatureUpdates', 'DeferFeatureUpdatesPeriodInDays', 'PauseQualityUpdatesStartTime', 'PauseFeatureUpdatesStartTime', 'DisableDualScan')) {
        $e += New-SRegEntry $wu $n Delete $null "Remove Windows Update blocking/deferral policy $n"
    }
    foreach ($n in @('WUServer', 'WUStatusServer')) { $e += New-SRegEntry $wu $n Delete $null "Remove WSUS redirect $n" -Opt 'misc.removeWsusRedirect' }
    $e += New-SRegEntry "$wu\AU" 'UseWUServer' Delete $null 'Remove WSUS redirect UseWUServer' -Opt 'misc.removeWsusRedirect'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoWindowsUpdate' Delete $null 'Remove policy that hides Windows Update'
    $e += New-SRegEntry 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoWindowsUpdate' Delete $null 'Remove user policy that hides Windows Update'
    $e += New-SRegEntry 'HKLM:\SYSTEM\Internet Communication Management\Internet Communication' 'DisableWindowsUpdateAccess' Delete $null 'Remove policy that blocks Windows Update'

    # ---- IE Enhanced Security Configuration (server only) -------------------------------------------
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled' DWord 1 'IE Enhanced Security Configuration ON for Administrators' -Opt 'misc.enableIEEnhancedSecurity'
    $e += New-SRegEntry 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled' DWord 1 'IE Enhanced Security Configuration ON for Users' -Opt 'misc.enableIEEnhancedSecurity'

    # ---- Screen saver (current user) -----------------------------------------------------------------
    $ss = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
    $e += New-SRegEntry $ss 'ScreenSaveActive' String '1' 'Screen saver on'
    $e += New-SRegEntry $ss 'ScreenSaverIsSecure' String '1' 'Screen saver password protected'
    $e += New-SRegEntry $ss 'ScreenSaveTimeOut' String '900' 'Screen saver timeout 900 s'

    # ---- Google Chrome (only when misc.chromePolicies is true) -------------------------------------
    $gc = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    $e += New-SRegEntry $gc 'SafeBrowsingProtectionLevel' DWord 1 'Chrome: Safe Browsing standard protection' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'DefaultPopupsSetting' DWord 2 'Chrome: block pop-ups' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'DownloadRestrictions' DWord 1 'Chrome: block dangerous downloads' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'PasswordManagerEnabled' DWord 0 'Chrome: do not save passwords' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'BlockThirdPartyCookies' DWord 1 'Chrome: block third-party cookies' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'SafeBrowsingForTrustedSourcesEnabled' Delete $null 'Chrome: remove policy that skips Safe Browsing for some sources' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gc 'DefaultBrowserSettingEnabled' DWord 1 'Chrome: allow Chrome to be the default browser' -Opt 'misc.chromePolicies'
    $gu = 'HKLM:\SOFTWARE\Policies\Google\Update'
    $e += New-SRegEntry $gu 'UpdateDefault' DWord 1 'Google Update: updates allowed (keeps Chrome current)' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gu 'Update{8A69D345-D564-463C-AFF1-A69D9E530F96}' DWord 1 'Google Update: Chrome updates allowed' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gu 'AutoUpdateCheckPeriodMinutes' Delete $null 'Google Update: remove policy that delays/disables update checks' -Opt 'misc.chromePolicies'
    $e += New-SRegEntry $gu 'DisableAutoUpdateChecksCheckboxValue' Delete $null 'Google Update: remove policy that disables update checks' -Opt 'misc.chromePolicies'

    # ---- .NET strong crypto (TLS 1.2 for .NET apps) -------------------------------------------------
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727')) {
        $e += New-SRegEntry $k 'SchUseStrongCrypto' DWord 1 '.NET: use strong cryptography' -Opt 'tls.hardenSchannel'
        $e += New-SRegEntry $k 'SystemDefaultTlsVersions' DWord 1 '.NET: use OS default TLS versions' -Opt 'tls.hardenSchannel'
    }
    return $e
}

function Test-SEntryApplies {
    param($Entry)
    foreach ($t in @($Entry.Skip)) { if ($t -and (Test-SCritical $t)) { return $false } }
    if (@($Entry.Only | Where-Object { $_ }).Count -gt 0 -and -not (Test-SAnyCritical @($Entry.Only))) { return $false }
    switch ($Entry.Role) {
        'DC' { if (-not $script:S.IsDC) { return $false } }
        'MS' { if ($script:S.IsDC) { return $false } }
        'Domain' { if (-not $script:S.DomainJoined) { return $false } }
    }
    if ($Entry.Opt) {
        $parts = $Entry.Opt -split '\.'
        if (-not [bool](Get-SOpt $parts[0] $parts[1] $false)) { return $false }
    }
    return $true
}

function Set-SSchannel {
    # Uses .NET because cipher key names contain "/" which the PowerShell registry provider treats as a separator.
    $base = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $todo = @()
    foreach ($p in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) { foreach ($side in @('Server', 'Client')) { $todo += , @("$base\Protocols\$p\$side", 'Enabled', 0); $todo += , @("$base\Protocols\$p\$side", 'DisabledByDefault', 1) } }
    foreach ($side in @('Server', 'Client')) { $todo += , @("$base\Protocols\TLS 1.2\$side", 'Enabled', 1); $todo += , @("$base\Protocols\TLS 1.2\$side", 'DisabledByDefault', 0) }
    foreach ($c in @('RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128', 'DES 56/56', 'Triple DES 168', 'NULL')) { $todo += , @("$base\Ciphers\$c", 'Enabled', 0) }
    foreach ($t in $todo) {
        $k = $t[0]; $n = $t[1]; $v = [int]$t[2]
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k)
        $cur = $null; if ($key) { $cur = $key.GetValue($n); $key.Close() }
        if ($null -ne $cur -and [int]$cur -eq $v) { continue }
        Invoke-SChange "SCHANNEL: $($k -replace '^.*SCHANNEL\\', '') $n = $v" {
            $w = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($k)
            $w.SetValue($n, $v, [Microsoft.Win32.RegistryValueKind]::DWord); $w.Close()
        }
    }
    $script:S.RebootNeeded = $true
}

function Invoke-SRegistry {
    foreach ($entry in Get-SRegistryEntries) {
        if (-not (Test-SEntryApplies $entry)) { continue }
        Set-SReg -Path $entry.Path -Name $entry.Name -Type $entry.Type -Value $entry.Value -Label $entry.Desc
    }
    # SMBv1 client driver: only disable it when the Workstation service does not depend on it,
    # otherwise the Workstation (and Netlogon) service would fail to start.
    $dep = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' -ErrorAction SilentlyContinue).DependOnService)
    if ((Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10') -and -not ($dep -match '(?i)mrxsmb10')) {
        Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' DWord 4 'Disable the SMBv1 client driver'
    }
    if ([bool](Get-SOpt 'tls' 'hardenSchannel' $true)) { Set-SSchannel }
    if ([bool](Get-SOpt 'misc' 'setChromeDefaultBrowser' $false)) {
        $chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
        if ($chrome) {
            $xmlPath = Join-Path $env:ProgramData 'CP-Server\DefaultAssociations.xml'
            $xml = @('<?xml version="1.0" encoding="UTF-8"?>', '<DefaultAssociations>') + (@('.htm', '.html', '.shtml', '.xht', '.xhtml', 'http', 'https', 'ftp') | ForEach-Object { "  <Association Identifier=""$_"" ProgId=""ChromeHTML"" ApplicationName=""Google Chrome"" />" }) + @('</DefaultAssociations>')
            Invoke-SChange "Wrote default-app associations (Chrome for http/https/.html) to $xmlPath" { New-Item -ItemType Directory -Path (Split-Path $xmlPath) -Force | Out-Null; Set-Content -LiteralPath $xmlPath -Value $xml -Encoding UTF8 }
            Set-SReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DefaultAssociationsConfiguration' String $xmlPath 'Default browser = Google Chrome for all users (applies at next sign-in)'
        }
        else { Write-SLog 'setChromeDefaultBrowser is on but Chrome is not installed. Install the latest stable Chrome first.' WARN }
    }
    if ([bool](Get-SOpt 'misc' 'disableNetbiosOverTcpip' $false) -and -not (Test-SCritical 'WINS')) {
        foreach ($i in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue)) {
            Set-SReg $i.PSPath.Replace('Microsoft.PowerShell.Core\Registry::', 'Registry::') 'NetbiosOptions' DWord 2 "Disable NetBIOS over TCP/IP on $($i.PSChildName)"
        }
    }
    $script:S.RebootNeeded = $true
    Write-SLog 'LSA protection, SMB driver and SCHANNEL changes take effect after a restart.' INFO
}

# =====================================================================================================
#  FIREWALL
# =====================================================================================================
function Invoke-SFirewall {
    $fw = $script:S.Config.firewall
    $groupBlock = 'CP-Server Block'; $groupAllow = 'CP-Server Allow'

    foreach ($svc in @('BFE', 'MpsSvc')) {
        Set-SReg "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" 'Start' DWord 2 "$svc startup Automatic"
        $s = Get-Service $svc -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Running') { $n = $svc; Invoke-SChange "Started $n" { Start-Service $n } }
    }
    # Firewall policies set by an attacker (GPO registry) override the profile settings.
    foreach ($p in @('DomainProfile', 'PrivateProfile', 'PublicProfile', 'StandardProfile')) {
        $k = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$p"
        if ((Get-ItemProperty $k -Name EnableFirewall -ErrorAction SilentlyContinue).EnableFirewall -eq 0) { Set-SReg $k 'EnableFirewall' DWord 1 "Firewall policy: $p enabled (was turned off by policy)" }
    }
    $profileArgs = @{
        Name = @('Domain', 'Private', 'Public'); Enabled = 'True'
        DefaultInboundAction = $fw.defaultInboundAction; DefaultOutboundAction = $fw.defaultOutboundAction
        NotifyOnListen = 'False'; AllowUnicastResponseToMulticast = 'False'
        LogFileName = '%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log'; LogMaxSizeKilobytes = 16384
        LogBlocked = $(if ($fw.logBlocked) { 'True' } else { 'False' }); LogAllowed = $(if ($fw.logAllowed) { 'True' } else { 'False' }); LogIgnored = 'False'
    }
    Invoke-SChange "Firewall ON for Domain/Private/Public. Inbound $($fw.defaultInboundAction), outbound $($fw.defaultOutboundAction), logging on" { Set-NetFirewallProfile @profileArgs }

    # ---- Built-in groups to disable --------------------------------------------------------------
    $disable = @(
        @{ g = 'Remote Desktop*'; s = @('RDP') }, @{ g = 'Remote Assistance'; s = @() }, @{ g = 'Windows Remote Management*'; s = @('WinRM') },
        @{ g = 'Remote Event Log Management'; s = @() }, @{ g = 'Remote Event Monitor'; s = @() }, @{ g = 'Remote Scheduled Tasks Management'; s = @() },
        @{ g = 'Remote Service Management'; s = @() }, @{ g = 'Remote Volume Management'; s = @() }, @{ g = 'Windows Firewall Remote Management'; s = @() },
        @{ g = 'Windows Defender Firewall Remote Management'; s = @() }, @{ g = 'Windows Management Instrumentation (WMI)'; s = @('WinRM') },
        @{ g = 'File and Printer Sharing*'; s = @('SMB', 'Printing', 'AD') }, @{ g = 'Network Discovery'; s = @() }, @{ g = 'Routing and Remote Access'; s = @('VPN') },
        @{ g = 'Secure Socket Tunneling Protocol'; s = @('VPN') }, @{ g = 'SNMP Trap'; s = @('SNMP') }, @{ g = 'iSCSI Service'; s = @() }, @{ g = 'BranchCache*'; s = @() },
        @{ g = 'Cast to Device functionality'; s = @() }, @{ g = 'DIAL protocol server'; s = @() }, @{ g = 'AllJoyn Router'; s = @() }, @{ g = 'Wireless Display'; s = @() },
        @{ g = 'Proximity Sharing'; s = @() }, @{ g = 'Windows Media Player Network Sharing Service'; s = @() }, @{ g = '*Xbox*'; s = @() },
        @{ g = 'World Wide Web Services (HTTP)'; s = @('HTTP') }, @{ g = 'Secure World Wide Web Services (HTTPS)'; s = @('HTTP') }, @{ g = 'FTP Server'; s = @('FTP') },
        @{ g = 'DNS Service'; s = @('DNS', 'AD') }, @{ g = 'DHCP Server'; s = @('DHCP') }, @{ g = 'SNMP Service'; s = @('SNMP') }, @{ g = 'Telnet Server'; s = @('Telnet') },
        @{ g = 'Windows Deployment Services'; s = @('WDS') }, @{ g = 'WINS Service'; s = @('WINS') }, @{ g = 'Server for NFS'; s = @('NFS') },
        @{ g = 'OpenSSH Server*'; s = @('SSH') }, @{ g = 'Web Management Service (HTTP)'; s = @() }
    )
    foreach ($d in $disable) {
        if (Test-SAnyCritical $d.s) { continue }
        $found = @(Get-NetFirewallRule -DisplayGroup $d.g -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
        if ($found.Count) { $ff = $found; Invoke-SChange "Disabled $($ff.Count) rule(s) in firewall group '$($d.g)'" { $ff | Disable-NetFirewallRule } }
    }

    # ---- Remove rules from earlier runs --------------------------------------------------------
    $old = @(@(Get-NetFirewallRule -Group $groupBlock -ErrorAction SilentlyContinue) + @(Get-NetFirewallRule -Group $groupAllow -ErrorAction SilentlyContinue) | Where-Object { $_ })
    if ($old.Count) { Invoke-SChange "Removed $($old.Count) rule(s) created by an earlier run" { $old | Remove-NetFirewallRule } }

    # ---- Block rules (block beats allow in Windows Firewall, so critical ports are never blocked) --
    $blocks = @(
        @{ n = 'FTP'; p = 'TCP'; ports = '20,21'; d = 'Inbound'; s = @('FTP') }, @{ n = 'SSH'; p = 'TCP'; ports = '22'; d = 'Inbound'; s = @('SSH') },
        @{ n = 'Telnet'; p = 'TCP'; ports = '23'; d = 'Both'; s = @('Telnet') }, @{ n = 'SMTP'; p = 'TCP'; ports = '25'; d = 'Inbound'; s = @('SMTP') },
        @{ n = 'TFTP'; p = 'UDP'; ports = '69'; d = 'Inbound'; s = @('WDS') }, @{ n = 'HTTP'; p = 'TCP'; ports = '80,8080'; d = 'Inbound'; s = @('HTTP', 'VPN') },
        @{ n = 'HTTPS'; p = 'TCP'; ports = '443,8443'; d = 'Inbound'; s = @('HTTP', 'VPN') }, @{ n = 'NetBIOS'; p = 'UDP'; ports = '137,138'; d = 'Inbound'; s = @('SMB', 'Printing', 'AD', 'WINS') },
        @{ n = 'NetBIOS Session'; p = 'TCP'; ports = '139'; d = 'Inbound'; s = @('SMB', 'Printing', 'AD') }, @{ n = 'SMB'; p = 'TCP'; ports = '445'; d = 'Inbound'; s = @('SMB', 'Printing', 'AD') },
        @{ n = 'SNMP'; p = 'UDP'; ports = '161,162'; d = 'Inbound'; s = @('SNMP') }, @{ n = 'RDP'; p = 'TCP/UDP'; ports = '3389'; d = 'Inbound'; s = @('RDP') },
        @{ n = 'WinRM'; p = 'TCP'; ports = '5985,5986'; d = 'Inbound'; s = @('WinRM') }, @{ n = 'VNC'; p = 'TCP'; ports = '5800,5801,5900,5901'; d = 'Inbound'; s = @('VNC') },
        @{ n = 'SQL'; p = 'TCP'; ports = '1433,1434,3306,5432'; d = 'Inbound'; s = @('SQL') }, @{ n = 'NFS'; p = 'TCP'; ports = '2049'; d = 'Inbound'; s = @('NFS') },
        @{ n = 'PPTP'; p = 'TCP'; ports = '1723'; d = 'Inbound'; s = @('VPN') }, @{ n = 'SSDP'; p = 'UDP'; ports = '1900'; d = 'Inbound'; s = @() },
        @{ n = 'UPnP'; p = 'TCP'; ports = '2869'; d = 'Inbound'; s = @() }, @{ n = 'LLMNR'; p = 'UDP'; ports = '5355'; d = 'Inbound'; s = @() },
        @{ n = 'TeamViewer'; p = 'TCP/UDP'; ports = '5938'; d = 'Both'; s = @() }, @{ n = 'BitTorrent'; p = 'TCP/UDP'; ports = '6881-6999'; d = 'Both'; s = @() },
        @{ n = 'IRC'; p = 'TCP'; ports = '6660-6669,6697'; d = 'Outbound'; s = @() }, @{ n = 'Tor'; p = 'TCP'; ports = '9001,9030,9050,9051,9150'; d = 'Outbound'; s = @() },
        @{ n = 'Back Orifice'; p = 'TCP/UDP'; ports = '31337'; d = 'Both'; s = @() }, @{ n = 'NetBus'; p = 'TCP'; ports = '12345,12346'; d = 'Inbound'; s = @() },
        @{ n = 'SubSeven'; p = 'TCP'; ports = '27374'; d = 'Inbound'; s = @() }, @{ n = 'Metasploit default'; p = 'TCP'; ports = '4444,4445'; d = 'Both'; s = @() }
    )
    foreach ($r in $blocks) {
        if (Test-SAnyCritical $r.s) { Write-SLog "Not blocking $($r.n): needed by a critical service." INFO; continue }
        $ports = @(($r.ports -split ',') | ForEach-Object { $_.Trim() })
        $protos = if ($r.p -eq 'TCP/UDP') { @('TCP', 'UDP') } else { @($r.p) }
        $dirs = if ($r.d -eq 'Both') { @('Inbound', 'Outbound') } else { @($r.d) }
        foreach ($pr in $protos) {
            foreach ($dr in $dirs) {
                $a = @{ DisplayName = "CP Block $($r.n) $pr $dr"; Group = $groupBlock; Direction = $dr; Action = 'Block'; Protocol = $pr; Profile = 'Any'; Enabled = 'True' }
                if ($dr -eq 'Inbound') { $a.LocalPort = $ports } else { $a.RemotePort = $ports }
                Invoke-SChange "Blocked $($r.n) ($pr $($ports -join ',') $dr)" { New-NetFirewallRule @a | Out-Null }
            }
        }
    }
    if ($fw.blockInboundPing) { Invoke-SChange 'Blocked inbound ICMPv4 echo' { New-NetFirewallRule -DisplayName 'CP Block inbound ping' -Group $groupBlock -Direction Inbound -Action Block -Protocol ICMPv4 -IcmpType 8 -Profile Any | Out-Null } }

    # ---- Allow critical services -------------------------------------------------------------------
    foreach ($tag in $script:S.Critical) {
        $m = $script:CriticalMap[$tag]
        foreach ($g in $m.firewallGroups) {
            $found = @(Get-NetFirewallRule -DisplayGroup $g -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -ne 'True' -and $_.Direction -eq 'Inbound' })
            if ($found.Count) { $ff = $found; $gg = $g; Invoke-SChange "Enabled firewall group '$gg' for critical service $tag" { $ff | Enable-NetFirewallRule } }
        }
        foreach ($p in $m.ports) {
            $ports = @(($p.n -split ',') | ForEach-Object { $_.Trim() }); $proto = $p.p
            Invoke-SChange "Allowed inbound $proto $($p.n) for critical service $tag" { New-NetFirewallRule -DisplayName "CP Allow $tag $proto $($ports -join ',')" -Group $groupAllow -Direction Inbound -Action Allow -Protocol $proto -LocalPort $ports -Profile Any | Out-Null }
        }
    }

    # ---- Rogue inbound allow rules -----------------------------------------------------------------
    $backdoorPorts = @('4444', '4445', '1337', '31337', '12345', '12346', '27374', '6666', '6667', '5555', '8888', '9999', '1234', '5900', '5938')
    $rows = @()
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Where-Object { -not $_.DisplayGroup -and $_.Group -notlike 'CP-Server*' })) {
        $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        $af = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
        $lp = @($pf.LocalPort) -join ','
        $prog = [string]$af.Program
        $sus = ($prog -match '(?i)\\(Temp|AppData|Users\\Public|ProgramData|Downloads|Desktop)\\' -or $prog -match '(?i)\b(nc|ncat|netcat|socat|nc64)\.exe' -or @($pf.LocalPort | Where-Object { $backdoorPorts -contains "$_" }).Count -gt 0 -or ($lp -eq 'Any' -and $prog -eq 'Any'))
        $rows += [pscustomobject]@{ Name = $r.DisplayName; Profile = [string]$r.Profile; Protocol = $pf.Protocol; LocalPort = $lp; Program = $prog; Suspicious = $sus }
        if ($sus -and [bool]$fw.disableSuspiciousRules) {
            if (Confirm-SAction "Disable suspicious inbound allow rule '$($r.DisplayName)' (port $lp, program $prog)?") { $rn = $r.Name; Invoke-SChange "Disabled suspicious inbound rule '$($r.DisplayName)' (port $lp, program $prog)" { Disable-NetFirewallRule -Name $rn } }
        }
    }
    Export-SReport 'firewall-custom-inbound-allow' $rows 'Custom inbound allow rules (no Windows group). Disable any that the README does not justify.'
}

# =====================================================================================================
#  SERVICES
# =====================================================================================================
function Invoke-SServices {
    $static = @(
        @('RemoteRegistry', 'Remote Registry', @()), @('SSDPSRV', 'SSDP Discovery', @()), @('upnphost', 'UPnP Device Host', @()), @('SharedAccess', 'Internet Connection Sharing', @()),
        @('icssvc', 'Mobile Hotspot', @()), @('simptcp', 'Simple TCP/IP Services', @()), @('LPDSVC', 'LPD Service', @('Printing')), @('iprip', 'RIP Listener', @('VPN')),
        @('Browser', 'Computer Browser', @()), @('RpcLocator', 'RPC Locator', @()), @('Fax', 'Fax', @()), @('p2psvc', 'Peer Networking Grouping', @()), @('p2pimsvc', 'Peer Networking Identity', @()),
        @('PNRPsvc', 'Peer Name Resolution', @()), @('PNRPAutoReg', 'PNRP Machine Name Publication', @()), @('WMPNetworkSvc', 'WMP Network Sharing', @()), @('MapsBroker', 'Downloaded Maps Manager', @()),
        @('lfsvc', 'Geolocation', @()), @('XblAuthManager', 'Xbox Live Auth', @()), @('XblGameSave', 'Xbox Live Game Save', @()), @('XboxNetApiSvc', 'Xbox Live Networking', @()), @('XboxGipSvc', 'Xbox Accessory', @()),
        @('WebClient', 'WebDAV client', @('WebDAV')), @('WMSvc', 'IIS Web Management (remote IIS admin)', @()), @('SNMPTRAP', 'SNMP Trap', @('SNMP')), @('AJRouter', 'AllJoyn Router', @()),
        @('irmon', 'Infrared monitor', @()), @('RasAuto', 'Remote Access Auto Connection', @('VPN')), @('WinRM', 'Windows Remote Management', @('WinRM')), @('SQLBrowser', 'SQL Server Browser', @('SQL')),
        @('TeamViewer', 'TeamViewer', @()), @('AnyDesk', 'AnyDesk', @()), @('LMIGuardianSvc', 'LogMeIn', @()), @('RServer3', 'Radmin', @()), @('winvnc4', 'VNC', @('VNC')),
        @('MSiSCSI', 'iSCSI Initiator', @()), @('NetTcpPortSharing', 'Net.Tcp Port Sharing', @()), @('ALG', 'Application Layer Gateway', @('VPN')), @('Spooler', 'Print Spooler (PrintNightmare)', @('Printing'))
    )
    $toDisable = @()
    foreach ($s in $static) { if (-not (Test-SAnyCritical $s[2])) { $toDisable += [pscustomobject]@{ Name = $s[0]; Why = $s[1] } } }
    if ([bool](Get-SOpt 'roles' 'disableNonCriticalRoleServices' $true)) {
        foreach ($r in @(Get-SNonCriticalRoleServices)) { $toDisable += [pscustomobject]@{ Name = $r.Service; Why = "role service for $($r.Tag), which is not critical" } }
    }
    foreach ($n in @(@(Get-SProp $script:S.Config 'extraServicesToDisable' @()) | Where-Object { $_ })) { $toDisable += [pscustomobject]@{ Name = $n; Why = 'listed in extraServicesToDisable (server-config.json)' } }
    $keepNames = @(@(Get-SProp $script:S.Config 'servicesToKeep' @()) | Where-Object { $_ } | ForEach-Object { $_.name })

    foreach ($item in $toDisable) {
        foreach ($svc in @(Get-Service -Name $item.Name -ErrorAction SilentlyContinue)) {
            if ($script:S.ProtectedServices -contains $svc.Name -or $keepNames -contains $svc.Name) { continue }
            if ($svc.Name -match $script:S.ScoringPattern -or $svc.DisplayName -match $script:S.ScoringPattern) { continue }
            $mode = (Get-SServiceState $svc.Name).StartMode
            if ($svc.Status -eq 'Stopped' -and $mode -eq 'Disabled') { continue }
            $n = $svc.Name
            Invoke-SChange "Stopped and disabled service $n ($($item.Why))" {
                if ((Get-Service $n).Status -ne 'Stopped') { Stop-Service -Name $n -Force -ErrorAction Stop }
                Set-SServiceStartup -Name $n -StartupType Disabled
            }
        }
    }

    # ---- Keep running -----------------------------------------------------------------------------
    $ensure = @(
        @('EventLog', 'Automatic'), @('MpsSvc', 'Automatic'), @('BFE', 'Automatic'), @('WinDefend', 'Automatic'), @('WdNisSvc', 'Manual'), @('wuauserv', 'Automatic'),
        @('CryptSvc', 'Automatic'), @('Dnscache', 'Automatic'), @('Dhcp', 'Automatic'), @('LanmanWorkstation', 'Automatic'), @('BITS', 'Manual'), @('TrustedInstaller', 'Manual'),
        @('UsoSvc', 'Manual'), @('Schedule', 'Automatic'), @('SamSs', 'Automatic'), @('RpcSs', 'Automatic'), @('Winmgmt', 'Automatic')
    )
    foreach ($tag in $script:S.Critical) { foreach ($n in $script:CriticalMap[$tag].services) { $ensure += , @($n, 'Automatic') } }
    if ($script:S.IsDC) { $ensure += , @('W32Time', 'Automatic') }
    foreach ($k in @(@(Get-SProp $script:S.Config 'servicesToKeep' @()) | Where-Object { $_ -and $_.name })) {
        $st = if ($k.startupType -in @('Automatic', 'Manual')) { $k.startupType } else { 'Manual' }
        $ensure += , @($k.name, $st)
    }
    foreach ($e in $ensure) {
        foreach ($svc in @(Get-Service -Name $e[0] -ErrorAction SilentlyContinue)) {
            $n = $svc.Name; $want = $e[1]
            $mode = (Get-SServiceState $n).StartMode
            $wantMode = if ($want -eq 'Automatic') { 'Auto' } else { $want }
            if ($mode -eq 'Disabled' -or ($want -eq 'Automatic' -and $mode -ne 'Auto')) { Invoke-SChange "Service $n startup -> $want" { Set-SServiceStartup -Name $n -StartupType $want } }
            if ($want -eq 'Automatic' -and (Get-Service $n).Status -ne 'Running') { Invoke-SChange "Started service $n" { Start-Service -Name $n } }
        }
    }
    foreach ($tag in $script:S.Critical) {
        foreach ($n in $script:CriticalMap[$tag].services) {
            if ($n -notmatch '\*' -and -not (Get-Service -Name $n -ErrorAction SilentlyContinue) -and $tag -notin @('HTTP', 'FTP', 'SQL', 'VNC', 'VPN', 'Printing', 'WebDAV', 'NFS')) { Write-SLog "Critical service $n ($tag) is not installed. Check the README." WARN }
        }
    }

    # ---- Reports + unquoted paths ----------------------------------------------------------------------
    $all = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
    $userRun = @($all | Where-Object { $_.StartName -and $_.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|\.\\?LocalSystem)' } | Select-Object Name, DisplayName, State, StartMode, StartName, PathName)
    Export-SReport 'services-running-as-user-accounts' $userRun 'Services that log on as a user. Do NOT delete those users; check the password is not weak.'
    $nonMs = @($all | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\(System32|SysWOW64|Microsoft\.NET|servicing|WinSxS|ADWS)\\' -and $_.PathName -notmatch '(?i)\\Program Files( \(x86\))?\\(Windows Defender|Microsoft|Common Files\\Microsoft|VMware|Amazon|Google)' } | Select-Object Name, DisplayName, State, StartMode, StartName, PathName)
    Export-SReport 'services-non-windows' $nonMs 'Services outside the Windows folders. Unknown ones may be backdoors (check name, description, path).'

    if ([bool](Get-SOpt 'misc' 'fixUnquotedServicePaths' $true)) {
        foreach ($s in $all) {
            $p = [string]$s.PathName
            if (-not $p -or $p.StartsWith('"') -or $p -notmatch '\s' -or $p -match '(?i)^[A-Z]:\\Windows\\') { continue }
            if ($p -match '^(?<exe>[A-Za-z]:\\.+?\.exe)(?<args>\s.*)?$') {
                $exe = $Matches['exe']; $args1 = $Matches['args']
                if ($exe -notmatch '\s') { continue }
                $newPath = '"' + $exe + '"' + $args1
                $n = $s.Name
                Invoke-SChange "Quoted unquoted service path for $n : $newPath" { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name ImagePath -Value $newPath }
            }
        }
    }
}

# =====================================================================================================
#  SHARES
# =====================================================================================================
function Invoke-SShares {
    if (-not (Get-Command Get-SmbShare -ErrorAction SilentlyContinue)) { Write-SLog 'SMB cmdlets unavailable.' WARN; return }
    $sh = $script:S.Config.shares
    $defaultKeep = @('ADMIN$', 'C$', 'IPC$', 'print$', 'NETLOGON', 'SYSVOL', 'CertEnroll')
    $required = @(@($script:S.Config.requiredShares) | Where-Object { $_ })
    $keep = @($defaultKeep + $required)
    $smbCritNoList = (@($script:S.Config.criticalServices) -contains 'SMB') -and $required.Count -eq 0
    $all = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special })

    # ---- Report: every share, its permissions and NTFS ACL -------------------------------------------
    $rows = @(); $ntfs = @()
    $broad = '(?i)^(Everyone|NT AUTHORITY\\ANONYMOUS LOGON|BUILTIN\\Guests|.*\\Guest|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|.*\\Domain Users)$'
    foreach ($s in @(Get-SmbShare -ErrorAction SilentlyContinue)) {
        foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) {
            $rows += [pscustomobject]@{ Share = $s.Name; Path = $s.Path; Account = $a.AccountName; Right = [string]$a.AccessRight; Type = [string]$a.AccessControlType; Default = ($defaultKeep -contains $s.Name -or $s.Special) }
        }
        if ($s.Path -and (Test-Path -LiteralPath $s.Path) -and -not $s.Special) {
            $acl = Get-Acl -LiteralPath $s.Path -ErrorAction SilentlyContinue
            foreach ($ace in @($acl.Access)) {
                if ($ace.AccessControlType -eq 'Allow' -and "$($ace.IdentityReference)" -match $broad -and "$($ace.FileSystemRights)" -match 'FullControl|Modify|Write|ChangePermissions|TakeOwnership') {
                    $ntfs += [pscustomobject]@{ Share = $s.Name; Path = $s.Path; Identity = "$($ace.IdentityReference)"; Rights = "$($ace.FileSystemRights)"; Inherited = $ace.IsInherited }
                }
            }
        }
        if ($s.Path -match '(?i)^[A-Z]:\\?$|^[A-Z]:\\(Windows|Program Files|Program Files \(x86\)|Users)\\?$' -and -not $s.Special) {
            Write-SLog "Share '$($s.Name)' exposes a sensitive folder ($($s.Path)). This is almost always a scored vulnerability." RISK
        }
    }
    Export-SReport 'shares-and-permissions' $rows 'Compare with the README.'
    Export-SReport 'shares-ntfs-broad-write' $ntfs 'Everyone/Users/Authenticated Users/Guests can WRITE these share folders (NTFS). Remove write access in Properties > Security unless the README requires it.'

    # ---- Remove shares that are not required ------------------------------------------------------
    foreach ($s in @($all | Where-Object { $keep -notcontains $_.Name })) {
        if ($s.Name -match $script:S.ScoringPattern) { continue }
        if ($smbCritNoList) { Write-SLog "Share '$($s.Name)' ($($s.Path)) kept: SMB is critical and requiredShares is empty. Add the README's shares to requiredShares to let the script remove the rest." REPORT; continue }
        if (-not [bool]$sh.removeUnrequiredShares) { Write-SLog "Share '$($s.Name)' ($($s.Path)) is not required." REPORT; continue }
        $hiddenNote = if ($s.Name.EndsWith('$')) { ' (hidden share created by someone, not a Windows default)' } else { '' }
        if (Confirm-SAction "Remove share '$($s.Name)' ($($s.Path))$hiddenNote? The folder and files are NOT deleted.") {
            $n = $s.Name; Invoke-SChange "Removed share '$n' ($($s.Path))$hiddenNote. Folder left in place" { Remove-SmbShare -Name $n -Force }
        }
    }

    # ---- Fix permissions on shares that remain --------------------------------------------------------
    $remaining = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notin @('NETLOGON', 'SYSVOL', 'print$', 'CertEnroll') })
    foreach ($s in $remaining) {
        $n = $s.Name
        if ([bool]$sh.fixSharePermissions) {
            $acc = @(Get-SmbShareAccess -Name $n -ErrorAction SilentlyContinue)
            $bad = @($acc | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.AccountName -match '(?i)^(Everyone|NT AUTHORITY\\ANONYMOUS LOGON|BUILTIN\\Guests|.*\\Guest)$' })
            if ($bad.Count) {
                $rank = @{ Read = 1; Change = 2; Full = 3 }
                $max = ($bad | ForEach-Object { $rank[[string]$_.AccessRight] } | Measure-Object -Maximum).Maximum
                $grant = if ($max -ge 2) { 'Change' } else { 'Read' }
                $au = $acc | Where-Object { $_.AccountName -match 'Authenticated Users$' -and $_.AccessControlType -eq 'Allow' } | Select-Object -First 1
                $who = ($bad | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ', '
                Invoke-SChange "Share '$n': removed $who from share permissions; Authenticated Users get $grant (NTFS still controls file access)" {
                    foreach ($b in $bad) { Revoke-SmbShareAccess -Name $n -AccountName $b.AccountName -Force | Out-Null }
                    if (-not $au -or $rank[[string]$au.AccessRight] -lt $rank[$grant]) { Grant-SmbShareAccess -Name $n -AccountName 'NT AUTHORITY\Authenticated Users' -AccessRight $grant -Force | Out-Null }
                }
            }
            foreach ($a in @(Get-SmbShareAccess -Name $n -ErrorAction SilentlyContinue | Where-Object { [string]$_.AccessRight -eq 'Full' -and $_.AccessControlType -eq 'Allow' -and $_.AccountName -notmatch '(?i)Administrators$|SYSTEM$|Domain Admins$' })) {
                Write-SLog "Share '$n' gives Full control to $($a.AccountName). Lower it to Change/Read unless the README requires Full." REPORT
            }
        }
        if ([bool]$sh.enableAccessBasedEnumeration -and $s.FolderEnumerationMode -ne 'AccessBased') { Invoke-SChange "Share '$n': access-based enumeration on" { Set-SmbShare -Name $n -FolderEnumerationMode AccessBased -Force } }
        if ([bool]$sh.requireSmbEncryption -and -not $s.EncryptData) { Invoke-SChange "Share '$n': SMB encryption required" { Set-SmbShare -Name $n -EncryptData $true -Force } }
    }
}

# =====================================================================================================
#  SMB CONFIGURATION
# =====================================================================================================
function Invoke-SSmb {
    if (-not (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue)) { Write-SLog 'SMB cmdlets unavailable.' WARN; return }
    $cfg = Get-SmbServerConfiguration
    $want = [ordered]@{ EnableSMB1Protocol = $false; EnableSMB2Protocol = $true; RequireSecuritySignature = $true; EnableSecuritySignature = $true; AuditSmb1Access = $true; RejectUnencryptedAccess = $true }
    if ([bool](Get-SOpt 'shares' 'requireSmbEncryption' $false)) { $want.EncryptData = $true }
    foreach ($k in $want.Keys) {
        if (-not $cfg.PSObject.Properties[$k]) { continue }
        if ($cfg.$k -eq $want[$k]) { continue }
        $kk = $k; $vv = $want[$k]
        Invoke-SChange "SMB server: $kk $($cfg.$kk) -> $vv" { $h = @{ $kk = $vv; Force = $true }; Set-SmbServerConfiguration @h }
    }
    $cc = Get-SmbClientConfiguration
    $wantC = [ordered]@{ RequireSecuritySignature = $true; EnableSecuritySignature = $true; EnableInsecureGuestLogons = $false }
    foreach ($k in $wantC.Keys) {
        if (-not $cc.PSObject.Properties[$k] -or $cc.$k -eq $wantC[$k]) { continue }
        $kk = $k; $vv = $wantC[$k]
        Invoke-SChange "SMB client: $kk $($cc.$kk) -> $vv" { $h = @{ $kk = $vv; Force = $true }; Set-SmbClientConfiguration @h }
    }
    $sessions = @(Get-SmbSession -ErrorAction SilentlyContinue | Select-Object ClientComputerName, ClientUserName, NumOpens, Dialect)
    Export-SReport 'smb-open-sessions' $sessions 'Who is connected to this server right now.'
}

# =====================================================================================================
#  IIS
# =====================================================================================================
function Import-SWebAdmin {
    if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue) -and -not (Get-Service ftpsvc -ErrorAction SilentlyContinue)) { return $false }
    if (-not (Get-Module -ListAvailable WebAdministration)) { Write-SLog 'IIS is installed but the WebAdministration module is missing (install Web-Scripting-Tools). Check IIS in inetmgr manually.' WARN; return $false }
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    return $true
}

function Get-SWebVal {
    # IIS cmdlets return either the raw value or a ConfigurationAttribute with .Value.
    param($X)
    if ($null -ne $X -and $X.PSObject.Properties['Value'] -and $X.GetType().Name -match 'ConfigurationAttribute') { return $X.Value }
    return $X
}

function Find-SWebShells {
    param([string[]]$Roots)
    $pattern = '(?i)(cmd\.exe|powershell(\.exe)?\s|Process\.Start|ProcessStartInfo|WScript\.Shell|Shell\.Application|eval\s*\(\s*(base64_decode|gzinflate|\$_(POST|GET|REQUEST))|system\s*\(\s*\$_|passthru\s*\(|shell_exec\s*\(|exec\s*\(\s*\$_|Runtime\.getRuntime\(\)\.exec|FromBase64String\s*\(\s*Request|Request\.(Form|QueryString)\s*\[.{1,40}\]\s*\)\s*;?\s*(Process|eval))'
    $rows = @()
    foreach ($r in $Roots | Sort-Object -Unique) {
        if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -Force -Include '*.aspx', '*.asp', '*.ashx', '*.asmx', '*.php', '*.jsp', '*.cfm', '*.cgi', '*.pl', '*.config' -ErrorAction SilentlyContinue)) {
            if ($f.Length -gt 5MB) { continue }
            $hit = Select-String -LiteralPath $f.FullName -Pattern $pattern -List -ErrorAction SilentlyContinue
            if ($hit) { $m = ($hit.Line.Trim() -replace '\s+', ' '); $rows += [pscustomobject]@{ File = $f.FullName; Line = $hit.LineNumber; Match = $m.Substring(0, [Math]::Min(150, $m.Length)); Modified = $f.LastWriteTime } }
        }
    }
    return $rows
}

function Invoke-SIis {
    if (-not (Get-Service W3SVC -ErrorAction SilentlyContinue)) { Write-SLog 'IIS (W3SVC) is not installed. Skipped.' INFO; return }
    if (-not (Test-SCritical 'HTTP') -and -not (Test-SCritical 'FTP')) {
        Write-SLog 'IIS is installed but HTTP/FTP are not critical: its services are disabled by the Services step. Consider removing the role (roles.removeUnneededRoles) if the README does not mention a web server.' RISK
    }
    if (-not (Import-SWebAdmin)) { return }
    $c = $script:S.Config.iis
    $apphost = 'MACHINE/WEBROOT/APPHOST'
    $sites = @(Get-Website -ErrorAction SilentlyContinue)
    $siteReport = foreach ($s in $sites) { [pscustomobject]@{ Site = $s.Name; State = $s.State; Path = [Environment]::ExpandEnvironmentVariables($s.PhysicalPath); Bindings = (@($s.Bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join '; '); AppPool = $s.applicationPool } }
    Export-SReport 'iis-sites' $siteReport 'Check every site/binding is expected by the README.'

    # ---- Directory browsing ---------------------------------------------------------------------
    if ($c.disableDirectoryBrowsing) {
        $cur = (Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/directoryBrowse' -Name enabled))
        if ($cur) { Invoke-SChange 'IIS: directory browsing disabled server-wide' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false } }
        foreach ($s in $sites) {
            $sn = $s.Name
            $v = (Get-SWebVal (Get-WebConfigurationProperty -PSPath "IIS:\Sites\$sn" -Filter 'system.webServer/directoryBrowse' -Name enabled -ErrorAction SilentlyContinue))
            if ($v) {
                Invoke-SChange "IIS site '$sn': directory browsing disabled" {
                    Set-WebConfigurationProperty -PSPath $apphost -Location $sn -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false
                    Set-WebConfigurationProperty -PSPath "IIS:\Sites\$sn" -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false
                }
            }
            foreach ($app in @(Get-WebApplication -Site $sn -ErrorAction SilentlyContinue)) {
                $ap = "IIS:\Sites\$sn$($app.Path)"
                if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/directoryBrowse' -Name enabled -ErrorAction SilentlyContinue))) {
                    Invoke-SChange "IIS app '$sn$($app.Path)': directory browsing disabled" { Set-WebConfigurationProperty -PSPath $ap -Filter 'system.webServer/directoryBrowse' -Name enabled -Value $false }
                }
            }
        }
    }

    # ---- Logging ---------------------------------------------------------------------------------
    if ($c.enableLogging) {
        if (-not (Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name enabled))) {
            Invoke-SChange 'IIS: logging enabled for all sites (siteDefaults)' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name enabled -Value $true }
        }
        if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/httpLogging' -Name dontLog -ErrorAction SilentlyContinue))) {
            Invoke-SChange 'IIS: HTTP logging turned back on (httpLogging dontLog=false)' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/httpLogging' -Name dontLog -Value $false }
        }
        foreach ($s in $sites) {
            $sn = $s.Name
            if (-not $s.logFile.enabled) { Invoke-SChange "IIS site '$sn': logging enabled" { Set-ItemProperty "IIS:\Sites\$sn" -Name logFile.enabled -Value $true } }
        }
    }

    # ---- Headers, verbs, errors ---------------------------------------------------------------------
    if ($c.removeServerHeader) {
        try {
            if (-not (Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/security/requestFiltering' -Name removeServerHeader -ErrorAction Stop))) {
                Invoke-SChange 'IIS: Server response header removed' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/security/requestFiltering' -Name removeServerHeader -Value $true }
            }
        }
        catch { Write-SLog 'IIS: removeServerHeader not supported on this IIS version.' INFO }
    }
    if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/security/requestFiltering' -Name allowDoubleEscaping))) {
        Invoke-SChange 'IIS: request filtering allowDoubleEscaping = false' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/security/requestFiltering' -Name allowDoubleEscaping -Value $false }
    }
    if ($c.removeXPoweredBy) {
        $hdr = Get-WebConfiguration -PSPath $apphost -Filter "system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']" -ErrorAction SilentlyContinue
        if ($hdr) { Invoke-SChange 'IIS: X-Powered-By header removed' { Remove-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -AtElement @{ name = 'X-Powered-By' } } }
    }
    if ($c.blockTraceVerb) {
        foreach ($verb in @('TRACE', 'TRACK')) {
            $vb = Get-WebConfiguration -PSPath $apphost -Filter "system.webServer/security/requestFiltering/verbs/add[@verb='$verb']" -ErrorAction SilentlyContinue
            $vv = $verb
            if (-not $vb) { Invoke-SChange "IIS: HTTP $vv verb denied" { Add-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/security/requestFiltering/verbs' -Name '.' -Value @{ verb = $vv; allowed = 'False' } } }
            elseif ($vb.allowed) { Invoke-SChange "IIS: HTTP $vv verb denied" { Set-WebConfigurationProperty -PSPath $apphost -Filter "system.webServer/security/requestFiltering/verbs/add[@verb='$vv']" -Name allowed -Value $false } }
        }
    }
    $em = [string](Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/httpErrors' -Name errorMode))
    if ($em -eq 'Detailed') { Invoke-SChange 'IIS: detailed error pages only for local requests' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/httpErrors' -Name errorMode -Value 'DetailedLocalOnly' } }

    # ---- Handler access policy (Write/Execute on handlers lets uploads run) -------------------------
    $pol = [string](Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/handlers' -Name accessPolicy))
    if ($pol -match 'Write') { Invoke-SChange "IIS: handler access policy '$pol' -> 'Read, Script' (removed Write)" { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/handlers' -Name accessPolicy -Value 'Read,Script' } }
    foreach ($s in $sites) {
        $sp = [string](Get-SWebVal (Get-WebConfigurationProperty -PSPath "IIS:\Sites\$($s.Name)" -Filter 'system.webServer/handlers' -Name accessPolicy -ErrorAction SilentlyContinue))
        if ($sp -match 'Write') { $sn = $s.Name; Invoke-SChange "IIS site '$sn': handler access policy '$sp' -> 'Read, Script'" { Set-WebConfigurationProperty -PSPath "IIS:\Sites\$sn" -Filter 'system.webServer/handlers' -Name accessPolicy -Value 'Read,Script' } }
    }

    # ---- ASP.NET -------------------------------------------------------------------------------------
    if ($c.disableAspNetDebug) {
        $targets = New-Object System.Collections.ArrayList
        [void]$targets.Add(@('MACHINE/WEBROOT', 'ASP.NET root web.config'))
        foreach ($s in $sites) { [void]$targets.Add(@("IIS:\Sites\$($s.Name)", "site '$($s.Name)'")) }
        foreach ($target in $targets) {
            $tp = $target[0]; $tl = $target[1]
            try {
                if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $tp -Filter 'system.web/compilation' -Name debug -ErrorAction Stop))) { Invoke-SChange "ASP.NET ($tl): compilation debug = false" { Set-WebConfigurationProperty -PSPath $tp -Filter 'system.web/compilation' -Name debug -Value $false } }
                if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $tp -Filter 'system.web/trace' -Name enabled -ErrorAction Stop))) { Invoke-SChange "ASP.NET ($tl): trace disabled" { Set-WebConfigurationProperty -PSPath $tp -Filter 'system.web/trace' -Name enabled -Value $false } }
                if ([string](Get-SWebVal (Get-WebConfigurationProperty -PSPath $tp -Filter 'system.web/customErrors' -Name mode -ErrorAction Stop)) -eq 'Off') { Invoke-SChange "ASP.NET ($tl): customErrors mode Off -> RemoteOnly" { Set-WebConfigurationProperty -PSPath $tp -Filter 'system.web/customErrors' -Name mode -Value 'RemoteOnly' } }
            }
            catch { }
        }
    }

    # ---- Application pools -------------------------------------------------------------------------
    $pools = @()
    foreach ($p in @(Get-ChildItem 'IIS:\AppPools' -ErrorAction SilentlyContinue)) {
        $it = [string]$p.processModel.identityType
        $pools += [pscustomobject]@{ Pool = $p.Name; Identity = $it; User = $p.processModel.userName; State = $p.State; Runtime = $p.managedRuntimeVersion }
        if ($it -eq 'LocalSystem' -and $c.fixLocalSystemAppPools) {
            $pn = $p.Name; Invoke-SChange "IIS app pool '$pn': identity LocalSystem -> ApplicationPoolIdentity" { Set-ItemProperty "IIS:\AppPools\$pn" -Name processModel.identityType -Value ApplicationPoolIdentity }
        }
        elseif ($it -eq 'SpecificUser') { Write-SLog "IIS app pool '$($p.Name)' runs as user '$($p.processModel.userName)'. Make sure that account is not an administrator." REPORT }
    }
    Export-SReport 'iis-app-pools' $pools 'LocalSystem/administrator identities are scored vulnerabilities.'

    # ---- Authentication ------------------------------------------------------------------------------
    $auth = @()
    foreach ($s in $sites) {
        $sn = $s.Name
        $anon = Get-WebConfiguration -PSPath $apphost -Location $sn -Filter 'system.webServer/security/authentication/anonymousAuthentication' -ErrorAction SilentlyContinue
        $basic = Get-WebConfiguration -PSPath $apphost -Location $sn -Filter 'system.webServer/security/authentication/basicAuthentication' -ErrorAction SilentlyContinue
        $https = [bool]($s.Bindings.Collection | Where-Object { $_.protocol -eq 'https' })
        $auth += [pscustomobject]@{ Site = $sn; Anonymous = $anon.enabled; AnonymousUser = $anon.userName; Basic = $basic.enabled; HasHttps = $https }
        if ($anon.userName -and $anon.userName -ne 'IUSR') {
            $isAdmin = $false
            try { $isAdmin = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { ($_.Name -split '\\')[-1] -eq (ConvertTo-SShortName $anon.userName) }) } catch { }
            if ($isAdmin -or $anon.userName -match '(?i)^(.*\\)?Administrator$') { Invoke-SChange "IIS site '$sn': anonymous user '$($anon.userName)' (an administrator) -> IUSR" { Set-WebConfigurationProperty -PSPath $apphost -Location $sn -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName -Value 'IUSR' } }
            else { Write-SLog "IIS site '$sn' uses anonymous user '$($anon.userName)' instead of IUSR." REPORT }
        }
        if ($basic.enabled -and -not $https) { Write-SLog "IIS site '$sn' uses Basic authentication without HTTPS (passwords in clear text)." REPORT }
        if ($c.disableAnonymousAuth -and $anon.enabled) { Invoke-SChange "IIS site '$sn': anonymous authentication disabled" { Set-WebConfigurationProperty -PSPath $apphost -Location $sn -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false } }
    }
    Export-SReport 'iis-authentication' $auth 'Anonymous auth is normal for a public site. Basic auth without HTTPS is not.'

    # ---- WebDAV ---------------------------------------------------------------------------------------
    if ((Test-SFeatureInstalled 'Web-DAV-Publishing') -and -not (Test-SCritical 'WebDAV')) {
        try {
            if ((Get-SWebVal (Get-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/webdav/authoring' -Name enabled -ErrorAction Stop))) { Invoke-SChange 'IIS: WebDAV authoring disabled (WebDAV not critical)' { Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.webServer/webdav/authoring' -Name enabled -Value $false } }
        }
        catch { }
        Write-SLog 'WebDAV Publishing is installed and not critical. The Features step removes it.' RISK
    }

    # ---- Content and web shells ----------------------------------------------------------------------
    $roots = @("$env:SystemDrive\inetpub") + @($siteReport | ForEach-Object { $_.Path })
    Export-SReport 'iis-possible-webshells' (Find-SWebShells $roots) 'Files that can run commands. DO NOT delete before checking forensic questions; then delete the shell.'
    $ww = "$env:SystemDrive\inetpub\wwwroot"
    if (Test-Path $ww) {
        $extra = @(Get-ChildItem -LiteralPath $ww -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('iisstart.htm', 'iisstart.png', 'welcome.png', 'web.config') } | Select-Object FullName, Length, LastWriteTime)
        Export-SReport 'iis-wwwroot-nondefault-files' $extra 'Default wwwroot only has iisstart.htm + iisstart.png. Anything else: check it is part of the README site.'
    }
    $mods = @(Get-WebGlobalModule -ErrorAction SilentlyContinue | Where-Object { $_.Image -and $_.Image -notmatch '(?i)\\(inetsrv|Microsoft\.NET)\\' } | Select-Object Name, Image)
    Export-SReport 'iis-nonstandard-modules' $mods 'Native modules outside inetsrv can be IIS backdoors.'
    Write-SLog 'IIS: browse the site from another browser before and after this step. If the site breaks and points drop, restore with Restore-WebConfiguration <name from backup>.' INFO
}

# =====================================================================================================
#  FTP (IIS)
# =====================================================================================================
function Invoke-SFtp {
    if (-not (Get-Service ftpsvc -ErrorAction SilentlyContinue)) {
        if (Get-Service 'FileZilla Server', 'filezilla-server' -ErrorAction SilentlyContinue) { Write-SLog 'FileZilla Server is installed. Review its users (no anonymous, strong passwords), TLS (FTPS required), and logging in its admin interface.' RISK }
        else { Write-SLog 'IIS FTP is not installed. Skipped.' INFO }
        return
    }
    if (-not (Test-SCritical 'FTP')) { Write-SLog 'IIS FTP is installed but FTP is not critical: ftpsvc is disabled by the Services step, and the role can be removed (roles.removeUnneededRoles).' RISK }
    if (-not (Import-SWebAdmin)) { return }
    $c = $script:S.Config.ftp
    $apphost = 'MACHINE/WEBROOT/APPHOST'
    $ftpSites = @(Get-Website | Where-Object { $_.Bindings.Collection | Where-Object { $_.protocol -eq 'ftp' } })
    $rows = @()
    foreach ($s in $ftpSites) {
        $sn = $s.Name; $ip = "IIS:\Sites\$sn"
        $anon = (Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.security.authentication.anonymousAuthentication.enabled))
        $basic = (Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.security.authentication.basicAuthentication.enabled))
        $ctl = [string](Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.security.ssl.controlChannelPolicy))
        $data = [string](Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.security.ssl.dataChannelPolicy))
        $cert = [string](Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.security.ssl.serverCertHash))
        $iso = [string](Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.userIsolation.mode))
        $log = (Get-SWebVal (Get-ItemProperty $ip -Name ftpServer.logFile.enabled))
        $rows += [pscustomobject]@{ Site = $sn; Anonymous = $anon; Basic = $basic; ControlSSL = $ctl; DataSSL = $data; HasCert = [bool]$cert; UserIsolation = $iso; Logging = $log }

        if ($c.disableAnonymous -and $anon) { Invoke-SChange "FTP site '$sn': anonymous authentication disabled" { Set-ItemProperty $ip -Name ftpServer.security.authentication.anonymousAuthentication.enabled -Value $false } }
        if ($c.disableAnonymous -and -not $basic) { Invoke-SChange "FTP site '$sn': basic authentication enabled (so authorized users can still log in)" { Set-ItemProperty $ip -Name ftpServer.security.authentication.basicAuthentication.enabled -Value $true } }
        if ($c.enableLogging -and -not $log) { Invoke-SChange "FTP site '$sn': logging enabled" { Set-ItemProperty $ip -Name ftpServer.logFile.enabled -Value $true } }
        if ($cert -and $ctl -ne 'SslRequire') { Invoke-SChange "FTP site '$sn': SSL required on control and data channels (certificate present)" { Set-ItemProperty $ip -Name ftpServer.security.ssl.controlChannelPolicy -Value 'SslRequire'; Set-ItemProperty $ip -Name ftpServer.security.ssl.dataChannelPolicy -Value 'SslRequire' } }
        elseif (-not $cert) { Write-SLog "FTP site '$sn' has no SSL certificate, so FTPS cannot be required. If the README wants FTPS, bind a certificate in inetmgr > FTP SSL Settings." REPORT }

        # Authorization rules: anonymous (?) or everyone (*) with Write
        $rules = @(Get-WebConfiguration -PSPath $apphost -Location $sn -Filter 'system.ftpServer/security/authorization/add' -ErrorAction SilentlyContinue)
        foreach ($r in $rules) {
            $perm = [string]$r.permissions
            if ($perm -match 'Write' -and ($r.users -eq '?' -or $r.users -eq '*' -or $r.roles -match '(?i)^Everyone$|^Users$')) {
                if ($r.users -eq '?') {
                    $at = [string]$r.accessType
                    Invoke-SChange "FTP site '$sn': anonymous users can no longer WRITE (permissions $perm -> Read)" {
                        Remove-WebConfigurationProperty -PSPath $apphost -Location $sn -Filter 'system.ftpServer/security/authorization' -Name '.' -AtElement @{ users = '?' }
                        Add-WebConfigurationProperty -PSPath $apphost -Location $sn -Filter 'system.ftpServer/security/authorization' -Name '.' -Value @{ accessType = $at; users = '?'; permissions = 'Read' }
                    }
                }
                else { Write-SLog "FTP site '$sn': rule users='$($r.users)' roles='$($r.roles)' allows WRITE. Restrict it to the README's users unless required." REPORT }
            }
        }
    }
    Export-SReport 'ftp-sites' $rows 'Check user isolation and SSL settings against the README.'
    if ($c.enableLogonAttemptRestrictions) {
        try {
            $d = Get-WebConfiguration -PSPath $apphost -Filter 'system.ftpServer/security/authentication/denyByFailure' -ErrorAction Stop
            if (-not $d.enabled) {
                Invoke-SChange 'FTP: logon attempt restrictions on (4 failures in 30 s)' {
                    Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.ftpServer/security/authentication/denyByFailure' -Name enabled -Value $true
                    Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.ftpServer/security/authentication/denyByFailure' -Name maxFailure -Value 4
                    Set-WebConfigurationProperty -PSPath $apphost -Filter 'system.ftpServer/security/authentication/denyByFailure' -Name entryExpiration -Value '00:00:30'
                }
            }
        }
        catch { Write-SLog 'FTP logon attempt restrictions are not available on this IIS version.' INFO }
    }
    $ftproot = "$env:SystemDrive\inetpub\ftproot"
    if (Test-Path $ftproot) { Export-SReport 'ftp-root-files' @(Get-ChildItem -LiteralPath $ftproot -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime) 'Files reachable over FTP. Look for sensitive/prohibited files (check forensics first).' }
}

# =====================================================================================================
#  DNS SERVER
# =====================================================================================================
function Invoke-SDns {
    if (-not (Get-Service DNS -ErrorAction SilentlyContinue)) { Write-SLog 'DNS Server is not installed. Skipped.' INFO; return }
    if (-not (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) { Write-SLog 'DnsServer PowerShell module missing (install RSAT-DNS-Server). Check DNS manually in dnsmgmt.msc.' WARN; return }
    if (-not (Test-SCritical 'DNS')) { Write-SLog 'DNS Server is installed but not critical: it is disabled by the Services step. Make sure the README does not need it.' RISK }
    $c = $script:S.Config.dns

    $zones = @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
    Export-SReport 'dns-zones' ($zones | Select-Object ZoneName, ZoneType, IsDsIntegrated, DynamicUpdate, SecureSecondaries, IsReverseLookupZone, IsSigned) 'Unexpected zones (e.g. a zone for google.com) are DNS hijacks.'
    foreach ($z in @($zones | Where-Object { $_.ZoneType -eq 'Primary' })) {
        $zn = $z.ZoneName
        if ($c.disableZoneTransfers -and $z.SecureSecondaries -ne 'NoTransfer') { Invoke-SChange "DNS zone '$zn': zone transfers disabled (was $($z.SecureSecondaries))" { Set-DnsServerPrimaryZone -Name $zn -SecureSecondaries NoTransfer } }
        if ($c.disableZoneTransfers -and $z.Notify -and [string]$z.Notify -ne 'NoNotify') { Invoke-SChange "DNS zone '$zn': stopped notifying secondary servers (was $($z.Notify); listed: $(@($z.NotifyServers) -join ', '))" { Set-DnsServerPrimaryZone -Name $zn -Notify NoNotify } }
        if (@($z.SecondaryServers).Count) { Write-SLog "DNS zone '$zn' still lists secondary server(s) $(@($z.SecondaryServers) -join ', '). Transfers are off, but remove them in the zone's Zone Transfers tab if they are not company servers." REPORT }
        $myNames = @("$env:COMPUTERNAME.", "$([System.Net.Dns]::GetHostEntry('localhost').HostName).".ToLower())
        foreach ($ns in @(Get-DnsServerResourceRecord -ZoneName $zn -RRType NS -ErrorAction SilentlyContinue | Where-Object { $_.HostName -eq '@' })) {
            $nsHost = [string]$ns.RecordData.NameServer
            if ($nsHost -and -not ($nsHost.ToLower().StartsWith("$($env:COMPUTERNAME.ToLower()).")) -and $myNames -notcontains $nsHost.ToLower()) {
                Write-SLog "DNS zone '$zn' lists name server '$nsHost' (not this server). If it is not a company DNS server (e.g. a contractor's), delete that NS record in the zone's Name Servers tab." RISK
            }
        }
        if ($z.IsDsIntegrated -and $c.secureDynamicUpdates -and $z.DynamicUpdate -ne 'Secure') { Invoke-SChange "DNS zone '$zn': secure dynamic updates only (was $($z.DynamicUpdate))" { Set-DnsServerPrimaryZone -Name $zn -DynamicUpdate Secure } }
        elseif (-not $z.IsDsIntegrated -and $c.disableInsecureUpdatesOnFileZones -and $z.DynamicUpdate -eq 'NonsecureAndSecure') { Invoke-SChange "DNS zone '$zn' (file-backed): nonsecure dynamic updates disabled" { Set-DnsServerPrimaryZone -Name $zn -DynamicUpdate None } }
    }
    if ($c.cachePollutionProtection -or $c.cacheLockingPercent) {
        $cache = Get-DnsServerCache -ErrorAction SilentlyContinue
        if ($cache -and $c.cachePollutionProtection -and -not $cache.EnablePollutionProtection) { Invoke-SChange 'DNS: cache pollution protection on' { Set-DnsServerCache -PollutionProtection $true } }
        if ($cache -and $c.cacheLockingPercent -and $cache.LockingPercent -ne [int]$c.cacheLockingPercent) { $lp = [int]$c.cacheLockingPercent; Invoke-SChange "DNS: cache locking $($cache.LockingPercent)% -> $lp%" { Set-DnsServerCache -LockingPercent $lp } }
    }
    if ($c.enableGlobalQueryBlockList) {
        $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
        if ($gq -and -not $gq.Enable) { Invoke-SChange 'DNS: global query block list (wpad, isatap) enabled' { Set-DnsServerGlobalQueryBlockList -Enable $true } }
    }
    if ($c.enableResponseRateLimiting -and (Get-Command Set-DnsServerResponseRateLimiting -ErrorAction SilentlyContinue)) {
        $rrl = Get-DnsServerResponseRateLimiting -ErrorAction SilentlyContinue
        if ($rrl -and $rrl.Mode -ne 'Enable') { Invoke-SChange 'DNS: response rate limiting enabled' { Set-DnsServerResponseRateLimiting -Mode Enable -Force | Out-Null } }
    }
    $diag = Get-DnsServerDiagnostics -ErrorAction SilentlyContinue
    if ($c.logAllEvents -and $diag -and $diag.EventLogLevel -lt 4) { Invoke-SChange "DNS: event logging = all events (was $($diag.EventLogLevel))" { Set-DnsServerDiagnostics -EventLogLevel 4 } }
    if ($c.enableDebugLogging -and $diag -and -not $diag.EnableLoggingToFile -or ($c.enableDebugLogging -and $diag -and -not $diag.Queries)) {
        Invoke-SChange 'DNS: debug logging on (queries, answers, send/receive, UDP/TCP) to dns.log, 500 MB cap' {
            Set-DnsServerDiagnostics -Queries $true -Answers $true -Notifications $true -Update $true -QuestionTransactions $true -UnmatchedResponse $true -SendPackets $true -ReceivePackets $true -TcpPackets $true -UdpPackets $true -FullPackets $false -EnableLoggingToFile $true -MaxMBFileSize 500
        }
    }

    # ---- Backdoors and reports ----------------------------------------------------------------------
    $plugin = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' -Name ServerLevelPluginDll -ErrorAction SilentlyContinue).ServerLevelPluginDll
    if ($plugin) {
        Write-SLog "DNS ServerLevelPluginDll is set to '$plugin'. This loads a DLL as SYSTEM (DnsAdmins privilege escalation backdoor)." RISK
        Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'ServerLevelPluginDll' Delete $null 'Removed DNS ServerLevelPluginDll backdoor (restart DNS afterwards)'
    }
    $hints = @(Get-DnsServerRootHint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ NameServer = $_.NameServer.RecordData.NameServer; IPs = (@($_.IPAddress | ForEach-Object { $_.RecordData.IPv4Address, $_.RecordData.IPv6Address } | Where-Object { $_ }) -join ', ') } })
    $badHints = @($hints | Where-Object { $_.NameServer -notmatch '(?i)^[a-m]\.root-servers\.net\.?$' })
    Export-SReport 'dns-nonstandard-root-hints' $badHints 'Root hints should only be a.root-servers.net through m.root-servers.net. Remove others in DNS Manager > server Properties > Root Hints.'
    $fwd = Get-DnsServerForwarder -ErrorAction SilentlyContinue
    if ($fwd -and @($fwd.IPAddress).Count) { Write-SLog "DNS forwarders configured: $(@($fwd.IPAddress | ForEach-Object { $_.IPAddressToString }) -join ', '). Make sure the README expects them (a rogue forwarder redirects every lookup)." REPORT }
    $rec = Get-DnsServerRecursion -ErrorAction SilentlyContinue
    if ($rec) { Write-SLog "DNS recursion enabled: $($rec.Enable). Leave it on unless the README says this server must not resolve external names." INFO }
    $wild = @()
    foreach ($z in $zones) { foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -ErrorAction SilentlyContinue | Where-Object { $_.HostName -match '(^|\.)\*($|\.)' })) { $wild += [pscustomobject]@{ Zone = $z.ZoneName; Name = $r.HostName; Type = $r.RecordType } } }
    Export-SReport 'dns-wildcard-records' $wild 'Wildcard records answer for every name. Usually malicious.'
    $dnsAdmins = $null; if ($script:S.Domain) { $dnsAdmins = Get-ADGroup -Filter "Name -eq 'DnsAdmins'" -ErrorAction SilentlyContinue }
    if ($dnsAdmins) { foreach ($m in @(Get-ADGroupMember $dnsAdmins -ErrorAction SilentlyContinue)) { Write-SLog "DnsAdmins contains '$($m.SamAccountName)'. DnsAdmins can run code as SYSTEM on the DC." REPORT } }
    Write-SLog 'DNS: all zone records were exported to backup\dns-records.csv. Skim them for odd A records (e.g. a public site pointing to a private IP).' INFO
}

# =====================================================================================================
#  DHCP SERVER
# =====================================================================================================
function Invoke-SDhcp {
    if (-not (Get-Service DHCPServer -ErrorAction SilentlyContinue)) { Write-SLog 'DHCP Server is not installed. Skipped.' INFO; return }
    if (-not (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) { Write-SLog 'DhcpServer module missing (install RSAT-DHCP).' WARN; return }
    if (-not (Test-SCritical 'DHCP')) { Write-SLog 'DHCP Server is installed but not critical: it is disabled by the Services step. Make sure the README does not need it.' RISK }
    $c = $script:S.Config.dhcp
    $al = Get-DhcpServerAuditLog -ErrorAction SilentlyContinue
    if ($c.enableAuditLog -and $al -and -not $al.Enable) { Invoke-SChange 'DHCP: audit logging enabled' { Set-DhcpServerAuditLog -Enable $true } }
    $dns = Get-DhcpServerv4DnsSetting -ErrorAction SilentlyContinue
    if ($dns) {
        if ($c.dnsUpdatesOnlyOnClientRequest -and $dns.DynamicUpdates -eq 'Always') { Invoke-SChange 'DHCP: update DNS records only when clients request it' { Set-DhcpServerv4DnsSetting -DynamicUpdates OnClientRequest } }
        if ($c.enableNameProtection -and -not $dns.NameProtection) { Invoke-SChange 'DHCP: DNS name protection enabled' { Set-DhcpServerv4DnsSetting -NameProtection $true } }
    }
    $scopes = @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)
    Export-SReport 'dhcp-scopes' ($scopes | Select-Object ScopeId, Name, StartRange, EndRange, SubnetMask, State, LeaseDuration) 'Compare with the README.'
    $opts = @()
    $opts += @(Get-DhcpServerv4OptionValue -ErrorAction SilentlyContinue | Select-Object @{n = 'Scope'; e = { 'Server' } }, OptionId, Name, @{n = 'Value'; e = { $_.Value -join ', ' } })
    foreach ($s in $scopes) { $opts += @(Get-DhcpServerv4OptionValue -ScopeId $s.ScopeId -ErrorAction SilentlyContinue | Select-Object @{n = 'Scope'; e = { $s.ScopeId } }, OptionId, Name, @{n = 'Value'; e = { $_.Value -join ', ' } }) }
    Export-SReport 'dhcp-options' $opts 'Option 6 (DNS servers) and 3 (router) pointing to an unknown IP send clients to an attacker.'
    $filters = @(Get-DhcpServerv4Filter -ErrorAction SilentlyContinue | Select-Object List, MacAddress, Description)
    Export-SReport 'dhcp-filters' $filters 'Allow/deny MAC filters.'
    if ($script:S.DomainJoined) { $auth = @(Get-DhcpServerInDC -ErrorAction SilentlyContinue); Write-SLog "Authorized DHCP servers in AD: $(@($auth | ForEach-Object { $_.DnsName }) -join ', ')" INFO }
}

# =====================================================================================================
#  PRINT SERVER
# =====================================================================================================
function Invoke-SPrintServer {
    if (Test-SCritical 'Printing') {
        Write-SLog 'Printing is critical: spooler kept. Point and Print restrictions and RPC privacy are applied by the Registry step.' INFO
        if (Get-Command Get-Printer -ErrorAction SilentlyContinue) {
            $p = @(Get-Printer -ErrorAction SilentlyContinue | Select-Object Name, Shared, ShareName, PortName, DriverName, Published)
            Export-SReport 'printers' $p 'Unexpected shared printers or ports (e.g. a FILE: or \\attacker port) should be reviewed.'
            $drv = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object Name, Manufacturer, InfPath)
            Export-SReport 'printer-drivers' $drv 'Third-party drivers can be PrintNightmare payloads.'
        }
        return
    }
    $sp = Get-Service Spooler -ErrorAction SilentlyContinue
    if (-not $sp) { return }
    if ($sp.Status -eq 'Running' -and (Get-Command Get-Printer -ErrorAction SilentlyContinue)) {
        foreach ($p in @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Microsoft (Print to PDF|XPS Document Writer)|Fax|OneNote.*)$' })) {
            $pn = $p.Name; Invoke-SChange "Removed printer '$pn' (Printing not critical)" { Remove-Printer -Name $pn }
        }
    }
    Write-SLog 'Printing is not critical: the Services step disables the Print Spooler (recommended by Microsoft on domain controllers).' INFO
}

# =====================================================================================================
#  REMOTE ACCESS (RDP group, RDP port, SSH, Server Manager remoting)
# =====================================================================================================
function Set-SSshdOption {
    param([System.Collections.Generic.List[string]]$Lines, [string]$Key, [string]$Value)
    $pattern = '^\s*#?\s*' + [regex]::Escape($Key) + '\s+'
    $firstMatch = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*Match\s') { $firstMatch = $i; break } }
    $limit = if ($firstMatch -ge 0) { $firstMatch } else { $Lines.Count }
    for ($i = 0; $i -lt $limit; $i++) { if ($Lines[$i] -match $pattern) { $old = $Lines[$i]; $Lines[$i] = "$Key $Value"; return $old } }
    if ($firstMatch -ge 0) { $Lines.Insert($firstMatch, "$Key $Value") } else { $Lines.Add("$Key $Value") }
    return $null
}

function Invoke-SRemoteAccess {
    # ---- RDP ----------------------------------------------------------------------------------------
    $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction SilentlyContinue).PortNumber
    if ($port -and $port -ne 3389) { Write-SLog "RDP listens on port $port instead of 3389. Check whether the README asked for that; an attacker may have moved it." REPORT }
    if (Test-SCritical 'RDP') {
        $want = @(@($script:S.Config.remoteDesktopUsers) | Where-Object { $_ } | ForEach-Object { ConvertTo-SShortName $_ })
        if ($script:S.IsDC) {
            $grp = Get-ADGroup -Identity 'S-1-5-32-555' -ErrorAction SilentlyContinue
            $cur = @(); if ($grp) { $cur = @(Get-ADGroupMember $grp -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName }) }
            if ($want.Count) {
                foreach ($n in @($want | Where-Object { $cur -notcontains $_ })) { $nn = $n; Invoke-SChange "Added '$nn' to Remote Desktop Users (AD)" { Add-ADGroupMember -Identity 'S-1-5-32-555' -Members $nn } }
                foreach ($n in @($cur | Where-Object { $want -notcontains $_ })) { $nn = $n; Invoke-SChange "Removed '$nn' from Remote Desktop Users (AD)" { Remove-ADGroupMember -Identity 'S-1-5-32-555' -Members $nn -Confirm:$false } }
            }
            else { foreach ($n in $cur) { Write-SLog "Remote Desktop Users contains '$n'." REPORT } }
        }
        else {
            $gname = (Get-LocalGroup -SID 'S-1-5-32-555').Name
            $cur = @(Get-SLocalGroupMembers $gname | ForEach-Object { $_.Name })
            if ($want.Count) {
                foreach ($n in @($want | Where-Object { $cur -notcontains $_ })) { $nn = $n; Invoke-SChange "Added '$nn' to $gname" { Invoke-SNative 'net.exe' @('localgroup', $gname, $nn, '/add') | Out-Null } }
                foreach ($n in @($cur | Where-Object { $want -notcontains $_ })) { $nn = $n; Invoke-SChange "Removed '$nn' from $gname" { Invoke-SNative 'net.exe' @('localgroup', $gname, $nn, '/delete') | Out-Null } }
            }
            else { foreach ($n in $cur) { Write-SLog "$gname contains '$n'. List the README's RDP users in remoteDesktopUsers to fix automatically." REPORT } }
        }
    }

    # ---- Server Manager remote management -----------------------------------------------------------
    if (-not (Test-SCritical 'WinRM')) {
        $smr = Join-Path $env:SystemRoot 'System32\Configure-SMRemoting.exe'
        if (Test-Path $smr) { Invoke-SChange 'Server Manager remote management disabled (Configure-SMRemoting -Disable)' { & $smr -Disable | Out-Null } }
    }

    # ---- OpenSSH Server --------------------------------------------------------------------------------
    if (Test-SCritical 'SSH') {
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { Write-SLog 'SSH is critical but OpenSSH Server is not installed: Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0' WARN; return }
        $path = Join-Path $env:ProgramData 'ssh\sshd_config'
        if (-not (Test-Path $path)) { Write-SLog "sshd_config not found at $path. Start sshd once, then re-run -Only RemoteAccess." WARN; return }
        $lines = New-Object 'System.Collections.Generic.List[string]'
        foreach ($l in (Get-Content -LiteralPath $path)) { $lines.Add($l) }
        $opts = [ordered]@{ PermitRootLogin = 'no'; PermitEmptyPasswords = 'no'; PasswordAuthentication = 'yes'; PubkeyAuthentication = 'yes'; MaxAuthTries = '4'; LoginGraceTime = '60'; ClientAliveInterval = '300'; ClientAliveCountMax = '2'; X11Forwarding = 'no'; AllowTcpForwarding = 'no'; AllowAgentForwarding = 'no'; PermitTunnel = 'no'; GatewayPorts = 'no'; StrictModes = 'yes'; HostbasedAuthentication = 'no'; IgnoreRhosts = 'yes'; LogLevel = 'VERBOSE'; MaxSessions = '5' }
        $changes = @()
        foreach ($k in $opts.Keys) { $old = Set-SSshdOption $lines $k $opts[$k]; if ($old -ne "$k $($opts[$k])") { $changes += "$k $($opts[$k])" } }
        if ($changes.Count) {
            Invoke-SChange "sshd_config updated: $($changes -join '; ')" { Copy-Item $path (Join-Path $script:S.BackupDir 'sshd_config') -Force; Set-Content -LiteralPath $path -Value $lines -Encoding Ascii }
            $sshd = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
            if ((Test-Path $sshd) -and -not $script:S.DryRun) { $t = & $sshd -t 2>&1; if ($LASTEXITCODE -ne 0) { Write-SLog "sshd -t error: $($t -join ' '). Restore backup\sshd_config." ERROR } }
            Invoke-SChange 'Restarted sshd' { Set-Service sshd -StartupType Automatic; Restart-Service sshd -Force }
        }
        $ak = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
        if (Test-Path $ak) { Write-SLog "administrators_authorized_keys exists ($ak). Every key in it can log in as an administrator: remove keys the README does not mention." REPORT }
    }
}

# =====================================================================================================
#  FEATURES
# =====================================================================================================
function Invoke-SFeatures {
    if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { Write-SLog 'Get-WindowsFeature unavailable.' WARN; return }
    $safe = @(
        @('FS-SMB1', 'SMB 1.0/CIFS file sharing'), @('FS-SMB1-CLIENT', 'SMB 1.0 client'), @('FS-SMB1-SERVER', 'SMB 1.0 server'),
        @('PowerShell-V2', 'Windows PowerShell 2.0 engine (bypasses logging)'), @('Telnet-Client', 'Telnet client'), @('TFTP-Client', 'TFTP client'), @('Simple-TCPIP', 'Simple TCP/IP services')
    )
    $roles = @(
        @('Telnet-Server', 'Telnet server', 'Telnet'), @('Web-Ftp-Server', 'IIS FTP server', 'FTP'), @('Web-DAV-Publishing', 'IIS WebDAV publishing', 'WebDAV'),
        @('Web-Mgmt-Service', 'IIS remote management service', ''), @('Web-CGI', 'IIS CGI', 'HTTP'), @('Web-Server', 'Web Server (IIS) role', 'HTTP,FTP'),
        @('SNMP-Service', 'SNMP service', 'SNMP'), @('SMTP-Server', 'SMTP server', 'SMTP'), @('Fax', 'Fax server', ''), @('WDS', 'Windows Deployment Services', 'WDS'),
        @('WINS', 'WINS server', 'WINS'), @('FS-NFS-Service', 'Server for NFS', 'NFS'), @('Print-Internet', 'Internet Printing', 'Printing'), @('Print-LPD-Service', 'LPD service', 'Printing'),
        @('DHCP', 'DHCP Server role', 'DHCP'), @('DNS', 'DNS Server role', 'DNS'), @('RemoteAccess', 'Remote Access role', 'VPN'), @('Remote-Desktop-Services', 'Remote Desktop Services role', 'RDP'), @('Print-Services', 'Print and Document Services role', 'Printing')
    )
    $plan = @()
    if ([bool](Get-SOpt 'roles' 'removeSafeFeatures' $true)) { foreach ($f in $safe) { $plan += [pscustomobject]@{ Name = $f[0]; Desc = $f[1]; Tags = '' } } }
    if ([bool](Get-SOpt 'roles' 'removeUnneededRoles' $false)) { foreach ($f in $roles) { $plan += [pscustomobject]@{ Name = $f[0]; Desc = $f[1]; Tags = $f[2] } } }
    else {
        foreach ($f in $roles) {
            $tags = @($f[2] -split ',' | Where-Object { $_ })
            if ((Test-SFeatureInstalled $f[0]) -and -not (Test-SAnyCritical $tags) -and $script:S.ProtectedFeatures -notcontains $f[0]) { Write-SLog "Feature '$($f[0])' ($($f[1])) is installed and not critical. Remove it in Server Manager if the README does not need it (or set roles.removeUnneededRoles)." RISK }
        }
    }
    foreach ($p in $plan) {
        if (-not (Test-SFeatureInstalled $p.Name)) { continue }
        $tags = @($p.Tags -split ',' | Where-Object { $_ })
        if ((Test-SAnyCritical $tags) -or $script:S.ProtectedFeatures -contains $p.Name) { Write-SLog "Feature $($p.Name) kept (critical/required)." INFO; continue }
        if ($p.Name -eq 'DNS' -and $script:S.IsDC) { continue }
        $n = $p.Name
        Invoke-SChange "Uninstalled feature $n ($($p.Desc)). Reboot required" {
            $r = Uninstall-WindowsFeature -Name $n -ErrorAction Stop
            if ($r.RestartNeeded -ne 'No') { $script:S.RebootNeeded = $true }
        }
    }
    if (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        foreach ($of in @('SMB1Protocol', 'MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root')) {
            $f = $null; try { $f = Get-WindowsOptionalFeature -Online -FeatureName $of -ErrorAction Stop } catch { }
            if ($f -and $f.State -like 'Enabled*' -and [bool](Get-SOpt 'roles' 'removeSafeFeatures' $true)) { $n = $of; Invoke-SChange "Disabled optional feature $n" { Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction Stop | Out-Null; $script:S.RebootNeeded = $true } }
        }
    }
}

# =====================================================================================================
#  DEFENDER
# =====================================================================================================
function Invoke-SDefender {
    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
        $f = $null; if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { $f = Get-WindowsFeature -Name 'Windows-Defender' -ErrorAction SilentlyContinue }
        if ($f -and -not $f.Installed -and [bool](Get-SOpt 'misc' 'installDefenderIfMissing' $true)) {
            Invoke-SChange 'Installed the Windows-Defender feature (it had been removed). REBOOT, then run -Only Defender again' { $r = Install-WindowsFeature -Name 'Windows-Defender' -ErrorAction Stop; if (-not $r.Success) { throw 'Install-WindowsFeature failed (source files may be missing).' } }
            $script:S.RebootNeeded = $true
        }
        else { Write-SLog 'Defender cmdlets are not available. Defender may be removed, or a third-party antivirus is installed.' WARN }
        return
    }
    Set-SReg 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' 'Start' DWord 2 'Defender service startup Automatic'
    $svc = Get-Service WinDefend -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running') { Invoke-SChange 'Started Microsoft Defender Antivirus service' { Start-Service WinDefend } }

    $prefs = [ordered]@{
        DisableRealtimeMonitoring = $false; DisableBehaviorMonitoring = $false; DisableIOAVProtection = $false; DisableScriptScanning = $false
        DisableArchiveScanning = $false; DisableRemovableDriveScanning = $false; DisableBlockAtFirstSeen = $false; DisableIntrusionPreventionSystem = $false
        DisableEmailScanning = $false; MAPSReporting = 2; SubmitSamplesConsent = 1; CloudBlockLevel = 2; PUAProtection = 1; SignatureUpdateInterval = 8
    }
    $mp = Get-MpPreference
    foreach ($k in $prefs.Keys) {
        if (-not $mp.PSObject.Properties[$k]) { continue }
        if ("$($mp.$k)" -eq "$($prefs[$k])") { continue }
        $kk = $k; $vv = $prefs[$k]
        Invoke-SChange "Defender: $kk $($mp.$kk) -> $vv" { $h = @{ $kk = $vv }; Set-MpPreference @h }
    }
    $rows = @()
    foreach ($kind in @('ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress')) {
        foreach ($v in @($mp.$kind)) { if ($v -and $v -notmatch '^N/A') { $rows += [pscustomobject]@{ Type = $kind; Value = $v } } }
    }
    Export-SReport 'defender-exclusions' $rows 'Exclusions let malware hide. They are removed below.'
    foreach ($r in $rows) { $k = $r.Type; $v = $r.Value; Invoke-SChange "Removed Defender exclusion $k '$v'" { $h = @{ $k = $v }; Remove-MpPreference @h } }
    $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, @{n = 'Resources'; e = { $_.Resources -join '; ' } })
    Export-SReport 'defender-detections' $threats 'Files Defender already found. They point to planted malware (check forensics first).'
    Invoke-SChange 'Updated Defender signatures' { Update-MpSignature -ErrorAction Stop }
    $mpcmd = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path $mpcmd) { Invoke-SChange 'Started a Defender quick scan in the background' { Start-Process -FilePath $mpcmd -ArgumentList '-Scan', '-ScanType', '1' -WindowStyle Hidden } }
}

# =====================================================================================================
#  WINDOWS UPDATE
# =====================================================================================================
function Invoke-SWindowsUpdate {
    foreach ($n in @('wuauserv', 'BITS', 'UsoSvc', 'CryptSvc', 'TrustedInstaller', 'WaaSMedicSvc')) {
        $s = Get-SServiceState $n
        if ($s -and $s.StartMode -eq 'Disabled') { $nn = $n; Invoke-SChange "Re-enabled service $nn (needed by Windows Update)" { Set-SServiceStartup -Name $nn -StartupType Manual } }
    }
    Invoke-SChange 'Windows Update service set to Automatic and started' { Set-SServiceStartup -Name wuauserv -StartupType Automatic; Start-Service wuauserv -ErrorAction SilentlyContinue }
    $last = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last) { Write-SLog "Most recent installed update: $($last.HotFixID) on $($last.InstalledOn)." INFO }
    $wsus = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    if ($wsus -and $wsus.WUServer -and -not [bool](Get-SOpt 'misc' 'removeWsusRedirect' $true)) { Write-SLog "Windows Update is redirected to WSUS server $($wsus.WUServer)." REPORT }
    if ([bool](Get-SOpt 'misc' 'triggerWindowsUpdateScan' $true)) {
        $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
        if (Test-Path $uso) { Invoke-SChange 'Started a Windows Update scan (UsoClient StartScan)' { Start-Process $uso -ArgumentList 'StartScan' -WindowStyle Hidden } }
        else { Invoke-SChange 'Started a Windows Update scan (wuauclt /detectnow)' { Start-Process 'wuauclt.exe' -ArgumentList '/detectnow' -WindowStyle Hidden } }
    }
    Write-SLog 'Open Settings > Update & Security (or sconfig option 6) and click Check for updates / Install now. Updates take a long time: start them EARLY. Also update any software the README requires (browser, Notepad++, FileZilla, etc.).' INFO
}

# =====================================================================================================
#  SCHEDULED TASKS
# =====================================================================================================
function Invoke-STasks {
    $patterns = @('(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}', '(?i)iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|net\.webclient|start-bitstransfer',
        '(?i)\b(nc|ncat|netcat|nc64|socat)(\.exe)?\b', '(?i)mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|msbuild|installutil',
        '(?i)\\(temp|appdata|users\\public|programdata|perflogs)\\', '(?i)https?://', '(?i)net(1)?\s+user\s+\S+\s+\S+.*/add', '(?i)net(1)?\s+(local)?group\s+"?(administrators|domain admins)',
        '(?i)-w(indowstyle)?\s+hidden', '(?i)vssadmin|ntdsutil|reg\s+save|procdump|mimikatz|sekurlsa')
    $regex = $patterns -join '|'
    $rows = @()
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $actions = @($t.Actions | ForEach-Object { if ($_.PSObject.Properties['Execute']) { ("$($_.Execute) $($_.Arguments)").Trim() } else { $_.CimClass.CimClassName } }) -join ' | '
        $isMs = $t.TaskPath -like '\Microsoft\*'
        $sus = ($actions -match $regex)
        if ($isMs -and -not $sus) { continue }
        $rows += [pscustomobject]@{ Path = "$($t.TaskPath)$($t.TaskName)"; State = [string]$t.State; Author = $t.Author; RunAs = $t.Principal.UserId; RunLevel = [string]$t.Principal.RunLevel; Triggers = (@($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task|Trigger' }) -join ','); Actions = $actions; Suspicious = $sus }
        if ($sus -and [bool](Get-SOpt 'misc' 'disableSuspiciousTasks' $true) -and $t.State -ne 'Disabled') {
            if (Confirm-SAction "Disable suspicious task $($t.TaskPath)$($t.TaskName) [$actions]?") {
                $tn = $t.TaskName; $tp = $t.TaskPath
                Invoke-SChange "Disabled suspicious scheduled task $tp$tn ($actions). Not deleted: check forensics, then delete it in taskschd.msc" { Disable-ScheduledTask -TaskName $tn -TaskPath $tp | Out-Null }
            }
        }
    }
    Export-SReport 'scheduled-tasks' $rows 'All non-Microsoft tasks plus suspicious Microsoft-folder tasks. Delete malicious ones in taskschd.msc after forensics.'
}

# =====================================================================================================
#  HOSTS FILE + PORT PROXY
# =====================================================================================================
function Invoke-SHosts {
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $path) {
        $entries = @(Get-Content -LiteralPath $path | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' })
        Export-SReport 'hosts-entries' @($entries | ForEach-Object { [pscustomobject]@{ Entry = $_.Trim() } }) 'Active hosts entries redirect names.'
        if ($entries.Count -and [string](Get-SOpt 'misc' 'hostsAction' 'Reset') -eq 'Reset') {
            $default = @('# Hosts file reset by CP Server-Hardening.', '# localhost name resolution is handled within DNS itself.', '#   127.0.0.1       localhost', '#   ::1             localhost')
            Invoke-SChange "Reset the hosts file ($($entries.Count) entries removed; copy in backup\hosts.before-reset)" {
                Copy-Item -LiteralPath $path -Destination (Join-Path $script:S.BackupDir 'hosts.before-reset') -Force
                $item = Get-Item -LiteralPath $path; if ($item.IsReadOnly) { $item.IsReadOnly = $false }
                Set-Content -LiteralPath $path -Value $default -Encoding Ascii
            }
            Invoke-SChange 'Flushed DNS client cache' { Clear-DnsClientCache }
        }
    }
    $pp = @()
    foreach ($kind in @('v4tov4', 'v4tov6', 'v6tov4', 'v6tov6')) {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$kind\tcp"
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if ($props) { foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { $pp += [pscustomobject]@{ Kind = $kind; Listen = $p.Name; ConnectTo = $p.Value } } }
    }
    Export-SReport 'netsh-portproxy' $pp 'Port forwarding rules (often used as a backdoor tunnel).'
    foreach ($r in $pp) {
        $parts = $r.Listen -split '/'; $la = $parts[0]; $lp = $parts[-1]; $kind = $r.Kind
        if (Confirm-SAction "Delete port proxy $kind $($r.Listen) -> $($r.ConnectTo)?") { Invoke-SChange "Deleted port proxy $kind $($r.Listen) -> $($r.ConnectTo)" { Invoke-SNative 'netsh.exe' @('interface', 'portproxy', 'delete', $kind, "listenport=$lp", "listenaddress=$la") | Out-Null } }
    }
}

# =====================================================================================================
#  GROUP POLICY
# =====================================================================================================
function Invoke-SGroupPolicy {
    $bad = @{
        DisableAntiSpyware = '1'; DisableAntiVirus = '1'; DisableRealtimeMonitoring = '1'; DisableBehaviorMonitoring = '1'; DisableIOAVProtection = '1'; DisableOnAccessProtection = '1'
        EnableFirewall = '0'; NoAutoUpdate = '1'; DisableWindowsUpdateAccess = '1'; EnableLUA = '0'; ConsentPromptBehaviorAdmin = '0'; AlwaysInstallElevated = '1'
        DisableTaskMgr = '1'; DisableCMD = '1|2'; DisableRegistryTools = '1|2'; NoControlPanel = '1'; LocalAccountTokenFilterPolicy = '1'; AllowBasic = '1'; AllowUnencryptedTraffic = '1'
        UseWUServer = '1'; EnableScriptBlockLogging = '0'; NoLMHash = '0'; RestrictAnonymous = '0'; AutoAdminLogon = '1'; fAllowUnsolicited = '1'; fAllowToGetHelp = '1'; SMB1 = '1'
        RequireSecuritySignature = '0'; EnableSmartScreen = '0'; AllowInsecureGuestAuth = '1'; fDisableCdm = '0'; EnableMulticast = '1'; LmCompatibilityLevel = '0|1|2'; SpynetReporting = '0'
    }
    $rows = @()
    foreach ($scope in @('Machine', 'User')) {
        $p = Join-Path $env:SystemRoot "System32\GroupPolicy\$scope\Registry.pol"
        foreach ($e in @(Read-SRegistryPol $p)) {
            $sus = $bad.ContainsKey($e.ValueName) -and ("$($e.Data)" -match "^($($bad[$e.ValueName]))$")
            $rows += [pscustomobject]@{ Scope = $scope; Key = $e.Key; Value = $e.ValueName; Data = $e.Data; Suspicious = $sus }
        }
    }
    Export-SReport 'local-gpo-registry-settings' $rows 'Local Group Policy (gpedit.msc) settings. Suspicious=True ones weaken security and re-apply on gpupdate: set them to Not Configured in gpedit.msc.'
    if (@($rows | Where-Object { $_.Suspicious }).Count) { Write-SLog "Local Group Policy contains $(@($rows | Where-Object { $_.Suspicious }).Count) setting(s) that weaken security. Fix them in gpedit.msc (see local-gpo-registry-settings.csv), or this script's registry fixes may be undone at the next policy refresh." RISK }
    if ([bool](Get-SOpt 'misc' 'resetLocalGpoRegistryPol' $false)) {
        foreach ($scope in @('Machine', 'User')) {
            $p = Join-Path $env:SystemRoot "System32\GroupPolicy\$scope\Registry.pol"
            if (Test-Path $p) { $pp = $p; Invoke-SChange "Deleted local GPO $scope\Registry.pol (backup in backup folder)" { Remove-Item -LiteralPath $pp -Force } }
        }
        Invoke-SChange 'Ran gpupdate /force' { & gpupdate.exe /force | Out-Null }
    }
    $html = Join-Path $script:S.ReportDir 'gpresult.html'
    Invoke-SChange "Saved resultant policy to reports\gpresult.html" { & gpresult.exe /h $html /f | Out-Null }
    if ($script:S.IsDC -and (Get-Command Get-GPOReport -ErrorAction SilentlyContinue)) {
        $gpos = @(Get-GPO -All -ErrorAction SilentlyContinue)
        Export-SReport 'domain-gpos' ($gpos | Select-Object DisplayName, Id, GpoStatus, CreationTime, ModificationTime) 'Unexpected or recently modified GPOs deserve a look (gpmc.msc). Default Domain Policy and Default Domain Controllers Policy must exist.'
        Invoke-SChange 'Saved all domain GPO settings to reports\domain-gpos.html' { Get-GPOReport -All -ReportType Html -Path (Join-Path $script:S.ReportDir 'domain-gpos.html') }
        foreach ($name in @('Default Domain Policy', 'Default Domain Controllers Policy')) { if (-not ($gpos | Where-Object { $_.DisplayName -eq $name })) { Write-SLog "GPO '$name' is missing. Restore it with: dcgpofix /target:both (resets it to defaults)." RISK } }
    }
}

# =====================================================================================================
#  PERSISTENCE / BACKDOORS (mostly report-only)
# =====================================================================================================
function Invoke-SPersistence {
    # ---- Run keys and Startup folders -----------------------------------------------------------
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices')
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        foreach ($sub in @('Run', 'RunOnce', 'Policies\Explorer\Run')) { $runKeys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\$sub" }
        $runKeys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows NT\CurrentVersion\Windows"
    }
    $rows = @()
    foreach ($k in $runKeys) {
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
            if ($k -like '*CurrentVersion\Windows' -and $p.Name -notin @('Load', 'Run')) { continue }
            $rows += [pscustomobject]@{ Location = $k; Name = $p.Name; Command = $p.Value }
        }
    }
    $folders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    foreach ($up in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) { $folders += Join-Path $up.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    foreach ($f in $folders) { foreach ($file in @(Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) { $rows += [pscustomobject]@{ Location = $f; Name = $file.Name; Command = $file.FullName } } }
    Export-SReport 'autostart-entries' $rows 'Programs that start at logon. Remove unknown ones (after forensics).'


    $add = { param($c, $v) $script:chkRows += [pscustomobject]@{ Check = $c; Value = $v } }
    $script:chkRows = @()

    # ---- LSA packages ----------------------------------------------------------------------------------
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    foreach ($a in @($lsa.'Authentication Packages')) { if ($a -and $a -ne 'msv1_0') { & $add 'Non-default LSA Authentication Package' $a } }
    foreach ($a in @($lsa.'Notification Packages')) { if ($a -and $a -notin @('scecli', 'rassfm')) { & $add 'Non-default LSA Notification Package (password filter can steal passwords)' $a } }
    foreach ($a in @($lsa.'Security Packages')) { if ($a -and $a -notin @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudAP', '""', '')) { & $add 'Non-default LSA Security Package' $a } }
    $osc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig' -ErrorAction SilentlyContinue
    foreach ($a in @($osc.'Security Packages')) { if ($a -and $a -notin @('kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudAP', 'negoexts', 'livessp')) { & $add 'Non-default LSA OSConfig Security Package' $a } }

    # ---- Winlogon / AppInit / AppCert / BootExecute ----------------------------------------------------
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $w = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($w.AppInit_DLLs) { & $add "AppInit_DLLs set ($k)" $w.AppInit_DLLs }
    }
    $ac = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
    if ($ac) { foreach ($p in $ac.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { & $add 'AppCertDlls entry' "$($p.Name)=$($p.Value)" } }
    $be = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).BootExecute)
    foreach ($b in $be) { if ($b -and $b -ne 'autocheck autochk *') { & $add 'Non-default BootExecute' $b } }
    $hcuWl = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($hcuWl.Shell) { & $add 'Per-user Winlogon Shell override' $hcuWl.Shell }
    foreach ($n in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify' -ErrorAction SilentlyContinue)) { & $add 'Winlogon Notify package' $n.PSChildName }

    # ---- Netsh helpers, print monitors, time providers ---------------------------------------------
    $ns = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh' -ErrorAction SilentlyContinue
    if ($ns) { foreach ($p in $ns.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { if ("$($p.Value)" -match '\\' -or -not (Test-Path (Join-Path "$env:SystemRoot\System32" $p.Value))) { & $add 'Netsh helper DLL outside System32' "$($p.Name)=$($p.Value)" } } }
    foreach ($m in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue)) {
        $d = (Get-ItemProperty $m.PSPath -ErrorAction SilentlyContinue).Driver
        if ($d -and $d -notin @('localspl.dll', 'tcpmon.dll', 'usbmon.dll', 'APMon.dll', 'AppMon.dll', 'WSDMon.dll', 'FXSMON.DLL', 'pjlmon.dll', 'lprmon.dll', 'IPPMon.dll', 'NetMon.dll')) { & $add "Non-default print monitor '$($m.PSChildName)'" $d }
    }
    foreach ($t in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue)) {
        $d = (Get-ItemProperty $t.PSPath -ErrorAction SilentlyContinue).DllName
        if ($d -and $d -notmatch '(?i)w32time\.dll$|vmictimeprovider\.dll$') { & $add "Non-default time provider '$($t.PSChildName)'" $d }
    }

    # ---- svchost ServiceDll outside System32 ------------------------------------------------------------
    foreach ($s in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $dll = (Get-ItemProperty (Join-Path $s.PSPath 'Parameters') -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
        if ($dll -and [Environment]::ExpandEnvironmentVariables($dll) -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\') { & $add "Service '$($s.PSChildName)' loads a DLL outside System32" $dll }
    }

    # ---- IFEO debuggers, SilentProcessExit, accessibility binaries -----------------------------------
    $access = @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')
    foreach ($i in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
        $d = (Get-ItemProperty $i.PSPath -ErrorAction SilentlyContinue).Debugger
        if (-not $d) { continue }
        if ($access -contains $i.PSChildName.ToLower()) {
            $ip = $i.PSPath; $nm = $i.PSChildName
            Invoke-SChange "Removed IFEO Debugger backdoor on $nm ('$d' would run at the logon screen as SYSTEM)" { Remove-ItemProperty -LiteralPath $ip -Name Debugger -Force }
        }
        else { & $add "IFEO Debugger for $($i.PSChildName)" $d }
    }
    foreach ($i in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
        $mp = (Get-ItemProperty $i.PSPath -ErrorAction SilentlyContinue).MonitorProcess
        if ($mp) { & $add "SilentProcessExit MonitorProcess for $($i.PSChildName)" $mp }
    }
    foreach ($exe in $access) {
        $file = Join-Path $env:SystemRoot "System32\$exe"
        if (-not (Test-Path $file)) { continue }
        $sig = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction SilentlyContinue
        $desc = (Get-Item $file).VersionInfo.FileDescription
        if (-not $sig -or $sig.Status -ne 'Valid' -or $desc -match 'Command Processor|PowerShell|Explorer') {
            & $add "$exe replaced (signature $($sig.Status), description '$desc')" $file
            $f2 = $file; Invoke-SChange "Ran sfc /scanfile on $exe to restore the original (it had been replaced: sticky-keys style backdoor). Verify Shift x5 opens Sticky Keys" { & sfc.exe "/scanfile=$f2" | Out-Null }
        }
    }

    # ---- WMI subscriptions ----------------------------------------------------------------------------
    foreach ($cls in @('__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding')) {
        foreach ($o in @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
            if ($o.Name -in @('SCM Event Log Filter', 'SCM Event Log Consumer', 'BVTFilter')) { continue }
            $detail = if ($o.PSObject.Properties['CommandLineTemplate']) { $o.CommandLineTemplate } elseif ($o.PSObject.Properties['ScriptText']) { $o.ScriptText } elseif ($o.PSObject.Properties['Query']) { $o.Query } else { [string]$o.Consumer }
            & $add "WMI subscription $cls '$($o.Name)'" $detail
        }
    }
    Export-SReport 'backdoor-checks' $script:chkRows 'Each line is a likely persistence mechanism. Remove it (after forensics) with regedit / Autoruns.'
    Write-SLog 'For a deeper look, Sysinternals Autoruns (autoruns64.exe) shows every autostart location; hide Microsoft entries and review the rest.' INFO
}

# =====================================================================================================
#  SOFTWARE
# =====================================================================================================
function Invoke-SSoftware {
    $pr = $script:S.Config.prohibited
    $required = @(@($script:S.Config.requiredSoftware) | Where-Object { $_ })
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($h in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) { $keys += "Registry::HKEY_USERS\$($h.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    $installed = @(foreach ($k in $keys) { Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation, UninstallString, QuietUninstallString })
    Export-SReport 'installed-programs' ($installed | Sort-Object DisplayName -Unique) 'Full list. Anything not needed for a server role or the README is suspect.'
    $hits = @()
    foreach ($p in $installed) {
        if (@($required | Where-Object { $p.DisplayName -like "*$_*" }).Count) { continue }
        foreach ($bad in @($pr.software)) {
            if ($bad -and $p.DisplayName -like "*$bad*") { $hits += [pscustomobject]@{ Program = $p.DisplayName; Version = $p.DisplayVersion; Rule = $bad; Uninstall = $(if ($p.QuietUninstallString) { $p.QuietUninstallString } else { $p.UninstallString }) }; break }
        }
    }
    Export-SReport 'prohibited-software' $hits 'Uninstall these in Programs and Features (appwiz.cpl) unless the README needs them.'
    $names = @(@($pr.executables) | Where-Object { $_ })
    $exe = @()
    foreach ($root in @("$env:SystemDrive\Users", $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemRoot\Temp", "$env:SystemDrive\inetpub", "$env:SystemDrive\PerfLogs") + @(Get-SNonStandardRootFolders)) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Include $names -ErrorAction SilentlyContinue)) { $exe += [pscustomobject]@{ File = $f.FullName; Size = $f.Length; Modified = $f.LastWriteTime } }
    }
    Export-SReport 'prohibited-executables' $exe 'Hacking tools outside Programs and Features. Delete after forensics.'
    if ([bool](Get-SOpt 'misc' 'attemptUninstall' $false)) {
        foreach ($m in $hits) {
            if (-not $m.Uninstall -or -not (Confirm-SAction "Uninstall '$($m.Program)' with: $($m.Uninstall) ?")) { continue }
            $prog = $m.Program; $cmd = $m.Uninstall
            if ($cmd -match '(?i)msiexec(\.exe)?\s+/[IX]\s*(\{[0-9A-F-]+\})') { $g = $Matches[2]; Invoke-SChange "Uninstalled '$prog' (MSI $g)" { Start-Process msiexec.exe -ArgumentList '/x', $g, '/qn', '/norestart' -Wait } }
            else { Invoke-SChange "Ran the uninstaller for '$prog' (finish it in its window)" { Start-Process cmd.exe -ArgumentList '/c', $cmd -Wait } }
        }
    }
}

# =====================================================================================================
#  FILES
# =====================================================================================================
function Get-SNonStandardRootFolders {
    $std = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'PerfLogs', 'Users', 'inetpub', '$Recycle.Bin', '$WinREAgent', 'System Volume Information', 'Recovery', 'Boot', 'Documents and Settings', 'Config.Msi', 'MSOCache', 'CP-Server', 'CP-Hardening', 'CP-Quarantine', 'CyberPatriot', 'Intel', 'AMD', 'NVIDIA', 'OneDriveTemp', 'Packages', 'WindowsAzure', 'tmp')
    return @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $std -notcontains $_.Name } | ForEach-Object { $_.FullName })
}

function Invoke-SFiles {
    $pr = $script:S.Config.prohibited
    $odd = @(Get-SNonStandardRootFolders)
    Export-SReport 'unusual-root-folders' @($odd | ForEach-Object { [pscustomobject]@{ Folder = $_ } }) 'Folders at the root of C: that Windows does not create. Check what they hold (shares, tools, loot).'
    $exts = @(@($pr.mediaExtensions) + @($pr.otherExtensions) | Where-Object { $_ } | ForEach-Object { '*' + $_.TrimStart('*') })
    $names = @(@($pr.namePatterns) | Where-Object { $_ })
    $exclude = @('*\AppData\Local\Microsoft\*', '*\AppData\Local\Packages\*', '*\AppData\Local\Temp\*', '*\AppData\Roaming\Microsoft\*', "$env:SystemDrive\Users\Default\*", '*\All Users\*', "$env:SystemDrive\CyberPatriot\*", "$($script:S.OutputPath)\*", "$env:SystemRoot\NTDS\*")
    $roots = @("$env:SystemDrive\Users", "$env:SystemDrive\inetpub", "$env:SystemRoot\Temp") + $odd
    $roots += @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Path -and $_.Name -notin @('SYSVOL', 'NETLOGON') } | ForEach-Object { $_.Path })
    $rows = @()
    foreach ($root in $roots | Sort-Object -Unique) {
        if (-not $root -or -not (Test-Path -LiteralPath $root) -or $root -match '(?i)^[A-Z]:\\?$') { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            $skip = $false; foreach ($e in $exclude) { if ($f.FullName -like $e) { $skip = $true; break } }
            if ($skip) { continue }
            $reason = $null
            foreach ($x in $exts) { if ($f.Name -like $x) { $reason = "extension $x"; break } }
            if (-not $reason) { foreach ($n in $names) { if ($f.Name -like $n) { $reason = "name matches $n"; break } } }
            if ($reason) { $rows += [pscustomobject]@{ File = $f.FullName; Reason = $reason; SizeKB = [math]::Round($f.Length / 1KB, 1); Modified = $f.LastWriteTime } }
        }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('pagefile.sys', 'swapfile.sys', 'hiberfil.sys', 'DumpStack.log.tmp', 'DumpStack.log', 'bootmgr', 'BOOTNXT', 'BOOTSECT.BAK') })) {
        $rows += [pscustomobject]@{ File = $f.FullName; Reason = 'file in the root of the system drive'; SizeKB = [math]::Round($f.Length / 1KB, 1); Modified = $f.LastWriteTime }
    }
    Export-SReport 'prohibited-files' $rows 'Media, credential dumps (.dit/.hiv/.kirbi), password lists. CHECK FORENSIC QUESTIONS FIRST, then delete.'
    if ([string](Get-SOpt 'misc' 'filesAction' 'Report') -eq 'Quarantine' -and $rows.Count) {
        $q = Join-Path $env:SystemDrive 'CP-Quarantine'
        if (Confirm-SAction "Move $($rows.Count) file(s) to $q ? Make sure none is needed for a forensic question.") {
            foreach ($r in $rows) { $src = $r.File; $dst = Join-Path $q ($src -replace '^[A-Za-z]:\\', ''); Invoke-SChange "Moved $src to quarantine" { New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null; Move-Item -LiteralPath $src -Destination $dst -Force } }
        }
    }
}

# =====================================================================================================
#  BEST PRACTICES ANALYZER
# =====================================================================================================
function Invoke-SBpa {
    if (-not [bool](Get-SOpt 'misc' 'runBestPracticesAnalyzer' $true)) { return }
    if (-not (Get-Command Invoke-BpaModel -ErrorAction SilentlyContinue)) { Write-SLog 'Best Practices Analyzer is not available.' INFO; return }
    $rows = @()
    foreach ($m in @(Get-BpaModel -ErrorAction SilentlyContinue)) {
        if ($script:S.DryRun) { Write-SLog "Would run BPA model $($m.Id)" DRYRUN; continue }
        try {
            Invoke-BpaModel -ModelId $m.Id -ErrorAction Stop | Out-Null
            foreach ($r in @(Get-BpaResult -ModelId $m.Id -ErrorAction Stop | Where-Object { $_.Severity -in @('Error', 'Warning') })) {
                $rows += [pscustomobject]@{ Model = $m.Id; Severity = $r.Severity; Category = $r.Category; Title = $r.Title; Problem = $r.Problem; Resolution = $r.Resolution }
            }
            Write-SLog "BPA scanned $($m.Id)." INFO
        }
        catch { Write-SLog "BPA $($m.Id) failed: $($_.Exception.Message)" INFO }
    }
    Export-SReport 'bpa-noncompliant' $rows 'Microsoft''s own server checks. Security-category items are often scored; read each before changing it.'
}

# =====================================================================================================
#  MANUAL CHECKLIST
# =====================================================================================================
function Invoke-SChecklist {
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add("MANUAL CHECKLIST for $env:COMPUTERNAME  ($($script:S.OsCaption))  generated $(Get-Date)")
    $L.Add('Things a script cannot safely decide. Work top to bottom. [ ] = to do.')
    $L.Add('')
    $L.Add('== ALWAYS ==')
    $L.Add('[ ] Read every CSV in the reports folder. Each REPORT/RISK line in SUMMARY.txt is a probable scored item.')
    $L.Add('[ ] Forensic questions answered? (do them BEFORE deleting files/users/tasks).')
    $L.Add('[ ] Server Manager > Manage > Remove Roles and Features: remove roles/features the README does not need (see possible-rogue-roles.csv).')
    $L.Add('[ ] Start Windows Update (Settings or sconfig option 6) and let it install. Update README-required third-party apps.')
    $L.Add('[ ] Programs and Features (appwiz.cpl): uninstall hacking tools, games, remote-access tools (prohibited-software.csv).')
    $L.Add('[ ] Delete prohibited files after forensics (prohibited-files.csv, prohibited-executables.csv).')
    $L.Add('[ ] Task Scheduler: delete malicious tasks the script disabled (scheduled-tasks.csv).')
    $L.Add('[ ] Services (services.msc): look for services with no description / odd paths (services-non-windows.csv).')
    $L.Add('[ ] gpedit.msc: set suspicious local policies to Not Configured (local-gpo-registry-settings.csv).')
    $L.Add('[ ] Check the score after each manual change; undo anything that drops points.')
    $L.Add('[ ] Reboot once near the end (LSA protection, SMB, SCHANNEL, feature removal need it) and re-check the score.')
    if ($script:S.IsDC) {
        $L.Add(''); $L.Add('== DOMAIN CONTROLLER ==')
        $L.Add('[ ] dsa.msc: compare every user and group with the README; check each user''s Member Of tab.')
        $L.Add('[ ] gpmc.msc: open Default Domain Policy and Default Domain Controllers Policy; review Account Policies, Kerberos Policy, User Rights, Security Options, Audit Policy.')
        $L.Add('[ ] gpmc.msc: look for extra GPOs linked to the domain/OUs that weaken security (domain-gpos.html).')
        $L.Add('[ ] dsac.exe > System > Password Settings Container: delete weak fine-grained password policies.')
        $L.Add('[ ] Delete GPP cpassword items found in sysvol-gpp-passwords.csv.')
        $L.Add('[ ] Check AdminSDHolder and OU permissions only if you have time (Delegation of Control on OUs).')
    }
    if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
        $L.Add(''); $L.Add('== IIS (inetmgr) ==')
        $L.Add('[ ] Browse the site FIRST from another browser so you know it works; re-check after changes.')
        $L.Add('[ ] Server node: Authentication, Default Document, Directory Browsing (Disabled), Error Pages, Handler Mappings (only needed ones), HTTP Response Headers (remove X-Powered-By), Logging (enabled), Modules (all Native), Request Filtering, SSL Settings.')
        $L.Add('[ ] Each site: Bindings (only README ones), Basic Settings > physical path + Connect as (not an admin), SSL Settings (Require SSL if HTTPS exists).')
        $L.Add('[ ] Application Pools: identity ApplicationPoolIdentity, not LocalSystem/admin user.')
        $L.Add('[ ] C:\inetpub\wwwroot and site folders: remove web shells (iis-possible-webshells.csv) and unexpected files; NTFS: IUSR/IIS_IUSRS read-only unless uploads are required.')
        $L.Add('[ ] Remove unneeded IIS role services (Server Manager): CGI, WebDAV, FTP, ASP, Basic Auth, Directory Browsing, IIS 6 compatibility if not needed.')
    }
    if (Get-Service ftpsvc -ErrorAction SilentlyContinue) {
        $L.Add(''); $L.Add('== FTP ==')
        $L.Add('[ ] FTP Authentication: Anonymous Disabled, Basic Enabled (unless README allows anonymous).')
        $L.Add('[ ] FTP Authorization Rules: only README users, Write only where needed. FTP User Isolation as README says.')
        $L.Add('[ ] FTP SSL Settings: Require SSL (needs a certificate). FTP Logging enabled.')
    }
    if (Get-Service DNS -ErrorAction SilentlyContinue) {
        $L.Add(''); $L.Add('== DNS (dnsmgmt.msc) ==')
        $L.Add('[ ] Server Properties > Advanced: Secure cache against pollution ON; Root Hints a-m.root-servers.net only; Forwarders as README says; Event Logging All events; Debug Logging on.')
        $L.Add('[ ] Each zone > Properties: Dynamic updates Secure only; Zone Transfers tab: Allow zone transfers OFF (or only to listed servers).')
        $L.Add('[ ] Look through zone records for hijacks (backup\dns-records.csv).')
    }
    if (Get-Service DHCPServer -ErrorAction SilentlyContinue) {
        $L.Add(''); $L.Add('== DHCP (dhcpmgmt.msc) ==')
        $L.Add('[ ] IPv4 Properties > DNS tab: update only if requested by clients; Name Protection on. Audit logging on.')
        $L.Add('[ ] Scope options 003 Router / 006 DNS Servers point to legitimate addresses.')
    }
    if (@(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special }).Count) {
        $L.Add(''); $L.Add('== FILE SHARES (fsmgmt.msc) ==')
        $L.Add('[ ] Each share > Share Permissions: no Everyone/Guests/Anonymous; Full Control only for admins.')
        $L.Add('[ ] Each share folder > Security (NTFS): no Everyone/Users Modify/Full unless the README requires it (shares-ntfs-broad-write.csv).')
        $L.Add('[ ] Share folders: delete prohibited files (after forensics).')
    }
    if (Test-SCritical 'RDP') {
        $L.Add(''); $L.Add('== REMOTE DESKTOP ==')
        $L.Add('[ ] sysdm.cpl > Remote: "Allow connections only from computers running Remote Desktop with Network Level Authentication".')
        $L.Add('[ ] Remote Desktop Users group = README list only.')
    }
    $L.Add(''); $L.Add('== NOT DONE BY THE SCRIPT ON PURPOSE (decide yourself) ==')
    $L.Add('- Disabling anonymous authentication on IIS (breaks public sites).')
    $L.Add('- Removing whole roles (roles.removeUnneededRoles=false by default).')
    $L.Add('- Uninstalling software, deleting files, deleting scheduled tasks (reported only).')
    $L.Add('- Resetting the krbtgt password, enabling the AD Recycle Bin.')
    $file = Join-Path $script:S.OutputPath 'MANUAL-CHECKLIST.txt'
    Set-Content -LiteralPath $file -Value $L -Encoding UTF8
    Write-SLog "Manual checklist written to $file" STEP
}

# =====================================================================================================
#  SUMMARY
# =====================================================================================================
function Write-SSummary {
    $c = $script:S.Counts
    $sum = Join-Path $script:S.OutputPath 'SUMMARY.txt'
    $lines = @("Server-Hardening v$($script:Version) on $env:COMPUTERNAME at $(Get-Date)", ('Changes: {0}  Errors: {1}  Warnings: {2}  Reports: {3}  Risks: {4}' -f [int]$c['CHANGE'], [int]$c['ERROR'], [int]$c['WARN'], [int]$c['REPORT'], [int]$c['RISK']), '', 'FINDINGS THAT NEED YOU (REPORT = review, RISK = probably scored or dangerous):', '') + @($script:S.Findings)
    Set-Content -LiteralPath $sum -Value $lines -Encoding UTF8
    Write-Host ''
    Write-SLog ('Finished. Changes: {0}. Errors: {1}. Warnings: {2}. Reports: {3}. Risks: {4}.' -f [int]$c['CHANGE'], [int]$c['ERROR'], [int]$c['WARN'], [int]$c['REPORT'], [int]$c['RISK']) STEP
    Write-SLog "Summary of findings : $sum" STEP
    Write-SLog "Manual checklist    : $(Join-Path $script:S.OutputPath 'MANUAL-CHECKLIST.txt')" STEP
    Write-SLog "Reports (CSV)       : $($script:S.ReportDir)" STEP
    Write-SLog "Full log            : $($script:S.LogFile)" STEP
    Write-SLog "Backups             : $($script:S.BackupDir)" STEP
    if ($script:S.RebootNeeded) { Write-SLog 'Some changes need a RESTART (LSA protection, SMB driver, SCHANNEL, removed features). Restart when convenient and re-check the score.' WARN }
}

# =====================================================================================================
#  MAIN
# =====================================================================================================
$script:S = Initialize-SContext
if (-not $script:S -or -not $script:S.Config) { exit 1 }

foreach ($n in @($Only) + @($Skip)) {
    if ($n -and -not $script:Steps.Contains($n)) { Write-SLog "Unknown step '$n'. Valid steps: $($script:Steps.Keys -join ', ')" ERROR; exit 1 }
}
if (-not (Confirm-SPreflight)) { Write-SLog 'Cancelled.' WARN; exit 1 }
if (-not $DryRun) { try { Start-Transcript -Path (Join-Path $script:S.OutputPath 'transcript.txt') -Force | Out-Null } catch { } }

foreach ($stepName in $script:Steps.Keys) {
    $run = $true
    if ($Only) { $run = ($Only -contains $stepName) }
    if ($Skip -contains $stepName) { $run = $false }
    if ($stepName -eq 'Backup' -and $Only -and -not ($Only -contains 'Backup')) { $run = $false }
    if (-not $run) { continue }
    Write-SLog "===== $stepName : $($script:Steps[$stepName][1]) =====" STEP
    try { & $script:Steps[$stepName][0] }
    catch { Write-SLog "Step '$stepName' stopped with an error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). The other steps continue." ERROR }
}
Write-SSummary
if (-not $DryRun) { try { Stop-Transcript | Out-Null } catch { } }
