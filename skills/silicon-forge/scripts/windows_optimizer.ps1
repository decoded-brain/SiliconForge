<#
.SYNOPSIS
    SiliconForge Architecture-, Network- & Workload-Aware Windows Optimization Engine (v1.0.7).

.DESCRIPTION
    Idempotent, fail-closed, transactional Windows 10/11 optimizer compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Modes:
      - DryRun (Default): 100% read-only reconnaissance and structured diff plan with technical rationale.
      - Apply: Creates a System Restore Point, wraps all mutations inside transactional try/finally
        manifest persistence (recording rollback entries ONLY after each mutation succeeds and logging
        kernel-protected keys such as ucpd.sys Dsh in SkippedOrProtected), auto-generates an
        AST-verified Rollback-SiliconForge.ps1, and applies profile-gated OS + NIC/NDIS/TCP optimizations.
      - Rollback: Restores exact prior registry, service, MMAgent, multi-scheme power plan, fsutil
        (DisableLastAccess & 8dot3name), netsh/NetOffload TCP/NDIS, NIC bindings/WDF power, NetBIOS,
        PnP dGPU HDA, Defender, and WMI USB power states from state_backup_<timestamp>.json.
      - GenerateModeSwitcher: Emits a zero-reboot Switch-PcMode.ps1 (Work / Trading <-> Gaming toggle)
        with dynamic Ultimate Performance GUID discovery, preserving VBS/HVCI when Riot Vanguard is installed.

.PARAMETER Mode
    DryRun (default, read-only), Apply, Rollback, or GenerateModeSwitcher.

.PARAMETER Profile
    CompetitiveGaming, LowLatencyTrading, HybridDevGaming, ContentAI, or QuietWorkstation.
    Auto-selects from live hardware/workload recon if omitted.

.PARAMETER NicItrMode
    NIC Interrupt Moderation tier on low-latency profiles: Disabled (default, ITR='0', TxIntDelay='0'),
    Minimal (ITR='32', TxIntDelay='4' for 2.5-10 Gbps bulk-download + trading hosts), or Keep.

.PARAMETER DisableUnusedGpuHda
    Opt-in switch: disables discrete-GPU PCI High Definition Audio controllers ONLY when verified to
    have 0 active child AudioEndpoint render/capture devices (recorded in JSON manifest for Rollback).

.PARAMETER PreserveWakeOnLan
    Preserves NIC Wake-on-LAN / PME / ARP-NS sleep offload properties while applying low-latency NIC tuning.

.PARAMETER BackupPath
    Path to state_backup_<timestamp>.json (or backup directory) for -Mode Rollback.

.PARAMETER OutputDir
    Target directory for backups, Rollback-SiliconForge.ps1, or Switch-PcMode.ps1.

.PARAMETER Json
    Emit structured JSON output in -Mode DryRun or -Mode GenerateModeSwitcher.

.NOTES
    Power indices come from PowrProf, not localized powercfg output. Apply honors plan
    skips and requires all requested indices to be readable before changing a setting.
    Rollback validates and restores each backed-up side independently.
#>
[CmdletBinding()]
param(
    [ValidateSet('DryRun', 'Apply', 'Rollback', 'GenerateModeSwitcher')]
    [string]$Mode = 'DryRun',

    [ValidateSet('CompetitiveGaming', 'LowLatencyTrading', 'HybridDevGaming', 'ContentAI', 'QuietWorkstation')]
    [string]$Profile = 'HybridDevGaming',

    [Alias('NicInterruptMode')]
    [ValidateSet('Disabled', 'Off', 'Minimal', 'Keep')]
    [string]$NicItrMode = 'Disabled',

    [switch]$DisableUnusedGpuHda,

    [switch]$PreserveWakeOnLan,

    [string]$BackupPath = '',

    [string]$OutputDir = '',

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
if ($NicItrMode -eq 'Off') { $NicItrMode = 'Disabled' }

# ==============================================================================
# 1. HARDCODED PROTECTED INVARIANTS & HARMFUL ANTI-EXAMPLE BLOCKS
# ==============================================================================
# Note: 'bthserv' is protected conditionally via Test-ProtectedService when Bluetooth radio PnP hardware exists.
$script:ProtectedServices = @(
    'W32Time',
    'UsoSvc',
    'PcaSvc',
    'DPS',
    'WinDefend',
    'MDCoreSvc',
    'SecurityHealthService',
    'XboxGipSvc',
    'BcastDVRUserService',
    'GamingServices',
    'GamingServicesNet',
    'NVDisplay.ContainerLocalSystem',
    'vgk',
    'vgc',
    'BEService',
    'EasyAntiCheat_EOS',
    'EAAntiCheatService',
    'Audiosrv',
    'AudioEndpointBuilder',
    'BFE',
    'mpssvc',
    'Dhcp',
    'Dnscache',
    'WslService',
    'vmcompute',
    'vmms',
    'hns'
)

$script:ProtectedTaskPatterns = @(
    'ScheduledDefrag',
    'Time Synchronization',
    'MSIAfterburner'
)

$script:ForbiddenRegPathPatterns = @(
    'Control\\DeviceGuard',
    'Control\\CI\\Config',
    'Services\\RwDrv',
    'Services\\msisadrv',
    'Schedule\\Maintenance',
    'Control\\PriorityControl',
    'Session Manager\\Memory Management\\PagingFiles',
    'Session Manager\\Memory Management\\FeatureSettingsOverride',
    'CapabilityAccessManager\\ConsentStore\\(radios|bluetooth|usb|humanInterfaceDevice|microphone)',
    'LocationAndSensors'
)

$script:PowerSaverGuid    = 'a1841308-3541-4fab-bc81-f71556f20b4a'
$script:BalancedGuid      = '381b4222-f694-41f0-9685-ff5bb260df2e'
$script:HighPerfGuid      = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$script:UltimatePerfGuid  = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
$script:BestPerfOverlay   = 'ded574b5-45a0-4f42-8737-46345c09c238'

$script:SubProcessor      = '54533251-82be-4824-96c1-47b60b740d00'
$script:GuidCpMinCores0   = '0cc5b647-c1df-4637-891a-dec35c318583'
$script:GuidCpMinCores1   = '0cc5b647-c1df-4637-891a-dec35c318584'
$script:GuidShortSched    = 'bae08b81-2d5e-4688-ad6a-13243356654b'
$script:GuidIdleDisable   = '5d76a2ca-e8c0-402f-a133-2158492d58ad'

$script:SubPciExpress     = '501a4d13-42af-4429-9fd1-a8218c268e20'
$script:GuidAspm          = 'ee12f906-d277-404b-b6da-e5fa1a576df5'

$script:SubUsb            = '2a737441-1930-4402-8d77-b2bebba308a3'
$script:GuidUsbSuspend    = '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
$script:GuidUsb3Lpm       = 'd4e98f31-5ffe-4ce1-be31-1b38b384c009'
$script:GuidHubTimeout    = '0853a681-27c8-4100-a2fd-82013e970683'

$script:SubDisk           = '0012ee47-9041-4b5d-9b77-535fba8b1442'
$script:GuidDiskIdle      = '6738e2c4-e8a5-4a42-b16a-e040e769756e'

$script:SubSleep          = '238c9fa8-0aad-41ed-83f4-97be242c8f20'
$script:GuidStandbyIdle   = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'
$script:GuidHybridSleep   = '94ac6d29-73ce-41a6-809f-6363ba21b47e'
$script:GuidHibernateIdle = '9d7815a6-7ee4-497e-8888-515a05f02364'

$script:SubWireless       = '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'
$script:GuidWirelessSave  = '12bbebe6-58d6-4636-95bb-3217ef867c1a'

# Note: SUB_VIDEO (7516b95f-f776-4464-8c53-06167f40cc99) is deliberately NEVER locked to 0 so OLED/monitors can sleep safely.

# ==============================================================================
# 2. HELPER UTILITIES & CODE-LEVEL ANTI-EXAMPLE GUARDS
# ==============================================================================
function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-ForbiddenRegistryTarget {
    param([string]$Path, [string]$Name, $ProposedValue, [string]$CpuClass)
    foreach ($pat in $script:ForbiddenRegPathPatterns) {
        if ($Path -match $pat) { return $true }
    }
    # Block writing AppPrivacy policies (e.g. LetAppsRunInBackground=2), while permitting $RemoveRegTracked ($null ProposedValue) to clear hard-deny on X3D
    if ($Path -match 'Policies\\Microsoft\\Windows\\AppPrivacy' -and $null -ne $ProposedValue) {
        return $true
    }
    if ($Name -in @(
        'Win32PrioritySeparation',
        'FeatureSettingsOverride',
        'FeatureSettingsOverrideMask',
        'PagingFiles',
        'DisableSensors',
        'PowerThrottlingOff',
        'VulnerableDriverBlocklistEnable',
        'MaintenanceDisabled',
        'CacheIsPowerProtected',
        'DisableDynamicPstate',
        'SaveZoneInformation'
    )) {
        return $true
    }
    # Block GameBarPresenceWriter disablement (breaks foreground game detection & Dual-CCD X3D CCD1 parking)
    if ($Path -match 'PresenceServer\.Internal\.PresenceWriter|GameBarPresenceWriter' -and $Name -eq 'ActivationType' -and $null -ne $ProposedValue -and "$ProposedValue" -eq '0') {
        return $true
    }
    if ($CpuClass -eq 'dual_ccd_x3d') {
        if ($Name -in @('GameDVR_Enabled', 'AllowGameDVR', 'AppCaptureEnabled', 'AutoGameModeEnabled', 'AllowAutoGameMode') -and $null -ne $ProposedValue -and "$ProposedValue" -eq '0') {
            return $true
        }
        if ($Path -match 'BackgroundAccessApplications\\Microsoft\.XboxGamingOverlay' -and $Name -in @('Disabled', 'DisabledByUser') -and $null -ne $ProposedValue -and "$ProposedValue" -eq '1') {
            return $true
        }
        if ($Path -match 'Services\\(amd3dvcache|amd3dvcacheSvc|AmdAppCompat|AmdAppCompatSvc|AmdPpkg|AmdPpkgSvc|BcastDVRUserService)(\\|$)' -and $Name -eq 'Start' -and $null -ne $ProposedValue -and "$ProposedValue" -eq '4') {
            return $true
        }
        if ($Path -match 'Policies\\Microsoft\\Windows\\AppPrivacy' -and $Name -eq 'LetAppsRunInBackground' -and $null -ne $ProposedValue -and "$ProposedValue" -eq '2') {
            return $true
        }
    }
    # Block inverted Intel RTD3 *IdleRestriction='0' trap ('0' lets NIC sleep every 5s; must be '1')
    if ($Name -eq '*IdleRestriction' -and "$ProposedValue" -eq '0') {
        return $true
    }
    # Block NIC *ReceiveBuffers < 512 (causes RX DMA ring drops and +40-300 ms TCP HoL-blocking stalls)
    if ($Name -eq '*ReceiveBuffers' -and ("$ProposedValue" -match '^\d+$') -and ([int]"$ProposedValue" -lt 512)) {
        return $true
    }
    # Block disabling hardware TCP/UDP/IP Checksum Offload (inline zero-latency MAC calculation & RSS hashing dependency)
    if ($Name -match '^\*(TCP|UDP|IP)ChecksumOffload' -and "$ProposedValue" -eq '0') {
        return $true
    }
    return $false
}

function Test-ForbiddenNetworkSetting {
    param([string]$SettingName, [string]$ProposedValue)
    $sn = "$SettingName".Trim().ToLowerInvariant()
    $pv = "$ProposedValue".Trim().ToLowerInvariant()
    if ($sn -in @('rss', 'receivesidescaling') -and $pv -in @('disabled', '0', 'false')) {
        return $true
    }
    if ($sn -in @('autotuninglevel', 'autotuninglevellocal') -and $pv -in @('disabled', 'highlyrestricted', 'restricted')) {
        return $true
    }
    return $false
}

function Test-ForbiddenNicUnbind {
    param([string]$ComponentId)
    # Never unbind QoS Packet Scheduler (ms_pacer) or core IPv4/IPv6 stacks
    return ("$ComponentId".Trim().ToLowerInvariant() -in @('ms_pacer', 'ms_tcpip', 'ms_tcpip6'))
}

function Test-ForbiddenFsutilCommand {
    param([string[]]$Arguments)
    $joined = ($Arguments -join ' ').ToLowerInvariant()
    # HARD BLOCK: fsutil 8dot3name strip on a live installed OS corrupts MSI/UninstallString short paths
    return ($joined -match '8dot3name\s+strip')
}

function Test-ForbiddenDriverOrBinaryAction {
    param([string]$TargetPathOrDriver)
    $tp = "$TargetPathOrDriver".Trim()
    # HARD BLOCK: BYOVD RwDrv.sys / XHCI-IMOD MMIO tools and NSudo .exee / .dlll system binary corruption
    if ($tp -match '(?i)(RwDrv\.sys|Rw\.exe|XHCI-IMOD|\.(exee|dlll)$)') {
        return $true
    }
    return $false
}

function Test-ProtectedService {
    param([string]$ServiceName, [string]$CpuClass, [bool]$RapidActive, [bool]$BluetoothPresent = $true)
    if ($script:ProtectedServices -contains $ServiceName) { return $true }
    if ($ServiceName -like 'BcastDVRUserService*') { return $true }
    if ($BluetoothPresent -and $ServiceName -eq 'bthserv') { return $true }
    if ($CpuClass -eq 'dual_ccd_x3d' -and $ServiceName -in @('amd3dvcacheSvc', 'AmdAppCompatSvc', 'AmdPpkgSvc', 'BcastDVRUserService')) {
        return $true
    }
    if ($RapidActive -and $ServiceName -in @('SamsungRapidSvc', 'SamsungMagicianSVC')) {
        return $true
    }
    return $false
}

function Get-RegValueSafe {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Kind = $null }
    }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.GetValueNames() -contains $Name) {
            $val  = $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
            $kind = $item.GetValueKind($Name).ToString()
            return [pscustomobject]@{ Exists = $true; Value = $val; Kind = $kind }
        }
    } catch {}
    return [pscustomobject]@{ Exists = $false; Value = $null; Kind = $null }
}

function Get-InstalledPowerSchemes {
    $schemes = @()
    $lines = @(& powercfg.exe /list 2>$null)
    foreach ($ln in $lines) {
        if ($ln -match '([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})\s*\(([^)]+)\)(\s*\*)?') {
            $g = $Matches[1].ToLowerInvariant()
            $n = $Matches[2].Trim()
            $act = [bool]$Matches[3]
            $isSaver = ($g -eq $script:PowerSaverGuid) -or ($n -match '(?i)Power\s*saver|\u042D\u043A\u043E\u043D\u043E\u043C')
            $isUlt   = ($g -eq $script:UltimatePerfGuid) -or ($n -match '(?i)Ultimate\s*Performance|\u041C\u0430\u043A\u0441\u0438\u043C.*\u043F\u0440\u043E\u0438\u0437\u0432\u043E\u0434')
            $schemes += [pscustomobject]@{
                Guid          = $g
                Name          = $n
                IsActive      = $act
                IsPowerSaver  = $isSaver
                IsUltimate    = $isUlt
            }
        }
    }
    return $schemes
}

function Get-PowerProfileApi {
    if (-not ('SiliconForge.PowerProfile' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace SiliconForge {
    public static class PowerProfile {
        [DllImport("powrprof.dll", ExactSpelling = true)]
        private static extern uint PowerGetActiveScheme(IntPtr root, out IntPtr scheme);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        public static Guid ActiveScheme() {
            IntPtr scheme;
            if (PowerGetActiveScheme(IntPtr.Zero, out scheme) != 0 || scheme == IntPtr.Zero)
                return Guid.Empty;
            try {
                return (Guid)Marshal.PtrToStructure(scheme, typeof(Guid));
            } finally {
                LocalFree(scheme);
            }
        }

        [DllImport("powrprof.dll", ExactSpelling = true)]
        public static extern uint PowerReadACValueIndex(IntPtr root, ref Guid scheme,
            ref Guid subgroup, ref Guid setting, out uint index);
        [DllImport("powrprof.dll", ExactSpelling = true)]
        public static extern uint PowerReadDCValueIndex(IntPtr root, ref Guid scheme,
            ref Guid subgroup, ref Guid setting, out uint index);
    }
}
'@
    }
    return [SiliconForge.PowerProfile]
}

function Get-PowerSettingIndices {
    param([string]$SubGroupGuid, [string]$SettingGuid, [string]$SchemeGuid = 'SCHEME_CURRENT')
    # A truncated /qh listing can end in range metadata. Never infer indices from text.
    $result = [pscustomobject]@{ SchemeGuid = $null; AC = $null; DC = $null }
    try {
        $sub = [guid]$SubGroupGuid
        $setting = [guid]$SettingGuid
        $api = Get-PowerProfileApi
        # Pin both reads (and any subsequent write) to the same concrete scheme.
        $scheme = if ($SchemeGuid -eq 'SCHEME_CURRENT') { $api::ActiveScheme() } else { [guid]$SchemeGuid }
        if ($scheme -eq [guid]::Empty -or $sub -eq [guid]::Empty -or $setting -eq [guid]::Empty) { return $result }
        $result.SchemeGuid = $scheme.ToString()
    } catch {
        Write-Verbose "Cannot resolve power setting $SchemeGuid/${SettingGuid}: $($_.Exception.Message)"
        return $result
    }
    try {
        [uint32]$ac = 0
        if ($api::PowerReadACValueIndex([IntPtr]::Zero, [ref]$scheme, [ref]$sub, [ref]$setting, [ref]$ac) -eq 0) {
            $result.AC = $ac
        }
    } catch {
        Write-Verbose "Cannot read AC index $SchemeGuid/${SettingGuid}: $($_.Exception.Message)"
    }
    try {
        [uint32]$dc = 0
        if ($api::PowerReadDCValueIndex([IntPtr]::Zero, [ref]$scheme, [ref]$sub, [ref]$setting, [ref]$dc) -eq 0) {
            $result.DC = $dc
        }
    } catch {
        Write-Verbose "Cannot read DC index $SchemeGuid/${SettingGuid}: $($_.Exception.Message)"
    }
    return $result
}

function Set-PowerValueIndex {
    param([guid]$Scheme, [guid]$SubGroup, [guid]$Setting, [ValidateSet('AC','DC')][string]$Side, [uint32]$Value)
    $option = if ($Side -eq 'AC') { '/setacvalueindex' } else { '/setdcvalueindex' }
    & powercfg.exe $option $Scheme $SubGroup $Setting $Value 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "powercfg $option exited with $LASTEXITCODE" }
}

function Get-DesktopPowerSettings {
    # A null target leaves the battery index alone.
    @{ Sub = $script:SubPciExpress; Set = $script:GuidAspm; Name = 'ASPM'; DC = $null }
    @{ Sub = $script:SubUsb;        Set = $script:GuidUsbSuspend; Name = 'USB_Suspend'; DC = 0 }
    @{ Sub = $script:SubUsb;        Set = $script:GuidUsb3Lpm; Name = 'USB3_LPM'; DC = 0 }
    @{ Sub = $script:SubUsb;        Set = $script:GuidHubTimeout; Name = 'USB_HubTimeout'; DC = 0 }
    @{ Sub = $script:SubDisk;       Set = $script:GuidDiskIdle; Name = 'Disk_Idle'; DC = $null }
    @{ Sub = $script:SubSleep;      Set = $script:GuidStandbyIdle; Name = 'Standby_Idle'; DC = $null }
    @{ Sub = $script:SubSleep;      Set = $script:GuidHybridSleep; Name = 'Hybrid_Sleep'; DC = $null }
    @{ Sub = $script:SubSleep;      Set = $script:GuidHibernateIdle; Name = 'Hibernate_Idle'; DC = $null }
    @{ Sub = $script:SubWireless;   Set = $script:GuidWirelessSave; Name = 'Wireless_Save'; DC = $null }
    @{ Sub = $script:SubProcessor;  Set = $script:GuidIdleDisable; Name = 'IDLEDISABLE_Guard'; DC = 0 }
}

function Get-NetshDynamicPortRange {
    param([string]$ProtoFamily, [string]$Transport)
    $raw = (& netsh.exe int $ProtoFamily show dynamicport $Transport 2>$null) -join "`n"
    $start = $null
    $num   = $null
    if ($raw -match ':\s*(\d+)[\r\n]+[^:]+:\s*(\d+)') {
        $start = [int]$Matches[1]
        $num   = [int]$Matches[2]
    }
    return [pscustomobject]@{ Start = $start; Num = $num }
}

function Test-PowerShellAstClean {
    param([string]$ScriptFile)
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($ScriptFile, [ref]$tokens, [ref]$errors)
    return @($errors)
}

# ==============================================================================
# 3. READ-ONLY HARDWARE, NETWORK, NIC & WORKLOAD RECONNAISSANCE
# ==============================================================================
function Get-NetworkAndNicTargets {
    $offload = Get-NetOffloadGlobalSetting -ErrorAction SilentlyContinue
    $tcpInet = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
    $autoTune = if ($tcpInet -and $null -ne $tcpInet.AutoTuningLevelLocal) { "$($tcpInet.AutoTuningLevelLocal)" } else { 'Normal' }
    $rscGlob  = if ($offload -and $null -ne $offload.ReceiveSegmentCoalescing) { "$($offload.ReceiveSegmentCoalescing)" } else { 'Enabled' }
    $rssGlob  = if ($offload -and $null -ne $offload.ReceiveSideScaling) { "$($offload.ReceiveSideScaling)" } else { 'Enabled' }
    $pcfGlob  = if ($offload -and $null -ne $offload.PacketCoalescingFilter) { "$($offload.PacketCoalescingFilter)" } else { 'Enabled' }

    $ndisRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    $ndisByGuid = @{}
    if (Test-Path -LiteralPath $ndisRoot) {
        foreach ($sub in @(Get-ChildItem -LiteralPath $ndisRoot -ErrorAction SilentlyContinue)) {
            if ($sub.PSChildName -notmatch '^\d{4}$') { continue }
            $it = Get-Item -LiteralPath $sub.PSPath -ErrorAction SilentlyContinue
            if (-not $it) { continue }
            $vNames = @($it.GetValueNames())
            if ($vNames -contains 'NetCfgInstanceId') {
                $ncId = "$($it.GetValue('NetCfgInstanceId'))".ToUpperInvariant()
                if ($ncId) {
                    $ndisByGuid[$ncId] = [pscustomobject]@{
                        SubkeyName = $sub.PSChildName
                        RegPath    = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\$($sub.PSChildName)"
                        Item       = $it
                        ValueNames = $vNames
                    }
                }
            }
        }
    }

    $physNics = @()
    $vpnInterfaces = @()

    foreach ($nic in @(Get-NetAdapter -IncludeHidden:$false -ErrorAction SilentlyContinue)) {
        $nName = "$($nic.Name)"
        $nDesc = "$($nic.InterfaceDescription)"
        $nGuid = "$($nic.InterfaceGuid)".ToUpperInvariant()
        $nPnp  = "$($nic.PnPDeviceID)"
        $nMed  = "$($nic.PhysicalMediaType)"
        $nVirt = [bool]$nic.Virtual
        $isUp  = ("$($nic.Status)" -eq 'Up')

        $isVpn = ($nDesc -match 'WireGuard|Wintun|TAP-Windows|OpenVPN|Tun|NordLynx') -or ($nPnp -match 'WireGuard|WINTUN|tap0901')
        $isWifi = (-not $isVpn) -and (($nMed -match '802\.11|Wireless|Native 802\.11') -or ($nDesc -match 'Wi-Fi|Wireless LAN|802\.11'))
        $isPhysEth = (-not $isVpn) -and (-not $isWifi) -and (-not $nVirt) -and $isUp -and (
            ($nMed -eq '802.3') -or ($nPnp -match '^PCI\\' -and $nDesc -notmatch 'Xbox Wireless|Bluetooth')
        )

        if ($isVpn -and $isUp) {
            $vpnTcpPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$nGuid"
            $vpnInterfaces += [pscustomobject]@{
                Name       = $nName
                Guid       = $nGuid
                TcpRegPath = $vpnTcpPath
                AckFreq    = (Get-RegValueSafe -Path $vpnTcpPath -Name 'TcpAckFrequency').Value
                NoDelay    = (Get-RegValueSafe -Path $vpnTcpPath -Name 'TCPNoDelay').Value
                DelAck     = (Get-RegValueSafe -Path $vpnTcpPath -Name 'TcpDelAckTicks').Value
            }
            continue
        }

        if (-not $isPhysEth) { continue }

        $clsPath = ''
        $valNames = @()
        $ndiParamNames = @()
        $rxMax = 2048
        $isIntelE2fn = ($nDesc -match 'Intel.*(I225|I226)|Killer\s+E3100') -or ($nPnp -match 'VEN_8086&DEV_(15F2|15F3|125B|125C|125D|3102)')
        $isIntelNic  = $isIntelE2fn -or ($nDesc -match '^Intel') -or ($nPnp -match '^PCI\\VEN_8086')
        $curProps = @{}
        $curKinds = @{}

        if ($ndisByGuid.ContainsKey($nGuid)) {
            $nd = $ndisByGuid[$nGuid]
            $clsPath  = $nd.RegPath
            $valNames = $nd.ValueNames
            foreach ($vn in $valNames) {
                try {
                    $curProps[$vn] = $nd.Item.GetValue($vn, $null, 'DoNotExpandEnvironmentNames')
                    $curKinds[$vn] = $nd.Item.GetValueKind($vn).ToString()
                } catch {}
            }
            $ndiParamsPath = Join-Path $clsPath 'Ndi\Params'
            if (Test-Path -LiteralPath $ndiParamsPath) {
                $ndiParamNames = @(Get-ChildItem -LiteralPath $ndiParamsPath -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
                $rxParamKey = Join-Path $ndiParamsPath '*ReceiveBuffers'
                if (Test-Path -LiteralPath $rxParamKey) {
                    $maxStr = (Get-RegValueSafe -Path $rxParamKey -Name 'max').Value
                    if ($maxStr -and "$maxStr" -match '^\d+$') {
                        $rxMax = [int]"$maxStr"
                    }
                }
            }
        }

        $wdfPath = if ($nPnp) { "HKLM:\SYSTEM\CurrentControlSet\Enum\$nPnp\Device Parameters\WDF" } else { '' }
        $wdfExists = ($wdfPath -and (Test-Path -LiteralPath $wdfPath))
        $wdfIdle = if ($wdfExists) { (Get-RegValueSafe -Path $wdfPath -Name 'IdleInWorkingState').Value } else { $null }

        $tcpIfPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$nGuid"
        $netbtPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_$nGuid"

        $enabledL2Discovery = @()
        $pacerEnabled = $true
        foreach ($b in @(Get-NetAdapterBinding -Name $nName -ErrorAction SilentlyContinue)) {
            if ($b.ComponentID -in @('ms_lldp', 'ms_lltdio', 'ms_rspndr') -and $b.Enabled) {
                $enabledL2Discovery += "$($b.ComponentID)"
            } elseif ($b.ComponentID -eq 'ms_pacer') {
                $pacerEnabled = [bool]$b.Enabled
            }
        }

        $physNics += [pscustomobject]@{
            Name               = $nName
            Description        = $nDesc
            Guid               = $nGuid
            PnpDeviceId        = $nPnp
            LinkSpeed          = "$($nic.LinkSpeed)"
            ClassRegPath       = $clsPath
            ExistingNames      = $valNames
            NdiParamNames      = $ndiParamNames
            CurrentProps       = $curProps
            CurrentKinds       = $curKinds
            IsIntelNic         = $isIntelNic
            IsIntelE2fn        = $isIntelE2fn
            MaxReceiveBuffers  = $rxMax
            WdfRegPath         = $wdfPath
            WdfKeyExists       = $wdfExists
            WdfIdleState       = $wdfIdle
            TcpRegPath         = $tcpIfPath
            AckFreq            = (Get-RegValueSafe -Path $tcpIfPath -Name 'TcpAckFrequency').Value
            NoDelay            = (Get-RegValueSafe -Path $tcpIfPath -Name 'TCPNoDelay').Value
            DelAck             = (Get-RegValueSafe -Path $tcpIfPath -Name 'TcpDelAckTicks').Value
            NetbtRegPath       = $netbtPath
            NetbiosOptions     = (Get-RegValueSafe -Path $netbtPath -Name 'NetbiosOptions').Value
            EnabledL2Discovery = $enabledL2Discovery
            PacerEnabled       = $pacerEnabled
        }
    }

    return [pscustomobject]@{
        GlobalRsc       = $rscGlob
        GlobalRss       = $rssGlob
        GlobalPcf       = $pcfGlob
        AutoTuningLevel = $autoTune
        PhysicalNics    = $physNics
        ActiveVpns      = $vpnInterfaces
    }
}

function Get-NicDesiredMutations {
    param([pscustomobject]$Nic, [string]$ItrMode, [bool]$KeepWol)
    $mutations = New-Object 'System.Collections.Generic.List[object]'
    if (-not $Nic.ClassRegPath) { return $mutations.ToArray() }

    $HasKeyOrParam = {
        param([string]$KeyName, [bool]$AllowHiddenIntel = $false)
        if ($Nic.ExistingNames -contains $KeyName) { return $true }
        if ($Nic.NdiParamNames -contains $KeyName) { return $true }
        if ($AllowHiddenIntel -and $Nic.IsIntelE2fn) { return $true }
        return $false
    }

    $AddNicMut = {
        param([string]$KeyName, $TargetVal, [string]$DefaultKind)
        $kind = if ($Nic.CurrentKinds.ContainsKey($KeyName) -and $Nic.CurrentKinds[$KeyName]) {
            "$($Nic.CurrentKinds[$KeyName])"
        } else {
            $DefaultKind
        }
        $finalVal = if ($kind -eq 'DWord') { [int]$TargetVal } else { "$TargetVal" }
        $curVal = if ($Nic.CurrentProps.ContainsKey($KeyName)) { $Nic.CurrentProps[$KeyName] } else { $null }
        $needs = ($null -eq $curVal) -or ("$curVal" -ne "$finalVal")
        $mutations.Add([pscustomobject]@{
            Path        = $Nic.ClassRegPath
            Name        = $KeyName
            CurrentVal  = $curVal
            TargetVal   = $finalVal
            Kind        = $kind
            NeedsChange = $needs
        })
    }

    # 1. Interrupt Moderation, ITR & TxIntDelay
    if ($ItrMode -ne 'Keep') {
        $imTarget = if ($ItrMode -eq 'Disabled') { '0' } else { '1' }
        if (& $HasKeyOrParam '*InterruptModeration' $true) { & $AddNicMut '*InterruptModeration' $imTarget 'String' }
        if ($Nic.IsIntelNic -or (& $HasKeyOrParam 'ITR' $false)) {
            $itrTarget = if ($ItrMode -eq 'Disabled') { '0' } else { '32' }
            & $AddNicMut 'ITR' $itrTarget 'String'
        }
        if ($Nic.IsIntelNic -or (& $HasKeyOrParam 'TxIntDelay' $false)) {
            $txdTarget = if ($ItrMode -eq 'Disabled') { '0' } else { '4' }
            & $AddNicMut 'TxIntDelay' $txdTarget 'String'
        }
    }

    # 2. RX/TX Descriptor Rings & Coalescing/Offload Hygiene
    if (& $HasKeyOrParam '*ReceiveBuffers' $true) {
        $rxTarget = [math]::Max(1024, [math]::Min(2048, [int]$Nic.MaxReceiveBuffers))
        & $AddNicMut '*ReceiveBuffers' "$rxTarget" 'String'
    }
    if (& $HasKeyOrParam '*TransmitBuffers' $true) {
        $curTx = if ($Nic.CurrentProps.ContainsKey('*TransmitBuffers') -and "$($Nic.CurrentProps['*TransmitBuffers'])" -match '^\d+$') { [int]"$($Nic.CurrentProps['*TransmitBuffers'])" } else { 0 }
        if ($curTx -lt 1024) { & $AddNicMut '*TransmitBuffers' '1024' 'String' }
    }
    foreach ($offKey in @('*LsoV2IPv4', '*LsoV2IPv6', '*FlowControl', '*EEE')) {
        if (& $HasKeyOrParam $offKey $false) { & $AddNicMut $offKey '0' 'String' }
    }
    if (& $HasKeyOrParam 'DMACoalescing' $true) { & $AddNicMut 'DMACoalescing' '0' 'String' }

    # 3. RTD3 & Modern Standby D0 Power Lockdown (*IdleRestriction='1' restricts/blocks 5s RTD3 chip sleep!)
    if ($Nic.IsIntelNic -and (& $HasKeyOrParam '*IdleRestriction' $true)) {
        & $AddNicMut '*IdleRestriction' '1' 'String'
    }
    foreach ($pmKey in @('*SelectiveSuspend', '*DeviceSleepOnDisconnect')) {
        if (& $HasKeyOrParam $pmKey $false) { & $AddNicMut $pmKey '0' 'String' }
    }
    if (& $HasKeyOrParam 'EnableModernStandby' $true) { & $AddNicMut 'EnableModernStandby' '0' 'String' }

    if (-not $KeepWol) {
        foreach ($wolKey in @('*ModernStandbyWoLMagicPacket', '*WakeOnMagicPacket', '*WakeOnPattern', 'WakeOnMagicPacketFromS5', 'WakeOnLink', '*PMARPOffload', '*PMNSOffload')) {
            if (& $HasKeyOrParam $wolKey $false) { & $AddNicMut $wolKey '0' 'String' }
        }
        if (& $HasKeyOrParam 'EnablePME' $true) { & $AddNicMut 'EnablePME' '0' 'String' }
    }

    $pnpTarget = if ($KeepWol) { 32 } else { 56 }
    & $AddNicMut 'PnPCapabilities' $pnpTarget 'DWord'

    return $mutations.ToArray()
}

function Get-UnusedGpuHdaTargets {
    $unused = @()
    $dgpuBuses = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($disp in @(Get-PnpDevice -PresentOnly -Class 'Display' -ErrorAction SilentlyContinue)) {
        if ($disp.InstanceId -notmatch '^PCI\\VEN_(10DE|1002|8086)&') { continue }
        if ("$($disp.FriendlyName)" -match '(?i)Radeon\(TM\)\s+Graphics|UHD\s+Graphics|Iris') { continue }
        $bp = Get-PnpDeviceProperty -InstanceId $disp.InstanceId -KeyName 'DEVPKEY_Device_BusNumber' -ErrorAction SilentlyContinue
        if ($bp -and $bp.PSObject.Properties['Data'] -and $null -ne $bp.Data) {
            [void]$dgpuBuses.Add([int]$bp.Data)
        }
    }

    foreach ($hda in @(Get-PnpDevice -PresentOnly -Class 'System' -ErrorAction SilentlyContinue)) {
        if ("$($hda.Status)" -ne 'OK') { continue }
        if ($hda.InstanceId -notmatch '^PCI\\VEN_(10DE|1002|8086)&') { continue }
        if ("$($hda.FriendlyName)" -ne 'High Definition Audio Controller') { continue }

        $bp = Get-PnpDeviceProperty -InstanceId $hda.InstanceId -KeyName 'DEVPKEY_Device_BusNumber' -ErrorAction SilentlyContinue
        $busNum = if ($bp -and $bp.PSObject.Properties['Data'] -and $null -ne $bp.Data) { [int]$bp.Data } else { -1 }
        $isDgpuBus = ($dgpuBuses.Contains($busNum)) -or ($hda.InstanceId -match '^PCI\\VEN_10DE&')
        if (-not $isDgpuBus) { continue }

        # BFS over DEVPKEY_Device_Children to verify 0 active child AudioEndpoint nodes
        $queue = New-Object 'System.Collections.Generic.Queue[string]'
        $queue.Enqueue("$($hda.InstanceId)")
        $activeEndpoints = 0
        $visited = 0
        while ($queue.Count -gt 0 -and $visited -lt 64) {
            $curId = $queue.Dequeue()
            $visited++
            $chProp = Get-PnpDeviceProperty -InstanceId $curId -KeyName 'DEVPKEY_Device_Children' -ErrorAction SilentlyContinue
            if ($chProp -and $chProp.PSObject.Properties['Data'] -and $null -ne $chProp.Data) {
                foreach ($childId in @($chProp.Data)) {
                    $queue.Enqueue("$childId")
                    $childDev = Get-PnpDevice -InstanceId "$childId" -ErrorAction SilentlyContinue
                    if ($childDev -and "$($childDev.Status)" -eq 'OK' -and ("$($childDev.Class)" -eq 'AudioEndpoint' -or "$childId" -match '^SWD\\MMDEVAPI\\')) {
                        $activeEndpoints++
                    }
                }
            }
        }

        if ($activeEndpoints -eq 0) {
            $unused += [pscustomobject]@{
                InstanceId          = "$($hda.InstanceId)"
                FriendlyName        = "$($hda.FriendlyName)"
                PciBusNumber        = $busNum
                ActiveAudioChildren = 0
            }
        }
    }
    return $unused
}

function Get-LiveSystemContext {
    $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $os  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)

    $cpuName  = if ($cpu) { "$($cpu.Name)".Trim() } else { '' }
    $cpuMfg   = if ($cpu) { "$($cpu.Manufacturer)".Trim() } else { '' }
    $cores    = if ($cpu) { [int]$cpu.NumberOfCores } else { 0 }
    $logical  = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
    $l3Kb     = if ($cpu -and $cpu.L3CacheSize) { [int]$cpu.L3CacheSize } else { 0 }

    $isAmd   = ($cpuMfg -match 'AMD') -or ($cpuName -match 'Ryzen|EPYC|Threadripper')
    $isIntel = (-not $isAmd) -and (($cpuMfg -match 'Intel') -or ($cpuName -match 'Intel|Core|Xeon'))
    $isX3d   = $isAmd -and ($cpuName -match 'X3D')

    $effClasses = @()
    if ($isIntel) {
        try {
            $ev55 = @(Get-WinEvent -FilterHashtable @{
                LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 55
            } -MaxEvents 64 -ErrorAction SilentlyContinue)
            $set = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($e in $ev55) {
                $xml = [xml]$e.ToXml()
                foreach ($n in $xml.Event.EventData.Data) {
                    if ($n.Name -in @('EfficiencyClass', 'PerformanceEfficiencyClass')) {
                        [void]$set.Add([int]$n.'#text')
                    }
                }
            }
            $effClasses = @($set)
        } catch {}
    }

    $cpuClass = 'unknown'
    if ($isAmd) {
        if ($isX3d) {
            if ($cpuName -match '(7900|7950|9900|9950)X3D' -or $cores -ge 12 -or $l3Kb -ge 114688) {
                $cpuClass = 'dual_ccd_x3d'
            } else {
                $cpuClass = 'single_ccd_x3d'
            }
        } else {
            $cpuClass = 'symmetric_ryzen'
        }
    } elseif ($isIntel) {
        if ($effClasses.Count -gt 1 -or $cpuName -match 'i[3579]-1[234]\d{2,3}|Core(?:\(TM\))?\s+Ultra\s+[579]\s+2\d{2}') {
            $cpuClass = 'intel_hybrid'
        } else {
            $cpuClass = 'intel_monolithic'
        }
    }

    $ramGB = if ($os) { [math]::Round(($os.TotalVisibleMemorySize * 1KB) / 1GB, 1) } else { 16.0 }
    $isDesktop = ($bat.Count -eq 0)

    $wslSvc    = Get-Service -Name 'WslService' -ErrorAction SilentlyContinue
    $wslCfg    = Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.wslconfig')
    $dockerSvc = Get-Service -Name 'com.docker.service' -ErrorAction SilentlyContinue
    $hasWslDev = $wslCfg -or ($wslSvc -and $wslSvc.Status -eq 'Running') -or ($null -ne $dockerSvc)

    $vgkDrv    = Get-CimInstance Win32_SystemDriver -Filter "Name='vgk'" -ErrorAction SilentlyContinue
    $faceitDrv = Get-CimInstance Win32_SystemDriver -Filter "Name LIKE '%FACEIT%'" -ErrorAction SilentlyContinue | Select-Object -First 1
    $hvciLock  = ($null -ne $vgkDrv) -or ($null -ne $faceitDrv)

    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $hvciRun = $false
    if ($dg -and $dg.SecurityServicesRunning) {
        $hvciRun = (@($dg.SecurityServicesRunning) -contains 2)
    }

    $rapidDrv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'SamsungRapid' -and $_.State -eq 'Running' })
    $rapidActive = ($rapidDrv.Count -gt 0)

    $btRadios = @(Get-PnpDevice -PresentOnly -Class 'Bluetooth' -ErrorAction SilentlyContinue)
    $btPresent = ($btRadios.Count -gt 0)

    $wirelessUsb = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
        $_.InstanceId -match '^USB\\|^HID\\|^BTH' -and $_.FriendlyName -match '8K|4K|Wireless|Dongle|Headset|Maxwell|Receiver|Xbox Wireless'
    })

    $bootIsHdd = $false
    try {
        $bootPart = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.IsBoot -eq $true } | Select-Object -First 1
        if ($bootPart) {
            $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { "$($_.DeviceId)" -eq "$($bootPart.DiskNumber)" } | Select-Object -First 1
            if ($pd -and "$($pd.MediaType)" -eq 'HDD') { $bootIsHdd = $true }
        }
    } catch {}

    $pwrOut = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    $activeScheme = ''
    $activeSchemeName = ''
    if ($pwrOut -match '([0-9a-fA-F-]{36})\s*\(([^)]+)\)') {
        $activeScheme = $Matches[1].ToLowerInvariant()
        $activeSchemeName = $Matches[2].Trim()
    }
    $overlayReg = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -Name 'ActiveOverlayAcPowerScheme'
    $overlayGuid = if ($overlayReg.Exists -and $overlayReg.Value) { "$($overlayReg.Value)".ToLowerInvariant() } else { '' }

    return [pscustomobject]@{
        IsAdmin           = (Test-IsAdmin)
        CpuName           = $cpuName
        CpuClass          = $cpuClass
        Cores             = $cores
        Logical           = $logical
        SmtIntact         = ($cores -gt 0 -and ($logical -eq (2 * $cores) -or $cpuClass -eq 'intel_hybrid'))
        RamGB             = $ramGB
        IsDesktop         = $isDesktop
        BootIsHdd         = $bootIsHdd
        HasWslOrDocker    = $hasWslDev
        VanguardPresent   = ($null -ne $vgkDrv)
        FaceitPresent     = ($null -ne $faceitDrv)
        HvciLocked        = $hvciLock
        HvciRunning       = $hvciRun
        SamsungRapid      = $rapidActive
        BluetoothPresent  = $btPresent
        WirelessCount     = $wirelessUsb.Count
        ActiveSchemeGuid  = $activeScheme
        ActiveSchemeName  = $activeSchemeName
        ActiveOverlayGuid = $overlayGuid
    }
}

function Select-AutoProfile {
    param([pscustomobject]$Ctx)
    if ($Ctx.HasWslOrDocker) { return 'HybridDevGaming' }
    if ($Ctx.VanguardPresent -or $Ctx.FaceitPresent -or $Ctx.WirelessCount -gt 0) { return 'CompetitiveGaming' }
    return 'QuietWorkstation'
}

function Get-TrustedDefenderExclusionPaths {
    $candidates = New-Object 'System.Collections.Generic.List[string]'

    foreach ($p in @(
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\DXCache'),
        (Join-Path $env:LOCALAPPDATA 'NVIDIA\GLCache'),
        (Join-Path $env:LOCALAPPDATA 'D3DSCache'),
        (Join-Path $env:USERPROFILE '.cargo'),
        (Join-Path $env:USERPROFILE '.rustup'),
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl\disk')
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { $candidates.Add($p) }
    }

    $mountedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DeviceID)\" })
    foreach ($drvRoot in $mountedDrives) {
        foreach ($sub in @('Games', 'XboxGames', 'SteamLibrary\steamapps\common', 'Program Files (x86)\Steam\steamapps\common', 'Riot Games')) {
            $gp = [System.IO.Path]::Combine($drvRoot, $sub)
            if (Test-Path -LiteralPath $gp) { $candidates.Add($gp) }
        }
    }
    $vdf = 'C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $vdf) {
        try {
            $rawVdf = Get-Content -LiteralPath $vdf -Raw -Encoding UTF8
            foreach ($m in [regex]::Matches($rawVdf, '"path"\s+"([^"]+)"')) {
                $sp = ($m.Groups[1].Value -replace '\\\\', '\')
                $common = Join-Path $sp 'steamapps\common'
                if (Test-Path -LiteralPath $common) { $candidates.Add($common) }
            }
        } catch {}
    }

    $lxss = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if (Test-Path -LiteralPath $lxss) {
        foreach ($distro in @(Get-ChildItem -LiteralPath $lxss -ErrorAction SilentlyContinue)) {
            $bp = (Get-ItemProperty -LiteralPath $distro.PSPath -Name 'BasePath' -ErrorAction SilentlyContinue).BasePath
            if ($bp) {
                $cleanBp = $bp -replace '^\\\\\?\\', ''
                if (Test-Path -LiteralPath $cleanBp) { $candidates.Add($cleanBp) }
            }
        }
    }

    $unique = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $final = @()
    foreach ($c in $candidates) {
        if ($unique.Add($c)) { $final += $c }
    }
    return $final
}

function Get-LegacyMsiPciTargets {
    $targets = @()
    $pciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
    if (-not (Test-Path -LiteralPath $pciRoot)) { return $targets }

    foreach ($devKey in @(Get-ChildItem -LiteralPath $pciRoot -ErrorAction SilentlyContinue)) {
        $hwId = $devKey.PSChildName
        if ($hwId -notmatch '^VEN_(10DE|1002|8086|1022)') { continue }
        foreach ($instKey in @(Get-ChildItem -LiteralPath $devKey.PSPath -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty -LiteralPath $instKey.PSPath -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            $cls  = if ($props.PSObject.Properties['Class']) { "$($props.Class)" } else { '' }
            $desc = if ($props.PSObject.Properties['DeviceDesc']) { "$($props.DeviceDesc)" } else { '' }
            $isGpuOrHda = ($cls -eq 'Display') -or ($desc -match 'High Definition Audio Controller')
            if (-not $isGpuOrHda) { continue }

            $msiKey = Join-Path $instKey.PSPath 'Device Parameters\Interrupt Management\MessageSignaledInterruptProperties'
            if (Test-Path -LiteralPath $msiKey) {
                $cur = Get-RegValueSafe -Path $msiKey -Name 'MSISupported'
                if ($cur.Exists -and [int]$cur.Value -eq 0) {
                    $cleanDesc = if ($desc -match ';(.+)$') { $Matches[1] } else { $desc }
                    $targets += [pscustomobject]@{
                        InstanceId = "PCI\$hwId\$($instKey.PSChildName)"
                        Name       = $cleanDesc
                        MsiRegPath = ($msiKey -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE\\', 'HKLM:\')
                        CurrentMsi = 0
                    }
                }
            }
        }
    }
    return $targets
}

function Get-UsbHidPowerAuditCounts {
    $flaggedNodes = 0
    $totalNodes   = 0
    foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\HID', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($dev in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                $dp = Join-Path $inst.PSPath 'Device Parameters'
                if (-not (Test-Path -LiteralPath $dp)) { continue }
                $totalNodes++
                $it = Get-Item -LiteralPath $dp -ErrorAction SilentlyContinue
                if (-not $it) { continue }
                $names = @($it.GetValueNames())
                $hasOn = $false
                foreach ($fn in @('EnhancedPowerManagementEnabled', 'AllowIdleIrpInD3', 'DeviceSelectiveSuspended', 'SelectiveSuspendOn')) {
                    if ($names -contains $fn) {
                        $v = $it.GetValue($fn)
                        if ($null -ne $v -and "$v" -ne '0') { $hasOn = $true; break }
                    }
                }
                if ($hasOn) { $flaggedNodes++ }
            }
        }
    }
    $wmiEnabled = @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue | Where-Object {
        $_.Enable -eq $true -and $_.InstanceName -match '^USB\\|^HID\\|^USBSTOR\\|ROOT_HUB'
    }).Count
    return [pscustomobject]@{
        TotalInspectedNodes = $totalNodes
        NodesWithIdleD3On   = $flaggedNodes
        WmiPowerSaveOnCount = $wmiEnabled
    }
}

# ==============================================================================
# 4. BUILD ARCHITECTURE-, NETWORK- & PROFILE-AWARE OPTIMIZATION PLAN (READ-ONLY)
# ==============================================================================
function Build-OptimizationPlan {
    param(
        [pscustomobject]$Ctx,
        [string]$SelectedProfile,
        [string]$SelectedNicItrMode,
        [bool]$OptInDisableGpuHda,
        [bool]$OptKeepWol
    )

    $proposed  = New-Object 'System.Collections.Generic.List[object]'
    $skipped   = New-Object 'System.Collections.Generic.List[object]'
    $protected = New-Object 'System.Collections.Generic.List[object]'

    $AddPlan = {
        param([string]$Category, [string]$Id, [string]$Target, [string]$Current, [string]$TargetVal, [bool]$NeedsChange, [string]$Reason)
        $proposed.Add([pscustomobject]@{
            Category      = $Category
            RuleId        = $Id
            Target        = $Target
            CurrentValue  = $Current
            ProposedValue = $TargetVal
            Status        = if ($NeedsChange) { 'PROPOSED_CHANGE' } else { 'ALREADY_OPTIMAL' }
            Reason        = $Reason
        })
    }

    # The CPU and desktop passes may visit the same setting. A skip lasts for this plan.
    $skippedPower = @{}
    $ReadPlannedPower = {
        param([string]$Scheme, [string]$Sub, [string]$Setting, [bool]$IncludeDC)
        $idx = Get-PowerSettingIndices -SubGroupGuid $Sub -SettingGuid $Setting -SchemeGuid $Scheme
        if ($idx.SchemeGuid) { $Scheme = $idx.SchemeGuid }
        $pk = "$Scheme|$Sub|$Setting"
        if ($skippedPower.ContainsKey($pk)) { return $null }
        if ($null -eq $idx.AC -or ($IncludeDC -and $null -eq $idx.DC)) {
            $skippedPower[$pk] = $true
            $skipped.Add([pscustomobject]@{ Item = "Power:$Scheme\$Setting"; Reason = 'Required power index unavailable.' })
            return $null
        }
        return $idx
    }

    $schemes = @(Get-InstalledPowerSchemes)
    $nonSaverSchemes = @($schemes | Where-Object { -not $_.IsPowerSaver })
    $existingUlt = $schemes | Where-Object { $_.IsUltimate } | Select-Object -First 1

    # --- A. CPU Topology, Power Scheme & Game Bar KGL Rules ---
    if ($SelectedProfile -in @('ContentAI', 'LowLatencyTrading') -and $Ctx.CpuClass -in @('symmetric_ryzen', 'intel_monolithic')) {
        if ($SelectedProfile -eq 'LowLatencyTrading' -and $existingUlt) {
            $targetScheme = $existingUlt.Guid
            $targetName   = "Ultimate Performance ($($existingUlt.Guid))"
        } else {
            $targetScheme = $script:HighPerfGuid
            $targetName   = 'High Performance (8c5e7fda-...)'
        }
        $schemeReason = "Symmetric CPU architecture benefits from unparked performance scheme under $SelectedProfile (with IDLEDISABLE=0 guard preserving PBO/Turbo boost)."
    } else {
        $targetScheme = $script:BalancedGuid
        $targetName   = 'Balanced (381b4222-...)'
        $schemeReason = if ($Ctx.CpuClass -eq 'dual_ccd_x3d') {
            'Mandatory on Dual-CCD X3D (CPMINCORES=100% keeps 3D V-Cache CCD0 awake on desktop/trading while permitting CCD1 parking in games; use Switch-PcMode.ps1 -Action Trading|Work for all-core unparked mode).'
        } elseif ($Ctx.CpuClass -eq 'intel_hybrid') {
            'Mandatory on Intel Hybrid P+E for Windows 11 Thread Director & Intel APO scheduling.'
        } else {
            'Preserves ACPI LPI C-states and maximum single-core PBO/Turbo boost.'
        }
    }
    & $AddPlan 'CPU & Power' 'power_scheme' 'Active Power Scheme' "$($Ctx.ActiveSchemeName) ($($Ctx.ActiveSchemeGuid))" $targetName ($Ctx.ActiveSchemeGuid -ne $targetScheme) $schemeReason

    if ($Ctx.CpuClass -in @('dual_ccd_x3d', 'intel_hybrid')) {
        $overlayBlocked = ($Ctx.ActiveOverlayGuid -eq $script:BestPerfOverlay)
        & $AddPlan 'CPU & Power' 'clear_best_perf_overlay' 'HKLM\...\PowerSchemes\ActiveOverlayAcPowerScheme' $(if ($Ctx.ActiveOverlayGuid) { $Ctx.ActiveOverlayGuid } else { '(Default / None)' }) '(Cleared / Default Balanced Overlay)' $overlayBlocked 'Best Performance overlay (ded574b5-...) overrides CPMINCORES1 and blocks X3D CCD1 / E-core parking.'

        $targetCp0 = if ($SelectedProfile -eq 'QuietWorkstation') { 5 } else { 100 }
        $cp0 = & $ReadPlannedPower $targetScheme $script:SubProcessor $script:GuidCpMinCores0 $false
        if ($cp0) {
            & $AddPlan 'CPU & Power' 'cpmincores0' 'SUB_PROCESSOR\CPMINCORES (AC)' "$($cp0.AC)%" "$targetCp0%" ($cp0.AC -ne $targetCp0) 'Keeps preferred Class 0 cores unparked for instant frame/tick scheduling on AC.'
        }
        if ($Ctx.CpuClass -eq 'dual_ccd_x3d') {
            $cp1 = & $ReadPlannedPower $targetScheme $script:SubProcessor $script:GuidCpMinCores1 $true
            if ($cp1) {
                & $AddPlan 'CPU & Power' 'cpmincores1_x3d' 'SUB_PROCESSOR\CPMINCORES1 (AC/DC)' "AC=$($cp1.AC)% / DC=$($cp1.DC)%" 'AC=0% / DC=0%' ($cp1.AC -ne 0 -or $cp1.DC -ne 0) 'Allows non-V-Cache frequency CCD1 (Class 1) to park 100% during foreground games.'
            }
        }
        $short = & $ReadPlannedPower $targetScheme $script:SubProcessor $script:GuidShortSched $false
        if ($short) {
            & $AddPlan 'CPU & Power' 'shortschedpolicy' 'SUB_PROCESSOR\SHORTSCHEDPOLICY (AC)' "$($short.AC)" '2 (Prefer Performant)' ($short.AC -ne 2) 'Routes short background bursts onto high-clock cores, keeping cache/P-cores uncluttered.'
        }
        $idle = & $ReadPlannedPower $targetScheme $script:SubProcessor $script:GuidIdleDisable $true
        if ($idle) {
            & $AddPlan 'CPU & Power' 'idledisable_guard' 'SUB_PROCESSOR\IDLEDISABLE (AC/DC)' "AC=$($idle.AC) / DC=$($idle.DC)" '0 (Idle Enabled)' ($idle.AC -ne 0 -or $idle.DC -ne 0) 'Ensures C-states remain active across schemes (IDLEDISABLE=1 destroys single-core boost and thermals).'
        }
    }

    if ($Ctx.CpuClass -eq 'dual_ccd_x3d' -or $SelectedProfile -in @('CompetitiveGaming', 'HybridDevGaming', 'LowLatencyTrading')) {
        $gDvr       = Get-RegValueSafe -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled'
        $gPolLm     = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
        $gPolCu     = Get-RegValueSafe -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
        $gMode      = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled'
        $gAllow     = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AllowAutoGameMode'
        $appCap     = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled'
        $hisCap     = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'HistoricalCaptureEnabled'
        $gbBgPath   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe'
        $gbBgDis    = Get-RegValueSafe -Path $gbBgPath -Name 'Disabled'
        $gbBgUsr    = Get-RegValueSafe -Path $gbBgPath -Name 'DisabledByUser'
        $globBg     = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled'
        $appPrivLm  = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground'
        $appPrivCu  = Get-RegValueSafe -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground'
        $bcastStart = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\BcastDVRUserService' -Name 'Start'

        $bgNeedsFix = ($gbBgDis.Exists -and [int]$gbBgDis.Value -ne 0) -or
            ($gbBgUsr.Exists -and [int]$gbBgUsr.Value -ne 0) -or
            (($globBg.Exists -and [int]$globBg.Value -eq 1) -and (-not $gbBgDis.Exists -or [int]$gbBgDis.Value -ne 0 -or -not $gbBgUsr.Exists -or [int]$gbBgUsr.Value -ne 0))
        $appPrivBlocked = ($Ctx.CpuClass -eq 'dual_ccd_x3d') -and (
            ($appPrivLm.Exists -and [int]$appPrivLm.Value -eq 2) -or ($appPrivCu.Exists -and [int]$appPrivCu.Value -eq 2)
        )
        $bcastNeedsFix = ($bcastStart.Exists -and [int]$bcastStart.Value -eq 4) -or
            ($Ctx.CpuClass -eq 'dual_ccd_x3d' -and $bcastStart.Exists -and [int]$bcastStart.Value -notin @(2, 3))

        $kglChange = (-not $gDvr.Exists -or [int]$gDvr.Value -ne 1) -or
            ($gPolLm.Exists -and [int]$gPolLm.Value -eq 0) -or
            ($gPolCu.Exists -and [int]$gPolCu.Value -eq 0) -or
            (-not $gMode.Exists -or [int]$gMode.Value -ne 1) -or
            (-not $gAllow.Exists -or [int]$gAllow.Value -ne 1) -or
            (-not $appCap.Exists -or [int]$appCap.Value -ne 1) -or
            (-not $hisCap.Exists -or [int]$hisCap.Value -ne 0) -or
            $bgNeedsFix -or
            $bcastNeedsFix -or
            $appPrivBlocked

        $bgStatusStr = if ($appPrivBlocked) {
            'BlockedByAppPrivacy(2)'
        } elseif ($bgNeedsFix) {
            "Blocked(Global=$($globBg.Value),Dis=$($gbBgDis.Value),Usr=$($gbBgUsr.Value))"
        } else {
            'Allowed'
        }
        $bcastStr = if ($bcastStart.Exists) { "$($bcastStart.Value)" } else { 'Default(3)' }
        $curKglStr = "GameDVR=$($gDvr.Value), AutoGameMode=$($gMode.Value), AppCapture=$($appCap.Value), HistCapture=$($hisCap.Value), XboxOverlayBg=$bgStatusStr, BcastDVR=$bcastStr"
        & $AddPlan 'Game Bar KGL' 'gamebar_kgl_decouple' 'Game Bar KGL Detection ON + Background Recording OFF (7-Vector X3D Protected)' $curKglStr 'GameDVR=1, AutoGameMode=1, AppCapture=1, HistCapture=0, XboxOverlayBg=Allowed, BcastDVR=Manual(3)' $kglChange 'Keeps Xbox Game Bar KGL, BcastDVRUserService, PresenceWriter, and "Remember this is a game" active (AppCaptureEnabled=1 prevents Windows 11 from syncing GameDVR_Enabled->0 and blocking GameConfigStore\Children writes) while HistoricalCaptureEnabled=0 disables background video recording with zero NVENC/VCN/disk overhead.'
    }

    $vcacheSvc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    if ($Ctx.CpuClass -in @('single_ccd_x3d', 'symmetric_ryzen') -and $vcacheSvc -and ($vcacheSvc.Status -eq 'Running' -or "$($vcacheSvc.StartType)" -eq 'Automatic')) {
        & $AddPlan 'CPU & Power' 'clean_stale_amd3dvcache' 'Service: amd3dvcacheSvc (Migrated OS)' "$($vcacheSvc.Status) ($($vcacheSvc.StartType))" 'Stopped (Manual)' $true 'Single-CCD X3D / Symmetric Ryzen migrated from Dual-CCD CPU must disable stale amd3dvcacheSvc to prevent erroneous half-CPU parking.'
    }

    # --- B. Memory, Storage (LastAccess + 8dot3), FTH, Hiberboot, WU Driver Lock & Hygiene ---
    if (-not $Ctx.BootIsHdd) {
        $sysMain = Get-Service -Name 'SysMain' -ErrorAction SilentlyContinue
        $memProc = Get-Process -Name 'Memory Compression' -ErrorAction SilentlyContinue
        $mmState = 'SysMain=' + $(if ($sysMain) { "$($sysMain.Status)/$($sysMain.StartType)" } else { 'Missing' }) + ", MemCompProc=$([bool]$memProc)"
        $mmNeeds = (-not $sysMain) -or ($sysMain.Status -ne 'Running') -or ("$($sysMain.StartType)" -ne 'Automatic') -or (-not $memProc)
        try {
            $mm = Get-MMAgent -ErrorAction Stop
            $mmState += ", Prefetch=$($mm.ApplicationLaunchPrefetching), PreLaunch=$($mm.ApplicationPreLaunch)"
            if ($mm.ApplicationLaunchPrefetching -or $mm.ApplicationPreLaunch -or (-not $mm.MemoryCompression)) { $mmNeeds = $true }
        } catch {}
        & $AddPlan 'Memory & Storage' 'sysmain_decouple' 'SysMain + MMAgent (Compression ON, Prefetch OFF)' $mmState 'SysMain=Automatic, MemoryCompression=True, LaunchPrefetch=False' $mmNeeds 'Retains kernel LZ4/Xpress RAM page compression while eliminating background SSD launch-prefetch I/O churn.'
    } else {
        $skipped.Add([pscustomobject]@{ Item = 'Disable-MMAgent ApplicationLaunchPrefetching'; Reason = 'Mechanical HDD boot drive detected; sequential launch prefetching hides HDD seek latency.' })
    }

    $ntfsLa = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate'
    $laVal  = if ($ntfsLa.Exists -and $null -ne $ntfsLa.Value) { ([int64]$ntfsLa.Value) -band 0xFFFFFFFFL } else { [int64]0 }
    $laOk   = ($laVal -eq 2147483649L -or $laVal -eq 1L)
    & $AddPlan 'Memory & Storage' 'ntfs_last_access' 'fsutil behavior DisableLastAccess' ('0x' + $laVal.ToString('X8')) '1 (0x80000001 User-Managed Disabled)' (-not $laOk) 'Eliminates redundant NTFS last-access timestamp writes during heavy game asset & compiler reads.'

    if ($SelectedProfile -ne 'QuietWorkstation') {
        $ntfs83 = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisable8dot3NameCreation'
        $cur83  = if ($ntfs83.Exists -and $null -ne $ntfs83.Value) { [int]$ntfs83.Value } else { 2 }
        & $AddPlan 'Memory & Storage' 'ntfs_8dot3_set1' 'fsutil 8dot3name set 1 (Disable NEW 8.3 short names; strip FORBIDDEN)' "NtfsDisable8dot3NameCreation=$cur83" '1 (Disabled for new files across volumes)' ($cur83 -ne 1) 'Eliminates NTFS short-name hash-collision metadata overhead on shader/Rust/Node builds while leaving existing MSI short paths intact.'

        $fthReg = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\FTH' -Name 'Enabled'
        $fthShims = @()
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State') {
            $fk = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\FTH\State' -ErrorAction SilentlyContinue
            if ($fk) { $fthShims = @($fk.GetValueNames() | Where-Object { $_ -and $_ -ne '(Default)' }) }
        }
        $fthCur = "Enabled=$($fthReg.Value), ShimmedExes=$($fthShims.Count)" + $(if ($fthShims.Count -gt 0) { " [$($fthShims[0..([math]::Min(3, $fthShims.Count - 1))] -join ', ')]" } else { '' })
        $fthNeeds = (-not $fthReg.Exists) -or ([int]$fthReg.Value -ne 0)
        & $AddPlan 'OS Hygiene' 'fth_disable' 'HKLM\SOFTWARE\Microsoft\FTH\Enabled' $fthCur 'Enabled=0 (Fault Tolerant Heap Disabled)' $fthNeeds 'Prevents Windows from silently attaching the AcXtrnal.dll heap-serialization shim to games/apps that crashed during OC tuning.'

        if ($Ctx.IsDesktop) {
            $hbReg = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled'
            $hbNeeds = (-not $hbReg.Exists) -or ([int]$hbReg.Value -ne 0)
            & $AddPlan 'OS Hygiene' 'hiberboot_off' 'HKLM\...\Session Manager\Power\HiberbootEnabled' "$($hbReg.Value)" '0 (Fast Startup Off)' $hbNeeds 'Guarantees clean S5 cold shutdowns on desktop AC rigs and eliminates false-positive Kernel-Power 41 alerts after UEFI/BIOS visits.'
        }

        $wuKeys = @(
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; N = 'ExcludeWUDriversInQualityUpdate'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'; N = 'ExcludeWUDriversInQualityUpdate'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching'; N = 'SearchOrderConfig'; V = 0 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata'; N = 'PreventDeviceMetadataFromNetwork'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching'; N = 'SearchOrderConfig'; V = 0 },
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching'; N = 'DontSearchWindowsUpdate'; V = 1 }
        )
        $wuMissing = 0
        foreach ($wk in $wuKeys) {
            $wv = Get-RegValueSafe -Path $wk.P -Name $wk.N
            if (-not $wv.Exists -or [int]$wv.Value -ne [int]$wk.V) { $wuMissing++ }
        }
        & $AddPlan 'Driver Persistence' 'wu_driver_overwrite_lock' '6-Key Windows Update Driver-Overwrite Lock (OS Security Updates Intact)' "Unset/Drifted keys: $wuMissing/6" 'All 6 driver-exclusion keys locked' ($wuMissing -gt 0) 'Prevents Windows Update from silently replacing curated AMD 3D V-Cache, Intel I225/I226 NIC, or GPU drivers and resetting MSI/NDIS/USB flags.'
    }

    $sbhkcu = Get-RegValueSafe -Path 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' -Name 'DisableSearchBoxSuggestions'
    & $AddPlan 'Memory & Storage' 'search_webview_bloat' 'HKCU\...\Policies\Explorer\DisableSearchBoxSuggestions' "$($sbhkcu.Value)" '1' (-not $sbhkcu.Exists -or [int]$sbhkcu.Value -ne 1) 'Stops SearchHost.exe from spawning 6 persistent msedgewebview2.exe cloud-suggestion processes (~500 MB RAM) while keeping local file indexing intact.'

    if ($SelectedProfile -in @('CompetitiveGaming', 'LowLatencyTrading', 'HybridDevGaming')) {
        $hygieneKeys = @(
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'; N = 'NoCloudApplicationNotification'; V = 1 },
            @{ P = 'HKCU:\SOFTWARE\Microsoft\Input\Settings'; N = 'InsightsEnabled'; V = 0 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N = 'AllowOnlineTips'; V = 0 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; N = 'DisableAutomaticRestartSignOn'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N = 'NoDriveTypeAutoRun'; V = 255 },
            @{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N = 'NoAutorun'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'; N = 'NoAutoplayfornonVolume'; V = 1 },
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'; N = 'AutoDownload'; V = 2 },
            @{ P = 'HKLM:\SOFTWARE\Policies\Microsoft\MRT'; N = 'DontOfferThroughWUAU'; V = 1 },
            @{ P = 'HKCU:\SOFTWARE\Microsoft\Multimedia\Audio'; N = 'UserDuckingPreference'; V = 3 }
        )
        $hygMissing = 0
        foreach ($hk in $hygieneKeys) {
            $hv = Get-RegValueSafe -Path $hk.P -Name $hk.N
            if (-not $hv.Exists -or [int]$hv.Value -ne [int]$hk.V) { $hygMissing++ }
        }
        $skReg = Get-RegValueSafe -Path 'HKCU:\Control Panel\Accessibility\StickyKeys' -Name 'Flags'
        $skFlags = if ($skReg.Exists -and "$($skReg.Value)" -match '^\d+$') { [int]"$($skReg.Value)" } else { 510 }
        $skNeeds = (($skFlags -band 0x0C) -ne 0)
        if ($skNeeds) { $hygMissing++ }

        & $AddPlan 'OS Hygiene' 'win11_background_hygiene' 'Curated Win11 Notification/Store/MRT/AutoPlay/Ducking & Bitmask StickyKeys' "Pending keys: $hygMissing, StickyKeysFlags=$skFlags" 'All hygiene keys set; StickyKeys (Flags & ~0x0C)' ($hygMissing -gt 0) 'Suppresses mid-session Store/MRT/WNS/AutoPlay bursts, prevents 80% VoIP audio ducking, and clears 5x-Shift popup bits without clobbering user flags.'

        # Win11 24H2/26300+ ucpd.sys kernel-filter guard on Policies\Microsoft\Dsh
        $webExp = @(Get-AppxPackage -Name '*WebExperience*' -ErrorAction SilentlyContinue)
        $tbDa   = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'TaskbarDa'
        if ($webExp.Count -eq 0 -or ($tbDa.Exists -and [int]$tbDa.Value -eq 0)) {
            $skipped.Add([pscustomobject]@{
                Item   = 'HKLM\SOFTWARE\Policies\Microsoft\Dsh\AllowNewsAndInterests'
                Reason = "Widgets (WebExperience) absent or TaskbarDa==0; skipped cleanly to avoid Win11 24H2/26300+ ucpd.sys kernel-filter UnauthorizedAccessException."
            })
        } else {
            $dshReg = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' -Name 'AllowNewsAndInterests'
            & $AddPlan 'OS Hygiene' 'widgets_dsh_off' 'HKLM\SOFTWARE\Policies\Microsoft\Dsh\AllowNewsAndInterests' "$($dshReg.Value)" '0 (if permitted by ucpd.sys)' (-not $dshReg.Exists -or [int]$dshReg.Value -ne 0) 'Disables background Widgets feed polling when WebExperience is active.'
        }

        $invSvc = Get-Service -Name 'InventorySvc' -ErrorAction SilentlyContinue
        if ($invSvc) {
            $invNeeds = ($invSvc.Status -eq 'Running') -or ("$($invSvc.StartType)" -ne 'Disabled')
            & $AddPlan 'Service Pruning' 'disable_inventorysvc' 'Service: InventorySvc (invagent.dll Appraisal Telemetry)' "$($invSvc.Status) ($($invSvc.StartType))" 'Stopped (Disabled)' $invNeeds 'Dependency-verified zero-dependent Microsoft compatibility scanner; safe to disable.'
        }
    }

    if (-not $Ctx.BluetoothPresent) {
        $bthSvc = Get-Service -Name 'bthserv' -ErrorAction SilentlyContinue
        if ($bthSvc -and $bthSvc.Status -eq 'Running') {
            $skipped.Add([pscustomobject]@{
                Item   = 'Service: bthserv (0 Bluetooth PnP Radios Detected)'
                Reason = 'Bluetooth hardware appears disabled in UEFI (0 BT PnP radios); bthserv protection relaxed and left Manual/optional.'
            })
        }
    }

    $exclTargets = @(Get-TrustedDefenderExclusionPaths)
    $curCpuFactor = $null
    $existingExcl = @()
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $curCpuFactor = $mp.ScanAvgCPULoadFactor
        if ($mp.ExclusionPath) { $existingExcl = @($mp.ExclusionPath) }
    } catch {}
    $missingExcl = @($exclTargets | Where-Object { $existingExcl -notcontains $_ })
    $defNeeds = ($null -eq $curCpuFactor -or [int]$curCpuFactor -ne 25 -or $missingExcl.Count -gt 0)
    & $AddPlan 'Defender Tuning' 'defender_scoped' 'Defender RTP=ON, ScanAvgCPULoadFactor=25 + Scoped Exclusions' "ScanCPU=$curCpuFactor, MissingExclusions=$($missingExcl.Count)/$($exclTargets.Count)" "ScanCPU=25, TrustedPaths=$($exclTargets.Count)" $defNeeds 'Keeps Windows Defender Real-Time Protection strictly ON while capping background scan CPU and excluding verified game/shader/cargo/WSL2 VHDX I/O hotpaths.'

    # --- C. IRQ (PCI MSI), Unused dGPU HDA, Validated Low-Latency NIC/NDIS/TCP Stack, ASPM & USB ---
    $msiTargets = @(Get-LegacyMsiPciTargets)
    & $AddPlan 'IRQ & PCIe' 'pci_msi_gpu_hda' 'PCI GPU & HDA Audio MSISupported=1 (Zero Manual Core Pinning)' "Legacy MSI=0 devices: $($msiTargets.Count)" '0 legacy line-IRQ GPU/HDA devices (MSISupported=1)' ($msiTargets.Count -gt 0) 'Eliminates shared line-based IRQ contention on GPU/HDA root complexes without dangerous manual CPU core affinity pinning.'

    $unusedGpuHda = @(Get-UnusedGpuHdaTargets)
    if ($unusedGpuHda.Count -gt 0) {
        $hdaIds = ($unusedGpuHda | ForEach-Object { $_.InstanceId }) -join ', '
        if ($OptInDisableGpuHda) {
            & $AddPlan 'IRQ & PCIe' 'disable_unused_dgpu_hda' "Unused dGPU PCI HDA Controller(s) (0 child AudioEndpoints)" "Enabled ($($unusedGpuHda.Count): $hdaIds)" 'Disabled via Disable-PnpDevice (with Enable-PnpDevice Rollback)' $true 'Opt-in -DisableUnusedGpuHda: eliminates unused discrete-GPU PCIe audio function wakes when 0 HDMI/DP AudioEndpoints exist.'
        } else {
            $skipped.Add([pscustomobject]@{
                Item   = "Unused dGPU PCI HDA Controller ($($unusedGpuHda.Count) with 0 child AudioEndpoints)"
                Reason = "Pass -DisableUnusedGpuHda to disable unused discrete-GPU PCIe audio function(s) [$hdaIds] with full PnP rollback."
            })
        }
    }

    $netInfo = Get-NetworkAndNicTargets

    $v4Tcp = Get-NetshDynamicPortRange -ProtoFamily 'ipv4' -Transport 'tcp'
    $v4Udp = Get-NetshDynamicPortRange -ProtoFamily 'ipv4' -Transport 'udp'
    $maxUp = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'MaxUserPort'
    $portsOk = ($v4Tcp.Start -eq 32768 -and $v4Tcp.Num -eq 32768 -and $v4Udp.Start -eq 32768 -and $v4Udp.Num -eq 32768 -and (-not $maxUp.Exists -or [int]$maxUp.Value -ge 65534))
    & $AddPlan 'Network & MMCSS' 'ephemeral_ports' 'TCP/UDP Dynamic Ports 32768-65535' "TCP=$($v4Tcp.Start)+$($v4Tcp.Num), UDP=$($v4Udp.Start)+$($v4Udp.Num), MaxUserPort=$($maxUp.Value)" 'start=32768 num=32768 (MaxUserPort unrestricted)' (-not $portsOk) 'Doubles ephemeral socket capacity while keeping 1024-32767 collision-free for local trading/dev proxies (18080), Steam (27000-27050), and Hyper-V/HNS reservations.'

    $netThrot = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'NetworkThrottlingIndex'
    $sysResp  = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'SystemResponsiveness'
    $gamePrio = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' -Name 'Priority'
    $gameCat  = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' -Name 'Scheduling Category'
    $targetResp = if ($SelectedProfile -eq 'QuietWorkstation') { 20 } else { 10 }
    $throtHex = if ($netThrot.Exists -and $null -ne $netThrot.Value) { '0x' + (([int64]$netThrot.Value) -band 0xFFFFFFFFL).ToString('X8') } else { '(Default 10)' }
    $mmcssOk  = ($throtHex -eq '0xFFFFFFFF') -and ($sysResp.Exists -and [int]$sysResp.Value -eq $targetResp) -and ($gamePrio.Exists -and [int]$gamePrio.Value -eq 6) -and ($gameCat.Exists -and "$($gameCat.Value)" -eq 'High')
    & $AddPlan 'Network & MMCSS' 'mmcss_games' 'MMCSS NetworkThrottlingIndex & Tasks\Games Priority' "Throttling=$throtHex, Resp=$($sysResp.Value), GamesPrio=$($gamePrio.Value)/$($gameCat.Value)" "Throttling=0xFFFFFFFF, Resp=$targetResp, GamesPrio=6/High" (-not $mmcssOk) 'Removes artificial 10-pkt/ms NDIS multimedia throttling and prioritizes foreground DX11/DX12 threads.'

    if ($SelectedProfile -in @('LowLatencyTrading', 'CompetitiveGaming', 'HybridDevGaming')) {
        $gStackOk = ($netInfo.GlobalRsc -eq 'Disabled') -and ($netInfo.GlobalPcf -eq 'Disabled') -and ($netInfo.GlobalRss -eq 'Enabled') -and ($netInfo.AutoTuningLevel -in @('Normal', 'Experimental'))
        & $AddPlan 'Low-Latency Network' 'tcp_ndis_low_latency' 'Global RSC=Disabled & PacketCoalescingFilter=Disabled (Preserving RSS=Enabled & AutoTuning=normal)' "RSC=$($netInfo.GlobalRsc), PCF=$($netInfo.GlobalPcf), RSS=$($netInfo.GlobalRss), AutoTune=$($netInfo.AutoTuningLevel)" 'RSC=Disabled, PCF=Disabled, RSS=Enabled, AutoTuningLevel=Normal' (-not $gStackOk) 'Eliminates 50-250 us NDIS TCP segment coalescing micro-bursts on live WebSockets and power-coalescing UDP jitter while keeping multi-queue RSS and RWIN Auto-Tuning intact.'

        foreach ($nic in $netInfo.PhysicalNics) {
            $ackOk = ($nic.AckFreq -eq 1) -and ($nic.NoDelay -eq 1) -and ($nic.DelAck -eq 0)
            & $AddPlan 'Low-Latency Network' "tcp_ack_nodelay_$($nic.Name)" "Per-Interface Immediate TCP ACK & Nagle Bypass [$($nic.Name)]" "TcpAckFrequency=$($nic.AckFreq), TCPNoDelay=$($nic.NoDelay), TcpDelAckTicks=$($nic.DelAck)" 'TcpAckFrequency=1, TCPNoDelay=1, TcpDelAckTicks=0' (-not $ackOk) 'Eliminates 40 ms Windows DelayedAckTimeout + Nagle interaction stalls on interactive TCP/TLS WebSocket order entry, cancels, and pings (transparent 0 us on UDP games).'

            $nicMuts = @(Get-NicDesiredMutations -Nic $nic -ItrMode $SelectedNicItrMode -KeepWol $OptKeepWol)
            $pendingMuts = @($nicMuts | Where-Object { $_.NeedsChange })
            $wdfNeeds = ($nic.WdfKeyExists -and ($null -eq $nic.WdfIdleState -or [int]$nic.WdfIdleState -ne 0))
            $nicNeeds = ($pendingMuts.Count -gt 0) -or $wdfNeeds
            $curSummary = "PendingClassKeys=$($pendingMuts.Count)/$($nicMuts.Count), WDF_Idle=$($nic.WdfIdleState), ITR=$($nic.CurrentProps['ITR']), IdleRest=$($nic.CurrentProps['*IdleRestriction']), RxBuf=$($nic.CurrentProps['*ReceiveBuffers']), PnP=$($nic.CurrentProps['PnPCapabilities'])"
            $tgtItrStr = if ($SelectedNicItrMode -eq 'Minimal') { "ITR='32' (Minimal)" } elseif ($SelectedNicItrMode -eq 'Disabled') { "ITR='0' (Off)" } else { 'ITR=Keep' }
            & $AddPlan 'Low-Latency NIC' "nic_driver_low_latency_$($nic.Name)" "NIC NDIS Class + WDF D0 Power & Latency Lockdown [$($nic.Name) - $($nic.Description)]" $curSummary "$tgtItrStr, *IdleRestriction='1', PnPCapabilities=$(if ($OptKeepWol) {32} else {56}), WDF\IdleInWorkingState=0, *ReceiveBuffers='2048', LSO/EEE/FlowCtrl='0'" $nicNeeds 'Locks NetAdapterCx/NDIS NIC in D0 working state (preserving strict REG_SZ vs REG_DWORD types & inverted Intel *IdleRestriction=1), disables IRQ/LSO coalescing, and maximizes free RX DMA rings.'

            $l2Needs = ($nic.EnabledL2Discovery.Count -gt 0)
            & $AddPlan 'Low-Latency NIC' "nic_unbind_l2_$($nic.Name)" "Prune L2 Discovery Protocols [$($nic.Name)] (ms_pacer Protected)" "Enabled L2 noise: $(if ($l2Needs) { $nic.EnabledL2Discovery -join ', ' } else { 'None' }) | ms_pacer=$($nic.PacerEnabled)" 'ms_lldp=Off, ms_lltdio=Off, ms_rspndr=Off (ms_pacer=Enabled)' $l2Needs 'Eliminates background LLDP/LLTD L2 broadcast chatter on physical Ethernet without touching QoS Packet Scheduler (ms_pacer).'

            $nbNeeds = ($null -eq $nic.NetbiosOptions) -or ([int]$nic.NetbiosOptions -ne 2)
            & $AddPlan 'Low-Latency Network' "netbios_off_$($nic.Name)" "Disable NetBIOS over TCP/IP [$($nic.Name)] + lmhosts Manual" "NetbiosOptions=$($nic.NetbiosOptions)" 'NetbiosOptions=2 (Disabled) + SetTcpipNetbios(2) + lmhosts=Manual' $nbNeeds 'Stops legacy port 137-139 NetBT broadcast listeners on physical Ethernet while skipping WSL2/Hyper-V/VPN virtual adapters.'
        }
    }

    if ($Ctx.IsDesktop -and $SelectedProfile -ne 'QuietWorkstation') {
        $lockdownSettings = @(Get-DesktopPowerSettings)
        $checkedSettings = 0
        $driftedSchemeSettings = 0
        foreach ($sch in $nonSaverSchemes) {
            foreach ($ls in $lockdownSettings) {
                $includeDC = $null -ne $ls.DC
                $idx = & $ReadPlannedPower $sch.Guid $ls.Sub $ls.Set $includeDC
                if (-not $idx) { continue }
                $checkedSettings++
                if ($idx.AC -ne 0 -or ($includeDC -and $idx.DC -ne $ls.DC)) { $driftedSchemeSettings++ }
            }
        }
        if ($checkedSettings -gt 0) {
            & $AddPlan 'Multi-Scheme AC Power' 'multi_scheme_ac_lockdown' 'Desktop Power Lockdown (Non-Power-Saver Plans, SUB_VIDEO Untouched)' "Non-zero settings: $driftedSchemeSettings of $checkedSettings checked" 'AC: ASPM, USB, Disk, Standby, Hybrid, Hibernate, Wireless and IDLEDISABLE = 0; DC: USB and IDLEDISABLE = 0' ($driftedSchemeSettings -gt 0) 'Keeps the selected power settings consistent across schemes without changing monitor turn-off.'
        }

        $usbAudit = Get-UsbHidPowerAuditCounts
        $usbNeeds = ($usbAudit.NodesWithIdleD3On -gt 0) -or ($usbAudit.WmiPowerSaveOnCount -gt 0)
        & $AddPlan 'USB & 8K HID' 'usb_4layer_lockdown' '4-Layer USB/HID Selective-Suspend & LPM Lockdown' "IdleD3Nodes=$($usbAudit.NodesWithIdleD3On), WMIOn=$($usbAudit.WmiPowerSaveOnCount)" 'PerDeviceIdleD3=0, GlobalUSBDisableSS=1, WMIPowerSave=Off' $usbNeeds 'Prevents hidden per-MI_xx HID EnhancedPowerManagementEnabled/AllowIdleIrpInD3 drops on 4K/8K mice, wireless audio dongles, and UASP USB SSDs.'
    } else {
        $skipped.Add([pscustomobject]@{ Item = 'Multi-Scheme AC Hardware Lockdown & 4-Layer USB Power Lockdown'; Reason = "Skipped for mobile battery chassis or QuietWorkstation power-efficiency profile (IsDesktop=$($Ctx.IsDesktop), Profile=$SelectedProfile)." })
    }

    # --- D. Workload-Specific Skips & Mode Switcher Recommendation ---
    if ($Ctx.HasWslOrDocker) {
        $skipped.Add([pscustomobject]@{
            Item   = 'Static Hyper-V / WSL2 Shutdown'
            Reason = 'Active WSL2/Docker development stack detected. WslService, vmcompute, vmms, and hns remain untouched. No switcher is required for concurrent work and gaming.'
        })
    }
    if ($Ctx.HvciLocked) {
        $skipped.Add([pscustomobject]@{
            Item   = 'VBS / HVCI (Memory Integrity) Modification'
            Reason = 'Vanguard or FACEIT driver detected. Preserve VBS/HVCI settings; driver presence does not establish anti-cheat readiness.'
        })
    }

    # --- E. Protected Invariants & Hard Code-Level Anti-Example Blocks ---
    $protSvcList = @($script:ProtectedServices)
    if ($Ctx.BluetoothPresent) { $protSvcList += 'bthserv (BT hardware present)' }
    $protected.Add([pscustomobject]@{ Guard = 'Protected Services'; Detail = ($protSvcList -join ', ') })
    $protected.Add([pscustomobject]@{ Guard = 'Protected Tasks'; Detail = '\Microsoft\Windows\Defrag\ScheduledDefrag (preserves periodic SSD TRIM; MaintenanceDisabled=1 blocked), Time Synchronization, MSIAfterburner' })
    $protected.Add([pscustomobject]@{ Guard = 'Blocked Anti-Example: BYOVD & Binary Corruption'; Detail = 'Blocks VulnerableDriverBlocklistEnable=0, RwDrv.sys / XHCI-IMOD MMIO tools, msisadrv disablement, fsutil 8dot3name strip, and NSudo .exee/.dlll renaming.' })
    $protected.Add([pscustomobject]@{ Guard = 'Blocked Anti-Example: X3D & Storage Hazards'; Detail = 'Blocks GameBarPresenceWriter ActivationType=0, AppCaptureEnabled=0 / GameDVR_Enabled=0 / AllowGameDVR=0 / BcastDVRUserService Start=4 / XboxGamingOverlay background block on Dual-CCD X3D, MaintenanceDisabled=1, CacheIsPowerProtected=1, DisableDynamicPstate=1, and IDLEDISABLE=1.' })
    $protected.Add([pscustomobject]@{ Guard = 'Blocked Anti-Example: Network Myths'; Detail = 'Blocks disabling RSS, AutoTuningLevel, TCP/UDP Checksum Offload, or ms_pacer; blocks *ReceiveBuffers < 512 and inverted Intel *IdleRestriction=0.' })
    $protected.Add([pscustomobject]@{ Guard = 'Blocked Anti-Example: Timers & Mitigations'; Detail = 'Never sets bcdedit useplatformclock/disabledynamictick, disables pagefile.sys, alters Win32PrioritySeparation/PowerThrottlingOff, or weakens CPU/HVCI mitigations.' })

    return [pscustomobject]@{
        Profile           = $SelectedProfile
        NicItrMode        = $SelectedNicItrMode
        DisableUnusedHda  = $OptInDisableGpuHda
        PreserveWol       = $OptKeepWol
        Context           = $Ctx
        ProposedTweaks    = $proposed
        SkippedItems      = $skipped
        SkippedPower      = $skippedPower
        TargetPowerScheme = $targetScheme
        ProtectedGuards   = $protected
        LegacyMsiTargets  = $msiTargets
        UnusedGpuHda      = $unusedGpuHda
        NetworkTargets    = $netInfo
        NonSaverSchemes   = $nonSaverSchemes
        DefenderPaths     = $exclTargets
    }
}

# ==============================================================================
# 5. MODE: GENERATE ZERO-REBOOT WORK / TRADING <-> GAMING MODE SWITCHER
# ==============================================================================
function Write-ModeSwitcherScript {
    param([string]$TargetDirectory, [pscustomobject]$Ctx)
    if (-not $TargetDirectory) { $TargetDirectory = (Get-Location).Path }
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
    $outPath = Join-Path $TargetDirectory 'Switch-PcMode.ps1'

    $switcherSource = @'
<#
.SYNOPSIS
    SiliconForge Zero-Reboot PC Mode Switcher (Work / Trading <-> Gaming) v1.0.7.
    Dynamically discovers Ultimate Performance GUID, preserves VBS/HVCI (Riot Vanguard safe),
    Windows Defender RTP, IDLEDISABLE=0 PBO boost, and SSD TRIM.
#>
[CmdletBinding()]
param(
    [ValidateSet('Status', 'Work', 'Trading', 'Gaming', 'Toggle')]
    [string]$Action = 'Status'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$BalancedGuid     = '381b4222-f694-41f0-9685-ff5bb260df2e'
$HighPerfGuid     = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$UltimateSeedGuid = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
$BestPerfOv       = 'ded574b5-45a0-4f42-8737-46345c09c238'
$SubProcessor     = '54533251-82be-4824-96c1-47b60b740d00'
$GuidIdleDisable  = '5d76a2ca-e8c0-402f-a133-2158492d58ad'

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# <PowerIndexHelpers>
function Enable-ProcessorIdle {
    param([string]$Scheme)
    $idx = Get-PowerSettingIndices $SubProcessor $GuidIdleDisable $Scheme
    if ($null -eq $idx.AC) { throw 'Cannot read AC IDLEDISABLE; refusing to switch to an unverified scheme.' }
    if ($idx.AC -ne 0) { Set-PowerValueIndex $idx.SchemeGuid $SubProcessor $GuidIdleDisable AC 0 }
}

function Resolve-UltimateOrHighSchemeGuid {
    param([switch]$CreateIfMissing)
    $lines = @(& powercfg.exe /list 2>$null)
    foreach ($ln in $lines) {
        if ($ln -match '([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})\s*\(([^)]+)\)') {
            $g = $Matches[1].ToLowerInvariant()
            $n = $Matches[2].Trim()
            if ($g -eq $UltimateSeedGuid -or $n -match '(?i)Ultimate\s*Performance|\u041C\u0430\u043A\u0441\u0438\u043C.*\u043F\u0440\u043E\u0438\u0437\u0432\u043E\u0434') {
                return $g
            }
        }
    }
    if ($CreateIfMissing) {
        $dupOut = (& powercfg.exe -duplicatescheme $UltimateSeedGuid 2>$null) -join ' '
        if ($dupOut -match '([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})') {
            return $Matches[1].ToLowerInvariant()
        }
    }
    return $HighPerfGuid
}

function Get-ModeStatus {
    $vmmem  = @(Get-Process -Name 'vmmem*' -ErrorAction SilentlyContinue)
    $wslSvc = Get-Service -Name 'WslService' -ErrorAction SilentlyContinue
    $pwr    = (& powercfg.exe /getactivescheme 2>$null) -join ' '
    # A running VM is independent of the selected power plan.
    $mode = if ($pwr -match $BalancedGuid) {
        'Gaming'
    } elseif ($vmmem.Count -gt 0) {
        'Work'
    } else {
        'Trading'
    }
    return [pscustomobject]@{
        InferredMode         = $mode
        VmmemRunning         = ($vmmem.Count -gt 0)
        WslService           = if ($wslSvc) { "$($wslSvc.Status) ($($wslSvc.StartType))" } else { 'NotInstalled' }
        PowerScheme          = $pwr.Trim()
        DiscoveredUltScheme  = (Resolve-UltimateOrHighSchemeGuid)
    }
}

$cur = Get-ModeStatus
if ($Action -eq 'Status') {
    $cur | Format-List
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Error 'Administrator privileges are required to switch services and power schemes.'
    exit 1
}

$target = if ($Action -eq 'Toggle') {
    if ($cur.InferredMode -in @('Work', 'Trading')) { 'Gaming' } else { 'Work' }
} else {
    $Action
}

if ($target -eq 'Work') {
    Write-Host '[SiliconForge] Entering WORK Mode (Unparked Compute + WSL2 Ready + IDLEDISABLE=0)...' -ForegroundColor Cyan
    foreach ($svcName in @('vmcompute', 'WslService')) {
        $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($s) {
            if ($s.StartType -eq 'Disabled') { Write-Warning "Leaving disabled service $svcName unchanged"; continue }
            if ($s.Status -ne 'Running') { Start-Service -Name $svcName -ErrorAction SilentlyContinue }
        }
    }
    $workGuid = Resolve-UltimateOrHighSchemeGuid -CreateIfMissing
    Enable-ProcessorIdle $workGuid
    & powercfg.exe /setactive $workGuid | Out-Null
} elseif ($target -eq 'Trading') {
    Write-Host '[SiliconForge] Entering TRADING Mode (Unparked Low-Latency Desktop + IDLEDISABLE=0 PBO Intact)...' -ForegroundColor Cyan
    $tradeGuid = Resolve-UltimateOrHighSchemeGuid -CreateIfMissing
    Enable-ProcessorIdle $tradeGuid
    & powercfg.exe /setactive $tradeGuid | Out-Null
} else {
    Write-Host '[SiliconForge] Entering GAMING Mode (Balanced, leaving WSL2/Docker/Hyper-V workloads running)...' -ForegroundColor Green
    & powercfg.exe /setactive $BalancedGuid | Out-Null
    $ovPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes'
    if (Test-Path -LiteralPath $ovPath) {
        $ov = (Get-ItemProperty -LiteralPath $ovPath -Name 'ActiveOverlayAcPowerScheme' -ErrorAction SilentlyContinue).ActiveOverlayAcPowerScheme
        if ("$ov" -eq $BestPerfOv) {
            Remove-ItemProperty -LiteralPath $ovPath -Name 'ActiveOverlayAcPowerScheme' -ErrorAction SilentlyContinue
        }
    }
    $vc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
    if ($vc) {
        if ($vc.Status -ne 'Running') {
            Start-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
        }
        $gDvrSw = (Get-ItemProperty -LiteralPath 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled' -ErrorAction SilentlyContinue).GameDVR_Enabled
        $appCapSw = (Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled' -ErrorAction SilentlyContinue).AppCaptureEnabled
        $bcastSw = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\BcastDVRUserService' -Name 'Start' -ErrorAction SilentlyContinue).Start
        if (($null -ne $gDvrSw -and [int]$gDvrSw -eq 0) -or ($null -ne $appCapSw -and [int]$appCapSw -eq 0) -or ($null -ne $bcastSw -and [int]$bcastSw -eq 4)) {
            Write-Warning "Dual-CCD X3D Game Bar KGL pipeline broken (GameDVR_Enabled=$gDvrSw, AppCaptureEnabled=$appCapSw, BcastDVR Start=$bcastSw). Run windows_optimizer.ps1 -Mode Apply so AppCaptureEnabled=1 + HistoricalCaptureEnabled=0 restores CCD1 core parking."
        }
    }
}

Get-ModeStatus | Format-List
'@

    # Embed the same helpers in the standalone script without loading PowrProf during generation.
    $powerHelpers = @(
        "function Get-PowerProfileApi {${function:Get-PowerProfileApi}}"
        "function Get-PowerSettingIndices {${function:Get-PowerSettingIndices}}"
        "function Set-PowerValueIndex {${function:Set-PowerValueIndex}}"
    ) -join "`n"
    $switcherSource = $switcherSource.Replace('# <PowerIndexHelpers>', $powerHelpers)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($outPath, $switcherSource, $utf8NoBom)
    $astErrors = @(Test-PowerShellAstClean -ScriptFile $outPath)
    if ($astErrors.Count -gt 0) {
        throw "AST validation failed on generated Switch-PcMode.ps1: $($astErrors[0].Message)"
    }
    return $outPath
}

# ==============================================================================
# 6. MODE: APPLY (TRANSACTIONAL MANIFEST + POST-MUTATION ROLLBACK RECORDING)
# ==============================================================================
function Invoke-ApplyOptimization {
    param([pscustomobject]$Plan, [string]$TargetDir)

    if (-not (Test-IsAdmin)) {
        Write-Error 'Apply mode requires an elevated (Administrator) PowerShell session. Run -Mode DryRun for non-elevated recon.'
        exit 1
    }

    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    if (-not $TargetDir) {
        $TargetDir = Join-Path (Get-Location).Path 'siliconforge_backups'
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    $manifestFile = Join-Path $TargetDir "state_backup_$ts.json"
    $rollbackFile = Join-Path $TargetDir 'Rollback-SiliconForge.ps1'

    Write-Host "=== SiliconForge Apply Mode v1.0.7 ($($Plan.Profile)) ===" -ForegroundColor Cyan
    Write-Host "  Backup Manifest : $manifestFile"

    $restorePointCreated = $false
    try {
        Checkpoint-Computer -Description "SiliconForge Pre-Apply ($($Plan.Profile) $ts)" -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop | Out-Null
        $restorePointCreated = $true
        Write-Host '  Restore Point   : Created successfully.' -ForegroundColor Green
    } catch {
        Write-Host "  Restore Point   : Warning ($($_.Exception.Message)) - continuing with full JSON state manifest." -ForegroundColor Yellow
    }

    $ctx = $Plan.Context
    $manifest = [ordered]@{
        SchemaVersion        = '1.0.7'
        Timestamp            = $ts
        Profile              = $Plan.Profile
        CpuClass             = $ctx.CpuClass
        RestorePointCreated  = $restorePointCreated
        PriorActiveScheme    = $ctx.ActiveSchemeGuid
        PowerSettings        = @()
        RegistryValues       = @()
        Services             = @()
        MmAgent              = $null
        NtfsLastAccessRaw    = $null
        Ntfs8dot3Prior       = $null
        NetshDynamicPorts    = @()
        TcpNdisPrior         = $null
        NicBindings          = @()
        NicPowerMgmt         = @()
        NetbiosInterfaces    = @()
        DisabledPnpDevices   = @()
        DefenderScanCpu      = $null
        AddedDefenderPaths   = @()
        WmiPowerEnabled      = @()
        SkippedOrProtected   = @()
    }

    $backedUpRegs    = @{}
    $backedUpSvcs    = @{}
    $backedUpPower   = @{}
    $nicsToRestart   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $SaveManifest = {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $jsonText = $manifest | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($manifestFile, $jsonText, $utf8)
    }

    $RecordSkippedOrProtected = {
        param([string]$Target, [string]$Reason)
        $manifest.SkippedOrProtected += [ordered]@{
            Target = $Target
            Reason = $Reason
        }
    }

    # Transactional Registry Setter: records prior value ONLY AFTER mutation succeeds!
    $SetRegTracked = {
        param([string]$Path, [string]$Name, $Value, [string]$Type)
        if (Test-ForbiddenRegistryTarget -Path $Path -Name $Name -ProposedValue $Value -CpuClass $ctx.CpuClass) {
            Write-Host "  [GUARD BLOCKED] Refusing forbidden registry write: $Path\$Name = $Value" -ForegroundColor Red
            & $RecordSkippedOrProtected "$Path\$Name" "Blocked by hard anti-example guard (value=$Value)"
            return $false
        }
        $cur = Get-RegValueSafe -Path $Path -Name $Name
        if ($cur.Exists -and "$($cur.Kind)" -eq $Type) {
            if ($Type -eq 'DWord') {
                $curU = ([int64]$cur.Value) -band 0xFFFFFFFFL
                $valU = ([int64]$Value) -band 0xFFFFFFFFL
                if ($curU -eq $valU) { return $true }
            } elseif ("$($cur.Value)" -eq "$Value") {
                return $true
            }
        }
        try {
            if (-not (Test-Path -LiteralPath $Path)) {
                New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
            }
            New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
            $dk = "$($Path.ToLowerInvariant())|$($Name.ToLowerInvariant())"
            if (-not $backedUpRegs.ContainsKey($dk)) {
                $backedUpRegs[$dk] = $true
                $b64 = if ($cur.Exists -and $cur.Kind -eq 'Binary') { [Convert]::ToBase64String([byte[]]$cur.Value) } else { $null }
                $valStore = if ($cur.Exists -and $cur.Kind -eq 'Binary') { $null } else { $cur.Value }
                $manifest.RegistryValues += [ordered]@{
                    Path        = $Path
                    Name        = $Name
                    HadValue    = $cur.Exists
                    Kind        = $cur.Kind
                    Value       = $valStore
                    ValueBase64 = $b64
                }
            }
            return $true
        } catch {
            Write-Host "  [SKIPPED/PROTECTED] Registry write refused ($Path\$Name): $($_.Exception.Message)" -ForegroundColor Yellow
            & $RecordSkippedOrProtected "$Path\$Name" "Kernel/ACL protected or failed: $($_.Exception.Message)"
            return $false
        }
    }

    $RemoveRegTracked = {
        param([string]$Path, [string]$Name)
        if (Test-ForbiddenRegistryTarget -Path $Path -Name $Name -ProposedValue $null -CpuClass $ctx.CpuClass) {
            & $RecordSkippedOrProtected "$Path\$Name" 'Blocked by hard anti-example guard (remove)'
            return $false
        }
        $cur = Get-RegValueSafe -Path $Path -Name $Name
        if (-not $cur.Exists) { return $true }
        try {
            Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
            $dk = "$($Path.ToLowerInvariant())|$($Name.ToLowerInvariant())"
            if (-not $backedUpRegs.ContainsKey($dk)) {
                $backedUpRegs[$dk] = $true
                $manifest.RegistryValues += [ordered]@{
                    Path        = $Path
                    Name        = $Name
                    HadValue    = $true
                    Kind        = $cur.Kind
                    Value       = $cur.Value
                    ValueBase64 = $null
                }
            }
            return $true
        } catch {
            Write-Host "  [SKIPPED/PROTECTED] Registry remove refused ($Path\$Name): $($_.Exception.Message)" -ForegroundColor Yellow
            & $RecordSkippedOrProtected "$Path\$Name" "Remove failed: $($_.Exception.Message)"
            return $false
        }
    }

    $SetServiceTracked = {
        param([string]$SvcName, [string]$TargetStartType, [string]$TargetState)
        if (Test-ProtectedService -ServiceName $SvcName -CpuClass $ctx.CpuClass -RapidActive $ctx.SamsungRapid -BluetoothPresent $ctx.BluetoothPresent) {
            if ($TargetStartType -eq 'Disabled' -or $TargetState -eq 'Stopped') {
                Write-Host "  [GUARD BLOCKED] Refusing to stop/disable protected service: $SvcName" -ForegroundColor Red
                & $RecordSkippedOrProtected "Service:$SvcName" 'Protected system/anti-cheat/Bluetooth/X3D service'
                return $false
            }
        }
        $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
        if (-not $svc) { return $false }
        $priorStart = "$($svc.StartType)"
        $wasRun     = ($svc.Status -eq 'Running')
        if ($priorStart -eq $TargetStartType -and (($TargetState -eq 'Running' -and $wasRun) -or ($TargetState -eq 'Stopped' -and -not $wasRun))) {
            return $true
        }
        try {
            if ($TargetState -eq 'Stopped' -and $wasRun) {
                Stop-Service -Name $SvcName -Force -ErrorAction Stop
            }
            if ($priorStart -ne $TargetStartType) {
                Set-Service -Name $SvcName -StartupType $TargetStartType -ErrorAction Stop
            }
            if ($TargetState -eq 'Running' -and -not $wasRun) {
                Start-Service -Name $SvcName -ErrorAction Stop
            }
            $sk = $SvcName.ToLowerInvariant()
            if (-not $backedUpSvcs.ContainsKey($sk)) {
                $backedUpSvcs[$sk] = $true
                $manifest.Services += [ordered]@{
                    Name       = $SvcName
                    StartType  = $priorStart
                    WasRunning = $wasRun
                }
            }
            return $true
        } catch {
            Write-Host "  [SKIPPED/PROTECTED] Service mutation failed ($SvcName): $($_.Exception.Message)" -ForegroundColor Yellow
            & $RecordSkippedOrProtected "Service:$SvcName" "Service mutation failed: $($_.Exception.Message)"
            return $false
        }
    }

    $SetPowerTrackedScheme = {
        param([string]$SchemeGuid, [string]$SubGroup, [string]$Setting, [int]$AcVal, [object]$DcVal)
        if ($Setting -eq $script:GuidIdleDisable -and ($AcVal -eq 1 -or ($null -ne $DcVal -and [int]$DcVal -eq 1))) {
            Write-Host '  [GUARD BLOCKED] Refusing IDLEDISABLE=1 (cripples Zen 4/5 PBO & Intel Turbo single-core boost).' -ForegroundColor Red
            & $RecordSkippedOrProtected "Power:$SchemeGuid\$Setting" 'Blocked IDLEDISABLE=1 anti-example'
            return $false
        }
        $cur = Get-PowerSettingIndices -SubGroupGuid $SubGroup -SettingGuid $Setting -SchemeGuid $SchemeGuid
        if ($null -eq $cur.AC -or ($null -ne $DcVal -and $null -eq $cur.DC)) {
            & $RecordSkippedOrProtected "Power:$SchemeGuid\$Setting" 'Required power index unavailable; no changes made.'
            return $false
        }

        $pk = "$($cur.SchemeGuid)|$SubGroup|$Setting"
        if ($Plan.SkippedPower.ContainsKey($pk) -or
            ($SchemeGuid -eq 'SCHEME_CURRENT' -and $Plan.SkippedPower.ContainsKey("SCHEME_CURRENT|$SubGroup|$Setting"))) {
            & $RecordSkippedOrProtected "Power:$($cur.SchemeGuid)\$Setting" 'Skipped during power planning; no changes made.'
            return $false
        }
        try {
            foreach ($side in 'AC','DC') {
                $target = if ($side -eq 'AC') { $AcVal } else { $DcVal }
                if ($null -eq $target -or $cur.$side -eq $target) { continue }
                Set-PowerValueIndex $cur.SchemeGuid $SubGroup $Setting $side $target

                # Record only successful changes, even if the second write fails.
                # IDLEDISABLE can be visited again by the desktop rules.
                if (-not $backedUpPower.ContainsKey($pk)) {
                    $backedUpPower[$pk] = [ordered]@{
                        SchemeGuid   = $cur.SchemeGuid
                        SubGroupGuid = $SubGroup
                        SettingGuid  = $Setting
                        PriorAC      = $null
                        PriorDC      = $null
                    }
                    $manifest.PowerSettings += $backedUpPower[$pk]
                }
                $prior = "Prior$side"
                if ($null -eq $backedUpPower[$pk][$prior]) { $backedUpPower[$pk][$prior] = $cur.$side }
            }
            return $true
        } catch {
            & $RecordSkippedOrProtected "Power:$SchemeGuid\$Setting" "Power setting failed: $($_.Exception.Message)"
            return $false
        }
    }

    try {
        # --- A. Power Scheme, Overlay, Processor Hetero / Core Parking & Game Bar KGL ---
        # Apply the scheme in the plan; do not silently create an unpreviewed Ultimate plan.
        $targetScheme = $Plan.TargetPowerScheme
        if ($ctx.ActiveSchemeGuid -and $ctx.ActiveSchemeGuid -ne $targetScheme) {
            & powercfg.exe /setactive $targetScheme 2>$null | Out-Null
        }

        if ($ctx.CpuClass -in @('dual_ccd_x3d', 'intel_hybrid')) {
            if ($ctx.ActiveOverlayGuid -eq $script:BestPerfOverlay) {
                [void](& $RemoveRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' 'ActiveOverlayAcPowerScheme')
            }
            $targetCp0 = if ($Plan.Profile -eq 'QuietWorkstation') { 5 } else { 100 }
            [void](& $SetPowerTrackedScheme $targetScheme $script:SubProcessor $script:GuidCpMinCores0 $targetCp0 $null)
            if ($ctx.CpuClass -eq 'dual_ccd_x3d') {
                [void](& $SetPowerTrackedScheme $targetScheme $script:SubProcessor $script:GuidCpMinCores1 0 0)
            }
            [void](& $SetPowerTrackedScheme $targetScheme $script:SubProcessor $script:GuidShortSched 2 $null)
            [void](& $SetPowerTrackedScheme $targetScheme $script:SubProcessor $script:GuidIdleDisable 0 0)
        }

        if ($ctx.CpuClass -eq 'dual_ccd_x3d' -or $Plan.Profile -in @('CompetitiveGaming', 'HybridDevGaming', 'LowLatencyTrading')) {
            $gDvrCur     = Get-RegValueSafe -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled'
            $polLmCur    = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
            $polCuCur    = Get-RegValueSafe -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' -Name 'AllowGameDVR'
            $gModeCur    = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled'
            $gAllowCur   = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AllowAutoGameMode'
            $appCapCur   = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled'
            $gbBgPath    = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe'
            $gbBgDisCur  = Get-RegValueSafe -Path $gbBgPath -Name 'Disabled'
            $gbBgUsrCur  = Get-RegValueSafe -Path $gbBgPath -Name 'DisabledByUser'
            $globBgCur   = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled'
            $appPrivLm   = Get-RegValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground'
            $appPrivCu   = Get-RegValueSafe -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground'
            $bcastCur    = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\BcastDVRUserService' -Name 'Start'

            $bgBroken = ($gbBgDisCur.Exists -and [int]$gbBgDisCur.Value -ne 0) -or
                ($gbBgUsrCur.Exists -and [int]$gbBgUsrCur.Value -ne 0) -or
                (($globBgCur.Exists -and [int]$globBgCur.Value -eq 1) -and (-not $gbBgDisCur.Exists -or [int]$gbBgDisCur.Value -ne 0 -or -not $gbBgUsrCur.Exists -or [int]$gbBgUsrCur.Value -ne 0))
            $appPrivDeny = ($ctx.CpuClass -eq 'dual_ccd_x3d') -and (
                ($appPrivLm.Exists -and [int]$appPrivLm.Value -eq 2) -or ($appPrivCu.Exists -and [int]$appPrivCu.Value -eq 2)
            )
            $bcastBroken = ($bcastCur.Exists -and [int]$bcastCur.Value -eq 4) -or
                ($ctx.CpuClass -eq 'dual_ccd_x3d' -and $bcastCur.Exists -and [int]$bcastCur.Value -notin @(2, 3))

            $wasBrokenKgl = (-not $gDvrCur.Exists -or [int]$gDvrCur.Value -ne 1) -or
                ($polLmCur.Exists -and [int]$polLmCur.Value -eq 0) -or
                ($polCuCur.Exists -and [int]$polCuCur.Value -eq 0) -or
                (-not $gModeCur.Exists -or [int]$gModeCur.Value -ne 1) -or
                (-not $gAllowCur.Exists -or [int]$gAllowCur.Value -ne 1) -or
                (-not $appCapCur.Exists -or [int]$appCapCur.Value -ne 1) -or
                $bgBroken -or
                $bcastBroken -or
                $appPrivDeny

            [void](& $SetRegTracked 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled' 1 'DWord')
            [void](& $SetRegTracked 'HKCU:\Software\Microsoft\GameBar' 'AllowAutoGameMode' 1 'DWord')
            [void](& $SetRegTracked 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled' 1 'DWord')
            if ($polLmCur.Exists -and [int]$polLmCur.Value -eq 0) {
                [void](& $RemoveRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' 'AllowGameDVR')
            }
            if ($polCuCur.Exists -and [int]$polCuCur.Value -eq 0) {
                [void](& $RemoveRegTracked 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\GameDVR' 'AllowGameDVR')
            }
            # AppCaptureEnabled MUST be 1 (prevents Windows 11 KGL sync from flipping GameDVR_Enabled->0 and blocking GameConfigStore writes);
            # HistoricalCaptureEnabled=0 disables background ring-buffer recording ("Record what happened" = Off) with zero NVENC/VCN/disk overhead.
            [void](& $SetRegTracked 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled' 1 'DWord')
            [void](& $SetRegTracked 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'HistoricalCaptureEnabled' 0 'DWord')

            if ($bgBroken -or ($globBgCur.Exists -and [int]$globBgCur.Value -eq 1)) {
                [void](& $SetRegTracked $gbBgPath 'Disabled' 0 'DWord')
                [void](& $SetRegTracked $gbBgPath 'DisabledByUser' 0 'DWord')
            }
            if ($bcastBroken) {
                # Use registry write rather than Set-Service because Set-Service rejects 0x50 per-user template services on Windows 11
                [void](& $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\BcastDVRUserService' 'Start' 3 'DWord')
            }
            if ($ctx.CpuClass -eq 'dual_ccd_x3d') {
                if ($appPrivLm.Exists -and [int]$appPrivLm.Value -eq 2) {
                    [void](& $RemoveRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsRunInBackground')
                }
                if ($appPrivCu.Exists -and [int]$appPrivCu.Value -eq 2) {
                    [void](& $RemoveRegTracked 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' 'LetAppsRunInBackground')
                }
                foreach ($x3dSvc in @('amd3dvcacheSvc', 'AmdAppCompatSvc', 'AmdPpkgSvc')) {
                    $xs = Get-Service -Name $x3dSvc -ErrorAction SilentlyContinue
                    if ($xs -and ($xs.Status -ne 'Running' -or "$($xs.StartType)" -ne 'Automatic')) {
                        [void](& $SetServiceTracked $x3dSvc 'Automatic' 'Running')
                    }
                }
            }
            if ($wasBrokenKgl) {
                $staleGbProcs = @(Get-Process -Name 'GameBar', 'GameBarFTServer' -ErrorAction SilentlyContinue)
                if ($staleGbProcs.Count -gt 0) {
                    $staleGbProcs | Stop-Process -Force -ErrorAction SilentlyContinue
                    Write-Host '  [KGL HEALED] Hot-reloaded stale GameBar / GameBarFTServer processes so BcastDVRUserService & PresenceWriter revive immediately.' -ForegroundColor Green
                }
            }
        }

        if ($ctx.CpuClass -in @('single_ccd_x3d', 'symmetric_ryzen')) {
            $vcSvc = Get-Service -Name 'amd3dvcacheSvc' -ErrorAction SilentlyContinue
            if ($vcSvc -and ($vcSvc.Status -eq 'Running' -or "$($vcSvc.StartType)" -eq 'Automatic')) {
                [void](& $SetServiceTracked 'amd3dvcacheSvc' 'Manual' 'Stopped')
            }
        }

        # --- B. SysMain + MMAgent, NTFS LastAccess & 8dot3, FTH, Hiberboot, WU Driver Lock & Hygiene ---
        if (-not $ctx.BootIsHdd) {
            [void](& $SetServiceTracked 'SysMain' 'Automatic' 'Running')
            try {
                $mmPrior = Get-MMAgent -ErrorAction Stop
                $priorSnap = [ordered]@{
                    MemoryCompression            = [bool]$mmPrior.MemoryCompression
                    ApplicationLaunchPrefetching = [bool]$mmPrior.ApplicationLaunchPrefetching
                    ApplicationPreLaunch         = [bool]$mmPrior.ApplicationPreLaunch
                }
                Enable-MMAgent -MemoryCompression -ErrorAction Stop | Out-Null
                Disable-MMAgent -ApplicationLaunchPrefetching -ApplicationPreLaunch -ErrorAction Stop | Out-Null
                $manifest.MmAgent = $priorSnap
            } catch {
                & $RecordSkippedOrProtected 'MMAgent' "MMAgent update failed: $($_.Exception.Message)"
            }
        }

        $laPrior = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate'
        & fsutil.exe behavior set DisableLastAccess 1 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0 -and $laPrior.Exists) {
            $manifest.NtfsLastAccessRaw = [int64]$laPrior.Value
        }

        if ($Plan.Profile -ne 'QuietWorkstation') {
            $fs83Args = @('8dot3name', 'set', '1')
            if (Test-ForbiddenFsutilCommand -Arguments $fs83Args) {
                & $RecordSkippedOrProtected 'fsutil 8dot3name' 'Blocked forbidden 8dot3name strip command'
            } else {
                $prior83 = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisable8dot3NameCreation'
                $prior83Int = if ($prior83.Exists -and $null -ne $prior83.Value) { [int]$prior83.Value } else { 2 }
                if ($prior83Int -ne 1) {
                    & fsutil.exe @fs83Args 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        $manifest.Ntfs8dot3Prior = $prior83Int
                    }
                }
            }

            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\FTH' 'Enabled' 0 'DWord')
            if ($ctx.IsDesktop) {
                [void](& $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' 'HiberbootEnabled' 0 'DWord')
            }

            # 6-key Block Silent Windows Update Driver Overwrites pack
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'ExcludeWUDriversInQualityUpdate' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'ExcludeWUDriversInQualityUpdate' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching' 'SearchOrderConfig' 0 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata' 'PreventDeviceMetadataFromNetwork' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching' 'SearchOrderConfig' 0 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching' 'DontSearchWindowsUpdate' 1 'DWord')
        }

        [void](& $SetRegTracked 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' 'DisableSearchBoxSuggestions' 1 'DWord')

        if ($Plan.Profile -in @('CompetitiveGaming', 'LowLatencyTrading', 'HybridDevGaming')) {
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' 'NoCloudApplicationNotification' 1 'DWord')
            [void](& $SetRegTracked 'HKCU:\SOFTWARE\Microsoft\Input\Settings' 'InsightsEnabled' 0 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'AllowOnlineTips' 0 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DisableAutomaticRestartSignOn' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 2 'DWord')
            [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\MRT' 'DontOfferThroughWUAU' 1 'DWord')
            [void](& $SetRegTracked 'HKCU:\SOFTWARE\Microsoft\Multimedia\Audio' 'UserDuckingPreference' 3 'DWord')

            # Bitmask-safe StickyKeys\Flags: clear ONLY 0x0C (SKF_HOTKEYACTIVE | SKF_CONFIRMHOTKEY) if set
            $skCur = Get-RegValueSafe -Path 'HKCU:\Control Panel\Accessibility\StickyKeys' -Name 'Flags'
            if ($skCur.Exists -and "$($skCur.Value)" -match '^\d+$') {
                $curFlagsInt = [int]"$($skCur.Value)"
                if (($curFlagsInt -band 0x0C) -ne 0) {
                    $newFlagsStr = [string]($curFlagsInt -band (-bnot 0x0C))
                    [void](& $SetRegTracked 'HKCU:\Control Panel\Accessibility\StickyKeys' 'Flags' $newFlagsStr 'String')
                }
            }

            # Skip Dsh when WebExperience is absent or TaskbarDa == 0 (avoids Win11 26300 ucpd.sys block)
            $webExp = @(Get-AppxPackage -Name '*WebExperience*' -ErrorAction SilentlyContinue)
            $tbDa   = Get-RegValueSafe -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name 'TaskbarDa'
            if ($webExp.Count -eq 0 -or ($tbDa.Exists -and [int]$tbDa.Value -eq 0)) {
                & $RecordSkippedOrProtected 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh\AllowNewsAndInterests' 'Skipped: WebExperience absent or TaskbarDa==0 (ucpd.sys guarded)'
            } else {
                [void](& $SetRegTracked 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' 'AllowNewsAndInterests' 0 'DWord')
            }

            [void](& $SetServiceTracked 'InventorySvc' 'Disabled' 'Stopped')
        }

        try {
            $mp = Get-MpPreference -ErrorAction Stop
            $priorFactor = [int]$mp.ScanAvgCPULoadFactor
            if ($priorFactor -ne 25) {
                Set-MpPreference -ScanAvgCPULoadFactor 25 -ErrorAction Stop
                $manifest.DefenderScanCpu = $priorFactor
            }
            $curExcl = if ($mp.ExclusionPath) { @($mp.ExclusionPath) } else { @() }
            foreach ($ep in $Plan.DefenderPaths) {
                if ($curExcl -notcontains $ep) {
                    try {
                        Add-MpPreference -ExclusionPath $ep -ErrorAction Stop
                        $manifest.AddedDefenderPaths += $ep
                    } catch {
                        & $RecordSkippedOrProtected "DefenderExclusion:$ep" "$($_.Exception.Message)"
                    }
                }
            }
        } catch {
            & $RecordSkippedOrProtected 'DefenderPreferences' "$($_.Exception.Message)"
        }

        # --- C. PCI MSI, Opt-In Unused dGPU HDA, Dynamic Ports, MMCSS & Low-Latency NIC/NDIS/TCP ---
        foreach ($t in $Plan.LegacyMsiTargets) {
            [void](& $SetRegTracked $t.MsiRegPath 'MSISupported' 1 'DWord')
        }

        if ($Plan.DisableUnusedHda -and $Plan.UnusedGpuHda.Count -gt 0) {
            foreach ($hda in $Plan.UnusedGpuHda) {
                try {
                    Disable-PnpDevice -InstanceId $hda.InstanceId -Confirm:$false -ErrorAction Stop | Out-Null
                    $manifest.DisabledPnpDevices += $hda.InstanceId
                } catch {
                    & $RecordSkippedOrProtected "PnpDevice:$($hda.InstanceId)" "Disable-PnpDevice failed: $($_.Exception.Message)"
                }
            }
        }

        foreach ($fam in @('ipv4', 'ipv6')) {
            foreach ($tr in @('tcp', 'udp')) {
                $pr = Get-NetshDynamicPortRange -ProtoFamily $fam -Transport $tr
                if ($pr.Start -ne 32768 -or $pr.Num -ne 32768) {
                    & netsh.exe int $fam set dynamicport $tr start=32768 num=32768 2>$null | Out-Null
                    if ($LASTEXITCODE -eq 0 -and $null -ne $pr.Start -and $null -ne $pr.Num) {
                        $manifest.NetshDynamicPorts += [ordered]@{ Family = $fam; Transport = $tr; Start = $pr.Start; Num = $pr.Num }
                    }
                }
            }
        }
        $mup = Get-RegValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'MaxUserPort'
        if ($mup.Exists -and [int]$mup.Value -lt 32768) {
            [void](& $RemoveRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'MaxUserPort')
        }

        $targetResp = if ($Plan.Profile -eq 'QuietWorkstation') { 20 } else { 10 }
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'NetworkThrottlingIndex' (-1) 'DWord')
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' 'SystemResponsiveness' $targetResp 'DWord')
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'GPU Priority' 8 'DWord')
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Priority' 6 'DWord')
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'Scheduling Category' 'High' 'String')
        [void](& $SetRegTracked 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games' 'SFIO Priority' 'High' 'String')

        if ($Plan.Profile -in @('LowLatencyTrading', 'CompetitiveGaming', 'HybridDevGaming')) {
            $netTargets = $Plan.NetworkTargets
            if (-not (Test-ForbiddenNetworkSetting -SettingName 'rss' -ProposedValue 'Enabled') -and
                -not (Test-ForbiddenNetworkSetting -SettingName 'autotuninglevel' -ProposedValue 'normal')) {
                $priorNetSnap = [ordered]@{
                    GlobalRsc       = $netTargets.GlobalRsc
                    GlobalRss       = $netTargets.GlobalRss
                    GlobalPcf       = $netTargets.GlobalPcf
                    AutoTuningLevel = $netTargets.AutoTuningLevel
                    AdapterRsc      = @()
                }
                foreach ($pn in $netTargets.PhysicalNics) {
                    $ar = Get-NetAdapterRsc -Name $pn.Name -ErrorAction SilentlyContinue
                    if ($ar) {
                        $priorNetSnap.AdapterRsc += [ordered]@{
                            Name = $pn.Name
                            IPv4 = [bool]$ar.IPv4Enabled
                            IPv6 = [bool]$ar.IPv6Enabled
                        }
                    }
                }
                try {
                    & netsh.exe int tcp set global rsc=disabled 2>$null | Out-Null
                    & netsh.exe int tcp set global rss=enabled 2>$null | Out-Null
                    & netsh.exe int tcp set global autotuninglevel=normal 2>$null | Out-Null
                    Set-NetOffloadGlobalSetting -ReceiveSegmentCoalescing Disabled -PacketCoalescingFilter Disabled -ReceiveSideScaling Enabled -ErrorAction Stop | Out-Null
                    foreach ($pn in $netTargets.PhysicalNics) {
                        Disable-NetAdapterRsc -Name $pn.Name -IPv4 -IPv6 -NoRestart -ErrorAction SilentlyContinue | Out-Null
                    }
                    $manifest.TcpNdisPrior = $priorNetSnap
                } catch {
                    & $RecordSkippedOrProtected 'TcpNdisGlobalOffload' "$($_.Exception.Message)"
                }
            }

            # Per-interface TcpAckFrequency=1, TCPNoDelay=1, TcpDelAckTicks=0 on physical NICs + active trading VPN
            foreach ($tcpTarget in @($netTargets.PhysicalNics + $netTargets.ActiveVpns)) {
                if (-not $tcpTarget -or -not $tcpTarget.TcpRegPath) { continue }
                [void](& $SetRegTracked $tcpTarget.TcpRegPath 'TcpAckFrequency' 1 'DWord')
                [void](& $SetRegTracked $tcpTarget.TcpRegPath 'TCPNoDelay' 1 'DWord')
                [void](& $SetRegTracked $tcpTarget.TcpRegPath 'TcpDelAckTicks' 0 'DWord')
            }

            foreach ($nic in $netTargets.PhysicalNics) {
                $nicMuts = @(Get-NicDesiredMutations -Nic $nic -ItrMode $Plan.NicItrMode -KeepWol $Plan.PreserveWol)
                foreach ($nm in $nicMuts) {
                    if ($nm.NeedsChange) {
                        if (& $SetRegTracked $nm.Path $nm.Name $nm.TargetVal $nm.Kind) {
                            [void]$nicsToRestart.Add($nic.Name)
                        }
                    }
                }

                # NetAdapterCx / WDF D0 working-state power lock
                if ($nic.WdfKeyExists -and ($null -eq $nic.WdfIdleState -or [int]$nic.WdfIdleState -ne 0)) {
                    if (& $SetRegTracked $nic.WdfRegPath 'IdleInWorkingState' 0 'DWord') {
                        [void]$nicsToRestart.Add($nic.Name)
                    }
                }
                try {
                    $pmBefore = Get-NetAdapterPowerManagement -Name $nic.Name -ErrorAction SilentlyContinue
                    Disable-NetAdapterPowerManagement -Name $nic.Name -NoRestart -ErrorAction Stop | Out-Null
                    $manifest.NicPowerMgmt += [ordered]@{
                        Name             = $nic.Name
                        HadCmdletSnapshot = ($null -ne $pmBefore)
                    }
                    [void]$nicsToRestart.Add($nic.Name)
                } catch {
                    & $RecordSkippedOrProtected "NicPowerMgmt:$($nic.Name)" "$($_.Exception.Message)"
                }

                # Prune L2 discovery protocols WITHOUT PS5.1-breaking -NoRestart, strictly protecting ms_pacer
                foreach ($cid in @('ms_lldp', 'ms_lltdio', 'ms_rspndr')) {
                    if (Test-ForbiddenNicUnbind -ComponentId $cid) { continue }
                    if ($nic.EnabledL2Discovery -contains $cid) {
                        try {
                            Disable-NetAdapterBinding -Name $nic.Name -ComponentID $cid -ErrorAction Stop | Out-Null
                            $manifest.NicBindings += [ordered]@{
                                AdapterName  = $nic.Name
                                ComponentId  = $cid
                                PriorEnabled = $true
                            }
                        } catch {
                            & $RecordSkippedOrProtected "NicBinding:$($nic.Name)\$cid" "$($_.Exception.Message)"
                        }
                    }
                }

                # Physical-NIC NetBIOS over TCP/IP off (skipping virtual/WSL/VPN adapters)
                [void](& $SetRegTracked $nic.NetbtRegPath 'NetbiosOptions' 2 'DWord')
                try {
                    $nac = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "SettingID='$($nic.Guid)'" -ErrorAction Stop | Select-Object -First 1
                    if ($nac) {
                        $priorNb = if ($null -ne $nac.TcpipNetbiosOptions) { [uint32]$nac.TcpipNetbiosOptions } else { [uint32]0 }
                        if ($priorNb -ne 2) {
                            $nbRes = Invoke-CimMethod -InputObject $nac -MethodName 'SetTcpipNetbios' -Arguments @{ TcpipNetbiosOptions = [uint32]2 } -ErrorAction Stop
                            if ($nbRes -and ($nbRes.ReturnValue -eq 0 -or $nbRes.ReturnValue -eq 1)) {
                                $manifest.NetbiosInterfaces += [ordered]@{
                                    Guid               = $nic.Guid
                                    PriorNetbiosOption = $priorNb
                                }
                            }
                        }
                    }
                } catch {
                    & $RecordSkippedOrProtected "NetBIOS:$($nic.Name)" "$($_.Exception.Message)"
                }
            }

            if ($netTargets.PhysicalNics.Count -gt 0) {
                [void](& $SetServiceTracked 'lmhosts' 'Manual' 'Stopped')
            }
        }

        # --- D. Multi-Scheme Desktop AC Power Lockdowns & 4-Layer USB/HID Sleep Lockdown ---
        if ($ctx.IsDesktop -and $Plan.Profile -ne 'QuietWorkstation') {
            $allNonSaver = $Plan.NonSaverSchemes
            $lockdownSettings = @(Get-DesktopPowerSettings)
            foreach ($sch in $allNonSaver) {
                foreach ($ls in $lockdownSettings) {
                    [void](& $SetPowerTrackedScheme $sch.Guid $ls.Sub $ls.Set 0 $ls.DC)
                }
            }

            [void](& $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\USB' 'DisableSelectiveSuspend' 1 'DWord')
            [void](& $SetRegTracked 'HKLM:\SYSTEM\CurrentControlSet\Services\USBHUB3\Parameters' 'DisableSelectiveSuspend' 1 'DWord')

            foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\HID', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
                if (-not (Test-Path -LiteralPath $root)) { continue }
                $always = ($root -match '\\USB$|\\USBSTOR$')
                foreach ($dev in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                    foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                        $dpRaw = Join-Path $inst.PSPath 'Device Parameters'
                        if (-not (Test-Path -LiteralPath $dpRaw)) { continue }
                        $dp = $dpRaw -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE\\', 'HKLM:\'
                        $it = Get-Item -LiteralPath $dp -ErrorAction SilentlyContinue
                        if (-not $it) { continue }
                        $vNames = @($it.GetValueNames())
                        foreach ($vn in @('EnhancedPowerManagementEnabled', 'AllowIdleIrpInD3', 'DeviceSelectiveSuspended', 'SelectiveSuspendOn')) {
                            $ex = ($vNames -contains $vn)
                            if ($always -or $ex) {
                                $cv = if ($ex) { $it.GetValue($vn) } else { $null }
                                if ($cv -ne 0) {
                                    [void](& $SetRegTracked $dp $vn 0 'DWord')
                                }
                            }
                        }
                    }
                }
            }

            foreach ($wmiObj in @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue)) {
                if ($wmiObj.Enable -eq $true -and $wmiObj.InstanceName -match '^USB\\|^HID\\|^USBSTOR\\|ROOT_HUB') {
                    try {
                        Set-CimInstance -InputObject $wmiObj -Property @{ Enable = $false } -ErrorAction Stop
                        $manifest.WmiPowerEnabled += "$($wmiObj.InstanceName)"
                    } catch {
                        & $RecordSkippedOrProtected "WmiPower:$($wmiObj.InstanceName)" "$($_.Exception.Message)"
                    }
                }
            }
        }

        & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null

        foreach ($rn in $nicsToRestart) {
            Restart-NetAdapter -Name $rn -ErrorAction SilentlyContinue
        }
    } finally {
        & $SaveManifest

        $selfPath = $PSCommandPath
        $rbContent = @(
            '#Requires -RunAsAdministrator'
            '<# Auto-generated SiliconForge 1-Click Rollback Wrapper (v1.0.7) #>'
            'param([string]$ManifestPath = "")'
            'if (-not $ManifestPath) {'
            "    `$ManifestPath = '$manifestFile'"
            '}'
            "& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '$selfPath' -Mode Rollback -BackupPath `$ManifestPath"
        ) -join "`r`n"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($rollbackFile, $rbContent + "`r`n", $utf8NoBom)
        $rbErrors = @(Test-PowerShellAstClean -ScriptFile $rollbackFile)
        if ($rbErrors.Count -gt 0) {
            Write-Warning "AST validation warning on Rollback-SiliconForge.ps1: $($rbErrors[0].Message)"
        } else {
            Write-Host "  Rollback Script : $rollbackFile (AST-verified)" -ForegroundColor Green
        }
    }

    Write-Host 'Apply complete. Reboot once if PCI MSI flags or USB controller parameters changed.' -ForegroundColor Green
}

# ==============================================================================
# 7. MODE: ROLLBACK (RESTORE EXACT PRIOR STATES FROM JSON MANIFEST)
# ==============================================================================
function Restore-PowerSettingIndices {
    param($Entry)
    if ($null -eq $Entry -or -not $Entry.PSObject.Properties['SubGroupGuid'] -or -not $Entry.PSObject.Properties['SettingGuid']) {
        Write-Warning 'Skipping incomplete power setting entry.'
        return
    }
    # Missing or null means this side was not backed up. Do not coerce it to zero.
    $targets = [ordered]@{}
    foreach ($side in 'AC','DC') {
        $prior = $Entry.PSObject.Properties["Prior$side"]
        if (-not $prior -or $null -eq $prior.Value) { continue }
        $value = $prior.Value
        if (($value -isnot [int] -and $value -isnot [long] -and $value -isnot [uint32]) -or
            $value -lt 0 -or $value -gt [uint32]::MaxValue) {
            Write-Warning "Skipping $side for $($Entry.SettingGuid): invalid prior index."
            continue
        }
        $targets[$side] = $value
    }
    if (-not $targets.Count) { return }

    # Legacy manifests without a scheme used SCHEME_CURRENT. Resolve it once.
    $scheme = if ($Entry.PSObject.Properties['SchemeGuid']) { $Entry.SchemeGuid } else { 'SCHEME_CURRENT' }
    $cur = Get-PowerSettingIndices -SubGroupGuid $Entry.SubGroupGuid -SettingGuid $Entry.SettingGuid -SchemeGuid $scheme
    foreach ($side in $targets.Keys) {
        if ($null -eq $cur.$side) {
            Write-Warning "Skipping $side for $($Entry.SettingGuid): current index unavailable."
            continue
        }
        if ($cur.$side -eq $targets[$side]) { continue }
        try {
            Set-PowerValueIndex $cur.SchemeGuid $Entry.SubGroupGuid $Entry.SettingGuid $side $targets[$side]
        } catch {
            Write-Warning "Could not restore $side index for $($Entry.SettingGuid): $($_.Exception.Message)"
        }
    }
}

function Invoke-RollbackOptimization {
    param([string]$InputBackupPath)

    if (-not (Test-IsAdmin)) {
        Write-Error 'Rollback mode requires an elevated (Administrator) PowerShell session.'
        exit 1
    }

    $resolvedFile = $InputBackupPath
    if (-not $resolvedFile) {
        $resolvedFile = Join-Path (Get-Location).Path 'siliconforge_backups'
    }
    if (Test-Path -LiteralPath $resolvedFile -PathType Container) {
        $latest = Get-ChildItem -LiteralPath $resolvedFile -Filter 'state_backup_*.json' -File -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | Select-Object -First 1
        if ($latest) { $resolvedFile = $latest.FullName }
    }
    if (-not (Test-Path -LiteralPath $resolvedFile -PathType Leaf)) {
        Write-Error "State backup JSON not found: $resolvedFile"
        exit 1
    }

    Write-Host '=== SiliconForge Rollback Mode (v1.0.7) ===' -ForegroundColor Cyan
    Write-Host "  Restoring from: $resolvedFile"
    $state = Get-Content -LiteralPath $resolvedFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $restartNics = $false

    # 1. Restore Registry Values in reverse order
    $regList = @($state.RegistryValues)
    for ($i = $regList.Count - 1; $i -ge 0; $i--) {
        $rv = $regList[$i]
        if ($rv.Path -match '\{4d36e972-e325-11ce-bfc1-08002be10318\}|\\WDF$') { $restartNics = $true }
        if ($rv.HadValue) {
            if (-not (Test-Path -LiteralPath $rv.Path)) {
                New-Item -Path $rv.Path -Force -ErrorAction SilentlyContinue | Out-Null
            }
            $valToWrite = if ($rv.Kind -eq 'Binary' -and $rv.ValueBase64) {
                [Convert]::FromBase64String("$($rv.ValueBase64)")
            } else {
                $rv.Value
            }
            New-ItemProperty -LiteralPath $rv.Path -Name $rv.Name -Value $valToWrite -PropertyType $rv.Kind -Force -ErrorAction SilentlyContinue | Out-Null
        } else {
            Remove-ItemProperty -LiteralPath $rv.Path -Name $rv.Name -ErrorAction SilentlyContinue
        }
    }

    # 2. Restore Services
    foreach ($sv in @($state.Services)) {
        Set-Service -Name $sv.Name -StartupType $sv.StartType -ErrorAction SilentlyContinue
        if ($sv.WasRunning) {
            Start-Service -Name $sv.Name -ErrorAction SilentlyContinue
        } else {
            Stop-Service -Name $sv.Name -Force -ErrorAction SilentlyContinue
        }
    }

    # 3. Restore MMAgent
    if ($null -ne $state.MmAgent) {
        if ($state.MmAgent.MemoryCompression) { Enable-MMAgent -MemoryCompression -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -MemoryCompression -ErrorAction SilentlyContinue | Out-Null }

        if ($state.MmAgent.ApplicationLaunchPrefetching) { Enable-MMAgent -ApplicationLaunchPrefetching -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -ApplicationLaunchPrefetching -ErrorAction SilentlyContinue | Out-Null }

        if ($state.MmAgent.ApplicationPreLaunch) { Enable-MMAgent -ApplicationPreLaunch -ErrorAction SilentlyContinue | Out-Null }
        else { Disable-MMAgent -ApplicationPreLaunch -ErrorAction SilentlyContinue | Out-Null }
    }

    # 4. Restore Multi-Scheme Power Subgroup Indices & Active Power Scheme
    foreach ($ps in @($state.PowerSettings)) {
        Restore-PowerSettingIndices $ps
    }
    if ($state.PriorActiveScheme) {
        & powercfg.exe /setactive "$($state.PriorActiveScheme)" 2>$null | Out-Null
    } else {
        & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null
    }

    # 5. Restore NTFS DisableLastAccess & Ntfs8dot3Prior
    if ($null -ne $state.NtfsLastAccessRaw) {
        $rawMode = ([int64]$state.NtfsLastAccessRaw) -band 0x7
        & fsutil.exe behavior set DisableLastAccess $rawMode 2>$null | Out-Null
    }
    if ($state.PSObject.Properties['Ntfs8dot3Prior'] -and $null -ne $state.Ntfs8dot3Prior) {
        $p83 = [int]$state.Ntfs8dot3Prior
        if ($p83 -ge 0 -and $p83 -le 3) {
            & fsutil.exe 8dot3name set $p83 2>$null | Out-Null
        }
    }

    # 6. Restore Dynamic Ports
    foreach ($np in @($state.NetshDynamicPorts)) {
        if ([int]$np.Start -ge 1025 -and [int]$np.Num -ge 255) {
            & netsh.exe int $np.Family set dynamicport $np.Transport start=$($np.Start) num=$($np.Num) 2>$null | Out-Null
        }
    }

    # 7. Restore Global TCP/NDIS Offloads, NIC Power Management, NIC Bindings & NetBIOS
    if ($state.PSObject.Properties['TcpNdisPrior'] -and $null -ne $state.TcpNdisPrior) {
        $tp = $state.TcpNdisPrior
        if ($tp.GlobalRsc) {
            $rscCmd = if ("$($tp.GlobalRsc)" -eq 'Enabled') { 'enabled' } else { 'disabled' }
            & netsh.exe int tcp set global "rsc=$rscCmd" 2>$null | Out-Null
            Set-NetOffloadGlobalSetting -ReceiveSegmentCoalescing "$($tp.GlobalRsc)" -ErrorAction SilentlyContinue | Out-Null
        }
        if ($tp.GlobalPcf) {
            Set-NetOffloadGlobalSetting -PacketCoalescingFilter "$($tp.GlobalPcf)" -ErrorAction SilentlyContinue | Out-Null
        }
        if ($tp.GlobalRss) {
            $rssCmd = if ("$($tp.GlobalRss)" -eq 'Enabled') { 'enabled' } else { 'disabled' }
            & netsh.exe int tcp set global "rss=$rssCmd" 2>$null | Out-Null
            Set-NetOffloadGlobalSetting -ReceiveSideScaling "$($tp.GlobalRss)" -ErrorAction SilentlyContinue | Out-Null
        }
        if ($tp.AutoTuningLevel) {
            & netsh.exe int tcp set global "autotuninglevel=$($tp.AutoTuningLevel.ToLowerInvariant())" 2>$null | Out-Null
        }
        if ($tp.PSObject.Properties['AdapterRsc'] -and $tp.AdapterRsc) {
            foreach ($ar in @($tp.AdapterRsc)) {
                if ($ar.IPv4 -and $ar.IPv6) {
                    Enable-NetAdapterRsc -Name $ar.Name -IPv4 -IPv6 -NoRestart -ErrorAction SilentlyContinue | Out-Null
                } elseif ($ar.IPv4) {
                    Enable-NetAdapterRsc -Name $ar.Name -IPv4 -NoRestart -ErrorAction SilentlyContinue | Out-Null
                } elseif ($ar.IPv6) {
                    Enable-NetAdapterRsc -Name $ar.Name -IPv6 -NoRestart -ErrorAction SilentlyContinue | Out-Null
                }
            }
        }
    }

    if ($state.PSObject.Properties['NicPowerMgmt'] -and $state.NicPowerMgmt) {
        foreach ($npm in @($state.NicPowerMgmt)) {
            if ($npm.HadCmdletSnapshot) {
                Enable-NetAdapterPowerManagement -Name $npm.Name -NoRestart -ErrorAction SilentlyContinue | Out-Null
                $restartNics = $true
            }
        }
    }

    if ($state.PSObject.Properties['NicBindings'] -and $state.NicBindings) {
        foreach ($nb in @($state.NicBindings)) {
            if ($nb.PriorEnabled) {
                Enable-NetAdapterBinding -Name $nb.AdapterName -ComponentID $nb.ComponentId -ErrorAction SilentlyContinue | Out-Null
            } else {
                Disable-NetAdapterBinding -Name $nb.AdapterName -ComponentID $nb.ComponentId -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }

    if ($state.PSObject.Properties['NetbiosInterfaces'] -and $state.NetbiosInterfaces) {
        foreach ($nbi in @($state.NetbiosInterfaces)) {
            $nac = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "SettingID='$($nbi.Guid)'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($nac) {
                Invoke-CimMethod -InputObject $nac -MethodName 'SetTcpipNetbios' -Arguments @{ TcpipNetbiosOptions = [uint32]$nbi.PriorNetbiosOption } -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }

    # 8. Re-enable any Disabled dGPU PCI HDA PnP Devices
    if ($state.PSObject.Properties['DisabledPnpDevices'] -and $state.DisabledPnpDevices) {
        foreach ($devId in @($state.DisabledPnpDevices)) {
            if ($devId) {
                Enable-PnpDevice -InstanceId "$devId" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }

    # 9. Restore Defender settings
    if ($null -ne $state.DefenderScanCpu) {
        Set-MpPreference -ScanAvgCPULoadFactor ([int]$state.DefenderScanCpu) -ErrorAction SilentlyContinue
    }
    foreach ($ep in @($state.AddedDefenderPaths)) {
        Remove-MpPreference -ExclusionPath $ep -ErrorAction SilentlyContinue
    }

    # 10. Restore WMI USB PowerSave flags
    $wmiSet = @($state.WmiPowerEnabled)
    if ($wmiSet.Count -gt 0) {
        foreach ($w in @(Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue)) {
            if ($wmiSet -contains "$($w.InstanceName)") {
                Set-CimInstance -InputObject $w -Property @{ Enable = $true } -ErrorAction SilentlyContinue
            }
        }
    }

    if ($restartNics) {
        foreach ($phys in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.PhysicalMediaType -eq '802.3' })) {
            Restart-NetAdapter -Name $phys.Name -ErrorAction SilentlyContinue
        }
    }

    Write-Host 'Rollback complete. Review any warnings for skipped settings.' -ForegroundColor Green
}

# ==============================================================================
# 8. ENTRYPOINT ROUTER
# ==============================================================================
$liveCtx = Get-LiveSystemContext
$effectiveProfile = if ($PSBoundParameters.ContainsKey('Profile')) { $Profile } else { Select-AutoProfile -Ctx $liveCtx }

if ($Mode -eq 'Rollback') {
    Invoke-RollbackOptimization -InputBackupPath $BackupPath
    exit 0
}

if ($Mode -eq 'GenerateModeSwitcher') {
    $switcherPath = Write-ModeSwitcherScript -TargetDirectory $OutputDir -Ctx $liveCtx
    if ($Json) {
        [pscustomobject]@{
            mode          = 'GenerateModeSwitcher'
            switcher_path = $switcherPath
            faceit_driver = $liveCtx.FaceitPresent
            hvci_locked   = $liveCtx.HvciLocked
            cpu_class     = $liveCtx.CpuClass
        } | ConvertTo-Json -Depth 5
    } else {
        Write-Host "Generated zero-reboot mode switcher: $switcherPath" -ForegroundColor Green
        Write-Host "  Usage: powershell -ExecutionPolicy Bypass -File `"$switcherPath`" -Action Status|Work|Trading|Gaming|Toggle"
    }
    exit 0
}

$planObj = Build-OptimizationPlan `
    -Ctx $liveCtx `
    -SelectedProfile $effectiveProfile `
    -SelectedNicItrMode $NicItrMode `
    -OptInDisableGpuHda ([bool]$DisableUnusedGpuHda) `
    -OptKeepWol ([bool]$PreserveWakeOnLan)

if ($Mode -eq 'DryRun') {
    if ($Json) {
        $planObj | ConvertTo-Json -Depth 8
        exit 0
    }

    Write-Host '================================================================================' -ForegroundColor Cyan
    Write-Host '  SILICONFORGE WINDOWS & NETWORK OPTIMIZER v1.0.7 - READ-ONLY DRY RUN' -ForegroundColor Cyan
    Write-Host '================================================================================' -ForegroundColor Cyan
    Write-Host ("  CPU Architecture : {0} [{1}] ({2}C/{3}T, SMT Intact={4})" -f $liveCtx.CpuName, $liveCtx.CpuClass, $liveCtx.Cores, $liveCtx.Logical, $liveCtx.SmtIntact)
    Write-Host ("  Memory & Chassis : {0} GB RAM | Desktop AC={1} | Boot HDD={2} | Bluetooth={3}" -f $liveCtx.RamGB, $liveCtx.IsDesktop, $liveCtx.BootIsHdd, $liveCtx.BluetoothPresent)
    Write-Host ("  Active Workloads : WSL2/Docker={0} | Riot Vanguard={1} | FACEIT driver={4} | hvci_locked={2} | Wireless/8K HID={3}" -f $liveCtx.HasWslOrDocker, $liveCtx.VanguardPresent, $liveCtx.HvciLocked, $liveCtx.WirelessCount, $liveCtx.FaceitPresent)
    Write-Host ("  Selected Profile : {0} | NicItrMode={1} | DisableUnusedGpuHda={2} | Elevated={3}" -f $planObj.Profile, $planObj.NicItrMode, $planObj.DisableUnusedHda, $liveCtx.IsAdmin)
    Write-Host '--------------------------------------------------------------------------------' -ForegroundColor DarkGray

    Write-Host "`n[1] PROPOSED OPTIMIZATION PLAN:" -ForegroundColor Yellow
    foreach ($item in $planObj.ProposedTweaks) {
        $tagColor = if ($item.Status -eq 'PROPOSED_CHANGE') { 'Yellow' } else { 'Green' }
        Write-Host ("  [{0}] ({1}) {2}" -f $item.Status, $item.Category, $item.Target) -ForegroundColor $tagColor
        Write-Host ("      Current  : {0}" -f $item.CurrentValue)
        Write-Host ("      Proposed : {0}" -f $item.ProposedValue)
        Write-Host ("      Why      : {0}" -f $item.Reason) -ForegroundColor DarkGray
    }

    if ($planObj.SkippedItems.Count -gt 0) {
        Write-Host "`n[2] WORKLOAD-ADAPTED / SKIPPED ITEMS:" -ForegroundColor Cyan
        foreach ($sk in $planObj.SkippedItems) {
            Write-Host ("  [SKIP] {0} -> {1}" -f $sk.Item, $sk.Reason)
        }
    }

    Write-Host "`n[3] PROTECTED INVARIANTS & HARD ANTI-EXAMPLE GUARDS:" -ForegroundColor Magenta
    foreach ($pg in $planObj.ProtectedGuards) {
        Write-Host ("  [GUARD] {0}: {1}" -f $pg.Guard, $pg.Detail)
    }

    $changeCount = @($planObj.ProposedTweaks | Where-Object { $_.Status -eq 'PROPOSED_CHANGE' }).Count
    Write-Host "`nSummary: $changeCount item(s) require updates; $(($planObj.ProposedTweaks.Count - $changeCount)) item(s) already optimal." -ForegroundColor Cyan
    exit 0
}

if ($Mode -eq 'Apply') {
    Invoke-ApplyOptimization -Plan $planObj -TargetDir $OutputDir
    exit 0
}
