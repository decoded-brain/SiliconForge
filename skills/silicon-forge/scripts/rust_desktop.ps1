<#
.SYNOPSIS
    SiliconForge Rust desktop: replaces everyday Windows apps with Rust alternatives, for the current user only.

.DESCRIPTION
    Works in Windows PowerShell 5.1 and PowerShell 7+, without elevation and without replacing system files.
      List      Shows the catalogue in assets/rust-desktop.json.
      Inventory Reports running or discoverable candidates and possible overlap. Does not install or change settings.
      DryRun    Default. Finds the current official releases and writes a plan with every change. Installs nothing.
      Apply     Installs exactly the approved plan. Needs -PlanPath and the code printed by DryRun in -ConfirmPlan.
      Verify    Compares files, registry, shortcuts and PATH with the journal and looks for autostart entries the apps added.
      Rollback  Undoes the journaled changes, newest first. Values edited later are kept and reported.

    Every registry write goes to HKCU and must match an allowlist. Defaults protected by UserChoice stay with the user.
    A file that Defender or another antivirus detects is skipped. The script never adds exclusions or restores quarantined files.

.PARAMETER Components
    Component ids, group names, 'recommended' (default) or 'all'. Rollback accepts ids and undoes everything when omitted.

.PARAMETER Hotkeys
    Plans the suggested Ctrl+Alt hotkeys. Off by default because Ctrl+Alt equals AltGr on many keyboard layouts.

.PARAMETER RemoveFiles
    Rollback also deletes installed program files that are unchanged. Changed files and new data stay.

.PARAMETER CleanAutostart
    Verify removes autostart entries that point into the install folder and are not in the journal.
#>
[CmdletBinding()]
param(
    [ValidateSet('List', 'Inventory', 'DryRun', 'Apply', 'Verify', 'Rollback')]
    [string]$Mode = 'DryRun',
    [string[]]$Components = @(),
    [string]$PlanPath = '',
    [string]$ConfirmPlan = '',
    [string]$Root = '',
    [switch]$Hotkeys,
    [switch]$SkipRestorePoint,
    [switch]$RemoveFiles,
    [switch]$CleanAutostart,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$script:EnginePath = $PSCommandPath
$script:CataloguePath = Join-Path (Split-Path (Split-Path $PSCommandPath)) 'assets/rust-desktop.json'
if (-not $Root) { $Root = [IO.Path]::Combine("$env:LOCALAPPDATA", 'SiliconForge', 'RustDesktop') }
$script:Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$script:StartMenu = [IO.Path]::Combine([Environment]::GetFolderPath('Programs'), 'Rust Desktop')
$script:RegRoot = ''   # Tests point this at a disposable HKCU key.
$script:RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run'

# ==============================================================================
# 1. WINDOWS BOUNDARY (tests replace these functions)
# ==============================================================================
# Registry data travels as text: '=' + value, or '#' + base64 for Binary and MultiString.
# The prefix also stops PowerShell 7 from turning date-like strings in the journal into DateTime.
function New-RegState([bool]$Exists, [string]$Kind, [string]$Data) { [pscustomobject]@{ Exists = $Exists; Kind = $Kind; Data = $Data } }

function Get-RegValue($Key, $Name) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RegRoot + $Key)
    if (-not $k) { return New-RegState $false '' '' }
    try {
        if ($k.GetValueNames() -notcontains $Name) { return New-RegState $false '' '' }
        $kind = "$($k.GetValueKind($Name))"
        $value = $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        $data = switch ($kind) {
            'Binary' { '#' + [Convert]::ToBase64String([byte[]]$value) }
            'None' { '#' + [Convert]::ToBase64String([byte[]]$value) }
            'MultiString' { '#' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(($value -join "`0"))) }
            default { "=$value" }
        }
        New-RegState $true $kind $data
    } finally { $k.Dispose() }
}

function Set-RegValue($Key, $Name, $Kind, $Data) {
    $raw = $Data.Substring(1)
    $value = switch ($Kind) {
        'Binary' { , [Convert]::FromBase64String($raw) }
        'None' { , [Convert]::FromBase64String($raw) }
        'MultiString' { , [string[]]([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($raw)) -split "`0") }
        'DWord' { [int]$raw }
        'QWord' { [long]$raw }
        default { $raw }
    }
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($script:RegRoot + $Key)
    try { $k.SetValue($Name, $value, [Microsoft.Win32.RegistryValueKind]$Kind) } finally { $k.Dispose() }
}

function Remove-RegValue($Key, $Name) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RegRoot + $Key, $true)
    if ($k) { try { $k.DeleteValue($Name, $false) } finally { $k.Dispose() } }
}

function Test-RegKey($Key) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RegRoot + $Key)
    if ($k) { $k.Dispose(); return $true }
    $false
}

function Remove-EmptyRegKey($Key) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RegRoot + $Key)
    if (-not $k) { return }
    $empty = $k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0
    $k.Dispose()
    if ($empty) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($script:RegRoot + $Key, $false) }
}

function Remove-RegTree($Key) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:RegRoot + $Key, $false) }

function Get-RegValueNames($Key) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RegRoot + $Key)
    if ($k) { try { $k.GetValueNames() } finally { $k.Dispose() } }
}

function Invoke-GitHub($Path) {
    $headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'SiliconForge' }
    if ($env:GITHUB_TOKEN) { $headers.Authorization = "Bearer $env:GITHUB_TOKEN" }
    try { Invoke-RestMethod -Uri "https://api.github.com/$Path" -Headers $headers -TimeoutSec 30 }
    catch {
        $response = $_.Exception.PSObject.Properties['Response']
        $status = if ($response -and $response.Value) { [int]$response.Value.StatusCode } else { 0 }
        if ($status -eq 404) { return $null }
        if ($status -in 403, 429) { throw 'GitHub API limit reached. Try again later or set GITHUB_TOKEN.' }
        throw
    }
}

function Save-Asset($Url, $File) { Invoke-WebRequest -Uri $Url -OutFile $File -UseBasicParsing -TimeoutSec 600 }

function Get-DesktopShell {
    try {
        if (-not ('SiliconForge.ShellOwner' -as [type])) {
            Add-Type -Namespace SiliconForge -Name ShellOwner -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr GetShellWindow();
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr window, out uint processId);
'@
        }
        $window = [SiliconForge.ShellOwner]::GetShellWindow()
        if ($window -eq [IntPtr]::Zero) { return 'unknown' }
        [uint32]$owner = 0
        [void][SiliconForge.ShellOwner]::GetWindowThreadProcessId($window, [ref]$owner)
        $process = Get-Process -Id $owner -ErrorAction Stop
        if ($process.ProcessName -ieq 'explorer') { 'explorer' } else { 'other' }
    } catch { 'unknown' }
}

function Get-MachineState {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { return [pscustomobject]@{ Windows = $false; Build = 0; Arch = ''; Elevated = $false; SmartAppControl = 'unknown'; Antivirus = 'none'; Shell = 'unknown'; PermanentDeleteDrives = @() } }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $sac = 'off'
    try {
        $state = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy').VerifiedAndReputablePolicyState
        if ($state -eq 1) { $sac = 'on' } elseif ($state -eq 2) { $sac = 'evaluation' }
    } catch {}
    $av = 'none'
    try { $s = Get-MpComputerStatus; if ($s.AntivirusEnabled -and $s.RealTimeProtectionEnabled) { $av = 'defender' } } catch {}
    if ($av -eq 'none') {
        # Bits 12-15 of productState are 1 while a registered antivirus is on.
        try { if (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Where-Object { (($_.productState -shr 12) -band 0xF) -eq 1 }) { $av = 'other' } } catch {}
    }
    $drives = @()
    try {
        $drives = @(Get-CimInstance Win32_Volume | Where-Object { $_.DriveLetter -and $_.DeviceID -match '\{[0-9a-f-]+\}' } | ForEach-Object {
                $bin = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\$($Matches[0])"
                if ((Test-Path $bin) -and (Get-Item $bin).GetValue('NukeOnDelete') -eq 1) { $_.DriveLetter }
            })
    } catch {}
    [pscustomobject]@{
        Windows = $true; Build = [Environment]::OSVersion.Version.Build; Arch = "$env:PROCESSOR_ARCHITECTURE"
        Elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        SmartAppControl = $sac; Antivirus = $av; PermanentDeleteDrives = $drives
        Shell = Get-DesktopShell
    }
}

function Invoke-AntivirusScan($Path) {
    # Real-time protection has already seen the files. This asks Defender for an explicit verdict.
    # Exit code 0 also means "found and removed", so read the detection history as well.
    $scanner = Join-Path "$env:ProgramFiles" 'Windows Defender\MpCmdRun.exe'
    if (-not (Test-Path $scanner)) { return 'unavailable' }
    $ErrorActionPreference = 'Continue'
    & $scanner -Scan -ScanType 3 -File $Path *> $null
    $code = $LASTEXITCODE
    $hits = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { "$($_.Resources)".IndexOf($Path, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($hits.Count) { return 'detected' }
    if ($code -eq 0) { 'clean' } else { 'failed' }
}

function Get-SignatureState($File) {
    $s = Get-AuthenticodeSignature -LiteralPath $File
    if ("$($s.Status)" -eq 'Valid') { return "signed by $($s.SignerCertificate.Subject)" }
    if ("$($s.Status)" -eq 'NotSigned') { return 'unsigned' }
    if ("$($s.Status)" -eq 'HashMismatch') { return 'tampered' }
    "untrusted ($($s.Status))"
}

function Confirm-AttestationWithGh($File, $Repo) {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { return 'unavailable' }
    $ErrorActionPreference = 'Continue'
    & gh auth status *> $null
    if ($LASTEXITCODE -ne 0) { return 'unavailable' }
    & gh attestation verify $File --repo $Repo *> $null
    if ($LASTEXITCODE -eq 0) { 'verified' } else { 'failed' }
}

function New-Shortcut($Path, $Target, $Arguments, $Hotkey) {
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($Path)
    $link.TargetPath = $Target; $link.Arguments = $Arguments; $link.WorkingDirectory = Split-Path $Target
    if ($Hotkey) { $link.Hotkey = $Hotkey }
    $link.Save()
}

function Send-ShellRefresh {
    if (-not ('SiliconForge.Shell' -as [type])) {
        Add-Type -Namespace SiliconForge -Name Shell -MemberDefinition @"
[DllImport("shell32.dll")] public static extern void SHChangeNotify(int e, uint f, IntPtr a, IntPtr b);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, string l, uint f, uint t, out IntPtr r);
"@
    }
    [SiliconForge.Shell]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
    $r = [IntPtr]::Zero
    [void][SiliconForge.Shell]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [IntPtr]::Zero, 'Environment', 2, 3000, [ref]$r)
}

function New-RestorePoint {
    # The only elevated step. Windows may skip a second point within 24 hours, so check that ours exists.
    $name = "SiliconForge Rust desktop $(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $command = "Checkpoint-Computer -Description '$name' -RestorePointType MODIFY_SETTINGS; if (Get-ComputerRestorePoint | Where-Object Description -eq '$name') { exit 0 } else { exit 1 }"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    try {
        $p = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList "-NoProfile -EncodedCommand $encoded"
        $p.ExitCode -eq 0
    } catch { $false }
}

function Stop-ResidentApp($Exe, $Arguments) {
    # Asks the app to quit so it can restore what it holds, such as the Win key.
    if (Test-Path -LiteralPath $Exe) { $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru; [void]$p.WaitForExit(5000); Start-Sleep -Seconds 1 }
}
function Test-CommandProgram($Command) {
    # Unquoted commands may hold spaces, so try every longer prefix as Windows does.
    # A relative program such as explorer.exe cannot be checked and counts as present.
    $text = [Environment]::ExpandEnvironmentVariables("$Command".Trim())
    # Windows PowerShell 5.1 throws on characters a path cannot hold, so stop before the first one.
    if ($text -match '^"([^"<>|]+)"') { $candidates = @($Matches[1]) }
    else { $words = @(($text -split '["<>|]')[0].TrimEnd() -split ' '); $candidates = @(for ($i = 0; $i -lt $words.Count; $i++) { $words[0..$i] -join ' ' }) }
    if (-not [IO.Path]::IsPathRooted($candidates[0])) { return $true }
    @($candidates | Where-Object { [IO.File]::Exists($_) -or [IO.File]::Exists("$_.exe") }).Count -gt 0
}

function Get-OtherStartupItems {
    # Autostart outside the Run key: Startup folder shortcuts and this user's scheduled tasks.
    $shell = New-Object -ComObject WScript.Shell
    foreach ($f in @(Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('Startup')) -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{ Kind = 'shortcut'; Name = $f.Name; Path = $f.FullName; Target = "$($shell.CreateShortcut($f.FullName).TargetPath)" }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        foreach ($x in @($t.Actions)) { if ($x.PSObject.Properties['Execute'] -and $x.Execute) { [pscustomobject]@{ Kind = 'task'; Name = $t.TaskName; Path = $t.TaskPath; Target = "$($x.Execute)".Trim('"') } } }
    }
}
function Remove-OtherStartupItem($Item) {
    if ($Item.Kind -eq 'task') { Unregister-ScheduledTask -TaskName $Item.Name -TaskPath $Item.Path -Confirm:$false } else { Remove-Item -LiteralPath $Item.Path -Force }
}
function Get-UserSid { "$([Security.Principal.WindowsIdentity]::GetCurrent().User)" }
function Get-RunningPaths { Get-Process | ForEach-Object { try { $_.Path } catch {} } | Where-Object { $_ } }
function Find-ExistingCommand($Name) { $c = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { $c.Source } }
function Get-InstalledAppNames {
    foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty $key -ErrorAction SilentlyContinue | ForEach-Object { if ($_.PSObject.Properties['DisplayName'] -and $_.DisplayName) { [string]$_.DisplayName } }
    }
}

# Inventory is intentionally evidence, not a claim that an undiscovered app is absent.
function Get-DesktopInventory($Catalogue, $Running, $Installed) {
    foreach ($candidate in @(Get-Prop $Catalogue 'advisory' @())) {
        $found = @()
        foreach ($exe in @($candidate.executables)) {
            $found += @($Running | Where-Object { (Split-Path $_ -Leaf) -ieq $exe })
            $command = Find-ExistingCommand $exe
            if ($command) { $found += $command }
        }
        foreach ($name in @(Get-Prop $candidate 'installedNames' @())) {
            $found += @($Installed | Where-Object { $_ -ieq $name } | ForEach-Object { "Installed application: $_" })
        }
        $found = @($found | Select-Object -Unique)
        [pscustomobject]@{ Id = $candidate.id; Name = $candidate.name; Role = $candidate.role
            Status = $(if ($found.Count) { 'observed' } else { 'not-observed' }); Evidence = $found
            Guidance = $candidate.guidance; Verification = $candidate.verification }
    }
}

# ==============================================================================
# 2. FILES, HASHES AND THE CATALOGUE
# ==============================================================================
function Read-JsonFile($Path) { [IO.File]::ReadAllText($Path) | ConvertFrom-Json }
function Write-JsonFile($Path, $Value) {
    # Replace in one step so a crash cannot leave half a journal.
    $text = $Value | ConvertTo-Json -Depth 12
    [IO.File]::WriteAllText("$Path.tmp", $text, (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace("$Path.tmp", $Path, [NullString]::Value) } else { [IO.File]::Move("$Path.tmp", $Path) }
}
function Get-Hash($Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function New-Folder($Path) { if (-not (Test-Path -LiteralPath $Path)) { [void][IO.Directory]::CreateDirectory($Path) } }
function Test-InRoot($Path) { "$Path".StartsWith($script:Root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) }
function Get-Prop($Object, $Name, $Default = $null) { if ($Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name } else { $Default } }

function Read-Manifest($Path) {
    $m = Read-JsonFile $Path
    if ($m.schema -ne 1) { throw "Unsupported catalogue schema $($m.schema)" }
    $m
}

function Resolve-Selection([string[]]$Names) {
    $all = @($script:Manifest.components)
    # powershell.exe -File passes "a,b" as one string.
    $wanted = @(($Names -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($wanted.Count -eq 0) { $wanted = @('recommended') }
    $ids = foreach ($n in $wanted) {
        if ($n -eq 'all') { $all | Where-Object { -not (Get-Prop $_ 'alternativeTo') } | ForEach-Object { $_.id } }
        elseif ($script:Manifest.sets.PSObject.Properties[$n]) { $script:Manifest.sets.$n }
        elseif ($script:Manifest.groups.PSObject.Properties[$n]) { $all | Where-Object { $_.group -eq $n -and -not (Get-Prop $_ 'alternativeTo') } | ForEach-Object { $_.id } }
        elseif (@($all | ForEach-Object { $_.id }) -contains $n) { $n }
        elseif ($n -match 'winrust') { throw 'WinRust shell replacement is experimental and not automated by this script. See references/rust-desktop.md.' }
        else { throw "Unknown component '$n'. Run -Mode List." }
    }
    $picked = @($all | Where-Object { $ids -contains $_.id })
    if (@($picked | Where-Object { Get-Prop $_.integration 'folders' }).Count -gt 1) { throw 'Choose one folder handler. Only one app can open folders and Win+E.' }
    $picked
}

# ==============================================================================
# 3. PLAN
# ==============================================================================
$script:AllowedKeys = @(
    '^Software\\Classes\\Folder\\shell\\(open|explore)\\command$',
    '^Software\\Classes\\CLSID\\\{52205fd8-5dfb-447d-801a-d0b52f2e83e1\}\\shell\\opennewwindow\\command$',
    '^Software\\Classes\\CLSID\\\{(645FF040-5081-101B-9F08-00AA002F954E|20D04FE0-3AEA-1069-A2D8-08002B30309D)\}\\shell\\open\\command$',
    '^Software\\Classes\\(\*|Directory|Directory\\Background|SystemFileAssociations\\\.[a-z0-9]+)\\shell\\SiliconForge\.[a-z]+(\\command)?$',
    '^Software\\Classes\\SiliconForge\.[a-z]+(\\(shell|open|command|DefaultIcon))*$',
    '^Software\\Classes\\\.[a-z0-9]+\\OpenWithProgids$',
    '^Software\\SiliconForge\\RustDesktop\\[a-z]+\\Capabilities(\\FileAssociations)?$'
)
function Assert-AllowedKey($Key, $Name, $Data = '') {
    # The plan is data. Check it again before every write.
    if ($Key -notmatch '\.\.') {
        foreach ($p in $script:AllowedKeys) { if ($Key -match $p) { return } }
        if ($Key -eq 'Environment' -and $Name -eq 'Path') { return }
        if ($Key -eq 'Software\RegisteredApplications' -and $Name -match '^SiliconForge\.[a-z]+$') { return }
        if ($Key -eq $script:RunKey -and $Data.StartsWith("=`"$($script:Root)", [StringComparison]::OrdinalIgnoreCase)) { return }
    }
    throw "Refusing registry write outside the allowlist: HKCU\$Key [$Name]"
}

function Assert-OwnedName($Id, $Text) {
    # 'Key\' is a whole key, 'Key|Value' one value. The app's own name must be in it.
    $key, $name = $Text -split '\|', 2
    $leaf = if ($null -ne $name) { $name } else { ($key.TrimEnd('\') -split '\\')[-1] }
    if ($Text -notmatch '\.\.' -and $key -match '^Software\\' -and ($leaf -like "$Id*" -or $key -match '^Software\\Classes\\CLSID\\\{[0-9A-F-]{36}\}\\$')) { return }
    throw "Refusing to clean up HKCU\$Text"
}

function New-RegChange($Key, $Name, $Text, $Kind = 'String') { [pscustomobject]@{ Type = 'registry'; Key = $Key; Name = $Name; Kind = $Kind; Data = "=$Text" } }

function Get-FolderChanges($Exe) {
    # The verbs rustyfiles itself uses: folders, Win+E, the Recycle Bin and This PC.
    # An empty DelegateExecute is needed to override Explorer's own handler in HKLM.
    $classes = 'Software\Classes'
    $verbs = [ordered]@{
        "$classes\Folder\shell\open\command"                                              = "`"$Exe`" `"%1`""
        "$classes\Folder\shell\explore\command"                                           = "`"$Exe`" `"%1`""
        "$classes\CLSID\{52205fd8-5dfb-447d-801a-d0b52f2e83e1}\shell\opennewwindow\command" = "`"$Exe`""
        "$classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\open\command"          = "`"$Exe`" `"shell:RecycleBinFolder`""
        "$classes\CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\shell\open\command"          = "`"$Exe`" `"shell:MyComputerFolder`""
    }
    foreach ($key in $verbs.Keys) { New-RegChange $key 'DelegateExecute' ''; New-RegChange $key '' $verbs[$key] }
}

function Get-PlannedChanges($Component, $Dir, [bool]$WithHotkeys) {
    $i = $Component.integration; $id = $Component.id; $exe = Join-Path $Dir $Component.exe; $q = "`"$exe`""
    $classes = 'Software\Classes'; $progId = "SiliconForge.$id"
    $owns = @(Get-Prop $Component 'owns' @())
    if ($owns.Count) { [pscustomobject]@{ Type = 'owned'; Names = $owns } }
    foreach ($c in @(Get-Prop $i 'config' @())) {
        $path = $c.path.Replace('{appdata}', "$env:APPDATA").Replace('{localappdata}', "$env:LOCALAPPDATA").Replace('{app}', $Dir)
        [pscustomobject]@{ Type = 'config'; Path = [IO.Path]::GetFullPath($path); Content = $c.content.Replace('{exe}', $exe); Keep = @(if ($c.path.StartsWith('{app}')) { Get-Prop $Component 'keep' @() }) }
    }
    if (Get-Prop $i 'startMenu') {
        [pscustomobject]@{ Type = 'shortcut'; Path = Join-Path $script:StartMenu "$($Component.name).lnk"; Target = $exe; Arguments = "$(Get-Prop $i 'startArgs' '')"
            Hotkey = $(if ($WithHotkeys) { "$(Get-Prop $i 'hotkey' '')" } else { '' }) }
    }
    foreach ($command in @(Get-Prop $i 'commands' @())) {
        [pscustomobject]@{ Type = 'command'; Source = Join-Path $Dir $command; Path = Join-Path (Join-Path $script:Root 'bin') (Split-Path $command -Leaf) }
    }
    if (Get-Prop $i 'commands') { [pscustomobject]@{ Type = 'path'; Entry = Join-Path $script:Root 'bin' } }
    foreach ($m in @(Get-Prop $i 'contextMenu' @())) {
        foreach ($on in @($m.on)) {
            $place = switch ($on) { 'file' { '*' } 'folder' { 'Directory' } 'background' { 'Directory\Background' } default { "SystemFileAssociations\$on" } }
            $key = "$classes\$place\shell\$progId"
            New-RegChange $key '' $m.label
            New-RegChange $key 'Icon' $exe
            New-RegChange "$key\command" '' "$q $($m.args)"
        }
    }
    $open = Get-Prop $i 'openWith'
    if ($open) {
        # Offers the app in "Open with" and Default apps. The user makes the final choice in Settings.
        $cap = "Software\SiliconForge\RustDesktop\$id\Capabilities"
        New-RegChange "$classes\$progId" '' $Component.name
        New-RegChange "$classes\$progId\shell\open\command" '' "$q $($open.args)"
        New-RegChange $cap 'ApplicationName' $Component.name
        New-RegChange $cap 'ApplicationDescription' $Component.benefit
        foreach ($ext in $open.extensions) {
            New-RegChange "$cap\FileAssociations" $ext $progId
            New-RegChange "$classes\$ext\OpenWithProgids" $progId ''
        }
        New-RegChange 'Software\RegisteredApplications' $progId $cap
    }
    if (Get-Prop $i 'folders') { Get-FolderChanges $exe }
    if ($null -ne (Get-Prop $i 'autostart')) { New-RegChange $script:RunKey $i.autostart.name "$q $($i.autostart.args)".Trim() }
}

function Resolve-Release($Component) {
    # The numeric id survives a rename, so a new owner of an abandoned name is never trusted.
    $base = "repositories/$($Component.repoId)/releases"
    $release = if (Get-Prop $Component 'prerelease') { @(Invoke-GitHub "$base`?per_page=10" | ForEach-Object { $_ } | Where-Object { -not $_.draft })[0] } else { Invoke-GitHub "$base/latest" }
    if (-not $release) { throw 'No published release found.' }
    if (-not "$($release.html_url)".StartsWith("https://github.com/$($Component.repo)/releases/", [StringComparison]::OrdinalIgnoreCase)) {
        throw "The repository moved: $($release.html_url). Check who owns it before updating the catalogue."
    }
    $tag = "$($release.tag_name)"
    if ($tag -notmatch '^\w[\w.+-]*$' -or $tag -match '\.\.') { throw "Unexpected version name '$tag'." }
    $found = @($release.assets | Where-Object { $_.name -match $Component.asset })
    if ($found.Count -ne 1) { throw "Expected exactly one Windows x64 file, found $($found.Count). The release layout changed." }
    $asset = $found[0]
    if ("$(Get-Prop $asset 'digest')" -notmatch '^sha256:([0-9a-f]{64})$') { throw 'GitHub lists no SHA-256 digest for this file.' }
    $sha = $Matches[1]
    if (-not "$($asset.browser_download_url)".StartsWith("https://github.com/$($Component.repo)/releases/download/", [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected download address.' }
    [pscustomobject]@{ Tag = $tag; Published = ([datetime]$release.published_at).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture); Asset = $asset.name; Url = $asset.browser_download_url; Sha256 = $sha; Size = $asset.size }
}

function Find-ForeignCopy($Component, $Running) {
    # The same app set up outside this script. A second copy would compete with it for keys, autostart and folders.
    $exe = Split-Path $Component.exe -Leaf
    $Running | Where-Object { (Split-Path $_ -Leaf) -eq $exe -and -not (Test-InRoot $_) } | Select-Object -First 1
    if (Get-Prop $Component.integration 'folders') {
        $command = (Get-RegValue 'Software\Classes\Folder\shell\open\command' '').Data.TrimStart('=')
        if ($command -match "[\\/]$([regex]::Escape($exe))(`"|\s|$)" -and $command.IndexOf($script:Root, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and (Test-CommandProgram $command)) { $command }
    }
}

function New-PlanFile($Selection, [bool]$WithHotkeys) {
    $machine = Get-MachineState
    if (-not $machine.Windows) { throw 'A plan needs Windows. Run this with Windows PowerShell, not in WSL.' }
    $running = @(Get-RunningPaths | Select-Object -Unique)
    $entries = foreach ($c in $Selection) {
        $e = [ordered]@{ Id = $c.id; Name = $c.name; Replaces = $c.replaces; Benefit = $c.benefit; Maturity = $c.maturity; Caveats = @($c.caveats)
            Repo = $c.repo; RepoId = $c.repoId; License = $c.license; Exe = $c.exe; QuitArgs = "$(Get-Prop $c 'quitArgs' '')"; Attested = [bool](Get-Prop $c 'attested'); Status = 'install'; Reason = ''
            TestedVersion = $c.testedVersion; NeedsExplorer = [bool](Get-Prop $c 'needsExplorer'); DiffersFromTested = $false; Release = $null; Dir = ''; Changes = @() }
        try {
            if ($machine.Build -lt $c.minBuild) { throw "Needs Windows build $($c.minBuild) or later, this PC has $($machine.Build)." }
            if ($machine.Arch -ne 'AMD64') { throw "Only x64 Windows is supported, this PC reports $($machine.Arch)." }
            if ((Get-Prop $c 'needsExplorer') -and $machine.Shell -ne 'explorer') { throw 'Explorer is not the observed shell, or the shell is unknown. A launcher could conflict with another shell.' }
            $owned = @(@(Get-Prop $c.integration 'commands' @()) + @($c.exe) | ForEach-Object { Find-ExistingCommand (Split-Path $_ -Leaf) } | Where-Object { $_ -and -not (Test-InRoot $_) })
            if (-not $owned) { $owned = Find-ForeignCopy $c $running }
            if ($owned) { $e.Status = 'present'; $e.Reason = "Already installed: $(@($owned)[0])" }
            else {
                $r = Resolve-Release $c
                $e.Release = $r; $e.DiffersFromTested = $r.Tag -ne $c.testedVersion
                $e.Dir = Join-Path (Join-Path (Join-Path $script:Root 'apps') $c.id) $r.Tag
                $e.Changes = @(Get-PlannedChanges $c $e.Dir $WithHotkeys | ForEach-Object {
                        if ($_.Type -eq 'registry') { $now = Get-RegValue $_.Key $_.Name; $_ | Add-Member Current $(if ($now.Exists) { $now.Data.Substring(1) } else { $null }) }
                        $_
                    })
                if (Get-Prop $c.integration 'folders') {
                    # Newer Windows builds hand Win+E straight to Explorer and skip the registered verb. Windows lists that here.
                    $direct = "Software\Microsoft\Windows\CurrentVersion\Explorer\SessionInfo\$([Diagnostics.Process]::GetCurrentProcess().SessionId)\DirectLaunchHandlers"
                    if ((Get-RegValue $direct 'microsoft.windows.explorer').Exists) { $e.Caveats += "This Windows build sends Win+E straight to Explorer. Win+E opens $($c.name) only while it runs in the background." }
                    foreach ($class in 'Directory', 'Drive') {
                        $verb = Get-RegValue "Software\Classes\$class\shell" ''
                        if ($verb.Exists -and $verb.Data -notin '=', '=none') { $e.Caveats += "Another program already opens folders ($class verb '$($verb.Data.Substring(1))'). It may keep winning until it is turned off there." }
                    }
                }
            }
        } catch { $e.Status = 'blocked'; $e.Reason = "$($_.Exception.Message)" }
        [pscustomobject]$e
    }
    $plan = [pscustomobject]@{ Schema = 1; Created = (Get-Date).ToString('o'); Root = $script:Root; Machine = $machine; Components = @($entries) }
    $dir = Join-Path $script:Root 'plans'; New-Folder $dir
    $path = Join-Path $dir "plan-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff').json"
    Write-JsonFile $path $plan
    [pscustomobject]@{ Path = $path; Code = (Get-Hash $path).Substring(0, 12); Plan = $plan }
}

# ==============================================================================
# 4. JOURNAL
# ==============================================================================
function Get-Journals([switch]$All) {
    $dir = Join-Path $script:Root 'state'
    if (-not (Test-Path -LiteralPath $dir)) { return }
    Get-ChildItem -LiteralPath $dir -Filter 'journal-*.json' | Sort-Object Name -Descending |
        Where-Object { $All -or (Read-JsonFile $_.FullName).Status -ne 'rolled-back' } | ForEach-Object { $_.FullName }
}

function Get-MissingParents($Path, [scriptblock]$Exists, [char]$Separator) {
    # Everything the change will create, deepest first, so rollback can remove it when empty.
    $missing = @(); $p = $Path
    while ($p -and -not (& $Exists $p)) { $missing += $p; $cut = $p.LastIndexOf($Separator); $p = if ($cut -gt 0) { $p.Substring(0, $cut) } else { '' } }
    $missing
}

function Add-JournalEntry($Session, $Entry) {
    # Written before the change. If the change never happens, rollback finds the old value and does nothing.
    $Session.Journal.Changes = @($Session.Journal.Changes) + $Entry
    Write-JsonFile $Session.Path $Session.Journal
}

function Invoke-Change($Session, $Id, $Change) {
    $entry = [pscustomobject]@{ Component = $Id; Type = $Change.Type; Done = $false; Key = ''; Name = ''; Path = ''; Before = $null; After = $null; Sha256 = ''; Created = @(); Owned = @() }
    if ($Change.Type -eq 'owned') {
        # The app registers these itself when it runs. Remember what was not there, so rollback can clean up.
        foreach ($text in $Change.Names) {
            Assert-OwnedName $Id $text
            $key, $name = $text -split '\|', 2; $key = $key.TrimEnd('\')
            if ($null -eq $name) { if (-not (Test-RegKey $key)) { $entry.Owned += $text } }
            elseif (-not (Get-RegValue $key $name).Exists) {
                $entry.Owned += $text
                $entry.Created += @(Get-MissingParents $key { param($k) Test-RegKey $k } '\' | Where-Object { $entry.Created -notcontains $_ })
            }
        }
        Add-JournalEntry $Session $entry
        return
    }
    if ($Change.Type -in 'registry', 'path') {
        if ($Change.Type -eq 'path') {
            $entry.Key = 'Environment'; $entry.Name = 'Path'; $entry.Path = $Change.Entry
            if (-not (Test-InRoot $Change.Entry)) { throw "Refusing PATH entry outside the install folder: $($Change.Entry)" }
            $entry.Before = Get-RegValue 'Environment' 'Path'
            $old = if ($entry.Before.Exists) { $entry.Before.Data.Substring(1) } else { '' }
            if (@($old -split ';') -contains $Change.Entry) { return }
            $kind = if ($entry.Before.Exists) { $entry.Before.Kind } else { 'ExpandString' }
            $entry.After = New-RegState $true $kind ("=$old" + $(if ($old -and -not $old.EndsWith(';')) { ';' }) + $Change.Entry)
        } else {
            $entry.Key = $Change.Key; $entry.Name = $Change.Name
            $entry.Before = Get-RegValue $Change.Key $Change.Name
            $entry.After = New-RegState $true $Change.Kind $Change.Data
        }
        Assert-AllowedKey $entry.Key $entry.Name $entry.After.Data
        if ($entry.Key -eq $script:RunKey -and $entry.Before.Exists) { throw "Autostart entry '$($entry.Name)' already exists. Remove the other copy of this app first." }
        if (Test-SameState $entry.Before $entry.After) { return }
        $entry.Created = @(Get-MissingParents $entry.Key { param($k) Test-RegKey $k } '\')
        Add-JournalEntry $Session $entry
        Set-RegValue $entry.Key $entry.Name $entry.After.Kind $entry.After.Data
        if (-not (Test-SameState (Get-RegValue $entry.Key $entry.Name) $entry.After)) { throw "Windows did not keep HKCU\$($entry.Key) [$($entry.Name)]" }
        return
    }
    $entry.Path = $Change.Path
    if (Test-Path -LiteralPath $Change.Path) {
        if ($Change.Type -eq 'config') { return "Kept your existing config $($Change.Path). Review these settings yourself: $($Change.Content.Trim() -replace '\r?\n', '; ')" }
        throw "Already exists: $($Change.Path)"
    }
    if ($Change.Type -eq 'config' -and @($Change.Keep).Count) {
        # Portable apps keep settings and unsaved work in their version folder. An update takes the newest copy along.
        # From then on it is the user's data, so it is not journaled and rollback leaves it alone.
        $apps = Join-Path (Join-Path $script:Root 'apps') $Id
        $version = (Get-ChildItem -LiteralPath $apps -Directory | Where-Object { $Change.Path.StartsWith($_.FullName + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) }).FullName
        $tail = $Change.Path.Substring($version.Length + 1)
        $older = Get-ChildItem -LiteralPath $apps -Directory | Where-Object { $_.FullName -ne $version -and (Test-Path -LiteralPath (Join-Path $_.FullName $tail)) } |
            Sort-Object { (Get-Item -LiteralPath (Join-Path $_.FullName $tail)).LastWriteTimeUtc } -Descending | Select-Object -First 1
        if ($older) {
            foreach ($k in $Change.Keep) {
                $from = Join-Path $older.FullName $k
                if ((Test-Path -LiteralPath $from) -and -not (Test-Path -LiteralPath (Join-Path $version $k))) { Copy-Item -LiteralPath $from -Destination $version -Recurse }
            }
            return "Settings and data carried over from $($older.Name)"
        }
    }
    $entry.Created = @(Get-MissingParents (Split-Path $Change.Path) { param($d) Test-Path -LiteralPath $d } ([IO.Path]::DirectorySeparatorChar))
    Add-JournalEntry $Session $entry
    New-Folder (Split-Path $Change.Path)
    switch ($Change.Type) {
        'config' { [IO.File]::WriteAllText($Change.Path, $Change.Content, (New-Object Text.UTF8Encoding($false))) }
        'command' { Copy-Item -LiteralPath $Change.Source -Destination $Change.Path }
        'shortcut' { New-Shortcut $Change.Path $Change.Target $Change.Arguments $Change.Hotkey }
        default { throw "Unknown change type '$($Change.Type)'" }
    }
    $entry.Sha256 = Get-Hash $Change.Path
    Write-JsonFile $Session.Path $Session.Journal
}

function Test-SameState($A, $B) { $A.Exists -eq $B.Exists -and (-not $A.Exists -or ($A.Kind -eq $B.Kind -and $A.Data -ceq $B.Data)) }

function Undo-Change($Entry) {
    # Returns a message when something is left in place.
    $kept = $null
    if ($Entry.Type -eq 'owned') {
        foreach ($text in $Entry.Owned) {
            Assert-OwnedName $Entry.Component $text
            $key, $name = $text -split '\|', 2
            if ($null -eq $name) { Remove-RegTree $key.TrimEnd('\') } else { Remove-RegValue $key $name }
        }
        foreach ($k in @($Entry.Created | Sort-Object Length -Descending)) { Remove-EmptyRegKey $k }
    } elseif ($Entry.Type -in 'registry', 'path') {
        Assert-AllowedKey $Entry.Key $Entry.Name $Entry.After.Data
        $now = Get-RegValue $Entry.Key $Entry.Name
        if ($Entry.Name -eq 'DelegateExecute' -and -not (Test-RegKey $Entry.Key)) {
            # The verb was removed as a whole just before. An empty key would break it.
        } elseif (Test-SameState $now $Entry.After) {
            $verb = $Entry.Key -replace '\\command$', ''
            if ($Entry.Before.Exists -and $Entry.Name -eq '' -and $verb -ne $Entry.Key -and -not (Test-CommandProgram $Entry.Before.Data.Substring(1))) {
                # Restoring a verb of an uninstalled program would stop Windows from opening folders at all.
                Remove-RegTree $verb
                $kept = "HKCU\$verb pointed to a program that is no longer installed. Windows' own handler is back instead"
            } elseif ($Entry.Before.Exists) { Set-RegValue $Entry.Key $Entry.Name $Entry.Before.Kind $Entry.Before.Data } else { Remove-RegValue $Entry.Key $Entry.Name }
        } elseif ($Entry.Type -eq 'path' -and $now.Exists) {
            # PATH was edited later. Take out only our entry.
            $rest = @($now.Data.Substring(1) -split ';' | Where-Object { $_ -ne $Entry.Path }) -join ';'
            Set-RegValue $Entry.Key $Entry.Name $now.Kind "=$rest"
        } elseif (-not (Test-SameState $now $Entry.Before)) { $kept = "HKCU\$($Entry.Key) [$($Entry.Name)] was changed after the install" }
        foreach ($k in $Entry.Created) { Remove-EmptyRegKey $k }
    } else {
        if (Test-Path -LiteralPath $Entry.Path) {
            if ($Entry.Sha256 -and (Get-Hash $Entry.Path) -ne $Entry.Sha256) { $kept = "$($Entry.Path) was changed after the install" }
            else { try { Remove-Item -LiteralPath $Entry.Path -Force } catch { return "$($Entry.Path) is in use. Close the app and roll back again" } }
        }
        Remove-EmptyFolders $Entry.Created
    }
    $Entry.Done = $true
    $kept
}

function Remove-EmptyFolders($Folders) {
    foreach ($d in $Folders) { if ((Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) { Remove-Item -LiteralPath $d -Force } }
}

# ==============================================================================
# 5. APPLY
# ==============================================================================
function Expand-Package($File, $Target, $Exe) {
    # Returns relative paths. Every entry must stay inside the target folder.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($File)
    try {
        $entries = @($zip.Entries | ForEach-Object { [pscustomobject]@{ Name = $_.FullName -replace '\\', '/'; Entry = $_ } } | Where-Object { -not $_.Name.EndsWith('/') })
        foreach ($e in $entries) { if ($e.Name -match '^/|[:\x00-\x1f]|(^|/)\.{1,2}(/|$)') { throw "The archive contains an unsafe path: $($e.Name)" } }
        if (($entries | ForEach-Object { $_.Entry.Length } | Measure-Object -Sum).Sum -gt 1GB) { throw 'The archive is larger than expected.' }
        $tops = @($entries | ForEach-Object { ($_.Name -split '/')[0] } | Select-Object -Unique)
        $skip = if ($tops.Count -eq 1 -and @($entries | ForEach-Object { $_.Name }) -notcontains $Exe) { $tops[0].Length + 1 } else { 0 }
        foreach ($e in $entries) {
            $name = $e.Name.Substring($skip); $out = Join-Path $Target $name
            New-Folder (Split-Path $out)
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e.Entry, $out)
            $name
        }
    } finally { $zip.Dispose() }
}

function Install-Package($Item, $Machine) {
    # Download, verify, scan. Returns the journal record of the program files.
    $r = $Item.Release; $checks = @()
    $cache = Join-Path $script:Root 'downloads'; New-Folder $cache
    $file = Join-Path $cache "$($r.Sha256)$([IO.Path]::GetExtension($r.Asset))"
    if (-not ((Test-Path -LiteralPath $file) -and (Get-Hash $file) -eq $r.Sha256)) {
        Save-Asset $r.Url $file
        if (-not (Test-Path -LiteralPath $file)) { throw 'The antivirus removed the download. Skipped, nothing was restored or excluded.' }
        if ((Get-Hash $file) -ne $r.Sha256) { Remove-Item -LiteralPath $file -Force; throw 'The download does not match the approved SHA-256.' }
    }
    $checks += 'SHA-256 matches GitHub'
    if ($Item.Attested) {
        switch (Confirm-AttestationWithGh $file $Item.Repo) {
            'verified' { $checks += 'build attestation verified' }
            'failed' { throw 'The build attestation does not verify.' }
            default {
                $a = Invoke-GitHub "repositories/$($Item.RepoId)/attestations/sha256:$($r.Sha256)"
                if (@(Get-Prop $a 'attestations' @()).Count -eq 0) { throw 'This project publishes build attestations, but this file has none.' }
                $checks += 'build attestation listed by GitHub, not verified locally (needs gh)'
            }
        }
    }
    $stage = "$($Item.Dir).new"
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    New-Folder $stage
    try {
        $names = @(if ($r.Asset -match '\.zip$') { Expand-Package $file $stage $Item.Exe } else { Copy-Item -LiteralPath $file -Destination (Join-Path $stage $Item.Exe); $Item.Exe })
        if ($names -notcontains $Item.Exe) { throw "The package has no $($Item.Exe). The release layout changed." }
        $scan = Invoke-AntivirusScan $stage
        $gone = @($names | Where-Object { -not (Test-Path -LiteralPath (Join-Path $stage $_)) })
        if ($scan -eq 'detected' -or $gone.Count) { throw 'The antivirus flagged this package. Skipped, nothing was restored or excluded.' }
        if ($scan -ne 'clean' -and $Machine.Antivirus -eq 'defender') { throw 'The antivirus scan did not finish.' }
        $checks += if ($scan -eq 'clean') { 'Defender scan clean' } else { 'no Defender scan, another antivirus is active' }
        foreach ($n in $names | Where-Object { $_ -match '\.(exe|dll)$' }) {
            $sig = Get-SignatureState (Join-Path $stage $n)
            if ($sig -eq 'tampered') { throw "The signature of $n is broken." }
            if ($Machine.SmartAppControl -eq 'on' -and $sig -notmatch '^signed') { throw "Smart App Control would block the unsigned $n. Leave Smart App Control on." }
            if ($n -eq $Item.Exe) { $checks += $sig }
        }
        $files = @($names | ForEach-Object { [pscustomobject]@{ Path = $_; Sha256 = Get-Hash (Join-Path $stage $_) } })
        if (Test-Path -LiteralPath $Item.Dir) {
            foreach ($f in $files) {
                $old = Join-Path $Item.Dir $f.Path
                if (-not (Test-Path -LiteralPath $old) -or (Get-Hash $old) -ne $f.Sha256) { throw "$($Item.Dir) holds a changed copy. Roll back with -RemoveFiles or move it away first." }
            }
        } else {
            # A scanner can hold fresh files for a moment.
            for ($try = 1; ; $try++) { try { Move-Item -LiteralPath $stage -Destination $Item.Dir; break } catch { if ($try -ge 5) { throw }; Start-Sleep -Milliseconds 500 } }
        }
    } finally { if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force } }
    [pscustomobject]@{ Id = $Item.Id; Name = $Item.Name; Version = $r.Tag; Repo = $Item.Repo; Dir = $Item.Dir; Exe = $Item.Exe; QuitArgs = $Item.QuitArgs; PackageSha256 = $r.Sha256; Checks = $checks; Files = $files }
}

function Install-RecoveryFiles {
    # Rollback must work after the skill is updated or removed, and without a working Explorer.
    $copy = Join-Path $script:Root 'rust_desktop.ps1'
    if ($script:EnginePath -ne $copy) { Copy-Item -LiteralPath $script:EnginePath -Destination $copy -Force }
    $cmd = "@echo off`r`nrem Undo the SiliconForge Rust desktop. Run it as the same user, not elevated.`r`n" +
    "`"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File `"%~dp0rust_desktop.ps1`" -Mode Rollback -Root `"%~dp0.`" %*`r`npause`r`n"
    [IO.File]::WriteAllText((Join-Path $script:Root 'Restore.cmd'), $cmd, [Text.Encoding]::ASCII)
}

function Assert-CanChange($Machine) {
    if (-not $Machine.Windows) { throw 'This mode needs Windows.' }
    if ($Machine.Elevated) { throw 'Run this from a normal, not elevated, PowerShell. An elevated shell can belong to another account.' }
}

function Invoke-Apply($Path, $Code, [bool]$WithRestorePoint) {
    if (-not $Path -or -not $Code) { throw 'Apply needs -PlanPath and -ConfirmPlan with the code of the plan the user approved.' }
    if ((Get-Hash $Path).Substring(0, 12) -ne $Code) { throw 'The code does not match this plan file. Run DryRun again and ask the user to approve the new plan.' }
    $plan = Read-JsonFile $Path
    $machine = Get-MachineState
    Assert-CanChange $machine
    if ($machine.Antivirus -eq 'none') { throw 'No active antivirus found. Turn real-time protection on first.' }
    if ($plan.Schema -ne 1 -or $plan.Root -ne $script:Root) { throw 'The plan was made for another install folder.' }
    $journals = @(Get-Journals | ForEach-Object { Read-JsonFile $_ })
    if (@($journals | Where-Object { $_.Status -eq 'applying' }).Count) { throw 'An earlier run is unfinished. Run -Mode Rollback first.' }
    $active = @($journals | ForEach-Object { $_.Components } | Where-Object { -not $_.RolledBack } | ForEach-Object { $_.Id })

    New-Folder (Join-Path $script:Root 'state')
    Install-RecoveryFiles
    $journal = [pscustomobject]@{ Schema = 1; Created = (Get-Date).ToString('o'); UserSid = Get-UserSid; Status = 'applying'
        RestorePoint = $(if ($WithRestorePoint) { New-RestorePoint } else { $false }); Plan = $Path; Components = @(); Changes = @() }
    $session = [pscustomobject]@{ Path = Join-Path (Join-Path $script:Root 'state') "journal-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff').json"; Journal = $journal }
    Write-JsonFile $session.Path $journal

    $results = foreach ($item in $plan.Components) {
        $result = [pscustomobject]@{ Id = $item.Id; Status = $item.Status; Reason = $item.Reason; Checks = @(); Notes = @() }
        if ($item.Status -eq 'install') {
            try {
                if ($active -contains $item.Id) { throw "Already installed by an earlier run. Roll back $($item.Id) first to change its version." }
                if (((Get-Prop $item 'NeedsExplorer' $false) -or $item.Id -eq 'wisp') -and $machine.Shell -ne 'explorer') { throw 'Explorer is no longer the observed shell; the planned launcher could conflict with another shell. Make a new plan.' }
                if (-not (Test-InRoot $item.Dir)) { throw 'The plan points outside the install folder.' }
                $record = Install-Package $item $machine
                $record | Add-Member RolledBack $false
                $journal.Components = @($journal.Components) + $record
                Write-JsonFile $session.Path $journal
                foreach ($change in $item.Changes) { $note = Invoke-Change $session $item.Id $change; if ($note) { $result.Notes += $note } }
                $result.Status = 'installed'; $result.Checks = $record.Checks
            } catch {
                $result.Status = 'skipped'; $result.Reason = "$($_.Exception.Message)"
                $result.Notes += @(Undo-Component $session.Path $journal @($item.Id) | Where-Object { $_ })
            }
        }
        $result
    }
    $journal.Status = if (@($journal.Components | Where-Object { -not $_.RolledBack }).Count) { 'applied' } else { 'rolled-back' }
    Write-JsonFile $session.Path $journal
    Send-ShellRefresh
    [pscustomobject]@{ Journal = $session.Path; RestorePoint = $journal.RestorePoint; Restore = Join-Path $script:Root 'Restore.cmd'; Components = @($results) }
}

# ==============================================================================
# 6. ROLLBACK AND VERIFY
# ==============================================================================
function Undo-Component($Path, $Journal, [string[]]$Ids) {
    # PATH goes last: it stays while another installed command still needs the bin folder.
    $bin = Join-Path $script:Root 'bin'
    $open = @($Journal.Changes | Where-Object { -not $_.Done })
    [array]::Reverse($open)
    foreach ($e in $open | Where-Object { $_.Type -ne 'path' -and $Ids -contains $_.Component }) {
        if ($e.Done) { continue }
        $note = Undo-Change $e
        if ($note -and $e.Type -eq 'registry' -and $e.Name -eq '' -and (Get-RegValue $e.Key '').Exists) {
            # Someone else's command stays in this verb, and it still needs the empty DelegateExecute beside it.
            foreach ($x in $open | Where-Object { $_.Key -eq $e.Key -and $_.Name -eq 'DelegateExecute' }) { $x.Done = $true }
        }
        Write-JsonFile $Path $Journal
        $note
    }
    foreach ($e in $open | Where-Object { $_.Type -eq 'path' }) {
        if (-not (Test-Path -LiteralPath $bin) -or -not (Get-ChildItem -LiteralPath $bin -File | Select-Object -First 1)) { Undo-Change $e; Write-JsonFile $Path $Journal }
    }
    foreach ($c in $Journal.Components | Where-Object { $Ids -contains $_.Id }) {
        if (-not @($Journal.Changes | Where-Object { -not $_.Done -and $_.Type -ne 'path' -and $_.Component -eq $c.Id }).Count) { $c.RolledBack = $true }
    }
    Write-JsonFile $Path $Journal
}

function Get-StrayAutostart([string[]]$Ids = @()) {
    # Autostart an app added by itself. Only entries that start something in our folder count.
    $folders = @(if ($Ids.Count) { $Ids | ForEach-Object { (Join-Path (Join-Path $script:Root 'apps') $_) + [IO.Path]::DirectorySeparatorChar } } else { $script:Root + [IO.Path]::DirectorySeparatorChar })
    $own = @(Get-Journals | ForEach-Object { (Read-JsonFile $_).Changes } | Where-Object { -not $_.Done -and $_.Key -eq $script:RunKey } | ForEach-Object { $_.Name })
    $all = @(Get-RegValueNames $script:RunKey | Where-Object { $own -notcontains $_ } | ForEach-Object { [pscustomobject]@{ Kind = 'run'; Name = $_; Target = (Get-RegValue $script:RunKey $_).Data } }) + @(Get-OtherStartupItems)
    $all | Where-Object { $target = "$($_.Target)"; @($folders | Where-Object { $target.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count }
}

function Remove-StrayAutostart([string[]]$Ids = @()) {
    # Returns a message for each entry Windows refuses to remove.
    foreach ($x in @(Get-StrayAutostart $Ids)) {
        try { if ($x.Kind -eq 'run') { Remove-RegValue $script:RunKey $x.Name } else { Remove-OtherStartupItem $x } }
        catch { "Autostart $($x.Kind) '$($x.Name)' could not be removed: $($_.Exception.Message)" }
    }
}

function Undo-FolderTakeover([string[]]$Ids) {
    # rustyfiles can take over Directory and Drive from its own settings. Those verbs must not outlive it.
    # It keeps the replaced handler in its own key, so give that back when its program still exists.
    $saved = 'Software\rustyfiles\FolderHandlerBackup'
    foreach ($class in 'Directory', 'Drive') {
        $shell = "Software\Classes\$class\shell"; $command = Get-RegValue "$shell\open\command" ''
        if (-not @($Ids | Where-Object { $command.Data.IndexOf((Join-Path (Join-Path $script:Root 'apps') $_) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count) { continue }
        $prefix = if ($class -eq 'Drive') { 'Drive' } else { '' }
        $oldVerb = Get-RegValue $saved "${prefix}ShellDefault"; $oldCommand = Get-RegValue $saved "${prefix}OpenCommand"
        $hasCommand = $oldCommand.Data.Length -gt 1
        $works = -not $hasCommand -or (Test-CommandProgram $oldCommand.Data.Substring(1))
        Remove-RegTree "$shell\open"
        if ($hasCommand -and $works) { Set-RegValue "$shell\open\command" '' 'String' $oldCommand.Data }
        if ($works -and $oldVerb.Data.Length -gt 1) { Set-RegValue $shell '' 'String' $oldVerb.Data }
        elseif ((Get-RegValue $shell '').Data -eq '=open') { Remove-RegValue $shell '' }
        if (-not $works) { "$class was handled by a program that is no longer installed. Windows' own handler is back instead" }
        elseif (-not $hasCommand -and $oldVerb.Data.Length -le 1) { "$class was taken over inside the app. Windows' own handler is back" }
    }
}

function Remove-ProgramFiles {
    $kept = @()
    # The same folder can appear in an old, rolled back journal and in the current one.
    $inUse = @(Get-Journals -All | ForEach-Object { (Read-JsonFile $_).Components } | Where-Object { -not $_.RolledBack } | ForEach-Object { $_.Dir })
    foreach ($path in @(Get-Journals -All)) {
        $journal = Read-JsonFile $path
        foreach ($c in $journal.Components | Where-Object { $_.RolledBack -and (Test-InRoot $_.Dir) -and $inUse -notcontains $_.Dir }) {
            foreach ($f in $c.Files) {
                $full = Join-Path $c.Dir $f.Path
                if (-not (Test-Path -LiteralPath $full)) { continue }
                if ((Get-Hash $full) -eq $f.Sha256) { Remove-Item -LiteralPath $full -Force } else { $kept += "$full was changed after the install" }
            }
            if (Test-Path -LiteralPath $c.Dir) {
                $folders = @(Get-ChildItem -LiteralPath $c.Dir -Recurse -Directory -Force | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { $_.FullName })
                Remove-EmptyFolders ($folders + $c.Dir)
                if (Test-Path -LiteralPath $c.Dir) { $kept += "$($c.Dir) still holds files the app created" }
            }
            Remove-EmptyFolders @((Split-Path $c.Dir), (Join-Path $script:Root 'apps'))
        }
    }
    $kept | Select-Object -Unique
}

function Invoke-Rollback([string[]]$Names, [bool]$DeleteFiles) {
    Assert-CanChange (Get-MachineState)
    $ids = @(($Names -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($c in @(Get-Journals | ForEach-Object { (Read-JsonFile $_).Components } | Where-Object { $_.QuitArgs -and -not $_.RolledBack -and ($ids.Count -eq 0 -or $ids -contains $_.Id) })) {
        $exe = Join-Path $c.Dir $c.Exe
        if ((Test-InRoot $exe) -and @(Get-RunningPaths) -contains $exe) { Stop-ResidentApp $exe $c.QuitArgs }
    }
    $running = @(Get-RunningPaths | Where-Object { Test-InRoot $_ } | Select-Object -Unique)
    if ($DeleteFiles -and $running.Count) { throw "Close these programs first, they are still running: $($running -join ', ')" }
    $paths = @(Get-Journals)
    foreach ($p in $paths) { if ((Read-JsonFile $p).UserSid -ne (Get-UserSid)) { throw 'These changes belong to another Windows account. Sign in as that user.' } }
    $kept = @(); $count = 0
    foreach ($p in $paths) {
        $journal = Read-JsonFile $p
        $pending = @($journal.Changes | Where-Object { -not $_.Done }).Count
        $targets = @(if ($ids.Count) { $ids } else { @($journal.Changes | ForEach-Object { $_.Component }) + @($journal.Components | ForEach-Object { $_.Id }) | Select-Object -Unique })
        $kept += @(Undo-FolderTakeover $targets)
        $kept += @(Undo-Component $p $journal $targets)
        $left = @($journal.Changes | Where-Object { -not $_.Done }).Count
        $count += $pending - $left
        $journal.Status = if ($left -eq 0 -and -not @($journal.Components | Where-Object { -not $_.RolledBack }).Count) { 'rolled-back' } else { 'applied' }
        Write-JsonFile $p $journal
    }
    $kept += @(Remove-StrayAutostart $ids)
    if ($DeleteFiles) { $kept += @(Remove-ProgramFiles) }
    Send-ShellRefresh
    [pscustomobject]@{ Ok = $true; Changes = $count; Kept = @($kept | Where-Object { $_ }); StillRunning = $running }
}

function Invoke-Verify([bool]$Clean) {
    $problems = @(); $checked = 0
    foreach ($p in @(Get-Journals)) {
        $journal = Read-JsonFile $p
        if ($journal.Status -eq 'applying') { $problems += 'An earlier run is unfinished. Roll back first.' }
        foreach ($c in $journal.Components | Where-Object { -not $_.RolledBack }) {
            foreach ($f in $c.Files) {
                $full = Join-Path $c.Dir $f.Path; $checked++
                if (-not (Test-Path -LiteralPath $full)) { $problems += "$full is missing (quarantined or deleted)" }
                elseif ((Get-Hash $full) -ne $f.Sha256) { $problems += "$full changed since the install (self-update or damage)" }
            }
        }
        foreach ($e in $journal.Changes | Where-Object { -not $_.Done }) {
            $checked++
            if ($e.Type -eq 'owned') { continue }
            if ($e.Type -eq 'path') { if (@((Get-RegValue 'Environment' 'Path').Data.TrimStart('=') -split ';') -notcontains $e.Path) { $problems += "PATH no longer contains $($e.Path)" } }
            elseif ($e.Type -eq 'registry') { if (-not (Test-SameState (Get-RegValue $e.Key $e.Name) $e.After)) { $problems += "HKCU\$($e.Key) [$($e.Name)] differs from the install" } }
            elseif (-not (Test-Path -LiteralPath $e.Path)) { $problems += "$($e.Path) is missing" }
            elseif ($e.Type -ne 'config' -and (Get-Hash $e.Path) -ne $e.Sha256) { $problems += "$($e.Path) changed since the install" }
        }
    }
    if ($Clean) { $problems += @(Remove-StrayAutostart) }
    else { foreach ($x in @(Get-StrayAutostart)) { $problems += "Autostart $($x.Kind) '$($x.Name)' was added by an app, not by the plan" } }
    [pscustomobject]@{ Ok = $problems.Count -eq 0; Checked = $checked; Problems = @($problems) }
}

# ==============================================================================
# 7. ENTRY POINT
# ==============================================================================
function Show-Plan($File) {
    foreach ($c in $File.Plan.Components) {
        "`n$($c.Name) -> $($c.Replaces)  [$($c.Status)] $($c.Reason)"
        if ($c.Status -ne 'install') { continue }
        "  $($c.Benefit)"
        "  $($c.Repo) $($c.Release.Tag), published $($c.Release.Published), $([math]::Round($c.Release.Size / 1MB, 1)) MB, $($c.License), $($c.Maturity)$(if ($c.DiffersFromTested) { ", tested with $($c.TestedVersion)" })"
        foreach ($v in $c.Caveats) { "  ! $v" }
        foreach ($x in $c.Changes) {
            switch ($x.Type) {
                'registry' { "  HKCU\$($x.Key) [$($x.Name)]: $(if ($null -eq $x.Current) { '(none)' } else { $x.Current }) -> $($x.Data.Substring(1))" }
                'path' { "  user PATH: + $($x.Entry)" }
                'owned' { "  rollback also cleans up what the app registers for itself ($($x.Names.Count) names)" }
                'shortcut' { "  shortcut $($x.Path)$(if ($x.Hotkey) { " ($($x.Hotkey))" })" }
                default { "  $($x.Type) $($x.Path)" }
            }
        }
    }
    $m = $File.Plan.Machine
    if ($m.SmartAppControl -eq 'on') { "`n! Smart App Control is on and will block unsigned programs. Do not turn it off for this." }
    if (@($m.PermanentDeleteDrives).Count) { "`n! Deleting on $($m.PermanentDeleteDrives -join ', ') bypasses the Recycle Bin. Keep delete confirmation on." }
    "`nPlan: $($File.Path)`nCode: $($File.Code)`nNothing was installed. After approval: -Mode Apply -PlanPath `"$($File.Path)`" -ConfirmPlan $($File.Code)"
}

# Dot-sourcing (tests) loads the functions only.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($Mode -in 'List', 'Inventory', 'DryRun') { $script:Manifest = Read-Manifest $script:CataloguePath }
        $ok = $true
        switch ($Mode) {
            'List' {
                if ($Json) { $script:Manifest | ConvertTo-Json -Depth 12 }
                else {
                    "Recommended: $($script:Manifest.sets.recommended -join ', ')"
                    foreach ($g in $script:Manifest.groups.PSObject.Properties) {
                        "`n$($g.Value) ($($g.Name))"
                        foreach ($c in $script:Manifest.components | Where-Object { $_.group -eq $g.Name }) { "  $($c.id): replaces $($c.replaces). $($c.benefit) [$($c.maturity)]" }
                    }
                }
            }
            'Inventory' { $items = @(Get-DesktopInventory $script:Manifest @(Get-RunningPaths) @(Get-InstalledAppNames)); $items | ConvertTo-Json -Depth 6 }
            'DryRun' { $f = New-PlanFile (Resolve-Selection $Components) $Hotkeys.IsPresent; if ($Json) { $f | ConvertTo-Json -Depth 12 } else { Show-Plan $f } }
            'Apply' { $r = Invoke-Apply $PlanPath $ConfirmPlan (-not $SkipRestorePoint); $ok = -not @($r.Components | Where-Object { $_.Status -eq 'skipped' }).Count; $r | ConvertTo-Json -Depth 6 }
            'Verify' { $r = Invoke-Verify $CleanAutostart.IsPresent; $ok = $r.Ok; $r | ConvertTo-Json -Depth 4 }
            'Rollback' { $r = Invoke-Rollback $Components $RemoveFiles.IsPresent; $ok = $r.Kept.Count -eq 0; $r | ConvertTo-Json -Depth 4 }
        }
        if (-not $ok) { exit 3 }
        exit 0
    } catch {
        [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
        exit 2
    }
}
