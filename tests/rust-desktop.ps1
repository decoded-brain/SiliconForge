# Rust desktop engine: real files in a temp folder, simulated network, antivirus and registry.
# On Windows the registry round trip runs again in a disposable HKCU key. Nothing outside it is written.
$ErrorActionPreference = 'Stop'
$engine = Join-Path $PSScriptRoot '../skills/silicon-forge/scripts/rust_desktop.ps1'
$assets = Join-Path $PSScriptRoot '../skills/silicon-forge/assets/rust-desktop.json'
. $engine -Mode List
Set-StrictMode -Version Latest

function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { throw "FAIL: $Message" } }
function Refuses([scriptblock]$Action, [string]$Pattern, [string]$Message) {
    $text = $null
    try { [void](& $Action) } catch { $text = "$($_.Exception.Message)" }
    if ($null -eq $text) { throw "FAIL: $Message (nothing was refused)" }
    if ($text -notmatch $Pattern) { throw "FAIL: $Message (got: $text)" }
}

# ---------- Simulated machine ----------
$realRegistry = @{}
foreach ($name in 'Get-RegValue', 'Set-RegValue', 'Remove-RegValue', 'Test-RegKey', 'Remove-EmptyRegKey', 'Remove-RegTree', 'Get-RegValueNames') {
    $realRegistry[$name] = (Get-Item "function:$name").ScriptBlock
}
$fake = @{
    'Get-RegValue'       = { param($Key, $Name)
        if ($sim.reg.ContainsKey($Key) -and $sim.reg[$Key].ContainsKey($Name)) {
            $v = $sim.reg[$Key][$Name]; return New-RegState $true $v.Kind $v.Data
        }
        New-RegState $false '' '' }
    'Set-RegValue'       = { param($Key, $Name, $Kind, $Data)
        if ($sim.failOn -and "$Key|$Name" -match $sim.failOn) { throw 'Simulated registry failure' }
        if ($sim.watch) { $j = @(Get-Journals)[0]; if (-not @((Read-JsonFile $j).Changes | Where-Object { $_.Key -eq $Key -and $_.Name -eq $Name }).Count) { $sim.unrecorded += "$Key|$Name" } }
        $parts = $Key -split '\\'
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $k = $parts[0..$i] -join '\'
            if (-not $sim.reg.ContainsKey($k)) { $sim.reg[$k] = @{} }
        }
        $sim.reg[$Key][$Name] = @{ Kind = $Kind; Data = $Data } }
    'Remove-RegValue'    = { param($Key, $Name) if ($sim.reg.ContainsKey($Key)) { $sim.reg[$Key].Remove($Name) } }
    'Test-RegKey'        = { param($Key) $sim.reg.ContainsKey($Key) }
    'Remove-EmptyRegKey' = { param($Key)
        if ($sim.reg.ContainsKey($Key) -and $sim.reg[$Key].Count -eq 0 -and -not ($sim.reg.Keys | Where-Object { $_.StartsWith("$Key\") })) { $sim.reg.Remove($Key) } }
    'Remove-RegTree'     = { param($Key) foreach ($k in @($sim.reg.Keys | Where-Object { $_ -eq $Key -or $_.StartsWith("$Key\") })) { $sim.reg.Remove($k) } }
    'Get-RegValueNames'  = { param($Key) if ($sim.reg.ContainsKey($Key)) { $sim.reg[$Key].Keys } }
}
function Use-Registry([hashtable]$Set) { foreach ($n in $Set.Keys) { Set-Item "function:script:$n" $Set[$n] } }
function Invoke-GitHub($Path) {
    $sim.calls += $Path
    if ($Path -match '^repositories/(\d+)/releases') { return $sim.releases[$Matches[1]] }
    if ($Path -match '^repositories/\d+/attestations/') { return $sim.attestation }
    throw "Unexpected API path $Path"
}
function Save-Asset($Url, $File) { $sim.downloads += $Url; [IO.File]::WriteAllBytes($File, $sim.files[$Url]) }
function Get-MachineState { $sim.machine }
function Invoke-AntivirusScan($Path) {
    $sim.scans += $Path
    if ($sim.detect -and $Path -match $sim.detect) { return 'detected' }
    if ($sim.quarantine -and $Path -match $sim.quarantine) {
        Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.exe' | Remove-Item -Force
    }
    'clean'
}
function Get-SignatureState($File) { $sim.signature }
function Confirm-AttestationWithGh($File, $Repo) { $sim.gh }
function New-Shortcut($Path, $Target, $Arguments, $Hotkey) { Set-Content -LiteralPath $Path -Value "$Target|$Arguments|$Hotkey" }
function Send-ShellRefresh {}
function New-RestorePoint { $sim.restorePoints++; $true }
function Get-OtherStartupItems { $sim.startup }
function Remove-OtherStartupItem($Item) { $sim.startup = @($sim.startup | Where-Object { $_.Name -ne $Item.Name }) }
function Get-UserSid { $sim.sid }
$realTestCommandProgram = ${function:Test-CommandProgram}
function Test-CommandProgram($Command) { -not ($sim.gone -and $Command -match $sim.gone) }
function Stop-ResidentApp($Exe, $Arguments) { $sim.quit += "$(Split-Path $Exe -Leaf) $Arguments"; $sim.running = @() }
function Get-RunningPaths { $sim.running }
function Find-ExistingCommand($Name) { if ($sim.commands.ContainsKey($Name)) { $sim.commands[$Name] } }

function New-ZipBytes([hashtable]$Entries) {
    Add-Type -AssemblyName System.IO.Compression
    $ms = New-Object IO.MemoryStream
    $zip = New-Object IO.Compression.ZipArchive($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
    foreach ($n in $Entries.Keys) {
        $s = $zip.CreateEntry($n).Open(); $b = [Text.Encoding]::UTF8.GetBytes($Entries[$n]); $s.Write($b, 0, $b.Length); $s.Dispose()
    }
    $zip.Dispose(); , $ms.ToArray()
}
function Get-Sha([byte[]]$Bytes) { $h = [Security.Cryptography.SHA256]::Create(); -join ($h.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) }
function Add-Release($Id, $Repo, $Tag, [hashtable]$Files) {
    $list = @()
    foreach ($n in $Files.Keys) {
        $url = "https://github.com/$Repo/releases/download/$Tag/$n"
        $sim.files[$url] = $Files[$n]
        $list += [pscustomobject]@{ name = $n; size = $Files[$n].Length; digest = "sha256:$(Get-Sha $Files[$n])"; browser_download_url = $url }
    }
    $sim.releases["$Id"] = [pscustomobject]@{ tag_name = $Tag; html_url = "https://github.com/$Repo/releases/tag/$Tag"
        published_at = '2026-12-01T00:00:00Z'; draft = $false; prerelease = $false; assets = $list }
}
$testManifest = @'
{ "schema": 1, "sets": { "recommended": ["files", "tool"] },
  "groups": { "files": "Files", "cli": "Terminal", "apps": "Apps" },
  "components": [
    { "id": "files", "name": "Files", "group": "files", "replaces": "File Explorer windows", "benefit": "b", "caveats": [], "maturity": "young",
      "repo": "o/files", "repoId": 1, "license": "MIT", "testedVersion": "v1.0", "testedAsset": "files-x64.zip", "asset": "^files-x64\\.zip$", "exe": "current/files.exe", "minBuild": 22000, "keep": ["data", "session"],
      "owns": ["Software\\files\\", "Software\\Classes\\.zip\\OpenWithProgids|files.Archive"],
      "integration": { "folders": true, "startMenu": true, "config": [ { "path": "{app}/data/settings.toml", "content": "confirm = true\n" } ] } },
    { "id": "other", "name": "Other", "group": "apps", "replaces": "File Explorer windows", "benefit": "b", "caveats": [], "maturity": "young",
      "repo": "o/other", "repoId": 2, "license": "MIT", "testedVersion": "v1.0", "testedAsset": "other.exe", "asset": "^other\\.exe$", "exe": "other.exe", "minBuild": 19041,
      "integration": { "folders": true } },
    { "id": "tool", "name": "Tool", "group": "cli", "replaces": "findstr", "benefit": "b", "caveats": [], "maturity": "established", "attested": true,
      "repo": "o/tool", "repoId": 3, "license": "MIT", "testedVersion": "1.0", "testedAsset": "tool-1.0-x86_64.zip", "asset": "^tool-[\\d.]+-x86_64\\.zip$", "exe": "tool.exe", "minBuild": 19041,
      "integration": { "commands": ["tool.exe"] } },
    { "id": "launch", "name": "Launch", "group": "apps", "replaces": "Start", "benefit": "b", "caveats": [], "maturity": "young",
      "repo": "o/launch", "repoId": 4, "license": "MIT", "testedVersion": "v1", "testedAsset": "launch.exe", "asset": "^launch\\.exe$", "exe": "launch.exe", "quitArgs": "--quit", "needsExplorer": true, "minBuild": 22000,
      "integration": { "startMenu": true, "hotkey": "Ctrl+Alt+T", "autostart": { "name": "Launch", "args": "--hidden" }, "config": [ { "path": "{appdata}/launch/config.toml", "content": "win_key = true\n" } ],
        "contextMenu": [ { "on": "folder", "label": "Open in Launch", "args": "\"%1\"" }, { "on": [".zip"], "label": "Unpack", "args": "x \"%1\"" } ], "openWith": { "extensions": [".txt"], "args": "\"%1\"" } } }
  ] }
'@
$work = Join-Path ([IO.Path]::GetTempPath()) ("sf-rust-" + [guid]::NewGuid().ToString('N'))
$savedAppData = $env:APPDATA
function Reset-Sim {
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    [void](New-Item -ItemType Directory -Path $work)
    $script:sim = @{ reg = @{}; failOn = ''; calls = @(); releases = @{}; files = @{}; downloads = @(); scans = @(); detect = ''; quarantine = ''
        signature = 'unsigned'; attestation = [pscustomobject]@{ attestations = @(1) }; gh = 'unavailable'; restorePoints = 0; sid = 'S-1-5-21-1'; commands = @{}; running = @(); quit = @(); gone = ''; watch = $false; unrecorded = @(); startup = @()
        machine = [pscustomobject]@{ Windows = $true; Build = 26300; Arch = 'AMD64'; Elevated = $false; SmartAppControl = 'off'; Antivirus = 'defender'; Shell = 'explorer'; PermanentDeleteDrives = @('C:') } }
    $script:Root = Join-Path $work 'root'
    $script:StartMenu = Join-Path $work 'menu'
    $script:RegRoot = ''
    $env:APPDATA = Join-Path $work 'appdata'
    $script:Manifest = $testManifest | ConvertFrom-Json
    Add-Release 1 'o/files' 'v1.0' @{ 'files-x64.zip' = (New-ZipBytes @{ 'current/files.exe' = 'files'; '.portable' = '' }); 'files-arm64.zip' = (New-ZipBytes @{ 'x' = 'y' }) }
    Add-Release 2 'o/other' 'v1.0' @{ 'other.exe' = [Text.Encoding]::UTF8.GetBytes('other') }
    Add-Release 3 'o/tool' '1.1' @{ 'tool-1.1-x86_64.zip' = (New-ZipBytes @{ 'tool-1.1/tool.exe' = 'tool'; 'tool-1.1/LICENSE' = 'MIT' }) }
    Add-Release 4 'o/launch' 'v1' @{ 'launch.exe' = [Text.Encoding]::UTF8.GetBytes('launch') }
    Use-Registry $fake
}
function Set-Baseline {
    # What a real profile holds before the change: an expandable PATH and one foreign folder verb.
    Set-RegValue 'Environment' 'Path' 'ExpandString' '=%USERPROFILE%\bin;C:\Tools'
    Set-RegValue 'Software\Classes\Folder\shell\open\command' '' 'String' '="C:\Other\fm.exe" "%1"'
    Set-RegValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'Foreign' 'String' '=C:\Foreign\f.exe'
}
function Get-Snapshot { ($sim.reg.Keys | Sort-Object | ForEach-Object { $k = $_; "[$k]"; $sim.reg[$k].Keys | Sort-Object | ForEach-Object { "$_=$($sim.reg[$k][$_].Kind):$($sim.reg[$k][$_].Data)" } }) -join "`n" }
function New-TestPlan([string[]]$Ids, [switch]$Keys) { New-PlanFile (Resolve-Selection $Ids) ([bool]$Keys) }
function Invoke-TestApply($File) { Invoke-Apply $File.Path $File.Code $false }
function Get-Result($Report, $Id) { @($Report.Components | Where-Object { $_.Id -eq $Id })[0] }

try {
    # ---------- Shipped catalogue ----------
    $shipped = Read-Manifest $assets
    $ids = @($shipped.components | ForEach-Object { $_.id })
    Check (@($ids | Select-Object -Unique).Count -eq $ids.Count) 'Component ids must be unique'
    foreach ($c in $shipped.components) {
        Check ($c.testedAsset -match $c.asset) "$($c.id): the asset pattern must match the tested asset"
        foreach ($wrong in 'arm64', 'aarch64', 'linux', 'macos') {
            Check (($c.testedAsset -replace 'x86_64|x64|amd64', $wrong) -eq $c.testedAsset -or ($c.testedAsset -replace 'x86_64|x64|amd64', $wrong) -notmatch $c.asset) "$($c.id): the pattern accepts a $wrong build"
        }
        Check ([int64]$c.repoId -gt 0 -and $c.repo -match '^[\w.-]+/[\w.-]+$' -and $c.benefit -and $c.replaces) "$($c.id): incomplete entry"
        foreach ($change in (Get-PlannedChanges $c (Join-Path $Root 'apps') $true)) { if ($change.Type -eq 'registry') { Assert-AllowedKey $change.Key $change.Name $change.Data } }
    }
    foreach ($c in $shipped.components) {
        foreach ($o in @(Get-Prop $c 'owns' @())) { Assert-OwnedName $c.id $o }
        foreach ($k in @(Get-Prop $c 'keep' @())) { Check ($k -match '^\w[\w.]*$') "$($c.id): unsafe keep entry $k" }
        if (@(Get-Prop $c.integration 'config' @() | Where-Object { $_.path -match '^\{app\}' }).Count) { Check (@(Get-Prop $c 'keep' @()).Count -gt 0) "$($c.id): portable settings need a keep list" }
    }
    Check (@($shipped.components | Where-Object { $_.id -eq 'wisp' })[0].needsExplorer) 'Wisp takes the Win key, so it must not run next to another shell'
    Check (-not ($ids -match 'winrust')) 'Experimental WinRust must not be automatically installed'
    Check (@($shipped.advisory | Where-Object { $_.id -eq 'winrust-shell' }).Count -eq 1) 'WinRust is available for advisory inventory'
    Reset-Sim
    $sim.running = @('C:\Apps\topbar.exe', 'C:\Apps\Telegram.exe')
    $sim.commands['AIMP.exe'] = 'C:\Apps\AIMP.exe'
    $inventory = @(Get-DesktopInventory $shipped $sim.running @('Quill'))
    Check (@($inventory | Where-Object { $_.Id -eq 'winrust-shell' -and $_.Status -eq 'observed' }).Count -eq 1) 'Inventory observes a running shell component'
    Check (@($inventory | Where-Object { $_.Id -eq 'aimp' -and $_.Status -eq 'observed' }).Count -eq 1) 'Inventory detects a command on PATH'
    Check (@($inventory | Where-Object { $_.Id -eq 'quill' -and $_.Status -eq 'observed' -and $_.Evidence -contains 'Installed application: Quill' }).Count -eq 1) 'Inventory observes an exact uninstall registration'
    Check (@($inventory | Where-Object { $_.Id -eq 'lumatray' -and $_.Status -eq 'not-observed' }).Count -eq 1) 'An unobserved app is not claimed absent'
    foreach ($id in $shipped.sets.recommended) { Check ($ids -contains $id) "Recommended set names an unknown component: $id" }
    Check (@($shipped.components | Where-Object { $_.maturity -eq 'preview' -and $shipped.sets.recommended -contains $_.id }).Count -eq 0) 'Preview components must not be in the recommended set'

    # ---------- Selection ----------
    Reset-Sim
    Check ((@(Resolve-Selection @('files,tool')) | ForEach-Object { $_.id }) -join ',' -eq 'files,tool') 'powershell -File passes a comma list as one string'
    Check ((@(Resolve-Selection @()) | ForEach-Object { $_.id }) -join ',' -eq 'files,tool') 'The default is the recommended set'
    Check ((@(Resolve-Selection @('cli')) | ForEach-Object { $_.id }) -join ',' -eq 'tool') 'A group selects its components'
    Refuses { Resolve-Selection @('nope') } 'Unknown component' 'Unknown component'
    Refuses { Resolve-Selection @('winrust') } 'shell replacement' 'Shell replacement'
    Refuses { Resolve-Selection @('files', 'other') } 'one folder handler' 'Two folder handlers'

    # ---------- Dry run ----------
    Set-Baseline; $before = Get-Snapshot
    $file = New-TestPlan @('files', 'tool', 'launch')
    Check ((Get-Snapshot) -eq $before -and $sim.downloads.Count -eq 0) 'A dry run must not write the registry or download'
    Check (@(Get-ChildItem $Root -Recurse -File).Count -eq 1) 'A dry run writes only the plan file'
    $plan = Read-JsonFile $file.Path
    Check ((Get-Result $plan 'tool').DiffersFromTested -and -not (Get-Result $plan 'files').DiffersFromTested) 'The plan flags versions newer than the tested one'
    Check (@($plan.Machine.PermanentDeleteDrives) -contains 'C:') 'The plan reports drives that bypass the Recycle Bin'
    Check (-not (@((Get-Result $plan 'launch').Changes | Where-Object { $_.Type -eq 'shortcut' -and $_.Hotkey }).Count)) 'Hotkeys are opt-in'
    $withKeys = Read-JsonFile (New-TestPlan @('launch') -Keys).Path
    Check (@((Get-Result $withKeys 'launch').Changes | Where-Object { $_.Type -eq 'shortcut' -and $_.Hotkey -eq 'Ctrl+Alt+T' }).Count -eq 1) 'Requested hotkeys are planned'

    # ---------- Release checks ----------
    foreach ($case in @(
            @{ Text = 'digest'; Do = { $sim.releases['1'].assets | ForEach-Object { $_.digest = $null } } },
            @{ Text = 'moved'; Do = { $sim.releases['1'].html_url = 'https://github.com/evil/files/releases/tag/v1.0' } },
            @{ Text = 'exactly one'; Do = { $sim.releases['1'].assets = @() } },
            @{ Text = 'download address'; Do = { $sim.releases['1'].assets | ForEach-Object { $_.browser_download_url = 'https://rustyfiles.example/x.zip' } } },
            @{ Text = 'No published release'; Do = { $sim.releases['1'] = $null } },
            @{ Text = 'version'; Do = { $sim.releases['1'].tag_name = '..\..\evil' } })) {
        Reset-Sim; & $case.Do
        $r = Get-Result (Read-JsonFile (New-TestPlan @('files', 'tool')).Path) 'files'
        Check ($r.Status -eq 'blocked' -and $r.Reason -match $case.Text) "Release check '$($case.Text)' (got: $($r.Status) $($r.Reason))"
    }
    Reset-Sim; $sim.machine.Build = 19045
    Check ((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Reason -match 'Windows build') 'Unsupported Windows builds are blocked'
    Reset-Sim; $sim.commands['tool.exe'] = 'C:\scoop\tool.exe'
    Check ((Get-Result (Read-JsonFile (New-TestPlan @('tool')).Path) 'tool').Status -eq 'present') 'An installed command is kept'

    # A PC where someone already set these apps up, or where Explorer is not the shell.
    $elsewhere = Join-Path (Join-Path $work 'elsewhere') 'launch.exe'
    Reset-Sim; $sim.running = @($elsewhere)
    $r = Get-Result (Read-JsonFile (New-TestPlan @('launch')).Path) 'launch'
    Check ($r.Status -eq 'present' -and $r.Reason.Contains($elsewhere)) "A copy running from another folder is kept (got: $($r.Status) $($r.Reason))"
    Reset-Sim; $sim.running = @((Join-Path (Join-Path $Root 'apps') 'launch.exe'))
    Check ((Get-Result (Read-JsonFile (New-TestPlan @('launch')).Path) 'launch').Status -eq 'install') 'A copy of our own does not count as foreign'
    Reset-Sim; $folderVerb = 'Software\Classes\Folder\shell\open\command'
    Set-RegValue $folderVerb '' 'String' '="C:\Own\files.exe" "%1"'
    Check ((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Status -eq 'present') 'The same file manager in another folder is kept as the folder handler'
    $sim.gone = 'Own.files'; Check ((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Status -eq 'install') 'A leftover handler of a removed copy does not block the install'
    Reset-Sim; Set-Baseline; Check ((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Status -eq 'install') 'Another file manager can still be replaced'
    Reset-Sim; $sim.machine.Shell = 'other'; $plan = Read-JsonFile (New-TestPlan @('files', 'launch')).Path
    Check ((Get-Result $plan 'launch').Status -eq 'blocked' -and (Get-Result $plan 'launch').Reason -match 'shell') 'A launcher is not added on top of another shell'
    Check ((Get-Result $plan 'files').Status -eq 'install') 'Other components do not depend on the shell'
    Reset-Sim; $sim.machine.Shell = 'unknown'; $plan = Read-JsonFile (New-TestPlan @('launch')).Path
    Check ((Get-Result $plan 'launch').Status -eq 'blocked') 'An unknown shell blocks a potentially conflicting launcher'
    Reset-Sim; $sim.commands['launch.exe'] = 'C:\Existing\launch.exe'; $plan = Read-JsonFile (New-TestPlan @('launch')).Path
    Check ((Get-Result $plan 'launch').Status -eq 'present') 'A GUI executable on PATH is kept rather than installed again'
    Reset-Sim; $file = New-TestPlan @('launch'); $sim.machine.Shell = 'other'
    $result = Invoke-TestApply $file
    Check ((Get-Result $result 'launch').Status -eq 'skipped') 'Apply rechecks the shell if it changed after planning'

    # ---------- Approval ----------
    Reset-Sim; Set-Baseline; $before = Get-Snapshot; $file = New-TestPlan @('files', 'tool')
    Refuses { Invoke-Apply $file.Path '' $false } 'ConfirmPlan' 'Apply without approval'
    Refuses { Invoke-Apply $file.Path 'deadbeef0000' $false } 'does not match' 'Apply with another code'
    $sim.machine.Elevated = $true; Refuses { Invoke-TestApply $file } 'elevated' 'Elevated apply'; $sim.machine.Elevated = $false
    $sim.machine.Antivirus = 'none'; Refuses { Invoke-TestApply $file } 'antivirus' 'Apply without antivirus'; $sim.machine.Antivirus = 'defender'
    $sim.machine.Windows = $false; Refuses { Invoke-TestApply $file } 'Windows' 'Apply outside Windows'; $sim.machine.Windows = $true
    Add-Content -LiteralPath $file.Path ' '; Refuses { Invoke-TestApply $file } 'does not match' 'A plan edited after approval'
    Check ((Get-Snapshot) -eq $before -and $sim.downloads.Count -eq 0) 'A refused apply changes nothing'

    # ---------- Protected keys ----------
    foreach ($key in 'Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.txt\UserChoice', 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'Software\Policies\Microsoft\Windows\Explorer', 'System\GameConfigStore', 'Software\Classes\exefile\shell\open\command', 'Software\Classes\.txt', 'Software\Classes\Directory\..\exefile') {
        Refuses { Assert-AllowedKey $key '' } 'Refusing' "Protected key $key"
    }
    Refuses { Assert-AllowedKey 'Software\Microsoft\Windows\CurrentVersion\Run' 'X' '=C:\evil.exe' } 'Refusing' 'Autostart outside the install folder'
    Refuses { Assert-AllowedKey 'Environment' 'ComSpec' } 'Refusing' 'Only Path may change in Environment'

    # ---------- One bad component does not stop the others and leaves nothing behind ----------
    foreach ($case in @(
            @{ Text = 'SHA-256'; Do = { $u = @($sim.files.Keys | Where-Object { $_ -match 'files-x64' })[0]; $sim.files[$u] = [byte[]](1, 2, 3) } },
            @{ Text = 'antivirus flagged'; Do = { $sim.detect = 'files' } },
            @{ Text = 'antivirus flagged'; Do = { $sim.quarantine = 'files' } },
            @{ Text = 'signature'; Do = { $sim.signature = 'tampered' }; All = $true },
            @{ Text = 'Smart App Control'; Do = { $sim.machine.SmartAppControl = 'on' }; All = $true },
            @{ Text = 'Simulated'; Do = { $sim.failOn = 'opennewwindow' } })) {
        Reset-Sim; Set-Baseline; $before = Get-Snapshot; $file = New-TestPlan @('files'); & $case.Do
        $r = Get-Result (Invoke-TestApply $file) 'files'
        Check (@($r.Notes | Where-Object { -not $_ }).Count -eq 0) 'No empty notes in the report'
        Check ($r.Status -eq 'skipped' -and $r.Reason -match $case.Text) "Refusal '$($case.Text)' (got: $($r.Status) $($r.Reason))"
        Check ((Get-Snapshot) -eq $before) "Refusal '$($case.Text)' must leave the registry as it was"
        Check (-not (Test-Path (Join-Path $StartMenu 'Files.lnk'))) "Refusal '$($case.Text)' must leave no shortcut"
        if (-not $case.ContainsKey('All')) {
            $sim.failOn = ''
            Check ((Get-Result (Invoke-TestApply (New-TestPlan @('tool'))) 'tool').Status -eq 'installed') 'Other components still install'
        }
    }
    foreach ($evil in '../evil.exe', 'a/../../evil.exe', 'C:/evil.exe', '/evil.exe', 'files.exe:hidden') {
        Reset-Sim; Add-Release 1 'o/files' 'v1.0' @{ 'files-x64.zip' = (New-ZipBytes @{ 'current/files.exe' = 'x'; $evil = 'x' }) }
        $r = Get-Result (Invoke-TestApply (New-TestPlan @('files'))) 'files'
        Check ($r.Status -eq 'skipped' -and $r.Reason -match 'unsafe path') "Archive path $evil (got: $($r.Reason))"
    }
    Reset-Sim; $file = New-TestPlan @('tool'); $sim.attestation = $null
    Check ((Get-Result (Invoke-TestApply $file) 'tool').Reason -match 'attestation') 'A missing build attestation is refused where the project publishes them'
    Reset-Sim; $file = New-TestPlan @('tool'); $sim.gh = 'failed'
    Check ((Get-Result (Invoke-TestApply $file) 'tool').Reason -match 'attestation') 'A failed attestation is refused'

    # ---------- Apply, verify, rehearse the rollback, apply again ----------
    $roundTrip = {
        param([bool]$Simulated)
        Set-Baseline
        $before = if ($Simulated) { Get-Snapshot }
        $file = New-TestPlan @('files', 'tool', 'launch') -Keys
        $report = Invoke-TestApply $file
        Check (@($report.Components | Where-Object { $_.Status -ne 'installed' }).Count -eq 0) "All components install: $($report | ConvertTo-Json -Depth 6)"
        Check ((Get-RegValue 'Software\Classes\Folder\shell\open\command' '').Data -match 'files\.exe') 'Folders open in the new file manager'
        $path = Get-RegValue 'Environment' 'Path'
        Check ($path.Kind -eq 'ExpandString' -and $path.Data -eq "=%USERPROFILE%\bin;C:\Tools;$(Join-Path $Root 'bin')") 'PATH keeps its type and unexpanded text'
        Check ((Get-Content -Raw (Join-Path (Join-Path $env:APPDATA 'launch') 'config.toml')) -eq "win_key = true`n") 'A missing config file is seeded'
        Check ((Get-RegValue 'Software\Classes\SystemFileAssociations\.zip\shell\SiliconForge.launch\command' '').Data -match 'x "%1"$') 'File type menus are registered'
        $v = Invoke-Verify $false
        Check ($v.Ok -and $v.Problems.Count -eq 0) "Verify passes: $($v.Problems -join '; ')"
        foreach ($f in 'Restore.cmd', 'rust_desktop.ps1') { Check (Test-Path (Join-Path $Root $f)) "$f must exist for recovery without the skill" }

        $undo = Invoke-Rollback @() $false
        Check ($undo.Ok -and $undo.Kept.Count -eq 0) "Rollback is complete: $($undo.Kept -join '; ')"
        if ($Simulated) { Check ((Get-Snapshot) -eq $before) 'Rollback restores the exact registry, including removed keys' }
        Check (-not (Test-RegKey 'Software\Classes\SystemFileAssociations\.zip\shell\SiliconForge.launch')) 'Rollback removes file type menus'
        Check ((Get-RegValue 'Environment' 'Path').Data -eq '=%USERPROFILE%\bin;C:\Tools') 'Rollback restores PATH'
        Check ((Get-RegValue 'Software\Classes\Folder\shell\open\command' '').Data -match 'fm\.exe') 'Rollback restores the previous folder verb'
        Check (-not (Test-Path (Join-Path $StartMenu 'Files.lnk')) -and -not (Test-Path (Join-Path $env:APPDATA 'launch'))) 'Rollback removes shortcuts and seeded files'
        Check ((Invoke-Rollback @() $false).Changes -eq 0) 'A second rollback has nothing to do'

        $count = $sim.downloads.Count
        Check (@((Invoke-TestApply $file).Components | Where-Object { $_.Status -ne 'installed' }).Count -eq 0) 'The same plan applies again after a rollback'
        Check ($sim.downloads.Count -eq $count) 'Verified downloads are reused'

        # The user changes things after the install. Those changes win.
        Set-RegValue 'Software\Classes\Folder\shell\open\command' '' 'String' '=mine'
        $now = (Get-RegValue 'Environment' 'Path').Data
        Set-RegValue 'Environment' 'Path' 'ExpandString' "$now;D:\Later"
        Set-Content -LiteralPath (Join-Path (Join-Path $env:APPDATA 'launch') 'config.toml') 'edited'
        $undo = Invoke-Rollback @() $false
        Check ((Get-RegValue 'Software\Classes\Folder\shell\open\command' '').Data -eq '=mine') 'Rollback keeps a value the user changed'
        Check ((Get-RegValue 'Software\Classes\Folder\shell\open\command' 'DelegateExecute').Exists) 'The changed handler keeps the DelegateExecute override it relies on'
        Check ((Get-RegValue 'Environment' 'Path').Data -eq '=%USERPROFILE%\bin;C:\Tools;D:\Later') 'Rollback removes only its own PATH entry'
        Check ((Get-Content (Join-Path (Join-Path $env:APPDATA 'launch') 'config.toml')) -eq 'edited') 'Rollback keeps an edited config file'
        Check ($undo.Kept.Count -eq 2) "Rollback names what it kept: $($undo.Kept -join '; ')"
    }
    Reset-Sim; & $roundTrip $true
    if ($PSVersionTable.PSEdition -ne 'Core' -or $IsWindows) {
        Reset-Sim; Use-Registry $realRegistry
        $script:RegRoot = "Software\SiliconForge-Test-$([guid]::NewGuid().ToString('N'))\"
        try { & $roundTrip $false } finally { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($RegRoot.TrimEnd('\'), $false) }
        'PASS: real HKCU round trip'
    }

    # ---------- Interrupted apply ----------
    Reset-Sim; Set-Baseline; $before = Get-Snapshot; $file = New-TestPlan @('files', 'launch')
    $sim.watch = $true; [void](Invoke-TestApply $file); $sim.watch = $false
    Check ($sim.unrecorded.Count -eq 0) "Every change is in the journal before it happens (missing: $($sim.unrecorded -join ', '))"
    $journal = @(Get-Journals)[0]; $data = Read-JsonFile $journal; $data.Status = 'applying'; Write-JsonFile $journal $data
    Refuses { Invoke-TestApply $file } 'unfinished' 'Apply on top of an interrupted run'
    [void](Invoke-Rollback @() $false)
    Check ((Get-Snapshot) -eq $before) 'An interrupted run rolls back from its journal'

    # ---------- Resident apps quit before the rollback ----------
    Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('launch', 'files')))
    $sim.running = @(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter '*.exe' | ForEach-Object { $_.FullName } | Where-Object { $_ -match 'launch' })
    [void](Invoke-Rollback @() $false)
    Check (($sim.quit -join ',') -eq 'launch.exe --quit') "Only resident apps are asked to quit (got: $($sim.quit -join ','))"
    Reset-Sim; Set-RegValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'Launch' 'String' '=C:\Other\launch.exe'
    Check ((Get-Result (Invoke-TestApply (New-TestPlan @('launch'))) 'launch').Reason -match 'already exists') 'Another copy that starts at sign-in is not overwritten'
    Check ((Get-RegValue 'Software\Microsoft\Windows\CurrentVersion\Run' 'Launch').Data -eq '=C:\Other\launch.exe') 'Its entry stays'

    # ---------- One component at a time ----------
    Reset-Sim; Set-Baseline; [void](Invoke-TestApply (New-TestPlan @('files'))); [void](Invoke-TestApply (New-TestPlan @('tool', 'launch')))
    [void](Invoke-Rollback @('files') $false)
    Check ((Get-RegValue 'Software\Classes\Folder\shell\open\command' '').Data -match 'fm\.exe' -and (Test-Path (Join-Path $StartMenu 'Launch.lnk'))) 'One component can be undone'
    Check ((Get-RegValue 'Environment' 'Path').Data -match 'bin$') 'PATH stays while another command uses it'
    Check ((Invoke-Verify $false).Ok) 'The rest still verifies'
    [void](Invoke-Rollback @('tool') $false)
    Check ((Get-RegValue 'Environment' 'Path').Data -eq '=%USERPROFILE%\bin;C:\Tools') 'PATH is cleaned after the last command'

    # ---------- Keys the app registers for itself ----------
    foreach ($already in $false, $true) {
        Reset-Sim; Set-Baseline
        if ($already) { Set-RegValue 'Software\files' 'Mine' 'String' '=1' }
        $before = Get-Snapshot; [void](Invoke-TestApply (New-TestPlan @('files')))
        Set-RegValue 'Software\files\Capabilities' 'ApplicationName' 'String' '=files'
        Set-RegValue 'Software\Classes\.zip\OpenWithProgids' 'files.Archive' 'String' '='
        Set-RegValue 'Software\Classes\.zip\OpenWithProgids' 'Other.Zip' 'String' '='
        [void](Invoke-Rollback @() $false)
        Check (-not (Get-RegValue 'Software\Classes\.zip\OpenWithProgids' 'files.Archive').Exists -and (Get-RegValue 'Software\Classes\.zip\OpenWithProgids' 'Other.Zip').Exists) 'Rollback removes only the registration of the app'
        Check ((Test-RegKey 'Software\files') -eq $already) 'A key that existed before the install is kept'
    }
    foreach ($bad in 'Software\Microsoft\', 'Software\', 'Software\Classes\', 'Software\files\..\Microsoft\', 'Software\RegisteredApplications|Paint') {
        Refuses { Assert-OwnedName 'files' $bad } 'Refusing' "Cleanup of $bad"
    }

    # ---------- Another program already handles folders ----------
    Reset-Sim; Set-RegValue 'Software\Classes\Directory\shell' '' 'String' '=OtherManager'
    Check (((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Caveats -join ' ') -match 'OtherManager') 'The plan warns when a Directory verb would win'

    # ---------- Rollback must never leave folders without a working handler ----------
    $folder = 'Software\Classes\Folder\shell\open'
    Reset-Sim; Set-Baseline; Set-RegValue "$folder\command" 'DelegateExecute' 'String' '='
    [void](Invoke-TestApply (New-TestPlan @('files'))); $sim.gone = 'Other.fm\.exe'
    $undo = Invoke-Rollback @() $false
    Check (-not (Test-RegKey $folder) -and ($undo.Kept -join ' ') -match 'no longer installed') "A handler whose program is gone is not restored (kept: $($undo.Kept -join '; '))"
    Reset-Sim; Set-Baseline; [void](Invoke-TestApply (New-TestPlan @('files')))
    $exe = @(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'files.exe')[0].FullName
    Set-RegValue 'Software\Classes\Directory\shell' '' 'String' '=open'
    Set-RegValue 'Software\Classes\Directory\shell\open\command' '' 'String' "=`"$exe`" `"%1`""
    Set-RegValue 'Software\Classes\Drive\shell\open\command' '' 'String' '="C:\Other\fm.exe" "%1"'
    $undo = Invoke-Rollback @() $false
    Check (-not (Test-RegKey 'Software\Classes\Directory\shell\open') -and -not (Get-RegValue 'Software\Classes\Directory\shell' '').Exists) 'Rollback removes folder verbs the app added itself'
    Check ((Test-RegKey 'Software\Classes\Drive\shell\open\command') -and ($undo.Kept -join ' ') -match 'Directory') 'Verbs of other programs stay, and the change is reported'

    Reset-Sim; $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    Check (((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Caveats -join ' ') -notmatch 'Win\+E') 'No Win+E warning on other builds'
    Set-RegValue "Software\Microsoft\Windows\CurrentVersion\Explorer\SessionInfo\$session\DirectLaunchHandlers" 'microsoft.windows.explorer' 'String' '=x'
    Check (((Get-Result (Read-JsonFile (New-TestPlan @('files')).Path) 'files').Caveats -join ' ') -match 'Win\+E') 'The plan warns when Windows sends Win+E straight to Explorer'
    foreach ($gone in '', 'Other.fm\.exe') {
        Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('files')))
        $exe = @(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'files.exe')[0].FullName; $sim.gone = $gone
        Set-RegValue 'Software\Classes\Directory\shell' '' 'String' '=open'
        Set-RegValue 'Software\Classes\Directory\shell\open\command' '' 'String' "=`"$exe`" `"%1`""
        Set-RegValue 'Software\Classes\Directory\shell\open\command' 'DelegateExecute' 'String' '='
        Set-RegValue 'Software\rustyfiles\FolderHandlerBackup' 'Saved' 'String' '=1'
        Set-RegValue 'Software\rustyfiles\FolderHandlerBackup' 'ShellDefault' 'String' '=open'
        Set-RegValue 'Software\rustyfiles\FolderHandlerBackup' 'OpenCommand' 'String' '="C:\Other\fm.exe" "%1"'
        [void](Invoke-Rollback @() $false); $back = Get-RegValue 'Software\Classes\Directory\shell\open\command' ''
        if ($gone) { Check (-not $back.Exists) 'A replaced handler that is gone is not restored' }
        else { Check ($back.Data -match 'fm\.exe' -and -not (Get-RegValue 'Software\Classes\Directory\shell\open\command' 'DelegateExecute').Exists -and (Get-RegValue 'Software\Classes\Directory\shell' '').Data -eq '=open') 'The handler the app replaced is restored from its backup' }
    }
    $spaced = Join-Path (Join-Path $work 'Program Files') 'fm.exe'; [void](New-Item -ItemType Directory (Split-Path $spaced)); Set-Content $spaced 'x'
    Check ((& $realTestCommandProgram "$spaced `"%1`"") -and (& $realTestCommandProgram "`"$spaced`" `"%1`"") -and (& $realTestCommandProgram 'explorer.exe "%1"')) 'An installed program is recognized, also in an unquoted path with spaces'
    Check ((& $realTestCommandProgram "$spaced`"%1`"") -and (& $realTestCommandProgram '"%1"') -and (& $realTestCommandProgram '')) 'Unusual commands do not stop a rollback'
    Check (-not (& $realTestCommandProgram "$spaced.old `"%1`"") -and -not (& $realTestCommandProgram "`"$spaced.old`" `"%1`"")) 'A missing program is recognized'

    # ---------- A new version keeps the settings of the old one ----------
    Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('files')))
    $first = @(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'settings.toml')[0].FullName
    Check ((Get-Content -Raw $first) -eq "confirm = true`n") 'Portable settings are seeded'
    Set-Content -LiteralPath $first 'mine'; Set-Content (Join-Path (Split-Path $first) 'tags.json') 'tags'
    $session = Join-Path (Split-Path (Split-Path $first)) 'session'; [void](New-Item -ItemType Directory $session); Set-Content (Join-Path $session 'unsaved.txt') 'text'
    [void](Invoke-Rollback @('files') $false)
    Add-Release 1 'o/files' 'v1.1' @{ 'files-x64.zip' = (New-ZipBytes @{ 'current/files.exe' = 'files 1.1' }) }
    $r = Get-Result (Invoke-TestApply (New-TestPlan @('files'))) 'files'
    $second = Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $Root 'apps') 'files') 'v1.1') 'data') 'settings.toml'
    Check ($r.Status -eq 'installed' -and (Get-Content $second) -eq 'mine') "An update carries portable settings over ($($r.Reason))"
    $next = Split-Path (Split-Path $second)
    Check ((Get-Content (Join-Path (Join-Path $next 'data') 'tags.json')) -eq 'tags' -and (Get-Content (Join-Path (Join-Path $next 'session') 'unsaved.txt')) -eq 'text') 'An update carries all portable data over, not only the settings file'
    [void](Invoke-Rollback @() $false)
    Check ((Get-Content $second) -eq 'mine') 'Rollback keeps carried user data'

    # ---------- Removing files of one component after a rehearsal ----------
    Reset-Sim; $file = New-TestPlan @('files', 'launch'); [void](Invoke-TestApply $file); [void](Invoke-Rollback @() $false); [void](Invoke-TestApply $file)
    [void](Invoke-Rollback @('launch') $true)
    Check (@(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'files.exe').Count -eq 1 -and (Invoke-Verify $false).Ok) 'Removing one component keeps the files of the others'
    Check (@(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'launch.exe').Count -eq 0) 'The removed component is gone'

    Reset-Sim; $sim.machine.Windows = $false; Refuses { New-TestPlan @('files') } 'needs Windows' 'A plan outside Windows'

    # ---------- Autostart side effects ----------
    Reset-Sim; Set-Baseline; [void](Invoke-TestApply (New-TestPlan @('launch', 'tool')))
    $run = 'Software\Microsoft\Windows\CurrentVersion\Run'
    Set-RegValue $run 'Surprise' 'String' "=`"$(Join-Path $Root 'apps')$([IO.Path]::DirectorySeparatorChar)launch\launch.exe`" --tray"
    $v = Invoke-Verify $false
    Check (-not $v.Ok -and ($v.Problems -join ' ') -match 'Surprise' -and ($v.Problems -join ' ') -notmatch 'Foreign') 'Verify finds an autostart entry the app added itself'
    Check ((Invoke-Verify $true).Ok -and -not (Get-RegValue $run 'Surprise').Exists -and (Get-RegValue $run 'Foreign').Exists) 'Cleaning removes only that entry'

    $apps = Join-Path $Root 'apps'; $sep = [IO.Path]::DirectorySeparatorChar
    Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('launch', 'files')))
    Set-RegValue $run 'LaunchSelf' 'String' "=`"$apps${sep}launch${sep}v1${sep}launch.exe`""; Set-RegValue $run 'FilesSelf' 'String' "=`"$apps${sep}files${sep}v1.0${sep}x.exe`""
    $sim.startup = @([pscustomobject]@{ Kind = 'task'; Name = 'files start'; Target = "$apps${sep}files${sep}v1.0${sep}x.exe" }, [pscustomobject]@{ Kind = 'shortcut'; Name = 'Foreign.lnk'; Target = 'C:\Foreign\f.exe' })
    Check (((Invoke-Verify $false).Problems -join ' ') -match 'files start') 'Verify also sees scheduled tasks and Startup shortcuts'
    [void](Invoke-Rollback @('launch') $false)
    Check (-not (Get-RegValue $run 'LaunchSelf').Exists -and (Get-RegValue $run 'FilesSelf').Exists) 'Undoing one component removes its own autostart entries only'
    [void](Invoke-Rollback @() $false)
    Check (-not (Get-RegValue $run 'FilesSelf').Exists -and @($sim.startup | ForEach-Object { $_.Name }) -join ',' -eq 'Foreign.lnk') 'A full rollback removes the rest and leaves foreign items'

    # ---------- Existing configuration, damage, files ----------
    Reset-Sim; $cfg = Join-Path (Join-Path $env:APPDATA 'launch') 'config.toml'; [void](New-Item -ItemType Directory (Split-Path $cfg)); Set-Content $cfg 'own'
    $r = Get-Result (Invoke-TestApply (New-TestPlan @('launch'))) 'launch'
    Check ((Get-Content $cfg) -eq 'own' -and ($r.Notes -join ' ') -match 'config') 'An existing config is kept and reported'
    $exe = @(Get-ChildItem (Join-Path $Root 'apps') -Recurse -Filter 'launch.exe')[0].FullName
    Set-Content $exe 'changed'; $v = Invoke-Verify $false
    Check (-not $v.Ok -and ($v.Problems -join ' ') -match 'launch\.exe') 'Verify reports a changed program file'
    Set-Content (Join-Path (Split-Path $exe) 'user-data.db') 'data'
    $sim.running = @((Join-Path $Root 'apps/busy.exe')); Refuses { Invoke-Rollback @() $true } 'running' 'File removal while a program runs'; $sim.running = @()
    $undo = Invoke-Rollback @() $true
    Check ((Test-Path $exe) -and (Test-Path (Join-Path (Split-Path $exe) 'user-data.db')) -and $undo.Kept.Count -ge 1) 'File removal keeps changed and new files'
    Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('files', 'tool'))); [void](Invoke-Rollback @() $true)
    Check (-not (Test-Path (Join-Path $Root 'apps')) -and -not (Test-Path (Join-Path $Root 'bin'))) 'File removal cleans unchanged programs'
    Reset-Sim; [void](Invoke-TestApply (New-TestPlan @('files'))); $sim.sid = 'S-1-5-21-2'
    Refuses { Invoke-Rollback @() $false } 'another Windows account' 'Rollback under another account'

    'PASS: Rust desktop catalogue, plan, approval, refusals, apply, verify and rollback'
} finally {
    $env:APPDATA = $savedAppData
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
