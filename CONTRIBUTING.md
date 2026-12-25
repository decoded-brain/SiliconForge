# Contributing to SiliconForge

SiliconForge grows through **telemetry-backed, fail-closed hardware engineering** — never cargo-cult registry packs, unverified BIOS rumors, or chip-specific silicon-lottery claims.

To make contributing and staying current effortless for both humans and AI coding agents (**OpenAI Codex**, **Claude Code**, **Google Antigravity**, **Cursor**), **SiliconForge `v1.0.7`** ships a built-in, zero-dependency **Opt-In Self-Improvement & PII-Scrubbing Engine** ([`skills/silicon-forge/scripts/contribute_finding.py`](./skills/silicon-forge/scripts/contribute_finding.py)), a **Fail-Closed Auto-Update & Rollback Engine** ([`skills/silicon-forge/scripts/auto_updater.py`](./skills/silicon-forge/scripts/auto_updater.py)) with dirty-`.git` worktree protection, and automated Windows CI Gatekeeper checks ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)).

---

## Table of Contents

- [The Opt-In Self-Improvement Flywheel](#the-opt-in-self-improvement-flywheel)
- [Qualifying Categories vs. Rejected Silicon-Lottery Claims](#qualifying-categories-vs-rejected-silicon-lottery-claims)
- [Automatic Multi-Layer PII Scrubbing Guarantees](#automatic-multi-layer-pii-scrubbing-guarantees)
- [Contribution Workflows (`prepare` & `submit --confirm-send`)](#contribution-workflows-prepare--submit---confirm-send)
  - [Step 1: Prepare & Inspect Sanitized Capsule (`prepare`)](#step-1-prepare--inspect-sanitized-capsule-prepare)
  - [Step 2: Submit After Explicit Human Consent (`submit --confirm-send`)](#step-2-submit-after-explicit-human-consent-submit---confirm-send)
  - [Standalone Text / Log Sanitization (`scrub`)](#standalone-text--log-sanitization-scrub)
- [Fail-Closed Auto-Update & Rollback Engine (`auto_updater.py`)](#fail-closed-auto-update--rollback-engine-auto_updaterpy)
- [Rust Desktop Catalogue (`rust-desktop.json`)](#rust-desktop-catalogue-rust-desktopjson)
- [CI Gatekeeper & Local Pre-Flight Verification](#ci-gatekeeper--local-pre-flight-verification)

---

## The Opt-In Self-Improvement Flywheel

When an AI coding agent uses SiliconForge to diagnose a machine, unpack a motherboard firmware image via REA, or fix an OS/driver edge case, it may uncover a **generalizable hardware or kernel finding** that benefits every SiliconForge user.

SiliconForge enforces three hard consent invariants on self-improvement:

1. **Primary Task First:** Self-improvement triggers **only after** the user's primary audit, optimization, BIOS, or stability request is completely resolved.
2. **Zero Silent Telemetry:** SiliconForge makes **zero** background network calls. No capsule, diff, URL, or bundle is transmitted unless a human reviews the sanitized preview and explicitly approves submission.
3. **Fail-Closed `--confirm-send` Gate:** `contribute_finding.py submit` immediately aborts with exit code `2` whenever `--confirm-send` is omitted.

---

## Qualifying Categories vs. Rejected Silicon-Lottery Claims

Every contribution must map to one of **4 universal categories** and include quantitative before/after telemetry or deterministic binary/AST reproduction:

| `--category` | What Qualifies for Upstream Inclusion | Concrete Example |
| :--- | :--- | :--- |
| `script-bugfix` | Reproducible bug fix, Windows build protection filter (`24H2` / `ucpd.sys`), PowerShell 5.1/7+ compatibility edge case, or non-English locale/encoding fix in `skills/silicon-forge/scripts/*`. | Handling kernel-protected registry keys inside `try/catch` without recording phantom rollback entries in `state_backup_<ts>.json`. |
| `uefi-rea-map` | Newly verified motherboard/vendor UEFI DXE profile container (`.CMO`, `.CMOS`, `.OCB`, Gigabyte, ASRock), `Setup.efi` numeric textbox scaling descriptor, 11-VarStore HII-to-`.CMO` alias/inverted-polarity (`0 = Enabled`) rule, or HII/IFR `SuppressIf` menu mapping proven via **REA (`rea-agents`)**. | Decompiling `ProfileData` / `Setup.efi` on a new X870E/Z890 board, mapping inverted `CBS_CONFIG` `0 = Enabled` booleans (`Opcache Control`), and proving 100% unmodified byte + CRC round-trip parity. |
| `hardware-driver-quirk` | Telemetry-proven NIC (`e2fn.sys`, Realtek, Mellanox), GPU (masked NVAPI `ClockBoostMask[4:36]` / DX12+Tensor VF `Vmin` / Adrenalin), CPU scheduler (`amd3dvcache`, Shared-Rail `SVI3 Vdd` `DLDO` clock stretching, Thread Director), NVMe, or USB xHCI driver behavior with measured latency/stability impact. | Proving Intel `e2fn.sys` `*IdleRestriction = '0'` is an inverted boolean that *enables* 5-second RTD3 NIC sleep, or proving unmasked NVAPI `ClockClientGetClockBoostTable` returns `rc = 0` with false all-zero VF offsets. |
| `harmful-antipattern` | Third-party "PC booster," registry script, Afterburner polling tweak, or BIOS override proven via kernel, NDIS, anti-cheat, or hardware forensics to cause harm. | Proving `XHCI-IMOD-Interval.ps1` (`RwDrv.sys` + `VulnerableDriverBlocklistEnable = 0`) opens a BYOVD rootkit surface, `ACPI SRAT L3 Cache As NUMA Domain = Enabled` breaks X3D scheduling, or `HwPollPeriod = 60000` with `SwAutoFanControl = 1` blinds GPU fan control. |

> [!WARNING]
> **Strictly Rejected — Personal Silicon-Lottery Offsets & Subjective Claims:**
> Never submit chip-specific silicon-lottery tuning numbers (e.g., *"My 9800X3D runs `-25` Curve Optimizer all-core"*, *"My RTX 5090 runs `+375 MHz` core / `+2000 MHz` VRAM"*, or unconfirmed `< 160 ns` DDR5 `tRFC` without physical A-die verification), subjective *"mouse feels snappier"* anecdotes without metrics, or mutations without transactional rollback. `contribute_finding.py` actively blocks lottery-only claims lacking generalizable evidence and proposals.

---

## Automatic Multi-Layer PII Scrubbing Guarantees

Both `contribute_finding.py prepare` and `contribute_finding.py submit` run a deterministic multi-layer PII scrubber (`scrub_pii`) followed by a fail-closed post-scrub assertion (`verify_no_pii`):

- **Host & Account Identity:** Redacts live `USERNAME` and `COMPUTERNAME` tokens and rewrites Windows/POSIX home paths (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`) to `<USER_HOME>`.
- **Network & Wireless Identifiers:** Redacts MAC addresses (`<REDACTED_MAC>`), non-loopback IPv4/IPv6 addresses (`<REDACTED_IP>`, preserving `127.0.0.1` and `0.0.0.0`), Wi-Fi `SSID` values, and labeled `VPN` / `WireGuard` profile or interface names (`<REDACTED_VPN>`).
- **Hardware Serials vs. Architectural GUIDs:** Redacts labeled `SerialNumber`, `UUID`, `MachineGuid`, and board/disk serial fields while **preserving public architectural GUIDs** such as the Windows `Balanced` Power Scheme (`381b4222-f694-41f0-9685-ff5bb260df2e`) and UEFI AMI `LZMA_CUSTOM_DECOMPRESS` Firmware Volume GUID (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`).
- **Emails & Credentials:** Redacts email addresses (`<REDACTED_EMAIL>`) and API/GitHub credential tokens (`ghp_`, `gho_`, `github_pat_`, `sk-`, `Bearer `).

---

## Contribution Workflows (`prepare` & `submit --confirm-send`)

### Step 1: Prepare & Inspect Sanitized Capsule (`prepare`)

Generate a sanitized JSON capsule and human-readable Markdown preview locally (attach `--diff-file fix.patch` when proposing a code/reference patch):

```powershell
python -B skills/silicon-forge/scripts/contribute_finding.py prepare `
  --category hardware-driver-quirk `
  --title "Intel I226-V e2fn 2.1.4.x WDF IdleInWorkingState RTD3 stall under bursts" `
  --hardware "AMD Ryzen 9 7950X3D | X670E | Intel I226-V (e2fn.sys 2.1.4.3) | Windows 11 24H2 (26100)" `
  --evidence "Before: IdleInWorkingState=1 caused 48 ms TCP WebSocket stalls after 5 s idle. After: IdleInWorkingState=0 + *IdleRestriction='1' reduced p99 wake stall to 0 ms across 0% TCP retransmissions." `
  --proposal "Audit and lock Device Parameters\WDF\IdleInWorkingState=0 alongside *IdleRestriction='1' on e2fn.sys NetAdapterCx adapters." `
  --out "$env:TEMP\finding_capsule.json"
```

Review the printed Markdown preview (and optional unified diff) line by line to confirm zero sensitive data remains.

### Step 2: Submit After Explicit Human Consent (`submit --confirm-send`)

Once approved, `submit` supports an automatic zero-friction cascade (`--channel auto`) plus three explicit channels:

#### 1. Automatic Cascade (`--channel auto` — Recommended)

- If GitHub CLI (`gh auth status`) is authenticated **and** the capsule carries a unified diff (`--diff-file`), `auto` forks `decoded-brain/SiliconForge`, creates a clean branch, verifies `--self-test`, pushes to your fork, and opens a Pull Request populated with the [Evidence Card PR template](./.github/PULL_REQUEST_TEMPLATE.md).
- Otherwise (no `gh` auth, no GitHub token, or finding-only report), `auto` falls back cleanly to **`issue-url`**.

```powershell
python -B skills/silicon-forge/scripts/contribute_finding.py submit `
  --capsule "$env:TEMP\finding_capsule.json" `
  --channel auto `
  --confirm-send
```

#### 2. 1-Click Pre-Filled GitHub Issue Form (`--channel issue-url`)

Requires **zero CLI tokens or repository forks**. Builds a pre-filled URL targeting [`.github/ISSUE_TEMPLATE/community-finding.yml`](./.github/ISSUE_TEMPLATE/community-finding.yml) (`category`, `hardware`, `evidence`, `proposal`), safely caps URL query length below `6000` characters, copies the complete Markdown capsule to your clipboard, and saves `<slug>.md` locally (pass `--open-browser` to launch your default browser directly):

```powershell
python -B skills/silicon-forge/scripts/contribute_finding.py submit `
  --capsule "$env:TEMP\finding_capsule.json" `
  --channel issue-url `
  --open-browser `
  --confirm-send
```

#### 3. Direct Fork & Pull Request (`--channel pr`) or Offline Sanitized Bundle (`--channel bundle`)

```powershell
# Preview planned gh fork/branch/PR commands without network mutation:
python -B skills/silicon-forge/scripts/contribute_finding.py submit `
  --capsule "$env:TEMP\finding_capsule.json" `
  --channel pr `
  --dry-run `
  --confirm-send

# Export offline sanitized <slug>.md + <slug>.json bundle for manual attachment or review:
python -B skills/silicon-forge/scripts/contribute_finding.py submit `
  --capsule "$env:TEMP\finding_capsule.json" `
  --channel bundle `
  --out-dir "$env:TEMP\siliconforge_bundle" `
  --confirm-send
```

### Standalone Text / Log Sanitization (`scrub`)

To scrub raw diagnostic notes or terminal logs before pasting them into any discussion or PR:

```powershell
python -B skills/silicon-forge/scripts/contribute_finding.py scrub --input raw_notes.txt
```

---

## Fail-Closed Auto-Update & Rollback Engine (`auto_updater.py`)

Upstream discoveries accepted into SiliconForge ship back to installed coding agents through [`skills/silicon-forge/scripts/auto_updater.py`](./skills/silicon-forge/scripts/auto_updater.py) without risking broken updates or clobbering active contributor branches:

- **6-Hour Cached Read-Only Release Check (`check` Default) & Graceful Offline Fallback:** Queries `https://api.github.com/repos/decoded-brain/SiliconForge/releases/latest` in read-only `check` mode by default using a lightweight `21600 s` (`6h`) local cache (`%LOCALAPPDATA%\SiliconForge\update_cache.json`) without silently modifying files. Offline hosts or network timeouts never fail or stall agent execution (`"offline": true`).
- **Explicit `--confirm-update` & Static AST Supply-Chain Gates (Zero Downloaded-Code Execution):** Fails closed (exit code `2`) unless `--confirm-update` is passed after explicit user approval, enforces an `https://` GitHub host allowlist, rejects Zip-Slip path-traversal (`..`, rooted paths, drive letters) and external symlinks during staging extraction, verifies `SKILL.md` frontmatter (`name: silicon-forge`, `< 380` lines, and `metadata.version` matching the release tag), and validates every staged Python engine (`scripts/*.py`) statically via `ast.parse()` without executing downloaded code.
- **Multi-Agent Lockstep Sync & Dirty `.git` Worktree Protection:** Synchronizes standalone installed skill directories across **Google Antigravity** (`~/.gemini/config/skills/silicon-forge`), **OpenAI Codex** (`~/.agents/skills/silicon-forge`), and **Claude Code** (`~/.claude/skills/silicon-forge`) in lockstep after user confirmation. Default target discovery never auto-mutates a `.git` developer checkout, and any `.git` target with uncommitted changes (`git status --porcelain`) is automatically skipped (`"skipped_dirty_git": true`) so local contributor edits are never overwritten.
- **Policy Control & Allowlist-Confined Atomic Rollback:** Respects `SILICONFORGE_AUTO_UPDATE=check|auto|off` (and `--pin`) and snapshots SHA-256-verified backups under `%LOCALAPPDATA%\SiliconForge\backups\` (`latest_backup.json`) for allowlist-confined atomic `rollback`:

```powershell
# Run from the skill directory (skills/silicon-forge or an installed agent skill directory):
python -B scripts/auto_updater.py check --json
python -B scripts/auto_updater.py check --force --json
python -B scripts/auto_updater.py update --confirm-update --force --json
python -B scripts/auto_updater.py rollback --json
```

---

## Rust Desktop Catalogue (`rust-desktop.json`)

An entry in [`skills/silicon-forge/assets/rust-desktop.json`](./skills/silicon-forge/assets/rust-desktop.json) must do the job of something Windows ships, have an official GitHub release with a portable x64 file, and be removable per user. To add or update one:

1. Take `repoId` from `https://api.github.com/repos/<owner>/<name>` and `testedVersion` / `testedAsset` from the release you installed yourself.
2. Read the source for what the app writes on first launch. List its own registry keys in `owns`, so that rollback cleans them up, and turn off background self-updates in `config`.
3. State in `caveats` what a user should know before choosing it: missing signature, preview status, data that gets lost.
4. Install it, open it, run `Verify`, run `Rollback`, and put the results in the Evidence Card.

---

## CI Gatekeeper & Local Pre-Flight Verification

Every push to `main` and every Pull Request runs the Windows CI Gatekeeper ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)). Run these local checks (`$env:PYTHONDONTWRITEBYTECODE = "1"`) before opening a PR:

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"

# 1. Run --self-test across all 8 Python engines (stdlib-only, zero bytecode artifacts):
Get-ChildItem skills/silicon-forge/scripts/*.py | ForEach-Object {
    python -B $_.FullName --self-test
}

# 2. Verify zero PowerShell AST syntax errors across all .ps1 engines:
Get-ChildItem skills/silicon-forge/scripts/*.ps1 | ForEach-Object {
    $t = $null; $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e)
    if ($e.Count -gt 0) { throw "AST error in $($_.Name): $e" }
}

# 3. Test the Rust desktop engine in both PowerShell versions (simulated network and antivirus, disposable HKCU key):
powershell -NoProfile -ExecutionPolicy Bypass -File tests/rust-desktop.ps1
pwsh -NoProfile -File tests/rust-desktop.ps1

# 4. Validate WPR ETW profile & C# passive Raw Input collector (/warnaserror+):
wpr.exe -profiles skills/silicon-forge/assets/UsbMouseDpc.wprp
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /warnaserror+ /out:"$env:TEMP\mdc_check.exe" skills/silicon-forge/assets/MouseDiagCollector.cs
Remove-Item -Force "$env:TEMP\mdc_check.exe"
```

Ensure **3-way version parity** across `plugin.json` (`"version"`), `.claude-plugin/plugin.json` (`"version"`), and `skills/silicon-forge/SKILL.md` (`metadata.version`, currently `"1.0.7"`), keep `skills/silicon-forge/SKILL.md` under `380` lines with zero `<` or `>` in its frontmatter `description`, and confirm zero `__pycache__` or `.pyc` files exist anywhere in the tree.
