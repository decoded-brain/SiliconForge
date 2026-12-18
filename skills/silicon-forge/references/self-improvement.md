# Opt-In Self-Improvement & Zero-PII Contribution Protocol

## Table of Contents
1. [Qualifying vs Non-Qualifying Discoveries](#1-qualifying-vs-non-qualifying-discoveries)
   - [The 4 Universal Qualifying Categories](#11-the-4-universal-qualifying-categories)
   - [Strictly Excluded Findings (Never Upstream)](#12-strictly-excluded-findings-never-upstream)
2. [Deterministic PII Scrubber & Fail-Closed Guardrails](#2-deterministic-pii-scrubber--fail-closed-guardrails)
3. [Strict Opt-In & Zero-PII Consent Protocol](#3-strict-opt-in--zero-pii-consent-protocol)
   - [Sanitized Capsule Schema & Tamper Re-Verification](#31-sanitized-capsule-schema--tamper-re-verification)
4. [Delivery Cascade & Exact CLI Reference](#4-delivery-cascade--exact-cli-reference)
   - [Channel Resolution Cascade](#41-channel-resolution-cascade)
   - [Exact CLI Invocations](#42-exact-cli-invocations)
   - [Exit Codes & Failure Diagnostics](#43-exit-codes--failure-diagnostics)
5. [Auto-Update Lifecycle, Supply-Chain Gates & Rollback (`auto_updater.py`)](#5-auto-update-lifecycle-supply-chain-gates--rollback-auto_updaterpy)
   - [Policy Modes, Cache & Dirty-Git Protection](#51-policy-modes-cache--dirty-git-protection)
   - [Fail-Closed Supply-Chain Gates & Atomic Sync](#52-fail-closed-supply-chain-gates--atomic-sync)
   - [Exact Auto-Updater CLI Reference](#53-exact-auto-updater-cli-reference)

---

## 1. Qualifying vs Non-Qualifying Discoveries

SiliconForge evolves through telemetry-verified, hardware-reproducible engineering findings while aggressively rejecting sample-specific silicon-lottery noise and unverified anecdotes. Trigger the contribution workflow **only after** resolving the user's primary tuning or diagnostic request.

### 1.1 The 4 Universal Qualifying Categories

| `--category` ID | Qualifying Discovery Scope | Mandatory Evidence (`--evidence`) & Proposal (`--proposal`) |
| :--- | :--- | :--- |
| **`script-bugfix`** | Reproducible defect, Windows build/locale parsing edge case, WMI/PowerShell/registry type mismatch, or tool-discovery bug in `scripts/*` | Exact failing error/output before fix -> clean post-fix verification + unified diff (`--diff-file`) or exact line-level fix |
| **`uefi-rea-map`** | Multi-vendor UEFI DXE profile schema, `$ProfileData` layout, or HII/IFR VarStore offset mapping verified via `bios_firmware_hii.py` + REA MCP | Firmware build ID, DXE GUID/module name, exact VarStore struct size/offset proof, and `100%` unmodified stock round-trip + CRC verification |
| **`hardware-driver-quirk`** | Hardware, NIC/NDIS/WDF, USB/xHCI, storage, CPU scheduler, or GPU driver quirk affecting a repeatable device/driver class | Quantitative before/after telemetry (`audit_hardware.py`, `latency_diag.ps1`, WPR/ETW DPC/ISR `us`, TCP retransmission `%`, NVAPI, or `WHEA`) + generalizable detection/mitigation rule |
| **`harmful-antipattern`** | Third-party "PC booster" or debloater registry, service, BCD, or BYOVD driver mutation proven to harm latency, stability, SSD TRIM, X3D parking, or anti-cheat | Exact registry/service/driver signature detected on host + measured degradation/breakage + safe remediation rule for `anti_pattern_warnings` |

### 1.2 Strictly Excluded Findings (Never Upstream)

`scripts/contribute_finding.py` enforces an automated **Quality & Anti-Lottery Guardrail** and rejects submissions falling into any category below:

- **Individual Silicon-Lottery Chip Offsets**: Per-core or all-core Curve Optimizer values (`-15 CO`, `-30 CO`), sample-specific GPU VF core/VRAM MHz ceilings (`+330 MHz` core, `+2000 MHz` VRAM), chip-specific `VSOC`/`VDD` Vmin voltages, or kit-specific subtimings without a generalizable firmware/script guardrail bug. Every die has unique Vmin distribution; personal lottery numbers are never portable defaults.
- **Subjective Claims Without Telemetry**: Statements such as *"mouse feels snappier"* or *"frames feel smoother"* lacking measurable before/after metrics, error codes, or binary/registry reproduction.
- **Security-Weakening or Brick-Prone Hacks**: Bypasses requiring `VulnerableDriverBlocklistEnable = 0`, `RwDrv.sys`, disabling `HVCI`/`fTPM`/Secure Boot, or AM5 Class 1 pre-watchdog early-PMU overrides.

---

## 2. Deterministic PII Scrubber & Fail-Closed Guardrails

Every text field (`--title`, `--hardware`, `--os-build`, `--evidence`, `--proposal`) and attached `--diff-file` passes through `scrub_pii` followed by the fail-closed `verify_no_pii` assertion before any capsule file is written or submitted:

| PII Vector | Scrubber Transformation | Technical Invariants Preserved |
| :--- | :--- | :--- |
| **Host Identity** | Live `USERNAME` -> `<REDACTED_USER>`; live `COMPUTERNAME` -> `<REDACTED_HOST>` (case-insensitive word/path boundary match when length `>= 3`) | Upstream repository slug `decoded-brain/SiliconForge` and technical OS/driver identifiers |
| **User Home Paths** | `C:\Users\<name>`, `/Users/<name>`, `/home/<name>`, and live `USERPROFILE`/`HOME` -> `<USER_HOME>` | Relative skill paths (`scripts/...`, `references/...`), `Public`/`Default` system paths |
| **Network Endpoints** | 6-octet MAC (`:` / `-`) -> `<REDACTED_MAC>`; real IPv4 & IPv6 addresses -> `<REDACTED_IP>` | Loopback/unspecified `127.0.0.1`, `0.0.0.0`, `::1`, PCI BDF `0000:01:00.0`, and PowerShell `[Parser]::ParseFile` |
| **UUIDs & Serials** | Labeled `MachineGuid`, `UUID`, `SMBIOS UUID`, `SerialNumber`, disk/board/GPU serials -> `<REDACTED_UUID>` / `<REDACTED_SERIAL>` | Windows Power Plan GUIDs (e.g., `Balanced` `381b4222-f694-41f0-9685-ff5bb260df2e`), UEFI LZMA/FFS GUIDs (`ee4e5898-3914-4259-9d6e-dc7bd79403cf`), PnP Class GUIDs |
| **Wireless & VPN** | Email -> `<REDACTED_EMAIL>`; Wi-Fi `SSID` -> `<REDACTED_SSID>`; labeled `VPN`/`WireGuard` profile or interface names -> `<REDACTED_VPN>` | Generic protocol diagnostics (e.g., `WireGuard MTU 1400`, `RSC=Disabled`) |
| **Credentials** | GitHub Personal Access & OAuth tokens, API secret keys (`sk-*`), HTTP `Bearer` headers, and labeled `api_key`/`access_token` values -> `<REDACTED_TOKEN>` | Non-secret hex offsets (`0x22240`), VarStore hashes, and capsule SHA-256 IDs |

If `verify_no_pii` detects any residual live `USERNAME`, `COMPUTERNAME`, unredacted user home path, email, MAC address, or secret token prefix after scrubbing (or inside a manually edited capsule during `submit`), execution aborts immediately with exit code `2`.

---

## 3. Strict Opt-In & Zero-PII Consent Protocol

Never transmit telemetry, open a browser tab, copy to clipboard, or call `gh` without completing all three human-in-the-loop steps:

1. **Step 1 — Stage & Scrub Locally (`prepare`)**: Run `contribute_finding.py prepare` to validate the anti-lottery quality gate, scrub all fields and optional diff, check read-only `gh auth status`, and write the sanitized `finding_capsule.json` + companion `.md` preview locally (`0` network mutations).
2. **Step 2 — Present Full Sanitized Preview & Ask Explicit Permission**: Show the user the complete scrubbed Markdown Evidence Card (including any attached unified diff) emitted by `prepare`. Ask clearly whether they want to contribute this sanitized finding upstream to `decoded-brain/SiliconForge`.
3. **Step 3 — Deliver Only After Approval (`submit --confirm-send`)**: Invoke `contribute_finding.py submit` with `--confirm-send` **only** after explicit user consent. Omitting `--confirm-send` is guaranteed to fail closed with exit code `2` (even under `--dry-run`), preventing accidental or autonomous transmission.

### 3.1 Sanitized Capsule Schema & Tamper Re-Verification

`prepare` emits a portable JSON capsule (`schema_version = "1.0.2"`) with zero host filesystem paths stored inside the payload:

- **Identity & Classification**: `capsule_id` (12-hex SHA-256 of scrubbed content), `slug` (kebab-case identifier for branch/bundle naming), `category`, `title`, `hardware`, and `os_build` (read-only registry `CurrentBuildNumber.UBR` when `--os-build` is omitted).
- **Engineering Payload**: `evidence` (quantitative before/after metrics or deterministic reproduction), `proposal` (generalizable fix, VarStore map, driver rule, or anti-pattern signature), `diff` (optional scrubbed unified patch), and `has_diff`.
- **Audit Metadata**: `pii_scrub_report` (`verified_zero_pii`, `total_redactions`, per-rule redaction counts) and `environment_check` (`gh_available`, `gh_authenticated`, `recommended_channel`).
- **Second-Pass Gate on `submit`**: `submit` never trusts an on-disk capsule blindly — it re-runs both `validate_finding_quality` and `verify_no_pii` across the loaded JSON and rendered Markdown Evidence Card before executing any delivery channel.

---

## 4. Delivery Cascade & Exact CLI Reference

### 4.1 Channel Resolution Cascade

| `--channel` | Resolution & Behavior | Network / Auth Requirement |
| :--- | :--- | :--- |
| **`auto`** *(default)* | Selects **`pr`** when `gh auth status` succeeds **and** the capsule includes a unified diff; otherwise selects **`issue-url`** | Zero-config; gracefully degrades so no approved finding is lost |
| **`pr`** | Forks `decoded-brain/SiliconForge`, creates branch `contrib/<category>/<slug>-<id>` in a temporary clone, applies diff, runs `--self-test`, pushes to fork, and opens PR via `gh pr create` (auto-falling back to `issue-url` if fork/push fails) | Authenticated GitHub CLI (`gh`) + `git` |
| **`issue-url`** | Generates a pre-filled `.github/ISSUE_TEMPLATE/community-finding.yml` URL (`< 6000` chars), copies full sanitized Markdown to OS clipboard (`Set-Clipboard` / `pbcopy` / `xclip`), saves `<slug>.md` locally, and opens browser if `--open-browser` is passed | Zero server infrastructure; works without `gh` CLI |
| **`bundle`** | Writes standalone `<slug>.md` + `<slug>.json` sanitized artifacts into `--out-dir` for offline review or manual attachment | `100%` offline |
| **`relay`** | `POST`s sanitized capsule JSON via stdlib `urllib.request` to `--relay-url` or `SILICONFORGE_RELAY_URL` (`https://` strictly enforced; plain `http://` fails closed with exit code `2`) | Outbound `HTTPS` to configured webhook/relay |

### 4.2 Exact CLI Invocations

Stage a sanitized `script-bugfix` capsule with an attached unified diff (or stage `uefi-rea-map`, `hardware-driver-quirk`, or `harmful-antipattern` findings without a diff):

```powershell
python scripts/contribute_finding.py prepare --category script-bugfix --title "Normalize decimal comma in locale-sensitive TCP retransmission parser" --hardware "AMD Ryzen 9 9950X3D, X870E, Intel I226-V" --evidence "Before: ValueError on 0,14% TCP retransmit under ru-RU/de-DE locale; After: parsed 0.14% cleanly (Exit 0)" --proposal "Replace decimal comma before float conversion in scripts/audit_hardware.py TCP statistics parser" --diff-file fix_locale_tcp.diff --out finding_capsule.json
python scripts/contribute_finding.py prepare --category uefi-rea-map --title "Map MSI X870E Tomahawk OC Profile DXE CRC32 header layout" --hardware "MSI MAG X870E Tomahawk, BIOS 7E59v1A2" --evidence "REA DXE open_binary on OcProfileDxe.efi @ 0x1840: 32-byte header + IEEE CRC32 @ +0x08; 100% unmodified stock round-trip verified" --proposal "Add MSI 0x20-byte header & CRC32 verifier to Tier 2 REA profile schema table" --out finding_capsule.json
python scripts/contribute_finding.py prepare --category hardware-driver-quirk --title "NetAdapterCx Realtek 2.5GbE WDF IdleInWorkingState micro-burst stall" --hardware "Realtek RTL8125BG 2.5GbE, NDIS 10.71" --evidence "Before: IdleInWorkingState=1 caused 185 us wake spike & 0.42% TCP retransmissions; After: IdleInWorkingState=0 dropped wake spike to 14 us & 0.00% retransmissions" --proposal "Verify Device Parameters\\WDF\\IdleInWorkingState=0 across NetAdapterCx RTL8125 class instances" --out finding_capsule.json
python scripts/contribute_finding.py prepare --category harmful-antipattern --title "Flag booster script setting MaintenanceDisabled=1 and silently breaking NVMe TRIM" --hardware "Windows 11 24H2, PCIe 4.0 NVMe SSD" --evidence "Before: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\Maintenance\\MaintenanceDisabled=1 blocked periodic Optimize-Volume Retrim despite ScheduledDefrag=Ready; After: deleting value restored Retrim (Exit 0)" --proposal "Report MaintenanceDisabled==1 in audit_hardware.py anti_pattern_warnings and clear in windows_optimizer.ps1" --out finding_capsule.json
```

Preview the delivery plan without network or clipboard mutation (`--dry-run` still requires `--confirm-send`):

```powershell
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel auto --confirm-send --dry-run
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel pr --confirm-send --dry-run
```

Submit an explicitly user-approved capsule via automatic cascade (`gh` Fork+PR -> 1-click GitHub Issue Form URL + clipboard bundle):

```powershell
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel auto --confirm-send
```

Explicitly target the 1-click GitHub Issue Form URL (opening browser), offline bundle export, HTTPS relay, standalone text/file PII scrubbing, or offline self-tests:

```powershell
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel issue-url --open-browser --confirm-send
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel bundle --out-dir sanitized_bundle --confirm-send
python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel relay --relay-url https://relay.example.com/v1/findings --confirm-send --dry-run
python scripts/contribute_finding.py scrub --input raw_diag_log.txt --out scrubbed_diag_log.txt
python scripts/contribute_finding.py scrub --text "Adapter IP 192.168.1.25 Balanced 381b4222-f694-41f0-9685-ff5bb260df2e" --json
python scripts/contribute_finding.py --self-test
```

### 4.3 Exit Codes & Failure Diagnostics

| Exit Code | Gate / Condition | Required Action |
| :---: | :--- | :--- |
| **`0`** | Clean execution (`prepare`, `submit --confirm-send`, `scrub`, or `--self-test` passed) | If `prepare`, present full sanitized preview to user; if `submit`, surface PR/Issue URL or bundle path |
| **`1`** | Operational runtime or upstream transport error (missing subcommand or HTTPS relay HTTP `>= 400` / socket timeout) | Fall back to `--channel issue-url` or `--channel bundle` so the sanitized capsule is preserved locally |
| **`2`** | **Fail-Closed Policy Gate** (`--confirm-send` omitted, `verify_no_pii` residual PII trip, missing quantitative `--evidence`, silicon-lottery rejection, or non-`https://` `--relay-url`) | Never bypass; fix missing evidence, remove silicon-lottery claims, re-scrub capsule via `prepare`, or obtain explicit user confirmation |

---

## 5. Auto-Update Lifecycle, Supply-Chain Gates & Rollback (`auto_updater.py`)

`scripts/auto_updater.py` checks installed SiliconForge copies against verified upstream GitHub Releases (`decoded-brain/SiliconForge`) in read-only mode by default, upgrading standalone skill copies **only after explicit user confirmation** (`--confirm-update`) using zero external Python dependencies, pure static AST staging verification (zero downloaded-code execution), and allowlist-confined atomic rollback.

### 5.1 Policy Modes, Cache & Dirty-Git Protection

| `SILICONFORGE_AUTO_UPDATE` / `--policy` | Behavior | Target Mutation |
| :--- | :--- | :--- |
| **`check`** *(default)* | Checks and reports `current_version`, `latest_version`, `update_available`, and `update_cmd` (respecting `21600 s` / `6h` TTL cache and optional `--pin <VERSION>`) without downloading archives or modifying any files on disk | Read-only (`0` file mutations) |
| **`auto`** *(explicit opt-in)* | When explicitly selected via `SILICONFORGE_AUTO_UPDATE=auto` or `--policy auto` **and** paired with `--confirm-update`, upgrades standalone installed skill copies when a newer verified release exists (fails closed with exit code `2` if `--confirm-update` is omitted) | Standalone installed copies only after `--confirm-update` (`0` dirty-git mutations) |
| **`off`** | Skips remote release checks and updates completely | Disabled (`0` network or file operations) |

- **TTL Cache & Offline Resilience**: Release metadata from `https://api.github.com/repos/decoded-brain/SiliconForge/releases/latest` is cached at `%LOCALAPPDATA%\SiliconForge\update_cache.json` (fallback `~/.cache/silicon-forge/update_cache.json`) with a `21600 s` (`6h`) TTL (`--force` bypasses cache). Offline hosts, DNS failures, or socket timeouts never break session startup — `check` and `ensure-latest` return `"ok": true, "offline": true, "update_available": false`. `scripts/audit_hardware.py --json` embeds this non-blocking read-only check under `skill_update`.
- **Multi-Agent Discovery & Dirty-Git Protection**: Default target discovery inspects standalone installed skill directories across Antigravity (`~/.gemini/config/skills/silicon-forge`), Codex (`~/.agents/skills/silicon-forge`), and Claude Code (`~/.claude/skills/silicon-forge`). Developer `.git` checkouts are excluded from automatic discovery unless `--target <dir>` is explicitly supplied; furthermore, `auto_updater.py` walks ancestor directories for `.git` and inspects `git status --porcelain`, automatically skipping any dirty repository (`"skipped_dirty_git": true`) unless `--allow-dirty-git` is explicitly passed.

### 5.2 Fail-Closed Supply-Chain Gates & Atomic Sync

Every `update --confirm-update` (or `ensure-latest --policy auto --confirm-update`) upgrade enforces `--confirm-update` human consent (exiting fail-closed with exit code `2` and `"error": "confirmation_required"` when omitted) and must pass four sequential fail-closed gates before any live file is touched:

1. **HTTPS & Host Allowlist Gate**: Enforces `https://` transport restricted to `api.github.com`, `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, and `release-assets.githubusercontent.com` (`http://127.0.0.1` loopback is blocked unless `--allow-loopback-test` is set during offline `--self-test`).
2. **Zip-Slip & Symlink Extraction Guard**: Downloads the release archive into an isolated `%TEMP%\sf_upd_*` directory and inspects every archive member prior to extraction, aborting fail-closed on any `..` traversal segment, leading `/` or `\`, drive-letter prefix, or external symlink.
3. **Static AST & Frontmatter Verification Gate (Zero Downloaded-Code Execution)**: Statically validates staged `skills/silicon-forge/SKILL.md` (`name: silicon-forge`, `metadata.version` matching the `vX.Y.Z` release tag, line budget `< 380`, `0` `<` or `>` in `description`, `0` extraneous root `.md` files, and non-empty `references/*.md`), verifies `scripts/` inventory (`>= 8` `.py`, `>= 2` `.ps1`, and `0` `.pyc`/`__pycache__` or symlinks), and parses every staged `scripts/*.py` file via Python `ast.parse()` (confirming valid syntax, callable top-level `main` or `run_self_test` / `run_self_tests` entrypoints, and `--self-test` flag support) **without spawning subprocesses or executing any downloaded archive code**. If any static check fails, the update aborts immediately and purges staging with zero live modifications.
4. **Allowlist-Confined Backup Snapshot, Transactional Sync & Rollback**: Switches the process working directory to `%TEMP%` (preventing Windows `WinError 32` directory locks), snapshots every target directory with SHA-256 file manifests into `%LOCALAPPDATA%\SiliconForge\backups\v<old_ver>_<ts>\` (`latest_backup.json`), and performs per-file `.tmp` + `os.replace` swaps while pruning removed files and preventing `__pycache__`/`.pyc` emission. During `rollback`, `snapshot_dir` is strictly confined inside canonical `backup_root` (`is_relative_to`, zero symlink segments) and every `target_path` is strictly confined to allowlisted canonical standalone `silicon-forge` skill roots (`~/.gemini/config/skills/silicon-forge`, `~/.agents/skills/silicon-forge`, `~/.claude/skills/silicon-forge`) or an explicit CLI `--target` directory before reading, deleting, or writing any file (with pure static AST + frontmatter post-restore verification).

### 5.3 Exact Auto-Updater CLI Reference

Inspect discovered multi-agent skill targets and run read-only release checks (`ensure-latest --json` runs as a read-only check under the default `check` policy):

```powershell
python -B scripts/auto_updater.py targets --json
python -B scripts/auto_updater.py check --json
python -B scripts/auto_updater.py check --force --json
python -B scripts/auto_updater.py ensure-latest --json
```

Apply an explicitly user-confirmed verified update, pin a semantic version, preview or execute allowlist-confined atomic rollback from `latest_backup.json`, or run the offline mock-GitHub self-test suite:

```powershell
python -B scripts/auto_updater.py update --confirm-update --force --json
python -B scripts/auto_updater.py ensure-latest --policy auto --confirm-update --json
python -B scripts/auto_updater.py ensure-latest --pin 1.0.7 --json
python -B scripts/auto_updater.py rollback --dry-run --json
python -B scripts/auto_updater.py rollback --json
python -B scripts/auto_updater.py --self-test
```
