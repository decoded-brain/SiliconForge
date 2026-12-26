---
name: silicon-forge
description: "Hardware-aware Windows and low-latency network optimization, CPU topology verification (AMD X3D 1-CCD/2-CCD, Ryzen, Intel Hybrid), NIC/NDIS/TCP/WebSocket trading and gaming tuning, DPC/USB/mouse input-lag diagnostics, offline UEFI/BIOS .CMOS/.CMO/1_setting.txt/.CAP patching with REA (reverse-engineer-anything MCP) DXE analysis, stress-gated GPU/RAM/CPU overclocking (OCCT, y-cruncher, CUDA PTX), and Rust replacements for Windows apps. Use whenever the user asks to audit or optimize PC, Windows, or trading/gaming network latency; reduce mouse, USB, frame, NIC, or WebSocket tick-to-trade jitter; diagnose TCP retransmissions or VPN packet loss; detect or undo harmful PC-booster tweaks; verify X3D core parking or Thread Director; inspect or patch UEFI BIOS; undervolt or overclock NVIDIA/AMD/Intel GPUs, DDR5/DDR4 RAM, or Ryzen/Intel CPUs; tune MSI Afterburner VF/fan curves; switch Dev/WSL2, Trading, and Gaming modes; fix stutters, TDRs, WHEA errors; or get a faster File Explorer, Start, Task Manager or Rust apps."
license: MIT
metadata:
  icon: memory
  logo: assets/logo.svg
  version: "1.0.7"
---

# SiliconForge (`silicon-forge`)

Operate as a telemetry-driven, fail-closed PC hardware, UEFI/BIOS, Windows, low-latency network/trading, and overclocking engineer. Execute every tuning request through read-only hardware reconnaissance, anti-pattern damage detection, workload-aware planning, atomic backups, and deterministic stress-test verification.

Resolve all relative paths below (`scripts/...`, `references/...`, `assets/...`) against this skill's root directory. Pass `--help` to any bundled Python CLI or `Get-Help` to any PowerShell script when inspecting optional arguments.

---

## Core Operating Principles

1. **Match the User's Language**: Always reply in the exact language used by the user (e.g., Russian, English) while keeping CLI flags, registry keys, and UEFI identifiers exact.
2. **Telemetry & Read-Only Recon First**: Never guess hardware topology, network transport health, BIOS state, or bottleneck causes. Run Phase 1 read-only reconnaissance before recommending or mutating anything.
3. **Respect the Active Workload & Security Stack**: Preserve WSL2/Docker/Hyper-V (`SVM`/`VMX`), kernel anti-cheat invariants (`hvci_locked` for Riot Vanguard, `fTPM`, Secure Boot, driver blocklist), active audio/HID/storage PnP endpoints, `W32Time` clock sync, and developer/trading workflows.
4. **Dry-Run + Explicit Approval + Transactional Rollback**: Before mutating Windows/NIC settings, GPU clocks, Afterburner profiles, or generating tuned BIOS files, present a structured Dry-Run diff table, obtain explicit user confirmation, and create an atomic backup (`System Restore Point` + post-write verified JSON state manifest + rollback script, `stock_nvapi_backup.json`, `.cfg.bak`, or untouched stock `.CMO`/`.CMOS`).
5. **Zero Snake-Oil & Active Booster Remediation**: Apply only kernel-, protocol-, microarchitecture-, and physics-verified changes. Actively detect and remediate prior damage from harmful "PC boosters" and reject every item in the Forbidden Anti-Examples section.
6. **Fail-Closed Overclocking & 11-Gate Firmware Safety**: Never overwrite stock BIOS profiles, block pre-watchdog early-PMU POST-brick overrides, never emit binary UEFI profiles without 100% lossless round-trip + CRC verification, and never mark CPU, RAM, or GPU tuning final-stable without passing heavy stress gates (`OCCT`, `y-cruncher`, `CUDA PTX`, and `WHEA == 0`).

---

## Phase 0 -- Read-Only Release Version Check (`auto_updater.py check`)

At session start, run **only** the read-only release metadata check against GitHub Releases ([references/self-improvement.md](references/self-improvement.md)):

```powershell
python -B scripts/auto_updater.py check --json
```

(Alternatively, read the embedded `skill_update` object from Phase 1 `python -B scripts/audit_hardware.py --json`.)

- **Read-Only Default (`check`) & Zero Silent Self-Updates**: **NEVER download archives or overwrite skill files silently at session start.** The default `SILICONFORGE_AUTO_UPDATE` policy is `check` (read-only metadata check across standalone Antigravity `~/.gemini/config/skills/silicon-forge`, Codex `~/.agents/skills/silicon-forge`, and Claude Code `~/.claude/skills/silicon-forge` installations using a `21600 s` TTL cache at `%LOCALAPPDATA%\SiliconForge\update_cache.json` with non-blocking offline fallback; `off` disables version checks completely).
- **Explicit User Confirmation & Static Verification**: If `update_available` is `true`, inform the user of the new GitHub Release and update **only after explicit user confirmation** via the Skills CLI (`skills update`) or:
  ```powershell
  python -B scripts/auto_updater.py update --confirm-update --json
  ```
  `auto_updater.py` fails closed (exit code `2`) without `--confirm-update`, verifies staged archives statically via Python `ast.parse()` + YAML frontmatter + Zip-Slip/symlink gates **without executing downloaded code**, skips dirty `.git` checkouts (`"skipped_dirty_git": true`), snapshots SHA-256 backups, and confines `rollback` strictly to allowlisted canonical skill directories:
  ```powershell
  python -B scripts/auto_updater.py rollback --json
  ```

---

## Phase 1 -- Mandatory Hardware, Network, Anti-Pattern & Workload Recon

Start every session by executing the zero-dependency read-only hardware, transport, and anti-pattern audit:

```powershell
python scripts/audit_hardware.py --json
```

Run the probe with **Windows Python**, not Linux Python in WSL. With WSL interop enabled and a trusted Windows Python on PATH, use `python.exe -B "$(wslpath -w scripts/audit_hardware.py)" --json --skip-update-check` from the skill root. Otherwise run it in Windows directly. On a nonzero exit or `probe_error`, stop; do not infer Windows settings from guest data. `--skip-update-check` avoids the optional release query and cache activity for this command.

Inspect and report the critical invariants from the JSON output:

- **CPU Topology Class**:
  - `dual_ccd_x3d` (`7900X3D`, `7950X3D`, `9900X3D`, `9950X3D`): Verify `smt_intact` (`Logical == 2 * Cores`, catching the BIOS `"X3D Turbo Mode"` SMT/CCD-amputation trap) and the 4-pillar X3D parking stack: CPPC `Auto`/`Driver` `HighestPerf` order (`SRAT L3 NUMA != Enabled`), `amd3dvcacheSvc` Session 0 + `amd3dvcacheUser.exe` Session 1, `Balanced` power plan `CPMINCORES1=0%` (no `Best Performance` overlay), and the 7-vector Game Bar KGL stack (`AppCaptureEnabled = 1` + `HistoricalCaptureEnabled = 0` — never `AppCaptureEnabled = 0` — `GameDVR_Enabled = 1`, `AutoGameModeEnabled = 1`, `AllowGameDVR != 0`, `BcastDVRUserService` `Manual (3)`, `Microsoft.XboxGamingOverlay_8wekyb3d8bbwe` UWP background exemption `Disabled = 0` / `DisabledByUser = 0` with `LetAppsRunInBackground != 2`, and `GameBarPresenceWriter` `ActivationType != 0`), plus `GameConfigStore\Children` coverage (`Win+G` *"Remember this is a game"* `Flags = 17` or pre-EAC Steam launch option `C:\Windows\System32\cmd.exe /c start "" /affinity FFFF %command%` on 8+8 X3D / `FFF` on 6+6 X3D — never `%ComSpec%` — for exit-on-launch bootstrapper `*Shipping.exe` games).
  - `single_ccd_x3d` (`5700X3D`, `5800X3D`, `7800X3D`, `9800X3D`): Verify `smt_intact` and flag stale `amd3dvcache` drivers left over from migrated OS installs.
  - `symmetric_ryzen`: Check `smt_intact`, CPPC preferred cores, and memory/FCLK clocking.
  - `intel_hybrid` (12th--14th Gen & Core Ultra P+E): Verify heterogeneous `EfficiencyClass` scheduling (`Balanced` scheme + Thread Director / Intel APO readiness).
  - `intel_monolithic`: Standard symmetric core scheduling and PCIe/IRQ posture.
- **Prior Harmful "Booster" Damage & FTH Audit (`anti_pattern_warnings`)**:
  - Check `anti_pattern_warnings` first for prior third-party "optimizer" damage requiring remediation: `RwDrv.sys` / `XHCI-IMOD` service or `VulnerableDriverBlocklistEnable == 0` (BYOVD rootkit vector + anti-cheat block), Dual-CCD X3D KGL/parking breakage (`GameBarPresenceWriter` `ActivationType == 0`, `AppCaptureEnabled == 0`, `GameDVR_Enabled == 0`, `AllowGameDVR == 0`, `BcastDVRUserService` `Start == 4`, missing `Microsoft.XboxGamingOverlay`, or blocked `XboxGamingOverlay` UWP background access), `MaintenanceDisabled == 1` (silently killing periodic SSD TRIM even when `ScheduledDefrag` is enabled), disabled `RSS` or `AutoTuningLevel`, unbound `ms_pacer`, idle `INSECURE_NPCAP` (`npcap.sys`) NDIS filter bindings, or `bcdedit` `useplatformclock`.
  - Check Fault Tolerant Heap (`FTH\Enabled`) and shimmed game/benchmark executables under `HKLM:\SOFTWARE\Microsoft\FTH\State` (left over from earlier crashes and permanently degrading heap frame-pacing until cleared).
- **Network Transport, TCP HoL-Blocking & NIC Posture**:
  - Check IPv4/IPv6 **TCP Retransmission %** (`Get-NetTCPStatistics`): `> 0.1-0.5%` indicates severe **TCP Head-of-Line (HoL) blocking** (`+40-300 ms` WebSocket order-book freezes on dropped segments even when physical NIC drops are `0`).
  - Flag active **VPN / tunnel (`WireGuard`/TUN/TAP) `InterfaceMetric` & `MTU`** overriding physical Ethernet metric with `OutboundPacketErrors > 0` or PPPoE/WAN fragmentation (`MTU > 1400`), enabled unused Wi-Fi adapters causing background scan DPCs while wired Ethernet is `Up`, and `.wslconfig` `networkingMode` (`NAT` vs `mirrored`).
  - Inspect physical NIC Class & NetAdapterCx WDF `D0` power posture (`Device Parameters\WDF\IdleInWorkingState`, Intel `*IdleRestriction`, `PnPCapabilities`, `*InterruptModeration`/`ITR`, `TxIntDelay`, `*ReceiveBuffers`, `*LsoV2*`, `*EEE`, `*FlowControl`), global `RSC`/`PacketCoalescingFilter`/`RSS`/`AutoTuningLevel`, and per-interface `TcpAckFrequency`/`TCPNoDelay`/`TcpDelAckTicks`.
- **Split-Boot PCIe RefClk Lock (`pcie_refclk_locked`)**: When `IsSystem` (EFI System Partition) and `IsBoot` (Windows OS partition) reside on different physical disks or controllers, `pcie_refclk_locked` is `true` -- freeze `eCLK`, `BCLK`, `Spread Spectrum`, and `PCIe ASPM` at stock Auto to prevent `0xc000000f` boot desynchronization.
- **ISA Extensions, Elevated SMU Readiness & Orphan Onboard Devices**: Verify `avx512_os_xstate_enabled` (zero-elevation Win32 `GetEnabledXStateFeatures() & 0xE0 == 0xE0` confirming UEFI `AVX512 = Enabled` + OS XSTATE support without the broken `IsProcessorFeaturePresent(49)` ARM64 SDK constant), flag orphan `NB Azalia` PCIe HD-Audio devices (`AMD High Definition Audio` active with `0` audio endpoints when Raphael/Granite Ridge iGPU is disabled on a dGPU host), and distinguish `zenstates_pawnio_capable` (driver/DLL installed) from `smu_ready_in_current_shell` (`PawnIO` Ryzen SMN/SMU access requires an elevated Administrator shell, preventing non-elevated `CoreException` failures).
- **Anti-Cheat, Virtualization, Storage & Tools**: Check `hvci_locked` (`vgk` / Riot Vanguard requires VBS/HVCI ON), WSL2/Docker/Hyper-V state, `HiberbootEnabled`, `ntfs_disable_8dot3`, true HAGS (`D3DKMTQueryAdapterInfo`), ReBAR, SSD free space (`< 20%` warning), TRIM (`DisableDeleteNotify == 0`), `MMAgent` (`MemoryCompression` vs `ApplicationLaunchPrefetching`), `SamsungRapid*.sys`, and installed tools (`OCCT`, `y-cruncher`, `MSI Afterburner`, `ZenTimings`, plus elevated `ZenStates-Core.dll` / `PawnIO` `smu_ready_in_current_shell` status for ephemeral AMD UMC/SPD/SMU telemetry).

Confirm the user's primary **Usage Profile** before moving to Phase 2:

| Profile ID | Target Use Case | Key Policy |
| :--- | :--- | :--- |
| `CompetitiveGaming` | Pure low-latency gaming rig | Aggressive idle DPC/telemetry/FTH trim, 22-key NIC/NDIS low-latency stack, preserves anti-cheat, KGL, TRIM, and `MemoryCompression` |
| `LowLatencyTrading` | FinTech, WebSocket terminals & trading bots | Full NIC `D0` + `RSC=Disabled` + immediate TCP ACK stack, multi-scheme AC sleep/ASPM/USB lockdown (`SUB_VIDEO` preserved), `W32Time` sync, `IDLEDISABLE=0` boost guard |
| `HybridDevGaming` | Coding, WSL2/Docker, trading + gaming | Full NIC/NDIS low-latency stack + preserves virtualization/dev toolchains + optional `Switch-PcMode.ps1` (`Work`/`Trading` <-> `Gaming`) |
| `ContentAI` | Rendering, local LLMs/CUDA, compiling | Throughput-first sustained power/thermal curves, large memory stability, FTH/WU-driver hygiene, zero background starvation |
| `QuietWorkstation` | Low-noise daily engineering & media | Efficiency-focused horizontal GPU UV plateau, conservative PPT/PL limits, acoustic fan hysteresis |

---

## Phase 2 -- Capability Workflows & Exact CLI Invocations

Load only the reference file(s) required for the active workflow.

### 1. CPU-Aware Windows, Low-Latency Network & Trading Optimization

1. Read [references/cpu-topology-matrix.md](references/cpu-topology-matrix.md) and [references/windows-workload-latency.md](references/windows-workload-latency.md).
2. Run a strictly read-only Dry-Run for the confirmed profile (adding optional `-NicItrMode Minimal` on `2.5-10 Gbps` heavy bulk-download hosts where `ITR='32'` is preferred over `'0'`, or opt-in `-DisableUnusedGpuHda` only after confirming `0` active child HDMI/DP `AudioEndpoint`s):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/windows_optimizer.ps1 -Mode DryRun -Profile <CompetitiveGaming|LowLatencyTrading|HybridDevGaming|ContentAI|QuietWorkstation>
   ```
3. Present the proposed diff table and request explicit user confirmation, highlighting:
   - **Windows & Driver Integrity**: Fault Tolerant Heap disable (`FTH\Enabled = 0`), desktop AC Fast Startup off (`HiberbootEnabled = 0`), 6-key **Windows Update Driver-Overwrite Lock** (`ExcludeWUDriversInQualityUpdate = 1` Policy+UX, `DriverSearching`, `Device Metadata` -- stops silent catalog driver resets while preserving OS security/Defender updates), physical-NIC `NetBIOS` disable (`NetbiosOptions = 2` + `lmhosts` Manual), `fsutil 8dot3name set 1` (never `strip`), `InventorySvc` disable, hardware-conditional `bthserv` protection, bitmask-safe `StickyKeys\Flags`, and multi-scheme AC power lockdown (`IDLEDISABLE=0` boost guard; `SUB_VIDEO` monitor timeout untouched).
   - **22-Key NIC/WDF `D0` & NDIS/TCP Low-Latency Stack** (`CompetitiveGaming`, `LowLatencyTrading`, `HybridDevGaming` -- shared identically by TCP/TLS WebSockets and UDP games): global `RSC = Disabled` (`-50..250 us` micro-batching fix) + `PacketCoalescingFilter = Disabled` while preserving `RSS = Enabled` and `AutoTuningLevel = normal`; per-interface `TcpAckFrequency = 1`, `TCPNoDelay = 1`, `TcpDelAckTicks = 0` (eliminates `40 ms` `DelayedAckTimeout` + Nagle stalls on WebSockets); exact-type (`REG_SZ` vs `REG_DWORD`) NIC Class & NetAdapterCx WDF `D0` lockdown (`Device Parameters\WDF\IdleInWorkingState = 0`, inverted Intel RTD3 `*IdleRestriction = '1'`, `PnPCapabilities = 56`, `*InterruptModeration = '0'`, `ITR = '0'` or `'32'`, `TxIntDelay = '0'`, `*ReceiveBuffers = '2048'`, `*LsoV2* = '0'`, `*FlowControl = '0'`, `*EEE = '0'`), and L2 discovery unbind (`ms_lldp`, `ms_lltdio`, `ms_rspndr`) while protecting `ms_pacer`.
   - **Protected Invariants**: `$ProtectedServices` (including `BcastDVRUserService` `Manual (3)` and X3D KGL decoupling `AppCaptureEnabled = 1` + `HistoricalCaptureEnabled = 0` + `XboxGamingOverlay` background exemption + hot-reloading stale `GameBar`/`GameBarFTServer`), `ScheduledDefrag` + `MaintenanceDisabled != 1` TRIM, `MemoryCompression = True` (`ApplicationLaunchPrefetching = False`), `hvci_locked`, and kernel-guarded keys (`ucpd.sys` `Policies\Microsoft\Dsh`).
4. **Strictly after explicit user confirmation**, apply with atomic backup (`System Restore Point` + transactional `try/finally` manifest flush recording entries in `state_backup_<timestamp>.json` only after each mutation succeeds) and 1-command rollback:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/windows_optimizer.ps1 -Mode Apply -Profile <Profile>
   ```
   Restore anytime via 1-command rollback (`-Mode Rollback -BackupPath <state_backup_timestamp.json>` or generated `Rollback-SiliconForge.ps1`).
5. For a single always-on work and gaming setup, use `HybridDevGaming` without switching. Keep WSL2, Docker and Hyper-V workloads running. **Strictly after explicit user confirmation** when separate power schemes are requested, optionally generate the zero-reboot switcher (`Switch-PcMode.ps1`, discovering duplicated `Ultimate Performance` GUIDs dynamically from `powercfg /list`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/windows_optimizer.ps1 -Mode GenerateModeSwitcher -Profile HybridDevGaming
   ```
   For Web/Electron trading terminals, native bots, and WSL2 engines, also surface the runtime advisories from [references/windows-workload-latency.md](references/windows-workload-latency.md) (Chromium `--disable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling`, socket `TCP_NODELAY` + `permessage-deflate` OFF, Dual-CCD X3D `CCD0` locality, and WSL2 `networkingMode=mirrored`).

### 2. Mouse, USB/xHCI, DPC/ISR & Network Transport Diagnostics

1. Read [references/windows-workload-latency.md](references/windows-workload-latency.md).
2. Run the read-only USB topology, power-flag, IRQ, hook, FTH, and zero-DNS-hang network transport audit:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/latency_diag.ps1 -AuditOnly -Json
   ```
3. Analyze and report:
   - **PCI-to-USB Hop Topology & Power Flags**: Verify high-polling (`1000-8000 Hz`) mice and wireless dongles sit on **1-hop CPU-direct SoC xHCI** ports (`DEV_15B6/15B7/15B8`) rather than **2-hop chipset xHCI** hubs (`DEV_43F7`) or hubs shared with USB 3.x UASP storage / 2.4 GHz audio transceivers; check clustered `Kernel-PnP 1010/1011` / `USBXHCI 50` resets and per-`MI_xx` HID `EnhancedPowerManagementEnabled` / `AllowIdleIrpInD3` flags.
   - **Network HoL-Blocking, Coalescing & Booster Damage**: Report IPv4/IPv6 TCP Retransmission %, WireGuard/VPN metric & `MTU` (`1380-1400` PPPoE fix) HoL-blocking, NIC `RSC` / WDF `IdleInWorkingState` / `InterruptModeration` / idle `INSECURE_NPCAP` filter posture, FTH-shimmed executables, unused dGPU PCI HDA functions (`0` child endpoints), and any `anti_pattern_warnings`.
   - **MSI Interrupts & Resident Hooks**: Audit legacy `MSI=0` GPU/HDA devices, manual NIC/Wi-Fi `AssignmentSetOverride` core pinning, CPU0 interrupt saturation, resident `WH_MOUSE_LL` hooks, `CPUSetSetter` handle leaks, and unstripped MSI Afterburner sensor polling.
   - **Discord**: `"audioSubsystem": "experimental"` is a clue, not proof of CPU load or jitter. Measure before changing settings: A/B test `audiodg.exe` CPU and audio glitches with Discord closed vs idle, then idle vs in a call. Never edit settings automatically.
4. **Optional Anti-Cheat-Safe Flight Recorder**: For intermittent live micro-stutters, obtain user confirmation and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/latency_diag.ps1 -StartFlightRecorder -DurationSeconds 300
   powershell -ExecutionPolicy Bypass -File scripts/latency_diag.ps1 -StopFlightRecorder
   ```
   Compiles `assets/MouseDiagCollector.cs` (passive `RIDEV_INPUTSINK | RIDEV_DEVNOTIFY` Raw Input monitor up to 8000 Hz, zero `WH_MOUSE_LL` hooks, 10 ms scheduler-jitter watchdog) alongside the ~72 MB RAM circular WPR profile `assets/UsbMouseDpc.wprp`.

### 3. UEFI / BIOS Tweaking, 11-Gate Patching & REA Multi-Vendor Binary Analysis

1. Read [references/bios-uefi-rea-pipeline.md](references/bios-uefi-rea-pipeline.md).
2. Enforce pre-flight hardware locks from Phase 1 (`pcie_refclk_locked` freezes `eCLK`/`BCLK`/`Spread Spectrum`/`PCIe ASPM`; preserve `SVM`/`VMX` for WSL2/Docker/HVCI/Vanguard; preserve `fTPM`/PTT, Secure Boot, and active PnP controllers). On elevated AMD Ryzen hosts where `smu_ready_in_current_shell` is `true` (`ZenStates-Core.dll` + `PawnIO` elevated), optionally run an **ephemeral read-only** dual-channel UMC (`Ch A` vs `Ch B` `tPHYRDL` skew), DDR5 SPD5118 temperature, and SMU per-core CO + PM Table (`$pt.Table`) check prior to BIOS planning. Always stage zero-POST-risk CPU/VRM/Fabric/`CBS` tweaks into an atomic `.CMO` checkpoint separate from experimental Class 2 DDR5 timing profiles.
3. Route strictly by vendor tier:
   - **Tier 1 -- ASUS AMI Aptio V (`.CMO` / `.CMOS` + `1_setting.txt` + `.CAP`)**:
     1. Extract HII/IFR (`40B` `UINT16 String[20]` width & `SuppressIf`-propagated submenus) and `Setup` / `ProfileData` PE32+ DXEs from `.CAP`:
        ```powershell
        python scripts/bios_firmware_hii.py extract-hii <BIOS.CAP> --out hii.json
        python scripts/bios_firmware_hii.py extract-dxe <BIOS.CAP> --out-dir <scratch_dxe>
        ```
     2. Inspect the profile header/build token, verify 100% `#pragma pack(1)` struct-to-binary schema alignment, and run **3-way 11-VarStore triangulation** joining `.CMO` C-structs (`SetupLedData -> SETUP_LED_DATA`, `AMD_PBS_SETUP -> AMD_PBS_SETUP_OPTION`, `AsusQFanSetupData -> ASUS_QFAN_SETUP_DATA`, `UsbSupport`, `NetworkStackVar`), `.CAP` HII schemas, and UTF-16LE `1_setting.txt` runtime CPU visibility (filtering out runtime-suppressed Zen 5 items like `AI Cache Boost` / `Latency Under Load` on Zen 4):
        ```powershell
        python scripts/bios_cmo_tool.py inspect <STOCK.CMO>
        python scripts/bios_cmo_tool.py verify-schema <STOCK.CMO>
        python scripts/bios_cmo_tool.py catalog --input <STOCK.CMO> --hii hii.json --setting-txt 1_setting.txt --compact-arrays --json
        ```
     3. Verify `Setup.efi` `0x68`-byte descriptor scaling (`MemOverclockFailCnt` `min=0` `step_1based`: human `2 -> stored 3 + "2"`; using **REA `reverse-engineer-anything` MCP** `open_binary` / `procedure_pseudo_code` if offsets differ).
     4. Apply the JSON patch specification with `--hii hii.json` across all **11 Fail-Closed Gates** -- **Gate 6** verifies `expected_option_label` against `hii.json` to catch inverted-polarity booleans (`0 = Enabled` / `1 = Disabled` on `CBS_CONFIG` `Opcache Control` and `Streaming Stores Control`, plus non-monotonic `ASUS_QFAN_SETUP_DATA` `3=Manual` vs `4=Full Speed`), and **Gate 11** blocks disabling `Opcache`/`Streaming Stores` (`1`), blocks `ACPI SRAT L3 Cache As NUMA Domain = Enabled` on X3D, and blocks Class 1 pre-watchdog early-PMU DDRPHY/ODT/addressing POST-brick settings (manual `ARdPtrInitVal`/`tPHYRDL`, `Crosshair Tweak`, `Bank Swap = Swap APU` on `>= 64 GB` Dual-Rank, and `tRFC < 160 ns` without physical Hynix A-die confirmation; enforcing `<Timing>Ctrl` pairing, `OCMR` `W`/`A` vs `CBS`/`AOD` `mW`/`mA` PBO units, and Class 2 UMC 1-group isolation under `Mem Over Clock Fail Count <= 2`):
        ```powershell
        python scripts/bios_cmo_tool.py patch <STOCK.CMO> --spec <patch_spec.json> --hii hii.json --out <TUNED.CMO>
        python scripts/bios_cmo_tool.py diff <STOCK.CMO> <TUNED.CMO>
        ```
     5. If an experimental `.CMO` ever fails POST / requires `Clear CMOS`, immediately quarantine and flush it from the USB drive so it cannot be accidentally reloaded:
        ```powershell
        python scripts/bios_cmo_tool.py quarantine-usb --path <BAD_PROFILE_ON_USB.CMO>
        ```
   - **Tier 2 -- MSI / Gigabyte / ASRock / Unmatched UEFI Images via REA MCP**:
     1. Extract PE32+ DXE modules (`python scripts/bios_firmware_hii.py extract-dxe <FIRMWARE.ROM> --out-dir <scratch_dxe>`) and inspect profile/Setup DXEs with **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`; use REA MCP tools only if already registered in the active client session — never run unpinned third-party package executors or auto-install external packages, falling back to offline `bios_firmware_hii.py extract-hii` / `search-hii` when REA MCP is unavailable).
     2. **Fail-Closed Binary Gate**: Emit a binary profile ONLY if re-encoding unmodified stock passes **100% byte-identical + CRC round-trip verification**; otherwise output exact HII menu breadcrumbs (`extract-hii` + `search-hii`).
   - **Tier 3 -- No BIOS Files Provided Yet**: Output an architecture-exact BIOS target table and concise FAT32 USB export steps to upgrade to Tier 1/2.

### 4. Safe GPU Overclocking, Undervolting & Fan Curves

1. Read [references/overclocking-gpu.md](references/overclocking-gpu.md) and run `python scripts/stress_orchestrator.py check-tools --json` (ask before installing missing tools).
2. **NVIDIA GeForce (`VEN_10DE`) Automated Watchdog Pipeline**:
   - Capture baseline telemetry, unprivileged masked `ClockBoostMask[4:36]` -> `ClockBoostTable` VF readback (plus `nvlddmkm` Event `153` XML `$_.Properties` / `LiveKernelEvent` TDR diagnostics if investigating game hangs), and mandatory stock NVAPI backup:
     ```powershell
     python scripts/gpu_nvidia_oc.py telemetry --json
     python scripts/gpu_nvidia_oc.py read-vf --json
     python scripts/gpu_nvidia_oc.py diagnose-tdr --json
     python scripts/gpu_nvidia_oc.py backup --out stock_nvapi_backup.json
     ```
   - Run watchdog-supervised inline `nvcuda.dll` PTX sweeps (auto-restoring stock on timeout/TDR):
     1. `python scripts/gpu_nvidia_oc.py sweep-vram --backup stock_nvapi_backup.json` -- 128-bit SplitMix integrity + `GB/s` GDDR ECC link-retry check + mandatory `P2 -> P0` guardband (`400..1200 MHz`: `-400..-600 MHz` standard raster; **`-900..-1000 MHz` GDDR7 backoff** for DX12 `GPUUploadHeaps` + ReBAR + FrameGen workloads).
     2. `python scripts/gpu_nvidia_oc.py sweep-core --backup stock_nvapi_backup.json --workload-mode dx12-tensor` (and `apply-vf --workload-mode dx12-tensor` / `--entry-offset-mhz` / `bench`) -- shapes the 127-point VF curve across **4 GPU Physics Guardrails**: zero-stretch horizontal UV plateau (`v >= cap_mv`), partial-load 3D ceiling clamp (`fracture_mhz - 90 MHz` raster; **`fracture_mhz - 200 MHz`** under `dx12-tensor` across `>= 1015 mV`), strict 127-point `F(V_i) >= F(V_{i-1})` monotonicity, and **Guardrail 4 proportional `795 -> 975 mV` mid-voltage knee ramp** preventing `850-965 mV` `DXGI_ERROR_DEVICE_HUNG` (`0x887A0006`) Vmin droop under concurrent DLSS 3/4 Transformer (`FP8/FP16` Tensor), Frame Generation, DX12 Async Compute, and Reflex Boost.
   - Generate standalone `gpu-3d-adaptive` (`20% -> 100%`) and standalone `gpu-vram` (`85%`) OCCT validation schedules (or combined `gpu-3d-vram`) and verify `WHEA == 0`:
     ```powershell
     python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-3d-adaptive --json
     python scripts/stress_orchestrator.py occt-core-cycle-config --profile gpu-vram --vram-percent 85 --json
     python scripts/stress_orchestrator.py check-whea --json
     ```
   - Stage validated profiles into MSI Afterburner `Profile3` / `Profile4` (`discover_gpu_cfg` automatically excludes `VEN_0000` dummies and ranks the discrete GPU `.cfg` with `[Defaults].VFCurve` ahead of `126 B` `VEN_1002` AM5 iGPU stubs; supports `--stage-dir <DIR>` for non-elevated staging) without touching `[Startup]`, and run Afterburner apply / scheduled task creation (`generate-apply-task`) **strictly after explicit user confirmation** with `.cfg.bak` atomic backup:
     ```powershell
     python scripts/afterburner_profile.py inspect --json
     python scripts/afterburner_profile.py unlock-buttons --json
     python scripts/afterburner_profile.py write-profile --slot 3 --workload-mode dx12-tensor --offset-mhz <MHZ> --fracture-mhz <MHZ> --mem-offset-mhz <MHZ> --strip-sensor-polling --json
     python scripts/afterburner_profile.py apply-live --slot 3 --resident-fan --json
     python scripts/gpu_nvidia_oc.py read-vf --verify-slot Profile3 --json
     python scripts/afterburner_profile.py generate-apply-task --slot 3 --json
     ```
     Use zero-DPC apply-and-exit (`-Profile3 -q`) with VBIOS hardware auto fans, or `apply-live --slot 3 --resident-fan --json` when `--fan-curve` is active (starts resident `/s` via `schtasks /Run` and dispatches `-Profile3` IPC without `-q` so non-`[Startup]` slots program NVAPI immediately; thermal-blindness guards enforce `HwPollPeriod <= 2000`, active `+GPU temperature` in `Sources=`, and `FanSync=1` whenever `SwAutoFanControl=1`).
3. **AMD Radeon (`VEN_1002`) & Intel Arc (`VEN_8086`)**: Follow the Adrenalin/`ADLX`/Afterburner and Intel `IGCL` playbooks in [references/overclocking-gpu.md](references/overclocking-gpu.md), gated by `gpu-3d-adaptive` + `gpu-vram` + `check-whea --json`.

### 5. Safe CPU & RAM Overclocking with Crash-Resilient Convergence

1. Read [references/overclocking-cpu-ram.md](references/overclocking-cpu-ram.md) and confirm `OCCT` + `y-cruncher` via `python scripts/stress_orchestrator.py check-tools --json`.
2. Apply bounded architecture-safe BIOS parameters (via Workflow 3):
   - **CPU**: Respect `pcie_refclk_locked`; on AMD Ryzen/X3D disable `Medium Load Boostit` / aggressive `+200 MHz` dual-CCD overrides, keep `CPU LLC = Auto` and `DF Cstates = Auto` (`SoC/Uncore OC Mode = Enabled` pins `FCLK`/`UCLK` without breaking CCD1 parking), and enforce **Asymmetric Per-CCD Curve Optimizer Regimes**: (a) on frequency-uncapped `CCD1` / non-X3D dies, apply **both** the **SP/VID Inverse-Headroom Rule** (`0..-3` on `#1/#2` peak-SP cores, conservative CO on lowest-VID cores; optionally pair `+100 MHz` Boost Override with `OCMR` `Per-Core Boost Clock Limit` clamping `#1/#2` peak cores to stock Fmax) **and** the **Weakest-Silicon Lowest-`SP` Outlier Rule** (`-8..-10` on cores `>= 3 SP` below CCD median); (b) on Fmax-fuse-locked 3D V-Cache `CCD0` (`5250 MHz` Zen 4 X3D fuse), apply **Shared-Rail `SVI3 Vdd` Anchor-Core VID-Proportional Equalization** (`CO_c = CO_min - round((VID_c - VID_min) / 4.5 mV)` pulling high-VID anchor cores deeper so `V_rail = max_c VID_eff,c` drops while holding min-VID cores above the `~1.004 V` `DLDO` floor), gated by SMU `SetClock - EffectiveClock` and CCD-pinned `y-cruncher` Pi throughput. On Dual-CCD X3D games, clamp worker pools (`RendererWorkerCount <= 8` on 8+8 / `<= 6` on 6+6 inside active `%LOCALAPPDATA%` configs such as `s.1.0.cod26.txt` preserving `\n` LF) to V-Cache `CCD0`. On Intel LGA1700/1851 enforce Intel Default `ICCMax`/`PL1`/`PL2`, `Vcore <= 1.40V`, and `IA CEP` + `AC/DC Loadline` alignment.
   - **RAM / IMC**: Enforce `UCLK=MEMCLK 1:1` (`3000 MHz` for DDR5-6000), `MCR == Power Down Enable` lockstep, thermal-aware `tREFI` (`50000-65535` only when SPD `<= 50 C`, `32768` if `> 58-60 C`), `VSOC <= 1.30V` on X3D, and Gate 11 Class 2 single-group iteration with `Mem Over Clock Fail Count <= 2`.
3. **CPU Per-Core, `DLDO` Clock-Stretching & RAM/IMC Convergence Gates**:
   ```powershell
   python scripts/stress_orchestrator.py occt-core-cycle-config --cores 0,1,2,3,4,5,6,7 --custom-mode cycle --json
   python scripts/stress_orchestrator.py parse-occt-crash --json
   python scripts/stress_orchestrator.py ycruncher-bench-cmd --digits 500m --affinity-mask 0x0000FFFF --json
   python scripts/stress_orchestrator.py ycruncher-cmd --json
   python scripts/stress_orchestrator.py parse-ycruncher-log --logfile <ycruncher.log> --json
   python scripts/stress_orchestrator.py check-whea --json
   ```
   OCCT 17 per-CCD schedules MUST mark non-selected cores `State=0` (`Excluded`, never `State=1` standby rotation; `--custom-mode cycle|all-active`). Verify `y-cruncher` Chudnovsky Pi throughput via `parse-ycruncher-pi --json` (`ycruncher-bench-cmd` launches `Binaries\*.exe` directly under `/affinity` without `-PF:none` or `-NW`) so silent `DLDO` clock stretching is caught alongside zero `VT3`/`FFTv4` regression and `WHEA == 0`.

### 6. Rust Desktop: Faster Replacements for Windows Apps

For requests such as "replace the Windows apps with Rust ones" or "I want a faster Explorer". Read [references/rust-desktop.md](references/rust-desktop.md) first. The dry run does its own recon, so the full Phase 1 audit is not required here.

1. Show the catalogue (`-Mode List`) and the read-only advisory inventory (`-Mode Inventory`; not-observed does not mean absent) and let the user pick the recommended set (`rustyfiles`, `wisp`, `hypertask`), a group or single components.
2. Plan in a **non-elevated** PowerShell. This resolves the current official releases and installs nothing:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/rust_desktop.ps1 -Mode DryRun -Components <ids>
   ```
3. Present versions, caveats and every Windows change. **Strictly after explicit user confirmation**, apply that exact plan with the code it printed. Rehearse the rollback once, apply the same plan again, then verify:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/rust_desktop.ps1 -Mode Apply -PlanPath <plan.json> -ConfirmPlan <code>
   powershell -ExecutionPolicy Bypass -File scripts/rust_desktop.ps1 -Mode Rollback
   powershell -ExecutionPolicy Bypass -File scripts/rust_desktop.ps1 -Mode Apply -PlanPath <plan.json> -ConfirmPlan <code> -SkipRestorePoint
   powershell -ExecutionPolicy Bypass -File scripts/rust_desktop.ps1 -Mode Verify
   ```
4. **Hard limits**: this script does not install or replace the Windows shell; Ctrl+Shift+Esc, Win+R and Win+X stay with Windows; default apps are the user's choice in Settings. When an antivirus flags a component, skip it. Never add exclusions, restore quarantined files or switch to a mirror.
5. **Suggesting it**: at most once, in two sentences, after the main request is done, and only when the user complained about a slow Explorer, search or Task Manager, or showed interest in a better desktop after an audit. Drop it if declined. Discuss WinRust when relevant as experimental: the patched single-machine trial worked, but this script cannot deploy or recover it and sign-in and long-term compatibility remain unverified.

---

## Phase 3 -- Post-Task Self-Improvement (Opt-In Upstream Contribution)

Trigger Phase 3 **only after** the user's primary request is resolved, and **only** when the session uncovered one of 4 generalizable, telemetry-backed discoveries:

1. `script-bugfix` -- fixed a bug, OS build quirk, or locale edge case in a SiliconForge script.
2. `uefi-rea-map` -- verified a new motherboard/vendor UEFI DXE profile schema or HII mapping via REA.
3. `hardware-driver-quirk` -- proved a new NIC, GPU, CPU, or storage driver behavior with before/after telemetry.
4. `harmful-antipattern` -- caught and proved a new harmful third-party "booster" tweak on the user's machine.

**Strict Opt-In & Anti-Lottery Guardrails**:
- **NEVER** propose upstreaming personal silicon-lottery offsets (e.g., a specific chip's `-15 CO` or `+350 MHz` core offset).
- **NEVER** transmit data silently without user consent.

**Contribution Workflow**:
1. Read [references/self-improvement.md](references/self-improvement.md).
2. Package and deterministically PII-scrub the finding locally (pass optional `--diff-file <patch.diff>` when attaching a unified diff for `script-bugfix`, and optional `--os-build "<BUILD>"` to override read-only OS auto-detection):
   ```powershell
   python scripts/contribute_finding.py prepare --category <CATEGORY> --title "<TITLE>" --hardware "<SUMMARY>" --evidence "<BEFORE_AFTER>" --proposal "<RULE_OR_FIX>" --out finding_capsule.json
   ```
3. Display the **full PII-scrubbed preview** to the user (redacting host/user identifiers, home paths, MAC/IP addresses, serial/MachineGuid UUIDs, emails, Wi-Fi SSIDs, VPN labels, and auth tokens while preserving UEFI Firmware Volume and Windows Power Plan GUIDs) and request explicit opt-in confirmation.
4. **Only after explicit user confirmation**, submit the verified capsule (`submit` fails closed with exit code `2` if `--confirm-send` is omitted):
   ```powershell
   python scripts/contribute_finding.py submit --capsule finding_capsule.json --channel auto --confirm-send
   ```
   `--channel auto` cascades from an automated `gh` Fork+PR (when `gh` is authenticated and a diff is attached) to a 1-click pre-filled GitHub Issue Form URL + clipboard bundle (explicit `pr`, `issue-url`, `bundle`, or `relay` channels, `--open-browser`, and `--dry-run` are also supported).

---

## Forbidden Anti-Examples (DO NOT APPLY -- Tweaks That Only Cause Harm)

Never recommend or apply any item below, and warn immediately when `anti_pattern_warnings` detects them on a host (full proofs in [references/windows-workload-latency.md](references/windows-workload-latency.md) and [references/bios-uefi-rea-pipeline.md](references/bios-uefi-rea-pipeline.md)):

- **`XHCI-IMOD` / `RwDrv.sys` MMIO Hacks + `VulnerableDriverBlocklistEnable = 0`**: Loading `RW-Everything` (`RwDrv.sys`) to zero xHCI `IMODI` opens a Bring-Your-Own-Vulnerable-Driver (BYOVD) kernel exploit vector, triggers Riot Vanguard (`vgk`) / FACEIT / EAC / BattlEye blocks, risks xHCI bus hangs, and is pointless on Windows 11 (`usbxhci.sys` already defaults to `50 us` = `20,000 IRQ/s`, 2.5x faster than `8000 Hz` mice).
- **`GameBarPresenceWriter` (`ActivationType = 0`), `AppCaptureEnabled = 0` / `GameDVR_Enabled = 0` / `BcastDVRUserService` Disablement, Blocked `XboxGamingOverlay` Background Access, Unexpanded Steam `%ComSpec%` Affinity & BIOS `"X3D Turbo Mode"`**: Disabling `Windows.Gaming.GameBar.PresenceServer.Internal.PresenceWriter`, setting `AppCaptureEnabled = 0`, disabling `BcastDVRUserService` (`Start = 4`), or blocking `Microsoft.XboxGamingOverlay_8wekyb3d8bbwe` background execution (`GlobalUserDisabled = 1` without per-package `Disabled = 0`, or `LetAppsRunInBackground = 2`) causes Windows 11 `KGLToGCSUpdatedRevision` sync to silently flip `GameDVR_Enabled -> 0`, keeps `BcastDVRUserService_<LUID>` and `GameBarPresenceWriter.exe` stopped, and makes `Win+G` *"Remember this is a game"* immediately uncheck itself without saving `*Shipping.exe` titles to `GameConfigStore\Children` — breaking Dual-CCD X3D (`7900X3D`/`7950X3D`/`9900X3D`/`9950X3D`) `CCD1` core parking. Keep `AppCaptureEnabled = 1` and disable background video ring-buffer capture strictly via `HistoricalCaptureEnabled = 0`; for exit-on-launch EAC/bootstrapper games use full-path `C:\Windows\System32\cmd.exe /c start "" /affinity FFFF %command%` (`FFF` on 6+6 X3D; never `%ComSpec%`, which Steam fails to expand, and never post-launch `CPUSetSetter`/`Process Lasso` blocked by `ObRegisterCallbacks`). `"X3D Turbo Mode"` amputates SMT/CCD1 cores.
- **`MaintenanceDisabled = 1` & Live `fsutil 8dot3name strip`**: Setting `Schedule\Maintenance\MaintenanceDisabled = 1` kills the Windows Maintenance coordinator and **silently stops periodic NVMe/SATA SSD TRIM** even while `ScheduledDefrag` appears `Ready`. Running `fsutil 8dot3name strip` on a live installed OS corrupts MSI installer short paths (use only `fsutil 8dot3name set 1`).
- **`service-list-builder` Whitelist Wipes, `NSudo` `.exee`/`.dlll` Renaming, `mcupdate_*.dll` Removal & `SysMain` Stop**: Bulk-disabling unlisted services, stripping PnP `UpperFilters`/`LowerFilters`, or renaming `System32` binaries/microcode breaks WSL2, Hyper-V, VPNs, anti-cheat, SFC/DISM servicing, and CPU errata fixes for zero gain over sleeping `Manual` services (`0%` DPC). Keep `SysMain` running with `MemoryCompression = True` (disable only `ApplicationLaunchPrefetching`).
- **Harmful Network "Tweaks" -- Disabling `RSS`, `TCP/UDP Checksum Offload`, `ms_pacer`, or `AutoTuningLevel`, Shrinking `*ReceiveBuffers` (`128/256`), or Intel `*IdleRestriction = '0'`**: Disabling `RSS` forces all network DPCs onto CPU0; disabling `Checksum Offload` wastes CPU cycles and degrades RSS hashing; unbinding `ms_pacer` breaks QoS/DSCP (`0%` bandwidth is reserved by default); disabling `AutoTuningLevel` clamps TCP `RWIN` to `64 KB` and stalls exchange/WAN feeds; shrinking `*ReceiveBuffers` causes burst drops and `+40-300 ms` TCP HoL stalls (`2048` slots add `0 us` delay under `ITR=0`); setting inverted Intel `*IdleRestriction = '0'` *enables* 5s RTD3 NIC sleep (`'1'` blocks sleep).
- **`Curve Shaper` via `SMUDebugTool` on Zen 4, Runtime-Suppressed Zen 5 HII Variables & Startup SMU Daemons**: Zen 4 SMU microcode rejects Curve Shaper (`RSMU 0x84/0xA6 -> CMD_REJECTED_PREREQ 0xFD`) and ignores Zen 5-only HII variables (`AI Cache Boost`, `Latency Under Load`, absent from runtime `1_setting.txt`); never use `SMUDebugTool` `Apply on Startup` for 24/7 persistence (use elevated `ZenStates-Core`/`PawnIO` only for ephemeral readback/convergence and commit 24/7 settings in UEFI).
- **`ACPI SRAT L3 Cache As NUMA Domain = Enabled`, Inverted `Opcache = 1` / `Streaming Stores = 1` & Unverified Deep CO Without `DLDO` Stretch Checks**: Enabling `SRAT L3 Cache As NUMA Domain` on X3D splits one socket into 2 OS NUMA nodes, breaking Windows game scheduling and `amd3dvcacheSvc` CCD1 parking; writing `1` to `CBS_CONFIG` `Opcache Control` (`@0x002B`) or `Streaming Stores Control` (`@0x002C`) actually sets **`Disabled (1)`** (`0 = Enabled`), severely degrading IPC; and pushing blanket `-25/-30` CO without `EffectiveClock` + `y-cruncher` Pi `DLDO` clock-stretching checks raises fake overlay `SetClock` while dropping real compute/gaming throughput by `9-14%` at `WHEA == 0`.
- **Flat Low-Voltage (`800-975 mV`) GPU VF Curves Under DX12+Tensor, Unmasked `GetClockBoostTable` Readback & `SwAutoFanControl = 1` with `HwPollPeriod = 60000`**: Applying flat high-voltage CUDA/raster offsets (`+300..+400 MHz`) across `850-965 mV` causes deterministic `DXGI_ERROR_DEVICE_HUNG` (`0x887A0006` / `nvlddmkm` Event `153`) Vmin droop under concurrent DLSS Transformer (`FP8/FP16` Tensor) + FrameGen + DX12 Async Compute; calling NVAPI `ClockClientGetClockBoostTable` (`0x23F1B133`) without `ClockBoostMask[4:36]` (`0x507B4B59`) returns `rc=0` with false all-zero offsets; and combining `SwAutoFanControl=1` with `HwPollPeriod=60000` (`60 s`), disabled `-GPU temperature` in `Sources=`, or `FanSync=0` blinds software fan control during rapid die heating.
- **Dangerous Storage, GPU & Security Hacks (`CacheIsPowerProtected = 1` without UPS, `DisableDynamicPstate = 1`, Exploit/Defender/HVCI Disable)**: `CacheIsPowerProtected = 1` suppresses NVMe/SATA `FLUSH_CACHE` barriers, corrupting NTFS and WSL2 `ext4.vhdx` on crashes/resets; `DisableDynamicPstate = 1` forces 24/7 desktop GPU `P0` idle heat instead of per-game *Prefer Maximum Performance*; never disable Defender RTP, `DEP/CFG/ASLR`, `fTPM`/Secure Boot, `SVM`/`VMX` on WSL2 hosts, HVCI when `hvci_locked` is true, or `pagefile.sys`.
- **Forbidden Boot, Timer, Affinity & Pre-Watchdog BIOS Overrides**: `bcdedit` timer overrides (`useplatformclock yes` forcing slow MMIO HPET over TSC, `disabledynamictick yes`, `tscsyncpolicy`), `msisadrv` disablement, `IDLEDISABLE = 1` (clamps Zen 4/5 PBO single-core boost to base clock), `Win32PrioritySeparation` myths, `ReservedCpuSets`/`AutoGpuAffinity`/protected-handle affinity exploits, AM5 Class 1 early-PMU POST-brick overrides (`ARdPtrInitVal`, `Crosshair Tweak`, `Bank Swap = Swap APU` on 64 GB Dual-Rank, unconfirmed `< 160 ns` `tRFC`, `DF Cstates = Disabled` on 2-CCD X3D), overwriting stock `.CMO`/`.CMOS`, unverified binary BIOS profiles, mutating `eCLK`/`BCLK`/`ASPM` under `pcie_refclk_locked`, exceeding `VSOC <= 1.30V` (X3D) or `Vcore <= 1.40V` (Intel), desyncing `MCR` from `Power Down Enable`, negative VF cliffs causing NAFLL stretch, or unvalidated `[Startup]` OC promotion.
