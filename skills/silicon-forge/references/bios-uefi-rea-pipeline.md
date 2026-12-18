# Offline UEFI / BIOS Profile & REA Multi-Vendor Binary Pipeline

## Table of Contents

1. [3-Tier Fail-Closed Architecture & Routing](#1-3-tier-fail-closed-architecture--routing)
2. [Pre-Flight Hardware, Topology & Workload Guardrails](#2-pre-flight-hardware-topology--workload-guardrails)
3. [The 11 Fail-Closed BIOS Safety Gates](#3-the-11-fail-closed-bios-safety-gates)
   - [3.1 Two-Class AM5 Memory Split, SPD5118 Ambiguity & USB Quarantine](#31-two-class-am5-memory-split-spd5118-ambiguity--usb-quarantine)
4. [Tier 1 — ASUS `.CMO` / `.CMOS` + `1_setting.txt` + `.CAP` Binary Synthesis](#4-tier-1--asus-cmo--cmos--1_settingtxt--cap-binary-synthesis)
   - [4.1 Multi-Slot `.CMOS` (`$ProfileDataBMC$`) & `.CMO` Compression](#41-multi-slot-cmos-profiledatabmc--cmo-compression)
   - [4.2 72-Byte `$ProfileData` v4 Header & `#pragma pack(1)` C Schema](#42-72-byte-profiledata-v4-header--pragma-pack1-c-schema)
   - [4.3 `Setup.efi` `0x68`-Byte Descriptor Table & `0x22240` Dual-Field Formula](#43-setupefi-0x68-byte-descriptor-table--0x22240-dual-field-formula)
   - [4.4 Reversed AM5 `BCLK1`/`BCLK2`, Cross-VarStore Unit Traps & Validated AM5 Additions](#44-reversed-am5-bclk1bclk2-cross-varstore-unit-traps--validated-am5-additions)
   - [4.5 Tier 1 Execution Commands & Declarative JSON Patch Spec](#45-tier-1-execution-commands--declarative-json-patch-spec)
   - [4.6 3-Way 11-VarStore Catalog (`catalog`), Polarity Traps & Q-Fan Sub-Channels](#46-3-way-11-varstore-catalog-catalog-polarity-traps--q-fan-sub-channels)
5. [Tier 2 — Multi-Vendor (MSI / Gigabyte / ASRock / Unmatched Builds) via REA MCP](#5-tier-2--multi-vendor-msi--gigabyte--asrock--unmatched-builds-via-rea-mcp)
   - [5.1 Vendor Profile Landscape & REA MCP Readiness](#51-vendor-profile-landscape--rea-mcp-readiness)
   - [5.2 Step-by-Step REA MCP DXE Decompilation Playbook](#52-step-by-step-rea-mcp-dxe-decompilation-playbook)
   - [5.3 Strict Unmodified Stock Round-Trip + CRC Gate & HII Breadcrumb Fallback](#53-strict-unmodified-stock-round-trip--crc-gate--hii-breadcrumb-fallback)
6. [Tier 3 — OS-Only Reconnaissance & Guided USB Export Playbook](#6-tier-3--os-only-reconnaissance--guided-usb-export-playbook)
7. [Harmful BIOS & SMU Anti-Examples (`DO NOT APPLY — Only Causes Harm`)](#7-harmful-bios--smu-anti-examples-do-not-apply--only-causes-harm)

---

## 1. 3-Tier Fail-Closed Architecture & Routing

SiliconForge never flashes modified `.CAP`/`.ROM` capsules to SPI flash and never invokes `SetFirmwareEnvironmentVariable` on undocumented `Setup`/`CBS`/`AOD` NVRAM blobs from Windows. All BIOS optimization routes through a deterministic **3-Tier Fail-Closed Pipeline**:

| Tier | Trigger / Inputs | Primary Mechanism | Output Artifact | Fail-Closed Fallback |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | **ASUS AMI Aptio V** stock `.CMO`/`.CMOS` from current BIOS + matching `.CAP` (optional `1_setting.txt` / `F12` `.BMP` SP-VID) | `bios_firmware_hii.py` + `bios_cmo_tool.py` (`$ProfileData` v4 header, 100% `#pragma pack(1)` struct check, `Setup.efi` `0x68` dual-field `0x22240` encoding, Kraft-exact `EfiCompress`, 11 Gates + `quarantine-usb`) | Verified `TUNED.CMO` on FAT32 USB (stock `.CMO` untouched) + UEFI `F10` diff preview | Any header (`v != 4`), build-token, struct-size, `0x68` descriptor, or Gate 11 PMU mismatch aborts or drops to **Tier 2** |
| **Tier 2** | **MSI (`.OCB`), Gigabyte, ASRock**, or non-v4 ASUS builds + matching `.CAP`/`.ROM`/`.BIO` firmware | `bios_firmware_hii.py extract-dxe` -> **REA MCP** (`open_binary`, `search_strings`, `find_xrefs_to_name`, `procedure_pseudo_code`, `trace_native_values`) on profile DXE & `Setup` | Binary profile **ONLY** on **100% byte-identical stock re-encode + CRC match**; else firmware-exact HII menu guide | Uncertain CRC/header, missing stock profile, or unconfigured REA MCP -> `bios_firmware_hii.py search-hii` breadcrumbs |
| **Tier 3** | **Zero BIOS files provided** (live OS only) | `audit_hardware.py --json` (SMBIOS, ACPI/CPPC, DIMMs, PCIe/ReBAR, split-boot, PnP endpoints, WHEA) | Architecture-specific BIOS target table + FAT32 USB export & BIOS hotkey checklist | Closed-loop post-boot audit (`WHEA == 0`, ZenTimings, `y-cruncher`, `OCCT`) |

---

## 2. Pre-Flight Hardware, Topology & Workload Guardrails

Inspect `python -B scripts/audit_hardware.py --json` **before** selecting BIOS settings or building a patch spec:

1. **Split-Disk (`IsSystem` ESP != `IsBoot` OS Disk) PCIe Reference Clock Lock (`0xc000000f` Prevention)**:
   - When the EFI System Partition (`IsSystem == True`, e.g. SATA SSD) and Windows OS partition (`IsBoot == True`, e.g. CPU M.2 NVMe) sit on separate physical disks (`pcie_refclk_locked: true`), **lock `eCLK Mode = Auto`, `BCLK1 = 100.0000`, `BCLK2 = Auto`, `Clock Spread Spectrum = Auto`, `Native PCIE ASPM = Auto`, `CPU PCIE ASPM = Auto`, and `POST Delay Time = Stock`**.
   - *Cause*: Asynchronous `eCLK` + disabled clock spread spectrum lets `bootmgfw.efi` load from the SATA ESP while AM5 PCIe M.2 NVMe links can drop during cold-boot negotiation (`0xc000000f`). `VRM Spread Spectrum` (`bVrmSSMode`) only modulates VRM PWM frequency and remains safe to tune.
2. **Virtualization & Anti-Cheat (`SVM Mode` / `Intel VMX` / `IOMMU`)**:
   - Preserve `SVM Mode` (AMD), `Intel Virtualization Technology (VMX)`, and `VT-d` / `IOMMU` whenever WSL2, Docker, Hyper-V switches, VBS/HVCI, or Riot Vanguard (`vgk`, `hvci_locked: true`) are present.
3. **Boot Trust & Credentials (`fTPM` / `Secure Boot`)**:
   - Never disable `Security Device Support` (`AMD fTPM` / `Intel PTT` / dTPM) or `Secure Boot`; changes invalidate Windows Hello PINs, trigger BitLocker recovery, and block kernel anti-cheat.
4. **SMT & Asymmetric Die Integrity (`X3D Turbo Mode` Trap)**:
   - Verify `LogicalProcessors == 2 * PhysicalCores`. Never enable `"X3D Turbo Mode"` / `"Turbo Game Mode"` presets that amputate SMT or `CCD1` on dual-CCD X3D hosts; use `CPPC Dynamic Preferred Cores = Driver` + `Global C-state Control = Enabled` + Windows `Balanced` `CPMINCORES1=0%`.
5. **Active PnP Endpoint Check Before Controller Pruning**:
   - Audit active PnP devices before disabling onboard controllers in `SETUP_DATA`: keep `Thunderbolt / USB4` (e.g. Intel `JHL8540`) **Enabled** if any USB-C SSD/dock/DAC is attached; keep `SATA Controller(s)` **Enabled** if any SATA drive is present; disable onboard `HD/USB Audio` (e.g. ALC4080), `Onboard Wi-Fi`, or `Bluetooth` **only** when audio/network run exclusively over dedicated USB/wireless dongles and wired Ethernet.

---

## 3. The 11 Fail-Closed BIOS Safety Gates

`scripts/bios_cmo_tool.py patch` enforces all 11 gates in memory prior to disk write and aborts with zero partial output on failure:

| Gate | Safety Invariant | Failure Prevented | Enforcement |
| :---: | :--- | :--- | :--- |
| **1** | **Immutable Stock & Output Isolation** | Loss of 1-click USB rollback profile | Never flashes `.CAP` or live NVRAM; refuses to overwrite stock `.CMO`/`.CMOS` or existing output |
| **2** | **`$ProfileData` v4 Header & Build Token** | Cross-BIOS version mismatch (`Error 0x13`) | Asserts `$ProfileData`, `version == 4` (`72 B`), `status_flag in {0x00, 0xFF}`, board `@0x0F`, 8-byte build token `@0x38` |
| **3** | **100% `#pragma pack(1)` Schema Size Match** | Shifted VarStore byte offsets | Parses embedded C `typedef struct` definitions (including nested structs); enforces `len(section) == sizeof(struct)` |
| **4** | **Pass-1 Zero-Patch Byte & Compression Identity** | Broken `(strlen(line)+1)/3` hex parser | Rebuilds unmodified stock via `format_hex_like_template()` + `EfiCompress` -> `EfiDecompress`, asserting 100% byte identity |
| **5** | **Pre-Flight Refclk & Workload Lock** | Split-disk `0xc000000f` or WSL2/Vanguard break | Blocks `eCLK`/`BCLK`/`SpreadSpectrum`/`ASPM`/`POSTDelay` edits under `pcie_refclk_locked=true`, plus `SVM`/`VMX`/`fTPM` disable |
| **6** | **4-Tuple & HII Option-Label Pre-Patch Assertions** | Stale offsets or inverted `0=Enabled` booleans | Asserts `(varstore, offset, width, expected_current)` against C schema & stock bytes + `--hii` `expected_option_label` |
| **7** | **Hard Silicon Voltage Guardrails** | 3D V-Cache / IMC voltage degradation | Enforces `VSOC <= 1.30000 V` on X3D (`<= 1.35 V` non-X3D), `VDDP <= 1.15 V`, `VDDIO / DRAM VDD <= 1.45 V` across dual fields |
| **8** | **Atomic Dual-Field `Binary + String[20]` Sync** | UI `"1.20000"` vs NVRAM `"Auto"` desync | Encodes `Setup.efi` `0x22240` integer + 40-byte null-padded UTF-16LE `String[20]` (`<= 38 B`); blocks orphan single-half edits |
| **9** | **Cross-VarStore Lockstep (`OCMR`/`CBS`/`AOD`)** | Cold-boot BSOD (`MCR=1` + `PowerDown=0` / `1:2` UCLK) | Enforces `MCR == PowerDown` lockstep and matching logical state across `VARSTORE_OCMR_SETTINGS`, `CBS_CONFIG`, `AOD_CONFIG_RPL` |
| **10** | **Disk Read-Back SHA-256 Round-Trip** | Truncated FAT32 USB writes or bit flips | Runs `os.fsync`, re-reads physical output, runs `EfiDecompress`, verifies SHA-256 & patched bytes (+ `Write-VolumeCache` on USB) |
| **11** | **AM5 Pre-Watchdog PMU, Polarity, SRAT NUMA & Unit Gate** | Unrecoverable PMU black screen (`Clear CMOS`), IPC/NUMA drop, or `0.18 W` PBO throttle | Blocks Class 1 early-PMU PHY/ODT/Swap-APU overrides, unconfirmed `tRFC < 160 ns` (`--confirm-physical-adie`), inverted `Opcache`/`Streaming Stores = 1`, X3D `SRAT L3 As NUMA = 1`, `<Timing>Ctrl` desync, PBO unit mismatches; requires `Mem Over Clock Fail Count <= 2` for Class 2 subtimings |

### 3.1 Two-Class AM5 Memory Split, SPD5118 Ambiguity & USB Quarantine

AM5 memory/PHY settings split into two execution classes with distinct failure behavior:

1. **Class 1 — Pre-Watchdog Early-PMU DDRPHY / ODT / Addressing Overrides (`Clear CMOS` Hazard — Blocked by Default)**:
   Execute in AM5 PMU firmware *before* the `Mem Over Clock Fail Count` watchdog arms; invalid values cause a hard PMU black screen requiring physical `Clear CMOS`:
   - Manual **`ARdPtrInitVal P0`** (`AodMemTimingARdPtrMp0CtlDdr` / `tPHYRDL` FIFO read-pointer symmetry overrides).
   - **`Crosshair Tweak`** (`TweakProfile = Mode 1 / Mode 2`) or vendor ODT/CA/CK/CS presets stacked onto manual timings.
   - **`Bank Swap Mode = Swap APU`** (`BankSwapModeDdr = 2` / `CbsCmnMemCtrllerBankSwapModeDdr = 2`) on `>= 64 GB` Dual-Rank kits (hangs POST at `Q-Code 15` even with iGPU disabled).
   - **`tRFC1 < 160 ns`** (`< 480` clocks @ DDR5-6000) without physical IC verification (`--confirm-physical-adie`).
2. **SPD5118 16Gb SK Hynix M-Die vs. A-Die Programmatic Ambiguity**:
   - SPD5118 dumps (`ZenStates-Core.dll` / `ZenTimings` / HWiNFO) **cannot distinguish 16Gb Hynix M-die (`...20M`) from A-die (`...20A`)**: both report `FirstDieDensityMbit = 16384`, `DramStepping = 0`, and identical JEDEC floors (`tRFC1min = 295 ns`, `tRFC2min = 160 ns`, `tRFCsbMin = 130 ns`).
   - A `2024+` date + unlocked `Anpec PMIC5100` on `30-40-40-96` bins (e.g. `F5-6000J3040G32G`) is a **false positive** for A-die; many hit a hard PMU init wall at `~155–160 ns` (`480–500` @ DDR5-6000). Gate 11 blocks `tRFC1 < 160 ns` unless `--confirm-physical-adie` (`"confirm_physical_adie": true`) is passed after visually confirming a `042...20A` label.
3. **Class 2 — Watchdog-Protected UMC Subtimings & Atomic Profile Separation**:
   - Standard UMC subtimings (`tREFI = 65535` when SPD `<= 50 °C`, Dual-Rank `*Sd/*Dd = 7/7/7/7`, `tCCD_L = 8`, `tCCD_L_WR = 48` `step=4`, `SCL = 4/4`) execute after watchdog arming.
   - Stage zero-POST-risk CPU / Fabric `DF P0` (`SoC/Uncore OC Mode = Enabled` + `DF Cstates = Auto`) / `DIGI+ VRM` (`CPU Phase = Extreme`, `VDDSOC Phase = Optimized`, `600 KHz`, `CPU LLC = Auto`) / `CBS` tweaks in a baseline `.CMO` **separate** from Class 2 DDR5 profiles. Arm **`Mem Over Clock Fail Count = 2`** (`stored_int = 3, String = "2"`, `<= 2`) first and change at most **one** Class 2 timing group per pass.
4. **Immediate Post-Brick USB Profile Quarantine (`quarantine-usb`)**:
   - After any failed POST or `Clear CMOS`, quarantine the faulty `.CMO` on the FAT32 USB (renames to `.quarantined_bad` or deletes via `--delete`, flushing `os.fsync` + `Write-VolumeCache` while protecting stock backups):
     ```powershell
     python scripts/bios_cmo_tool.py quarantine-usb --path G:\TUNED_V2.CMO
     ```

---

## 4. Tier 1 — ASUS `.CMO` / `.CMOS` + `1_setting.txt` + `.CAP` Binary Synthesis

### 4.1 Multi-Slot `.CMOS` (`$ProfileDataBMC$`) & `.CMO` Compression

- **Multi-Slot `.CMOS` Directory**: `0x00..0x0F` (`16 B`) ASCII `"$ProfileDataBMC$"`; `0x10..0x15` (`6 B`) version + 2-byte BIOS tag (`01 00 <tag_lo> <tag_hi> 01 01`); `0x16..0x2F` (`26 B`) zero pad; `0x30..0x33` (`4 B`) `uint32_le` slot count `N`; `0x34 + i * 0x28` (`40 B × N`) `(uint32_le offset, uint32_le size, char slot_name[32])` pointing to embedded `.CMO` streams.
- **Standalone `.CMO` Wrapper (`EFI_STANDARD_COMPRESSION`)**: 8-byte `<II` `(comp_size, orig_size)` + UEFI PI **`EFI_STANDARD_COMPRESSION`** (`tiano=False`: `WNDBIT=13` 8 KiB window, `NC=510`, `CBIT=9`, `NP=14`, `PBIT=4`, `NT=19`, `TBIT=5` — **not** `TianoCompress` `PBIT=5`). `bios_cmo_tool.py` `EfiCompress` invariants:
  1. **Kraft Equality**: Huffman trees with `>= 2` symbols satisfy $\sum_{s} 2^{16 - L_s} = 2^{16}$ (`start[17] == 0` in EDK2 `make_table()`).
  2. **Degenerate `0`/`1`-Symbol Blocks**: `put_bits(nbit, 0); put_bits(nbit, sole_sym)`.
  3. **`T`-Table Zero-Run (`i_special = 3`)**: After `T` index `2` (`idx == 3`), always emit a 2-bit zero-skip count (`0..3`).
  4. **`C`-Length `z == 19` Gap**: Split into `1 + 18` (`sym=0` + `sym=1, extra=15`) bridging `1` (`3..18`) and `2` (`20..531`).

### 4.2 72-Byte `$ProfileData` v4 Header & `#pragma pack(1)` C Schema

Decompressing a v4 `.CMO` produces three contiguous regions (verified via REA decompilation of ASUS `ProfileData` DXE `845b5427-97d9-4959-8bb2-8b364fe0ad4f`, `FUN_000026b4` & `FUN_00001610`):

| Region | Byte Range | Layout & Firmware Validation |
| :--- | :--- | :--- |
| **Region A: Binary Header** | `0x00..0x47` (`72 B`) | `0x00..0x0B`: `"$ProfileData"` (else `0x11`); `0x0C`: `0x04` (`< 4` uses `0x41 B` header); `0x0D..0x0E`: 2-byte tag; `0x0F..0x2C`: 30-byte null-padded board ID (e.g. `"ROG-CROSSHAIR-X670E-GENE"`, else `0x12`); `0x30..0x37`: `uint64_le` uncompressed size; `0x38..0x3F`: **8-byte BIOS build token** (`memcmp`, else `0x13` `"Incompatible Version"`); `0x40`: status (`0x00`/`0xFF`, else `0x14`); `0x41..0x47`: zero pad. **Zero CRC/Adler/SHA/HMAC** is computed by `ProfileData` DXE. |
| **Region B: C Struct Schema** | `0x48` to first `$ProfileData(` | Full `#pragma pack(1)` C `typedef struct { ... } NAME;` declarations (`UINT8`/`BOOLEAN`=1, `UINT16`=2, `UINT32`=4, `UINT64`=8, plus nested structs) matching every binary section byte-for-byte. |
| **Region C: Hex Sections** | `$ProfileData(<STRUCT>)\r\n` ... `$End` | Uppercase ASCII hex lines per VarStore (`SETUP_DATA` -> `Setup`, `VARSTORE_OCMR_SETTINGS` -> `VARSTORE_OCMR_SETTINGS_NAME`, `CBS_CONFIG` -> `AmdSetupRPL`, `AOD_CONFIG_RPL` -> `AodSetupRpl`, `ASUS_QFAN_SETUP_DATA`, etc.). Firmware parses **`(strlen(line) + 1) / 3`** bytes/line; preserve exact line widths, trailing spaces, and `\r\n`. |

### 4.3 `Setup.efi` `0x68`-Byte Descriptor Table & `0x22240` Dual-Field Formula

In ASUS `Extreme Tweaker` (`VARSTORE_OCMR_SETTINGS`), numeric textboxes do **not** run interactive UI callbacks during `ProfileData` load. Each control stores **two fields**:
1. Visible textbox (`EFI_IFR_STRING`, `op = 0x1C`): 40-byte null-padded UTF-16LE `UINT16 <Field>String[20]` at `str_off`.
2. Suppressed hardware integer (`EFI_IFR_NUMERIC`, `op = 0x07`): `UINT8`/`UINT16`/`UINT32` value at `val_off`.

`Setup.efi` (`899407d7-99fe-43d8-9a21-79ec328cac21`) embeds **`0x68`-byte (`26 × uint32`) descriptors** in `.data` keyed by `VARSTORE_OCMR_SETTINGS_NAME` GUID (`a3a3b874-7636-4182-ba1e-f52c584494e3`), parsed by `bios_cmo_tool.py inspect --setup-efi Setup.efi`:
- `u32[2]` (`+0x08`): `QuestionId` | `u32[3..6]` (`+0x0C`): VarStore GUID (`16 B` LE) | `u32[10]` (`+0x28`): `str_off` | `u32[12]` (`+0x30`): `val_off` | `u32[14]` (`+0x38`): `vs_size` | `u32[16]` (`+0x40`): `width` (`1`/`2`/`4`) | `u32[17..22]` (`+0x44..0x5B`): `(max_val, min_val, step, scale, base2, step2)`.

**Bidirectional Encoder (`Setup.efi` `0x22240`)**:
- `"Auto"` (starts with `'A'`/`'a'`): **`stored_int = 0`**, `String[20] = "Auto"`.
- Numeric $V$: $\text{idx} = \lfloor (\text{round}(V \times \text{scale}) - \text{min\_val}) / \text{step} \rfloor + 1$, $\text{stored\_int} = \text{base2} + (\text{idx} - 1) \times \text{step2}$.

| Parameter Class | `(min_val, max_val, step, scale, base2, step2)` | Regime | Example (`stored_int` + `String[20]`) |
| :--- | :--- | :--- | :--- |
| **DRAM Timings** (`Tcl`, `Trcd`, `Trp`, `Tras`, `Trc`, `Tref`, `Trfc*`) | `scale=1, base2=min_val, step2=step` | Direct Integer | `Trcd = 38` -> `38` + `"38"` *(patch both `TrcdWr` & `Trcd` on AM5)* |
| **VDDP Voltage** | `(700, 1800, 1, 1000, 700, 1)` | Direct mV | `1.050 V` -> `1050` + `"1.050"` |
| **BCLK1 / BCLK2** | `(800000, 10000000, 500, 10000, 800000, 500)` | Direct `0.0001 MHz` | `100.0000 MHz` -> `1000000` + `"100.0000"` |
| **PPT / TDC / EDC Limits** | `(0, 65535, 1, 1, 1, 1)` | 1-Based (`val + 1`) | `0`=`Auto`, `1`=`0 W` -> **`180 W` = `181` + `"180"`** |
| **`MemOverclockFailCnt`** | `(0, 10, 1, 1, 1, 1)` | 1-Based (`min=0` `step_1based`) | `0`=`Auto`, `1`=`"0"` -> **`"2"` = `3` + `"2"`** (`UINT8 @ 0x0712`) |
| **Per-Core Boost Clock Limit** | `(3600, 7000, 1, 1, 1, 1)` | 1-Based (`MHz - 3600 + 1`) | `0`=`Auto` -> **`5725 MHz` = `2126` + `"5725"`** (`Core 0..15`) |
| **CPU VDDSOC Override** | `(62500, 130000*, 500, 100000, 1, 1)` | 1-Based `5.0 mV` | `1.20000 V` -> **`116` + `"1.20000"`** (*`1.30V` X3D cap) |
| **CPU VDDIO / MC Override** | `(62400, 170040, 390, 100000, 1, 1)` | 1-Based `3.9 mV` | `62400 + 186×390 = 134940` -> **`187` + `"1.34940"`** |
| **DRAM VDD / VDDQ** | `(80000, 143500, 500, 100000, 1, 1)` | 1-Based `5.0 mV` | `1.40000 V` -> **`121` + `"1.40000"`** |

### 4.4 Reversed AM5 `BCLK1`/`BCLK2`, Cross-VarStore Unit Traps & Validated AM5 Additions

- **ASUS AM5 Dual-Clock Inversion**: HII help text confirms **`BCLK1` drives DRAM & PCIe** while **`BCLK2` drives CPU cores** — opposite to Intel ROG boards. Always verify `.CAP` HII `help` text and freeze both under `pcie_refclk_locked`.
- **`OCMR` vs. `CBS`/`AOD` Dual-Storage (`<Timing>Ctrl` & `mW`/`mA` Unit Trap)** (Gates 9 & 11):

  | Control Category | VarStore Architecture | Mandatory Rule |
  | :--- | :--- | :--- |
  | **Mode Toggles Without `Ctrl`** (`UclkDiv1Mode`, `PowerDownEn`, `MemContextRestoreDdr`, `NitroMode`, `NitroRx/TxBurstLength`, `RobustTrainingMode`) | Direct `UINT8` `OneOf` enums across `VARSTORE_OCMR_SETTINGS`, `CBS_CONFIG`, `AOD_CONFIG_RPL` (verify enum codes via `search-hii --filter-apu`) | **Synchronize in lockstep** across all present VarStores (`UCLK = 1:1`, `MCR == PowerDown`, `Nitro 1-2-1`). |
  | **DRAM Timings (`Trfc*`, `Scl`, `*Sd/*Dd`)** | `OCMR` uses `0x68` dual-textbox (`0 = Auto`); `CBS` & `AOD` gate uninitialized placeholders (`Trfc=50`, `Scl=1`, `*Sd/*Dd=3`) behind 1-byte **`<Timing>Ctrl` (`0=Auto, 1=Manual`)** | Drive timings via **`OCMR`** and keep `CBS`/`AOD` **`<Timing>Ctrl = 0 (Auto)`**; never toggle `*Ctrl = 1` without its companion value. |
  | **PBO Limits (`PPT / TDC / EDC`)** | `OCMR` (`AsusPPTLimit`, `AsusTDCLimit`, `AsusEDCLimit`) stores **`W`/`A`** (`180 W -> 181 + "180"`); `AOD` (`AodNbioSocketPPTLimit`, `TDCVDDLimit`, `EDCVDDLimit`) & `CBS` store **`mW`/`mA`** (`180,000 mW`) | Drive PBO via **`OCMR`** and leave `AOD`/`CBS` at **`0 (Auto)`** (`180` in `AOD` = `180 mW` = `0.18 W` throttle!). |

- **Validated Safe AM5 Firmware Additions**:
  - **`Mem Over Clock Fail Count = 2`** (`OCMR.MemOverclockFailCnt`: `stored_int = 3, String = "2"`): Required before testing any Class 2 UMC subtiming.
  - **`Core Tunings Configuration for Gaming = Level 2`** (`OCMR.CoreTuningConfig = 2`, `Legacy=0, Level 1=1, Level 2=2`): Locks AGESA `1.2.0.2a+/1.3.0.1+` scheduler/prefetcher guidance.
  - **`SoC/Uncore OC Mode = Enabled`** (`AOD.AodGnbFclkOcFlag = 1`): Pins `FCLK` (`2133 MHz`) and `UCLK` (`3000 MHz`) in `DF P0` while preserving **`DF Cstates = Auto`** + `Global C-state Control = Enabled` for Dual-CCD X3D `CCD1` parking.
  - **Microarchitecture & Interrupt Fast-Paths (`CBS_CONFIG`)**:
    - **`Opcache Control = Enabled (0)`** (`CbsCmnCpuOpcacheCtrl @ 0x002B`, **inverted: `0=Enabled, 1=Disabled, 255=Auto`**) and **`Streaming Stores Control = Enabled (0)`** (`CbsCmnCpuStreamingStoresCtrl @ 0x002C`, **inverted: `0=Enabled, 1=Disabled, 255=Auto`**).
    - **`FSRM = Enabled (1)`** (`CbsCmnCpuFSRM @ 0x0371`), **`ERMS = Enabled (1)`** (`CbsCmnCpuERMS @ 0x0034`), **`RMSS = Enabled (1)`** (`CbsCmnCpuRMSS @ 0x00AE`).
    - **`Local APIC Mode = x2APIC (2)`** (`CbsDbgCpuLApicMode @ 0x002D`, `0=Compat, 1=xAPIC, 2=x2APIC, 255=Auto`): MSR `x2APIC` over MMIO `xAPIC`.
    - **`SMEE = Disable (0)`** (`CbsCmnCpuSmee @ 0x00B8`, `Auto=3`): Pairs with `TSME = Disabled` (`VBS/HVCI` & `Vanguard`-safe).
    - **`AVX512 = Enabled (1)`** (`CbsCmnCpuAvx512 @ 0x0373`, verified via `audit_hardware.py` `GetEnabledXStateFeatures() & 0xE0 == 0xE0`, not broken ARM64 constant `IsProcessorFeaturePresent(49)`) and **all 6 L1/L2 Prefetchers = `Enable (1)`** (`L1/L2 Stream`, `L1 Stride`, `L1 Region`, `L1 Burst`, `L2 Up/Down`).
  - **Dead PCIe Function & POST Option-ROM Pruning**: **`NB Azalia = Disabled (0)`** (`CBS_CONFIG.CbsCmnGnbGfxNbAzalia @ 0x004B`, `Auto=15`: removes orphan Northbridge `AMD High Definition Audio` IRQ when iGPU is disabled / `orphan_nb_azalia_present` is true, preserving dGPU HDMI/DP & USB DACs) and **`Onboard PCIE LAN PXE ROM = Disabled (0)`** (`SETUP_DATA.OnBoardPXENIC @ 0x0059`).
  - **Diagnostics, Safe-Boot & S5 LEDs**: **`Q-Code LED Function = Auto (2)`** (`SETUP_LED_DATA.QCodeLed @ 0x0000`, zero-DPC live CPU temp LED), **`Stealth Mode (1)`** (`SETUP_LED_DATA.AuraModeSelectS5 @ 0x0005` in S3/S4/S5), and optional **`FlexKey = Safe Boot`** (`SETUP_DATA`).
  - **DIGI+ VRM**: `CPU Power Phase Control = Extreme` (`OCMR.bVrmPhaseCtrl = 3`), `VDDSOC Power Phase Control = Optimized` (`bVddsocPhaseCtrl = 2`), `CPU VRM Switching Frequency = Manual` (`500–600 KHz`), **`CPU Load-line Calibration = Auto`** (natural Vdroop prevents 3D V-Cache voltage overshoot).

### 4.5 Tier 1 Execution Commands & Declarative JSON Patch Spec

```powershell
# 1. Extract DXEs (Setup.efi + ProfileData) and desktop-filtered HII/IFR database from matching .CAP
python scripts/bios_firmware_hii.py extract-dxe G:\BOARD.CAP -o scratch_extract/dxe --json
python scripts/bios_firmware_hii.py extract-hii G:\BOARD.CAP --filter-apu -o scratch_extract/hii_db.json --json

# 2. Inspect stock .CMO/.CMOS, verify schema, and run 3-way 11-VarStore catalog triangulation
python scripts/bios_cmo_tool.py inspect G:\123.CMO --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --json
python scripts/bios_cmo_tool.py verify-schema G:\123.CMO --setting-txt G:\1_setting.txt --json
python scripts/bios_cmo_tool.py catalog --input G:\123.CMO --hii scratch_extract/hii_db.json --setting-txt G:\1_setting.txt --compact-arrays --out scratch_extract/catalog.json --json

# 3. Validate JSON patch spec (--hii enforces Gate 6 expected_option_label), write G:\TUNED.CMO, diff, and flush USB
python scripts/bios_cmo_tool.py patch -i G:\123.CMO -s scratch_extract/patch_spec.json --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --hii scratch_extract/hii_db.json --dry-run --json
python scripts/bios_cmo_tool.py patch -i G:\123.CMO -s scratch_extract/patch_spec.json --setup-efi scratch_extract/dxe/01_Setup_899407d7.efi --hii scratch_extract/hii_db.json -o G:\TUNED.CMO --json
python scripts/bios_cmo_tool.py diff G:\123.CMO G:\TUNED.CMO --hii scratch_extract/hii_db.json --json
powershell -Command "Write-VolumeCache -DriveLetter G"
```

Minimal JSON patch specification (`patch_spec.json`):

```json
{
  "expected_board": "ROG-CROSSHAIR-X670E-GENE",
  "expected_build_token": "000FA60000000000",
  "cpu_is_x3d": true,
  "pcie_refclk_locked": true,
  "preserve_virtualization": true,
  "patches": [
    {
      "kind": "int",
      "varstore": "CBS_CONFIG",
      "field": "CbsCmnCpuOpcacheCtrl",
      "offset": "0x002B",
      "width": 1,
      "expected_current": 255,
      "value": 0,
      "expected_option_label": "Enabled",
      "description": "Opcache Control = Enabled (0; inverted CBS polarity verified via --hii)"
    },
    {
      "kind": "dual_textbox",
      "varstore": "VARSTORE_OCMR_SETTINGS",
      "field": "MemOverclockFailCnt",
      "val_offset": "0x0712",
      "width": 1,
      "str_field": "MemOverclockFailCntString",
      "str_offset": "0x24A2",
      "expected_current_int": 0,
      "expected_current_str": "Auto",
      "human_value": "2",
      "expected_encoded_int": 3,
      "formula": { "min": 0, "max": 10, "step": 1, "scale": 1, "base2": 1, "step2": 1 },
      "description": "Mem Over Clock Fail Count = 2 (min=0 step_1based -> stored 3 + '2')"
    },
    {
      "kind": "dual_textbox",
      "varstore": "VARSTORE_OCMR_SETTINGS",
      "field": "VddsocVoltageManual",
      "val_offset": "0x0632",
      "width": 2,
      "str_field": "VddsocVoltageManualString",
      "str_offset": "0x1552",
      "expected_current_int": 0,
      "expected_current_str": "Auto",
      "human_value": "1.20000",
      "rail": "VSOC",
      "formula": { "min": 62500, "max": 130000, "step": 500, "scale": 100000, "base2": 1, "step2": 1 },
      "description": "VDDSOC Override = 1.20000 V"
    }
  ]
}
```

> **Human Commit Gate**: Save the current state to internal BIOS `Profile 1` first, load `TUNED.CMO` via `Tool -> ASUS User Profile`, and review the native **`F10`** change summary dialog before confirming reset.

### 4.6 3-Way 11-VarStore Catalog (`catalog`), Polarity Traps & Q-Fan Sub-Channels

`bios_cmo_tool.py catalog` joins **`.CMO` `#pragma pack(1)` C structs**, **`.CAP` HII/IFR questions (`hii_db.json`)**, and **ASUS `Ctrl+F2` UTF-16LE (`FF FE` BOM) `1_setting.txt`** across all 11 AMI Aptio V VarStores (resolving aliases `OCMR`, `CBS`, `AOD`, `PBS`, `Setup`):

1. **Canonical 11-VarStore HII-to-`$ProfileData` Mapping**:

   | HII IFR `varstore` (`.CAP`) | `$ProfileData(<STRUCT>)` (`.CMO`) | Alias | Role & Notes |
   | :--- | :--- | :---: | :--- |
   | `Setup` | `SETUP_DATA` | `Setup` | AMI Setup (`Trusted Computing`, `SATA`, `PCI/ASPM`, `OnBoardPXENIC`, `FlexKey`) |
   | `VARSTORE_OCMR_SETTINGS_NAME` | `VARSTORE_OCMR_SETTINGS` | `OCMR` | `Extreme Tweaker`, `DIGI+ VRM`, `PBO`, `Per-Core Boost Clock Limit`, `CO`, `DRAM Timing` + `String[20]` |
   | `AmdSetupRPL` | `CBS_CONFIG` | `CBS` | `AMD CBS` (`CPU Common`, `Opcache/Streaming`, `Prefetchers`, `DF/SRAT`, `UMC`, `NB Azalia`) |
   | `AodSetupRpl` | `AOD_CONFIG_RPL` | `AOD` | `AMD Overclocking` (`SoC/Uncore OC Mode`, `DDR5 Nitro`, `UCLK DIV1`) |
   | `AMD_PBS_SETUP` | `AMD_PBS_SETUP_OPTION` | `PBS` | `AMD PBS` (`USB4/Thunderbolt`, `PM L1 SS`, `Unused GPP Clocks Off`; `_OPTION` suffix) |
   | `AsusQFanSetupData` | `ASUS_QFAN_SETUP_DATA` | — | `Q-Fan` profiles (`CpuFan`, `SysFan`, `Aux4Fan` + **`Plc0_1..3FanProfile` splitter sub-channels**) |
   | `SetupLedData` | `SETUP_LED_DATA` | — | **`QCodeLed`** (`Auto=2` live CPU temp) & **`AuraModeSelectS5`** (`Stealth=1`; CamelCase in HII) |
   | `UsbSupport` | `USB_SUPPORT_SETUP` | — | `Legacy USB`, `XHCI Hand-off`, `UsbEmu1..32` |
   | `NetworkStackVar` | `NETWORK_STACK` | — | UEFI `Network Stack` (`Enable`, `Ipv4Pxe`, `Ipv6Pxe`, `Ipv4Http`, `Ipv6Http`) |
   | `AsusHwmSetupOneof` | `ASUS_HWM_SETUP_ONEOF` | — | `Monitor` sensor `Ignore=0 / Monitor=1` toggles |
   | `AMITSESETUP` | `AMITSESETUP` | — | AMI TSE boot UI / `Numlock` / quiet boot |

   - **Runtime CPU Visibility (`1_setting.txt`)**: Shared AM5 HII tables bundle Zen 4, Zen 5, and APU questions. `catalog --setting-txt 1_setting.txt` marks items absent from `1_setting.txt` as `"runtime_cpu_suppressed": true` (filtering Zen 5-only **`AI Cache Boost`**, **`Latency Under Load`**, **`Curve Shaper`** on Zen 4) while `--compact-arrays` collapses `Core 2..63`, `UsbEmu3..32`, and `Port 3..20`.

2. **Inverted `0 = Enabled` Polarity & Heterogeneous `Auto` Sentinels in `CBS_CONFIG`** (pass `--hii hii_db.json` + `"expected_option_label"`):

   | `CBS_CONFIG` Field | Offset | `Auto` | `Enabled` | `Disabled` | Hazard Without `--hii` |
   | :--- | :---: | :---: | :---: | :---: | :--- |
   | **`CbsCmnCpuOpcacheCtrl`** (`Opcache Control`) | `0x002B` | `255` | **`0` (!)** | **`1` (!)** | **Writing `1` DISABLES Zen µOp Cache**, tanking IPC (Gate 6/11)! |
   | **`CbsCmnCpuStreamingStoresCtrl`** (`Streaming Stores`) | `0x002C` | `255` | **`0` (!)** | **`1` (!)** | **Writing `1` DISABLES streaming stores** (Gate 6/11)! |
   | `CbsCmnCpuSmee` (`SMEE`) | `0x00B8` | `3` | `1` | **`0`** | Target **`Disable = 0`** (with `TSME = Disabled`). |
   | `CbsCmnCpuAvx512` / `CbsCmnCpuFSRM` | `0x0373` / `0x0371` | `255` | **`1`** | `0` | Standard polarity (`Auto = 255`). |
   | `CbsCmnCpuERMS` / `CbsCmnCpuRMSS` / 6 Prefetchers | `0x0021..0x0369` | `3` | **`1`** | `0` | Standard polarity (`Auto = 3`). |
   | `CbsDbgCpuLApicMode` (`Local APIC Mode`) | `0x002D` | `255` | **`2` (`x2APIC`)** | `0` (`Compat`), `1` (`xAPIC`) | `1` = legacy MMIO `xAPIC`; **`2` = MSR `x2APIC`**. |
   | `CbsCmnGnbGfxNbAzalia` (`NB Azalia`) | `0x004B` | `15` | `1` | **`0`** | `Auto` is **`15`** (`0x0F`), not `255` or `3`. |

3. **Non-Monotonic `ASUS_QFAN_SETUP_DATA` Enum & `Plc0_1..3` Sub-Channels**:
   - Q-Fan enums are non-monotonic: `Standard=0`, `Silent=1`, `Turbo=2`, **`Manual=3`**, **`Full Speed=4`** (verify via `"expected_option_label": "Full Speed"`).
   - Alongside `CpuFanProfile (@0x0008)`, `SysFanProfile (@0x0029)`, and `Aux4FanProfile (@0x004A)`, inspect and sync Hydranode/splitter sub-channels **`Plc0_1FanProfile (@0x006B)`, `Plc0_2FanProfile (@0x008C)`, `Plc0_3FanProfile (@0x00AD)`**.

---

## 5. Tier 2 — Multi-Vendor (MSI / Gigabyte / ASRock / Unmatched Builds) via REA MCP

### 5.1 Vendor Profile Landscape & REA MCP Readiness

All four desktop vendors use AMI Aptio V / UEFI PI `LZMA_CUSTOM_DECOMPRESS` Firmware Volumes and HII String/IFR packages unpacked by `bios_firmware_hii.py`, with vendor-specific USB profile containers:

| Vendor | USB Profile Format | Firmware DXE Profile Handler |
| :--- | :--- | :--- |
| **MSI** (`Click BIOS 5 / X`) | `.OCB` (binary) + optional `.TXT` diff | `OcProfile` DXE serializes AMI NVRAM records with board/BIOS tag + **header/payload CRC** |
| **Gigabyte** | `Save Profiles` binary | OEM Setup/Profile DXE packs NVRAM VarStores tied to `.Fxx` build with size & checksum check |
| **ASRock** | `User UEFI Setup Profile` blob | Setup profile DXE wraps AMI NVRAM blocks with board model check and checksum |
| **ASUS Legacy / Intel** | `.CMO` (`version < 4` or altered `Setup.efi`) | `ProfileData` (`0x41 B` header on `< v4`) or non-`0x68` `Setup.efi` textbox table |

Verify whether **`rea` (`reverse-engineer-anything`) MCP** tools (`open_binary`, `procedure_pseudo_code`, etc.) are already registered in the active agent session; **never** invoke unpinned third-party package runners or auto-install external packages. When `rea` MCP is not configured in the active session, rely exclusively on bundled offline `scripts/bios_firmware_hii.py` (`extract-hii`, `search-hii`, `inspect-msi`) and point the user to official REA setup documentation only if they explicitly ask how to install it manually.

### 5.2 Step-by-Step REA MCP DXE Decompilation Playbook

When given a non-Tier-1 firmware image (`.CAP`/`.ROM`/`.BIO`/`.Fxx`), a stock USB profile, and an active `rea` MCP session:

1. **Unpack DXE Binaries & HII Database**:
   ```powershell
   python scripts/bios_firmware_hii.py extract-dxe <FIRMWARE_IMAGE> -o scratch_extract/dxe --json
   python scripts/bios_firmware_hii.py extract-hii <FIRMWARE_IMAGE> --filter-apu -o scratch_extract/hii_db.json --json
   ```
   Check `scratch_extract/dxe/dxe_manifest.json` for `OcProfile`, `ProfileData`, `SaveProfiles`, `UserProfile`, `Setup`, or `AMITSE` (re-run with `--pattern "(profile|ocb|cmos|save)"` or `--all-pe` if renamed).
2. **Open DXE**: Call **`open_binary`** on the absolute `pe32_path` from `dxe_manifest.json`.
3. **Locate Load/Save & Checksum Dispatchers**: Call **`search_strings`** for `".OCB"`, `"Profile"`, `"CRC"`, `"Checksum"`, `"Incompatible"`, `"Invalid"`, `"$ProfileData"`, or VarStore names (`"Setup"`, `"AmdSetup"`, `"CpuSetup"`, `"SaSetup"`), then **`find_xrefs_to_name`** (or `gRT->GetVariable`/`SetVariable` GUID xrefs) to locate parser/serializer procedures.
4. **Recover Layout, Compression & CRC**: Call **`procedure_pseudo_code`** and **`trace_native_values`** (`read_bytes` / `address_to_file_offset` for CRC tables/descriptors) to prove: magic bytes, board ID & build-token offsets; compression (`uncompressed`, `EFI_STANDARD_COMPRESSION` `PBIT=4`, `TianoCompress` `PBIT=5`, or `LZMA`); VarStore framing (GUID, name, attributes, size, payload); and exact CRC16/CRC32/HMAC polynomial, seed, XOR, and covered slice (repeating on `Setup.efi` if custom textbox scaling exists).
5. **Clean Up**: Call **`close_binary`** after recording static facts and REA Evidence IDs.

### 5.3 Strict Unmodified Stock Round-Trip + CRC Gate & HII Breadcrumb Fallback

> **NON-NEGOTIABLE FAIL-CLOSED GATE**: Decompilation alone never authorizes emitting a patched binary profile. Before writing any Tier 2 binary profile, verify offline against the **unmodified stock USB profile**:
> 1. **Exact Checksum Reproduction**: Standalone Python CRC/checksum code reproduces the stock stored checksum byte-for-byte.
> 2. **100% Lossless Round-Trip**: `encode(decode(stock_profile_bytes)) == stock_profile_bytes` (`SHA-256` identical).
> 3. **Exact IFR VarStore Alignment**: Every `(VarStore, GUID, VarOffset, Width, OptionValue)` matches `scratch_extract/hii_db.json` from the **same** BIOS build, writing to a new file without touching stock.

**Automatic Fallback to Authoritative HII Menu Breadcrumbs**:
If any header, compression, record boundary, or CRC byte is uncertain — or if stock profile export or `rea` MCP is unavailable — **never emit a binary profile**. Query `hii_db.json` for a firmware-exact manual guide:

```powershell
python scripts/bios_firmware_hii.py search-hii scratch_extract/hii_db.json -q "UCLK|Memory Context|Power Down|Curve Optimizer|CEP|Loadline" --visible-only --filter-apu --vendor <asus|msi|gigabyte|asrock>
```

Report exact **Menu Breadcrumb**, **Vendor Prompt Spelling**, **Valid Option Label**, and **In-BIOS Search Hotkey** (`F9` ASUS, `Ctrl+F` MSI, `Alt+F` Gigabyte, `F4` ASRock).

---

### Experimental MSI inventory (read-only, not an import validator)

`python scripts/bios_firmware_hii.py inspect-msi PROFILE.OCB` recognizes a narrow `$MOS$`/`$OCI$` layout (`--firmware IMAGE` accepts a matching extracted firmware image, not a ZIP). The additive check (`12 B` version, `32-bit` additive field, LE `(u32 key, u16 length, bytes)` records, `256 B` opaque block, `106 B` footer) is not authentication; never use inspection output to authorize flashing or profile writes. Candidate mappings for records `0`, `120`, and `122` require exact HII store sizes, bounded offsets, and unambiguous enums; confirm values on screen and keep exports local.

## 6. Tier 3 — OS-Only Reconnaissance & Guided USB Export Playbook

When no BIOS `.CMO`/`.OCB` profile or `.CAP`/`.ROM` firmware file is supplied yet:

1. **Read-Only Hardware Audit**: Run `python -B scripts/audit_hardware.py --json` to extract `BaseBoard` (`Manufacturer`, `Product`), `SMBIOSBIOSVersion`, CPU topology, DIMM configured vs rated speed, `pcie_refclk_locked`, ReBAR/PCIe width, VBS/HVCI/Vanguard state, and `WHEA-Logger` baseline.
2. **FAT32 USB Export Steps** (to upgrade to Tier 1/2): Enter UEFI Setup (`Del`/`F2`) with a **FAT32** USB drive:
   - **ASUS**: Save internal `Tool -> ASUS User Profile -> Profile 1`; export `STOCK.CMO` to USB; press **`Ctrl+F2`** for `1_setting.txt`; optionally press **`F12`** on `Extreme Tweaker -> AI Features` for `SP`/`VID` `.BMP` screenshots.
   - **MSI**: Save internal `OC Profile 1`, then `OC Profile -> Save Overclocking Profile to USB` (`.OCB` + text snapshot).
   - **Gigabyte**: Save internal slot, then `Save & Exit -> Save Profiles` to FAT32 USB.
   - **ASRock**: `Tool -> Save User UEFI Setup Profile to Disk` onto FAT32 USB.
   Pair the exported profile with the exact matching official `.CAP`/`.ROM`/`.Fxx` firmware for `BaseBoard.Product` + `SMBIOSBIOSVersion`.
3. **Target Table & Post-Boot Validation**: Deliver an architecture-matched checklist obeying Section 2 guardrails (`pcie_refclk_locked`, `SVM`/`VMX`, `fTPM`/Secure Boot), then validate post-boot via `scripts/stress_orchestrator.py` (`check-whea` == `0`, `y-cruncher` `VT3`/`FFTv4`, `OCCT Core Cycling`).

---

## 7. Harmful BIOS & SMU Anti-Examples (`DO NOT APPLY — Only Causes Harm`)

| Harmful BIOS / SMU Anti-Example | Firmware / Hardware Failure Proof | Safe SiliconForge Alternative |
| :--- | :--- | :--- |
| **`Curve Shaper` on Zen 4 (`Ryzen 7000 / 7950X3D`) via `SMUDebugTool` or `.CMO`** | Zen 4 SMU rejects `RSMU 0x84`/`0xA6` with **`CMD_REJECTED_PREREQ` (`0xFD`)**; Form `306` is `SuppressIf`-hidden; `SMUDebugTool` inherits a non-functional `Zen5Settings` tab. | Tune **Per-Core Curve Optimizer** in UEFI via SP/VID + Lowest-`SP` Outlier rules (`Curve Shaper` is Zen 5 only). |
| **`SMUDebugTool` / `PawnIO` `"Apply on Startup"` for 24/7 persistence** | Leaves POST/early boot un-tuned, runs a resident daemon, and risks logon boot-loops on unstable CO margins. | Use elevated `PawnIO` / `ZenStates-Core.dll` (`smu_ready_in_current_shell == true`) **ephemerally** for telemetry/`DLDO` checks; commit 24/7 settings in UEFI. |
| **`ACPI SRAT L3 Cache As NUMA Domain = Enabled` (`CBS_CONFIG @ 0x01C6`) on X3D / 2-CCD AM5** | Splits one socket into **2 OS NUMA nodes**, breaking Windows 11 game scheduling, `amd3dvcacheSvc` `CCD1` parking, and allocator locality. | Blocked by **Gate 11**; keep **`Auto` (`Disabled`)** so the socket stays unified `Node 0`. |
| **Blind `1 = Enabled` Writes to `Opcache Control` (`0x002B`) or `Streaming Stores` (`0x002C`) in `CBS_CONFIG`** | Inverted CBS polarity encodes **`0 = Enabled`**, **`1 = Disabled`** (`255 = Auto`); writing `1` disables Zen µOp Cache or streaming stores. | Blocked by **Gates 6 (`--hii`) & 11**; write **`0` (`Enabled`)** or keep `255` (`Auto`). |
| **Mutating Zen 5-Only Hidden Variables (`AI Cache Boost`, `Latency Under Load`) on Zen 4** | Absent from runtime `1_setting.txt` (`runtime_cpu_suppressed: true` in `catalog`) and ignored/rejected on Zen 4. | Filter candidates via `bios_cmo_tool.py catalog --setting-txt 1_setting.txt`. |
| **Manual `ARdPtrInitVal P0` (`tPHYRDL`), `Crosshair Tweak` (`Mode 1/2`), or `Bank Swap = Swap APU` on `>= 64 GB` Dual-Rank AM5** | `Ch A = 34` vs `Ch B = 36` `tPHYRDL` reflects physical Dual-Rank trace delay; early-PMU FIFO/ODT/`Swap APU` overrides hang PMU before watchdog arming (`Clear CMOS`). | Blocked by **Gate 11**; keep `ARdPtrInitVal = Auto`, `Crosshair Tweak = Auto`, and `Bank Swap Mode = Auto`. |
| **SPD-Inferred `tRFC1 < 160 ns` (`420 / 140 ns`) on `30-40-40-96` 16Gb Hynix DDR5** | SPD5118 cannot separate 16Gb Hynix M-die from A-die (`DramStepping = 0`, `295/160/130 ns`); `30-40-40-96` bins often hang PMU below `~155–160 ns`. | Blocked by **Gate 11** without `--confirm-physical-adie` (`042...20A` sticker); use `500 / 480 / 390` (`~160 ns`). |
| **`DF Cstates = Disabled` on Dual-CCD X3D (`7950X3D` / `9950X3D`)** | Breaks `Global C-state Control = Enabled` coupling required by `amd3dvcacheSvc` for `CCD1` game parking. | Keep **`DF Cstates = Auto`** + `Global C-state Control = Enabled` with **`SoC/Uncore OC Mode = Enabled`**. |
| **Async `eCLK`/`BCLK`, `Clock Spread Spectrum = Disabled`, or `PCIe ASPM = Disabled` on Split-Boot NVMe** | Drops cold-boot M.2 PCIe link training when `IsSystem != IsBoot` (`0xc000000f`). | Blocked by **Gate 5** (`pcie_refclk_locked: true`); keep `eCLK/Spread Spectrum/PCIe ASPM = Auto`, `BCLK = 100.0000`. |
| **Flat `CPU LLC` (`Level 6–8`), `Fclk VDCI = Predictive`, `FCLK = 2033/2067 MHz`, `Performance Bias`, `Gaming Adaptive CCD Parker`, or disabling `Data Scramble` / `RFM`** | Flat LLC causes 3D V-Cache overshoot spikes; `Predictive` VDCI & `2033/2067` FCLK add async FIFO penalty; `Adaptive CCD Parker` fights `amd3dvcacheSvc`; disabling `Scramble`/`RFM` hurts SI/row-hammer safety. | Keep `CPU LLC = Auto` (`CPU Phase = Extreme`), `Fclk VDCI = Auto`, `FCLK` `2000 -> 2133 MHz`, `Performance Bias = Auto`, `Gaming Adaptive CCD Parker = Disabled`, `Data Scramble / RFM = Auto`. |
