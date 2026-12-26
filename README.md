# [![SiliconForge — One skill. Your entire PC.](./assets/banner.svg)](https://siliconforge.tech/)

**English** · [Русский](./README.ru.md)　 [siliconforge.tech](https://siliconforge.tech/) · [Install](#install) · [What it checks](#what-it-checks) · [Rust desktop](#rust-desktop) · [Recovery](#recovery) · [Updates](#updates)

**SiliconForge is an open-source skill for diagnosing and tuning Windows PCs.** Tell your AI agent what feels slow and what needs to keep working. It checks your whole system, explains what it finds and proposes a plan you can test.

“My games stutter” is enough to start. The skill brings guides, diagnostic scripts and recovery steps into one conversation, saving you the hunt through tutorials, forum threads and tuning utilities.

## Install

Use **Codex, Claude Code, Antigravity or Cursor** on the PC you want to check. With Node.js and `npx` installed, run the command below and select your agent.

```sh
npx skills add decoded-brain/SiliconForge
```

**Windows 10 or 11 x64** · Python 3 · PowerShell 5.1 or 7+ · [MIT](./LICENSE)

The command installs from the default branch. This guide covers [v1.0.7](https://github.com/decoded-brain/SiliconForge/tree/v1.0.7). Some operations need administrator privileges. Standalone copies can [check for updates](#updates).

<details>
<summary>Manual installation, plugin options and optional tools</summary>

For a specific release, open its tag and copy the entire [`skills/silicon-forge` directory](https://github.com/decoded-brain/SiliconForge/tree/v1.0.7/skills/silicon-forge) into the appropriate location below. Check for an existing copy first. The destination should contain `SKILL.md`, `scripts/` and `references/` directly.

| Agent | Manual skill location | Integration |
| --- | --- | --- |
| OpenAI Codex | `~/.agents/skills/silicon-forge/` | [Agent metadata](./skills/silicon-forge/agents/openai.yaml) |
| Claude Code | `~/.claude/skills/silicon-forge/` | [Claude plugin](./.claude-plugin/plugin.json) |
| Google Antigravity | `~/.gemini/config/skills/silicon-forge/` | [Plugin manifest](./plugin.json) |
| Cursor | `.cursor/skills/silicon-forge/` in your project | [Skill instructions](./skills/silicon-forge/SKILL.md) |

The basic audit uses the bundled scripts. Advanced firmware analysis may need [REA MCP](https://github.com/morluto/rea). Stability tests may need OCCT or y-cruncher. Ask the agent to explain which tool it needs before installing anything.

</details>

## Your first request

Paste this into your agent’s chat and adjust it to match your setup.

> Use SiliconForge to check my whole PC. Games hitch even at high FPS, especially when Docker is running. I use WSL2 for work every day. Show me what you can verify, what’s still uncertain and the first thing you’d test. Leave all settings unchanged.

A useful answer should tell you **what to try first and how to tell whether it helped**. For this PC, that means keeping WSL2 available, checking what coincides with each hitch and comparing the same game scene before and after any approved change.

[Try all seven requests](https://siliconforge.tech/#cases) · [Mouse lag](https://siliconforge.tech/?case=input#cases) · [Crashes](https://siliconforge.tech/?case=stability#cases) · [Heat and fan noise](https://siliconforge.tech/?case=quiet#cases)

## What it checks

The [skill instructions](./skills/silicon-forge/SKILL.md) guide the agent through a system audit. The symptom determines which checks come next.

| What you notice | What the agent can investigate |
| --- | --- |
| Games hitch or work slows down after a tuning guide | [Windows settings and storage](./skills/silicon-forge/scripts/audit_hardware.py), [CPU scheduling](./skills/silicon-forge/references/cpu-topology-matrix.md), power plans and traces of previous tweaks. |
| The mouse pauses while files copy to a USB drive | [USB controllers, device power settings and interrupt activity](./skills/silicon-forge/scripts/latency_diag.ps1). A separate recording can help pinpoint intermittent pauses. |
| A game or trading terminal stalls on a VPN | [Network adapters, routes and TCP retransmissions](./skills/silicon-forge/references/windows-workload-latency.md), including which parts of the connection the PC can observe. |
| The PC gets loud, crashes or restarts under load | [CPU and memory stability](./skills/silicon-forge/references/overclocking-cpu-ram.md), [graphics and cooling](./skills/silicon-forge/references/overclocking-gpu.md), hardware errors and [test results](./skills/silicon-forge/scripts/stress_orchestrator.py). |
| Settings changed after a BIOS update | [Offline analysis of the exported profile](./skills/silicon-forge/references/bios-uefi-rea-pipeline.md) against the exact motherboard, firmware build and file format. |

<details>
<summary>Inspect the audit commands and Windows profiles</summary>

Run these examples from the repository root in PowerShell. They inspect the PC and preview proposed settings. The hardware audit can check GitHub Releases and write an update cache.

```powershell
python -B skills/silicon-forge/scripts/audit_hardware.py --json
./skills/silicon-forge/scripts/latency_diag.ps1 -AuditOnly -Json
./skills/silicon-forge/scripts/windows_optimizer.ps1 -Mode DryRun -Profile HybridDevGaming -Json
```

The [Windows optimizer](./skills/silicon-forge/scripts/windows_optimizer.ps1) has five starting profiles. `HybridDevGaming` fits the example above. `CompetitiveGaming`, `LowLatencyTrading`, `ContentAI` and `QuietWorkstation` cover competitive play, trading terminals, sustained compute work and quiet operation.

Review the current and proposed values, reasons, skipped items and rollback plan. A separate kernel trace needs elevation and can interrupt an existing Windows Performance Recorder session. Ask before starting a recording.

</details>

## Rust desktop

> Replace the Windows apps with faster Rust ones. Show me what each replacement does before you install anything.

Say something like this and the agent offers Rust replacements for everyday Windows apps. You see what each one does and take the recommended set, a group or single apps.

| Windows | Replacement |
| --- | --- |
| **File Explorer** | [rustyfiles](https://github.com/gelenmedya/rustyfiles), with tabs, dual panes and previews. Win+E and folders open in it |
| **Start and app search** | [Wisp](https://github.com/SumirSeth/wisp) on the Win key |
| **Task Manager** | [HyperTask](https://github.com/gelenmedya/hypertask) |
| Notepad, Photos, Paint, Snipping Tool, archives | RENotepad, Pixora, PaintCraft, HyperSnip, Ziplark |
| Command line | ripgrep, fd, bat, eza, dust, bottom and more |

`-Mode Inventory` reports selected running apps, PATH commands and exact uninstall names, including WinRust tools and possible overlaps. Missing evidence does not prove an app is absent. WinRust full-shell replacement is experimental and is not installed or recovered by this script.

The first three are the recommended set and need Windows 11. On one test PC, reopening a folder with 3,200 files took 61 ms in rustyfiles and 731–785 ms in Explorer, while the very first open was slower. Your results will differ.

The agent takes the current release from each project's own GitHub page, checks it, scans it with Microsoft Defender and shows a plan. It installs only after you agree, for your account only. Explorer keeps running the desktop and taskbar, and Ctrl+Shift+Esc still opens the Windows Task Manager. Most of these projects are young and unsigned. If your antivirus flags one, the agent skips it.

[Full catalogue](./skills/silicon-forge/assets/rust-desktop.json) · [How it works and what was left out](./skills/silicon-forge/references/rust-desktop.md) · [Script](./skills/silicon-forge/scripts/rust_desktop.ps1)

## Recovery

> [!CAUTION]
> The agent must ask for approval before changing settings and prepare the relevant backups. Running a script directly can bypass that conversation. Tuning can cause crashes, data loss or hardware damage. Keep an independent backup and read the [hardware and firmware notice](./LICENSE).

**Windows and networking.** You need administrator access to apply or revert settings. Keep `state_backup_<timestamp>.json` and its matching `Rollback-SiliconForge.ps1` for tracked changes. Restore point creation can fail. Review any proposed Microsoft Defender exclusions and save your work first. Restarting an adapter can drop the connection. Newly generated Gaming switchers preserve WSL, Docker and Hyper-V. Older copies can stop running workloads; regenerate them before use.

**Rust desktop.** Run `%LOCALAPPDATA%\SiliconForge\RustDesktop\Restore.cmd` as the same user, without administrator rights. If folders stop opening, press Ctrl+Shift+Esc, choose **Run new task** and paste that path. It reverses the recorded changes, keeps anything you edited later and lists it. The programs stay on disk unless you add `-RemoveFiles`.

**BIOS and hardware.** Keep a known-good firmware profile and work on copies. If the [profile tool](./skills/silicon-forge/scripts/bios_cmo_tool.py) cannot verify the format, stick to documented menu settings. Never flash modified `.CAP` or `.ROM` files or write raw settings to live UEFI NVRAM. Keep [NVIDIA snapshots](./skills/silicon-forge/scripts/gpu_nvidia_oc.py) and [Afterburner backups](./skills/silicon-forge/scripts/afterburner_profile.py) separately. Check stability, hardware errors, cooling and performance before enabling a profile at startup.

## Updates

At session start, the agent uses the [updater](./skills/silicon-forge/scripts/auto_updater.py) in `check` mode by default to check GitHub Releases read-only without silently modifying files. Results are cached for six hours. After you approve an update, `npx skills update` or `python -B scripts/auto_updater.py update --confirm-update` statically verifies the staged release and backs up standalone copies across Codex, Claude Code and Antigravity before replacing files (skipping Git checkouts by default).

To disable automatic release checks completely, set the policy to `off` before starting your agent session.

```powershell
$env:SILICONFORGE_AUTO_UPDATE = 'off'
```

<details>
<summary>Inspect installations or roll back a skill update</summary>

From the folder containing `SKILL.md`, inspect the targets and preview the restore.

```powershell
python -B scripts/auto_updater.py targets --json
python -B scripts/auto_updater.py rollback --dry-run --json
```

After reviewing the preview, `python -B scripts/auto_updater.py rollback --json` restores the skill copies in the latest backup. [Windows recovery](#recovery) uses its own backup files.

</details>

## Help improve the next release

A driver that resets a setting after every update is worth documenting. If others can reproduce it, maintainers can turn your finding into a new check.

Sharing is optional. The [contribution tool](./skills/silicon-forge/scripts/contribute_finding.py) prepares a local draft and removes known identifiers. Review the full report, attachments and destination for anything private. Submission requires separate approval and `--confirm-send`. You can keep the draft local.

[Contributing](./CONTRIBUTING.md) · [Privacy and delivery options](./skills/silicon-forge/references/self-improvement.md) · [Technical references](./skills/silicon-forge/references/) · [Windows CI](https://github.com/decoded-brain/SiliconForge/actions/workflows/ci.yml)

---

[SiliconForge](https://siliconforge.tech/) · [v1.0.3 command reference](https://github.com/decoded-brain/SiliconForge/blob/v1.0.3/README.md) · [MIT license](./LICENSE) · © 2026 [decoded-brain](https://github.com/decoded-brain)
