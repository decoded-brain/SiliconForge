#!/usr/bin/env python3
"""
SiliconForge Fail-Closed Auto-Update & Rollback Engine (v1.0.6).

Zero-dependency Python 3 stdlib CLI providing supply-chain-safe skill version
checks, staged pre-swap validation, multi-agent atomic synchronization
(Antigravity, Codex, Claude Code), dirty Git worktree protection, and
one-command transactional rollback.

Security & Stability Gates (Fail-Closed):
  1. HTTPS + GitHub host allowlist enforcement across initial requests AND
     every HTTP redirect hop (127.0.0.1 permitted ONLY with --allow-loopback-test).
  2. 6-hour lightweight TTL check cache with non-blocking graceful offline
     fallback on check / ensure-latest.
  3. Strict Zip-Slip path-traversal, Windows drive-letter/colon, and
     symlink/reparse-point rejection prior to writing any byte to disk.
  4. Staged SKILL.md frontmatter, version-tag parity, line-count (< 380),
     and root .md hygiene verification (zero PyYAML runtime dependency).
  5. Mandatory staged `python -B <script> --self-test` execution on every
     bundled Python script before touching any live file.
  6. Dirty `.git` worktree detection (`git status --porcelain`) skipping
     uncommitted contributor checkouts by default.
  7. Windows-safe `os.chdir(%TEMP%)` lock avoidance, SHA-256 backup snapshots
     (`latest_backup.json`), per-file `.tmp` + `os.replace` transactional sync
     with automatic mid-sync restore on OS error, and verified `rollback`.
"""

from __future__ import annotations

import os
import sys

# Enforce zero bytecode emission before any stdlib or sibling imports.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import contextlib
import datetime
import hashlib
import http.client
import http.server
import io
import json
import pathlib
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "1.0.6"
FALLBACK_VERSION = "1.0.6"
SKILL_NAME = "silicon-forge"
DEFAULT_REPO = "decoded-brain/SiliconForge"
DEFAULT_API_URL = f"https://api.github.com/repos/{DEFAULT_REPO}/releases/latest"
DEFAULT_TIMEOUT_SECONDS = 4.0
DEFAULT_CACHE_TTL_SECONDS = 21600  # 6 hours

MAX_SKILL_MD_LINES = 380
MAX_DESCRIPTION_CHARS = 1024
MAX_API_JSON_BYTES = 2 * 1024 * 1024
MAX_ZIPBALL_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_BYTES = 128 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000

ENV_AUTO_UPDATE = "SILICONFORGE_AUTO_UPDATE"
ALLOWED_POLICIES: tuple[str, ...] = ("auto", "check", "off")

ALLOWED_HTTPS_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)

ALLOWED_FRONTMATTER_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "license",
        "allowed-tools",
        "metadata",
    }
)

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


class AutoUpdateError(RuntimeError):
    """Base error for fail-closed auto-updater failures."""


class SupplyChainSecurityError(AutoUpdateError):
    """Raised when an update URL, redirect, or archive violates supply-chain gates."""


class ZipSlipSecurityError(SupplyChainSecurityError):
    """Raised when a release archive contains path traversal, drive letters, or symlinks."""


class StagedValidationError(AutoUpdateError):
    """Raised when staged skill structure, frontmatter, or --self-test fails pre-swap gates."""


class RollbackError(AutoUpdateError):
    """Raised when backup manifest or rollback verification fails."""


# ============================================================================
# Semantic Version & Zero-PyYAML Frontmatter Parser
# ============================================================================
def normalize_version_string(raw: str, *, allow_v_prefix: bool = False) -> str:
    """Validate and normalize a strict Major.Minor.Patch semantic version string."""
    if not isinstance(raw, str):
        raise ValueError(f"Semantic version must be a string, got {type(raw).__name__}")
    s = raw.strip()
    if allow_v_prefix and len(s) >= 2 and s[0] in ("v", "V") and s[1].isdigit():
        s = s[1:]
    if not _SEMVER_RE.match(s):
        raise ValueError(f"Invalid strict semantic version (expected X.Y.Z): {raw!r}")
    return s


def parse_semver(raw: str, *, allow_v_prefix: bool = False) -> tuple[int, int, int]:
    """Parse strict semantic version string into (major, minor, patch) integers."""
    norm = normalize_version_string(raw, allow_v_prefix=allow_v_prefix)
    major_s, minor_s, patch_s = norm.split(".")
    return (int(major_s), int(minor_s), int(patch_s))


def _strip_yaml_scalar(raw_val: str) -> str:
    """Unquote a single-line YAML scalar without external dependencies."""
    val = raw_val.strip()
    if not val:
        return ""
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        inner = val[1:-1]
        return inner.replace("''", "'")
    # Strip trailing YAML comment on unquoted scalar when preceded by whitespace
    m_comment = re.search(r"\s+#", val)
    if m_comment:
        val = val[: m_comment.start()].rstrip()
    return val


def parse_skill_frontmatter(content: str) -> dict[str, Any]:
    """
    Parse SKILL.md YAML frontmatter using stdlib line/regex rules (zero PyYAML).

    Extracts top-level scalar fields and nested `metadata:` key-value pairs.
    """
    if not isinstance(content, str):
        raise ValueError("SKILL.md content must be a string.")
    normalized = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    m = re.match(r"^---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", normalized, re.DOTALL)
    if not m:
        raise ValueError("SKILL.md is missing a valid YAML frontmatter block (`---`).")

    fm_block = m.group(1)
    top: dict[str, Any] = {}
    metadata: dict[str, str] = {}
    keys_seen: set[str] = set()
    active_section: str | None = None
    active_top_key: str | None = None

    for line in fm_block.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" \t"))
        if indent == 0:
            m_top = re.match(r"^([A-Za-z0-9_-]+):[ \t]*(.*)$", line)
            if not m_top:
                raise ValueError(f"Malformed top-level YAML frontmatter line: {line!r}")
            key = m_top.group(1)
            rest = m_top.group(2)
            keys_seen.add(key)
            active_top_key = key
            if key == "metadata" and (not rest.strip() or rest.strip().startswith("#")):
                active_section = "metadata"
                top["metadata"] = metadata
            else:
                active_section = None
                top[key] = _strip_yaml_scalar(rest)
        else:
            if active_section == "metadata":
                m_sub = re.match(r"^[ \t]+([A-Za-z0-9_-]+):[ \t]*(.*)$", line)
                if not m_sub:
                    raise ValueError(f"Malformed metadata line in SKILL.md frontmatter: {line!r}")
                sub_key = m_sub.group(1)
                sub_val = _strip_yaml_scalar(m_sub.group(2))
                metadata[sub_key] = sub_val
            elif active_top_key and active_top_key in top and isinstance(top[active_top_key], str):
                # Continuation line for a folded/multiline top-level scalar (e.g., description)
                prev = top[active_top_key]
                cont = _strip_yaml_scalar(stripped)
                top[active_top_key] = f"{prev} {cont}".strip() if prev else cont

    if "metadata" in keys_seen and "metadata" not in top:
        top["metadata"] = metadata
    top["_keys"] = keys_seen
    return top


def read_skill_version(
    skill_dir: Path,
    *,
    fallback: str = FALLBACK_VERSION,
    strict: bool = False,
) -> str:
    """
    Read `metadata.version` from `<skill_dir>/SKILL.md` YAML frontmatter.

    When `strict=False` and `SKILL.md` predates `metadata.version`, fingerprints
    legacy SiliconForge releases (`1.0.0`, `1.0.1`, `1.0.2`, or `fallback`).
    When `strict=True`, `metadata.version` must exist and be a valid X.Y.Z semver.
    """
    s_dir = Path(skill_dir)
    skill_md = s_dir / "SKILL.md"
    if not skill_md.is_file():
        if strict:
            raise ValueError(f"Missing SKILL.md in {skill_dir}")
        return fallback
    text = ""
    try:
        text = skill_md.read_text(encoding="utf-8")
        fm = parse_skill_frontmatter(text)
        meta = fm.get("metadata")
        if isinstance(meta, dict) and "version" in meta and str(meta["version"]).strip():
            return normalize_version_string(str(meta["version"]), allow_v_prefix=False)
        if strict:
            raise ValueError(f"SKILL.md in {skill_dir} is missing metadata.version")
    except Exception:
        if strict:
            raise

    # Legacy pre-1.0.3 fingerprint when SKILL.md exists on disk without metadata.version
    if (s_dir / "scripts" / "auto_updater.py").is_file():
        return fallback
    if (s_dir / "scripts" / "contribute_finding.py").is_file():
        return "1.0.2"
    if "LowLatencyTrading" in text:
        return "1.0.1"
    return "1.0.0"


# ============================================================================
# Default Paths, Policy & Bytecode Hygiene Helpers
# ============================================================================
def get_self_skill_dir() -> Path:
    """Return the skill root directory containing `scripts/auto_updater.py`."""
    return Path(__file__).resolve().parent.parent


def get_default_data_root() -> Path:
    """Resolve `%LOCALAPPDATA%\\SiliconForge` on Windows or `~/.cache/silicon-forge` fallback."""
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return Path(local_app_data) / "SiliconForge"
    return Path.home() / ".cache" / "silicon-forge"


def get_default_cache_file() -> Path:
    """Default 6-hour check cache path."""
    return get_default_data_root() / "update_cache.json"


def get_default_backup_root() -> Path:
    """Default atomic backup root directory."""
    return get_default_data_root() / "backups"


def resolve_policy(cli_policy: str | None = None, *, strict_env: bool = True) -> str:
    """
    Determine active update policy (`auto` | `check` | `off`).

    CLI `--policy` overrides `SILICONFORGE_AUTO_UPDATE`, which defaults to `auto`.
    """
    if cli_policy is not None and str(cli_policy).strip():
        pol = str(cli_policy).strip().lower()
        if pol not in ALLOWED_POLICIES:
            raise ValueError(f"Invalid --policy {cli_policy!r}; expected one of {ALLOWED_POLICIES}")
        return pol

    env_val = os.environ.get(ENV_AUTO_UPDATE, "").strip().lower()
    if not env_val:
        return "auto"
    if env_val in ALLOWED_POLICIES:
        return env_val
    if strict_env:
        raise ValueError(
            f"Invalid {ENV_AUTO_UPDATE}={env_val!r}; expected one of: auto, check, off"
        )
    return "check"


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_compact_ts() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _rmtree_force(path: Path) -> None:
    """Remove a directory tree cleanly on Windows even if `.git` contains read-only files."""
    if not path.exists():
        return

    def _handle_readonly(func: Any, target: str, _exc_info: Any) -> None:
        with contextlib.suppress(OSError):
            os.chmod(target, stat.S_IWRITE)
            func(target)

    shutil.rmtree(path, onerror=_handle_readonly)


def scrub_bytecode_artifacts(root_dir: Path) -> int:
    """Delete any `__pycache__` directories or `.pyc`/`.pyo` files under `root_dir`."""
    if not root_dir.exists():
        return 0
    removed = 0
    pycache_dirs: list[Path] = []
    bytecode_files: list[Path] = []
    for p in root_dir.rglob("*"):
        if ".git" in p.parts:
            continue
        if p.is_dir() and p.name == "__pycache__":
            pycache_dirs.append(p)
        elif p.is_file() and p.suffix.lower() in {".pyc", ".pyo"}:
            bytecode_files.append(p)
    for bf in bytecode_files:
        with contextlib.suppress(OSError):
            bf.unlink()
            removed += 1
    for pd in sorted(pycache_dirs, key=lambda x: len(x.parts), reverse=True):
        with contextlib.suppress(OSError):
            _rmtree_force(pd)
            removed += 1
    return removed


def find_bytecode_artifacts(root_dir: Path) -> list[str]:
    """Return relative paths of any `__pycache__` or `.pyc`/`.pyo` artifacts under `root_dir`."""
    if not root_dir.exists():
        return []
    hits: list[str] = []
    for p in root_dir.rglob("*"):
        if ".git" in p.parts:
            continue
        if p.name == "__pycache__" or p.suffix.lower() in {".pyc", ".pyo"}:
            hits.append(str(p.relative_to(root_dir)))
    return sorted(hits)


def _atomic_write_json(dest_path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically via sibling `.tmp` + `os.replace`."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = dest_path.parent / f".{dest_path.name}.sf_tmp_{os.getpid()}_{secrets.token_hex(4)}"
    try:
        with tmp_path.open("wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
    finally:
        if tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


# ============================================================================
# Target Discovery & Dirty Git Worktree Protection
# ============================================================================
def find_git_root(target_path: Path) -> Path | None:
    """Walk `target_path` and its ancestors for a `.git` directory or worktree file."""
    try:
        cur = target_path.resolve()
    except OSError:
        cur = target_path
    for candidate in (cur, *cur.parents):
        try:
            if (candidate / ".git").exists():
                return candidate
        except OSError:
            continue
    return None


def check_git_worktree_dirty(git_root: Path, *, timeout_sec: float = 5.0) -> tuple[bool, str]:
    """
    Run `git status --porcelain` inside `git_root`.

    Fails closed (`dirty=True`) if `git` is unavailable, times out, or exits non-zero.
    """
    git_exe = shutil.which("git") or "git"
    try:
        proc = subprocess.run(
            [git_exe, "status", "--porcelain"],
            cwd=str(git_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except Exception as exc:
        return True, f"git_status_error: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"rc={proc.returncode}"
        return True, f"git_status_failed: {err[:120]}"

    lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if lines:
        return True, f"{len(lines)} uncommitted path(s) (e.g. {lines[0].strip()[:80]})"
    return False, ""


def get_known_agent_skill_slots(home_dir: Path | None = None) -> list[tuple[str, Path]]:
    """Return canonical standalone agent installation paths (Antigravity, Codex, Claude Code)."""
    home = Path(home_dir) if home_dir is not None else Path.home()
    return [
        ("antigravity", home / ".gemini" / "config" / "skills" / SKILL_NAME),
        ("codex", home / ".agents" / "skills" / SKILL_NAME),
        ("claude-code", home / ".claude" / "skills" / SKILL_NAME),
    ]


def _classify_target_label(target_path: Path, home_dir: Path | None = None) -> str:
    resolved = target_path.resolve()
    for label, slot_path in get_known_agent_skill_slots(home_dir):
        with contextlib.suppress(OSError):
            if slot_path.resolve() == resolved:
                return label
    p_low = str(resolved).replace("\\", "/").lower()
    if "/.gemini/" in p_low:
        return "antigravity"
    if "/.agents/" in p_low:
        return "codex"
    if "/.claude/" in p_low:
        return "claude-code"
    return "custom"


def discover_installed_targets(
    explicit_targets: list[str | Path] | None = None,
    *,
    home_dir: Path | None = None,
    current_skill_dir: Path | None = None,
    allow_dirty_git: bool = False,
    include_uninstalled_slots: bool = False,
) -> list[dict[str, Any]]:
    """
    Discover and classify SiliconForge target directories and Git mutation safety.

    Rules:
      - When `explicit_targets` (`--target`) is provided: inspects each explicit target.
        If a target resides inside a `.git` repo with uncommitted changes, marks
        `mutable=False` and `skipped_dirty_git=True` unless `allow_dirty_git=True`.
      - When `explicit_targets` is omitted: inspects `current_skill_dir` + standalone
        agent skill slots (`~/.gemini/config/skills/silicon-forge`,
        `~/.agents/skills/silicon-forge`, `~/.claude/skills/silicon-forge`).
        Any target inside a `.git` repository (clean OR dirty) is marked `mutable=False`
        (`skipped_git_checkout=True`, plus `skipped_dirty_git=True` if dirty) so developer
        checkouts are never auto-clobbered without explicit `--target`.
    """
    cur_dir = (Path(current_skill_dir) if current_skill_dir is not None else get_self_skill_dir()).resolve()
    results: list[dict[str, Any]] = []
    seen_resolved: set[Path] = set()

    if explicit_targets:
        for raw_target in explicit_targets:
            t_path = Path(raw_target).resolve()
            if t_path in seen_resolved:
                continue
            seen_resolved.add(t_path)

            skill_md = t_path / "SKILL.md"
            if not skill_md.is_file():
                raise AutoUpdateError(f"Explicit --target does not contain SKILL.md: {t_path}")

            ver = read_skill_version(t_path)
            git_root = find_git_root(t_path)
            is_git = git_root is not None
            git_dirty, dirty_detail = (
                check_git_worktree_dirty(git_root) if git_root is not None else (False, "")
            )

            if is_git and git_dirty and not allow_dirty_git:
                mutable = False
                skipped_dirty = True
                skip_reason: str | None = "dirty_git_worktree"
            else:
                mutable = True
                skipped_dirty = False
                skip_reason = None

            results.append(
                {
                    "label": _classify_target_label(t_path, home_dir),
                    "path": str(t_path),
                    "explicit": True,
                    "installed": True,
                    "version": ver,
                    "is_git_repo": is_git,
                    "git_root": str(git_root) if git_root else None,
                    "git_dirty": git_dirty,
                    "git_dirty_detail": dirty_detail or None,
                    "mutable": mutable,
                    "skipped_dirty_git": skipped_dirty,
                    "skipped_git_checkout": False,
                    "skip_reason": skip_reason,
                }
            )
        return results

    # Default discovery: known standalone agent slots first (so canonical agent labels win),
    # plus current_skill_dir if distinct.
    known_slots = get_known_agent_skill_slots(home_dir)
    slot_resolved_map: dict[Path, str] = {}
    candidates: list[tuple[str, Path, bool]] = []
    for label, slot_path in known_slots:
        res_slot = slot_path.resolve()
        slot_resolved_map[res_slot] = label
        candidates.append((label, res_slot, True))
    if cur_dir not in slot_resolved_map:
        candidates.insert(0, ("current", cur_dir, False))

    for label, t_path, is_standalone_slot in candidates:
        if t_path in seen_resolved:
            continue
        seen_resolved.add(t_path)

        installed = (t_path / "SKILL.md").is_file()
        if not installed:
            if include_uninstalled_slots:
                results.append(
                    {
                        "label": label,
                        "path": str(t_path),
                        "explicit": False,
                        "installed": False,
                        "version": None,
                        "is_git_repo": False,
                        "git_root": None,
                        "git_dirty": False,
                        "git_dirty_detail": None,
                        "mutable": False,
                        "skipped_dirty_git": False,
                        "skipped_git_checkout": False,
                        "skip_reason": "not_installed",
                    }
                )
            continue

        ver = read_skill_version(t_path)
        git_root = find_git_root(t_path)
        is_git = git_root is not None
        git_dirty, dirty_detail = (
            check_git_worktree_dirty(git_root) if git_root is not None else (False, "")
        )

        if is_git:
            mutable = False
            skipped_dirty = bool(git_dirty)
            skipped_git_checkout = True
            skip_reason = "dirty_git_worktree" if git_dirty else "git_developer_checkout"
        elif is_standalone_slot:
            mutable = True
            skipped_dirty = False
            skipped_git_checkout = False
            skip_reason = None
        else:
            mutable = False
            skipped_dirty = False
            skipped_git_checkout = False
            skip_reason = "non_standard_skill_dir_use_explicit_target"

        results.append(
            {
                "label": label,
                "path": str(t_path),
                "explicit": False,
                "installed": True,
                "version": ver,
                "is_git_repo": is_git,
                "git_root": str(git_root) if git_root else None,
                "git_dirty": git_dirty,
                "git_dirty_detail": dirty_detail or None,
                "mutable": mutable,
                "skipped_dirty_git": skipped_dirty,
                "skipped_git_checkout": skipped_git_checkout,
                "skip_reason": skip_reason,
            }
        )

    return results


# ============================================================================
# Supply-Chain HTTPS + Host Allowlist & Redirect Validation
# ============================================================================
def validate_supply_chain_url(url: str, *, allow_loopback_test: bool = False) -> str:
    """
    Validate update/release URL against HTTPS & GitHub supply-chain host allowlist.

    `http://127.0.0.1` is permitted ONLY when `allow_loopback_test=True`.
    """
    if not isinstance(url, str) or not url.strip():
        raise SupplyChainSecurityError("Update URL must be a non-empty string.")
    clean = url.strip()
    parsed = urllib.parse.urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if parsed.username is not None or parsed.password is not None:
        raise SupplyChainSecurityError(f"Update URL with embedded userinfo rejected: {clean}")

    if allow_loopback_test and host == "127.0.0.1" and scheme in ("http", "https"):
        return clean

    if scheme != "https":
        raise SupplyChainSecurityError(
            f"Supply-chain gate rejected non-HTTPS URL ({scheme or 'missing'}://): {clean}"
        )
    if host not in ALLOWED_HTTPS_HOSTS:
        raise SupplyChainSecurityError(
            f"Supply-chain gate rejected untrusted host {host!r}; allowed: {sorted(ALLOWED_HTTPS_HOSTS)}"
        )
    return clean


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce `validate_supply_chain_url` on every HTTP 301/302/303/307/308 redirect hop."""

    def __init__(self, *, allow_loopback_test: bool = False) -> None:
        super().__init__()
        self._allow_loopback_test = allow_loopback_test

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_supply_chain_url(resolved, allow_loopback_test=self._allow_loopback_test)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _build_url_opener(*, allow_loopback_test: bool = False) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _AllowlistedRedirectHandler(allow_loopback_test=allow_loopback_test)
    )


def _resolve_effective_api_url(api_url: str, pin_version: str | None) -> str:
    """Adjust `/releases/latest` endpoint to `/releases/tags/v<pin>` when `--pin` is requested."""
    clean_url = api_url.strip()
    if not pin_version:
        return clean_url
    norm_pin = normalize_version_string(pin_version, allow_v_prefix=True)
    if clean_url.rstrip("/").endswith("/releases/latest"):
        base = clean_url.rstrip("/")[: -len("/releases/latest")]
        return f"{base}/releases/tags/v{norm_pin}"
    return clean_url


def _fetch_release_metadata(
    api_url: str,
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SECONDS,
    allow_loopback_test: bool = False,
) -> dict[str, Any]:
    """Fetch and validate GitHub Release metadata JSON from an allowlisted endpoint."""
    validate_supply_chain_url(api_url, allow_loopback_test=allow_loopback_test)
    opener = _build_url_opener(allow_loopback_test=allow_loopback_test)
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"SiliconForge-AutoUpdater/{FALLBACK_VERSION}",
        },
        method="GET",
    )
    with opener.open(req, timeout=max(0.2, float(timeout_sec))) as resp:
        raw_bytes = resp.read(MAX_API_JSON_BYTES + 1)
    if len(raw_bytes) > MAX_API_JSON_BYTES:
        raise SupplyChainSecurityError("GitHub Releases API response exceeded 2 MiB safety cap.")

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise StagedValidationError(f"Invalid JSON from release endpoint: {exc}") from exc

    if not isinstance(data, dict):
        raise StagedValidationError("Release metadata response is not a JSON object.")

    tag_name = str(data.get("tag_name") or "").strip()
    if not tag_name:
        raise StagedValidationError("Release metadata missing 'tag_name'.")
    latest_version = normalize_version_string(tag_name, allow_v_prefix=True)

    zipball_url = str(data.get("zipball_url") or "").strip()
    if not zipball_url:
        raise StagedValidationError("Release metadata missing 'zipball_url'.")
    validate_supply_chain_url(zipball_url, allow_loopback_test=allow_loopback_test)

    return {
        "tag_name": tag_name,
        "latest_version": latest_version,
        "zipball_url": zipball_url,
        "html_url": str(data.get("html_url") or ""),
        "published_at": str(data.get("published_at") or ""),
    }


def _download_zipball(
    zipball_url: str,
    dest_zip: Path,
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SECONDS,
    allow_loopback_test: bool = False,
) -> int:
    """Download release zipball via allowlisted redirect handler with strict size cap."""
    validate_supply_chain_url(zipball_url, allow_loopback_test=allow_loopback_test)
    opener = _build_url_opener(allow_loopback_test=allow_loopback_test)
    req = urllib.request.Request(
        zipball_url,
        headers={
            "Accept": "application/octet-stream, application/zip, */*",
            "User-Agent": f"SiliconForge-AutoUpdater/{FALLBACK_VERSION}",
        },
        method="GET",
    )
    total = 0
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    with opener.open(req, timeout=max(0.5, float(timeout_sec))) as resp, dest_zip.open("wb") as out_fh:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ZIPBALL_BYTES:
                raise SupplyChainSecurityError(
                    f"Release zipball exceeded {MAX_ZIPBALL_BYTES} bytes safety cap."
                )
            out_fh.write(chunk)
    if total == 0:
        raise StagedValidationError("Downloaded release zipball is empty (0 bytes).")
    return total


# ============================================================================
# Check Cache (6-Hour TTL) & Non-Blocking Update Check
# ============================================================================
def _read_check_cache(
    cache_file: Path,
    expected_api_url: str,
    *,
    ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any] | None:
    """Return cached release metadata if fresh within `ttl_seconds` and matching `expected_api_url`."""
    if not cache_file.is_file():
        return None
    try:
        raw = json.loads(cache_file.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        if str(raw.get("api_url") or "") != expected_api_url:
            return None
        checked_at = float(raw.get("checked_at_epoch", 0.0))
        age = time.time() - checked_at
        if age < 0 or age >= float(ttl_seconds):
            return None
        latest_ver = normalize_version_string(str(raw.get("latest_version") or ""), allow_v_prefix=False)
        zipball_url = str(raw.get("zipball_url") or "").strip()
        if not zipball_url:
            return None
        return {
            "tag_name": str(raw.get("tag_name") or f"v{latest_ver}"),
            "latest_version": latest_ver,
            "zipball_url": zipball_url,
            "html_url": str(raw.get("html_url") or ""),
            "published_at": str(raw.get("published_at") or ""),
            "checked_at_utc": str(raw.get("checked_at_utc") or ""),
            "cache_age_seconds": round(age, 1),
        }
    except Exception:
        return None


def _write_check_cache(cache_file: Path, api_url: str, meta: dict[str, Any]) -> None:
    """Persist release check result to `update_cache.json` atomically."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "api_url": api_url,
        "checked_at_epoch": time.time(),
        "checked_at_utc": _utc_now_iso(),
        "tag_name": meta.get("tag_name"),
        "latest_version": meta.get("latest_version"),
        "zipball_url": meta.get("zipball_url"),
        "html_url": meta.get("html_url", ""),
        "published_at": meta.get("published_at", ""),
    }
    with contextlib.suppress(OSError):
        _atomic_write_json(cache_file, payload)


def _select_reference_current_version(
    targets: list[dict[str, Any]],
    current_skill_dir: Path | None = None,
) -> str:
    """
    Determine effective current version across targets.

    Prefers the lowest semantic version among mutable targets (so if any installed
    agent copy lags behind, `update_available` triggers), falling back to
    `current_skill_dir`'s `SKILL.md` version.
    """
    mutable_versions = [
        str(t["version"])
        for t in targets
        if t.get("installed") and t.get("mutable") and t.get("version")
    ]
    if mutable_versions:
        return min(mutable_versions, key=lambda v: parse_semver(v))
    installed_versions = [
        str(t["version"])
        for t in targets
        if t.get("installed") and t.get("version")
    ]
    if installed_versions:
        return min(installed_versions, key=lambda v: parse_semver(v))
    base_dir = current_skill_dir if current_skill_dir is not None else get_self_skill_dir()
    return read_skill_version(base_dir)


def check_for_updates(
    *,
    policy: str | None = None,
    pin_version: str | None = None,
    force: bool = False,
    timeout_sec: float = DEFAULT_TIMEOUT_SECONDS,
    explicit_targets: list[str | Path] | None = None,
    api_url: str = DEFAULT_API_URL,
    allow_loopback_test: bool = False,
    cache_file: Path | None = None,
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
    home_dir: Path | None = None,
    current_skill_dir: Path | None = None,
    allow_dirty_git: bool = False,
    strict_env_policy: bool = True,
) -> dict[str, Any]:
    """
    Perform a supply-chain-validated, TTL-cached version check.

    Network/offline errors NEVER raise — they return `{"ok": True, "offline": True,
    "update_available": False, ...}`. Supply-chain URL policy violations DO raise
    `SupplyChainSecurityError` (fail-closed).
    """
    eff_policy = resolve_policy(policy, strict_env=strict_env_policy)
    norm_pin = (
        normalize_version_string(pin_version, allow_v_prefix=True)
        if pin_version
        else None
    )
    eff_cache_file = (Path(cache_file) if cache_file is not None else get_default_cache_file()).resolve()
    targets = discover_installed_targets(
        explicit_targets,
        home_dir=home_dir,
        current_skill_dir=current_skill_dir,
        allow_dirty_git=allow_dirty_git,
    )
    current_ver = _select_reference_current_version(targets, current_skill_dir=current_skill_dir)

    if eff_policy == "off" and not force:
        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "policy": eff_policy,
            "disabled": True,
            "offline": False,
            "cached": False,
            "current_version": current_ver,
            "latest_version": None,
            "pinned_version": norm_pin,
            "update_available": False,
            "cache_file": str(eff_cache_file),
            "targets": targets,
            "update_cmd": "python scripts/auto_updater.py ensure-latest",
        }

    # Short-circuit if --pin matches all installed mutable (or reference) targets
    if norm_pin is not None:
        relevant_vers = [
            str(t["version"])
            for t in targets
            if t.get("installed") and (t.get("mutable") or t.get("explicit")) and t.get("version")
        ] or [current_ver]
        if all(parse_semver(v) == parse_semver(norm_pin) for v in relevant_vers) and not force:
            return {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "policy": eff_policy,
                "disabled": False,
                "offline": False,
                "cached": False,
                "current_version": current_ver,
                "latest_version": norm_pin,
                "pinned_version": norm_pin,
                "update_available": False,
                "cache_file": str(eff_cache_file),
                "targets": targets,
                "update_cmd": "python scripts/auto_updater.py ensure-latest",
            }

    eff_api_url = _resolve_effective_api_url(api_url, norm_pin)
    # Fail-closed supply-chain URL check BEFORE cache or socket access
    validate_supply_chain_url(eff_api_url, allow_loopback_test=allow_loopback_test)

    meta: dict[str, Any] | None = None
    from_cache = False
    if not force:
        cached = _read_check_cache(eff_cache_file, eff_api_url, ttl_seconds=cache_ttl_seconds)
        if cached is not None:
            validate_supply_chain_url(
                str(cached.get("zipball_url") or ""),
                allow_loopback_test=allow_loopback_test,
            )
            meta = cached
            from_cache = True

    if meta is None:
        try:
            meta = _fetch_release_metadata(
                eff_api_url,
                timeout_sec=timeout_sec,
                allow_loopback_test=allow_loopback_test,
            )
            _write_check_cache(eff_cache_file, eff_api_url, meta)
        except SupplyChainSecurityError:
            raise
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            http.client.HTTPException,
            OSError,
            StagedValidationError,
        ) as exc:
            return {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "policy": eff_policy,
                "disabled": False,
                "offline": True,
                "offline_reason": str(exc),
                "cached": False,
                "current_version": current_ver,
                "latest_version": None,
                "pinned_version": norm_pin,
                "update_available": False,
                "cache_file": str(eff_cache_file),
                "targets": targets,
                "update_cmd": "python scripts/auto_updater.py ensure-latest",
            }

    latest_ver = str(meta["latest_version"])
    if norm_pin is not None:
        if parse_semver(latest_ver) != parse_semver(norm_pin):
            raise StagedValidationError(
                f"Release endpoint returned version {latest_ver}, which does not match --pin {norm_pin}."
            )
        update_available = parse_semver(current_ver) != parse_semver(norm_pin)
    else:
        update_available = parse_semver(latest_ver) > parse_semver(current_ver)

    return {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "policy": eff_policy,
        "disabled": False,
        "offline": False,
        "cached": from_cache,
        "current_version": current_ver,
        "latest_version": latest_ver,
        "tag_name": meta.get("tag_name"),
        "zipball_url": meta.get("zipball_url"),
        "html_url": meta.get("html_url", ""),
        "published_at": meta.get("published_at", ""),
        "pinned_version": norm_pin,
        "update_available": update_available,
        "cache_file": str(eff_cache_file),
        "targets": targets,
        "update_cmd": "python scripts/auto_updater.py ensure-latest",
    }


def check_for_updates_summary(
    *,
    timeout_sec: float = 2.0,
    cache_file: Path | None = None,
    api_url: str = DEFAULT_API_URL,
    allow_loopback_test: bool = False,
    current_skill_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Lightweight non-blocking helper invoked by `audit_hardware.py --json`.

    Never mutates skill files and never fails on offline/network errors.
    """
    base_dir = current_skill_dir if current_skill_dir is not None else get_self_skill_dir()
    fallback_ver = read_skill_version(base_dir)
    fallback_policy = resolve_policy(None, strict_env=False)
    try:
        res = check_for_updates(
            timeout_sec=timeout_sec,
            explicit_targets=[base_dir] if current_skill_dir is not None else None,
            cache_file=cache_file,
            api_url=api_url,
            allow_loopback_test=allow_loopback_test,
            current_skill_dir=base_dir,
            strict_env_policy=False,
        )
        return {
            "current_version": res.get("current_version", fallback_ver),
            "latest_version": res.get("latest_version"),
            "update_available": bool(res.get("update_available", False)),
            "policy": res.get("policy", fallback_policy),
            "cached": bool(res.get("cached", False)),
            "offline": bool(res.get("offline", False)),
            "update_cmd": "python scripts/auto_updater.py ensure-latest",
        }
    except Exception:
        return {
            "current_version": fallback_ver,
            "latest_version": None,
            "update_available": False,
            "policy": fallback_policy,
            "cached": False,
            "offline": True,
            "update_cmd": "python scripts/auto_updater.py ensure-latest",
        }


# ============================================================================
# Strict Zip-Slip Extraction & Pre-Swap Staged Verification Gates
# ============================================================================
def safe_extract_zip(zip_path: Path, extract_dir: Path) -> Path:
    """
    Extract `zip_path` into `extract_dir` with two-pass fail-closed Zip-Slip,
    Windows drive-letter/colon, symlink/reparse-point, and zip-bomb rejection.
    """
    if not zipfile.is_zipfile(zip_path):
        raise StagedValidationError(f"Downloaded archive is not a valid ZIP file: {zip_path}")

    extract_dir.mkdir(parents=True, exist_ok=True)
    dest_root = extract_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if not infos or len(infos) > MAX_ZIP_ENTRIES:
            raise StagedValidationError(
                f"ZIP entry count ({len(infos)}) outside safe range [1, {MAX_ZIP_ENTRIES}]."
            )

        declared_total = 0
        # Pass 1: Validate every ZipInfo entry BEFORE writing a single byte to disk
        for info in infos:
            raw_name = info.filename
            if not raw_name or "\x00" in raw_name:
                raise ZipSlipSecurityError("ZIP archive contains empty or NUL-byte entry name.")
            if raw_name.startswith("/") or raw_name.startswith("\\"):
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected leading slash/backslash entry: {raw_name!r}"
                )
            if ":" in raw_name:
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected Windows drive-letter/colon entry: {raw_name!r}"
                )

            norm = raw_name.replace("\\", "/")
            segments = norm.split("/")
            if any(seg == ".." for seg in segments):
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected path-traversal ('..') entry: {raw_name!r}"
                )

            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if (
                stat.S_ISLNK(unix_mode)
                or stat.S_ISFIFO(unix_mode)
                or stat.S_ISBLK(unix_mode)
                or stat.S_ISCHR(unix_mode)
                or stat.S_ISSOCK(unix_mode)
            ):
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected symlink or special file entry: {raw_name!r}"
                )
            # Windows FILE_ATTRIBUTE_REPARSE_POINT (0x0400) in low 16 bits
            if info.create_system in (0, 10, 11) and (info.external_attr & 0x0400) != 0:
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected Windows reparse-point/symlink entry: {raw_name!r}"
                )

            clean_parts = [seg for seg in segments if seg and seg != "."]
            if not clean_parts:
                continue

            resolved_target = (dest_root / Path(*clean_parts)).resolve()
            try:
                resolved_target.relative_to(dest_root)
            except ValueError as exc:
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected escaping path: {raw_name!r}"
                ) from exc
            if resolved_target == dest_root:
                raise ZipSlipSecurityError(
                    f"Zip-Slip gate rejected root-collapsing entry: {raw_name!r}"
                )

            if info.file_size < 0 or (declared_total + info.file_size) > MAX_EXTRACTED_BYTES:
                raise StagedValidationError(
                    f"ZIP uncompressed size exceeds {MAX_EXTRACTED_BYTES} bytes safety cap."
                )
            declared_total += info.file_size

        # Pass 2: Controlled chunked stream extraction with live byte counter
        actual_total = 0
        for info in infos:
            norm = info.filename.replace("\\", "/")
            clean_parts = [seg for seg in norm.split("/") if seg and seg != "."]
            if not clean_parts:
                continue
            target_path = dest_root / Path(*clean_parts)
            if info.is_dir() or norm.endswith("/"):
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fh, target_path.open("wb") as dst_fh:
                while True:
                    chunk = src_fh.read(65536)
                    if not chunk:
                        break
                    actual_total += len(chunk)
                    if actual_total > MAX_EXTRACTED_BYTES:
                        raise StagedValidationError(
                            "ZIP extraction exceeded maximum uncompressed byte cap."
                        )
                    dst_fh.write(chunk)

    return dest_root


def _locate_staged_skill_dir(extract_root: Path) -> Path:
    """Locate `skills/silicon-forge/SKILL.md` inside an extracted GitHub release tree."""
    direct = extract_root / "skills" / SKILL_NAME / "SKILL.md"
    if direct.is_file():
        return direct.parent.resolve()

    matches = sorted(extract_root.glob(f"*/skills/{SKILL_NAME}/SKILL.md"))
    if len(matches) == 1 and matches[0].is_file():
        return matches[0].parent.resolve()
    if len(matches) > 1:
        raise StagedValidationError(
            f"Ambiguous release archive: found {len(matches)} skills/{SKILL_NAME}/SKILL.md paths."
        )
    raise StagedValidationError(
        f"Release archive does not contain skills/{SKILL_NAME}/SKILL.md."
    )


def _run_skill_scripts_self_test(
    skill_dir: Path,
    *,
    timeout_per_script_sec: float = 45.0,
) -> list[str]:
    """Execute `python -B <script> --self-test` on every `scripts/*.py` inside `skill_dir`."""
    scripts_dir = skill_dir / "scripts"
    py_scripts = sorted(scripts_dir.glob("*.py")) if scripts_dir.is_dir() else []
    if not py_scripts:
        raise StagedValidationError(f"Skill directory {skill_dir} contains zero scripts/*.py files.")

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # Prevent any recursive network update checks while running staged script self-tests
    env[ENV_AUTO_UPDATE] = "off"
    env["SILICONFORGE_STAGED_SELFTEST"] = "1"

    tested: list[str] = []
    for script in py_scripts:
        try:
            proc = subprocess.run(
                [sys.executable, "-B", str(script), "--self-test"],
                cwd=tempfile.gettempdir(),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_per_script_sec,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise StagedValidationError(
                f"Staged script {script.name} timed out during --self-test ({timeout_per_script_sec}s)."
            ) from exc
        except Exception as exc:
            raise StagedValidationError(
                f"Failed to execute --self-test on {script.name}: {exc}"
            ) from exc

        if proc.returncode != 0:
            tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-600:]
            raise StagedValidationError(
                f"Staged script {script.name} failed --self-test (exit {proc.returncode}): {tail}"
            )
        tested.append(script.name)

    scrub_bytecode_artifacts(skill_dir)
    leftovers = find_bytecode_artifacts(skill_dir)
    if leftovers:
        raise StagedValidationError(f"Bytecode artifacts remained after --self-test: {leftovers}")
    return tested


def validate_staged_skill_dir(
    staged_skill_dir: Path,
    *,
    expected_version: str | None,
    require_explicit_version: bool = True,
) -> dict[str, Any]:
    """
    Validate staged (or restored) `silicon-forge` skill directory:
      1) `SKILL.md` exists, `< 380` lines, `name == 'silicon-forge'`, valid description,
         `metadata.version` matches `expected_version`, and `0` extraneous root `.md` files.
      2) Every `scripts/*.py` passes `python -B <script> --self-test` with `0` `.pyc` files.
    """
    skill_md = staged_skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise StagedValidationError(f"Missing SKILL.md in {staged_skill_dir}")

    try:
        content = skill_md.read_text(encoding="utf-8")
    except Exception as exc:
        raise StagedValidationError(f"Cannot decode SKILL.md as UTF-8: {exc}") from exc

    lines = content.splitlines()
    if len(lines) >= MAX_SKILL_MD_LINES:
        raise StagedValidationError(
            f"SKILL.md line count ({len(lines)}) exceeds < {MAX_SKILL_MD_LINES} limit."
        )

    try:
        fm = parse_skill_frontmatter(content)
    except ValueError as exc:
        raise StagedValidationError(f"Invalid SKILL.md frontmatter: {exc}") from exc

    unexpected = set(fm.get("_keys", set())) - ALLOWED_FRONTMATTER_KEYS
    if unexpected:
        raise StagedValidationError(
            f"Unexpected SKILL.md frontmatter keys: {sorted(unexpected)}"
        )

    if fm.get("name") != SKILL_NAME:
        raise StagedValidationError(
            f"SKILL.md frontmatter name must be {SKILL_NAME!r}, got {fm.get('name')!r}"
        )

    desc = str(fm.get("description") or "").strip()
    if not desc or len(desc) > MAX_DESCRIPTION_CHARS:
        raise StagedValidationError(
            f"SKILL.md description length ({len(desc)}) invalid (must be 1..{MAX_DESCRIPTION_CHARS})."
        )
    if "<" in desc or ">" in desc:
        raise StagedValidationError(
            "SKILL.md description must contain zero '<' or '>' characters."
        )

    root_mds = sorted(p.name for p in staged_skill_dir.glob("*.md"))
    if root_mds != ["SKILL.md"]:
        raise StagedValidationError(
            f"Extraneous .md files at skill root: {root_mds}"
        )

    bytecode_hits = find_bytecode_artifacts(staged_skill_dir)
    if bytecode_hits:
        raise StagedValidationError(
            f"Archive contains forbidden __pycache__/.pyc files: {bytecode_hits}"
        )

    if require_explicit_version:
        try:
            detected_ver = read_skill_version(staged_skill_dir, strict=True)
        except Exception as exc:
            raise StagedValidationError(
                f"Staged SKILL.md missing valid metadata.version: {exc}"
            ) from exc
    else:
        detected_ver = read_skill_version(
            staged_skill_dir,
            fallback=expected_version or FALLBACK_VERSION,
            strict=False,
        )

    if expected_version is not None:
        norm_expected = normalize_version_string(expected_version, allow_v_prefix=True)
        if parse_semver(detected_ver) != parse_semver(norm_expected):
            raise StagedValidationError(
                f"Staged SKILL.md version ({detected_ver}) != release tag version ({norm_expected})."
            )

    tested_scripts = _run_skill_scripts_self_test(staged_skill_dir)
    return {
        "version": detected_ver,
        "skill_md_lines": len(lines),
        "tested_scripts": tested_scripts,
    }


# ============================================================================
# Windows-Safe Backup Snapshot, Transactional In-Place Sync & Rollback
# ============================================================================
def _collect_clean_relative_files(root_dir: Path) -> dict[str, Path]:
    """Map forward-slash relative file paths to full Paths, excluding bytecode & temp files."""
    files: dict[str, Path] = {}
    for p in sorted(root_dir.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root_dir).parts
        if ".git" in rel_parts or "__pycache__" in rel_parts:
            continue
        if p.suffix.lower() in {".pyc", ".pyo"}:
            continue
        if ".sf_tmp_" in p.name:
            continue
        rel_posix = "/".join(rel_parts)
        files[rel_posix] = p
    return files


def create_backup_snapshot(
    targets_to_backup: list[dict[str, Any]],
    *,
    backup_root: Path,
    target_new_version: str,
) -> dict[str, Any]:
    """
    Snapshot every target directory's existing files + SHA-256 manifest into
    `<backup_root>/v<old_ver>_<ts>/<idx>/` and update `<backup_root>/latest_backup.json`.
    """
    if not targets_to_backup:
        raise AutoUpdateError("Cannot create backup snapshot for empty target list.")

    backup_root = backup_root.resolve()
    backup_root.mkdir(parents=True, exist_ok=True)

    primary_old = str(targets_to_backup[0].get("version") or FALLBACK_VERSION)
    base_snap_id = f"v{primary_old}_{_utc_compact_ts()}"
    snapshot_dir = backup_root / base_snap_id
    suffix = 1
    while snapshot_dir.exists():
        snapshot_dir = backup_root / f"{base_snap_id}_{suffix}"
        suffix += 1
    snapshot_dir.mkdir(parents=True, exist_ok=False)

    manifest_targets: list[dict[str, Any]] = []
    for idx, tgt in enumerate(targets_to_backup):
        src_dir = Path(str(tgt["path"])).resolve()
        sub_dir = snapshot_dir / str(idx)
        sub_dir.mkdir(parents=True, exist_ok=True)

        rel_map = _collect_clean_relative_files(src_dir)
        files_meta: dict[str, dict[str, Any]] = {}
        for rel_posix, src_file in rel_map.items():
            dst_file = sub_dir / Path(*rel_posix.split("/"))
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            files_meta[rel_posix] = {
                "sha256": _sha256_file(dst_file),
                "size": dst_file.stat().st_size,
            }

        manifest_targets.append(
            {
                "target_index": idx,
                "label": tgt.get("label", "custom"),
                "target_path": str(src_dir),
                "previous_version": str(tgt.get("version") or read_skill_version(src_dir)),
                "snapshot_subdir": str(sub_dir),
                "file_count": len(files_meta),
                "files": files_meta,
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "created_at_utc": _utc_now_iso(),
        "snapshot_id": snapshot_dir.name,
        "snapshot_dir": str(snapshot_dir),
        "upgraded_to_version": target_new_version,
        "targets": manifest_targets,
    }
    _atomic_write_json(snapshot_dir / "backup_manifest.json", manifest)
    _atomic_write_json(backup_root / "latest_backup.json", manifest)
    return manifest


def sync_directory_in_place(source_dir: Path, target_dir: Path) -> dict[str, int]:
    """
    Perform per-file `.tmp` + `os.replace` synchronization from `source_dir` into
    `target_dir`, prune stale files removed in `source_dir`, and verify SHA-256 parity
    with `0` `__pycache__`/`.pyc` artifacts.
    """
    source_dir = source_dir.resolve()
    target_dir = target_dir.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    scrub_bytecode_artifacts(target_dir)
    src_files = _collect_clean_relative_files(source_dir)
    existing_files = _collect_clean_relative_files(target_dir)

    written = 0
    for rel_posix, src_file in src_files.items():
        dst_file = target_dir / Path(*rel_posix.split("/"))
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = src_file.read_bytes()
        tmp_file = dst_file.parent / f".{dst_file.name}.sf_tmp_{os.getpid()}_{secrets.token_hex(4)}"
        try:
            with tmp_file.open("wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            with contextlib.suppress(OSError):
                shutil.copymode(src_file, tmp_file)
            os.replace(tmp_file, dst_file)
            written += 1
        finally:
            if tmp_file.exists():
                with contextlib.suppress(OSError):
                    tmp_file.unlink()

    removed_stale = 0
    stale_rels = set(existing_files.keys()) - set(src_files.keys())
    for rel_posix in sorted(stale_rels):
        stale_path = target_dir / Path(*rel_posix.split("/"))
        if stale_path.is_file():
            stale_path.unlink()
            removed_stale += 1

    # Prune empty non-.git subdirectories bottom-up
    all_dirs = sorted(
        (d for d in target_dir.rglob("*") if d.is_dir() and ".git" not in d.relative_to(target_dir).parts),
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for d in all_dirs:
        try:
            if not any(d.iterdir()):
                d.rmdir()
        except OSError:
            pass

    scrub_bytecode_artifacts(target_dir)
    for rel_posix, src_file in src_files.items():
        dst_file = target_dir / Path(*rel_posix.split("/"))
        if not dst_file.is_file() or _sha256_file(dst_file) != _sha256_file(src_file):
            raise AutoUpdateError(f"Post-sync SHA-256 verification failed for {dst_file}")

    leftovers = find_bytecode_artifacts(target_dir)
    if leftovers:
        raise AutoUpdateError(f"Post-sync bytecode hygiene failed in {target_dir}: {leftovers}")

    return {"files_written": written, "stale_files_removed": removed_stale}


def _restore_targets_from_manifest_entries(entries: list[dict[str, Any]]) -> None:
    """Best-effort emergency restore invoked immediately if an OSError occurs mid-sync."""
    for entry in entries:
        snap_sub = Path(str(entry["snapshot_subdir"]))
        tgt_path = Path(str(entry["target_path"]))
        if snap_sub.is_dir():
            with contextlib.suppress(Exception):
                sync_directory_in_place(snap_sub, tgt_path)


def perform_update_workflow(
    *,
    mode: str,  # "update" | "ensure-latest"
    policy: str | None = None,
    pin_version: str | None = None,
    force: bool = False,
    timeout_sec: float = DEFAULT_TIMEOUT_SECONDS,
    explicit_targets: list[str | Path] | None = None,
    api_url: str = DEFAULT_API_URL,
    allow_loopback_test: bool = False,
    allow_dirty_git: bool = False,
    cache_file: Path | None = None,
    backup_root: Path | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
    current_skill_dir: Path | None = None,
) -> dict[str, Any]:
    """
    End-to-end fail-closed update / ensure-latest execution pipeline.
    """
    eff_policy = resolve_policy(policy, strict_env=True)
    eff_cache = (Path(cache_file) if cache_file is not None else get_default_cache_file()).resolve()
    eff_backups = (Path(backup_root) if backup_root is not None else get_default_backup_root()).resolve()
    resolved_explicit = [str(Path(t).resolve()) for t in explicit_targets] if explicit_targets else None

    if eff_policy == "off":
        targets = discover_installed_targets(
            resolved_explicit,
            home_dir=home_dir,
            current_skill_dir=current_skill_dir,
            allow_dirty_git=allow_dirty_git,
        )
        cur_ver = _select_reference_current_version(targets, current_skill_dir=current_skill_dir)
        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "mode": mode,
            "policy": "off",
            "disabled": True,
            "skipped_by_policy": True,
            "offline": False,
            "current_version": cur_ver,
            "latest_version": None,
            "update_available": False,
            "updated": False,
            "skipped_dirty_git": any(bool(t.get("skipped_dirty_git")) for t in targets),
            "targets": targets,
        }

    check_res = check_for_updates(
        policy=eff_policy,
        pin_version=pin_version,
        force=force,
        timeout_sec=timeout_sec,
        explicit_targets=resolved_explicit,
        api_url=api_url,
        allow_loopback_test=allow_loopback_test,
        cache_file=eff_cache,
        home_dir=home_dir,
        current_skill_dir=current_skill_dir,
        allow_dirty_git=allow_dirty_git,
        strict_env_policy=True,
    )

    targets = list(check_res.get("targets") or [])
    any_dirty_git_skipped = any(bool(t.get("skipped_dirty_git")) for t in targets)

    if check_res.get("offline"):
        if mode == "ensure-latest":
            return {
                **check_res,
                "mode": mode,
                "updated": False,
                "skipped_dirty_git": any_dirty_git_skipped,
            }
        raise AutoUpdateError(
            f"Cannot complete explicit update while offline: {check_res.get('offline_reason')}"
        )

    if eff_policy == "check":
        return {
            **check_res,
            "mode": mode,
            "skipped_by_policy": True,
            "updated": False,
            "skipped_dirty_git": any_dirty_git_skipped,
        }

    target_ver = str(check_res.get("pinned_version") or check_res.get("latest_version") or "")
    if not target_ver:
        return {
            **check_res,
            "mode": mode,
            "updated": False,
            "skipped_dirty_git": any_dirty_git_skipped,
        }

    # Determine which mutable targets actually need updating
    mutable_targets = [t for t in targets if t.get("installed") and t.get("mutable")]
    if check_res.get("pinned_version"):
        targets_needing_sync = [
            t
            for t in mutable_targets
            if parse_semver(str(t["version"])) != parse_semver(target_ver)
        ]
    else:
        targets_needing_sync = [
            t
            for t in mutable_targets
            if parse_semver(str(t["version"])) < parse_semver(target_ver)
        ]

    if not targets_needing_sync:
        return {
            **check_res,
            "mode": mode,
            "updated": False,
            "skipped_dirty_git": any_dirty_git_skipped,
            "updated_targets": [],
        }

    if dry_run:
        return {
            **check_res,
            "mode": mode,
            "dry_run": True,
            "updated": False,
            "skipped_dirty_git": any_dirty_git_skipped,
            "planned_targets": [
                {
                    "label": t["label"],
                    "path": t["path"],
                    "from_version": t["version"],
                    "to_version": target_ver,
                }
                for t in targets_needing_sync
            ],
        }

    zipball_url = str(check_res.get("zipball_url") or "")
    validate_supply_chain_url(zipball_url, allow_loopback_test=allow_loopback_test)

    staging_root = Path(tempfile.gettempdir()) / f"sf_upd_{os.getpid()}_{secrets.token_hex(6)}"
    prev_cwd: str | None = None
    with contextlib.suppress(OSError):
        prev_cwd = os.getcwd()

    try:
        staging_root.mkdir(parents=True, exist_ok=False)
        archive_path = staging_root / "release.zip"
        extract_dir = staging_root / "extracted"

        try:
            _download_zipball(
                zipball_url,
                archive_path,
                timeout_sec=max(float(timeout_sec), 15.0),
                allow_loopback_test=allow_loopback_test,
            )
        except SupplyChainSecurityError:
            raise
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            http.client.HTTPException,
            OSError,
        ) as exc:
            if mode == "ensure-latest":
                return {
                    **check_res,
                    "mode": mode,
                    "offline": True,
                    "offline_reason": f"zipball_download_failed: {exc}",
                    "update_available": False,
                    "updated": False,
                    "skipped_dirty_git": any_dirty_git_skipped,
                }
            raise AutoUpdateError(f"Failed to download release zipball: {exc}") from exc

        # Pre-swap supply-chain & stability gates (ALL fail-closed!)
        safe_extract_zip(archive_path, extract_dir)
        staged_skill_dir = _locate_staged_skill_dir(extract_dir)
        staged_report = validate_staged_skill_dir(
            staged_skill_dir,
            expected_version=target_ver,
            require_explicit_version=True,
        )

        # Avoid WinError 32 cwd directory-handle lock on Windows prior to target mutation
        os.chdir(tempfile.gettempdir())

        backup_manifest = create_backup_snapshot(
            targets_needing_sync,
            backup_root=eff_backups,
            target_new_version=target_ver,
        )

        updated_records: list[dict[str, Any]] = []
        try:
            for t in targets_needing_sync:
                t_path = Path(str(t["path"]))
                stats = sync_directory_in_place(staged_skill_dir, t_path)
                verified_ver = read_skill_version(t_path, strict=True)
                if parse_semver(verified_ver) != parse_semver(target_ver):
                    raise AutoUpdateError(
                        f"Post-swap version mismatch in {t_path}: got {verified_ver}, expected {target_ver}"
                    )
                updated_records.append(
                    {
                        "label": t["label"],
                        "path": str(t_path),
                        "previous_version": t["version"],
                        "updated_version": verified_ver,
                        **stats,
                    }
                )
        except Exception as sync_exc:
            _restore_targets_from_manifest_entries(backup_manifest["targets"])
            raise AutoUpdateError(
                f"Transactional sync error; automatically rolled back all targets from backup: {sync_exc}"
            ) from sync_exc

        refreshed_targets = discover_installed_targets(
            resolved_explicit,
            home_dir=home_dir,
            current_skill_dir=current_skill_dir,
            allow_dirty_git=allow_dirty_git,
        )
        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "mode": mode,
            "policy": eff_policy,
            "offline": False,
            "cached": bool(check_res.get("cached", False)),
            "previous_version": check_res.get("current_version"),
            "current_version": target_ver,
            "latest_version": target_ver,
            "update_available": False,
            "updated": True,
            "skipped_dirty_git": any_dirty_git_skipped,
            "staged_verification": staged_report,
            "backup_snapshot_id": backup_manifest["snapshot_id"],
            "latest_backup_manifest": str(eff_backups / "latest_backup.json"),
            "updated_targets": updated_records,
            "targets": refreshed_targets,
        }
    finally:
        if prev_cwd and os.path.isdir(prev_cwd):
            with contextlib.suppress(OSError):
                os.chdir(prev_cwd)
        _rmtree_force(staging_root)


def perform_rollback(
    *,
    backup_root: Path | None = None,
    explicit_targets: list[str | Path] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Restore target skill directories from `<backup_root>/latest_backup.json`,
    verifying backup SHA-256 hashes, `SKILL.md` frontmatter, and `--self-test`.
    """
    eff_backups = (Path(backup_root) if backup_root is not None else get_default_backup_root()).resolve()
    latest_manifest_path = eff_backups / "latest_backup.json"
    if not latest_manifest_path.is_file():
        raise RollbackError(f"No backup manifest found at {latest_manifest_path}")

    try:
        manifest = json.loads(latest_manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RollbackError(f"Corrupt latest_backup.json at {latest_manifest_path}: {exc}") from exc

    raw_entries = manifest.get("targets")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise RollbackError("latest_backup.json contains zero target entries.")

    if explicit_targets:
        wanted = {Path(t).resolve() for t in explicit_targets}
        entries = [
            e for e in raw_entries if Path(str(e.get("target_path", ""))).resolve() in wanted
        ]
        found_paths = {Path(str(e.get("target_path", ""))).resolve() for e in entries}
        missing = wanted - found_paths
        if missing:
            raise RollbackError(
                f"Requested --target path(s) not present in latest_backup.json: {[str(m) for m in sorted(missing)]}"
            )
    else:
        entries = list(raw_entries)

    # Pre-verify every backup snapshot's SHA-256 integrity, SKILL.md, and --self-test BEFORE mutating live files
    for entry in entries:
        snap_sub = Path(str(entry.get("snapshot_subdir", ""))).resolve()
        if not snap_sub.is_dir():
            raise RollbackError(f"Backup snapshot directory missing: {snap_sub}")
        files_meta = entry.get("files")
        if not isinstance(files_meta, dict) or "SKILL.md" not in files_meta:
            raise RollbackError(f"Backup entry missing SKILL.md file metadata: {snap_sub}")
        for rel_posix, meta_info in files_meta.items():
            f_path = snap_sub / Path(*rel_posix.split("/"))
            if not f_path.is_file():
                raise RollbackError(f"Backup file missing in snapshot: {f_path}")
            expected_sha = str(meta_info.get("sha256") or "")
            if expected_sha and _sha256_file(f_path) != expected_sha:
                raise RollbackError(f"Backup SHA-256 integrity mismatch for {f_path}")

        prev_ver = str(entry.get("previous_version") or FALLBACK_VERSION)
        validate_staged_skill_dir(
            snap_sub,
            expected_version=prev_ver,
            require_explicit_version=False,
        )

    if dry_run:
        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "dry_run": True,
            "restored": False,
            "snapshot_id": manifest.get("snapshot_id"),
            "restored_version": entries[0].get("previous_version"),
            "planned_targets": [
                {
                    "label": e.get("label"),
                    "target_path": e.get("target_path"),
                    "restore_version": e.get("previous_version"),
                }
                for e in entries
            ],
        }

    prev_cwd: str | None = None
    with contextlib.suppress(OSError):
        prev_cwd = os.getcwd()

    try:
        os.chdir(tempfile.gettempdir())
        restored_targets: list[dict[str, Any]] = []
        for entry in entries:
            snap_sub = Path(str(entry["snapshot_subdir"])).resolve()
            tgt_path = Path(str(entry["target_path"])).resolve()
            prev_ver = str(entry.get("previous_version") or FALLBACK_VERSION)

            stats = sync_directory_in_place(snap_sub, tgt_path)
            verify_info = validate_staged_skill_dir(
                tgt_path,
                expected_version=prev_ver,
                require_explicit_version=False,
            )
            restored_targets.append(
                {
                    "label": entry.get("label"),
                    "path": str(tgt_path),
                    "restored_version": verify_info["version"],
                    "tested_scripts": verify_info["tested_scripts"],
                    **stats,
                }
            )

        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "restored": True,
            "snapshot_id": manifest.get("snapshot_id"),
            "restored_version": restored_targets[0]["restored_version"],
            "targets": restored_targets,
        }
    finally:
        if prev_cwd and os.path.isdir(prev_cwd):
            with contextlib.suppress(OSError):
                os.chdir(prev_cwd)


# ============================================================================
# CLI Subcommand Handlers & Formatting
# ============================================================================
def _emit_output(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return

    if not payload.get("ok", True):
        sys.stderr.write(f"[ERROR] {payload.get('error')}\n")
        return

    if "restored" in payload:
        state = "DRY-RUN" if payload.get("dry_run") else "RESTORED"
        sys.stdout.write(
            f"[SiliconForge Rollback - {state}] snapshot={payload.get('snapshot_id')} "
            f"-> v{payload.get('restored_version')}\n"
        )
        for t in payload.get("targets", payload.get("planned_targets", [])):
            sys.stdout.write(f"  - {t.get('label')}: {t.get('path') or t.get('target_path')}\n")
        return

    if payload.get("subcommand") == "targets":
        sys.stdout.write(f"=== SiliconForge Discovered Targets (policy={payload.get('policy')}) ===\n")
        for t in payload.get("targets", []):
            sys.stdout.write(
                f"  [{t.get('label')}] {t.get('path')} | installed={t.get('installed')} "
                f"| ver={t.get('version')} | git={t.get('is_git_repo')} (dirty={t.get('git_dirty')}) "
                f"| mutable={t.get('mutable')} ({t.get('skip_reason') or 'ready'})\n"
            )
        return

    sys.stdout.write(
        f"[SiliconForge Auto-Updater] policy={payload.get('policy')} "
        f"current=v{payload.get('current_version')} latest={payload.get('latest_version')} "
        f"update_available={payload.get('update_available')} "
        f"updated={payload.get('updated', False)} "
        f"cached={payload.get('cached', False)} offline={payload.get('offline', False)}\n"
    )
    for ut in payload.get("updated_targets", []):
        sys.stdout.write(
            f"  [UPDATED] {ut.get('label')}: {ut.get('path')} "
            f"(v{ut.get('previous_version')} -> v{ut.get('updated_version')})\n"
        )
    if payload.get("skipped_dirty_git"):
        sys.stdout.write("  [PROTECTED] Skipped dirty .git worktree target(s) with uncommitted changes.\n")


def _emit_error(message: str, *, as_json: bool, exit_code: int = 1) -> int:
    if as_json:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "schema_version": SCHEMA_VERSION,
                    "error": message,
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    else:
        sys.stderr.write(f"[FAIL-CLOSED] {message}\n")
    return exit_code


def cmd_check(args: argparse.Namespace) -> int:
    res = check_for_updates(
        policy=args.policy,
        pin_version=args.pin,
        force=bool(args.force),
        timeout_sec=float(args.timeout),
        explicit_targets=args.target,
        api_url=str(args.api_url),
        allow_loopback_test=bool(args.allow_loopback_test),
        cache_file=Path(args.cache_file) if args.cache_file else None,
        allow_dirty_git=bool(args.allow_dirty_git),
        strict_env_policy=True,
    )
    _emit_output(res, as_json=bool(args.json))
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    res = perform_update_workflow(
        mode="update",
        policy=args.policy,
        pin_version=args.pin,
        force=bool(args.force),
        timeout_sec=float(args.timeout),
        explicit_targets=args.target,
        api_url=str(args.api_url),
        allow_loopback_test=bool(args.allow_loopback_test),
        allow_dirty_git=bool(args.allow_dirty_git),
        cache_file=Path(args.cache_file) if args.cache_file else None,
        backup_root=Path(args.backup_root) if args.backup_root else None,
        dry_run=bool(args.dry_run),
    )
    _emit_output(res, as_json=bool(args.json))
    return 0


def cmd_ensure_latest(args: argparse.Namespace) -> int:
    res = perform_update_workflow(
        mode="ensure-latest",
        policy=args.policy,
        pin_version=args.pin,
        force=bool(args.force),
        timeout_sec=float(args.timeout),
        explicit_targets=args.target,
        api_url=str(args.api_url),
        allow_loopback_test=bool(args.allow_loopback_test),
        allow_dirty_git=bool(args.allow_dirty_git),
        cache_file=Path(args.cache_file) if args.cache_file else None,
        backup_root=Path(args.backup_root) if args.backup_root else None,
        dry_run=bool(args.dry_run),
    )
    _emit_output(res, as_json=bool(args.json))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    res = perform_rollback(
        backup_root=Path(args.backup_root) if args.backup_root else None,
        explicit_targets=args.target,
        dry_run=bool(args.dry_run),
    )
    _emit_output(res, as_json=bool(args.json))
    return 0


def cmd_targets(args: argparse.Namespace) -> int:
    eff_policy = resolve_policy(args.policy, strict_env=True)
    targets = discover_installed_targets(
        args.target,
        allow_dirty_git=bool(args.allow_dirty_git),
        include_uninstalled_slots=(not bool(args.target)),
    )
    res = {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "subcommand": "targets",
        "policy": eff_policy,
        "targets": targets,
    }
    _emit_output(res, as_json=bool(args.json))
    return 0


# ============================================================================
# Comprehensive Offline Mock-GitHub E2E Self-Test (`--self-test`)
# ============================================================================
def _make_skill_md_text(version: str) -> str:
    return (
        "---\n"
        "name: silicon-forge\n"
        'description: "Hardware-aware Windows, network latency, UEFI BIOS, and GPU/RAM/CPU tuning skill."\n'
        "license: MIT\n"
        "metadata:\n"
        "  icon: memory\n"
        "  logo: assets/logo.svg\n"
        f'  version: "{version}"\n'
        "---\n\n"
        f"# SiliconForge v{version}\n"
    )


def _make_sample_engine_py(version: str, *, fail_self_test: bool = False) -> str:
    rc_val = 1 if fail_self_test else 0
    return (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.dont_write_bytecode = True\n"
        f'ENGINE_VERSION = "{version}"\n'
        "if '--self-test' in sys.argv:\n"
        f"    sys.exit({rc_val})\n"
        "print(ENGINE_VERSION)\n"
    )


def _populate_mock_skill_dir(skill_dir: Path, version: str, *, include_stale_file: bool = False) -> None:
    (skill_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (skill_dir / "references").mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(_make_skill_md_text(version), encoding="utf-8")
    (skill_dir / "references" / "guide.md").write_text(
        f"# Reference Guide v{version}\n", encoding="utf-8"
    )
    (skill_dir / "scripts" / "sample_engine.py").write_text(
        _make_sample_engine_py(version, fail_self_test=False),
        encoding="utf-8",
    )
    if include_stale_file:
        (skill_dir / "scripts" / "legacy_only_102.py").write_text(
            "#!/usr/bin/env python3\nimport sys\nif '--self-test' in sys.argv:\n    sys.exit(0)\n",
            encoding="utf-8",
        )


def _build_release_zip_bytes(
    version: str,
    *,
    zip_slip_entry: bool = False,
    symlink_entry: bool = False,
    broken_self_test: bool = False,
) -> bytes:
    buf = io.BytesIO()
    prefix = f"decoded-brain-SiliconForge-v{version}/skills/silicon-forge"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{prefix}/SKILL.md", _make_skill_md_text(version))
        zf.writestr(f"{prefix}/references/guide.md", f"# Reference Guide v{version}\n")
        zf.writestr(
            f"{prefix}/scripts/sample_engine.py",
            _make_sample_engine_py(version, fail_self_test=broken_self_test),
        )
        if zip_slip_entry:
            zf.writestr("../../evil.py", "raise RuntimeError('pwned')\n")
        if symlink_entry:
            sym_info = zipfile.ZipInfo(f"{prefix}/scripts/evil_link.py")
            sym_info.create_system = 3  # Unix
            sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(sym_info, "/etc/passwd")
    return buf.getvalue()


def run_self_test() -> int:
    """
    Execute comprehensive offline mock-GitHub E2E verification inside an isolated
    `%TEMP%` workspace without touching host `%LOCALAPPDATA%` or live skills.
    """
    saved_env = os.environ.get(ENV_AUTO_UPDATE)
    tmp_root = Path(tempfile.mkdtemp(prefix=f"sf_autoupd_selftest_{os.getpid()}_"))

    server: http.server.ThreadingHTTPServer | None = None
    server_thread: threading.Thread | None = None

    state: dict[str, Any] = {
        "tag_name": "v1.0.3",
        "active_zip_key": "valid_103",
        "api_hits": 0,
        "zip_hits": 0,
        "zips": {
            "valid_103": _build_release_zip_bytes("1.0.3"),
            "valid_102": _build_release_zip_bytes("1.0.2"),
            "zip_slip": _build_release_zip_bytes("1.0.3", zip_slip_entry=True),
            "symlink": _build_release_zip_bytes("1.0.3", symlink_entry=True),
            "broken_selftest": _build_release_zip_bytes("1.0.3", broken_self_test=True),
        },
    }

    class _MockGitHubHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Quiet deterministic self-test logs

        def do_GET(self) -> None:  # noqa: N802
            host_port = f"127.0.0.1:{self.server.server_port}"  # type: ignore[attr-defined]
            if self.path == "/repos/decoded-brain/SiliconForge/releases/latest":
                state["api_hits"] += 1
                tag = state["tag_name"]
                zkey = state["active_zip_key"]
                body = json.dumps(
                    {
                        "tag_name": tag,
                        "zipball_url": f"http://{host_port}/zipball/{zkey}.zip",
                        "html_url": f"https://github.com/decoded-brain/SiliconForge/releases/tag/{tag}",
                        "published_at": "2026-12-13T18:00:00Z",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/repos/decoded-brain/SiliconForge/releases/tags/v1.0.2":
                state["api_hits"] += 1
                body = json.dumps(
                    {
                        "tag_name": "v1.0.2",
                        "zipball_url": f"http://{host_port}/zipball/valid_102.zip",
                        "html_url": "https://github.com/decoded-brain/SiliconForge/releases/tag/v1.0.2",
                        "published_at": "2026-12-12T18:00:00Z",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/zipball/") and self.path.endswith(".zip"):
                state["zip_hits"] += 1
                key = self.path[len("/zipball/") : -len(".zip")]
                payload = state["zips"].get(key)
                if payload is not None:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

            self.send_response(404)
            self.end_headers()

    def _run_cli(argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    try:
        os.environ.pop(ENV_AUTO_UPDATE, None)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGitHubHandler)
        port = server.server_address[1]
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        mock_api_url = f"http://127.0.0.1:{port}/repos/decoded-brain/SiliconForge/releases/latest"
        cache_file = tmp_root / "cache" / "update_cache.json"
        backup_root = tmp_root / "backups"

        # 0. Verify strict semver, v1.0.6 schema constants, legacy pre-1.0.3 SKILL.md detection & supply-chain URL gate
        assert SCHEMA_VERSION == "1.0.6" and FALLBACK_VERSION == "1.0.6"
        assert parse_semver("1.0.6") == (1, 0, 6)
        assert parse_semver("1.0.5") == (1, 0, 5)
        assert parse_semver("1.0.4") == (1, 0, 4)
        assert parse_semver("1.0.3") == (1, 0, 3)
        assert parse_semver("v1.0.3", allow_v_prefix=True) == (1, 0, 3)
        for bad_ver in ("1.0", "1.0.3.4", "01.0.3", "v1.0.3", "1.0.3-rc1"):
            rejected = False
            try:
                parse_semver(bad_ver, allow_v_prefix=False)
            except ValueError:
                rejected = True
            assert rejected, f"Expected strict semver rejection for {bad_ver!r}"

        legacy_base_md = (
            "---\n"
            "name: silicon-forge\n"
            'description: "Legacy SiliconForge skill without metadata.version."\n'
            "metadata:\n"
            "  icon: memory\n"
            "---\n\n"
        )
        leg_dir = tmp_root / "legacy_probe"
        (leg_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (leg_dir / "SKILL.md").write_text(legacy_base_md + "# v1.0.0\n", encoding="utf-8")
        assert read_skill_version(leg_dir) == "1.0.0"

        (leg_dir / "SKILL.md").write_text(legacy_base_md + "Profile: LowLatencyTrading\n", encoding="utf-8")
        assert read_skill_version(leg_dir) == "1.0.1"

        (leg_dir / "scripts" / "contribute_finding.py").write_text("# v1.0.2\n", encoding="utf-8")
        assert read_skill_version(leg_dir) == "1.0.2"

        (leg_dir / "scripts" / "auto_updater.py").write_text("# v1.0.3\n", encoding="utf-8")
        assert read_skill_version(leg_dir) == FALLBACK_VERSION

        # Loopback HTTP without --allow-loopback-test MUST fail-closed!
        sim_v103 = tmp_root / "target_103"
        _populate_mock_skill_dir(sim_v103, "1.0.3")
        rc, out_txt, _ = _run_cli(
            [
                "check",
                "--target",
                str(sim_v103),
                "--api-url",
                mock_api_url,
                "--cache-file",
                str(cache_file),
                "--json",
            ]
        )
        assert rc != 0, "http://127.0.0.1 without --allow-loopback-test must fail-closed"
        assert json.loads(out_txt)["ok"] is False

        # Untrusted external HTTPS host MUST fail-closed even with --allow-loopback-test
        rc, out_txt, _ = _run_cli(
            [
                "check",
                "--target",
                str(sim_v103),
                "--api-url",
                "https://evil.example.com/releases/latest",
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--json",
            ]
        )
        assert rc != 0, "Untrusted external domain must fail-closed"

        # 1. Test 1.0.3 == 1.0.3 (update_available: false) & 6h TTL cache hit
        hits_before = state["api_hits"]
        rc, out_txt, err_txt = _run_cli(
            [
                "check",
                "--target",
                str(sim_v103),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--json",
            ]
        )
        assert rc == 0, f"Test 1 check failed: {err_txt}"
        chk1 = json.loads(out_txt)
        assert chk1["ok"] is True
        assert chk1["current_version"] == "1.0.3"
        assert chk1["latest_version"] == "1.0.3"
        assert chk1["update_available"] is False
        assert chk1["cached"] is False
        assert state["api_hits"] == hits_before + 1

        # Second check without --force must hit TTL cache with 0 new HTTP requests
        rc, out_txt, _ = _run_cli(
            [
                "check",
                "--target",
                str(sim_v103),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--json",
            ]
        )
        assert rc == 0
        chk2 = json.loads(out_txt)
        assert chk2["cached"] is True
        assert chk2["update_available"] is False
        assert state["api_hits"] == hits_before + 1, "TTL cache hit must make 0 HTTP calls"

        # Verify offline graceful fallback on unreachable port for check & ensure-latest
        sock_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_probe.bind(("127.0.0.1", 0))
        closed_port = sock_probe.getsockname()[1]
        sock_probe.close()
        offline_url = f"http://127.0.0.1:{closed_port}/repos/decoded-brain/SiliconForge/releases/latest"
        rc, out_txt, _ = _run_cli(
            [
                "ensure-latest",
                "--target",
                str(sim_v103),
                "--api-url",
                offline_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--force",
                "--timeout",
                "0.4",
                "--json",
            ]
        )
        assert rc == 0, "Offline ensure-latest must never fail"
        off_res = json.loads(out_txt)
        assert off_res["ok"] is True and off_res["offline"] is True and off_res["update_available"] is False

        # Set up simulated 1.0.2 targets (antigravity + codex) and a dirty .git target
        sim_home = tmp_root / "sim_home"
        ag_target = sim_home / ".gemini" / "config" / "skills" / "silicon-forge"
        cx_target = sim_home / ".agents" / "skills" / "silicon-forge"
        _populate_mock_skill_dir(ag_target, "1.0.2", include_stale_file=True)
        _populate_mock_skill_dir(cx_target, "1.0.2", include_stale_file=True)

        dirty_repo_root = tmp_root / "dirty_git_repo"
        dirty_git_target = dirty_repo_root / "skills" / "silicon-forge"
        _populate_mock_skill_dir(dirty_git_target, "1.0.2")
        git_exe = shutil.which("git")
        if git_exe:
            subprocess.run(
                [git_exe, "init", "-q"],
                cwd=str(dirty_repo_root),
                capture_output=True,
                check=False,
            )
        else:
            (dirty_repo_root / ".git").mkdir(parents=True, exist_ok=True)
        (dirty_git_target / "contributor_wip.txt").write_text("uncommitted work\n", encoding="utf-8")

        # Verify default discover_installed_targets skips .git checkout and selects standalone copies
        disc_default = discover_installed_targets(
            None,
            home_dir=sim_home,
            current_skill_dir=dirty_git_target,
        )
        mutable_paths = {Path(d["path"]).resolve() for d in disc_default if d["mutable"]}
        assert mutable_paths == {ag_target.resolve(), cx_target.resolve()}
        git_entries = [d for d in disc_default if Path(d["path"]).resolve() == dirty_git_target.resolve()]
        assert len(git_entries) == 1 and git_entries[0]["mutable"] is False and git_entries[0]["skipped_dirty_git"] is True

        # 2. Test malicious Zip-Slip (../../evil.py) zipball -> rejected fail-closed (exit != 0 / target untouched)
        state["active_zip_key"] = "zip_slip"
        rc, out_txt, _ = _run_cli(
            [
                "update",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--force",
                "--json",
            ]
        )
        assert rc != 0, "Malicious Zip-Slip archive must fail-closed with non-zero exit"
        slip_res = json.loads(out_txt)
        assert slip_res["ok"] is False and "Zip-Slip" in slip_res["error"]
        assert read_skill_version(ag_target, strict=True) == "1.0.2"
        assert not (tmp_root / "evil.py").exists()

        # Also verify symlink entry inside zipball is rejected fail-closed
        state["active_zip_key"] = "symlink"
        rc, out_txt, _ = _run_cli(
            [
                "update",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--force",
                "--json",
            ]
        )
        assert rc != 0, "Symlink entry inside ZIP must fail-closed"
        assert read_skill_version(ag_target, strict=True) == "1.0.2"

        # 3. Test broken release zipball (staged script exits 1 on --self-test) -> rejected fail-closed
        state["active_zip_key"] = "broken_selftest"
        rc, out_txt, _ = _run_cli(
            [
                "ensure-latest",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--force",
                "--json",
            ]
        )
        assert rc != 0, "Broken staged --self-test release must fail-closed"
        brk_res = json.loads(out_txt)
        assert brk_res["ok"] is False and "--self-test" in brk_res["error"]
        assert read_skill_version(ag_target, strict=True) == "1.0.2"

        # 6a. Test SILICONFORGE_AUTO_UPDATE=off and check policies BEFORE mutating 1.0.2 targets!
        state["active_zip_key"] = "valid_103"
        os.environ[ENV_AUTO_UPDATE] = "off"
        api_hits_off = state["api_hits"]
        rc, out_txt, _ = _run_cli(
            [
                "ensure-latest",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--json",
            ]
        )
        assert rc == 0
        off_pol_res = json.loads(out_txt)
        assert off_pol_res["policy"] == "off" and off_pol_res["disabled"] is True
        assert off_pol_res["updated"] is False
        assert state["api_hits"] == api_hits_off, "SILICONFORGE_AUTO_UPDATE=off must make 0 HTTP calls"
        assert read_skill_version(ag_target, strict=True) == "1.0.2"

        os.environ[ENV_AUTO_UPDATE] = "check"
        rc, out_txt, _ = _run_cli(
            [
                "ensure-latest",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--force",
                "--json",
            ]
        )
        assert rc == 0
        chk_pol_res = json.loads(out_txt)
        assert chk_pol_res["policy"] == "check"
        assert chk_pol_res["update_available"] is True
        assert chk_pol_res["updated"] is False and chk_pol_res["skipped_by_policy"] is True
        assert read_skill_version(ag_target, strict=True) == "1.0.2"

        os.environ.pop(ENV_AUTO_UPDATE, None)

        # Also verify --pin 1.0.2 keeps 1.0.2 pinned without upgrading to 1.0.3
        rc, out_txt, _ = _run_cli(
            [
                "ensure-latest",
                "--pin",
                "1.0.2",
                "--target",
                str(ag_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--json",
            ]
        )
        assert rc == 0
        pin_res = json.loads(out_txt)
        assert pin_res["update_available"] is False and pin_res["updated"] is False
        assert read_skill_version(ag_target, strict=True) == "1.0.2"

        # 4. Test valid 1.0.2 -> 1.0.3 upgrade across two simulated installed targets (antigravity + codex)
        #    + dirty-git target skip -> verify both upgraded to 1.0.3 with 0 .pyc files
        rc, out_txt, err_txt = _run_cli(
            [
                "ensure-latest",
                "--target",
                str(ag_target),
                "--target",
                str(cx_target),
                "--target",
                str(dirty_git_target),
                "--api-url",
                mock_api_url,
                "--allow-loopback-test",
                "--cache-file",
                str(cache_file),
                "--backup-root",
                str(backup_root),
                "--force",
                "--json",
            ]
        )
        assert rc == 0, f"Test 4 valid upgrade failed: {err_txt}\n{out_txt}"
        upd_res = json.loads(out_txt)
        assert upd_res["ok"] is True and upd_res["updated"] is True
        assert upd_res["skipped_dirty_git"] is True
        assert len(upd_res["updated_targets"]) == 2

        assert read_skill_version(ag_target, strict=True) == "1.0.3"
        assert read_skill_version(cx_target, strict=True) == "1.0.3"
        assert not (ag_target / "scripts" / "legacy_only_102.py").exists(), "Stale 1.0.2 file must be pruned"
        assert not (cx_target / "scripts" / "legacy_only_102.py").exists(), "Stale 1.0.2 file must be pruned"
        assert find_bytecode_artifacts(ag_target) == []
        assert find_bytecode_artifacts(cx_target) == []

        # Dirty git target MUST remain untouched at 1.0.2 with uncommitted file intact!
        assert read_skill_version(dirty_git_target, strict=True) == "1.0.2"
        assert (dirty_git_target / "contributor_wip.txt").is_file()

        # 5. Test rollback -> verify both targets restored cleanly back to 1.0.2
        rc, out_txt, err_txt = _run_cli(
            [
                "rollback",
                "--backup-root",
                str(backup_root),
                "--json",
            ]
        )
        assert rc == 0, f"Test 5 rollback failed: {err_txt}\n{out_txt}"
        rb_res = json.loads(out_txt)
        assert rb_res["ok"] is True and rb_res["restored"] is True
        assert rb_res["restored_version"] == "1.0.2"
        assert read_skill_version(ag_target, strict=True) == "1.0.2"
        assert read_skill_version(cx_target, strict=True) == "1.0.2"
        assert (ag_target / "scripts" / "legacy_only_102.py").is_file(), "Rollback must restore pruned 1.0.2 file"
        assert (cx_target / "scripts" / "legacy_only_102.py").is_file(), "Rollback must restore pruned 1.0.2 file"
        assert find_bytecode_artifacts(ag_target) == []
        assert find_bytecode_artifacts(cx_target) == []

        print(
            "[PASS] auto_updater.py --self-test passed all 6 E2E suites "
            "(TTL cache, Zip-Slip/symlink reject, broken self-test reject, "
            "multi-target 1.0.2->1.0.3 upgrade + dirty-git skip, atomic rollback, "
            "and SILICONFORGE_AUTO_UPDATE=off/check policies) with 0 bytecode artifacts."
        )
        return 0
    finally:
        if server is not None:
            with contextlib.suppress(Exception):
                server.shutdown()
                server.server_close()
        if server_thread is not None:
            server_thread.join(timeout=2.0)
        if saved_env is None:
            os.environ.pop(ENV_AUTO_UPDATE, None)
        else:
            os.environ[ENV_AUTO_UPDATE] = saved_env
        _rmtree_force(tmp_root)


# ============================================================================
# CLI Argument Parser
# ============================================================================
def _add_shared_cli_flags(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    d_none: Any = argparse.SUPPRESS if suppress_defaults else None
    d_false: Any = argparse.SUPPRESS if suppress_defaults else False
    d_timeout: Any = argparse.SUPPRESS if suppress_defaults else DEFAULT_TIMEOUT_SECONDS
    d_api: Any = argparse.SUPPRESS if suppress_defaults else DEFAULT_API_URL

    parser.add_argument(
        "--policy",
        choices=list(ALLOWED_POLICIES),
        default=d_none,
        help="Update policy override: auto (default), check (report only, never mutate), or off.",
    )
    parser.add_argument(
        "--pin",
        default=d_none,
        help="Pin to an exact semantic version X.Y.Z.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        default=d_false,
        help="Bypass the 6-hour check cache TTL.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=d_timeout,
        help=f"HTTP network timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=d_none,
        help="Explicit target skill directory override (repeatable; skips default discovery).",
    )
    parser.add_argument(
        "--api-url",
        default=d_api,
        help=f"GitHub Releases API endpoint (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--allow-loopback-test",
        action="store_true",
        default=d_false,
        help="Allow http://127.0.0.1 endpoints solely for offline E2E self-testing.",
    )
    parser.add_argument(
        "--allow-dirty-git",
        action="store_true",
        default=d_false,
        help="Allow mutating an explicit --target even if its .git worktree has uncommitted changes.",
    )
    parser.add_argument(
        "--cache-file",
        default=d_none,
        help="Custom path for update_cache.json (default: %%LOCALAPPDATA%%\\SiliconForge\\update_cache.json).",
    )
    parser.add_argument(
        "--backup-root",
        default=d_none,
        help="Custom root directory for atomic backup snapshots and latest_backup.json.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=d_false,
        help="Preview planned update or rollback targets without mutating live files.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=d_false,
        help="Emit structured JSON output to stdout.",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auto_updater.py",
        description=(
            "SiliconForge Fail-Closed Auto-Update & Rollback Engine (v1.0.6). "
            "Respects SILICONFORGE_AUTO_UPDATE=auto|check|off."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run comprehensive offline mock-GitHub E2E security & rollback self-tests and exit.",
    )
    _add_shared_cli_flags(parser, suppress_defaults=False)

    sub_parent = argparse.ArgumentParser(add_help=False)
    _add_shared_cli_flags(sub_parent, suppress_defaults=True)

    sub = parser.add_subparsers(dest="subcommand")
    sub.add_parser(
        "check",
        parents=[sub_parent],
        help="Check for new SiliconForge releases (6h cached TTL, graceful offline fallback).",
    )
    sub.add_parser(
        "update",
        parents=[sub_parent],
        help="Download, stage, verify (--self-test + Zip-Slip gates), back up, and sync installed targets.",
    )
    sub.add_parser(
        "ensure-latest",
        parents=[sub_parent],
        help="Non-blocking session-start check + fail-closed auto-update respecting SILICONFORGE_AUTO_UPDATE.",
    )
    sub.add_parser(
        "rollback",
        parents=[sub_parent],
        help="Atomically restore target(s) from latest_backup.json and verify SKILL.md + --self-test.",
    )
    sub.add_parser(
        "targets",
        parents=[sub_parent],
        help="Inspect discovered SiliconForge installations and .git worktree protection status.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    dispatch = {
        "check": cmd_check,
        "update": cmd_update,
        "ensure-latest": cmd_ensure_latest,
        "rollback": cmd_rollback,
        "targets": cmd_targets,
    }
    fn = dispatch.get(args.subcommand)
    if fn is None:
        parser.print_help()
        return 1

    try:
        return fn(args)
    except (SupplyChainSecurityError, ZipSlipSecurityError, StagedValidationError, RollbackError, AutoUpdateError, ValueError) as exc:
        return _emit_error(str(exc), as_json=bool(getattr(args, "json", False)), exit_code=1)
    except Exception as exc:
        return _emit_error(f"Unexpected updater error: {exc}", as_json=bool(getattr(args, "json", False)), exit_code=1)


if __name__ == "__main__":
    raise SystemExit(main())
