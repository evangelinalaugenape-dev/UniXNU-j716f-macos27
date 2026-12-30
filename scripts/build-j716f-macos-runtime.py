#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""TB-J716F macOS 27.3 (26C5035r) runtime wrapper: upstream boot runtime plus an
opt-out-able "lite UI" visual-effects reduction addon.

Mode (a) --request <path>: forwards the board request to the upstream
scripts/build-boot-runtime.py, then (for target "macos27" with lite_ui enabled)
stages two XML property lists and merges them into a fresh NGPUADD2 addon
(j716f-lite-ui-addon.bin) that is recorded in generated.json:

  Library/Preferences/com.apple.universalaccess.plist
      reduceTransparency + reduceMotion, so loginwindow / WindowServer start
      with reduced transparency and motion from frame 0.
  Library/LaunchAgents/org.unixnu.j716f-lite-ui.plist
      Aqua-session RunAtLoad one-shot agent that applies conservative
      `defaults write` tuning (reduce transparency/motion, no window / Quick
      Look / scroll animations, scale Dock minimize, no Dock expose/launch
      animations, no Finder animations, Siri/assistant UI off, screensaver
      idle disabled). It never stops or restarts any daemon, every command is
      guarded with `|| true`, it writes a per-user one-shot marker so later
      manual System Settings changes stick, and it exits immediately when the
      opt-out marker /private/var/db/.j716f-full-fx exists.

No new Mach-O binaries are added (only XML plists plus the Apple-signed
/bin/sh, /usr/bin/defaults, and /usr/bin/touch), so no trust-cache change is
required.

Mode (b) --self-test [--unixnu <path>]: offline host validation of the plist
payloads and of the NGPUADD2 merge (Windows/Linux/macOS, no Xcode required).
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent

NGPUADD2_MAGIC = b"NGPUADD2"
LAUNCH_AGENT_LABEL = "org.unixnu.j716f-lite-ui"
OPT_OUT_MARKER = "/private/var/db/.j716f-full-fx"
ONE_SHOT_MARKER = "$HOME/.j716f-lite-ui-v1"
UA_PLIST_REL = "Library/Preferences/com.apple.universalaccess.plist"
AGENT_PLIST_REL = "Library/LaunchAgents/org.unixnu.j716f-lite-ui.plist"
LITE_UI_FILES = (UA_PLIST_REL, AGENT_PLIST_REL)
ADDON_NAME = "j716f-lite-ui-addon.bin"
REPORT_NAME = "j716f-lite-ui.json"
SELF_TEST_BANNER = "SELF-TEST PASS: j716f-macos-runtime lite-ui"

# (domain, key, type, value) applied by the one-shot LaunchAgent.
DEFAULTS_WRITES: tuple[tuple[str, str, str, str], ...] = (
    ("com.apple.universalaccess", "reduceTransparency", "-bool", "true"),
    ("com.apple.universalaccess", "reduceMotion", "-bool", "true"),
    ("NSGlobalDomain", "NSAutomaticWindowAnimationsEnabled", "-bool", "false"),
    ("NSGlobalDomain", "NSWindowResizeTime", "-float", "0.001"),
    ("NSGlobalDomain", "QLPanelAnimationDuration", "-float", "0"),
    ("NSGlobalDomain", "NSScrollAnimationEnabled", "-bool", "false"),
    ("com.apple.dock", "launchanim", "-bool", "false"),
    ("com.apple.dock", "expose-animation-duration", "-float", "0"),
    ("com.apple.dock", "autohide-time-modifier", "-float", "0"),
    ("com.apple.dock", "mineffect", "-string", "scale"),
    ("com.apple.finder", "DisableAllAnimations", "-bool", "true"),
    ("com.apple.assistant.support", "Assistant Enabled", "-bool", "false"),
    ("com.apple.Siri", "StatusMenuVisible", "-bool", "false"),
    ("com.apple.screensaver", "idleTime", "-int", "0"),
)


def require(cond: bool, why: str) -> None:
    if not cond:
        raise SystemExit(f"build-j716f-macos-runtime: {why}")


# ---------------------------------------------------------------------------
# plist payloads
# ---------------------------------------------------------------------------
def build_launch_agent_script() -> str:
    """One-shot, never-failing shell body for the Aqua LaunchAgent."""
    lines = [
        "#!/bin/sh",
        "# org.unixnu.j716f-lite-ui: one-shot reduced transparency/motion profile for",
        "# TB-J716F CPU GOP + 6 GiB RAM macOS 27.3. Applies preferences only; never",
        "# stops, restarts, or signals any daemon.",
        f"[ -e {OPT_OUT_MARKER} ] && exit 0",
        f'[ -e "{ONE_SHOT_MARKER}" ] && exit 0',
    ]
    for domain, key, kind, value in DEFAULTS_WRITES:
        lines.append(f'/usr/bin/defaults write "{domain}" "{key}" {kind} {value} || true')
    lines.append(f'/usr/bin/touch "{ONE_SHOT_MARKER}" >/dev/null 2>&1 || true')
    lines.append("exit 0")
    return "\n".join(lines) + "\n"


def universalaccess_plist_bytes() -> bytes:
    payload = {"reduceTransparency": True, "reduceMotion": True}
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def launch_agent_plist_bytes() -> bytes:
    payload = {
        "Label": LAUNCH_AGENT_LABEL,
        "LimitLoadToSessionType": "Aqua",
        "RunAtLoad": True,
        "ProgramArguments": ["/bin/sh", "-c", build_launch_agent_script()],
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def stage_lite_ui(stage_dir: Path) -> list[str]:
    """Write both XML plists into stage_dir and return their relative paths."""
    files = {
        UA_PLIST_REL: universalaccess_plist_bytes(),
        AGENT_PLIST_REL: launch_agent_plist_bytes(),
    }
    for rel, blob in files.items():
        dest = stage_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
    return sorted(files)


# ---------------------------------------------------------------------------
# NGPUADD2 container helpers (byte-compatible with upstream gpuaddon.bin)
# ---------------------------------------------------------------------------
def pad8(data: bytes) -> bytes:
    return data + bytes(-len(data) % 8)


def unpack_ngpuadd2(blob: bytes) -> list[tuple[str, int, bytes]]:
    if len(blob) < 24 or blob[:8] != NGPUADD2_MAGIC:
        raise ValueError("Invalid NGPUADD2 magic")
    count, _reserved, total = struct.unpack_from("<IIQ", blob, 8)
    if total != len(blob):
        raise ValueError(f"NGPUADD2 size mismatch: header={total} actual={len(blob)}")
    at = 24
    entries: list[tuple[str, int, bytes]] = []
    for _ in range(count):
        if at + 24 > len(blob):
            raise ValueError("Truncated NGPUADD2 entry header")
        name_bytes, mode, size, packed = struct.unpack_from("<IIQQ", blob, at)
        at += 24
        if name_bytes == 0 or at + ((name_bytes + 7) & ~7) > len(blob):
            raise ValueError("Truncated NGPUADD2 entry name")
        name = blob[at : at + name_bytes - 1].decode("utf-8")
        at += (name_bytes + 7) & ~7
        raw = zlib.decompress(blob[at : at + packed])
        if len(raw) != size:
            raise ValueError(f"Decompressed size mismatch for {name}")
        at += (packed + 7) & ~7
        entries.append((name, mode, raw))
    if at != len(blob):
        raise ValueError("Trailing bytes in NGPUADD2")
    return entries


def pack_ngpuadd2(entries: list[tuple[str, int, bytes]]) -> bytes:
    body = bytearray()
    for name, mode, data in entries:
        enc = name.encode("utf-8") + b"\0"
        if len(enc) > 160 or name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"Bad NGPUADD2 path: {name}")
        packed = zlib.compress(data, 9)
        body += struct.pack("<IIQQ", len(enc), mode, len(data), len(packed))
        body += pad8(enc)
        body += pad8(packed)
    return NGPUADD2_MAGIC + struct.pack("<IIQ", len(entries), 0, 24 + len(body)) + bytes(body)


def _adder_candidates(
    adder: Path, base: Path | None, stage_dir: Path, dest: Path
) -> list[list[str]]:
    candidates: list[list[str]] = []
    if base is not None:
        # Upstream UniXNU scripts/addon-add-dir.py positional contract:
        #   addon-add-dir.py IN.bin OUT.bin PREFIX DIR [PREFIX DIR ...]
        prefs_dir = stage_dir / "Library" / "Preferences"
        agents_dir = stage_dir / "Library" / "LaunchAgents"
        if prefs_dir.is_dir() and agents_dir.is_dir():
            candidates.append(
                [
                    str(base),
                    str(dest),
                    "Library/Preferences",
                    str(prefs_dir),
                    "Library/LaunchAgents",
                    str(agents_dir),
                ]
            )
    return candidates


def merge_addon_dir(
    stage_dir: Path,
    base_addon: Path | None,
    dest: Path,
    adder: Path | None,
) -> str:
    """Merge the staged lite-UI plists into a new NGPUADD2 addon at dest.

    Prefers the upstream scripts/addon-add-dir.py helper when it is available
    and produces a container holding every base entry plus both plists, and
    otherwise falls back to the built-in byte-compatible NGPUADD2 merge. Both
    paths are deterministic and always write `dest`.
    """
    staged = [
        (rel, 0o644, (stage_dir / rel).read_bytes())
        for rel in LITE_UI_FILES
        if (stage_dir / rel).is_file()
    ]
    require(len(staged) == len(LITE_UI_FILES), "lite-UI staging is incomplete")
    base_entries: list[tuple[str, int, bytes]] = []
    if base_addon is not None and base_addon.is_file():
        base_entries = unpack_ngpuadd2(base_addon.read_bytes())
    required = {name for name, _mode, _data in base_entries} | {name for name, _, _ in staged}

    if adder is not None and adder.is_file():
        for argv in _adder_candidates(adder, base_addon, stage_dir, dest):
            if dest.exists():
                dest.unlink()
            try:
                proc = subprocess.run(
                    [sys.executable, str(adder), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError:
                continue
            if proc.returncode != 0 or not dest.is_file():
                continue
            try:
                names = {name for name, _mode, _data in unpack_ngpuadd2(dest.read_bytes())}
            except ValueError:
                continue
            if required <= names:
                return str(adder)

    staged_names = {name for name, _mode, _data in staged}
    merged = [entry for entry in base_entries if entry[0] not in staged_names] + staged
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(pack_ngpuadd2(merged))
    return "builtin-ngpuadd2"


def write_report(
    out: Path, enabled: bool, final_addon: Path | None, merge_tool: str | None
) -> Path:
    report = {
        "enabled": enabled,
        "opt_out_marker": OPT_OUT_MARKER,
        "files": list(LITE_UI_FILES),
        "addon": str(final_addon) if final_addon is not None else None,
        "merge_tool": merge_tool,
    }
    path = out / REPORT_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# mode (a): --request
# ---------------------------------------------------------------------------
def handle_request(request_path: Path) -> int:
    request = json.loads(request_path.read_text(encoding="utf-8"))
    tree = Path(request["tree"])
    out = Path(request["output"])
    upstream_tool = tree / "scripts" / "build-boot-runtime.py"
    require(upstream_tool.is_file(), f"missing upstream runtime builder: {upstream_tool}")
    subprocess.run(
        [sys.executable, str(upstream_tool), "--request", str(request_path)],
        check=True,
    )

    generated_path = out / "generated.json"
    require(generated_path.is_file(), f"missing upstream runtime report: {generated_path}")
    generated = json.loads(generated_path.read_text(encoding="utf-8"))

    if request.get("target") != "macos27" or not request.get("lite_ui", True):
        print("j716f-macos-runtime: lite_ui not requested; upstream runtime left unchanged")
        return 0

    base_addon: Path | None = None
    raw_addon = generated.get("gpu_addon")
    if raw_addon:
        candidate = Path(raw_addon)
        if candidate.is_file():
            base_addon = candidate

    adder = tree / "scripts" / "addon-add-dir.py"
    final_addon = out / ADDON_NAME
    with tempfile.TemporaryDirectory(prefix="j716f-lite-ui-") as tmp:
        stage_dir = Path(tmp)
        staged = stage_lite_ui(stage_dir)
        require(
            sorted(staged) == sorted(LITE_UI_FILES),
            f"unexpected staged lite-UI files: {staged}",
        )
        merge_tool = merge_addon_dir(
            stage_dir, base_addon, final_addon, adder if adder.is_file() else None
        )

    require(final_addon.is_file(), f"lite-UI addon was not written: {final_addon}")
    names = {name for name, _mode, _data in unpack_ngpuadd2(final_addon.read_bytes())}
    require(
        all(rel in names for rel in LITE_UI_FILES),
        f"lite-UI addon is missing staged plists: {sorted(names)}",
    )

    generated["gpu_addon"] = str(final_addon)
    generated_path.write_text(json.dumps(generated, indent=2) + "\n", encoding="utf-8")
    report_path = write_report(out, True, final_addon, merge_tool)
    print(
        f"j716f-macos-runtime: lite_ui enabled ({len(DEFAULTS_WRITES)} defaults, "
        f"base_addon={base_addon}, merge={merge_tool}, addon={final_addon}, "
        f"report={report_path})"
    )
    return 0


# ---------------------------------------------------------------------------
# mode (b): --self-test
# ---------------------------------------------------------------------------
def _self_test_adder(unixnu_dir: Path | None) -> Path | None:
    if unixnu_dir is not None:
        candidate = unixnu_dir / "scripts" / "addon-add-dir.py"
        return candidate if candidate.is_file() else None
    candidate = ROOT.parent / "UniXNU" / "scripts" / "addon-add-dir.py"
    return candidate if candidate.is_file() else None


def _check_plists(stage_dir: Path) -> None:
    ua_raw = (stage_dir / UA_PLIST_REL).read_bytes()
    require(ua_raw.startswith(b"<?xml"), "com.apple.universalaccess.plist must be XML")
    ua = plistlib.loads(ua_raw)
    require(
        ua == {"reduceTransparency": True, "reduceMotion": True},
        f"unexpected universalaccess payload: {ua}",
    )

    agent_raw = (stage_dir / AGENT_PLIST_REL).read_bytes()
    require(agent_raw.startswith(b"<?xml"), "lite-UI LaunchAgent must be XML")
    agent = plistlib.loads(agent_raw)
    require(agent.get("Label") == LAUNCH_AGENT_LABEL, f"unexpected Label: {agent.get('Label')}")
    require(agent.get("LimitLoadToSessionType") == "Aqua", "agent must be Aqua-session only")
    require(agent.get("RunAtLoad") is True, "agent must RunAtLoad")
    argv = agent.get("ProgramArguments")
    require(
        isinstance(argv, list) and len(argv) == 3 and argv[0] == "/bin/sh" and argv[1] == "-c",
        f"unexpected ProgramArguments: {argv}",
    )
    script = argv[2]
    require(script.startswith("#!/bin/sh\n"), "agent script must start with #!/bin/sh")
    require("set -e" not in script, "agent script must never abort early")
    require(script.rstrip().endswith("exit 0"), "agent script must end with exit 0")
    require(OPT_OUT_MARKER in script, f"agent script missing opt-out marker {OPT_OUT_MARKER}")
    require(ONE_SHOT_MARKER in script, f"agent script missing one-shot marker {ONE_SHOT_MARKER}")
    forbidden = "kill" + "all"
    require(forbidden not in script, "agent script must never stop daemons")
    require(forbidden not in agent_raw.decode("utf-8"), "agent plist must never stop daemons")
    for domain, key, kind, value in DEFAULTS_WRITES:
        line = f'/usr/bin/defaults write "{domain}" "{key}" {kind} {value} || true'
        require(line in script, f"agent script missing defaults write: {line}")
    for raw_line in script.splitlines():
        require(
            "defaults write" not in raw_line or raw_line.endswith("|| true"),
            f"unguarded defaults write: {raw_line}",
        )


def run_self_test(unixnu_dir: Path | None) -> int:
    """Offline host validation (Windows/Linux/macOS, no Xcode required)."""
    adder = _self_test_adder(unixnu_dir)

    with tempfile.TemporaryDirectory(prefix="j716f-lite-ui-selftest-") as tmp:
        work = Path(tmp)
        stage_dir = work / "stage"
        staged = stage_lite_ui(stage_dir)
        require(sorted(staged) == sorted(LITE_UI_FILES), f"unexpected staged files: {staged}")
        _check_plists(stage_dir)

        # Minimal synthetic upstream gpuaddon.bin (zero entries, 24-byte header).
        base_addon = work / "base.bin"
        base_addon.write_bytes(NGPUADD2_MAGIC + struct.pack("<IIQ", 0, 0, 24))
        require(unpack_ngpuadd2(base_addon.read_bytes()) == [], "empty NGPUADD2 base must parse")

        dest = work / ADDON_NAME
        merge_tool = merge_addon_dir(stage_dir, base_addon, dest, adder)
        entries = unpack_ngpuadd2(dest.read_bytes())
        by_name = {name: (mode, data) for name, mode, data in entries}
        require(
            sorted(by_name) == sorted(LITE_UI_FILES),
            f"merged addon entries mismatch: {sorted(by_name)}",
        )
        for rel in LITE_UI_FILES:
            mode, data = by_name[rel]
            valid_modes = (0o644, 0o755) if os.name == "nt" else (0o644,)
            require(mode in valid_modes, f"{rel}: expected mode {valid_modes}, got {mode:#o}")
            require(data.startswith(b"<?xml"), f"{rel}: payload is not an XML plist")
            parsed = plistlib.loads(data)
            require(isinstance(parsed, dict) and parsed, f"{rel}: payload is not a plist dict")
        require(
            plistlib.loads(by_name[UA_PLIST_REL][1])["reduceTransparency"] is True,
            "merged universalaccess plist lost reduceTransparency",
        )
        require(
            plistlib.loads(by_name[AGENT_PLIST_REL][1])["Label"] == LAUNCH_AGENT_LABEL,
            "merged LaunchAgent plist lost its Label",
        )
        print(
            f"self-test: merged {ADDON_NAME} ({dest.stat().st_size} B, "
            f"merge={merge_tool}, addon_helper={adder is not None})"
        )

        # Base entries must survive the merge and re-merges must be idempotent.
        preserved_base = work / "with_gpu.bin"
        preserved_base.write_bytes(
            pack_ngpuadd2([("addons/NativeAdrenoMetal.primelist", 0o644, b"primelist\n")])
        )
        merged_with_gpu = work / "merged_with_gpu.bin"
        merge_addon_dir(stage_dir, preserved_base, merged_with_gpu, adder)
        names = {name for name, _mode, _data in unpack_ngpuadd2(merged_with_gpu.read_bytes())}
        require(
            "addons/NativeAdrenoMetal.primelist" in names,
            f"merge dropped upstream addon entries: {sorted(names)}",
        )
        require(
            all(rel in names for rel in LITE_UI_FILES),
            f"merge with base addon is missing lite-UI plists: {sorted(names)}",
        )

        again = work / "merged_again.bin"
        merge_addon_dir(stage_dir, merged_with_gpu, again, adder)
        re_entries = unpack_ngpuadd2(again.read_bytes())
        require(
            len(re_entries) == len(names) == len(set(name for name, _, _ in re_entries)),
            f"re-merge duplicated entries: {sorted(name for name, _, _ in re_entries)}",
        )
        print(f"self-test: base entry preserved, re-merge idempotent ({len(names)} entries)")

    print(SELF_TEST_BANNER)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--request", type=Path, default=None)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--unixnu", type=Path, default=None)
    cli_args, _ = parser.parse_known_args()

    if cli_args.self_test:
        return run_self_test(cli_args.unixnu)
    require(cli_args.request is not None, "expected --request <path> or --self-test")
    return handle_request(cli_args.request)


if __name__ == "__main__":
    sys.exit(main())
