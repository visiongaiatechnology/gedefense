#!/usr/bin/env python3
# STATUS: DIAMANT VGT SUPREME
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

# The panel preflight is a read-only diagnosis: the Go module
# control/panel_preflight_linux.go inspects a hosting panel's boot layout and the
# web-server stop path without changing anything. This validation keeps the repo
# contract of that module pinned and prints what the preflight would observe on
# the current host. The host part is diagnostic only: a panel installation is not
# a validation failure, and nothing here executes a shell command.

# (name, install roots) mirrored from panelPreflightPanels in the Go module.
PANEL_INSTALL_ROOTS = {
    "aaPanel": ("www/server/panel",),
    "Plesk": ("usr/local/psa", "opt/psa"),
    "cPanel": ("usr/local/cpanel",),
    "DirectAdmin": ("usr/local/directadmin",),
    "HestiaCP": ("usr/local/hestia",),
    "CyberPanel": ("usr/local/CyberCP",),
    "CloudPanel": ("home/clp",),
    "KeyHelp": ("opt/keyhelp",),
    "ISPConfig": ("usr/local/ispconfig",),
}
PANEL_WARNING_KINDS = (
    "panel.unit_conflict",
    "panel.httpd_stop_race",
    "panel.titan_untrusted_binary",
)
PANEL_UNIT_CONFLICT_FIX = "update-rc.d -f bt remove"
PANEL_RC2_DIR = "/etc/rc2.d"
PANEL_SYSTEMD_WANTS = "/etc/systemd/system/multi-user.target.wants/btpanel.service"
PANEL_HTTPD_SCRIPT = "/etc/init.d/httpd"
PANEL_HTTPD_MAX_BYTES = 256 * 1024
PANEL_HTTPD_MAX_STOP_LINES = 48
PANEL_RC2_MAX_ENTRIES = 512
DEPLOY_MAX_SHOWN = 10


def fail(message: str) -> None:
    raise SystemExit(f"universal Linux integration validation failed: {message}")


def panel_preflight_contract(root: Path) -> None:
    """Pin the read-only contract of the panel preflight source and tests."""
    source_path = root / "control" / "panel_preflight_linux.go"
    if not source_path.is_file():
        fail("panel preflight module is missing")
    source = source_path.read_text(encoding="utf-8")
    if "//go:build linux" not in source:
        fail("panel preflight is not Linux-only")
    for kind in PANEL_WARNING_KINDS:
        if f'"{kind}"' not in source:
            fail(f"panel preflight event kind missing: {kind}")
    if PANEL_UNIT_CONFLICT_FIX not in source:
        fail("panel preflight does not name the canonical aaPanel fix")
    if "panelPreflightAt(root string)" not in source:
        fail("panel preflight lost its test root parameter")
    for forbidden in ("os/exec", "exec.Command", "syscall.Exec", "os.StartProcess"):
        if forbidden in source:
            fail(f"panel preflight must not execute anything: {forbidden}")
    # Detection is allowed on the fixed install roots only - never on a web root.
    found = re.findall(r'Name:\s*"([^"]+)",\s*Paths:\s*\[\]string\{([^}]*)\}', source)
    if not found:
        fail("panel preflight detection list is unreadable")
    allowed = {relative for relatives in PANEL_INSTALL_ROOTS.values() for relative in relatives}
    listed = {}
    for name, raw_paths in found:
        paths = re.findall(r'"([^"]+)"', raw_paths)
        if not paths:
            fail(f"panel preflight entry {name} has no path")
        for relative in paths:
            if relative not in allowed:
                fail(f"panel preflight inspects a non-install-root path: {relative}")
            if relative.startswith("/") and relative != "/":
                fail(f"panel preflight path must stay relative to the host root: {relative}")
        listed[name] = tuple(paths)
    if listed != {name: roots for name, roots in PANEL_INSTALL_ROOTS.items()}:
        fail("panel preflight detection list drifted from the mirrored roots")
    if not (root / "control" / "panel_preflight_test.go").is_file():
        fail("panel preflight tests are missing")


def panel_preflight_host_diagnostics() -> list[str]:
    """Read-only host diagnosis: fixed roots, Lstat only, bounded file read."""
    detected = []
    for name, relatives in PANEL_INSTALL_ROOTS.items():
        for relative in relatives:
            try:
                info = os.lstat("/" + relative)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                detected.append(name)
                break
    lines = []
    if detected:
        lines.append(f"panel preflight: detected panel(s): {', '.join(detected)} (read-only host context)")
    else:
        lines.append("panel preflight: no hosting panel detected")

    if _panel_lstat(PANEL_SYSTEMD_WANTS) is not None:
        rc2_link = _panel_rc2_boot_link()
        if rc2_link is not None:
            lines.append(
                f"panel preflight: aaPanel dual boot: {rc2_link} and btpanel.service are both enabled "
                f"- fix: {PANEL_UNIT_CONFLICT_FIX}")

    stop_race = _panel_httpd_stop_race()
    if stop_race is not None:
        lines.append(
            f"panel preflight: {stop_race} stops the web server without waiting for the socket; "
            "an unattended-upgrade/needrestart restart can race the port (diagnostic only, the control plane reports the event)")
    return lines


def _panel_lstat(path: str):
    try:
        return os.lstat(path)
    except OSError:
        return None


def _panel_rc2_boot_link() -> str | None:
    try:
        entries = os.listdir(PANEL_RC2_DIR)
    except OSError:
        return None
    for name in sorted(entries)[:PANEL_RC2_MAX_ENTRIES]:
        if re.fullmatch(r"S[0-9]*bt", name):
            return f"{PANEL_RC2_DIR}/{name}"
    return None


def _panel_httpd_stop_race() -> str | None:
    info = _panel_lstat(PANEL_HTTPD_SCRIPT)
    if info is None or not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > PANEL_HTTPD_MAX_BYTES:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(PANEL_HTTPD_SCRIPT, flags)
    except OSError:
        return None
    try:
        raw = os.read(descriptor, PANEL_HTTPD_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > PANEL_HTTPD_MAX_BYTES:
        return None
    if not _panel_httpd_stop_race_in_script(raw.decode("utf-8", errors="replace")):
        return None
    return PANEL_HTTPD_SCRIPT


def _panel_httpd_stop_race_in_script(script: str) -> bool:
    """Mirror of the Go heuristic: a direct stop without a wait in the arm."""
    block = _panel_httpd_stop_block(script)
    if block is None or not re.search(r"\b(?:kill|apachectl|httpd|systemctl|service)\b", block):
        return False
    if re.search(r"(?:\bsleep\b|\bwait\b|\bwhile\b|\buntil\b|\bkill\s+-0\b|\bsystemctl\b|\bservice\b)", block):
        return False
    return True


def _panel_httpd_stop_block(script: str) -> str | None:
    lines = script.split("\n")
    for index, line in enumerate(lines):
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        end = trimmed.find(")")
        if end < 0:
            continue
        if trimmed[end + 1:].strip().startswith("{"):
            continue  # shell function definition, not a case arm
        pattern = trimmed[:end].replace('"', "").replace("'", "")
        if not any(candidate.strip() == "stop" for candidate in pattern.split("|")):
            continue
        block = []
        rest = trimmed[end + 1:].strip()
        if rest:
            block.append(rest.split(";;", 1)[0])
        for following in lines[index + 1: index + 1 + PANEL_HTTPD_MAX_STOP_LINES]:
            following_trimmed = following.strip()
            if following_trimmed == "esac" or following_trimmed.startswith(";;"):
                break
            block.append(following)
        return "\n".join(block)
    return None


def deploy_visibility(root: Path) -> str | None:
    deploy = root / "deploy"
    if not deploy.is_dir():
        return None
    try:
        with os.scandir(deploy) as entries:
            names = sorted(entry.name for entry in entries)
    except OSError:
        return "deploy/: present, unreadable (read-only visibility only)"
    shown = ", ".join(names[:DEPLOY_MAX_SHOWN])
    if len(names) > DEPLOY_MAX_SHOWN:
        shown += f", ... (+{len(names) - DEPLOY_MAX_SHOWN})"
    return f"deploy/: present (read-only visibility, {len(names)} entries): {shown or 'empty'}"


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    integration = root / "integration" / "linux"
    required = {
        "gedefense-app",
        "gedefense-ensure-ready",
        "gedefense.desktop",
        "org.vgt.gedefense.policy",
        "README.md",
    }
    missing = sorted(name for name in required if not (integration / name).is_file())
    if missing:
        fail(f"missing files: {', '.join(missing)}")

    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        fail(f"unexpected version: {version}")

    contract = json.loads((root / "integration" / "astraeaos" / "contract.json").read_text(encoding="utf-8"))
    if contract.get("gedefense_version") != version:
        fail("AstraeaOS contract version drift")
    if contract.get("universal_linux_integration") != "implemented-v2-systemd-polkit-desktop":
        fail("universal integration capability is not declared")
    if set(contract.get("supported_package_managers", [])) != {"apt", "dnf", "yum", "pacman", "zypper"}:
        fail("package-manager coverage drift")

    ET.parse(integration / "org.vgt.gedefense.policy")
    desktop = (integration / "gedefense.desktop").read_text(encoding="utf-8")
    for anchor in ("[Desktop Entry]", "Exec=gedefense-app", "Terminal=false", "Categories=System;Security;"):
        if anchor not in desktop:
            fail(f"desktop contract missing: {anchor}")

    launcher = (integration / "gedefense-app").read_text(encoding="utf-8")
    for anchor in ("--ignore-certificate-errors-spki-list", "--cacert", "pkexec", "https://127.0.0.1:9843/"):
        if anchor not in launcher:
            fail(f"launcher security contract missing: {anchor}")

    installer = (root / "scripts" / "oneclick-installer-header.sh").read_text(encoding="utf-8")
    for anchor in ("have apt-get", "have dnf", "have yum", "have pacman", "have zypper", "install_linux_integration"):
        if anchor not in installer:
            fail(f"installer integration missing: {anchor}")

    panel_preflight_contract(root)
    for line in panel_preflight_host_diagnostics():
        print(line)
    visibility = deploy_visibility(root)
    if visibility is not None:
        print(visibility)

    print(f"GeDefense {version} universal Linux integration: PASS")


if __name__ == "__main__":
    main()
