#!/usr/bin/env python3
# STATUS: DIAMANT VGT SUPREME
"""Validate GitHub release/CI contracts (F-25, G-SC-10, G-SC-11, G-SC-14).

Fails closed on: unpinned actions/containers, over-broad permissions,
pull_request_target, direct interpolation of workflow inputs into shell, version
drift (hardcoded/v4 labels), missing permanent supply-chain/SCA gates, and a
privileged self-hosted qualification workflow without environment/branch
protection.
"""

from __future__ import annotations

from pathlib import Path
import re


def fail(message: str) -> None:
    raise SystemExit(f"GitHub release validation failed: {message}")


root = Path(__file__).resolve().parent.parent
workflows = sorted((root / ".github" / "workflows").glob("*.yml"))
if not workflows:
    fail("no workflows found")

action_pattern = re.compile(r"^\s*- uses:\s*[^\s@]+@([0-9a-f]{40})(?:\s+#.*)?$", re.MULTILINE)
uses_line = re.compile(r"^\s*- uses:\s*(\S+)", re.MULTILINE)
image_line = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)


def checkout_steps(text: str):
    """Yield (line_number, step_block) for every actions/checkout step."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)-\s+uses:\s*actions/checkout@", line)
        if not match:
            continue
        indent = len(match.group(1))
        block = [line]
        for follow in lines[index + 1:]:
            if follow.strip() and len(follow) - len(follow.lstrip()) <= indent:
                break
            block.append(follow)
        yield index + 1, "\n".join(block)


for workflow in workflows:
    name = workflow.read_text(encoding="utf-8")
    if "pull_request_target:" in name:
        fail(f"privileged pull_request_target trigger in {workflow.name}")
    for line in name.splitlines():
        use_match = re.match(r"^\s*- uses:\s*(\S+)", line)
        if not use_match:
            continue
        use = use_match.group(1)
        if not re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", use):
            fail(f"unpinned action in {workflow.name}: {use}")
        if not re.search(r"\s+#\s*v\S+", line):
            fail(f"pinned action without '# vX' comment in {workflow.name}: {use}")
    # GF-006 (Welle 7): no checkout step may leave the job token in .git/config.
    for line_number, block in checkout_steps(name):
        if "persist-credentials: false" not in block:
            fail(f"actions/checkout without persist-credentials: false in {workflow.name}:{line_number}")
    # GF-006: never pipe a remote installer into a shell, and never let a new
    # run cancel an in-flight security/release gate.
    if re.search(r"\bcurl\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", name):
        fail(f"unverified remote script piped to a shell in {workflow.name}")
    if "sh.rustup.rs" in name:
        fail(f"unpinned rustup installer in {workflow.name}")
    if re.search(r"(?m)^\s*cancel-in-progress:\s*true\b", name):
        fail(f"security/release gate may cancel an in-flight run in {workflow.name}")
    for image in image_line.findall(name):
        if not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", image):
            fail(f"unpinned container in {workflow.name}: {image}")
    if "permissions:\n  contents: read" not in name:
        fail(f"least-privilege permissions missing in {workflow.name}")
    if re.search(r"run:\s*[^\n]*\$\{\{\s*inputs\.", name):
        fail(f"workflow input interpolated directly into shell in {workflow.name}")
    if re.search(r"(?i)(beta v4|\bv4_4\.4\.1\b|publish_release_4)", name):
        fail(f"stale v4 release-channel label in {workflow.name} (G-SC-11)")

ci_path = root / ".github" / "workflows" / "ci.yml"
ci = ci_path.read_text(encoding="utf-8")
for anchor in (
    "supply-chain-gate",
    "make test-race",
    "make fuzz-smoke",
    "scripts/package-artifacts.sh",
    "scripts/sca-gate.sh --strict",
    "scripts/tests/check_installer_templates.sh",
    "scripts/tests/key_rotation_rehearsal.sh",
    "scripts/tests/tag_signing_rehearsal.sh",
    "scripts/tests/go_manifest_crosscheck.sh",
    "release-index.signed.json",
    "release-manifest.signed.json",
    "build-provenance.json",
    "sbom.spdx.json",
    "ubuntu@sha256:",
    "fedora@sha256:",
    "archlinux/archlinux@sha256:",
    "opensuse/tumbleweed@sha256:",
):
    if anchor not in ci:
        fail(f"CI release gate missing: {anchor}")
if "PRODUCT_VERSION:" in ci:
    fail("hardcoded PRODUCT_VERSION env reintroduces version drift (derive from VERSION)")
if "VERSION=$(tr -d" not in ci:
    fail("CI does not derive the product version from the VERSION file")
if "ephemeral CI rehearsal key" not in ci:
    fail("release pipeline CI rehearsal does not clearly mark test-signed artifacts")
if ci.count("run: bash scripts/checksec-gate.sh --no-build") < 2:
    fail(
        "CI must run the GF-009 ELF hardening gate (scripts/checksec-gate.sh --no-build) "
        "both after the test build and on the release binaries"
    )
if "checksec=2.6.0-2" not in ci:
    fail("CI does not pin checksec=2.6.0-2 for the ELF hardening gate")
if "cancel-in-progress: false" not in ci:
    fail("CI concurrency must not cancel in-flight security/release gates")
if not re.search(
    r"static\.rust-lang\.org/rustup/archive/(?:\$\{RUSTUP_INIT_VERSION\}|[0-9]+\.[0-9]+\.[0-9]+)/x86_64-unknown-linux-gnu/rustup-init",
    ci,
):
    fail("CI does not install rustup-init from the versioned archive URL (GF-006)")
if not re.search(r"^\s*RUSTUP_INIT_SHA256:\s*['\"]?[0-9a-f]{64}['\"]?\s*$", ci, re.MULTILINE):
    fail("CI rustup-init SHA-256 pin is missing (GF-006)")
if "sha256sum --check" not in ci:
    fail("CI does not verify the pinned rustup-init checksum (GF-006)")
if "--no-modify-path" not in ci:
    fail("CI rustup-init must not modify the runner profile (GF-006)")

host = (root / ".github" / "workflows" / "linux-host-qualification.yml").read_text(encoding="utf-8")
for anchor in (
    "validate-installed-linux-host.sh",
    "gedefense-kernel-test",
    "environment: privileged-linux-host",
    "if: github.ref == 'refs/heads/main'",
    "persist-credentials: false",
    "^[A-Za-z0-9_.:-]{1,32}$",
):
    if anchor not in host:
        fail(f"privileged concrete-host gate hardening missing: {anchor}")

required_files = (
    "scripts/vgt_release_security.py",
    "scripts/release-tool.py",
    "scripts/render-installer-header.py",
    "scripts/sca-gate.sh",
    "scripts/checksec-gate.sh",
    "scripts/tests/check_installer_templates.sh",
    "scripts/tests/key_rotation_rehearsal.sh",
    "scripts/tests/tag_signing_rehearsal.sh",
    "scripts/tests/verify_rendered_installer.py",
)
for relative in required_files:
    if not (root / relative).is_file():
        fail(f"release-security tooling missing: {relative}")

if list((root / "scripts").glob("publish_release_4*.py")):
    fail("stale v4 publish scripts are still present (G-SC-11)")

print(f"GitHub release contracts: PASS ({len(workflows)} workflows)")
