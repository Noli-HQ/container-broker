#!/usr/bin/env python3
"""Deterministic release builder, verifier, publisher, pruner, and dependency auditor for container-broker.

Python 3.10+ standard library only.

Subcommands:
  build [--dry-run] [--out dist] [--channel ...] [--tag ...] [--version ...]
                                     Build pure-Go CGO_ENABLED=0 release archives (5 for canary,
                                     8 for nightly/stable/dry-run), manifest.json, and SHA256SUMS.txt.
  verify [--dir dist] [--expected-channel ...] [--expected-version ...]
         [--expected-tag ...] [--expected-commit ...]
                                     Independently verify SHA256SUMS.txt, manifest.json,
                                     archive integrity, binary headers, and notices.
  deps-check                         Audit `go list -deps` across all targets against the
                                     strict minimal-dependency allowlist.
  validate-tag [--channel ...] <tag> Validate a release tag for stable (vX.Y.Z[-pre][+build])
                                     or prerelease tracks (canary/nightly).
  prerelease-id                      Compute and validate a prerelease version and tag.
  publish-prerelease                 Verify dist/, enforce tag provenance, and atomically publish
                                     a GitHub prerelease without touching /releases/latest.
  prune                              Keep the newest N prereleases for a single prerelease track
                                     (canary or nightly) and reconcile stale drafts and orphan tags.
"""

import argparse
import base64
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "Noli-HQ/container-broker"
MODULE_PATH = "github.com/Noli-HQ/container-broker"
DRY_RUN_VERSION = "0.0.0-dry-run"
DEFAULT_PRERELEASE_BASE = "0.0.0"

PRERELEASE_CHANNELS = ("canary", "nightly")
ALL_CHANNELS = ("stable", "nightly", "canary", "dry-run")

TAG_RE = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
PRERELEASE_BASE_RE = re.compile(r"0\.0\.(0|[1-9][0-9]*)\Z")
DATE_RE = re.compile(r"[1-9][0-9]{7}\Z")
RUN_NUMBER_RE = re.compile(r"[1-9][0-9]*\Z")
PRERELEASE_VERSION_RE = re.compile(
    r"(0)\.(0)\.(0|[1-9][0-9]*)-(canary|nightly)\.([1-9][0-9]{7})\.([1-9][0-9]*)\Z"
)
PRERELEASE_TAG_RE = re.compile(
    r"(canary|nightly)-((0)\.(0)\.(0|[1-9][0-9]*)-(canary|nightly)\.([1-9][0-9]{7})\.([1-9][0-9]*))\Z"
)
REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
NOTICE_RE = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors)([._-].*)?$", re.I)
HTTP_STATUS_RE = re.compile(r"^HTTP/[0-9.]+ ([0-9]{3})\b")

# All 8 pure-Go CGO_ENABLED=0 release targets (6 host brokers + 2 static Linux container bridges).
ARTIFACTS = (
    {"id": "noli-container-broker-darwin-arm64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "darwin-arm64", "goos": "darwin", "goarch": "arm64"},
    {"id": "noli-container-broker-darwin-amd64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "darwin-amd64", "goos": "darwin", "goarch": "amd64"},
    {"id": "noli-container-broker-linux-arm64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "linux-arm64", "goos": "linux", "goarch": "arm64"},
    {"id": "noli-container-broker-linux-amd64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "linux-amd64", "goos": "linux", "goarch": "amd64"},
    {"id": "noli-container-broker-windows-arm64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "windows-arm64", "goos": "windows", "goarch": "arm64"},
    {"id": "noli-container-broker-windows-amd64", "binary": "noli-container-broker", "pkg": "./cmd/noli-container-broker", "target": "windows-amd64", "goos": "windows", "goarch": "amd64"},
    {"id": "noli-bridge-linux-arm64", "binary": "noli-bridge", "pkg": "./cmd/noli-bridge", "target": "linux-arm64", "goos": "linux", "goarch": "arm64"},
    {"id": "noli-bridge-linux-amd64", "binary": "noli-bridge", "pkg": "./cmd/noli-bridge", "target": "linux-amd64", "goos": "linux", "goarch": "amd64"},
)

# Canary builds only the 3 primary host targets + both static Linux container bridges.
CANARY_ARTIFACT_IDS = frozenset({
    "noli-container-broker-darwin-arm64",
    "noli-container-broker-linux-amd64",
    "noli-container-broker-windows-amd64",
    "noli-bridge-linux-arm64",
    "noli-bridge-linux-amd64",
})

# Strict external module allowlists per (binary, goos).
# Zero tailscale.com runtime/tsnet dependencies anywhere.
ALLOWED_EXTERNAL_MODULES = {
    ("noli-bridge", "linux"): frozenset({"github.com/hashicorp/yamux", "golang.org/x/sys"}),
    ("noli-bridge", "darwin"): frozenset({"github.com/hashicorp/yamux"}),
    ("noli-bridge", "windows"): frozenset({"github.com/hashicorp/yamux"}),
    ("noli-container-broker", "darwin"): frozenset({"github.com/hashicorp/yamux"}),
    ("noli-container-broker", "linux"): frozenset({"github.com/hashicorp/yamux", "golang.org/x/sys"}),
    ("noli-container-broker", "windows"): frozenset({
        "github.com/hashicorp/yamux",
        "github.com/tailscale/go-winio",
        "golang.org/x/sys",
    }),
}

ELF_MACHINE = {"amd64": 0x3E, "arm64": 0xB7}
MACHO_CPU = {"arm64": 0x0100000C, "amd64": 0x01000007}
PE_MACHINE = {"amd64": 0x8664, "arm64": 0xAA64}


class ReleaseError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ReleaseError(message)


def redact_secrets(text):
    redacted = str(text)
    redacted = re.sub(r"://[^/\s@]+@", "://<redacted>@", redacted)
    for name, secret in os.environ.items():
        if secret and name.endswith(("TOKEN", "PASSWORD", "SECRET", "API_KEY")):
            redacted = redacted.replace(secret, "<redacted>")
    return " ".join(redacted.split())[:400]


def run(args, env=None):
    try:
        result = subprocess.run(
            args,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=env,
        )
    except OSError:
        raise ReleaseError("Required command is unavailable: " + Path(args[0]).name) from None
    if result.returncode != 0:
        raise ReleaseError("Command failed: " + Path(args[0]).name)
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ReleaseError("Command returned invalid UTF-8") from None


def run_gh(args, env=None):
    try:
        result = subprocess.run(
            ["gh"] + list(args),
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=env,
        )
    except OSError:
        raise ReleaseError("Required command is unavailable: gh") from None
    if result.returncode != 0:
        detail = redact_secrets(result.stderr.decode("utf-8", errors="replace"))
        subcmd = " ".join(args[:2]) if args else ""
        msg = f"gh {subcmd} failed"
        if detail:
            msg += f": {detail}"
        raise ReleaseError(msg)
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ReleaseError("gh returned invalid UTF-8") from None


def parse_http_response(raw):
    # `gh api -i` outputs one or more HTTP response header blocks separated from the body
    # by CRLF-CRLF or LF-LF. Walk past any intermediate redirect/proxy header blocks.
    rest = raw
    status = None
    while True:
        first_line = rest.split("\n", 1)[0].rstrip("\r")
        match = HTTP_STATUS_RE.match(first_line)
        if not match:
            break
        status = int(match.group(1))
        sep_match = re.search(r"\r?\n\r?\n", rest)
        if sep_match is None:
            rest = ""
            break
        rest = rest[sep_match.end():]
        if not rest.startswith("HTTP/"):
            break
    if status is None:
        return None, None
    body_text = rest.strip()
    if not body_text:
        return status, None
    try:
        return status, json.loads(body_text)
    except json.JSONDecodeError:
        return status, body_text


def gh_api(endpoint, method="GET", payload=None, allow_statuses=(), env=None):
    cmd = ["gh", "api", "-i", "-X", method, endpoint]
    stdin_bytes = None
    if payload is not None:
        cmd.extend(["-H", "Content-Type: application/json", "--input", "-"])
        stdin_bytes = json.dumps(payload).encode("utf-8")
    try:
        result = subprocess.run(
            cmd,
            cwd=ROOT,
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=env,
        )
    except OSError:
        raise ReleaseError("Required command is unavailable: gh") from None
    stdout_text = result.stdout.decode("utf-8", errors="replace")
    status, body = parse_http_response(stdout_text)
    if status is None:
        detail = redact_secrets(result.stderr.decode("utf-8", errors="replace"))
        msg = f"GitHub API {method} {endpoint} failed"
        if detail:
            msg += f": {detail}"
        raise ReleaseError(msg)
    if status in allow_statuses or (200 <= status < 300 and result.returncode == 0):
        return status, body
    api_msg = ""
    if isinstance(body, dict) and body.get("message"):
        api_msg = redact_secrets(body["message"])
    elif result.stderr:
        api_msg = redact_secrets(result.stderr.decode("utf-8", errors="replace"))
    suffix = f": {api_msg}" if api_msg else ""
    raise ReleaseError(f"GitHub API {method} {endpoint} failed (HTTP {status}{suffix})")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def inventory(name, data):
    return {"filename": name, "sha256": sha256(data), "size": len(data)}


def executable_name(binary, goos):
    return binary + ".exe" if goos == "windows" else binary


def archive_name(spec):
    return f"{spec['binary']}-{spec['target']}.tar.gz"


def artifacts_for_channel(channel):
    require(channel in ALL_CHANNELS, f"Unsupported release channel: {channel!r}")
    if channel == "canary":
        selected = tuple(spec for spec in ARTIFACTS if spec["id"] in CANARY_ARTIFACT_IDS)
        require(len(selected) == len(CANARY_ARTIFACT_IDS), "Canary artifact table mismatch")
        return selected
    return ARTIFACTS


def validate_repo(repo):
    require(isinstance(repo, str) and bool(REPO_RE.fullmatch(repo)), f"Invalid GitHub repository: {repo!r}")
    owner, name = repo.split("/", 1)
    require(owner not in (".", "..") and name not in (".", ".."), f"Invalid GitHub repository: {repo!r}")
    return repo


def validate_date_yyyymmdd(date_str):
    require(isinstance(date_str, str) and bool(DATE_RE.fullmatch(date_str)), f"Invalid UTC date (expected YYYYMMDD without leading zero): {date_str!r}")
    try:
        datetime.strptime(date_str, "%Y%m%d")
    except ValueError:
        raise ReleaseError(f"Invalid calendar date: {date_str!r}") from None
    return int(date_str)


def parse_iso_utc(value, label="timestamp"):
    require(isinstance(value, str) and bool(value.strip()), f"Invalid {label}: {value!r}")
    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        raise ReleaseError(f"Invalid ISO-8601 {label}: {value!r}") from None
    require(dt.tzinfo is not None, f"Timezone-aware {label} is required: {value!r}")
    return dt.astimezone(timezone.utc)


def parse_prerelease_version(version, expected_channel=None):
    require(isinstance(version, str), "Prerelease version must be a string")
    match = PRERELEASE_VERSION_RE.fullmatch(version)
    require(match is not None, f"Invalid prerelease version: {version!r}")
    major, minor, patch, channel, date_str, run_str = match.groups()
    if expected_channel is not None:
        require(expected_channel in PRERELEASE_CHANNELS, f"Invalid prerelease channel: {expected_channel!r}")
        require(channel == expected_channel, f"Version channel {channel!r} does not match expected {expected_channel!r}")
    yyyymmdd = validate_date_yyyymmdd(date_str)
    return channel, int(major), int(minor), int(patch), yyyymmdd, int(run_str)


def parse_prerelease_tag(tag, expected_channel=None):
    require(isinstance(tag, str), "Prerelease tag must be a string")
    require(not tag.startswith("v"), f"Prerelease tag must never start with 'v': {tag!r}")
    match = PRERELEASE_TAG_RE.fullmatch(tag)
    require(match is not None, f"Invalid prerelease tag: {tag!r}")
    prefix_channel, version, major, minor, patch, embedded_channel, date_str, run_str = match.groups()
    require(prefix_channel == embedded_channel, f"Mismatched channel prefix in tag: {tag!r}")
    if expected_channel is not None:
        require(expected_channel in PRERELEASE_CHANNELS, f"Invalid prerelease channel: {expected_channel!r}")
        require(prefix_channel == expected_channel, f"Tag channel {prefix_channel!r} does not match expected {expected_channel!r}")
    yyyymmdd = validate_date_yyyymmdd(date_str)
    return prefix_channel, version, int(major), int(minor), int(patch), yyyymmdd, int(run_str)


def compute_prerelease_id(channel, run_number, base_version=DEFAULT_PRERELEASE_BASE, date_str=None, created_at=None):
    require(channel in PRERELEASE_CHANNELS, f"Prerelease channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    require(isinstance(run_number, str) and bool(RUN_NUMBER_RE.fullmatch(run_number)), f"Invalid run number: {run_number!r}")
    require(
        isinstance(base_version, str) and bool(PRERELEASE_BASE_RE.fullmatch(base_version)),
        f"Prerelease base version must match 0.0.x: {base_version!r}",
    )
    require(not (date_str is not None and created_at is not None), "Specify at most one of --date or --created-at")
    if created_at is not None:
        resolved_date = parse_iso_utc(created_at, "--created-at").strftime("%Y%m%d")
    elif date_str is not None:
        validate_date_yyyymmdd(date_str)
        resolved_date = date_str
    else:
        resolved_date = datetime.now(timezone.utc).strftime("%Y%m%d")
    validate_date_yyyymmdd(resolved_date)
    version = f"{base_version}-{channel}.{resolved_date}.{run_number}"
    tag = f"{channel}-{version}"
    parse_prerelease_tag(tag, expected_channel=channel)
    public(version)
    public(tag)
    return {
        "channel": channel,
        "base_version": base_version,
        "version": version,
        "tag": tag,
    }


def objects(text):
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        value, pos = decoder.raw_decode(text, pos)
        yield value


def public(value):
    if re.search(r"(?:^|[\s=,\"'])/(?:[^\s]*)|(?:-I|-L|-isystem)/|[A-Za-z]:[\\/]|://[^/\s]*@", value):
        raise ReleaseError("Build evidence contains a local path or URL credentials")
    if any(
        secret and secret in value
        for name, secret in os.environ.items()
        if name.endswith(("TOKEN", "PASSWORD", "SECRET", "API_KEY"))
    ):
        raise ReleaseError("Build evidence contains a credential")
    return value


def bridge_protocol_version():
    path = ROOT / "internal" / "containerbridge" / "protocol.go"
    text = path.read_text(encoding="utf-8")
    match = re.search(r"^\s*ProtocolVersion\s*=\s*(\d+)\s*$", text, re.M)
    require(match is not None, "Could not parse ProtocolVersion from internal/containerbridge/protocol.go")
    return int(match.group(1))


def host_platform():
    sys_name = platform.system().lower()
    arch = {
        "aarch64": "arm64",
        "arm64": "arm64",
        "amd64": "amd64",
        "x86_64": "amd64",
    }.get(platform.machine().lower(), platform.machine().lower())
    return sys_name, arch


def verify_binary_format(data, goos, goarch):
    if goos == "linux":
        # 64-bit little-endian ELF executable with no PT_INTERP (fully static).
        require(len(data) >= 64 and data[:4] == b"\x7fELF", "Invalid Linux ELF header")
        require(data[4] == 2 and data[5] == 1, "Linux binary must be 64-bit little-endian ELF")
        e_machine = struct.unpack_from("<H", data, 18)[0]
        require(e_machine == ELF_MACHINE[goarch], f"ELF machine mismatch for linux/{goarch}")
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize = struct.unpack_from("<H", data, 54)[0]
        e_phnum = struct.unpack_from("<H", data, 56)[0]
        require(e_phoff + e_phentsize * e_phnum <= len(data), "Truncated ELF program header table")
        for idx in range(e_phnum):
            p_type = struct.unpack_from("<I", data, e_phoff + idx * e_phentsize)[0]
            require(p_type != 3, "Linux binary must be static (unexpected PT_INTERP)")
    elif goos == "darwin":
        # 64-bit little-endian Mach-O executable.
        require(len(data) >= 32, "Truncated macOS Mach-O binary")
        magic, cputype, _, filetype = struct.unpack_from("<IIII", data, 0)
        require(magic == 0xFEEDFACF, "Invalid 64-bit Mach-O magic")
        require(filetype == 2, "Mach-O binary must be MH_EXECUTE")
        require(cputype == MACHO_CPU[goarch], f"Mach-O CPU mismatch for darwin/{goarch}")
    elif goos == "windows":
        # 64-bit PE32+ console executable (not DLL).
        require(len(data) >= 64 and data[:2] == b"MZ", "Invalid Windows PE DOS header")
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        require(pe_off + 24 + 70 <= len(data) and data[pe_off:pe_off + 4] == b"PE\0\0", "Invalid PE header")
        machine = struct.unpack_from("<H", data, pe_off + 4)[0]
        characteristics = struct.unpack_from("<H", data, pe_off + 22)[0]
        opt = pe_off + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        require(machine == PE_MACHINE[goarch], f"PE machine mismatch for windows/{goarch}")
        require(magic == 0x20B, "Windows binary must be PE32+")
        require(subsystem == 3, "Windows binary must be console subsystem")
        require((characteristics & 0x0002) != 0 and (characteristics & 0x2000) == 0, "Windows binary must be an executable, not a DLL")
    else:
        raise ReleaseError("Unsupported GOOS: " + goos)


def module_info(lines):
    modules = []
    settings = {}
    pkg_path = None
    for line in lines:
        parts = line.strip().split("\t")
        if parts[0] == "path" and len(parts) == 2:
            pkg_path = parts[1]
        elif parts[0] in ("mod", "dep") and len(parts) >= 3:
            modules.append({
                "kind": parts[0],
                "path": parts[1],
                "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else "",
            })
        elif parts[0] == "=>" and len(parts) >= 3 and modules:
            modules[-1]["replacement"] = {
                "path": parts[1],
                "version": parts[2],
                "sum": parts[3] if len(parts) > 3 else "",
            }
        elif parts[0] == "build" and len(parts) == 2 and "=" in parts[1]:
            key, val = parts[1].split("=", 1)
            settings[key] = val
    require(pkg_path and any(m["kind"] == "mod" for m in modules), "Missing binary module evidence")
    return modules, settings


def binary_info(executable, env):
    lines = run(["go", "version", "-m", str(executable)], env=env).splitlines()
    require(lines and ": " in lines[0], "Missing binary Go toolchain evidence")
    toolchain = lines[0].rsplit(": ", 1)[1]
    modules, settings = module_info(lines[1:])
    return toolchain, modules, settings


def audit_package_deps(binary, pkg, goos, goarch, env=None):
    go_env = dict(os.environ if env is None else env)
    go_env.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
    packages = list(objects(run(["go", "list", "-mod=readonly", "-deps", "-json", pkg], env=go_env)))
    allowed = ALLOWED_EXTERNAL_MODULES[(binary, goos)]
    external_modules = set()
    external_packages = set()
    for p in packages:
        require(not p.get("Error") and not p.get("DepsErrors") and not p.get("Incomplete"), f"Incomplete dependency graph for {pkg} ({goos}/{goarch})")
        if p.get("Standard"):
            continue
        imp = p.get("ImportPath", "")
        require(not imp.startswith("tailscale.com/") and imp != "tailscale.com", f"Forbidden tailscale.com dependency in {binary} ({goos}/{goarch}): {imp}")
        mod = p.get("Module")
        if mod and mod.get("Main"):
            continue
        require(mod is not None and mod.get("Path"), f"Non-standard package without module metadata: {imp}")
        mod_path = mod["Path"]
        require(mod_path in allowed, f"Unexpected external module in {binary} ({goos}/{goarch}): {mod_path} (allowed: {sorted(allowed)})")
        external_modules.add(mod_path)
        external_packages.add(imp)
    return packages, sorted(external_modules), sorted(external_packages)


def module_notices(packages, linked, product):
    by_module = {}
    for pkg in packages:
        mod = pkg.get("Module")
        if not mod or mod.get("Main"):
            continue
        effective = mod.get("Replace", mod)
        root = Path(effective.get("Dir", "")).resolve()
        directory = Path(pkg.get("Dir", "")).resolve()
        require(effective.get("Dir") and pkg.get("Dir") and directory.is_relative_to(root), "Invalid dependency module directory")
        entry = by_module.setdefault(mod["Path"], {"module": mod, "root": root, "directories": set()})
        require(entry["module"] == mod, "Conflicting dependency module metadata")
        while True:
            entry["directories"].add(directory)
            if directory == root:
                break
            directory = directory.parent

    files = {}
    summary = [product + ": linked Go module dependency inventory", ""]
    for dep in sorted(linked, key=lambda m: m["path"]):
        name = dep["path"]
        public(name)
        entry = by_module.get(name)
        require(entry is not None, f"Linked dependency absent from package graph: {name}")
        effective = dep.get("replacement", dep)
        metadata = entry["module"].get("Replace", entry["module"])
        require(effective["version"] and effective["version"] != "(devel)", f"Unversioned module cannot be released: {name}")
        require(
            entry["module"].get("Version") == dep["version"]
            and metadata.get("Path") == effective["path"]
            and metadata.get("Version") == effective["version"],
            f"Linked dependency metadata mismatch: {name}",
        )
        public(effective["path"])
        public(effective["version"])
        checksum = effective["sum"]
        try:
            valid_sum = checksum.startswith("h1:") and len(base64.b64decode(checksum[3:], validate=True)) == 32
        except ValueError:
            valid_sum = False
        require(valid_sum, f"Linked dependency missing authenticated h1 checksum: {name}")

        prefix = "notices/" + name.replace("/", "__") + "@" + dep["version"]
        paths = []
        for directory in sorted(entry["directories"]):
            for source in sorted(directory.iterdir()):
                if not NOTICE_RE.fullmatch(source.name) or not source.is_file():
                    continue
                require(source.resolve().is_relative_to(entry["root"]), "Dependency notice escapes module root")
                rel = prefix + "/" + source.relative_to(entry["root"]).as_posix()
                data = source.read_bytes()
                require(bool(data.strip()), f"Empty dependency notice: {rel}")
                data.decode("utf-8")
                if rel in files and files[rel] != data:
                    raise ReleaseError("Dependency notice filename collision: " + rel)
                files[rel] = data
                paths.append(rel)
        require(bool(paths), f"Linked Go dependency has no license notice: {name}")
        summary.append(f"{name}\t{dep['version']}\t{len(set(paths))} notice file(s)")

    files["notices/MODULES.txt"] = ("\n".join(summary) + "\n").encode("utf-8")
    return files


def license_files(goroot):
    files = {}
    src_license = ROOT / "LICENSE"
    require(src_license.is_file(), "Source LICENSE is required")
    files["LICENSE"] = src_license.read_bytes()
    require(bool(files["LICENSE"].strip()), "Source LICENSE is empty")

    goroot_path = Path(goroot)
    go_license = goroot_path / "LICENSE"
    if not go_license.exists() and goroot_path.name == "libexec":
        go_license = goroot_path.parent / "LICENSE"
    require(go_license.is_file(), "Go toolchain LICENSE is required")
    files["notices/GO-LICENSE"] = go_license.read_bytes()
    require(bool(files["notices/GO-LICENSE"].strip()), "Go toolchain LICENSE is empty")
    return files


def pack_tar_gz(files, exec_name):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == exec_name else 0o644
                info.uid = 0
                info.gid = 0
                info.mtime = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info, io.BytesIO(data))
    return output.getvalue()


def write_outputs(destination, outputs, stale_filenames=()):
    destination.mkdir(parents=True, exist_ok=True)
    for stale in stale_filenames:
        stale_path = destination / stale
        if stale_path.is_file() or stale_path.is_symlink():
            stale_path.unlink()
    for name, data in outputs:
        with tempfile.NamedTemporaryFile(dir=destination, delete=False) as staged:
            staged_path = Path(staged.name)
            try:
                staged.write(data)
                staged.flush()
                os.fsync(staged.fileno())
            except BaseException:
                staged_path.unlink(missing_ok=True)
                raise
        try:
            staged_path.chmod(0o644)
            staged_path.replace(destination / name)
        finally:
            staged_path.unlink(missing_ok=True)


def infer_channel_from_tag(tag):
    require(isinstance(tag, str) and bool(tag), f"Invalid tag: {tag!r}")
    if tag.startswith("canary-"):
        return "canary"
    if tag.startswith("nightly-"):
        return "nightly"
    if tag.startswith("v"):
        return "stable"
    raise ReleaseError(f"Could not infer release channel from tag: {tag!r}")


def resolve_identity(dry_run, channel=None, tag=None, version=None):
    if tag is not None:
        require(isinstance(tag, str) and bool(tag), "Provided --tag must be non-empty")
    if version is not None:
        require(isinstance(version, str) and bool(version), "Provided --version must be non-empty")
    if channel is not None:
        require(channel in ("stable", "nightly", "canary"), f"Invalid --channel: {channel!r}")

    if dry_run:
        commit = os.environ.get("GITHUB_SHA", "").strip()
        if not commit:
            try:
                commit = run(["git", "rev-parse", "HEAD"]).strip()
            except ReleaseError:
                commit = "0" * 40
        require(bool(SHA_RE.fullmatch(commit)), "Invalid source commit SHA")

        if channel is None and tag is None and version is None:
            return "dry-run", None, DRY_RUN_VERSION, commit, True, True
        if channel is None and tag is None and version is not None:
            raise ReleaseError("--version requires --channel or --tag")

        resolved_channel = channel if channel is not None else infer_channel_from_tag(tag)
        if resolved_channel == "stable":
            require(
                tag is not None,
                "--dry-run --channel stable requires --tag vX.Y.Z (or omit --channel for default dry-run)",
            )
            require(bool(TAG_RE.fullmatch(tag)), f"Invalid semver release tag: {tag!r}")
            public(tag)
            derived_version = tag[1:]
            if version is not None:
                require(version == derived_version, f"--version {version!r} does not match --tag {tag!r}")
            prerelease = "-" in tag.split("+", 1)[0]
            return "stable", tag, derived_version, commit, prerelease, True

        if tag is None and version is None:
            return resolved_channel, None, f"0.0.0-{resolved_channel}.dry-run", commit, True, True

        if tag is not None:
            _, derived_version, *_ = parse_prerelease_tag(tag, expected_channel=resolved_channel)
            if version is not None:
                require(version == derived_version, f"--version {version!r} does not match --tag {tag!r}")
            resolved_tag, resolved_version = tag, derived_version
        else:
            parse_prerelease_version(version, expected_channel=resolved_channel)
            resolved_tag, resolved_version = f"{resolved_channel}-{version}", version
            parse_prerelease_tag(resolved_tag, expected_channel=resolved_channel)
        public(resolved_tag)
        public(resolved_version)
        return resolved_channel, resolved_tag, resolved_version, commit, True, True

    # Non-dry-run build
    if channel is None and tag is None and version is not None:
        raise ReleaseError("--version requires --channel or --tag")

    if channel is None and tag is None and version is None:
        resolved_channel = "stable"
    else:
        resolved_channel = channel if channel is not None else infer_channel_from_tag(tag)

    commit = os.environ.get("GITHUB_SHA", "")
    if resolved_channel == "stable":
        env_tag = os.environ.get("GITHUB_REF_NAME", "") if os.environ.get("GITHUB_REF_TYPE") == "tag" else ""
        resolved_tag = tag if tag is not None else env_tag
        require(bool(TAG_RE.fullmatch(resolved_tag)), "A valid semver release tag (vX.Y.Z) is required")
        if env_tag:
            require(resolved_tag == env_tag, f"Provided --tag {resolved_tag!r} differs from GITHUB_REF_NAME {env_tag!r}")
        derived_version = resolved_tag[1:]
        if version is not None:
            require(version == derived_version, f"--version {version!r} does not match --tag {resolved_tag!r}")
        public(resolved_tag)
        require(bool(SHA_RE.fullmatch(commit)), "A full 40-char GITHUB_SHA is required")
        require(run(["git", "rev-parse", "HEAD"]).strip() == commit, "HEAD differs from GITHUB_SHA")
        require(run(["git", "rev-parse", f"refs/tags/{resolved_tag}^{{commit}}"]).strip() == commit, "Tag does not point to HEAD")
        prerelease = "-" in resolved_tag.split("+", 1)[0]
        return "stable", resolved_tag, derived_version, commit, prerelease, False

    # Prerelease track (canary or nightly)
    require(tag is not None or version is not None, f"Prerelease build for {resolved_channel} requires --tag and/or --version")
    if tag is not None:
        _, derived_version, *_ = parse_prerelease_tag(tag, expected_channel=resolved_channel)
        if version is not None:
            require(version == derived_version, f"--version {version!r} does not match --tag {tag!r}")
        resolved_tag, resolved_version = tag, derived_version
    else:
        parse_prerelease_version(version, expected_channel=resolved_channel)
        resolved_tag, resolved_version = f"{resolved_channel}-{version}", version
        parse_prerelease_tag(resolved_tag, expected_channel=resolved_channel)
    public(resolved_tag)
    public(resolved_version)

    require(bool(SHA_RE.fullmatch(commit)), "A full 40-char GITHUB_SHA is required")
    require(
        os.environ.get("GITHUB_REF_TYPE") == "branch"
        and os.environ.get("GITHUB_REF") == f"refs/heads/{resolved_channel}",
        f"Prerelease build for {resolved_channel} must run on refs/heads/{resolved_channel}",
    )
    require(run(["git", "rev-parse", "HEAD"]).strip() == commit, "HEAD differs from GITHUB_SHA")
    return resolved_channel, resolved_tag, resolved_version, commit, True, False


def cmd_deps_check(_args):
    checks = [
        ("noli-bridge", "./cmd/noli-bridge", "linux", "arm64"),
        ("noli-bridge", "./cmd/noli-bridge", "linux", "amd64"),
        ("noli-bridge", "./cmd/noli-bridge", "darwin", "arm64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "darwin", "arm64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "darwin", "amd64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "linux", "arm64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "linux", "amd64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "windows", "arm64"),
        ("noli-container-broker", "./cmd/noli-container-broker", "windows", "amd64"),
    ]
    for binary, pkg, goos, goarch in checks:
        _, mods, pkgs = audit_package_deps(binary, pkg, goos, goarch)
        print(f"OK {binary:22s} {goos}/{goarch:5s}  external_modules={mods}  external_packages={pkgs}")


def cmd_build(args):
    channel, tag, version, commit, prerelease, is_dry_run = resolve_identity(
        args.dry_run,
        channel=args.channel,
        tag=args.tag,
        version=args.version,
    )
    selected_artifacts = artifacts_for_channel(channel)
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir

    proto_version = bridge_protocol_version()
    contracts = {"bridge_protocol": proto_version}
    cur_os, cur_arch = host_platform()

    outputs = []
    manifest_artifacts = []

    with tempfile.TemporaryDirectory(prefix="container-broker-release-") as tmp:
        tmp_dir = Path(tmp)
        for spec in selected_artifacts:
            binary = spec["binary"]
            goos = spec["goos"]
            goarch = spec["goarch"]
            pkg = spec["pkg"]
            exec_file = executable_name(binary, goos)
            tar_name = archive_name(spec)

            go_env = dict(os.environ)
            go_env.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
            env_keys = ["GOOS", "GOARCH", "GOVERSION", "GOROOT", "CGO_ENABLED", "GOFLAGS", "GOEXPERIMENT"]
            env_info = json.loads(run(["go", "env", "-json"] + env_keys, env=go_env))
            require(
                env_info["GOOS"] == goos and env_info["GOARCH"] == goarch and env_info["CGO_ENABLED"] == "0",
                f"Go build environment mismatch for {spec['id']}",
            )

            flags = ["-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X main.version={version}"]
            built = tmp_dir / spec["id"] / exec_file
            built.parent.mkdir(parents=True, exist_ok=True)
            run(["go", "build"] + flags + ["-o", str(built), pkg], env=go_env)

            bin_bytes = built.read_bytes()
            verify_binary_format(bin_bytes, goos, goarch)
            require(version.encode("utf-8") in bin_bytes, f"Built binary lacks version string: {spec['id']}")
            if (cur_os, cur_arch) == (goos, goarch):
                reported = run([str(built), "--version"]).strip()
                require(reported == version, f"{spec['id']} --version returned {reported!r}, want {version!r}")

            toolchain, bin_modules, settings = binary_info(built, go_env)
            require(toolchain == env_info["GOVERSION"], "Binary toolchain mismatch")
            for k, expected in (("GOOS", goos), ("GOARCH", goarch), ("CGO_ENABLED", "0"), ("-trimpath", "true")):
                require(settings.get(k) == expected, f"Binary setting {k} mismatch for {spec['id']}")

            packages, _, _ = audit_package_deps(binary, pkg, goos, goarch, env=go_env)
            main_mods = [m for m in bin_modules if m["kind"] == "mod"]
            require(len(main_mods) == 1 and main_mods[0]["path"] == MODULE_PATH, "Unexpected main module in binary")
            deps = [m for m in bin_modules if m["kind"] == "dep"]
            allowed_mods = ALLOWED_EXTERNAL_MODULES[(binary, goos)]
            for d in deps:
                require(d["path"] in allowed_mods, f"Unexpected linked module in {spec['id']}: {d['path']}")

            files = module_notices(packages, deps, binary)
            files.update(license_files(env_info["GOROOT"]))
            files[exec_file] = bin_bytes

            archive_bytes = pack_tar_gz(files, exec_file)
            outputs.append((tar_name, archive_bytes))

            build_meta = {
                "go_version": toolchain,
                "goos": goos,
                "goarch": goarch,
                "cgo_enabled": "0",
                "command_flags": flags,
                "binary_settings": {k: public(v) for k, v in sorted(settings.items())},
                "go_flags": public(env_info["GOFLAGS"]),
                "go_experiment": public(env_info["GOEXPERIMENT"]),
            }
            manifest_artifacts.append({
                "id": spec["id"],
                "binary": binary,
                "target": spec["target"],
                "goos": goos,
                "goarch": goarch,
                "build": build_meta,
                "archive": inventory(tar_name, archive_bytes),
                "executable": inventory(exec_file, bin_bytes),
                "license": inventory("LICENSE", files["LICENSE"]),
                "notices": [inventory(n, d) for n, d in sorted(files.items()) if n.startswith("notices/")],
            })
            print(f"Built {tar_name:44s}  bin={len(bin_bytes):8d}B  tar.gz={len(archive_bytes):8d}B")

    manifest = {
        "schema_version": 1,
        "repository": REPOSITORY,
        "channel": channel,
        "prerelease": prerelease,
        "version": version,
        "tag": tag,
        "source_commit": commit,
        "contracts": contracts,
        "artifacts": manifest_artifacts,
    }
    if is_dry_run:
        manifest["dry_run"] = True
    manifest_raw = json_bytes(manifest)
    outputs.append(("manifest.json", manifest_raw))

    checksum_lines = [
        f"{sha256(data)}  {name}"
        for name, data in sorted(outputs, key=lambda pair: pair[0])
    ]
    outputs.append(("SHA256SUMS.txt", ("\n".join(checksum_lines) + "\n").encode("utf-8")))

    selected_archive_names = {archive_name(spec) for spec in selected_artifacts}
    stale_archives = [
        archive_name(spec)
        for spec in ARTIFACTS
        if archive_name(spec) not in selected_archive_names
    ]
    write_outputs(out_dir, outputs, stale_filenames=stale_archives)
    print(f"Wrote {len(outputs)} release assets (channel={channel}) to {out_dir}")


def check_blob(record, data, expected_filename, label):
    require(isinstance(record, dict), f"{label} metadata missing")
    require(record.get("filename") == expected_filename, f"{label} filename mismatch")
    digest = record.get("sha256")
    require(isinstance(digest, str) and bool(DIGEST_RE.fullmatch(digest)), f"{label} invalid SHA-256")
    require(sha256(data) == digest, f"{label} SHA-256 mismatch")
    require(type(record.get("size")) is int and record["size"] == len(data), f"{label} size mismatch")


def verify_dist(dist_dir, expected_channel=None, expected_version=None, expected_tag=None, expected_commit=None):
    dist_path = Path(dist_dir)
    if not dist_path.is_absolute():
        dist_path = ROOT / dist_path

    manifest_path = dist_path / "manifest.json"
    sums_path = dist_path / "SHA256SUMS.txt"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "manifest.json missing")
    require(sums_path.is_file() and not sums_path.is_symlink(), "SHA256SUMS.txt missing")

    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw.decode("utf-8"))
    require(isinstance(manifest, dict), "Manifest must be a JSON object")
    require(manifest.get("schema_version") == 1, "Unsupported manifest schema_version")
    require(manifest.get("repository") == REPOSITORY, "Unexpected manifest repository")
    source_commit = manifest.get("source_commit", "")
    require(isinstance(source_commit, str) and bool(SHA_RE.fullmatch(source_commit)), "Invalid manifest source_commit")
    expected_proto = bridge_protocol_version()
    require(manifest.get("contracts") == {"bridge_protocol": expected_proto}, "Manifest contracts mismatch")

    dry_run = manifest.get("dry_run", False)
    require(type(dry_run) is bool, "Manifest dry_run must be a boolean")

    version = manifest.get("version")
    require(isinstance(version, str) and bool(version.strip()), "Manifest version missing")
    tag = manifest.get("tag")

    if "channel" in manifest:
        channel = manifest["channel"]
        require(channel in ALL_CHANNELS, f"Unsupported manifest channel: {channel!r}")
        prerelease = manifest.get("prerelease")
        require(type(prerelease) is bool, "Manifest prerelease flag must be a boolean")
    else:
        # Backward compatibility for legacy schema-v1 manifests produced before channel metadata.
        require(expected_channel is None, "Manifest missing channel metadata")
        if tag is None:
            channel = "dry-run"
            prerelease = True
            dry_run = True
        else:
            channel = "stable"
            prerelease = isinstance(tag, str) and ("-" in tag.split("+", 1)[0])

    if dry_run:
        if channel == "dry-run":
            require(tag is None, "Default dry-run manifest must have null tag")
            require(prerelease is True, "Default dry-run manifest must mark prerelease=true")
        elif channel in PRERELEASE_CHANNELS:
            require(prerelease is True, f"Dry-run {channel} manifest must mark prerelease=true")
            if tag is None:
                require(version == f"0.0.0-{channel}.dry-run", f"Unexpected dry-run {channel} version: {version!r}")
            else:
                _, tag_ver, *_ = parse_prerelease_tag(tag, expected_channel=channel)
                require(version == tag_ver, "Dry-run manifest version/tag mismatch")
        elif channel == "stable":
            require(isinstance(tag, str) and bool(TAG_RE.fullmatch(tag)), "Invalid dry-run stable tag")
            require(version == tag[1:], "Dry-run stable version/tag mismatch")
            require(prerelease == ("-" in tag.split("+", 1)[0]), "Dry-run stable prerelease flag mismatch")
        else:
            raise ReleaseError(f"Unsupported channel: {channel!r}")
    else:
        require(channel != "dry-run", "Non-dry-run manifest cannot use dry-run channel")
        if channel == "stable":
            require(isinstance(tag, str) and bool(TAG_RE.fullmatch(tag)), "Invalid stable manifest tag")
            require(version == tag[1:], "Stable manifest version/tag mismatch")
            require(prerelease == ("-" in tag.split("+", 1)[0]), "Stable manifest prerelease flag mismatch")
        elif channel in PRERELEASE_CHANNELS:
            require(prerelease is True, f"{channel} manifest must mark prerelease=true")
            require(isinstance(tag, str), f"{channel} manifest missing tag")
            _, tag_ver, *_ = parse_prerelease_tag(tag, expected_channel=channel)
            require(version == tag_ver, f"{channel} manifest version/tag mismatch")
        else:
            raise ReleaseError(f"Unsupported channel: {channel!r}")

    if expected_channel is not None:
        require(channel == expected_channel, f"Manifest channel {channel!r} != expected {expected_channel!r}")
    if expected_version is not None:
        require(version == expected_version, f"Manifest version {version!r} != expected {expected_version!r}")
    if expected_tag is not None:
        require(not dry_run, "Dry-run manifest cannot satisfy --expected-tag")
        require(tag == expected_tag, f"Manifest tag {tag!r} != expected {expected_tag!r}")
    if expected_commit is not None:
        require(not dry_run, "Dry-run manifest cannot satisfy --expected-commit")
        require(bool(SHA_RE.fullmatch(expected_commit)), f"Invalid --expected-commit: {expected_commit!r}")
        require(source_commit == expected_commit, f"Manifest source_commit {source_commit!r} != expected {expected_commit!r}")

    expected_specs = artifacts_for_channel(channel)
    artifacts = manifest.get("artifacts")
    require(
        isinstance(artifacts, list) and len(artifacts) == len(expected_specs),
        f"Manifest for channel {channel!r} must contain exactly {len(expected_specs)} artifacts",
    )
    expected_by_id = {spec["id"]: spec for spec in expected_specs}
    seen_ids = set()
    expected_sums = {"manifest.json": sha256(manifest_raw)}
    verified_files = {
        "manifest.json": {
            "path": manifest_path,
            "size": len(manifest_raw),
            "sha256": expected_sums["manifest.json"],
        }
    }
    expected_ldflag = f"-s -w -X main.version={version}"

    for entry in artifacts:
        aid = entry.get("id")
        require(aid in expected_by_id and aid not in seen_ids, f"Unexpected or duplicate artifact id: {aid}")
        seen_ids.add(aid)
        spec = expected_by_id[aid]
        require(entry.get("binary") == spec["binary"], f"Binary mismatch for {aid}")
        require(entry.get("target") == spec["target"], f"Target mismatch for {aid}")
        require(entry.get("goos") == spec["goos"] and entry.get("goarch") == spec["goarch"], f"Platform mismatch for {aid}")

        build_meta = entry.get("build")
        require(isinstance(build_meta, dict), f"Build metadata missing for {aid}")
        cmd_flags = build_meta.get("command_flags")
        require(
            isinstance(cmd_flags, list) and expected_ldflag in cmd_flags,
            f"Build command_flags missing expected version ldflag for {aid}",
        )

        tar_name = archive_name(spec)
        exec_file = executable_name(spec["binary"], spec["goos"])
        tar_path = dist_path / tar_name
        require(tar_path.is_file() and not tar_path.is_symlink(), f"Archive missing: {tar_name}")
        tar_bytes = tar_path.read_bytes()
        check_blob(entry.get("archive"), tar_bytes, tar_name, f"archive {tar_name}")
        tar_digest = sha256(tar_bytes)
        expected_sums[tar_name] = tar_digest
        verified_files[tar_name] = {"path": tar_path, "size": len(tar_bytes), "sha256": tar_digest}

        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            require(len(names) == len(set(names)), f"Duplicate archive paths in {tar_name}")
            for m in members:
                require(not m.name.startswith("/") and ".." not in m.name.split("/"), f"Unsafe archive path: {m.name}")
                require(m.isfile(), f"Non-regular file in archive: {m.name}")
                require(
                    m.name in (exec_file, "LICENSE") or m.name.startswith("notices/"),
                    f"Unexpected file in archive {tar_name}: {m.name}",
                )
            by_name = {m.name: m for m in members}
            require(exec_file in by_name and by_name[exec_file].mode == 0o755, f"Executable missing or wrong mode in {tar_name}")
            require("LICENSE" in by_name and by_name["LICENSE"].mode == 0o644, f"LICENSE missing or wrong mode in {tar_name}")

            exec_bytes = tf.extractfile(by_name[exec_file]).read()
            lic_bytes = tf.extractfile(by_name["LICENSE"]).read()
            check_blob(entry.get("executable"), exec_bytes, exec_file, f"executable {aid}")
            check_blob(entry.get("license"), lic_bytes, "LICENSE", f"license {aid}")
            verify_binary_format(exec_bytes, spec["goos"], spec["goarch"])
            require(version.encode("utf-8") in exec_bytes, f"Executable lacks version string in {aid}")

            notices = entry.get("notices")
            require(isinstance(notices, list) and len(notices) >= 2, f"Notices missing in {aid}")
            listed_notices = set()
            for n in notices:
                nname = n.get("filename")
                require(isinstance(nname, str) and nname.startswith("notices/") and nname in by_name, f"Invalid notice in {aid}: {nname}")
                listed_notices.add(nname)
                check_blob(n, tf.extractfile(by_name[nname]).read(), nname, f"notice {aid}:{nname}")
            archived_notices = {m.name for m in members if m.name.startswith("notices/")}
            require(listed_notices == archived_notices, f"Notice inventory mismatch in {aid}")
            require("notices/GO-LICENSE" in listed_notices and "notices/MODULES.txt" in listed_notices, f"Core notices missing in {aid}")

    sums_raw = sums_path.read_bytes()
    parsed_sums = {}
    for line in sums_raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        require(len(parts) == 2 and bool(DIGEST_RE.fullmatch(parts[0])), f"Malformed SHA256SUMS line: {line}")
        require(parts[1] not in parsed_sums, f"Duplicate entry in SHA256SUMS.txt: {parts[1]}")
        parsed_sums[parts[1]] = parts[0]
    require(parsed_sums == expected_sums, "SHA256SUMS.txt does not match verified release assets")
    verified_files["SHA256SUMS.txt"] = {
        "path": sums_path,
        "size": len(sums_raw),
        "sha256": sha256(sums_raw),
    }

    actual_entries = {p.name for p in dist_path.iterdir()}
    expected_entries = set(verified_files.keys())
    require(
        actual_entries == expected_entries,
        f"Release directory contains unexpected or missing entries: extra={sorted(actual_entries - expected_entries)}, missing={sorted(expected_entries - actual_entries)}",
    )
    return manifest, verified_files


def cmd_verify(args):
    manifest, _ = verify_dist(
        args.dir,
        expected_channel=args.expected_channel,
        expected_version=args.expected_version,
        expected_tag=args.expected_tag,
        expected_commit=args.expected_commit,
    )
    print(f"Verified all {len(manifest['artifacts'])} archives, manifest.json, and SHA256SUMS.txt in {args.dir}")


def cmd_validate_tag(args):
    if args.channel == "stable":
        require(bool(TAG_RE.fullmatch(args.tag)), f"Invalid semver release tag: {args.tag!r}")
    else:
        parse_prerelease_tag(args.tag, expected_channel=args.channel)
    print(f"Valid {args.channel} release tag: {args.tag}")


def cmd_prerelease_id(args):
    meta = compute_prerelease_id(
        channel=args.channel,
        run_number=args.run_number,
        base_version=args.base_version,
        date_str=args.date,
        created_at=args.created_at,
    )
    if args.format == "github-output":
        for key in ("channel", "base_version", "version", "tag"):
            print(f"{key}={meta[key]}")
    else:
        print(json.dumps(meta, sort_keys=True))


def list_all_releases(repo):
    releases = []
    seen_ids = set()
    page = 1
    while True:
        _, batch = gh_api(f"repos/{repo}/releases?per_page=100&page={page}")
        require(isinstance(batch, list), "Expected JSON list from GitHub releases API")
        if not batch:
            break
        for rel in batch:
            require(isinstance(rel, dict), "Unexpected release entry from GitHub API")
            rid = rel.get("id")
            require(type(rid) is int, "Release entry missing integer id")
            if rid in seen_ids:
                continue
            seen_ids.add(rid)
            releases.append(rel)
        if len(batch) < 100:
            break
        page += 1
    return releases


def list_all_tags(repo):
    tags = []
    seen_names = set()
    page = 1
    while True:
        _, batch = gh_api(f"repos/{repo}/tags?per_page=100&page={page}")
        require(isinstance(batch, list), "Expected JSON list from GitHub tags API")
        if not batch:
            break
        for item in batch:
            require(isinstance(item, dict), "Unexpected tag entry from GitHub API")
            name = item.get("name")
            if not isinstance(name, str) or not name or name in seen_names:
                continue
            seen_names.add(name)
            tags.append(item)
        if len(batch) < 100:
            break
        page += 1
    return tags


def resolve_remote_tag_commit(repo, tag):
    encoded = urllib.parse.quote(tag, safe="")
    status, body = gh_api(f"repos/{repo}/git/ref/tags/{encoded}", allow_statuses=(404,))
    if status == 404:
        return None
    expected_ref = f"refs/tags/{tag}"
    entry = None
    if isinstance(body, list):
        # GitHub returns HTTP 200 with a list of prefix-matching refs when an exact tag does not
        # exist yet but a longer tag shares its prefix (e.g. `.1` vs `.10`).
        for item in body:
            if isinstance(item, dict) and item.get("ref") == expected_ref:
                entry = item
                break
        if entry is None:
            return None
    elif isinstance(body, dict):
        require(body.get("ref") == expected_ref, f"Unexpected ref returned for {expected_ref}: {body.get('ref')!r}")
        entry = body
    else:
        raise ReleaseError(f"Unexpected payload from git/ref/tags/{tag}")

    obj = entry.get("object")
    for _ in range(5):
        require(isinstance(obj, dict), f"Malformed git ref object for tag {tag}")
        obj_type = obj.get("type")
        obj_sha = obj.get("sha")
        require(isinstance(obj_sha, str) and bool(SHA_RE.fullmatch(obj_sha)), f"Invalid object SHA for tag {tag}")
        if obj_type == "commit":
            return obj_sha
        if obj_type == "tag":
            _, tag_obj = gh_api(f"repos/{repo}/git/tags/{obj_sha}")
            require(isinstance(tag_obj, dict), f"Malformed annotated tag object for {tag}")
            obj = tag_obj.get("object")
            continue
        raise ReleaseError(f"Unsupported git object type for tag {tag}: {obj_type!r}")
    raise ReleaseError(f"Annotated tag dereference depth exceeded for {tag}")


def verify_remote_release_assets(release_obj, verified_files):
    assets = release_obj.get("assets")
    require(isinstance(assets, list), "GitHub release response missing assets list")
    by_name = {}
    for asset in assets:
        require(isinstance(asset, dict), "Malformed release asset entry")
        name = asset.get("name")
        require(isinstance(name, str) and bool(name), "Release asset missing name")
        require(name not in by_name, f"Duplicate release asset name: {name}")
        by_name[name] = asset

    expected_names = set(verified_files.keys())
    actual_names = set(by_name.keys())
    require(
        actual_names == expected_names,
        f"Published release asset set mismatch: extra={sorted(actual_names - expected_names)}, missing={sorted(expected_names - actual_names)}",
    )
    for name, info in verified_files.items():
        asset = by_name[name]
        require(asset.get("state") == "uploaded", f"Release asset {name} is not uploaded (state={asset.get('state')!r})")
        require(
            type(asset.get("size")) is int and asset["size"] == info["size"],
            f"Release asset {name} size mismatch: got {asset.get('size')!r}, want {info['size']}",
        )
        expected_digest = f"sha256:{info['sha256']}"
        require(
            asset.get("digest") == expected_digest,
            f"Release asset {name} SHA-256 digest mismatch: got {asset.get('digest')!r}, want {expected_digest!r}",
        )


def build_prerelease_notes(channel, version, commit):
    if channel == "canary":
        targets = (
            "noli-container-broker (darwin-arm64, linux-amd64, windows-amd64) "
            "and noli-bridge (linux-arm64, linux-amd64)"
        )
    else:
        targets = (
            "noli-container-broker (darwin/linux/windows x arm64/amd64) "
            "and noli-bridge (linux x arm64/amd64)"
        )
    return (
        f"Prerelease ({channel}) version {version} — pure-Go (CGO_ENABLED=0) binaries for {targets}, "
        f"built from commit {commit}. See manifest.json and SHA256SUMS.txt for verified digests and module license notices."
    )


def publish_prerelease(dist_dir, channel, version, tag, commit, repo, sleep_fn=time.sleep):
    validate_repo(repo)
    require(channel in PRERELEASE_CHANNELS, f"Prerelease channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    _, tag_version, *_ = parse_prerelease_tag(tag, expected_channel=channel)
    require(version == tag_version, f"Version {version!r} does not match tag {tag!r}")
    require(isinstance(commit, str) and bool(SHA_RE.fullmatch(commit)), f"Invalid commit SHA: {commit!r}")

    _, verified_files = verify_dist(
        dist_dir,
        expected_channel=channel,
        expected_version=version,
        expected_tag=tag,
        expected_commit=commit,
    )

    remote_tag_sha = resolve_remote_tag_commit(repo, tag)
    if remote_tag_sha is not None:
        require(
            remote_tag_sha == commit,
            f"Remote tag {tag} already exists and points to {remote_tag_sha}, not {commit}",
        )

    matches = [r for r in list_all_releases(repo) if (r.get("tag_name") or "") == tag]
    published = [r for r in matches if r.get("draft") is False]
    drafts = [r for r in matches if r.get("draft") is True]
    require(len(published) <= 1, f"Multiple published releases exist for tag {tag}")

    already_published = False
    if published:
        require(not drafts, f"Published release for {tag} coexists with stale draft(s)")
        existing = published[0]
        require(existing.get("prerelease") is True, f"Existing published release {tag} is not marked prerelease")
        require(remote_tag_sha == commit, f"Existing published release {tag} lacks verified remote tag at {commit}")
        verify_remote_release_assets(existing, verified_files)
        already_published = True
        print(f"Release {tag} is already published with verified assets at {commit}")
    else:
        for draft in drafts:
            require(draft.get("prerelease") is True, f"Existing draft release {tag} is not marked prerelease")
            require(
                draft.get("target_commitish") == commit,
                f"Existing draft release {tag} targets {draft.get('target_commitish')!r}, not {commit!r}",
            )
            gh_api(f"repos/{repo}/releases/{draft['id']}", method="DELETE", allow_statuses=(404,))

        if remote_tag_sha is None:
            status, create_body = gh_api(
                f"repos/{repo}/git/refs",
                method="POST",
                payload={"ref": f"refs/tags/{tag}", "sha": commit},
                allow_statuses=(422,),
            )
            if status == 422:
                raced_sha = resolve_remote_tag_commit(repo, tag)
                if raced_sha is None:
                    detail = redact_secrets(create_body.get("message", "")) if isinstance(create_body, dict) else ""
                    suffix = f": {detail}" if detail else ""
                    raise ReleaseError(f"GitHub API POST repos/{repo}/git/refs failed (HTTP 422{suffix})")
                require(
                    raced_sha == commit,
                    f"Tag {tag} creation raced and points to {raced_sha!r}, not {commit!r}",
                )

        asset_paths = [str(verified_files[name]["path"]) for name in sorted(verified_files)]
        notes = build_prerelease_notes(channel, version, commit)
        run_gh([
            "release", "create", tag, *asset_paths,
            "--draft",
            "--prerelease",
            "--latest=false",
            "--verify-tag",
            "--target", commit,
            "--title", tag,
            "--notes", notes,
            "--repo", repo,
        ])

        # Verify the uploaded draft's tag provenance and complete remote asset digests/sizes/states
        # BEFORE making the release public so corrupted uploads are never published.
        pre_publish_tag_sha = resolve_remote_tag_commit(repo, tag)
        require(
            pre_publish_tag_sha == commit,
            f"Pre-publish tag {tag} resolved to {pre_publish_tag_sha!r}, expected {commit!r}",
        )
        draft_matches = []
        for attempt in range(3):
            draft_matches = [
                r for r in list_all_releases(repo)
                if (r.get("tag_name") or "") == tag and r.get("draft") is True
            ]
            if draft_matches:
                break
            if attempt < 2:
                sleep_fn(1.0 * (attempt + 1))
        require(
            len(draft_matches) == 1,
            f"Expected exactly 1 uploaded draft release for {tag} before publishing (found {len(draft_matches)})",
        )
        uploaded_draft = draft_matches[0]
        require(uploaded_draft.get("prerelease") is True, f"Uploaded draft {tag} is not marked prerelease")
        require(
            uploaded_draft.get("target_commitish") == commit,
            f"Uploaded draft {tag} targets {uploaded_draft.get('target_commitish')!r}, not {commit!r}",
        )
        verify_remote_release_assets(uploaded_draft, verified_files)

        run_gh([
            "release", "edit", tag,
            "--draft=false",
            "--prerelease",
            "--latest=false",
            "--repo", repo,
        ])

    # Post-publish provenance and asset integrity check (brief retry for GitHub API propagation lag).
    final_tag_sha = resolve_remote_tag_commit(repo, tag)
    require(final_tag_sha == commit, f"Post-publish tag {tag} resolved to {final_tag_sha!r}, expected {commit!r}")

    encoded = urllib.parse.quote(tag, safe="")
    published_rel = None
    for attempt in range(4):
        status, body = gh_api(f"repos/{repo}/releases/tags/{encoded}", allow_statuses=(404,))
        if status == 200 and isinstance(body, dict) and body.get("draft") is False:
            published_rel = body
            break
        if attempt < 3:
            sleep_fn(1.0 * (attempt + 1))
    require(published_rel is not None, f"Published release {tag} was not observable via releases/tags API")
    require(published_rel.get("prerelease") is True, f"Published release {tag} is not marked prerelease")
    verify_remote_release_assets(published_rel, verified_files)
    if not already_published:
        print(f"Published and verified prerelease {tag} ({len(verified_files)} assets) at {commit}")


def cmd_publish_prerelease(args):
    publish_prerelease(
        dist_dir=args.dir,
        channel=args.channel,
        version=args.version,
        tag=args.tag,
        commit=args.commit,
        repo=args.repo,
    )


def release_timestamp_epoch(release):
    for field in ("published_at", "created_at"):
        val = release.get(field)
        if isinstance(val, str) and val.strip():
            return parse_iso_utc(val, field).timestamp()
    return 0.0


def select_releases_to_prune(releases, channel, keep=10, protect_tag=None):
    require(channel in PRERELEASE_CHANNELS, f"Prune channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    require(type(keep) is int and keep >= 1, f"--keep must be an integer >= 1: {keep!r}")
    if protect_tag is not None:
        parse_prerelease_tag(protect_tag, expected_channel=channel)

    matched = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft") is not False or rel.get("prerelease") is not True:
            continue
        rid = rel.get("id")
        if type(rid) is not int:
            continue
        tag = rel.get("tag_name") or ""
        if not isinstance(tag, str) or not tag or tag.startswith("v"):
            continue
        try:
            _, _, major, minor, patch, yyyymmdd, run_number = parse_prerelease_tag(tag, expected_channel=channel)
        except ReleaseError:
            continue
        rank = (yyyymmdd, run_number, major, minor, patch, release_timestamp_epoch(rel), rid)
        matched.append((rank, rel))

    # Rank strictly by immutable prerelease identity (date, run_number, semver) independently of
    # protect_tag and published_at so retrying an older cancelled/failed run (which receives a fresh
    # published_at) can never demote or prune one of the true newest `keep` releases.
    matched.sort(key=lambda pair: pair[0], reverse=True)
    ordered = [rel for _, rel in matched]
    kept = list(ordered[:keep])
    to_prune = []
    for rel in ordered[keep:]:
        if protect_tag is not None and rel.get("tag_name") == protect_tag:
            kept.append(rel)
        else:
            to_prune.append(rel)

    for rel in to_prune:
        tag = rel.get("tag_name") or ""
        require(rel.get("draft") is False, f"Refusing to prune draft release in published pass: {tag}")
        require(rel.get("prerelease") is True, f"Refusing to prune non-prerelease: {tag}")
        require(not tag.startswith("v"), f"Refusing to prune stable v* release: {tag}")
        parse_prerelease_tag(tag, expected_channel=channel)
        if protect_tag is not None:
            require(tag != protect_tag, f"Refusing to prune protected tag: {tag}")
    return kept, to_prune


def select_stale_drafts_to_prune(releases, channel, protect_tag=None):
    require(channel in PRERELEASE_CHANNELS, f"Prune channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    if protect_tag is None:
        return []
    _, _, _, _, _, p_date, p_run = parse_prerelease_tag(protect_tag, expected_channel=channel)

    candidates = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft") is not True or rel.get("prerelease") is not True:
            continue
        rid = rel.get("id")
        if type(rid) is not int:
            continue
        tag = rel.get("tag_name") or ""
        if not isinstance(tag, str) or not tag or tag.startswith("v") or tag == protect_tag:
            continue
        try:
            _, _, major, minor, patch, d_date, d_run = parse_prerelease_tag(tag, expected_channel=channel)
        except ReleaseError:
            continue
        if (d_date, d_run) < (p_date, p_run):
            candidates.append(((d_date, d_run, major, minor, patch, rid), rel))

    candidates.sort(key=lambda pair: pair[0])
    result = [rel for _, rel in candidates]
    for rel in result:
        tag = rel.get("tag_name") or ""
        require(rel.get("draft") is True and rel.get("prerelease") is True, f"Invalid stale draft candidate: {tag}")
        require(not tag.startswith("v") and tag != protect_tag, f"Refusing to delete protected/stable draft: {tag}")
        parse_prerelease_tag(tag, expected_channel=channel)
    return result


def select_orphan_tags_to_prune(tags, active_release_tags, channel, protect_tag=None):
    require(channel in PRERELEASE_CHANNELS, f"Prune channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    if protect_tag is None:
        return []
    _, _, _, _, _, p_date, p_run = parse_prerelease_tag(protect_tag, expected_channel=channel)
    p_bound = (p_date, p_run)

    candidates = []
    for item in tags:
        name = item.get("name") if isinstance(item, dict) else item
        if not isinstance(name, str) or not name or name.startswith("v"):
            continue
        if name in active_release_tags or name == protect_tag:
            continue
        try:
            _, _, major, minor, patch, t_date, t_run = parse_prerelease_tag(name, expected_channel=channel)
        except ReleaseError:
            continue
        if (t_date, t_run) >= p_bound:
            continue
        candidates.append(((t_date, t_run, major, minor, patch, name), name))

    candidates.sort(key=lambda pair: pair[0])
    result = [name for _, name in candidates]
    for name in result:
        require(not name.startswith("v") and name not in active_release_tags, f"Refusing to delete active/stable tag: {name}")
        require(name != protect_tag, f"Refusing to delete protected tag: {name}")
        parse_prerelease_tag(name, expected_channel=channel)
    return result


def delete_tag_with_retry(repo, tag, channel, retries=2, sleep_fn=time.sleep):
    require(not tag.startswith("v"), f"Refusing to delete v* tag: {tag}")
    parse_prerelease_tag(tag, expected_channel=channel)
    encoded = urllib.parse.quote(tag, safe="")
    for attempt in range(retries + 1):
        try:
            status, body = gh_api(
                f"repos/{repo}/git/refs/tags/{encoded}",
                method="DELETE",
                allow_statuses=(404, 422),
            )
            if status == 404:
                return
            if status == 422:
                msg = str(body.get("message", "")) if isinstance(body, dict) else ""
                if "Reference does not exist" in msg:
                    return
                raise ReleaseError(f"GitHub API DELETE repos/{repo}/git/refs/tags/{tag} failed (HTTP 422: {redact_secrets(msg)})")
            return
        except ReleaseError as err:
            err_text = str(err)
            is_retryable = any(code in err_text for code in ("HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504")) or "HTTP " not in err_text
            if attempt < retries and is_retryable:
                sleep_fn(1.0 * (attempt + 1))
                continue
            raise


def prune_track(repo, channel, keep=10, protect_tag=None, dry_run=False, sleep_fn=time.sleep):
    validate_repo(repo)
    require(channel in PRERELEASE_CHANNELS, f"Prune channel must be one of {PRERELEASE_CHANNELS}: {channel!r}")
    require(type(keep) is int and keep >= 1, f"--keep must be an integer >= 1: {keep!r}")
    if protect_tag is not None:
        parse_prerelease_tag(protect_tag, expected_channel=channel)

    all_releases = list_all_releases(repo)
    kept, to_prune = select_releases_to_prune(all_releases, channel, keep=keep, protect_tag=protect_tag)
    stale_drafts = select_stale_drafts_to_prune(all_releases, channel, protect_tag=protect_tag)

    deleted_release_ids = set()
    deleted_release_tags = set()
    # Pass 1: Delete expired published prereleases oldest-first (release first, then tag).
    for rel in reversed(to_prune):
        tag = rel.get("tag_name") or ""
        rid = rel.get("id")
        require(rel.get("draft") is False and rel.get("prerelease") is True, f"Refusing to prune non-matching release: {tag}")
        require(not tag.startswith("v"), f"Refusing to prune v* release: {tag}")
        parse_prerelease_tag(tag, expected_channel=channel)
        if protect_tag is not None:
            require(tag != protect_tag, f"Refusing to prune protected tag: {tag}")
        if dry_run:
            print(f"[dry-run] Would prune published {channel} release {tag} (id={rid}) and tag")
            deleted_release_ids.add(rid)
            deleted_release_tags.add(tag)
            continue
        gh_api(f"repos/{repo}/releases/{rid}", method="DELETE", allow_statuses=(404,))
        delete_tag_with_retry(repo, tag, channel=channel, sleep_fn=sleep_fn)
        deleted_release_ids.add(rid)
        deleted_release_tags.add(tag)
        print(f"Pruned published {channel} release {tag} (id={rid}) and tag")

    # Pass 2: Reconcile stale same-channel drafts from older cancelled runs.
    for draft in stale_drafts:
        tag = draft.get("tag_name") or ""
        rid = draft.get("id")
        require(draft.get("draft") is True and draft.get("prerelease") is True, f"Refusing to prune invalid draft: {tag}")
        require(not tag.startswith("v") and tag != protect_tag, f"Refusing to prune protected/stable draft: {tag}")
        parse_prerelease_tag(tag, expected_channel=channel)
        if dry_run:
            print(f"[dry-run] Would prune stale {channel} draft {tag} (id={rid})")
            deleted_release_ids.add(rid)
            continue
        gh_api(f"repos/{repo}/releases/{rid}", method="DELETE", allow_statuses=(404,))
        deleted_release_ids.add(rid)
        print(f"Pruned stale {channel} draft {tag} (id={rid})")

    # Pass 3: Reconcile orphan same-channel tags not referenced by any live release.
    active_release_tags = {
        r.get("tag_name")
        for r in all_releases
        if r.get("id") not in deleted_release_ids and isinstance(r.get("tag_name"), str) and r.get("tag_name")
    }
    if dry_run:
        # In dry-run mode, Pass 1 tags were not actually deleted on GitHub; do not double-count them as orphans.
        active_release_tags.update(deleted_release_tags)
    if protect_tag is not None:
        active_release_tags.add(protect_tag)

    all_tags = list_all_tags(repo)
    orphan_tags = select_orphan_tags_to_prune(all_tags, active_release_tags, channel, protect_tag=protect_tag)
    pruned_orphans = []
    for orphan_tag in orphan_tags:
        require(not orphan_tag.startswith("v"), f"Refusing to delete v* tag: {orphan_tag}")
        parse_prerelease_tag(orphan_tag, expected_channel=channel)
        if protect_tag is not None:
            require(orphan_tag != protect_tag, f"Refusing to delete protected tag: {orphan_tag}")
        if dry_run:
            print(f"[dry-run] Would prune orphan {channel} tag {orphan_tag}")
            pruned_orphans.append(orphan_tag)
            continue
        # Live re-check before deleting: guard against pagination boundary shifts from concurrent runs.
        encoded = urllib.parse.quote(orphan_tag, safe="")
        status, _ = gh_api(f"repos/{repo}/releases/tags/{encoded}", allow_statuses=(404,))
        if status != 404:
            print(f"Skipping tag {orphan_tag}: live release check returned HTTP {status}")
            continue
        require(status == 404, f"Refusing to delete tag {orphan_tag} without confirmed HTTP 404")
        delete_tag_with_retry(repo, orphan_tag, channel=channel, sleep_fn=sleep_fn)
        pruned_orphans.append(orphan_tag)
        print(f"Pruned orphan {channel} tag {orphan_tag}")

    print(
        f"Prune summary ({channel}): kept={len(kept)} pruned_releases={len(to_prune)} "
        f"pruned_drafts={len(stale_drafts)} pruned_orphan_tags={len(pruned_orphans)}"
    )
    return {
        "kept": kept,
        "pruned_releases": to_prune,
        "pruned_drafts": stale_drafts,
        "pruned_orphan_tags": pruned_orphans,
    }


def cmd_prune(args):
    prune_track(
        repo=args.repo,
        channel=args.channel,
        keep=args.keep,
        protect_tag=args.protect_tag,
        dry_run=args.dry_run,
    )


def main():
    parser = argparse.ArgumentParser(description="Noli Container Broker release tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build release archives, manifest.json, and SHA256SUMS.txt")
    p_build.add_argument("--dry-run", action="store_true", help="Build without requiring CI release environment or git tags")
    p_build.add_argument("--out", default="dist", help="Output directory (default: dist)")
    p_build.add_argument("--channel", choices=("stable", "nightly", "canary"), default=None, help="Release channel (default: inferred)")
    p_build.add_argument("--tag", default=None, help="Explicit release tag")
    p_build.add_argument("--version", default=None, help="Explicit release version")
    p_build.set_defaults(func=cmd_build)

    p_verify = sub.add_parser("verify", help="Verify built release assets")
    p_verify.add_argument("--dir", default="dist", help="Directory containing built release assets")
    p_verify.add_argument("--expected-channel", choices=ALL_CHANNELS, default=None, help="Assert manifest channel")
    p_verify.add_argument("--expected-version", default=None, help="Assert manifest version")
    p_verify.add_argument("--expected-tag", default=None, help="Assert manifest tag (rejects dry-run manifests)")
    p_verify.add_argument("--expected-commit", default=None, help="Assert manifest source_commit (rejects dry-run manifests)")
    p_verify.set_defaults(func=cmd_verify)

    p_deps = sub.add_parser("deps-check", help="Audit Go dependencies across all targets")
    p_deps.set_defaults(func=cmd_deps_check)

    p_tag = sub.add_parser("validate-tag", help="Validate a release tag")
    p_tag.add_argument("--channel", choices=("stable", "canary", "nightly"), default="stable", help="Release track (default: stable)")
    p_tag.add_argument("tag", help="Release tag (e.g. v0.1.0 or canary-0.0.0-canary.20270101.42)")
    p_tag.set_defaults(func=cmd_validate_tag)

    p_pre_id = sub.add_parser("prerelease-id", help="Compute and validate prerelease version/tag metadata")
    p_pre_id.add_argument("--channel", choices=PRERELEASE_CHANNELS, required=True, help="Prerelease track")
    p_pre_id.add_argument("--run-number", required=True, help="Positive integer GitHub Actions run number (no leading zeros)")
    p_pre_id.add_argument("--base-version", default=DEFAULT_PRERELEASE_BASE, help="Base version matching 0.0.x (default: 0.0.0)")
    p_pre_id.add_argument("--date", default=None, help="Explicit UTC date YYYYMMDD")
    p_pre_id.add_argument("--created-at", default=None, help="ISO-8601 UTC workflow run creation timestamp")
    p_pre_id.add_argument("--format", choices=("json", "github-output"), default="json", help="Output format (default: json)")
    p_pre_id.set_defaults(func=cmd_prerelease_id)

    p_pub = sub.add_parser("publish-prerelease", help="Verify dist/ and publish a GitHub prerelease with tag provenance")
    p_pub.add_argument("--dir", default="dist", help="Directory containing built release assets")
    p_pub.add_argument("--channel", choices=PRERELEASE_CHANNELS, required=True, help="Prerelease track")
    p_pub.add_argument("--version", required=True, help="Expected prerelease version")
    p_pub.add_argument("--tag", required=True, help="Expected prerelease tag")
    p_pub.add_argument("--commit", required=True, help="Expected 40-char git commit SHA")
    p_pub.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", REPOSITORY), help="GitHub owner/repo")
    p_pub.set_defaults(func=cmd_publish_prerelease)

    p_prune = sub.add_parser("prune", help="Prune older prereleases for a single prerelease track")
    p_prune.add_argument("--channel", choices=PRERELEASE_CHANNELS, required=True, help="Prerelease track to prune")
    p_prune.add_argument("--keep", type=int, default=10, help="Newest prereleases to retain (default: 10)")
    p_prune.add_argument("--protect-tag", default=None, help="Just-published tag to protect and bound stale draft/orphan cleanup")
    p_prune.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", REPOSITORY), help="GitHub owner/repo")
    p_prune.add_argument("--dry-run", action="store_true", help="Print planned deletions without modifying GitHub")
    p_prune.set_defaults(func=cmd_prune)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(1)
