#!/usr/bin/env python3
"""Deterministic release builder, verifier, and dependency auditor for container-broker.

Python standard library only.

Subcommands:
  build [--dry-run] [--out dist]     Build all 8 pure-Go CGO_ENABLED=0 release archives,
                                     manifest.json, and SHA256SUMS.txt.
  verify [--dir dist]                Independently verify SHA256SUMS.txt, manifest.json,
                                     archive integrity, binary headers, and notices.
  deps-check                         Audit `go list -deps` across all targets against the
                                     strict minimal-dependency allowlist.
  validate-tag <tag>                 Validate a semver release tag (vX.Y.Z[-pre][+build]).
"""

import argparse
import base64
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

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "Noli-HQ/container-broker"
MODULE_PATH = "github.com/Noli-HQ/container-broker"
DRY_RUN_VERSION = "0.0.0-dry-run"

TAG_RE = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
NOTICE_RE = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors)([._-].*)?$", re.I)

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


def write_outputs(destination, outputs):
    destination.mkdir(parents=True, exist_ok=True)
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


def resolve_identity(dry_run):
    if dry_run:
        commit = os.environ.get("GITHUB_SHA", "").strip()
        if not commit:
            try:
                commit = run(["git", "rev-parse", "HEAD"]).strip()
            except ReleaseError:
                commit = "0" * 40
        require(SHA_RE.fullmatch(commit), "Invalid source commit SHA")
        return None, DRY_RUN_VERSION, commit

    tag = os.environ.get("GITHUB_REF_NAME", "") if os.environ.get("GITHUB_REF_TYPE") == "tag" else ""
    commit = os.environ.get("GITHUB_SHA", "")
    require(bool(TAG_RE.fullmatch(tag)), "A valid semver release tag (vX.Y.Z) is required")
    require(bool(SHA_RE.fullmatch(commit)), "A full 40-char GITHUB_SHA is required")
    require(run(["git", "rev-parse", "HEAD"]).strip() == commit, "HEAD differs from GITHUB_SHA")
    require(run(["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"]).strip() == commit, "Tag does not point to HEAD")
    return tag, tag[1:], commit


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
    tag, version, commit = resolve_identity(args.dry_run)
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
        for spec in ARTIFACTS:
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
        "version": version,
        "tag": tag,
        "source_commit": commit,
        "contracts": contracts,
        "artifacts": manifest_artifacts,
    }
    manifest_raw = json_bytes(manifest)
    outputs.append(("manifest.json", manifest_raw))

    checksum_lines = [
        f"{sha256(data)}  {name}"
        for name, data in sorted(outputs, key=lambda pair: pair[0])
    ]
    outputs.append(("SHA256SUMS.txt", ("\n".join(checksum_lines) + "\n").encode("utf-8")))

    write_outputs(out_dir, outputs)
    print(f"Wrote {len(outputs)} release assets to {out_dir}")


def check_blob(record, data, expected_filename, label):
    require(isinstance(record, dict), f"{label} metadata missing")
    require(record.get("filename") == expected_filename, f"{label} filename mismatch")
    digest = record.get("sha256")
    require(isinstance(digest, str) and bool(DIGEST_RE.fullmatch(digest)), f"{label} invalid SHA-256")
    require(sha256(data) == digest, f"{label} SHA-256 mismatch")
    require(type(record.get("size")) is int and record["size"] == len(data), f"{label} size mismatch")


def cmd_verify(args):
    dist_dir = Path(args.dir)
    if not dist_dir.is_absolute():
        dist_dir = ROOT / dist_dir

    manifest_path = dist_dir / "manifest.json"
    sums_path = dist_dir / "SHA256SUMS.txt"
    require(manifest_path.is_file() and not manifest_path.is_symlink(), "manifest.json missing")
    require(sums_path.is_file() and not sums_path.is_symlink(), "SHA256SUMS.txt missing")

    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw.decode("utf-8"))
    require(manifest.get("schema_version") == 1, "Unsupported manifest schema_version")
    require(manifest.get("repository") == REPOSITORY, "Unexpected manifest repository")
    require(bool(SHA_RE.fullmatch(manifest.get("source_commit", ""))), "Invalid manifest source_commit")
    expected_proto = bridge_protocol_version()
    require(manifest.get("contracts") == {"bridge_protocol": expected_proto}, "Manifest contracts mismatch")

    artifacts = manifest.get("artifacts")
    require(isinstance(artifacts, list) and len(artifacts) == len(ARTIFACTS), "Manifest must contain all 8 artifacts")
    expected_by_id = {spec["id"]: spec for spec in ARTIFACTS}
    seen_ids = set()
    expected_sums = {"manifest.json": sha256(manifest_raw)}

    for entry in artifacts:
        aid = entry.get("id")
        require(aid in expected_by_id and aid not in seen_ids, f"Unexpected or duplicate artifact id: {aid}")
        seen_ids.add(aid)
        spec = expected_by_id[aid]
        require(entry.get("binary") == spec["binary"], f"Binary mismatch for {aid}")
        require(entry.get("target") == spec["target"], f"Target mismatch for {aid}")
        require(entry.get("goos") == spec["goos"] and entry.get("goarch") == spec["goarch"], f"Platform mismatch for {aid}")

        tar_name = archive_name(spec)
        exec_file = executable_name(spec["binary"], spec["goos"])
        tar_path = dist_dir / tar_name
        require(tar_path.is_file() and not tar_path.is_symlink(), f"Archive missing: {tar_name}")
        tar_bytes = tar_path.read_bytes()
        check_blob(entry.get("archive"), tar_bytes, tar_name, f"archive {tar_name}")
        expected_sums[tar_name] = sha256(tar_bytes)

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

    parsed_sums = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        require(len(parts) == 2 and bool(DIGEST_RE.fullmatch(parts[0])), f"Malformed SHA256SUMS line: {line}")
        parsed_sums[parts[1]] = parts[0]
    require(parsed_sums == expected_sums, "SHA256SUMS.txt does not match verified release assets")
    print(f"Verified all {len(artifacts)} archives, manifest.json, and SHA256SUMS.txt in {dist_dir}")


def cmd_validate_tag(args):
    require(bool(TAG_RE.fullmatch(args.tag)), f"Invalid semver release tag: {args.tag!r}")
    print(f"Valid release tag: {args.tag}")


def main():
    parser = argparse.ArgumentParser(description="Noli Container Broker release tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build all 8 release archives, manifest.json, and SHA256SUMS.txt")
    p_build.add_argument("--dry-run", action="store_true", help="Build without requiring a git release tag")
    p_build.add_argument("--out", default="dist", help="Output directory (default: dist)")
    p_build.set_defaults(func=cmd_build)

    p_verify = sub.add_parser("verify", help="Verify built release assets")
    p_verify.add_argument("--dir", default="dist", help="Directory containing built release assets")
    p_verify.set_defaults(func=cmd_verify)

    p_deps = sub.add_parser("deps-check", help="Audit Go dependencies across all targets")
    p_deps.set_defaults(func=cmd_deps_check)

    p_tag = sub.add_parser("validate-tag", help="Validate a semver release tag")
    p_tag.add_argument("tag", help="Release tag (e.g. v0.1.0)")
    p_tag.set_defaults(func=cmd_validate_tag)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(1)
