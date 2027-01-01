import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402

SAMPLE_COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40


def make_minimal_binary(goos, goarch, version):
    """Build a minimal valid header-compliant binary containing `version`."""
    suffix = b"\x00" + version.encode("utf-8") + b"\x00"
    if goos == "linux":
        elf = bytearray(64)
        elf[0:4] = b"\x7fELF"
        elf[4] = 2
        elf[5] = 1
        struct.pack_into("<H", elf, 18, build.ELF_MACHINE[goarch])
        return bytes(elf) + suffix
    if goos == "darwin":
        macho = struct.pack("<IIII", 0xFEEDFACF, build.MACHO_CPU[goarch], 0, 2) + b"\x00" * 16
        return macho + suffix
    if goos == "windows":
        pe = bytearray(256)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", pe, 0x84, build.PE_MACHINE[goarch])
        struct.pack_into("<H", pe, 0x96, 0x0002)
        opt = 0x80 + 24
        struct.pack_into("<H", pe, opt, 0x20B)
        struct.pack_into("<H", pe, opt + 68, 3)
        return bytes(pe) + suffix
    raise ValueError(goos)


def write_synthetic_dist(
    dist_dir,
    channel,
    version,
    tag,
    commit=SAMPLE_COMMIT,
    prerelease=True,
    dry_run=False,
    legacy=False,
    specs=None,
    ldflag_version=None,
    binary_version=None,
):
    dist_path = Path(dist_dir)
    selected = specs if specs is not None else build.artifacts_for_channel(channel)
    ld_ver = version if ldflag_version is None else ldflag_version
    bin_ver = version if binary_version is None else binary_version
    outputs = []
    manifest_artifacts = []

    for spec in selected:
        exec_file = build.executable_name(spec["binary"], spec["goos"])
        tar_name = build.archive_name(spec)
        bin_bytes = make_minimal_binary(spec["goos"], spec["goarch"], bin_ver)
        files = {
            exec_file: bin_bytes,
            "LICENSE": b"AGPL-3.0-only\n",
            "notices/GO-LICENSE": b"BSD-3-Clause\n",
            "notices/MODULES.txt": b"inventory\n",
        }
        archive_bytes = build.pack_tar_gz(files, exec_file)
        outputs.append((tar_name, archive_bytes))
        manifest_artifacts.append({
            "id": spec["id"],
            "binary": spec["binary"],
            "target": spec["target"],
            "goos": spec["goos"],
            "goarch": spec["goarch"],
            "build": {
                "go_version": "go1.27.4",
                "goos": spec["goos"],
                "goarch": spec["goarch"],
                "cgo_enabled": "0",
                "command_flags": ["-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", f"-s -w -X main.version={ld_ver}"],
                "binary_settings": {},
                "go_flags": "",
                "go_experiment": "",
            },
            "archive": build.inventory(tar_name, archive_bytes),
            "executable": build.inventory(exec_file, bin_bytes),
            "license": build.inventory("LICENSE", files["LICENSE"]),
            "notices": [build.inventory(n, d) for n, d in sorted(files.items()) if n.startswith("notices/")],
        })

    manifest = {
        "schema_version": 1,
        "repository": build.REPOSITORY,
        "version": version,
        "tag": tag,
        "source_commit": commit,
        "contracts": {"bridge_protocol": build.bridge_protocol_version()},
        "artifacts": manifest_artifacts,
    }
    if not legacy:
        manifest["channel"] = channel
        manifest["prerelease"] = prerelease
        if dry_run:
            manifest["dry_run"] = True

    manifest_raw = build.json_bytes(manifest)
    outputs.append(("manifest.json", manifest_raw))
    sums_lines = [f"{build.sha256(data)}  {name}" for name, data in sorted(outputs, key=lambda p: p[0])]
    outputs.append(("SHA256SUMS.txt", ("\n".join(sums_lines) + "\n").encode("utf-8")))
    selected_archives = {build.archive_name(s) for s in selected}
    stale = [build.archive_name(s) for s in build.ARTIFACTS if build.archive_name(s) not in selected_archives]
    build.write_outputs(dist_path, outputs, stale_filenames=stale)
    return manifest


def make_remote_assets_from_dist(dist_dir):
    assets = []
    for path in sorted(Path(dist_dir).iterdir()):
        data = path.read_bytes()
        assets.append({
            "name": path.name,
            "state": "uploaded",
            "size": len(data),
            "digest": f"sha256:{build.sha256(data)}",
        })
    return assets


class ReleaseBuildTests(unittest.TestCase):
    def test_tag_validation(self):
        for valid in ("v0.1.0", "v1.2.3", "v0.1.0-rc.1", "v1.0.0-alpha.1+build.42"):
            self.assertIsNotNone(build.TAG_RE.fullmatch(valid), valid)
        for invalid in ("0.1.0", "v01.0.0", "v1.2", "v1.2.3-", "latest", "v0.1.0\n"):
            self.assertIsNone(build.TAG_RE.fullmatch(invalid), invalid)

    def test_prerelease_id_and_tag_validation(self):
        meta = build.compute_prerelease_id("canary", "42", date_str="20270101")
        self.assertEqual(meta, {
            "channel": "canary",
            "base_version": "0.0.0",
            "version": "0.0.0-canary.20270101.42",
            "tag": "canary-0.0.0-canary.20270101.42",
        })

        # Immutable run created_at converts non-UTC offset to UTC date (Python 3.10-safe Z too).
        meta_z = build.compute_prerelease_id("nightly", "7", created_at="2027-01-01T23:59:59Z")
        self.assertEqual(meta_z["version"], "0.0.0-nightly.20270101.7")
        self.assertEqual(meta_z["tag"], "nightly-0.0.0-nightly.20270101.7")

        meta_tz = build.compute_prerelease_id("nightly", "8", base_version="0.0.3", created_at="2027-01-01T22:00:00-05:00")
        self.assertEqual(meta_tz["version"], "0.0.3-nightly.20270102.8")

        # Reject invalid base versions (>= 0.1.0 or leading zero), dates, run numbers, trailing newlines.
        for bad_kwargs in (
            {"channel": "stable", "run_number": "1", "date_str": "20270101"},
            {"channel": "canary", "run_number": "0", "date_str": "20270101"},
            {"channel": "canary", "run_number": "01", "date_str": "20270101"},
            {"channel": "canary", "run_number": "+1", "date_str": "20270101"},
            {"channel": "canary", "run_number": "1\n", "date_str": "20270101"},
            {"channel": "canary", "run_number": "1", "base_version": "0.1.0", "date_str": "20270101"},
            {"channel": "canary", "run_number": "1", "base_version": "1.0.0", "date_str": "20270101"},
            {"channel": "canary", "run_number": "1", "base_version": "0.0.01", "date_str": "20270101"},
            {"channel": "canary", "run_number": "1", "date_str": "00010101"},
            {"channel": "canary", "run_number": "1", "date_str": "20270230"},
            {"channel": "canary", "run_number": "1", "date_str": "20270101\n"},
            {"channel": "canary", "run_number": "1", "created_at": "2027-01-01T00:00:00"},
            {"channel": "canary", "run_number": "1", "date_str": "20270101", "created_at": "2027-01-01T00:00:00Z"},
        ):
            with self.assertRaises(build.ReleaseError, msg=repr(bad_kwargs)):
                build.compute_prerelease_id(**bad_kwargs)

        # Cross-channel and malformed tag rejection.
        for bad_tag, expected in (
            ("v0.1.0", "canary"),
            ("v0.0.0-canary.20270101.1", "canary"),
            ("canary-0.0.0-nightly.20270101.1", "canary"),
            ("nightly-0.0.0-nightly.20270101.1", "canary"),
            ("canary-0.1.0-canary.20270101.1", "canary"),
            ("canary-0.0.0-canary.00010101.1", "canary"),
            ("canary-0.0.0-canary.20270230.1", "canary"),
            ("canary-0.0.0-canary.20270101.01", "canary"),
            ("canary-0.0.0-canary.20270101.1\n", "canary"),
        ):
            with self.assertRaises(build.ReleaseError, msg=f"{bad_tag} ({expected})"):
                build.parse_prerelease_tag(bad_tag, expected_channel=expected)

    def test_artifacts_for_channel_and_stale_cleanup(self):
        canary_ids = [s["id"] for s in build.artifacts_for_channel("canary")]
        self.assertEqual(canary_ids, [
            "noli-container-broker-darwin-arm64",
            "noli-container-broker-linux-amd64",
            "noli-container-broker-windows-amd64",
            "noli-bridge-linux-arm64",
            "noli-bridge-linux-amd64",
        ])
        for ch in ("nightly", "stable", "dry-run"):
            self.assertEqual(len(build.artifacts_for_channel(ch)), 8)

        # Writing a 5-artifact Canary build into a directory that previously held all 8 archives
        # cleans up the 3 stale skipped archives via write_outputs and passes verify_dist.
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "nightly", "0.0.0-nightly.20270101.1", "nightly-0.0.0-nightly.20270101.1")
            self.assertEqual(len(list(Path(tmp).glob("*.tar.gz"))), 8)

            write_synthetic_dist(tmp, "canary", "0.0.0-canary.20270101.2", "canary-0.0.0-canary.20270101.2")
            self.assertEqual(len(list(Path(tmp).glob("*.tar.gz"))), 5)
            build.verify_dist(
                tmp,
                expected_channel="canary",
                expected_version="0.0.0-canary.20270101.2",
                expected_tag="canary-0.0.0-canary.20270101.2",
                expected_commit=SAMPLE_COMMIT,
            )

    def test_resolve_identity_matrix(self):
        # 1. Default dry-run (ci.yml compatibility)
        with mock.patch.dict(os.environ, {"GITHUB_SHA": SAMPLE_COMMIT}, clear=True):
            self.assertEqual(
                build.resolve_identity(dry_run=True),
                ("dry-run", None, build.DRY_RUN_VERSION, SAMPLE_COMMIT, True, True),
            )
            self.assertEqual(
                build.resolve_identity(dry_run=True, channel="canary"),
                ("canary", None, "0.0.0-canary.dry-run", SAMPLE_COMMIT, True, True),
            )
            self.assertEqual(
                build.resolve_identity(dry_run=True, channel="nightly"),
                ("nightly", None, "0.0.0-nightly.dry-run", SAMPLE_COMMIT, True, True),
            )
            self.assertEqual(
                build.resolve_identity(dry_run=True, channel="canary", version="0.0.0-canary.20270101.5"),
                ("canary", "canary-0.0.0-canary.20270101.5", "0.0.0-canary.20270101.5", SAMPLE_COMMIT, True, True),
            )
            self.assertEqual(
                build.resolve_identity(dry_run=True, channel="stable", tag="v0.1.0-rc.1"),
                ("stable", "v0.1.0-rc.1", "0.1.0-rc.1", SAMPLE_COMMIT, True, True),
            )
            with self.assertRaises(build.ReleaseError):
                build.resolve_identity(dry_run=True, channel="stable")
            with self.assertRaises(build.ReleaseError):
                build.resolve_identity(dry_run=True, version="0.0.0-canary.20270101.5")

        # 2. Plain stable build (release.yml compatibility) — both final and -rc prerelease tag
        with mock.patch.object(build, "run", return_value=SAMPLE_COMMIT + "\n"):
            with mock.patch.dict(
                os.environ,
                {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v0.1.0", "GITHUB_SHA": SAMPLE_COMMIT},
                clear=True,
            ):
                self.assertEqual(
                    build.resolve_identity(dry_run=False),
                    ("stable", "v0.1.0", "0.1.0", SAMPLE_COMMIT, False, False),
                )
            with mock.patch.dict(
                os.environ,
                {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v0.1.0-rc.1", "GITHUB_SHA": SAMPLE_COMMIT},
                clear=True,
            ):
                self.assertEqual(
                    build.resolve_identity(dry_run=False),
                    ("stable", "v0.1.0-rc.1", "0.1.0-rc.1", SAMPLE_COMMIT, True, False),
                )

        # 3. Non-dry-run prerelease build requires refs/heads/<channel> + matching HEAD == GITHUB_SHA
        with mock.patch.object(build, "run", return_value=SAMPLE_COMMIT + "\n"):
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_REF_TYPE": "branch",
                    "GITHUB_REF": "refs/heads/canary",
                    "GITHUB_SHA": SAMPLE_COMMIT,
                },
                clear=True,
            ):
                self.assertEqual(
                    build.resolve_identity(
                        dry_run=False,
                        channel="canary",
                        tag="canary-0.0.0-canary.20270101.9",
                        version="0.0.0-canary.20270101.9",
                    ),
                    ("canary", "canary-0.0.0-canary.20270101.9", "0.0.0-canary.20270101.9", SAMPLE_COMMIT, True, False),
                )
                # Reject cross-channel or mismatched version
                with self.assertRaises(build.ReleaseError):
                    build.resolve_identity(
                        dry_run=False,
                        channel="canary",
                        tag="nightly-0.0.0-nightly.20270101.9",
                    )
                with self.assertRaises(build.ReleaseError):
                    build.resolve_identity(
                        dry_run=False,
                        channel="canary",
                        tag="canary-0.0.0-canary.20270101.9",
                        version="0.0.0-canary.20270101.10",
                    )
                # Reject nightly build running on refs/heads/canary
                with self.assertRaises(build.ReleaseError):
                    build.resolve_identity(
                        dry_run=False,
                        channel="nightly",
                        tag="nightly-0.0.0-nightly.20270101.9",
                    )
            # Reject canary build running on staging
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_REF_TYPE": "branch",
                    "GITHUB_REF": "refs/heads/staging",
                    "GITHUB_SHA": SAMPLE_COMMIT,
                },
                clear=True,
            ):
                with self.assertRaises(build.ReleaseError):
                    build.resolve_identity(
                        dry_run=False,
                        channel="canary",
                        tag="canary-0.0.0-canary.20270101.9",
                    )
            # Reject ambiguous --version without --channel/--tag
            with self.assertRaises(build.ReleaseError):
                build.resolve_identity(dry_run=False, version="0.0.0-canary.20270101.9")

    def test_verify_dist_channels_and_guards(self):
        # Canary 5-artifact valid + checks
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "canary", "0.0.0-canary.20270101.1", "canary-0.0.0-canary.20270101.1")
            manifest, verified = build.verify_dist(
                tmp,
                expected_channel="canary",
                expected_version="0.0.0-canary.20270101.1",
                expected_tag="canary-0.0.0-canary.20270101.1",
                expected_commit=SAMPLE_COMMIT,
            )
            self.assertEqual(len(manifest["artifacts"]), 5)
            self.assertEqual(len(verified), 7)  # 5 archives + manifest.json + SHA256SUMS.txt

            # Commit / channel / tag mismatch rejected
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp, expected_commit=OTHER_COMMIT)
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp, expected_channel="nightly")

            # Unexpected extra file in dist/ rejected
            (Path(tmp) / "extra.tar.gz").write_bytes(b"stale")
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp)
            (Path(tmp) / "extra.tar.gz").unlink()

            # Duplicate entry in SHA256SUMS.txt rejected
            sums_path = Path(tmp) / "SHA256SUMS.txt"
            original_sums = sums_path.read_text(encoding="utf-8")
            first_line = original_sums.splitlines()[0]
            sums_path.write_text(original_sums + first_line + "\n", encoding="utf-8")
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp)

        # Dry-run canary passes plain verify but is rejected when --expected-tag or --expected-commit is set
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "canary", "0.0.0-canary.dry-run", None, dry_run=True)
            build.verify_dist(tmp, expected_channel="canary")
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp, expected_tag="canary-0.0.0-canary.20270101.1")
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp, expected_commit=SAMPLE_COMMIT)

        # Prefix version spoofing (.12 binary claiming .1) caught by exact command_flags check
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(
                tmp,
                "canary",
                "0.0.0-canary.20270101.1",
                "canary-0.0.0-canary.20270101.1",
                ldflag_version="0.0.0-canary.20270101.12",
                binary_version="0.0.0-canary.20270101.12",
            )
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp)

        # Stable 8-artifact and legacy schema-v1 (without channel/prerelease) still pass
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "stable", "0.1.0", "v0.1.0", prerelease=False)
            manifest, _ = build.verify_dist(tmp, expected_channel="stable")
            self.assertEqual(len(manifest["artifacts"]), 8)

        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "stable", "0.1.0", "v0.1.0", legacy=True)
            build.verify_dist(tmp)
            with self.assertRaises(build.ReleaseError):
                build.verify_dist(tmp, expected_channel="stable")

    def test_parse_http_response_and_remote_tag_resolution(self):
        # Supports CRLF, LF, redirect blocks, empty 204, and JSON errors
        self.assertEqual(build.parse_http_response("HTTP/2.0 204 No Content\r\nX-Test: 1\r\n\r\n"), (204, None))
        self.assertEqual(
            build.parse_http_response(
                "HTTP/1.1 302 Found\nLocation: /next\n\nHTTP/2 200 OK\nContent-Type: application/json\n\n{\"ok\": true}"
            ),
            (200, {"ok": True}),
        )

        # Prefix-array quirk: `.1` absent while `.10` exists -> returns None
        with mock.patch.object(
            build,
            "gh_api",
            return_value=(200, [{"ref": "refs/tags/canary-0.0.0-canary.20270101.10", "object": {"type": "commit", "sha": OTHER_COMMIT}}]),
        ):
            self.assertIsNone(build.resolve_remote_tag_commit("Noli-HQ/container-broker", "canary-0.0.0-canary.20270101.1"))

        # Exact match inside prefix list returns its SHA
        with mock.patch.object(
            build,
            "gh_api",
            return_value=(200, [
                {"ref": "refs/tags/canary-0.0.0-canary.20270101.1", "object": {"type": "commit", "sha": SAMPLE_COMMIT}},
                {"ref": "refs/tags/canary-0.0.0-canary.20270101.10", "object": {"type": "commit", "sha": OTHER_COMMIT}},
            ]),
        ):
            self.assertEqual(
                build.resolve_remote_tag_commit("Noli-HQ/container-broker", "canary-0.0.0-canary.20270101.1"),
                SAMPLE_COMMIT,
            )

        # Annotated tag dereferences through git/tags/<sha> to commit SHA
        annotated_sha = "c" * 40
        def fake_annotated_api(endpoint, **_kwargs):
            if "git/ref/tags/" in endpoint:
                return 200, {"ref": "refs/tags/canary-0.0.0-canary.20270101.5", "object": {"type": "tag", "sha": annotated_sha}}
            if endpoint.endswith(f"git/tags/{annotated_sha}"):
                return 200, {"object": {"type": "commit", "sha": SAMPLE_COMMIT}}
            raise AssertionError(f"Unexpected endpoint: {endpoint}")

        with mock.patch.object(build, "gh_api", side_effect=fake_annotated_api):
            self.assertEqual(
                build.resolve_remote_tag_commit("Noli-HQ/container-broker", "canary-0.0.0-canary.20270101.5"),
                SAMPLE_COMMIT,
            )

    def test_gh_api_direct_http_status_and_redaction(self):
        # allow_statuses=(404,) succeeds even when `gh api -i` exits non-zero.
        fake_404 = mock.Mock(
            returncode=1,
            stdout=b'HTTP/2.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"message":"Not Found"}',
            stderr=b"gh: Not Found (HTTP 404)",
        )
        with mock.patch.object(build.subprocess, "run", return_value=fake_404):
            status, body = build.gh_api("repos/Noli-HQ/container-broker/git/ref/tags/missing", allow_statuses=(404,))
            self.assertEqual(status, 404)
            self.assertEqual(body, {"message": "Not Found"})

        # Non-allowed 403 fails closed with redacted message.
        fake_403 = mock.Mock(
            returncode=1,
            stdout=b'HTTP/2.0 403 Forbidden\r\n\r\n{"message":"Resource not accessible token secret-val-999"}',
            stderr=b"",
        )
        with mock.patch.dict(os.environ, {"GH_TOKEN": "secret-val-999"}), \
             mock.patch.object(build.subprocess, "run", return_value=fake_403):
            with self.assertRaises(build.ReleaseError) as ctx:
                build.gh_api("repos/Noli-HQ/container-broker/git/refs", method="POST", payload={"ref": "x", "sha": SAMPLE_COMMIT})
            self.assertIn("HTTP 403", str(ctx.exception))
            self.assertNotIn("secret-val-999", str(ctx.exception))

    def test_publish_prerelease_fresh_and_recovery_and_guards(self):
        tag = "canary-0.0.0-canary.20270101.3"
        version = "0.0.0-canary.20270101.3"
        with tempfile.TemporaryDirectory() as tmp:
            write_synthetic_dist(tmp, "canary", version, tag)
            expected_assets = make_remote_assets_from_dist(tmp)

            # 1. Fresh publish: tag created, draft created with --verify-tag & 5-target notes,
            #    draft verified remotely BEFORE edit --draft=false, post-publish retries past 1 transient 404.
            calls = []
            gh_calls = []
            state = {"tag_created": False, "draft_created": False, "published": False, "post_checks": 0}

            def fake_api(endpoint, method="GET", payload=None, allow_statuses=(), env=None):
                calls.append((method, endpoint, payload))
                if method == "GET" and "/git/ref/tags/" in endpoint:
                    if not state["tag_created"]:
                        return 404, {"message": "Not Found"}
                    return 200, {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": SAMPLE_COMMIT}}
                if method == "GET" and "/releases?" in endpoint:
                    if state["draft_created"] and not state["published"]:
                        return 200, [{
                            "id": 99,
                            "tag_name": tag,
                            "draft": True,
                            "prerelease": True,
                            "target_commitish": SAMPLE_COMMIT,
                            "assets": expected_assets,
                        }]
                    return 200, []
                if method == "POST" and endpoint.endswith("/git/refs"):
                    self.assertEqual(payload, {"ref": f"refs/tags/{tag}", "sha": SAMPLE_COMMIT})
                    state["tag_created"] = True
                    return 201, {"ref": f"refs/tags/{tag}"}
                if method == "GET" and "/releases/tags/" in endpoint:
                    state["post_checks"] += 1
                    if state["post_checks"] == 1:
                        return 404, {"message": "Not Found"}
                    return 200, {"id": 99, "tag_name": tag, "draft": False, "prerelease": True, "assets": expected_assets}
                raise AssertionError(f"Unexpected gh_api call: {method} {endpoint}")

            def fake_run_gh(args):
                gh_calls.append(args)
                if args[:2] == ["release", "create"]:
                    state["draft_created"] = True
                elif args[:2] == ["release", "edit"]:
                    state["published"] = True
                return ""

            with mock.patch.object(build, "gh_api", side_effect=fake_api), \
                 mock.patch.object(build, "run_gh", side_effect=fake_run_gh):
                build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

            self.assertEqual(len(gh_calls), 2)
            self.assertEqual(gh_calls[0][:3], ["release", "create", tag])
            self.assertIn("--verify-tag", gh_calls[0])
            self.assertIn("--prerelease", gh_calls[0])
            self.assertIn("--latest=false", gh_calls[0])
            notes_val = gh_calls[0][gh_calls[0].index("--notes") + 1]
            self.assertIn("darwin-arm64, linux-amd64, windows-amd64", notes_val)
            self.assertEqual(gh_calls[1][:3], ["release", "edit", tag])

            # 1b. Regression test (Council 2 Blocker #1): corrupted draft asset digest MUST block
            #     `gh release edit --draft=false` so the unverified release is never made public.
            bad_draft_assets = [dict(a) for a in expected_assets]
            bad_draft_assets[0]["digest"] = "sha256:" + ("f" * 64)
            bad_gh_calls = []
            bad_state = {"tag_created": False, "draft_created": False}

            def fake_bad_draft_api(endpoint, method="GET", payload=None, **_kwargs):
                if method == "GET" and "/git/ref/tags/" in endpoint:
                    if not bad_state["tag_created"]:
                        return 404, {"message": "Not Found"}
                    return 200, {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": SAMPLE_COMMIT}}
                if method == "GET" and "/releases?" in endpoint:
                    if bad_state["draft_created"]:
                        return 200, [{
                            "id": 101,
                            "tag_name": tag,
                            "draft": True,
                            "prerelease": True,
                            "target_commitish": SAMPLE_COMMIT,
                            "assets": bad_draft_assets,
                        }]
                    return 200, []
                if method == "POST" and endpoint.endswith("/git/refs"):
                    bad_state["tag_created"] = True
                    return 201, {"ref": f"refs/tags/{tag}"}
                raise AssertionError(f"Unexpected call: {method} {endpoint}")

            def fake_bad_run_gh(args):
                bad_gh_calls.append(args)
                if args[:2] == ["release", "create"]:
                    bad_state["draft_created"] = True
                return ""

            with mock.patch.object(build, "gh_api", side_effect=fake_bad_draft_api), \
                 mock.patch.object(build, "run_gh", side_effect=fake_bad_run_gh):
                with self.assertRaises(build.ReleaseError):
                    build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)
            self.assertEqual([c[:2] for c in bad_gh_calls], [["release", "create"]])

            # 2. Pre-existing remote tag pointing to a different commit fails closed immediately.
            with mock.patch.object(build, "resolve_remote_tag_commit", return_value=OTHER_COMMIT):
                with self.assertRaises(build.ReleaseError):
                    build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

            # 2b. POST /git/refs 422 race: succeeds if tag resolves to same commit; fails if different commit;
            #     surfaces redacted GitHub API message when tag is still absent (e.g. ruleset rejection).
            for scenario, raced_sha, should_succeed, expected_msg in (
                ("same_sha", SAMPLE_COMMIT, True, None),
                ("other_sha", OTHER_COMMIT, False, "raced and points to"),
                ("not_created", None, False, "Tag protected by ruleset"),
            ):
                race_state = {"posted": False, "draft_created": False}

                def fake_race_api(endpoint, method="GET", payload=None, **_kwargs):
                    if method == "GET" and "/git/ref/tags/" in endpoint:
                        if not race_state["posted"] or raced_sha is None:
                            return 404, {"message": "Not Found"}
                        return 200, {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": raced_sha}}
                    if method == "GET" and "/releases?" in endpoint:
                        if race_state["draft_created"]:
                            return 200, [{
                                "id": 102,
                                "tag_name": tag,
                                "draft": True,
                                "prerelease": True,
                                "target_commitish": SAMPLE_COMMIT,
                                "assets": expected_assets,
                            }]
                        return 200, []
                    if method == "POST" and endpoint.endswith("/git/refs"):
                        race_state["posted"] = True
                        return 422, {"message": "Tag protected by ruleset"}
                    if method == "GET" and "/releases/tags/" in endpoint:
                        return 200, {"id": 102, "tag_name": tag, "draft": False, "prerelease": True, "assets": expected_assets}
                    raise AssertionError(f"Unexpected call ({scenario}): {method} {endpoint}")

                def fake_race_gh(args):
                    if args[:2] == ["release", "create"]:
                        race_state["draft_created"] = True
                    return ""

                with mock.patch.object(build, "gh_api", side_effect=fake_race_api), \
                     mock.patch.object(build, "run_gh", side_effect=fake_race_gh):
                    if should_succeed:
                        build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)
                    else:
                        with self.assertRaises(build.ReleaseError) as ctx:
                            build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)
                        self.assertIn(expected_msg, str(ctx.exception))

            # 3. Existing published release recovery succeeds ONLY when tag + prerelease + asset digests match,
            #    and fails closed when any asset digest or state mismatches.
            def make_existing_api(assets_override):
                def _api(endpoint, method="GET", **_kwargs):
                    if "/git/ref/tags/" in endpoint:
                        return 200, {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": SAMPLE_COMMIT}}
                    if "/releases?" in endpoint:
                        return 200, [{"id": 50, "tag_name": tag, "draft": False, "prerelease": True, "assets": assets_override}]
                    if "/releases/tags/" in endpoint:
                        return 200, {"id": 50, "tag_name": tag, "draft": False, "prerelease": True, "assets": assets_override}
                    raise AssertionError(f"Unexpected call: {method} {endpoint}")
                return _api

            with mock.patch.object(build, "gh_api", side_effect=make_existing_api(expected_assets)), \
                 mock.patch.object(build, "run_gh", side_effect=AssertionError("Should not recreate published release")):
                build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

            bad_digest_assets = [dict(a) for a in expected_assets]
            bad_digest_assets[0]["digest"] = "sha256:" + ("0" * 64)
            with mock.patch.object(build, "gh_api", side_effect=make_existing_api(bad_digest_assets)):
                with self.assertRaises(build.ReleaseError):
                    build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

            bad_state_assets = [dict(a) for a in expected_assets]
            bad_state_assets[0]["state"] = "starter"
            with mock.patch.object(build, "gh_api", side_effect=make_existing_api(bad_state_assets)):
                with self.assertRaises(build.ReleaseError):
                    build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

            # 4. Existing stale draft for same commit is deleted cleanly before recreating;
            #    stale draft targeting a different commit fails closed.
            deleted_drafts = []
            recreate_calls = []
            draft_state = {"recreated": False}

            def fake_draft_api(endpoint, method="GET", payload=None, **_kwargs):
                if "/git/ref/tags/" in endpoint:
                    return 200, {"ref": f"refs/tags/{tag}", "object": {"type": "commit", "sha": SAMPLE_COMMIT}}
                if "/releases?" in endpoint:
                    if draft_state["recreated"]:
                        return 200, [{"id": 78, "tag_name": tag, "draft": True, "prerelease": True, "target_commitish": SAMPLE_COMMIT, "assets": expected_assets}]
                    return 200, [{"id": 77, "tag_name": tag, "draft": True, "prerelease": True, "target_commitish": SAMPLE_COMMIT, "assets": []}]
                if method == "DELETE" and endpoint.endswith("/releases/77"):
                    deleted_drafts.append(77)
                    return 204, None
                if "/releases/tags/" in endpoint:
                    return 200, {"id": 78, "tag_name": tag, "draft": False, "prerelease": True, "assets": expected_assets}
                raise AssertionError(f"Unexpected call: {method} {endpoint}")

            def fake_recreate_gh(args):
                recreate_calls.append(args)
                if args[:2] == ["release", "create"]:
                    draft_state["recreated"] = True
                return ""

            with mock.patch.object(build, "gh_api", side_effect=fake_draft_api), \
                 mock.patch.object(build, "run_gh", side_effect=fake_recreate_gh):
                build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)
            self.assertEqual(deleted_drafts, [77])
            self.assertEqual(len(recreate_calls), 2)

            def fake_wrong_commit_draft(endpoint, method="GET", **_kwargs):
                if "/git/ref/tags/" in endpoint:
                    return 404, {"message": "Not Found"}
                if "/releases?" in endpoint:
                    return 200, [{"id": 88, "tag_name": tag, "draft": True, "prerelease": True, "target_commitish": OTHER_COMMIT, "assets": []}]
                raise AssertionError(f"Unexpected call: {method} {endpoint}")

            with mock.patch.object(build, "gh_api", side_effect=fake_wrong_commit_draft):
                with self.assertRaises(build.ReleaseError):
                    build.publish_prerelease(tmp, "canary", version, tag, SAMPLE_COMMIT, "Noli-HQ/container-broker", sleep_fn=lambda _: None)

        # 5. Nightly release notes describe the full 8-target matrix.
        nightly_notes = build.build_prerelease_notes("nightly", "0.0.0-nightly.20270101.5", SAMPLE_COMMIT)
        self.assertIn("darwin/linux/windows x arm64/amd64", nightly_notes)
        self.assertIn("linux x arm64/amd64", nightly_notes)

    def test_select_releases_to_prune_boundaries_and_rerun_protection(self):
        # 12 canary releases (including .9 vs .10 same-second tie) + nightly + v* stable + v*-rc prerelease + drafts.
        releases = [
            {"id": 1000, "tag_name": "v0.1.0", "draft": False, "prerelease": False, "published_at": "2027-01-01T00:00:00Z"},
            {"id": 1001, "tag_name": "v0.2.0-rc.1", "draft": False, "prerelease": True, "published_at": "2027-01-01T00:00:00Z"},
            {"id": 1002, "tag_name": "nightly-0.0.0-nightly.20270101.1", "draft": False, "prerelease": True, "published_at": "2027-01-01T00:00:00Z"},
            {"id": 1003, "tag_name": "canary-manual", "draft": False, "prerelease": True, "published_at": "2027-01-01T00:00:00Z"},
            {"id": 1004, "tag_name": None, "draft": True, "prerelease": True, "published_at": None},
        ]
        for run_num in range(1, 13):
            # Tie timestamp on run 9 and 10 to verify numeric .10 > .9 sorting.
            sec = 9 if run_num in (9, 10) else run_num
            releases.append({
                "id": run_num,
                "tag_name": f"canary-0.0.0-canary.20270101.{run_num}",
                "draft": False,
                "prerelease": True,
                "published_at": f"2027-01-01T00:00:{sec:02d}Z",
            })

        kept, to_prune = build.select_releases_to_prune(
            releases, "canary", keep=10, protect_tag="canary-0.0.0-canary.20270101.12"
        )
        self.assertEqual([r["id"] for r in kept], [12, 11, 10, 9, 8, 7, 6, 5, 4, 3])
        self.assertEqual([r["id"] for r in to_prune], [2, 1])

        # Regression test (Council 1 Blocker B1 & Council 2 Blocker #2):
        # 11 newer releases exist + an older cancelled run (#1) is retried later so it receives
        # the NEWEST published_at timestamp (2027-01-05) -> ALL 10 true newest releases (12..3)
        # MUST still be kept (run #3 is NOT evicted), protected #1 is kept, and #2 is pruned.
        rerun_releases = [dict(r) for r in releases]
        for r in rerun_releases:
            if r["id"] == 1:
                r["published_at"] = "2027-01-05T12:00:00Z"
        kept_rerun, prune_rerun = build.select_releases_to_prune(
            rerun_releases, "canary", keep=10, protect_tag="canary-0.0.0-canary.20270101.1"
        )
        self.assertEqual([r["id"] for r in kept_rerun], [12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 1])
        self.assertEqual([r["id"] for r in prune_rerun], [2])

    def test_prune_track_three_passes_pagination_and_live_recheck(self):
        # Build >100 releases across 2 pages: 95 stable v* releases + 11 canary published + 2 canary drafts (1 old, 1 newer)
        # + 1 nightly draft, plus orphan tags (1 real orphan, 1 live-on-recheck, 1 newer, 1 v*, 1 nightly).
        page1 = [
            {"id": i, "tag_name": f"v0.{i}.0", "draft": False, "prerelease": False, "published_at": "2027-01-01T00:00:00Z"}
            for i in range(1, 96)
        ]
        # Add 5 canary releases to complete page 1 (100 items total), with an intentional overlap on id=100 in page 2.
        for r in range(1, 6):
            page1.append({
                "id": 95 + r,
                "tag_name": f"canary-0.0.0-canary.20270101.{r}",
                "draft": False,
                "prerelease": True,
                "published_at": f"2027-01-01T00:00:{r:02d}Z",
            })
        page2 = [page1[-1]]  # duplicate id across page boundary
        for r in range(6, 12):
            page2.append({
                "id": 95 + r,
                "tag_name": f"canary-0.0.0-canary.20270101.{r}",
                "draft": False,
                "prerelease": True,
                "published_at": f"2027-01-01T00:00:{r:02d}Z",
            })
        page2.extend([
            {"id": 500, "tag_name": "canary-0.0.0-canary.20270101.4", "draft": True, "prerelease": True},   # stale (<11) -> prune
            {"id": 501, "tag_name": "canary-0.0.0-canary.20270101.99", "draft": True, "prerelease": True},  # newer (>11) -> keep
            {"id": 502, "tag_name": "nightly-0.0.0-nightly.20270101.1", "draft": True, "prerelease": True}, # other track -> keep
            {"id": 503, "tag_name": None, "draft": True, "prerelease": True},                               # null tag -> keep
        ])

        tags_page = [
            {"name": "v0.1.0"},
            {"name": "nightly-0.0.0-nightly.20270101.1"},
            {"name": "canary-0.0.0-canary.20261231.2"},  # real orphan (< protect) -> delete after 404 re-check
            {"name": "canary-0.0.0-canary.20261231.3"},  # race: live release exists on re-check -> SKIP!
            {"name": "canary-0.0.0-canary.20270101.99"}, # newer than protect -> keep
            {"name": "canary-0.0.0-canary.20270101.11"}, # protected -> keep
        ]

        deletes = []
        tag_delete_attempts = {"canary-0.0.0-canary.20270101.1": 0}

        def fake_api(endpoint, method="GET", allow_statuses=(), **_kwargs):
            if method == "GET" and endpoint.endswith("/releases?per_page=100&page=1"):
                return 200, page1
            if method == "GET" and endpoint.endswith("/releases?per_page=100&page=2"):
                return 200, page2
            if method == "GET" and endpoint.endswith("/tags?per_page=100&page=1"):
                return 200, tags_page
            if method == "GET" and "/releases/tags/canary-0.0.0-canary.20261231.2" in endpoint:
                return 404, {"message": "Not Found"}
            if method == "GET" and "/releases/tags/canary-0.0.0-canary.20261231.3" in endpoint:
                return 200, {"id": 999, "tag_name": "canary-0.0.0-canary.20261231.3"}
            if method == "DELETE":
                deletes.append(endpoint)
                if endpoint.endswith("canary-0.0.0-canary.20270101.1"):
                    tag_delete_attempts["canary-0.0.0-canary.20270101.1"] += 1
                    if tag_delete_attempts["canary-0.0.0-canary.20270101.1"] == 1:
                        raise build.ReleaseError("GitHub API DELETE failed (HTTP 503: Service Unavailable)")
                    return 422, {"message": "Reference does not exist"}
                return 204, None
            raise AssertionError(f"Unexpected call: {method} {endpoint}")

        with mock.patch.object(build, "gh_api", side_effect=fake_api):
            result = build.prune_track(
                "Noli-HQ/container-broker",
                "canary",
                keep=10,
                protect_tag="canary-0.0.0-canary.20270101.11",
                dry_run=False,
                sleep_fn=lambda _: None,
            )

        self.assertEqual(len(result["kept"]), 10)
        self.assertEqual([r["tag_name"] for r in result["pruned_releases"]], ["canary-0.0.0-canary.20270101.1"])
        self.assertEqual([r["id"] for r in result["pruned_drafts"]], [500])
        self.assertEqual(result["pruned_orphan_tags"], ["canary-0.0.0-canary.20261231.2"])
        self.assertEqual(deletes, [
            "repos/Noli-HQ/container-broker/releases/96",
            "repos/Noli-HQ/container-broker/git/refs/tags/canary-0.0.0-canary.20270101.1",
            "repos/Noli-HQ/container-broker/git/refs/tags/canary-0.0.0-canary.20270101.1",
            "repos/Noli-HQ/container-broker/releases/500",
            "repos/Noli-HQ/container-broker/git/refs/tags/canary-0.0.0-canary.20261231.2",
        ])

        # Dry-run performs zero DELETE requests.
        dry_deletes = []
        with mock.patch.object(
            build,
            "gh_api",
            side_effect=lambda ep, method="GET", **kw: dry_deletes.append(ep) if method == "DELETE" else fake_api(ep, method=method, **kw),
        ):
            build.prune_track(
                "Noli-HQ/container-broker",
                "canary",
                keep=10,
                protect_tag="canary-0.0.0-canary.20270101.11",
                dry_run=True,
            )
        self.assertEqual(dry_deletes, [])

        # Without protect_tag, Pass 1 prunes published releases beyond keep while Passes 2 & 3 skip
        # stale drafts and orphan tags so manual prune cannot race an in-flight publish.
        unprotected_deletes = []
        with mock.patch.object(
            build,
            "gh_api",
            side_effect=lambda ep, method="GET", **kw: (unprotected_deletes.append(ep), (204, None))[1] if method == "DELETE" else fake_api(ep, method=method, **kw),
        ):
            no_protect = build.prune_track(
                "Noli-HQ/container-broker",
                "canary",
                keep=10,
                protect_tag=None,
                dry_run=False,
                sleep_fn=lambda _: None,
            )
        self.assertEqual([r["tag_name"] for r in no_protect["pruned_releases"]], ["canary-0.0.0-canary.20270101.1"])
        self.assertEqual(no_protect["pruned_drafts"], [])
        self.assertEqual(no_protect["pruned_orphan_tags"], [])
        self.assertEqual(unprotected_deletes, [
            "repos/Noli-HQ/container-broker/releases/96",
            "repos/Noli-HQ/container-broker/git/refs/tags/canary-0.0.0-canary.20270101.1",
        ])

        # Generic 422 (not "Reference does not exist") fails closed.
        with mock.patch.object(build, "gh_api", return_value=(422, {"message": "Validation Failed"})):
            with self.assertRaises(build.ReleaseError):
                build.delete_tag_with_retry("Noli-HQ/container-broker", "canary-0.0.0-canary.20270101.1", "canary", retries=0)

    def test_public_and_redact_secrets(self):
        self.assertEqual(build.public("github.com/hashicorp/yamux"), "github.com/hashicorp/yamux")
        self.assertEqual(build.public("-s -w -X main.version=0.1.0"), "-s -w -X main.version=0.1.0")
        for bad in ("/Users/dev/project", "C:\\Users\\dev", "https://user:pass@example.com/repo"):
            with self.assertRaises(build.ReleaseError):
                build.public(bad)
        with mock.patch.dict(os.environ, {"GH_TOKEN": "example-redaction-token-value"}):
            redacted = build.redact_secrets(
                "failed with https://x:example-redaction-token-value@github.com token example-redaction-token-value"
            )
            self.assertNotIn("example-redaction-token-value", redacted)

    def test_pack_tar_gz_is_deterministic(self):
        files = {
            "noli-bridge": b"binary-bytes",
            "LICENSE": b"AGPL-3.0",
            "notices/MODULES.txt": b"inventory\n",
        }
        a = build.pack_tar_gz(files, "noli-bridge")
        b = build.pack_tar_gz(files, "noli-bridge")
        self.assertEqual(a, b)

    def test_verify_binary_format_headers(self):
        # Minimal valid static ELF64 header for linux/arm64 (0 program headers)
        elf = bytearray(64)
        elf[0:4] = b"\x7fELF"
        elf[4] = 2  # 64-bit
        elf[5] = 1  # little-endian
        struct.pack_into("<H", elf, 18, 0xB7)  # arm64
        build.verify_binary_format(bytes(elf), "linux", "arm64")
        with self.assertRaises(build.ReleaseError):
            build.verify_binary_format(bytes(elf), "linux", "amd64")

        # ELF with PT_INTERP must be rejected as non-static
        dyn_elf = bytearray(64 + 56)
        dyn_elf[:64] = elf
        struct.pack_into("<Q", dyn_elf, 32, 64)  # e_phoff
        struct.pack_into("<H", dyn_elf, 54, 56)  # e_phentsize
        struct.pack_into("<H", dyn_elf, 56, 1)   # e_phnum
        struct.pack_into("<I", dyn_elf, 64, 3)   # PT_INTERP
        with self.assertRaises(build.ReleaseError):
            build.verify_binary_format(bytes(dyn_elf), "linux", "arm64")

        # Minimal valid Mach-O 64-bit executable for darwin/arm64
        macho = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2) + b"\x00" * 16
        build.verify_binary_format(macho, "darwin", "arm64")

        # Minimal valid PE32+ console exe for windows/amd64
        pe = bytearray(256)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", pe, 0x84, 0x8664)  # amd64
        struct.pack_into("<H", pe, 0x96, 0x0002)  # IMAGE_FILE_EXECUTABLE_IMAGE
        opt = 0x80 + 24
        struct.pack_into("<H", pe, opt, 0x20B)    # PE32+
        struct.pack_into("<H", pe, opt + 68, 3)   # IMAGE_SUBSYSTEM_WINDOWS_CUI
        build.verify_binary_format(bytes(pe), "windows", "amd64")

    def test_bridge_protocol_version_parses(self):
        self.assertGreaterEqual(build.bridge_protocol_version(), 1)


if __name__ == "__main__":
    unittest.main()
