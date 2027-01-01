import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402


class ReleaseBuildTests(unittest.TestCase):
    def test_tag_validation(self):
        for valid in ("v0.1.0", "v1.2.3", "v0.1.0-rc.1", "v1.0.0-alpha.1+build.42"):
            self.assertIsNotNone(build.TAG_RE.fullmatch(valid), valid)
        for invalid in ("0.1.0", "v01.0.0", "v1.2", "v1.2.3-", "latest"):
            self.assertIsNone(build.TAG_RE.fullmatch(invalid), invalid)

    def test_public_rejects_local_paths_and_userinfo(self):
        self.assertEqual(build.public("github.com/hashicorp/yamux"), "github.com/hashicorp/yamux")
        self.assertEqual(build.public("-s -w -X main.version=0.1.0"), "-s -w -X main.version=0.1.0")
        for bad in ("/Users/dev/project", "C:\\Users\\dev", "https://user:pass@example.com/repo"):
            with self.assertRaises(build.ReleaseError):
                build.public(bad)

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
