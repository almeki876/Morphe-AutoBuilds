from __future__ import annotations

import importlib.util
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

# src/__init__.py needs network libraries; load the standalone module directly.
_SPEC = importlib.util.spec_from_file_location(
    "manifest_split_fix", Path(__file__).resolve().parents[1] / "src" / "manifest_split_fix.py"
)
fix = importlib.util.module_from_spec(_SPEC)
sys.modules["manifest_split_fix"] = fix
_SPEC.loader.exec_module(fix)


def _pool(strings: list[str]) -> bytes:
    blobs, offsets, pos = [], [], 0
    for text in strings:
        raw = text.encode("utf-16-le")
        blob = struct.pack("<H", len(text)) + raw + b"\0\0"
        offsets.append(pos)
        blobs.append(blob)
        pos += len(blob)
    data = b"".join(blobs)
    data += b"\0" * (-len(data) % 4)
    strings_start = 28 + 4 * len(strings)
    size = strings_start + len(data)
    head = struct.pack("<HHIIIIII", 1, 28, size, len(strings), 0, 0, strings_start, 0)
    return head + b"".join(struct.pack("<I", o) for o in offsets) + data


def _attr(name_idx: int, raw: int = 0xFFFFFFFF, dtype: int = 0x10, data: int = 0) -> bytes:
    return struct.pack("<IIIHBBI", 0xFFFFFFFF, name_idx, raw, 8, 0, dtype, data)


def _binary_manifest(extra_attrs: list[str], id_attr: int = 0) -> bytes:
    names = ["manifest", "package", "versionCode"] + extra_attrs
    pool = _pool(names)
    attrs = [_attr(1), _attr(2, data=7)] + [_attr(3 + i) for i in range(len(extra_attrs))]
    element = struct.pack(
        "<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, len(attrs), id_attr, 0, 0
    )
    start_body = element + b"".join(attrs)
    start = struct.pack("<HHIII", 0x0102, 16, 16 + len(start_body), 1, 0xFFFFFFFF) + start_body
    end_body = struct.pack("<II", 0xFFFFFFFF, 0)
    end = struct.pack("<HHIII", 0x0103, 16, 16 + len(end_body), 1, 0xFFFFFFFF) + end_body
    body = pool + start + end
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def _make_apk(path: Path, manifest: bytes) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"dex\n035\0" + b"x" * 64, zipfile.ZIP_DEFLATED)
        archive.writestr("resources.arsc", b"arsc" * 8)


class StripSplitAttributesTests(unittest.TestCase):
    def test_removes_split_markers_and_keeps_other_attributes(self) -> None:
        original = _binary_manifest(["requiredSplitTypes", "splitTypes", "isSplitRequired"])
        fixed, removed = fix.strip_split_attributes(original)
        self.assertEqual(removed, ["requiredSplitTypes", "splitTypes", "isSplitRequired"])
        self.assertEqual(len(original) - len(fixed), 3 * 20)
        self.assertEqual(struct.unpack_from("<I", fixed, 4)[0], len(fixed))
        again, removed_again = fix.strip_split_attributes(fixed)
        self.assertEqual((again, removed_again), (fixed, []))

    def test_manifest_without_markers_is_unchanged(self) -> None:
        original = _binary_manifest(["extra"])
        self.assertEqual(fix.strip_split_attributes(original), (original, []))

    def test_rejects_non_manifest_data(self) -> None:
        with self.assertRaises(fix.ManifestSplitFixError):
            fix.strip_split_attributes(b"not xml at all, definitely")


class StripRequiredSplitsTests(unittest.TestCase):
    def test_apk_is_rewritten_only_when_needed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.apk"
            _make_apk(broken, _binary_manifest(["requiredSplitTypes", "splitTypes"]))
            self.assertEqual(
                fix.required_split_attributes(broken), ["requiredSplitTypes", "splitTypes"]
            )
            self.assertEqual(fix.strip_required_splits(broken), ["requiredSplitTypes", "splitTypes"])
            self.assertEqual(fix.required_split_attributes(broken), [])
            with zipfile.ZipFile(broken) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(
                    archive.namelist(), ["AndroidManifest.xml", "classes.dex", "resources.arsc"]
                )
                self.assertEqual(archive.read("resources.arsc"), b"arsc" * 8)

            clean = Path(tmp) / "clean.apk"
            _make_apk(clean, _binary_manifest(["extra"]))
            before = clean.read_bytes()
            self.assertEqual(fix.strip_required_splits(clean), [])
            self.assertEqual(clean.read_bytes(), before)


def _manifest_with_application(extract: bool | None) -> bytes:
    names = ["manifest", "package", "versionCode", "application", "extractNativeLibs"]
    pool = _pool(names)

    def element(name_idx: int, attrs: list[bytes]) -> bytes:
        body = struct.pack(
            "<IIHHHHHH", 0xFFFFFFFF, name_idx, 20, 20, len(attrs), 0, 0, 0
        ) + b"".join(attrs)
        return struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    def end(name_idx: int) -> bytes:
        body = struct.pack("<II", 0xFFFFFFFF, name_idx)
        return struct.pack("<HHIII", 0x0103, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    app_attrs = (
        []
        if extract is None
        else [_attr(4, dtype=0x12, data=0xFFFFFFFF if extract else 0)]
    )
    body = (
        pool
        + element(0, [_attr(1), _attr(2, data=7)])
        + element(3, app_attrs)
        + end(3)
        + end(0)
    )
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def _make_apk_with_lib(path: Path, manifest: bytes) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr(
            "lib/arm64-v8a/libass.so", b"\x7fELF" + b"x" * 4096, zipfile.ZIP_DEFLATED
        )
        archive.writestr(
            "lib/arm64-v8a/libok.so", b"\x7fELF" + b"y" * 64, zipfile.ZIP_STORED
        )
        archive.writestr("classes.dex", b"dex\n035\0" + b"x" * 64, zipfile.ZIP_DEFLATED)


class StoreNativeLibsTests(unittest.TestCase):
    def test_extract_false_stores_compressed_libs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "yt.apk"
            _make_apk_with_lib(apk, _manifest_with_application(False))
            self.assertIs(fix.extract_native_libs(fix.read_manifest(apk)), False)
            self.assertEqual(
                fix.uninstallable_native_libs(apk), ["lib/arm64-v8a/libass.so"]
            )
            self.assertEqual(
                fix.store_native_libs(apk), ["lib/arm64-v8a/libass.so"]
            )
            self.assertEqual(fix.uninstallable_native_libs(apk), [])
            with zipfile.ZipFile(apk) as archive:
                self.assertIsNone(archive.testzip())
                types = {i.filename: i.compress_type for i in archive.infolist()}
                self.assertEqual(types["lib/arm64-v8a/libass.so"], zipfile.ZIP_STORED)
                self.assertEqual(types["classes.dex"], zipfile.ZIP_DEFLATED)
                self.assertEqual(
                    archive.read("lib/arm64-v8a/libass.so"), b"\x7fELF" + b"x" * 4096
                )
            # Idempotent: nothing left to store.
            self.assertEqual(fix.store_native_libs(apk), [])

    def test_extract_true_or_absent_leaves_apk_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for extract in (True, None):
                apk = Path(tmp) / f"app-{extract}.apk"
                _make_apk_with_lib(apk, _manifest_with_application(extract))
                before = apk.read_bytes()
                self.assertEqual(fix.uninstallable_native_libs(apk), [])
                self.assertEqual(fix.store_native_libs(apk), [])
                self.assertEqual(apk.read_bytes(), before)


class PipelineWiringTests(unittest.TestCase):
    def test_build_strips_before_alignment_and_checks_after_signing(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "src" / "__main__.py").read_text(encoding="utf-8")
        strip = text.index("manifest_split_fix.strip_required_splits(output_apk)")
        align = text.index("_align_apk(output_apk)")
        sign = text.index("_sign_apk(output_apk, signed_apk, app_name)")
        check = text.index("manifest_split_fix.required_split_attributes(signed_apk)")
        self.assertLess(strip, align)
        self.assertLess(align, sign)
        self.assertLess(sign, check)

    def test_build_stores_native_libs_before_alignment_and_checks_after_signing(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "src" / "__main__.py").read_text(encoding="utf-8")
        store = text.index("manifest_split_fix.store_native_libs(output_apk)")
        align = text.index("_align_apk(output_apk)")
        sign = text.index("_sign_apk(output_apk, signed_apk, app_name)")
        check = text.index("manifest_split_fix.uninstallable_native_libs(signed_apk)")
        self.assertLess(store, align)
        self.assertLess(align, sign)
        self.assertLess(sign, check)


if __name__ == "__main__":
    unittest.main()
