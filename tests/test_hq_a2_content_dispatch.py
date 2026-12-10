"""HQ-C-04: content-based plain/container dispatch.

A genuine single APK must never be rejected because of its name:
server-assigned names (``download.php``, ``.bin``, no extension)
used to be deterministically treated as "split containers" by the
filename-suffix dispatch in apk_identity / apk_language / __main__,
and the cache force-renamed unknown suffixes to ``.apk``,
manufacturing names that misdescribed containers. Dispatch is now
on ZIP content (root AndroidManifest.xml = plain APK; nested APK
modules with no root manifest = container), and the cache keeps
original suffixes.
"""

import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from src import apk_cache, apk_identity, apk_language
from src.apk_identity import ApkIdentity


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def _plain_apk_bytes(extra: dict[str, bytes] | None = None) -> bytes:
    entries = {"AndroidManifest.xml": b"manifest", "classes.dex": b"dex"}
    entries.update(extra or {})
    return _zip_bytes(entries)


def _container_bytes() -> bytes:
    return _zip_bytes(
        {
            "base.apk": _plain_apk_bytes(),
            "config.arm64_v8a.apk": _plain_apk_bytes(),
        }
    )


class IsSplitContainerTests(unittest.TestCase):
    def _write(self, directory: Path, name: str, payload: bytes) -> Path:
        path = directory / name
        path.write_bytes(payload)
        return path

    def test_plain_apk_under_misleading_names_is_not_container(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("payload.bin", "download.php", "payload"):
                path = self._write(root, name, _plain_apk_bytes())
                self.assertFalse(apk_identity.is_split_container(path), name)

    def test_container_under_apk_name_is_container(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self._write(Path(temp), "bundle.apk", _container_bytes())
            self.assertTrue(apk_identity.is_split_container(path))

    def test_agreeing_names_still_dispatch_by_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            plain = self._write(root, "app.apk", _plain_apk_bytes())
            container = self._write(root, "bundle.apks", _container_bytes())
            self.assertFalse(apk_identity.is_split_container(plain))
            self.assertTrue(apk_identity.is_split_container(container))


class ReadIdentityDispatchTests(unittest.TestCase):
    def test_plain_apk_named_php_read_as_plain(self) -> None:
        expected = ApkIdentity("com.example.app", "1.2.3", "123")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "download.php"
            path.write_bytes(_plain_apk_bytes())
            with mock.patch.object(
                apk_identity, "find_aapt", return_value="aapt"
            ), mock.patch.object(
                apk_identity, "_read_plain_apk_identity", return_value=expected
            ) as plain:
                self.assertEqual(apk_identity.read_identity(path), expected)
            plain.assert_called_once_with(path, "aapt")

    def test_container_named_apk_read_as_container(self) -> None:
        expected = ApkIdentity("com.example.app", "1.2.3", "123")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.apk"
            # Nested payloads are opaque bytes (mirroring the existing
            # container fixtures): identity comes from the mocked plain
            # reader, and no base manifest is extractable.
            path.write_bytes(
                _zip_bytes({"base.apk": b"base", "config.en.apk": b"lang"})
            )
            seen: list[Path] = []

            def fake_plain(extracted: Path, _aapt: str) -> ApkIdentity:
                seen.append(extracted)
                return expected

            with mock.patch.object(
                apk_identity, "find_aapt", return_value="aapt"
            ), mock.patch.object(
                apk_identity, "_read_plain_apk_identity", side_effect=fake_plain
            ):
                self.assertEqual(apk_identity.read_identity(path), expected)
            # Container dispatch extracts nested modules; the plain
            # reader never sees the container file itself.
            self.assertTrue(seen)
            self.assertNotIn(path, seen)

    def test_signing_certs_plain_apk_named_bin_read_as_plain(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "payload.bin"
            path.write_bytes(_plain_apk_bytes())
            with mock.patch.object(
                apk_identity, "find_apksigner", return_value="apksigner"
            ), mock.patch.object(
                apk_identity, "_certs_from_apksigner", return_value={"a" * 64}
            ) as certs:
                self.assertEqual(
                    apk_identity.read_signing_certs(path), [{"a" * 64}]
                )
            certs.assert_called_once_with("apksigner", path)

    def test_signing_certs_container_named_apk_read_as_container(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.apk"
            path.write_bytes(_container_bytes())
            seen: list[Path] = []

            def fake_certs(_signer: str, extracted: Path) -> set[str]:
                seen.append(extracted)
                return {"b" * 64}

            with mock.patch.object(
                apk_identity, "find_apksigner", return_value="apksigner"
            ), mock.patch.object(
                apk_identity, "_certs_from_apksigner", side_effect=fake_certs
            ):
                self.assertEqual(
                    apk_identity.read_signing_certs(path),
                    [{"b" * 64}, {"b" * 64}],
                )
            self.assertEqual(len(seen), 2)
            self.assertNotIn(path, seen)


class JapaneseInspectionDispatchTests(unittest.TestCase):
    def test_plain_apk_named_bin_inspected_as_plain(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "payload.bin"
            path.write_bytes(
                _plain_apk_bytes({"res/values-ja/strings.xml": b"<resources/>"})
            )
            with mock.patch.object(apk_language, "_find_aapt", return_value=None):
                result = apk_language.inspect_japanese_resources(path)
            self.assertIs(
                result.status, apk_language.JapaneseResourceStatus.PRESENT
            )

    def test_container_named_apk_inspected_as_container(self) -> None:
        module = _plain_apk_bytes(
            {
                "resources.arsc": b"resources",
                "res/values-ja/strings.xml": b"<resources/>",
            }
        )
        container = _zip_bytes({"base.apk": module})
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.apk"
            path.write_bytes(container)
            with mock.patch.object(apk_language, "_find_aapt", return_value=None):
                result = apk_language.inspect_japanese_resources(path)
            self.assertIs(
                result.status, apk_language.JapaneseResourceStatus.PRESENT
            )


class CacheSuffixTests(unittest.TestCase):
    def test_stage_preserves_unknown_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / "payload.bin"
            payload.write_bytes(_plain_apk_bytes())
            with mock.patch.object(apk_cache, "CACHE_DIR", root / "cache"):
                staged = apk_cache.stage(
                    payload, "com.example.app", "1.0", "apkmirror"
                )
            self.assertIsNotNone(staged)
            assert staged is not None
            self.assertTrue(staged.name.endswith(".bin"), staged.name)
            self.assertIsNotNone(apk_cache.parse_asset_name(staged.name))

    def test_stage_extensionless_container_gets_container_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / "payload"
            payload.write_bytes(_container_bytes())
            with mock.patch.object(apk_cache, "CACHE_DIR", root / "cache"):
                staged = apk_cache.stage(
                    payload, "com.example.app", "1.0", "apkmirror"
                )
            self.assertIsNotNone(staged)
            assert staged is not None
            # Previously force-renamed to .apk, manufacturing a name
            # that claimed the container was a plain APK.
            self.assertTrue(staged.name.endswith(".apks"), staged.name)

    def test_stage_extensionless_plain_apk_gets_apk_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / "payload"
            payload.write_bytes(_plain_apk_bytes())
            with mock.patch.object(apk_cache, "CACHE_DIR", root / "cache"):
                staged = apk_cache.stage(
                    payload, "com.example.app", "1.0", "apkmirror"
                )
            self.assertIsNotNone(staged)
            assert staged is not None
            self.assertTrue(staged.name.endswith(".apk"), staged.name)

    def test_copy_for_build_preserves_misleading_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "asset.bin"
            source.write_bytes(_plain_apk_bytes())
            previous = Path.cwd()
            os.chdir(root)
            try:
                restored = apk_cache._copy_for_build(
                    source, "example", "1.0"
                )
            finally:
                os.chdir(previous)
            self.assertEqual(restored.name, "cached-example-v1.0.bin")
            self.assertEqual(
                (root / restored.name).read_bytes(), _plain_apk_bytes()
            )


if __name__ == "__main__":
    unittest.main()
