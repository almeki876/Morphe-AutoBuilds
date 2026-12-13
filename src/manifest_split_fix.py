"""Remove "split required" markers from a patched APK's binary manifest.

Some bundles (``.apkm``/``.xapk``/``.apks``) are produced by Android App
Bundle tooling, and their base module declares ``requiredSplitTypes`` (for
example ``base__abi,base__density``) on the ``<manifest>`` element. When the
CLI merges such a bundle into a single APK but leaves that attribute behind,
Android refuses to install the result: the package installer reports a missing
split, and Obtainium shows "failureIncompatible" ("the build does not match
this device").

A merged single APK is complete, so these markers are wrong and are removed.
Only ``requiredSplitTypes``, ``splitTypes`` and ``isSplitRequired`` on the root
``<manifest>`` element are touched; every other byte of the manifest stays.
"""

from __future__ import annotations

import os
import struct
import tempfile
import zipfile
from pathlib import Path

MANIFEST = "AndroidManifest.xml"
SPLIT_ATTRIBUTES = frozenset({"requiredSplitTypes", "splitTypes", "isSplitRequired"})

_RES_XML = 0x0003
_RES_STRING_POOL = 0x0001
_START_ELEMENT = 0x0102
_UTF8_FLAG = 0x100
_NO_INDEX = 0xFFFFFFFF
_ATTR_SIZE = 20
_ELEMENT_HEADER = 16
_ELEMENT_FIXED = 20


class ManifestSplitFixError(RuntimeError):
    """The manifest could not be parsed or rewritten safely."""


def _read_pool_string(data: bytes, pool_offset: int, index: int) -> str:
    (_, _, _, count, _, flags, strings_start, _) = struct.unpack_from(
        "<HHIIIIII", data, pool_offset
    )
    if index >= count:
        raise ManifestSplitFixError("string index outside the string pool")
    (rel,) = struct.unpack_from("<I", data, pool_offset + 28 + index * 4)
    pos = pool_offset + strings_start + rel
    if flags & _UTF8_FLAG:
        # Two length prefixes: UTF-16 character count, then UTF-8 byte count.
        first = data[pos]
        pos += 2 if first & 0x80 else 1
        second = data[pos]
        if second & 0x80:
            length = ((second & 0x7F) << 8) | data[pos + 1]
            pos += 2
        else:
            length = second
            pos += 1
        return data[pos : pos + length].decode("utf-8", "replace")
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        first = ((first & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
        pos += 2
    return data[pos : pos + first * 2].decode("utf-16-le", "replace")


def split_attribute_values(manifest: bytes) -> dict[str, str]:
    """Parse wrapper: structural corruption surfaces as ManifestSplitFixError.

    Audit D8: truncated data made the pool/attribute readers raise
    bare ``struct.error``/``IndexError``, which escaped callers as
    uncategorised crashes instead of a clean gate failure.
    """
    try:
        return _split_attribute_values_impl(manifest)
    except ManifestSplitFixError:
        raise
    except (struct.error, IndexError, OverflowError) as error:
        raise ManifestSplitFixError(
            f"manifest is malformed: {error}"
        ) from error


def _split_attribute_values_impl(manifest: bytes) -> dict[str, str]:
    """Return the split-marker attribute values on the ``<manifest>`` root.

    Only the attributes in :data:`SPLIT_ATTRIBUTES` are reported, and
    only when their value is a plain string (the form aapt/bundletool
    emit for ``requiredSplitTypes``/``splitTypes``). Returns an empty
    dict when the root element carries none of them. Raises
    :class:`ManifestSplitFixError` on a malformed manifest, mirroring
    :func:`strip_split_attributes`.
    """
    if len(manifest) < 16:
        raise ManifestSplitFixError("manifest is too small to be binary XML")
    magic, _, total = struct.unpack_from("<HHI", manifest, 0)
    if magic != _RES_XML or total != len(manifest):
        raise ManifestSplitFixError("manifest is not well-formed binary XML")

    pool_offset: int | None = None
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, _, chunk_size = struct.unpack_from("<HHI", manifest, offset)
        if chunk_size < 8 or offset + chunk_size > len(manifest):
            raise ManifestSplitFixError("corrupt chunk size in manifest")
        if chunk_type == _RES_STRING_POOL:
            pool_offset = offset
        elif chunk_type == _START_ELEMENT:
            if pool_offset is None:
                raise ManifestSplitFixError("string pool missing before first element")
            (name_index,) = struct.unpack_from("<I", manifest, offset + _ELEMENT_HEADER + 4)
            if _read_pool_string(manifest, pool_offset, name_index) != "manifest":
                return {}
            return _read_root_values(manifest, pool_offset, offset, chunk_size)
        offset += chunk_size
    return {}


def _read_root_values(
    manifest: bytes, pool_offset: int, offset: int, chunk_size: int
) -> dict[str, str]:
    base = offset + _ELEMENT_HEADER
    (_, _, attr_start, attr_size, attr_count, _, _, _) = struct.unpack_from(
        "<IIHHHHHH", manifest, base
    )
    if attr_size != _ATTR_SIZE or attr_start != _ELEMENT_FIXED:
        raise ManifestSplitFixError("unexpected attribute layout on <manifest>")
    attrs_at = base + attr_start
    if attrs_at + attr_count * _ATTR_SIZE > offset + chunk_size:
        raise ManifestSplitFixError("attributes overrun the <manifest> chunk")

    values: dict[str, str] = {}
    for i in range(attr_count):
        raw = manifest[attrs_at + i * _ATTR_SIZE : attrs_at + (i + 1) * _ATTR_SIZE]
        (attr_name,) = struct.unpack_from("<I", raw, 4)
        if attr_name == _NO_INDEX:
            continue
        text = _read_pool_string(manifest, pool_offset, attr_name)
        if text not in SPLIT_ATTRIBUTES:
            continue
        # Attribute layout: ns(4) name(4) rawValue(4) then the typed
        # value -- size(2) zero(1) type(1) data(4). Prefer the raw
        # string-pool value; fall back to a string-typed value.
        (raw_value,) = struct.unpack_from("<I", raw, 8)
        value: str | None = None
        if raw_value != _NO_INDEX:
            value = _read_pool_string(manifest, pool_offset, raw_value)
        elif raw[15] == 0x03:  # Res_value TYPE_STRING
            (data,) = struct.unpack_from("<I", raw, 16)
            if data != _NO_INDEX:
                value = _read_pool_string(manifest, pool_offset, data)
        if value is not None:
            values[text] = value
    return values


def required_split_types(manifest: bytes) -> list[str]:
    """Split-type tokens the base module declares as required.

    Reads ``android:requiredSplitTypes`` (for example
    ``"base__abi,base__density"``) off the ``<manifest>`` element.
    """
    raw = split_attribute_values(manifest).get("requiredSplitTypes", "")
    return [token.strip() for token in raw.split(",") if token.strip()]


def strip_split_attributes(manifest: bytes) -> tuple[bytes, list[str]]:
    """Return ``(new_manifest, removed_attribute_names)``; unchanged if none.

    Structural corruption is normalised to ManifestSplitFixError
    (audit D8), like :func:`split_attribute_values`.
    """
    try:
        return _strip_split_attributes_impl(manifest)
    except ManifestSplitFixError:
        raise
    except (struct.error, IndexError, OverflowError) as error:
        raise ManifestSplitFixError(
            f"manifest is malformed: {error}"
        ) from error


def _strip_split_attributes_impl(manifest: bytes) -> tuple[bytes, list[str]]:
    if len(manifest) < 16:
        raise ManifestSplitFixError("manifest is too small to be binary XML")
    magic, _, total = struct.unpack_from("<HHI", manifest, 0)
    if magic != _RES_XML or total != len(manifest):
        raise ManifestSplitFixError("manifest is not well-formed binary XML")

    pool_offset: int | None = None
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, _, chunk_size = struct.unpack_from("<HHI", manifest, offset)
        if chunk_size < 8 or offset + chunk_size > len(manifest):
            raise ManifestSplitFixError("corrupt chunk size in manifest")
        if chunk_type == _RES_STRING_POOL:
            pool_offset = offset
        elif chunk_type == _START_ELEMENT:
            if pool_offset is None:
                raise ManifestSplitFixError("string pool missing before first element")
            (name_index,) = struct.unpack_from("<I", manifest, offset + _ELEMENT_HEADER + 4)
            if _read_pool_string(manifest, pool_offset, name_index) != "manifest":
                return manifest, []
            return _rewrite_root(manifest, pool_offset, offset, chunk_size)
        offset += chunk_size
    return manifest, []


def _rewrite_root(
    manifest: bytes, pool_offset: int, offset: int, chunk_size: int
) -> tuple[bytes, list[str]]:
    base = offset + _ELEMENT_HEADER
    (ns, name, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx) = struct.unpack_from(
        "<IIHHHHHH", manifest, base
    )
    if attr_size != _ATTR_SIZE or attr_start != _ELEMENT_FIXED:
        raise ManifestSplitFixError("unexpected attribute layout on <manifest>")
    attrs_at = base + attr_start
    if attrs_at + attr_count * _ATTR_SIZE > offset + chunk_size:
        raise ManifestSplitFixError("attributes overrun the <manifest> chunk")

    kept: list[bytes] = []
    removed: list[str] = []
    new_position: dict[int, int] = {}
    for i in range(attr_count):
        raw = manifest[attrs_at + i * _ATTR_SIZE : attrs_at + (i + 1) * _ATTR_SIZE]
        (attr_name,) = struct.unpack_from("<I", raw, 4)
        text = _read_pool_string(manifest, pool_offset, attr_name) if attr_name != _NO_INDEX else ""
        if text in SPLIT_ATTRIBUTES:
            removed.append(text)
        else:
            kept.append(raw)
            new_position[i + 1] = len(kept)  # id/class/style indexes are 1-based
    if not removed:
        return manifest, []

    def remap(index: int) -> int:
        return new_position.get(index, 0)

    element = struct.pack(
        "<IIHHHHHH", ns, name, attr_start, attr_size, len(kept),
        remap(id_idx), remap(class_idx), remap(style_idx),
    )
    header = bytearray(manifest[offset : offset + _ELEMENT_HEADER])
    new_chunk_size = _ELEMENT_HEADER + _ELEMENT_FIXED + len(kept) * _ATTR_SIZE
    struct.pack_into("<I", header, 4, new_chunk_size)
    new_chunk = bytes(header) + element + b"".join(kept)

    out = bytearray(manifest[:offset]) + new_chunk + manifest[offset + chunk_size :]
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out), removed


def read_manifest(apk: Path) -> bytes:
    try:
        with zipfile.ZipFile(apk) as archive:
            return archive.read(MANIFEST)
    except (OSError, KeyError, zipfile.BadZipFile) as error:
        raise ManifestSplitFixError(f"cannot read {MANIFEST} from {apk}: {error}") from error


def required_split_attributes(apk: Path) -> list[str]:
    """Names of split-required markers present on the APK's ``<manifest>``."""
    return _find_split_attributes(read_manifest(apk))


def _find_split_attributes(manifest: bytes) -> list[str]:
    return strip_split_attributes(manifest)[1]


def set_version_code(manifest: bytes, code: int) -> bytes:
    """Return the manifest with the root ``versionCode`` set to ``code``.

    Morphe's bundle dropped its Change version code patch, so YouTube /
    YouTube Music shipped the stock versionCode again -- lower than the
    INT_MAX code earlier releases carried, which Android rejects as a
    downgrade (STATUS_FAILURE_INVALID). Pinning the code here keeps
    updates installable. Only the typed integer value of the existing
    ``versionCode`` attribute changes; a manifest without one is an
    error, never silently shipped.
    """
    try:
        return _set_version_code_impl(manifest, code)
    except ManifestSplitFixError:
        raise
    except (struct.error, IndexError, OverflowError) as error:
        raise ManifestSplitFixError(
            f"manifest is malformed: {error}"
        ) from error


def _set_version_code_impl(manifest: bytes, code: int) -> bytes:
    if len(manifest) < 16:
        raise ManifestSplitFixError("manifest is too small to be binary XML")
    magic, _, total = struct.unpack_from("<HHI", manifest, 0)
    if magic != _RES_XML or total != len(manifest):
        raise ManifestSplitFixError("manifest is not well-formed binary XML")

    pool_offset: int | None = None
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, _, chunk_size = struct.unpack_from("<HHI", manifest, offset)
        if chunk_size < 8 or offset + chunk_size > len(manifest):
            raise ManifestSplitFixError("corrupt chunk size in manifest")
        if chunk_type == _RES_STRING_POOL:
            pool_offset = offset
        elif chunk_type == _START_ELEMENT:
            if pool_offset is None:
                raise ManifestSplitFixError("string pool missing before first element")
            (name_index,) = struct.unpack_from(
                "<I", manifest, offset + _ELEMENT_HEADER + 4
            )
            if _read_pool_string(manifest, pool_offset, name_index) != "manifest":
                raise ManifestSplitFixError("root element is not <manifest>")
            base = offset + _ELEMENT_HEADER
            (_, _, attr_start, attr_size, attr_count, _, _, _) = (
                struct.unpack_from("<IIHHHHHH", manifest, base)
            )
            if attr_size != _ATTR_SIZE or attr_start != _ELEMENT_FIXED:
                raise ManifestSplitFixError(
                    "unexpected attribute layout on <manifest>"
                )
            attrs_at = base + attr_start
            if attrs_at + attr_count * _ATTR_SIZE > offset + chunk_size:
                raise ManifestSplitFixError(
                    "attributes overrun the <manifest> chunk"
                )
            for i in range(attr_count):
                at = attrs_at + i * _ATTR_SIZE
                (attr_name,) = struct.unpack_from("<I", manifest, at + 4)
                if attr_name == _NO_INDEX:
                    continue
                if _read_pool_string(manifest, pool_offset, attr_name) != "versionCode":
                    continue
                out = bytearray(manifest)
                # rawValue: no string form; typed value: INT_DEC (0x10).
                struct.pack_into("<I", out, at + 8, _NO_INDEX)
                struct.pack_into("<HBBI", out, at + 12, 8, 0, 0x10, code)
                return bytes(out)
            raise ManifestSplitFixError("<manifest> has no versionCode attribute")
        offset += chunk_size
    raise ManifestSplitFixError("no root element in manifest")


def rewrite_version_code(apk: Path, code: int) -> None:
    """Set the APK manifest's versionCode in place, before align/sign."""
    fixed = set_version_code(read_manifest(apk), code)
    _rewrite_apk_manifest(apk, fixed)


def package_and_version_code(apk: Path) -> tuple[str, int]:
    """Return (package, versionCode) from the root <manifest> element."""
    manifest = read_manifest(apk)
    try:
        return _package_and_version_code_impl(manifest)
    except ManifestSplitFixError:
        raise
    except (struct.error, IndexError, OverflowError) as error:
        raise ManifestSplitFixError(
            f"manifest is malformed: {error}"
        ) from error


def _package_and_version_code_impl(manifest: bytes) -> tuple[str, int]:
    if len(manifest) < 16:
        raise ManifestSplitFixError("manifest is too small to be binary XML")
    magic, _, total = struct.unpack_from("<HHI", manifest, 0)
    if magic != _RES_XML or total != len(manifest):
        raise ManifestSplitFixError("manifest is not well-formed binary XML")
    pool_offset: int | None = None
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, _, chunk_size = struct.unpack_from("<HHI", manifest, offset)
        if chunk_size < 8 or offset + chunk_size > len(manifest):
            raise ManifestSplitFixError("corrupt chunk size in manifest")
        if chunk_type == _RES_STRING_POOL:
            pool_offset = offset
        elif chunk_type == _START_ELEMENT:
            if pool_offset is None:
                raise ManifestSplitFixError("string pool missing before first element")
            (name_index,) = struct.unpack_from(
                "<I", manifest, offset + _ELEMENT_HEADER + 4
            )
            if _read_pool_string(manifest, pool_offset, name_index) != "manifest":
                raise ManifestSplitFixError("root element is not <manifest>")
            base = offset + _ELEMENT_HEADER
            (_, _, attr_start, attr_size, attr_count, _, _, _) = (
                struct.unpack_from("<IIHHHHHH", manifest, base)
            )
            if attr_size != _ATTR_SIZE or attr_start != _ELEMENT_FIXED:
                raise ManifestSplitFixError(
                    "unexpected attribute layout on <manifest>"
                )
            attrs_at = base + attr_start
            if attrs_at + attr_count * _ATTR_SIZE > offset + chunk_size:
                raise ManifestSplitFixError(
                    "attributes overrun the <manifest> chunk"
                )
            package: str | None = None
            code: int | None = None
            for i in range(attr_count):
                at = attrs_at + i * _ATTR_SIZE
                (attr_name,) = struct.unpack_from("<I", manifest, at + 4)
                if attr_name == _NO_INDEX:
                    continue
                text = _read_pool_string(manifest, pool_offset, attr_name)
                if text == "package":
                    (raw_value,) = struct.unpack_from("<I", manifest, at + 8)
                    if raw_value != _NO_INDEX:
                        package = _read_pool_string(manifest, pool_offset, raw_value)
                    elif manifest[at + 15] == 0x03:
                        (data,) = struct.unpack_from("<I", manifest, at + 16)
                        if data != _NO_INDEX:
                            package = _read_pool_string(manifest, pool_offset, data)
                elif text == "versionCode":
                    (data,) = struct.unpack_from("<i", manifest, at + 16)
                    code = data
            if not package or code is None:
                raise ManifestSplitFixError(
                    "<manifest> lacks package or versionCode"
                )
            return package, code
        offset += chunk_size
    raise ManifestSplitFixError("no root element in manifest")


def extract_native_libs(manifest: bytes) -> bool | None:
    """``android:extractNativeLibs`` on ``<application>``; None if absent."""
    try:
        return _extract_native_libs_impl(manifest)
    except ManifestSplitFixError:
        raise
    except (struct.error, IndexError, OverflowError) as error:
        raise ManifestSplitFixError(
            f"manifest is malformed: {error}"
        ) from error


def _extract_native_libs_impl(manifest: bytes) -> bool | None:
    if len(manifest) < 16:
        raise ManifestSplitFixError("manifest is too small to be binary XML")
    magic, _, total = struct.unpack_from("<HHI", manifest, 0)
    if magic != _RES_XML or total != len(manifest):
        raise ManifestSplitFixError("manifest is not well-formed binary XML")

    pool_offset: int | None = None
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, _, chunk_size = struct.unpack_from("<HHI", manifest, offset)
        if chunk_size < 8 or offset + chunk_size > len(manifest):
            raise ManifestSplitFixError("corrupt chunk size in manifest")
        if chunk_type == _RES_STRING_POOL:
            pool_offset = offset
        elif chunk_type == _START_ELEMENT:
            if pool_offset is None:
                raise ManifestSplitFixError("string pool missing before first element")
            (name_index,) = struct.unpack_from(
                "<I", manifest, offset + _ELEMENT_HEADER + 4
            )
            if _read_pool_string(manifest, pool_offset, name_index) == "application":
                base = offset + _ELEMENT_HEADER
                (_, _, attr_start, attr_size, attr_count, _, _, _) = (
                    struct.unpack_from("<IIHHHHHH", manifest, base)
                )
                if attr_size != _ATTR_SIZE or attr_start != _ELEMENT_FIXED:
                    raise ManifestSplitFixError(
                        "unexpected attribute layout on <application>"
                    )
                attrs_at = base + attr_start
                if attrs_at + attr_count * _ATTR_SIZE > offset + chunk_size:
                    raise ManifestSplitFixError(
                        "attributes overrun the <application> chunk"
                    )
                for i in range(attr_count):
                    at = attrs_at + i * _ATTR_SIZE
                    (attr_name,) = struct.unpack_from("<I", manifest, at + 4)
                    if attr_name == _NO_INDEX:
                        continue
                    if _read_pool_string(manifest, pool_offset, attr_name) != (
                        "extractNativeLibs"
                    ):
                        continue
                    # Typed value at +12: size(2) zero(1) type(1) data(4);
                    # TYPE_INT_BOOLEAN is 0x12, data is 0 / 0xFFFFFFFF.
                    if manifest[at + 15] != 0x12:
                        raise ManifestSplitFixError(
                            "extractNativeLibs is not a boolean attribute"
                        )
                    (data,) = struct.unpack_from("<I", manifest, at + 16)
                    return data != 0
                return None
        offset += chunk_size
    return None


def compressed_native_libs(apk: Path) -> list[str]:
    """``lib/<abi>/*.so`` entries stored compressed in the APK."""
    try:
        with zipfile.ZipFile(apk) as archive:
            return [
                info.filename
                for info in archive.infolist()
                if info.filename.startswith("lib/")
                and info.filename.endswith(".so")
                and info.compress_type != zipfile.ZIP_STORED
            ]
    except (OSError, zipfile.BadZipFile) as error:
        raise ManifestSplitFixError(f"cannot read {apk}: {error}") from error


def uninstallable_native_libs(apk: Path) -> list[str]:
    """Compressed native libs Android will refuse, or [] if installable.

    With ``extractNativeLibs=false`` the installer maps ``.so`` files
    straight out of the APK, so each one must be stored uncompressed
    (and page-aligned, which zipalign then provides). A compressed
    library -- e.g. one a patch bundle adds, like Morphe YouTube's
    libass.so -- makes PackageInstaller reject the whole APK with
    STATUS_FAILURE_INVALID even though the signature verifies and
    zipalign is happy. With extraction enabled (the default) the
    libraries are unpacked at install time, so compression is fine.
    """
    if extract_native_libs(read_manifest(apk)) is not False:
        return []
    return compressed_native_libs(apk)


def store_native_libs(apk: Path) -> list[str]:
    """Store compressed native libs uncompressed when required.

    Returns the entry names rewritten; the APK is untouched when
    nothing needs it. Callers must run this BEFORE zip alignment and
    signing: alignment then page-aligns the stored libraries.
    """
    targets = uninstallable_native_libs(apk)
    if not targets:
        return []
    wanted = frozenset(targets)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{apk.name}.", suffix=".tmp", dir=apk.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with zipfile.ZipFile(apk) as src, zipfile.ZipFile(tmp, "w") as dst:
            for info in src.infolist():
                clone = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                clone.compress_type = (
                    zipfile.ZIP_STORED
                    if info.filename in wanted
                    else info.compress_type
                )
                clone.external_attr = info.external_attr
                clone.create_system = info.create_system
                dst.writestr(clone, src.read(info.filename))
        tmp.replace(apk)
    except Exception as error:
        raise ManifestSplitFixError(f"could not rewrite {apk}: {error}") from error
    finally:
        tmp.unlink(missing_ok=True)
    return targets


def _rewrite_apk_manifest(apk: Path, fixed: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{apk.name}.", suffix=".tmp", dir=apk.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with zipfile.ZipFile(apk) as src, zipfile.ZipFile(tmp, "w") as dst:
            for info in src.infolist():
                data = fixed if info.filename == MANIFEST else src.read(info.filename)
                clone = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                clone.compress_type = info.compress_type
                clone.external_attr = info.external_attr
                clone.create_system = info.create_system
                dst.writestr(clone, data)
        tmp.replace(apk)
    except Exception as error:
        raise ManifestSplitFixError(f"could not rewrite {apk}: {error}") from error
    finally:
        tmp.unlink(missing_ok=True)


def strip_required_splits(apk: Path) -> list[str]:
    """Remove split-required markers in place. Returns the removed names.

    The APK is rewritten only when a marker is present, so ordinary builds pay
    nothing. Callers must run this BEFORE zip alignment and signing: both
    depend on the final bytes.
    """
    manifest = read_manifest(apk)
    fixed, removed = strip_split_attributes(manifest)
    if not removed:
        return []

    fd, tmp_name = tempfile.mkstemp(prefix=f".{apk.name}.", suffix=".tmp", dir=apk.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        with zipfile.ZipFile(apk) as src, zipfile.ZipFile(tmp, "w") as dst:
            for info in src.infolist():
                data = fixed if info.filename == MANIFEST else src.read(info.filename)
                clone = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                clone.compress_type = info.compress_type
                clone.external_attr = info.external_attr
                clone.create_system = info.create_system
                dst.writestr(clone, data)
        tmp.replace(apk)
    except Exception as error:
        raise ManifestSplitFixError(f"could not rewrite {apk}: {error}") from error
    finally:
        tmp.unlink(missing_ok=True)
    return removed
