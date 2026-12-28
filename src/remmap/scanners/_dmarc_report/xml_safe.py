"""Hardened XML parsing and bounded archive decompression (XXE, billion-laughs, zip-bomb & zip-slip guards)."""

from __future__ import annotations

import gzip
import io
import os
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

DEFAULT_MAX_XML_BYTES = 50 * 1024 * 1024          # 50 MiB uncompressed XML limit
DEFAULT_MAX_ARCHIVE_BYTES = 100 * 1024 * 1024     # 100 MiB total extracted limit per archive
DEFAULT_MAX_ARCHIVE_MEMBERS = 256                 # Max files inside a single zip archive
DEFAULT_MAX_COMPRESSION_RATIO = 200.0             # Flag extreme zip-bomb expansion ratios (when compressed >= 1 KiB)
DEFAULT_MAX_XML_DEPTH = 64                        # Guard against pathological nesting depth

_FORBIDDEN_XML_PATTERNS = (
    re.compile(rb"<!\s*DOCTYPE\b", re.IGNORECASE),
    re.compile(rb"<!\s*ENTITY\b", re.IGNORECASE),
    re.compile(rb"<!\s*ELEMENT\b", re.IGNORECASE),
    re.compile(rb"<!\s*ATTLIST\b", re.IGNORECASE),
    re.compile(rb"<!\s*NOTATION\b", re.IGNORECASE),
)


class UnsafeXmlError(ValueError):
    """Raised when XML input violates XXE, entity expansion, size, or nesting safety rules."""


class UnsafeArchiveError(ValueError):
    """Raised when a .gz or .zip archive violates decompression size, ratio, or path traversal limits."""


def _check_xml_depth(elem: ET.Element, max_depth: int) -> None:
    stack: list[tuple[ET.Element, int]] = [(elem, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise UnsafeXmlError(f"XML nesting depth exceeds maximum allowed ({max_depth})")
        for child in node:
            stack.append((child, depth + 1))


def safe_parse_xml_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_depth: int = DEFAULT_MAX_XML_DEPTH,
) -> ET.Element:
    """Safely parse XML bytes while rejecting DOCTYPE/ENTITY declarations, oversized payloads, and deep nesting."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    raw = bytes(data)
    if len(raw) > max_bytes:
        raise UnsafeXmlError(f"XML payload size ({len(raw)} bytes) exceeds limit ({max_bytes} bytes)")
    if not raw.strip():
        raise UnsafeXmlError("XML payload is empty")

    for pat in _FORBIDDEN_XML_PATTERNS:
        if pat.search(raw):
            raise UnsafeXmlError(
                "XML contains forbidden DTD/DOCTYPE/ENTITY declaration (blocked to prevent XXE/billion-laughs)"
            )

    # Also verify decoded text in case of UTF-16 streams
    for enc in ("utf-16", "utf-16-le", "utf-16-be"):
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00<\x00!" in raw[:4096]:
            try:
                decoded = raw.decode(enc, errors="ignore")
                if re.search(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", decoded, re.IGNORECASE):
                    raise UnsafeXmlError(
                        "XML contains forbidden DTD/DOCTYPE/ENTITY declaration in UTF-16 stream"
                    )
            except UnicodeError:
                pass
            break

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML: {exc}") from exc

    _check_xml_depth(root, max_depth)
    return root


def safe_parse_xml_text(
    text: str,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_depth: int = DEFAULT_MAX_XML_DEPTH,
) -> ET.Element:
    return safe_parse_xml_bytes(text.encode("utf-8"), max_bytes=max_bytes, max_depth=max_depth)


def _read_bounded_stream(stream: Any, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65536
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UnsafeArchiveError(
                f"Decompressed size of '{label}' exceeds limit ({max_bytes} bytes); possible zip/gzip bomb"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def safe_decompress_gzip_bytes(
    compressed: bytes,
    *,
    label: str = "<gzip>",
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> bytes:
    """Decompress gzip bytes with strict output size and expansion ratio limits."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as gz:
            out = _read_bounded_stream(gz, max_bytes=max_bytes, label=label)
    except UnsafeArchiveError:
        raise
    except (OSError, EOFError, ValueError) as exc:
        raise ValueError(f"Invalid gzip archive '{label}': {exc}") from exc

    comp_len = len(compressed)
    if comp_len >= 1024 and len(out) / comp_len > max_ratio:
        raise UnsafeArchiveError(
            f"Gzip expansion ratio ({len(out) / comp_len:.1f}x) for '{label}' exceeds limit ({max_ratio:.0f}x)"
        )
    return out


def safe_decompress_gzip_file(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> bytes:
    comp_bytes = path.read_bytes()
    return safe_decompress_gzip_bytes(comp_bytes, label=str(path), max_bytes=max_bytes, max_ratio=max_ratio)


def _is_unsafe_zip_member(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return True
    if os.path.isabs(name):
        return True
    norm = name.replace("\\", "/")
    parts = norm.split("/")
    if ".." in parts:
        return True
    if len(parts[0]) == 2 and parts[0][1] == ":":
        return True
    return False


def safe_extract_zip_bytes(
    archive_bytes: bytes,
    *,
    label: str = "<zip>",
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_member_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_members: int = DEFAULT_MAX_ARCHIVE_MEMBERS,
    max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> list[tuple[str, bytes]]:
    """Safely read members from a ZIP archive in memory with zip-bomb and zip-slip guards."""
    extracted: list[tuple[str, bytes]] = []
    total_uncompressed = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(archive_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid zip archive '{label}': {exc}") from exc

    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > max_members:
            raise UnsafeArchiveError(
                f"Zip archive '{label}' contains {len(infos)} files, exceeding limit ({max_members})"
            )

        for info in infos:
            if _is_unsafe_zip_member(info.filename):
                raise UnsafeArchiveError(
                    f"Zip archive '{label}' contains unsafe path traversal entry: {info.filename!r}"
                )
            if info.file_size > max_member_bytes:
                raise UnsafeArchiveError(
                    f"Zip entry '{info.filename}' declared size ({info.file_size} bytes) exceeds limit ({max_member_bytes})"
                )
            if info.compress_size >= 1024 and (info.file_size / info.compress_size) > max_ratio:
                raise UnsafeArchiveError(
                    f"Zip entry '{info.filename}' compression ratio ({info.file_size / info.compress_size:.1f}x) exceeds limit ({max_ratio:.0f}x)"
                )

            remaining = max_total_bytes - total_uncompressed
            if remaining <= 0:
                raise UnsafeArchiveError(
                    f"Zip archive '{label}' total decompressed size exceeds limit ({max_total_bytes} bytes)"
                )
            cap = min(max_member_bytes, remaining)
            with zf.open(info, "r") as member_stream:
                data = _read_bounded_stream(member_stream, max_bytes=cap, label=f"{label}:{info.filename}")

            if info.compress_size >= 1024 and (len(data) / info.compress_size) > max_ratio:
                raise UnsafeArchiveError(
                    f"Zip entry '{info.filename}' actual expansion ratio ({len(data) / info.compress_size:.1f}x) exceeds limit"
                )
            total_uncompressed += len(data)
            extracted.append((info.filename, data))

    return extracted


def safe_extract_zip_file(
    path: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_member_bytes: int = DEFAULT_MAX_XML_BYTES,
    max_members: int = DEFAULT_MAX_ARCHIVE_MEMBERS,
    max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> list[tuple[str, bytes]]:
    return safe_extract_zip_bytes(
        path.read_bytes(),
        label=str(path),
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_ratio=max_ratio,
    )
