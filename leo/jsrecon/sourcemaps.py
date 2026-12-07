"""Bounded structural helpers for JavaScript source maps (no source execution)."""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote_to_bytes, urljoin

_SOURCE_MAPPING_RE = re.compile(
    r"(?:sourceMappingURL\s*=\s*)(?:\"([^\"]+)\"|'([^']+)'|([^\s*'\"]+))",
    re.IGNORECASE,
)


def source_mapping_references(source: str) -> list[str]:
    """Return sourceMappingURL references, including inline JSON data URIs."""
    refs: list[str] = []
    for match in _SOURCE_MAPPING_RE.finditer(source):
        value = match.group(1) or match.group(2) or match.group(3) or ""
        value = value.strip()
        if value and value not in refs:
            refs.append(value)
    return refs


def decode_inline_map(reference: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Decode a bounded ``data:application/json`` source map."""
    if not reference.lower().startswith("data:"):
        return None, "not_inline"
    header, comma, data = reference.partition(",")
    if not comma or "application/json" not in header.lower():
        return None, "unsupported_inline_map_media_type"
    # Base64 expands by 4/3; reject before allocating decoded data.
    if len(data) > ((max_bytes + 2) // 3) * 4 + 8:
        return None, "sourcemap_size_limit"
    try:
        raw = base64.b64decode(data, validate=False) if ";base64" in header.lower() else unquote_to_bytes(data)
    except (ValueError, binascii.Error):
        return None, "invalid_inline_map_encoding"
    if len(raw) > max_bytes:
        return None, "sourcemap_size_limit"
    return raw, None


def parse_source_map(raw: bytes, max_bytes: int) -> tuple[dict | None, str | None]:
    """Parse only structurally valid v3 basic or indexed maps."""
    if len(raw) > max_bytes:
        return None, "sourcemap_size_limit"
    try:
        doc = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return None, "invalid_sourcemap_json"
    if not isinstance(doc, dict) or doc.get("version") != 3:
        return None, "invalid_sourcemap_structure"
    if isinstance(doc.get("sections"), list):
        for section in doc["sections"]:
            if not isinstance(section, dict) or not isinstance(section.get("offset"), dict):
                return None, "invalid_indexed_sourcemap_section"
            has_map = isinstance(section.get("map"), dict)
            has_url = isinstance(section.get("url"), str) and bool(section["url"])
            if has_map == has_url:
                return None, "invalid_indexed_sourcemap_section"
        return doc, None
    if not isinstance(doc.get("sources"), list) or not isinstance(doc.get("mappings"), str):
        return None, "invalid_sourcemap_structure"
    content = doc.get("sourcesContent")
    if content is not None and (not isinstance(content, list) or len(content) != len(doc["sources"])):
        return None, "invalid_sources_content"
    return doc, None


def source_url(map_url: str, source_root: str, source: str) -> str:
    """Resolve a source entry for provenance, without requesting it."""
    root = source_root or ""
    if root:
        root = root.rstrip("/") + "/"
        source = urljoin(root, source)
    return urljoin(map_url, source)
