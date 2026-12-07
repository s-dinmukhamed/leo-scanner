"""Bounded JS/HTML artifact-reference extraction for the existing JS analyzer."""

from __future__ import annotations
import logging

import json
import hashlib
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .models import JsArtifact, JsSourceMapReference, JsSourceMapSource


class HtmlArtifactParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: list[tuple[str, str]] = []
        self.inline_scripts: list[tuple[str, str]] = []
        self.import_maps: list[dict[str, str]] = []
        self._script: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {str(k).lower(): v for k, v in attrs}
        tag = tag.lower()
        if tag == "script":
            script_type = (attrs.get("type") or "").lower().split(";", 1)[0].strip()
            if attrs.get("src"):
                self.resources.append((str(attrs["src"]), "html_module" if script_type == "module" else "html_script"))
            else:
                self._script = {"type": script_type, "text": ""}
        elif tag == "link" and attrs.get("href"):
            rel = set((attrs.get("rel") or "").lower().split())
            as_type = (attrs.get("as") or "").lower()
            href = str(attrs["href"])
            if "modulepreload" in rel:
                self.resources.append((href, "modulepreload"))
            elif "manifest" in rel:
                self.resources.append((href, "manifest"))
            elif "preload" in rel and as_type in {"script", "worker"}:
                self.resources.append((href, "preload"))

    def handle_data(self, data):
        if self._script is not None:
            self._script["text"] += data

    def handle_endtag(self, tag):
        if tag.lower() != "script" or self._script is None:
            return
        text = self._script["text"]
        script_type = self._script["type"]
        if text.strip():
            if script_type == "importmap":
                try:
                    doc = json.loads(text)
                    imports = doc.get("imports", {}) if isinstance(doc, dict) else {}
                    if isinstance(imports, dict):
                        self.import_maps.append({str(k): str(v) for k, v in imports.items()
                                                 if isinstance(v, str)})
                except (TypeError, ValueError):
                    logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            else:
                self.inline_scripts.append(("inline_module" if script_type == "module" else "inline_script", text))
        self._script = None


_IMPORT_RE = re.compile(
    r"(?:\bimport\s*(?:[^'\";]*?\sfrom\s*)?|\bexport\s+[^'\";]*?\sfrom\s*)['\"]([^'\"]+)['\"]"
)
_DYNAMIC_IMPORT_RE = re.compile(r"\bimport\s*\(\s*(['\"`])((?:(?!\1).)+)\1\s*\)")
_DYNAMIC_NONLITERAL_RE = re.compile(r"\bimport\s*\(\s*(?!['\"`])")
_DYNAMIC_TEMPLATE_UNRESOLVED_RE = re.compile(r"\bimport\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\)")
_MANIFEST_FILE_RE = re.compile(r"(?:\.m?js(?:[?#].*)?|\.chunk\.js(?:[?#].*)?)$", re.I)


def import_references(source: str) -> tuple[list[str], list[str]]:
    """Return resolvable literal module specifiers and unresolved dynamic imports."""
    refs = set(_IMPORT_RE.findall(source))
    refs.update(match.group(2) for match in _DYNAMIC_IMPORT_RE.finditer(source)
                if "${" not in match.group(2))
    unresolved = []
    if _DYNAMIC_NONLITERAL_RE.search(source) or _DYNAMIC_TEMPLATE_UNRESOLVED_RE.search(source):
        unresolved.append("dynamic_import_non_literal")
    return sorted(refs), unresolved


def resolve_specifier(specifier: str, parent_url: str, import_maps: list[dict[str, str]]) -> str | None:
    mapped = specifier
    for mapping in reversed(import_maps):
        if specifier in mapping:
            mapped = mapping[specifier]
            break
        prefixes = sorted((key for key in mapping if key.endswith("/") and specifier.startswith(key)),
                          key=len, reverse=True)
        if prefixes:
            key = prefixes[0]
            mapped = urljoin(mapping[key], specifier[len(key):])
            break
    parsed = urlparse(mapped)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return mapped
    if mapped.startswith(("/", "./", "../")):
        return urljoin(parent_url, mapped)
    return None


def manifest_references(body: str, base_url: str) -> list[str]:
    """Extract script files from common web/webpack/Next chunk manifests."""
    refs: set[str] = set()
    try:
        doc = json.loads(body)
    except (TypeError, ValueError):
        doc = None

    def visit(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                visit(child, key)
        elif isinstance(value, str) and _MANIFEST_FILE_RE.search(value):
            # A manifest should expose file/chunk/entrypoint tables; do not treat
            # arbitrary content strings or sourceMappingURL as fetchable assets.
            if key in {"file", "files", "chunk", "chunks", "entrypoints", "imports", "module", "src"}:
                refs.add(urljoin(base_url, value))

    if doc is not None:
        visit(doc)
    return sorted(refs)


async def collect_artifacts(
    *, target: str, job_id: str, config, client, continuation_queue,
    is_allowed=None, artifact_loader=None, artifact_saver=None,
    auth_context: dict[str, str] | None = None, seed_artifacts=(),
) -> tuple[list[JsArtifact], list[tuple[str, str, str, str | None]], list[str],
           list[JsSourceMapReference], list[JsSourceMapSource], dict]:
    """Fetch/parse a bounded graph using the canonical continuation queue.

    The returned source tuples are ``(url, kind, body, body_ref)``. Raw bodies
    are returned only to the caller for in-memory parsing; persistent records
    contain hashes and references.
    """
    from ..continuation_queue import BlockedContinuationError
    from ..models import ContinuationState
    from .sourcemaps import decode_inline_map, parse_source_map, source_mapping_references, source_url

    context = {str(k): str(v) for k, v in (auth_context or {}).items()}
    if not context:
        context = {"auth_state": "anonymous"}
    origin = urlparse(target)
    target_origin = (origin.scheme.lower(), origin.netloc.lower())
    artifacts: list[JsArtifact] = []
    sources: list[tuple[str, str, str, str | None]] = []
    unresolved: list[str] = []
    source_map_references: list[JsSourceMapReference] = []
    source_map_sources: list[JsSourceMapSource] = []
    source_map_coverage = {
        "references": 0, "valid_maps": 0, "invalid_maps": 0,
        "sources_with_content": 0, "sources_missing_content": 0,
        "source_limit": 0, "depth_limit": 0, "cycles": 0,
        "size_limit": 0, "parse_time_limit": 0,
    }
    source_counts: dict[tuple[str, tuple[tuple[str, str], ...]], int] = {}
    records_by_task: dict[str, JsArtifact] = {}
    content_seen: dict[tuple[tuple[tuple[str, str], ...], str], str] = {}
    body_cache: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[str, str | None]] = {}
    imports_maps: dict[tuple[tuple[str, str], ...], list[dict[str, str]]] = {}

    def digest(raw: bytes) -> str:
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    def enqueue(url: str, kind: str, parent_url: str | None, input_hash: str,
                task_context: dict[str, str], *, bundle_url: str | None = None,
                map_depth: int = 0, section_path: str = "",
                map_ancestry: list[str] | None = None):
        parsed = urlparse(url)
        host = parsed.hostname or ""
        captured = next((row for row in continuation_queue.job.continuation_tasks
                         if row.action in {"page", "js_asset"}
                         and row.object_ref == url
                         and row.auth_context == task_context
                         and row.request_mode == "analysis_only"
                         and row.artifact_ref
                         and row.state in {ContinuationState.PENDING, ContinuationState.COMPLETED}),
                        None)
        if captured is not None:
            if captured.task_id not in records_by_task:
                node = JsArtifact(
                    url=url, parent_url=parent_url or captured.parent_ref,
                    source=captured.artifact_kind or captured.collector,
                    auth_context=task_context, status=captured.state.value,
                    body_ref=captured.artifact_ref,
                )
                artifacts.append(node)
                records_by_task[captured.task_id] = node
            return captured
        task, _ = continuation_queue.enqueue(
            action="page" if kind in {"document", "burp_page"} else "js_asset",
            object_ref=url, input_version=input_hash, auth_context=task_context,
            principal_ref=task_context.get("role") or task_context.get("principal"),
            collector="js", host_key=host, artifact_kind=kind,
            parent_ref=parent_url,
            source_map_bundle_ref=bundle_url,
            source_map_depth=map_depth,
            source_map_section_path=section_path,
            source_map_ancestry=map_ancestry or [],
        )
        if task.task_id in records_by_task:
            return task
        node = JsArtifact(url=url, parent_url=parent_url, source=kind,
                          auth_context=task_context, status=task.state.value,
                          bundle_url=bundle_url, section_path=section_path)
        artifacts.append(node)
        records_by_task[task.task_id] = node
        return task

    async def allowed(url: str, task_context: dict[str, str]) -> bool:
        if is_allowed is None:
            parsed = urlparse(url)
            return (parsed.scheme.lower(), parsed.netloc.lower()) == target_origin
        try:
            result = is_allowed(url, task_context)
        except TypeError:
            result = is_allowed(url)
        if hasattr(result, "__await__"):
            result = await result
        return bool(result)

    async def read_task(task):
        node = records_by_task.get(task.task_id)
        if node is None:
            node = JsArtifact(
                url=task.object_ref, parent_url=task.parent_ref,
                source=task.artifact_kind or task.collector,
                auth_context=dict(task.auth_context), status=task.state.value,
            )
            artifacts.append(node)
            records_by_task[task.task_id] = node
        cache_key = (task.object_ref, tuple(sorted(task.auth_context.items())))
        if cache_key in body_cache:
            body, body_ref = body_cache[cache_key]
            return body, body_ref

        response_headers = {}
        task_kind = (task.artifact_kind or "").lower()
        byte_limit = min(config.max_bytes, config.max_sourcemap_bytes) \
            if task_kind.startswith("sourcemap") else config.max_bytes
        was_truncated = False
        if task.request_mode == "analysis_only":
            if artifact_loader is None:
                raise BlockedContinuationError("artifact_loader_unavailable")
            loaded = artifact_loader(task.artifact_ref)
            if hasattr(loaded, "__await__"):
                loaded = await loaded
            if loaded is None:
                raise BlockedContinuationError("artifact_body_unavailable")
            raw = loaded if isinstance(loaded, bytes) else str(loaded).encode()
            was_truncated = len(raw) > byte_limit
            if was_truncated:
                raw = raw[:byte_limit]
            body_ref = task.artifact_ref
        else:
            current_url = task.object_ref
            for hop in range(11):
                if not await allowed(current_url, dict(task.auth_context)):
                    raise BlockedContinuationError("scope_not_allowed")
                async with client.stream(
                    "GET", current_url, follow_redirects=False,
                    timeout=config.request_timeout,
                ) as response:
                    location = response.headers.get("location")
                    response_status = response.status_code
                    response_url = str(response.url)
                    if response_status not in {301, 302, 303, 307, 308} or not location:
                        if not 200 <= response_status < 300:
                            raise BlockedContinuationError(f"http_{response_status}")
                        response_headers = dict(response.headers)
                        received = bytearray()
                        async for chunk in response.aiter_bytes():
                            remaining = byte_limit + 1 - len(received)
                            received.extend(chunk[:remaining])
                            if len(received) > byte_limit:
                                was_truncated = True
                                break
                        raw = bytes(received[:byte_limit])
                        break
                if hop >= 10:
                    raise BlockedContinuationError("redirect_limit_exceeded")
                current_url = urljoin(response_url, location)
            else:  # pragma: no cover - loop exits through response or bounded exception
                raise BlockedContinuationError("redirect_limit_exceeded")
            raw_hash = digest(raw)
            body_ref = None
            if not was_truncated:
                body_ref = f"jsbody:{job_id}:{hashlib.sha256((task.task_id + raw_hash).encode()).hexdigest()}"
            if artifact_saver is not None and body_ref:
                saved = artifact_saver(body_ref, raw)
                if hasattr(saved, "__await__"):
                    await saved
                task.body_ref = body_ref

        raw_hash = digest(raw)
        body = raw[:byte_limit].decode("utf-8", "replace")
        node.content_hash = raw_hash
        node.body_ref = body_ref
        node.status = "truncated" if was_truncated else "completed"
        if was_truncated:
            node.unresolved_reason = "sourcemap_size_limit" if task_kind.startswith("sourcemap") else "artifact_size_limit"
        content_key = (tuple(sorted(task.auth_context.items())), raw_hash)
        old_url = content_seen.get(content_key)
        is_markup = task.action == "page" or "html" in response_headers.get("content-type", "")
        kind = task.artifact_kind or node.source
        if old_url and kind not in {"document", "burp_page"} and not is_markup:
            node.status = "duplicate"
            node.duplicate_of = old_url
        else:
            content_seen.setdefault(content_key, task.object_ref)
            sources.append((task.object_ref, kind, body, body_ref))
            if not was_truncated:
                body_cache[cache_key] = (body, body_ref)
        return body, body_ref

    def put_map_reference(*, bundle_url: str, map_url: str, parent_map_url: str | None,
                          section_path: str, depth: int, task_context: dict[str, str],
                          status: str, content_hash: str | None = None,
                          reason: str | None = None) -> JsSourceMapReference:
        ref = next((item for item in source_map_references
                    if item.bundle_url == bundle_url and item.map_url == map_url
                    and item.parent_map_url == parent_map_url
                    and item.section_path == section_path
                    and item.auth_context == task_context), None)
        if ref is None:
            ref = JsSourceMapReference(
                bundle_url=bundle_url, map_url=map_url, parent_map_url=parent_map_url,
                section_path=section_path, depth=depth, auth_context=dict(task_context),
                status=status, content_hash=content_hash, reason=reason,
            )
            source_map_references.append(ref)
            source_map_coverage["references"] += 1
        else:
            # A later graph walk can encounter the declaration after the
            # queued/captured map has already been parsed. Keep terminal
            # evidence; a duplicate "pending" declaration must not erase it.
            terminal = {"valid", "invalid", "cycle", "deferred"}
            if ref.status not in terminal or status in terminal:
                ref.status = status
            ref.content_hash = content_hash or ref.content_hash
            ref.reason = reason if ref.status == status else ref.reason
        return ref

    def map_artifact(map_url: str, bundle_url: str, parent_url: str | None,
                     task_context: dict[str, str], status: str, section_path: str = "",
                     content_hash: str | None = None, reason: str | None = None,
                     body_ref: str | None = None) -> JsArtifact:
        node = next((item for item in artifacts if item.source == "sourcemap"
                     and item.url == map_url and item.bundle_url == bundle_url
                     and item.section_path == section_path
                     and item.auth_context == task_context), None)
        if node is None:
            node = JsArtifact(
                url=map_url, parent_url=parent_url, bundle_url=bundle_url,
                section_path=section_path, source="sourcemap",
                auth_context=dict(task_context), status=status,
                content_hash=content_hash, unresolved_reason=reason, body_ref=body_ref,
            )
            artifacts.append(node)
        else:
            node.status = status
            node.content_hash = content_hash or node.content_hash
            node.unresolved_reason = reason
            node.body_ref = body_ref or node.body_ref
        return node

    async def process_map_payload(raw: bytes, map_url: str, bundle_url: str,
                                  task_context: dict[str, str], depth: int,
                                  section_path: str, ancestry: list[str],
                                  parent_map_url: str | None, body_ref: str | None = None):
        map_hash = digest(raw)
        started_parse = time.monotonic()
        doc, error = parse_source_map(raw, min(config.max_bytes, config.max_sourcemap_bytes))
        if time.monotonic() - started_parse > config.sourcemap_parse_timeout:
            error = "sourcemap_parse_time_limit"
            source_map_coverage["parse_time_limit"] += 1
        if error:
            put_map_reference(
                bundle_url=bundle_url, map_url=map_url, parent_map_url=parent_map_url,
                section_path=section_path, depth=depth, task_context=task_context,
                status="invalid" if error.startswith("invalid_") else "deferred",
                content_hash=map_hash, reason=error,
            )
            map_artifact(map_url, bundle_url, parent_map_url or bundle_url,
                         task_context, "invalid" if error.startswith("invalid_") else "deferred",
                         section_path, map_hash, error, body_ref)
            source_map_coverage["invalid_maps"] += int(error.startswith("invalid_"))
            source_map_coverage["size_limit"] += int(error == "sourcemap_size_limit")
            return

        previous_ref = next((item for item in source_map_references
                             if item.bundle_url == bundle_url and item.map_url == map_url
                             and item.parent_map_url == parent_map_url
                             and item.section_path == section_path
                             and item.auth_context == task_context), None)
        already_valid = previous_ref is not None and previous_ref.status == "valid"
        put_map_reference(
            bundle_url=bundle_url, map_url=map_url, parent_map_url=parent_map_url,
            section_path=section_path, depth=depth, task_context=task_context,
            status="valid", content_hash=map_hash,
        )
        map_artifact(map_url, bundle_url, parent_map_url or bundle_url,
                     task_context, "completed", section_path, map_hash, body_ref=body_ref)
        source_map_coverage["valid_maps"] += int(not already_valid)

        sections = doc.get("sections")
        if isinstance(sections, list):
            for index, section in enumerate(sections):
                child_path = f"{section_path}/{index}" if section_path else str(index)
                child_depth = depth + 1
                if child_depth > config.max_sourcemap_depth:
                    source_map_coverage["depth_limit"] += 1
                    section_url = (urljoin(map_url, section["url"])
                                   if isinstance(section.get("url"), str) else
                                   f"{map_url}#section-{child_path}")
                    put_map_reference(
                        bundle_url=bundle_url, map_url=section_url, parent_map_url=map_url,
                        section_path=child_path, depth=child_depth, task_context=task_context,
                        status="deferred", reason="sourcemap_depth_limit",
                    )
                    map_artifact(section_url, bundle_url, map_url, task_context, "deferred",
                                 child_path, reason="sourcemap_depth_limit")
                    continue
                inline_map = section.get("map")
                if isinstance(inline_map, dict):
                    child_url = f"{map_url}#section-{child_path}"
                    child_raw = json.dumps(inline_map, separators=(",", ":")).encode()
                    await process_map_payload(
                        child_raw, child_url, bundle_url, task_context, child_depth,
                        child_path, [*ancestry, map_url], map_url, body_ref,
                    )
                    continue
                child_url = urljoin(map_url, section["url"])
                if child_url in {*ancestry, map_url}:
                    source_map_coverage["cycles"] += 1
                    put_map_reference(
                        bundle_url=bundle_url, map_url=child_url, parent_map_url=map_url,
                        section_path=child_path, depth=child_depth, task_context=task_context,
                        status="cycle", reason="sourcemap_reference_cycle",
                    )
                    map_artifact(child_url, bundle_url, map_url, task_context, "cycle",
                                 child_path, reason="sourcemap_reference_cycle")
                elif child_depth > config.max_sourcemap_depth:
                    source_map_coverage["depth_limit"] += 1
                    put_map_reference(
                        bundle_url=bundle_url, map_url=child_url, parent_map_url=map_url,
                        section_path=child_path, depth=child_depth, task_context=task_context,
                        status="deferred", reason="sourcemap_depth_limit",
                    )
                    map_artifact(child_url, bundle_url, map_url, task_context, "deferred",
                                 child_path, reason="sourcemap_depth_limit")
                else:
                    put_map_reference(
                        bundle_url=bundle_url, map_url=child_url, parent_map_url=map_url,
                        section_path=child_path, depth=child_depth, task_context=task_context,
                        status="pending",
                    )
                    enqueue(
                        child_url, "sourcemap_section", map_url,
                        map_hash + f":section:{child_path}", task_context,
                        bundle_url=bundle_url, map_depth=child_depth,
                        section_path=child_path, map_ancestry=[*ancestry, map_url],
                    )
            return

        map_sources = doc["sources"]
        contents = doc.get("sourcesContent") or []
        root_key = (bundle_url, tuple(sorted(task_context.items())))
        consumed = source_counts.get(root_key, 0)
        source_root = str(doc.get("sourceRoot") or "")
        for index, raw_source in enumerate(map_sources):
            source = str(raw_source)
            resolved_source = source_url(map_url, source_root, source)
            source_path = f"{section_path}/{index}" if section_path else str(index)
            if consumed >= config.max_sourcemap_sources:
                omitted = len(map_sources) - index
                source_map_coverage["source_limit"] += omitted
                source_map_sources.append(JsSourceMapSource(
                    bundle_url=bundle_url, map_url=map_url,
                    source=f"[{omitted} source entries omitted by limit]",
                    source_url=map_url, section_path=section_path,
                    auth_context=dict(task_context), status="deferred_source_limit",
                ))
                break
            consumed += 1
            content = contents[index] if index < len(contents) else None
            if not isinstance(content, str):
                source_map_coverage["sources_missing_content"] += 1
                source_map_sources.append(JsSourceMapSource(
                    bundle_url=bundle_url, map_url=map_url, source=source,
                    source_url=resolved_source, section_path=source_path,
                    auth_context=dict(task_context), status="missing_sources_content",
                ))
                continue
            content_hash = digest(content.encode())
            source_map_coverage["sources_with_content"] += 1
            source_map_sources.append(JsSourceMapSource(
                bundle_url=bundle_url, map_url=map_url, source=source,
                source_url=resolved_source, section_path=source_path,
                auth_context=dict(task_context), content_hash=content_hash, status="parsed",
            ))
            synthetic_source_url = f"{map_url}#sourcesContent/{source_path}"
            artifacts.append(JsArtifact(
                url=synthetic_source_url, parent_url=map_url, bundle_url=bundle_url,
                section_path=source_path, source="source_map_source",
                auth_context=dict(task_context), content_hash=content_hash,
                status="completed", body_ref=body_ref,
            ))
            sources.append((synthetic_source_url, "source_map_content", content, body_ref))
        source_counts[root_key] = consumed

    async def queue_refs(parent_url: str, body: str, kind: str, parent_hash: str,
                         task_context: dict[str, str], task=None, body_ref: str | None = None):
        from . import patterns

        low_kind = (kind or "").lower()
        if low_kind in {"sourcemap", "sourcemap_section"}:
            if task is None:
                return
            bundle_url = task.source_map_bundle_ref or task.parent_ref or parent_url
            map_depth = task.source_map_depth or 1
            parent_map_url = task.parent_ref if map_depth > 1 else None
            await process_map_payload(
                body.encode("utf-8", "replace"), parent_url, bundle_url,
                dict(task.auth_context), map_depth, task.source_map_section_path,
                list(task.source_map_ancestry), parent_map_url, body_ref,
            )
            return
        if low_kind in {"document", "burp_page", "playwright_page", "html_document"}:
            parser = HtmlArtifactParser()
            parser.feed(body)
            map_bucket = imports_maps.setdefault(tuple(sorted(task_context.items())), [])
            map_bucket.extend(parser.import_maps)
            for index, mapping in enumerate(parser.import_maps):
                map_hash = digest(json.dumps(mapping, sort_keys=True).encode())
                artifacts.append(JsArtifact(
                    url=f"{parent_url}#importmap-{index}", parent_url=parent_url,
                    source="import_map", auth_context=task_context,
                    content_hash=map_hash, status="completed",
                ))
            for raw, source in sorted(set(parser.resources)):
                resolved = urljoin(parent_url, raw)
                enqueue(resolved, source, parent_url, parent_hash + ":" + raw, task_context)
            for index, (source, inline) in enumerate(parser.inline_scripts):
                inline_url = f"{parent_url}#inline-{index}"
                inline_hash = digest(inline.encode())
                sources.append((inline_url, source, inline, None))
                node = JsArtifact(url=inline_url, parent_url=parent_url, source=source,
                                  auth_context=task_context, content_hash=inline_hash,
                                  status="completed")
                key = (tuple(sorted(task_context.items())), inline_hash)
                old = content_seen.get(key)
                if old:
                    node.status = "duplicate"
                    node.duplicate_of = old
                    sources.pop()
                else:
                    content_seen[key] = inline_url
                artifacts.append(node)
                for specifier in import_references(inline)[0]:
                    resolved = resolve_specifier(
                        specifier, parent_url,
                        imports_maps.get(tuple(sorted(task_context.items())), []),
                    )
                    if resolved:
                        import_kind = "dynamic_import" if re.search(
                            r"import\s*\(\s*['\"`]" + re.escape(specifier), inline,
                        ) else "static_import"
                        enqueue(resolved, import_kind, inline_url,
                                parent_hash + ":inline-import:" + specifier, task_context)
                    elif not specifier.startswith(("data:", "node:")):
                        unresolved.append(f"{inline_url}:unresolved_import:{specifier}")
                        artifacts.append(JsArtifact(
                            url=specifier, parent_url=inline_url, source="unresolved_import",
                            auth_context=task_context, status="unresolved",
                            unresolved_reason="bare_specifier_without_import_map",
                        ))
                for reason in import_references(inline)[1]:
                    unresolved.append(f"{inline_url}:{reason}")
                    artifacts.append(JsArtifact(
                        url=inline_url, parent_url=inline_url, source="dynamic_import",
                        auth_context=task_context, status="unresolved", unresolved_reason=reason,
                    ))
            return

        # API route extraction happens in JsReconAnalyzer; this pass only expands
        # resource references and supported chunk/manifest tables.
        if low_kind == "source_map_content":
            return
        if "sourcemap" in low_kind or urlparse(parent_url).path.lower().endswith(".map"):
            return
        if config.follow_chunks:
            for ref in sorted(patterns.extract_chunk_refs(body)):
                enqueue(urljoin(parent_url, ref), "chunk_table", parent_url,
                        parent_hash + ":chunk:" + ref, task_context)
        if config.check_source_maps:
            map_refs = source_mapping_references(body)
            parsed_parent = urlparse(parent_url)
            is_bundle = parsed_parent.path.lower().endswith((".js", ".mjs", ".cjs"))
            if not map_refs and is_bundle:
                map_refs = [parent_url.split("#", 1)[0].split("?", 1)[0] + ".map"]
            for map_index, ref in enumerate(map_refs):
                if ref.lower().startswith("data:"):
                    inline_url = f"{parent_url}#inline-sourcemap-{map_index}"
                    inline_raw, inline_error = decode_inline_map(
                        ref, min(config.max_bytes, config.max_sourcemap_bytes),
                    )
                    if inline_error:
                        source_map_coverage["size_limit"] += int(inline_error == "sourcemap_size_limit")
                        source_map_coverage["invalid_maps"] += int(inline_error != "sourcemap_size_limit")
                        put_map_reference(
                            bundle_url=parent_url, map_url=inline_url, parent_map_url=None,
                            section_path="", depth=0, task_context=task_context,
                            status="deferred" if inline_error == "sourcemap_size_limit" else "invalid",
                            reason=inline_error,
                        )
                        map_artifact(inline_url, parent_url, parent_url, task_context,
                                     "deferred" if inline_error == "sourcemap_size_limit" else "invalid",
                                     reason=inline_error)
                    else:
                        await process_map_payload(
                            inline_raw or b"", inline_url, parent_url, task_context,
                            0, "inline", [], None,
                        )
                    continue
                map_url = urljoin(parent_url, ref)
                if map_url in {parent_url, *([] if task is None else task.source_map_ancestry)}:
                    source_map_coverage["cycles"] += 1
                    put_map_reference(
                        bundle_url=parent_url, map_url=map_url, parent_map_url=None,
                        section_path="", depth=1, task_context=task_context,
                        status="cycle", reason="sourcemap_reference_cycle",
                    )
                    map_artifact(map_url, parent_url, parent_url, task_context,
                                 "cycle", reason="sourcemap_reference_cycle")
                    continue
                put_map_reference(
                    bundle_url=parent_url, map_url=map_url, parent_map_url=None,
                    section_path="", depth=1, task_context=task_context, status="pending",
                )
                if 1 > config.max_sourcemap_depth:
                    source_map_coverage["depth_limit"] += 1
                    put_map_reference(
                        bundle_url=parent_url, map_url=map_url, parent_map_url=None,
                        section_path="", depth=1, task_context=task_context,
                        status="deferred", reason="sourcemap_depth_limit",
                    )
                    map_artifact(map_url, parent_url, parent_url, task_context,
                                 "deferred", reason="sourcemap_depth_limit")
                    continue
                map_artifact(map_url, parent_url, parent_url, task_context, "pending")
                enqueue(
                    map_url, "sourcemap", parent_url,
                    parent_hash + f":sourcemap:{map_index}:{ref}", task_context,
                    bundle_url=parent_url, map_depth=1, map_ancestry=[parent_url],
                )
        for ref, reason in ((ref, None) for ref in import_references(body)[0]):
            resolved = resolve_specifier(
                ref, parent_url, imports_maps.get(tuple(sorted(task_context.items())), []),
            )
            if resolved:
                source = "dynamic_import" if re.search(r"import\s*\(\s*['\"`]" + re.escape(ref), body) else "static_import"
                enqueue(resolved, source, parent_url, parent_hash + ":import:" + ref,
                        task_context)
            elif not ref.startswith(("data:", "node:")):
                unresolved.append(f"{parent_url}:unresolved_import:{ref}")
                artifacts.append(JsArtifact(
                    url=ref, parent_url=parent_url, source="unresolved_import",
                    auth_context=task_context, status="unresolved",
                    unresolved_reason="bare_specifier_without_import_map",
                ))
        for reason in import_references(body)[1]:
            unresolved.append(f"{parent_url}:{reason}")
            artifacts.append(JsArtifact(
                url=parent_url, parent_url=parent_url, source="dynamic_import",
                auth_context=task_context, status="unresolved", unresolved_reason=reason,
            ))
        for ref in manifest_references(body, parent_url):
            enqueue(ref, "manifest_chunk", parent_url, parent_hash + ":manifest:" + ref,
                    task_context)

    seed_version = hashlib.sha256(("document\0" + target).encode()).hexdigest()
    enqueue(target, "document", None, seed_version, context)
    # Captured browser/Burp observations join the same graph. Stored responses are
    # analysis-only; they are never replayed.
    for item in seed_artifacts or ():
        url = str(item.get("url") or "")
        if not url:
            continue
        source = str(item.get("source") or "captured_js")
        ref = str(item.get("artifact_ref") or "")
        ctx = {str(k): str(v) for k, v in (item.get("auth_context") or {}).items()}
        if not ref:
            continue
        task, _ = continuation_queue.enqueue(
            action="js_asset", object_ref=url,
            input_version=str(item.get("content_hash") or hashlib.sha256(ref.encode()).hexdigest()),
            principal_ref=ctx.get("role") or ctx.get("principal"), auth_context=ctx,
            collector=source, host_key=urlparse(url).hostname or "",
            request_mode="analysis_only", artifact_ref=ref,
            parent_ref=item.get("parent_url"), artifact_kind="captured_js",
        )
        node = JsArtifact(url=url, parent_url=item.get("parent_url"), source=source,
                          auth_context=ctx, content_hash=item.get("content_hash"),
                          status=task.state.value, body_ref=ref)
        artifacts.append(node)
        records_by_task[task.task_id] = node

    task_filter = lambda task: task.action in {"page", "js_asset"}
    # Reconstitute bodies for completed jobs when the saved response is available.
    for task in sorted(continuation_queue.job.continuation_tasks, key=lambda row: row.task_id):
        if task.state is not ContinuationState.COMPLETED or not task_filter(task):
            continue
        if task.collector not in {"js", "burp", "playwright"}:
            continue
        if task.auth_context and task.auth_context != context and task.request_mode != "analysis_only":
            continue
        ref = task.body_ref or (task.artifact_ref if task.request_mode == "analysis_only" else None)
        if not ref or artifact_loader is None:
            continue
        cached = artifact_loader(ref)
        if hasattr(cached, "__await__"):
            cached = await cached
        if cached is None:
            continue
        raw = cached if isinstance(cached, bytes) else str(cached).encode()
        cached_limit = (min(config.max_bytes, config.max_sourcemap_bytes)
                        if (task.artifact_kind or "").lower().startswith("sourcemap")
                        else config.max_bytes)
        # Keep one sentinel byte so the structural parser can distinguish an
        # oversized captured map from malformed/truncated JSON without loading
        # or expanding the remainder of the saved response.
        body = raw[:cached_limit + 1].decode("utf-8", "replace")
        content_hash = digest(raw)
        node = JsArtifact(
            url=task.object_ref, parent_url=task.parent_ref,
            source=task.artifact_kind or task.collector, auth_context=dict(task.auth_context),
            content_hash=content_hash, status="completed", body_ref=ref,
        )
        artifacts.append(node)
        context_key = tuple(sorted(task.auth_context.items()))
        content_key = (context_key, content_hash)
        previous_url = content_seen.get(content_key)
        if previous_url and task.action != "page":
            node.status = "duplicate"
            node.duplicate_of = previous_url
            continue
        content_seen.setdefault(content_key, task.object_ref)
        sources.append((task.object_ref, node.source, body, ref))
        process_kind = "document" if task.action == "page" else node.source
        await queue_refs(task.object_ref, body, process_kind, content_hash,
                         dict(task.auth_context), task=task, body_ref=ref)

    async def handler(task):
        body, body_ref = await read_task(task)
        node = records_by_task[task.task_id]
        if node.status not in {"duplicate", "truncated"}:
            node.status = "completed"
        if node.status == "truncated":
            if (task.artifact_kind or "").lower().startswith("sourcemap"):
                bundle_url = task.source_map_bundle_ref or task.parent_ref or task.object_ref
                section_path = task.source_map_section_path or ""
                put_map_reference(
                    bundle_url=bundle_url, map_url=task.object_ref,
                    parent_map_url=task.parent_ref if task.source_map_depth > 1 else None,
                    section_path=section_path, depth=task.source_map_depth or 1,
                    task_context=dict(task.auth_context), status="deferred",
                    reason="sourcemap_size_limit",
                )
                map_artifact(task.object_ref, bundle_url, task.parent_ref, dict(task.auth_context),
                             "deferred", section_path, node.content_hash,
                             "sourcemap_size_limit", node.body_ref)
                source_map_coverage["size_limit"] += 1
            return [f"jsartifact:{node.content_hash or ''}"]
        process_kind = "document" if task.action == "page" else (task.artifact_kind or node.source)
        await queue_refs(task.object_ref, body, process_kind,
                         node.content_hash or hashlib.sha256(body.encode()).hexdigest(),
                         dict(task.auth_context), task=task, body_ref=body_ref)
        return [f"jsartifact:{node.content_hash or ''}"]

    await continuation_queue.drain_fair(
        handler, budget=config.max_artifacts,
        time_budget_s=config.total_timeout,
        collectors={"js", "burp", "playwright"},
        task_filter=task_filter,
        is_allowed=lambda task: _allowed_sync(
            is_allowed, task.object_ref, dict(task.auth_context), target_origin,
        ),
    )
    for task in continuation_queue.job.continuation_tasks:
        node = records_by_task.get(task.task_id)
        if node is None:
            continue
        if (task.action == "js_asset"
                and (task.artifact_kind or "").lower().startswith("sourcemap")
                and task.state is not ContinuationState.COMPLETED):
            bundle_url = task.source_map_bundle_ref or task.parent_ref or task.object_ref
            section_path = task.source_map_section_path or ""
            parent_map_url = task.parent_ref if task.source_map_depth > 1 else None
            reason = task.stop_reason or node.unresolved_reason
            put_map_reference(
                bundle_url=bundle_url, map_url=task.object_ref,
                parent_map_url=parent_map_url, section_path=section_path,
                depth=task.source_map_depth or 1, task_context=dict(task.auth_context),
                status=task.state.value, content_hash=node.content_hash, reason=reason,
            )
            map_artifact(task.object_ref, bundle_url, task.parent_ref,
                         dict(task.auth_context), task.state.value, section_path,
                         node.content_hash, reason, node.body_ref)
        if task.state in {ContinuationState.BLOCKED, ContinuationState.FAILED,
                          ContinuationState.DEFERRED, ContinuationState.PENDING}:
            node.status = task.state.value
        elif node.status not in {"duplicate", "truncated", "unresolved"}:
            node.status = "completed"
        if task.stop_reason:
            node.unresolved_reason = task.stop_reason
        if task.body_ref:
            node.body_ref = task.body_ref
    # Normalize duplicate metadata for stable serialization.
    artifacts.sort(key=lambda node: (node.url, node.source, node.content_hash or "",
                                     tuple(sorted(node.auth_context.items()))))
    return (artifacts, sources, sorted(set(unresolved)), source_map_references,
            source_map_sources, source_map_coverage)


def _allowed_sync(callback, url, context, target_origin):
    if callback is None:
        parsed = urlparse(url)
        return (parsed.scheme.lower(), parsed.netloc.lower()) == target_origin
    try:
        result = callback(url, context)
    except TypeError:
        result = callback(url)
    return bool(result)
