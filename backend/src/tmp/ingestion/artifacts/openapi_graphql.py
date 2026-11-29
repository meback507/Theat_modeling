"""OpenAPI 3.x and GraphQL SDL parsers (FR-D-2).

Requirements: FR-D-2, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

import yaml

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.ingestion.artifacts.models import (
    ArtifactEvidenceSpec,
    ArtifactParseResult,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    UnresolvedArtifactShape,
    classify_data_field_classes,
    sort_parse_result,
)
from tmp.ingestion.code.generic_extract import map_openapi_scheme
from tmp.ingestion.code.python_ast import has_object_id_param, normalize_route_path

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_OP_TYPES = {"Query", "Mutation", "Subscription"}
_AUTH_DIRECTIVES = {"auth", "authenticated", "requiresauth", "authorize", "hasrole", "scope"}
_PUBLIC_DIRECTIVES = {"public", "allowanonymous", "unauthenticated"}
_GQL_DEF_RE = re.compile(
    r"\b(?:type|input|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\s+implements\s+[^{@]+)?(?P<dirs>(?:\s*@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)*)\s*\{"
)
_GQL_SCALAR_RE = re.compile(r"(?m)^\s*scalar\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_GQL_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([\[\]!A-Za-z_][\[\]!A-Za-z0-9_]*)"
    r"(.*)$"
)


def _find_line(lines: list[str], needle: str, default: int = 1) -> int:
    low = needle.lower()
    for idx, line in enumerate(lines, start=1):
        if low in line.lower():
            return idx
    return default


def _collect_schema_refs(obj: Any, found: set[str]) -> None:
    if isinstance(obj, dict):
        ref = obj.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            found.add(ref.rsplit("/", 1)[-1])
        for v in obj.values():
            _collect_schema_refs(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_schema_refs(item, found)


def parse_openapi_spec(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse OpenAPI 3.x JSON/YAML into endpoints, auth schemes, and data shapes (FR-D-2)."""
    lines = content.splitlines()
    stripped = content.lstrip()
    try:
        doc = json.loads(content) if stripped.startswith("{") else yaml.safe_load(content)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValidationError(f"Malformed OpenAPI JSON/YAML in '{filename}'") from exc

    if not isinstance(doc, dict):
        raise ValidationError(f"OpenAPI file '{filename}' must parse to a top-level object")

    openapi_ver = str(doc.get("openapi", "")).strip()
    if not openapi_ver.startswith("3."):
        raise ValidationError(
            f"Unsupported OpenAPI version '{openapi_ver or 'missing'}' in '{filename}' (3.x)"
        )
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ValidationError(f"OpenAPI 3.x document '{filename}' missing 'paths' object")

    base_prefix = ""
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        raw_url = str(servers[0].get("url", ""))
        if raw_url.startswith("/"):
            base_prefix = raw_url
        elif raw_url.startswith(("http://", "https://")):
            base_prefix = urlparse(raw_url).path or ""

    components = doc.get("components", {}) if isinstance(doc.get("components"), dict) else {}
    sec_schemes = (
        components.get("securitySchemes", {})
        if isinstance(components.get("securitySchemes"), dict)
        else {}
    )
    schemas = components.get("schemas", {}) if isinstance(components.get("schemas"), dict) else {}
    global_security = doc.get("security")
    searched_openapi = (
        "openapi.operation.security",
        "openapi.global_security",
        "components.securitySchemes",
    )

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    data_asset_names: set[str] = set()

    # 1. Parse schema data shapes into data_asset nodes + data.classes facts
    for schema_name, schema_obj in schemas.items():
        if not isinstance(schema_name, str) or not isinstance(schema_obj, dict):
            continue
        props = schema_obj.get("properties", {})
        field_names = list(props.keys()) if isinstance(props, dict) else []
        line_no = _find_line(lines, f"{schema_name}:")
        ev = ArtifactEvidenceSpec(
            kind="document",
            ref=filename,
            line_start=line_no,
            line_end=line_no,
            spec_path=f"#/components/schemas/{schema_name}",
            excerpt=f"schema {schema_name} fields={field_names[:8]}",
        )
        nodes.append(
            ParsedArtifactNode(
                stable_identity=schema_name,
                node_type="data_asset",
                name=schema_name,
                layer=Layer.DATA,
                attrs={
                    "schema_type": str(schema_obj.get("type", "object")),
                    "fields": [str(f) for f in field_names],
                    "spec_path": f"#/components/schemas/{schema_name}",
                },
                evidence=ev,
                confidence=0.95,
            )
        )
        data_asset_names.add(schema_name)
        classes = classify_data_field_classes([str(f) for f in field_names])
        if classes:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type="data_asset",
                    subject_identity=schema_name,
                    key="data.classes",
                    value=classes,
                    status=FactStatus.PROPOSED,
                    confidence=0.9,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:openapi",
                    layer=Layer.DATA,
                    evidence=(ev,),
                )
            )

    # 2. Parse endpoints, security schemes, and endpoint -> data_asset edges
    for raw_path, ops in paths.items():
        if not isinstance(raw_path, str) or not isinstance(ops, dict):
            continue
        full_path = normalize_route_path(base_prefix, raw_path)
        for method_key, op_body in ops.items():
            method = str(method_key).lower()
            if method not in _HTTP_METHODS or not isinstance(op_body, dict):
                continue

            http_method = method.upper()
            ep_identity = f"{http_method} {full_path}"
            line_no = _find_line(lines, raw_path)
            spec_pointer = f"#/paths/{raw_path}/{method}"
            ev = ArtifactEvidenceSpec(
                kind="document",
                ref=filename,
                line_start=line_no,
                line_end=line_no,
                spec_path=spec_pointer,
                excerpt=f"{ep_identity} ({op_body.get('operationId', '')})".strip(),
            )

            op_sec = op_body.get("security") if "security" in op_body else global_security
            auth_val: Any = {"unknown": True}
            auth_status = FactStatus.UNKNOWN
            auth_conf = 0.45
            mechanism: str | None = None

            if isinstance(op_sec, list):
                if len(op_sec) == 0 or any(
                    isinstance(item, dict) and len(item) == 0 for item in op_sec
                ):
                    auth_val = False
                    auth_status = FactStatus.PROPOSED
                    auth_conf = 0.9
                else:
                    auth_val = True
                    auth_status = FactStatus.PROPOSED
                    auth_conf = 0.95
                    for req in op_sec:
                        if isinstance(req, dict):
                            for scheme_key in req:
                                mechanism = map_openapi_scheme(sec_schemes.get(scheme_key))
                                if mechanism:
                                    break
                        if mechanism:
                            break

            has_obj_id = has_object_id_param(full_path)
            nodes.append(
                ParsedArtifactNode(
                    stable_identity=ep_identity,
                    node_type="app.http_endpoint",
                    name=ep_identity,
                    layer=Layer.APIS_INTEGRATIONS,
                    attrs={
                        "http_method": http_method,
                        "path": full_path,
                        "operation_id": str(op_body.get("operationId", "")),
                        "spec_path": spec_pointer,
                        "extraction_tier": "generic",
                        "has_object_id_param": has_obj_id,
                    },
                    evidence=ev,
                    confidence=0.95,
                )
            )
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type="app.http_endpoint",
                    subject_identity=ep_identity,
                    key="authn.required",
                    value=auth_val,
                    status=auth_status,
                    confidence=auth_conf,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:openapi",
                    layer=Layer.IDENTITY_ACCESS,
                    evidence=(ev,),
                    searched=(
                        searched_openapi
                        if auth_status == FactStatus.UNKNOWN or auth_val is False
                        else None
                    ),
                )
            )
            if mechanism is not None:
                facts.append(
                    ParsedArtifactFact(
                        subject_kind="node",
                        subject_node_type="app.http_endpoint",
                        subject_identity=ep_identity,
                        key="authn.mechanism",
                        value=mechanism,
                        status=FactStatus.PROPOSED,
                        confidence=0.9,
                        source_type=SourceType.DETERMINISTIC,
                        extractor="artifact:openapi",
                        layer=Layer.IDENTITY_ACCESS,
                        evidence=(ev,),
                    )
                )
            if has_obj_id:
                facts.append(
                    ParsedArtifactFact(
                        subject_kind="node",
                        subject_node_type="app.http_endpoint",
                        subject_identity=ep_identity,
                        key="input.object_id_param",
                        value=True,
                        status=FactStatus.PROPOSED,
                        confidence=0.95,
                        source_type=SourceType.DETERMINISTIC,
                        extractor="artifact:openapi",
                        layer=Layer.APIS_INTEGRATIONS,
                        evidence=(ev,),
                    )
                )

            req_refs: set[str] = set()
            _collect_schema_refs(op_body.get("requestBody"), req_refs)
            for ref_name in sorted(req_refs):
                if ref_name in data_asset_names:
                    edges.append(
                        ParsedArtifactEdge(
                            edge_type="data_flow",
                            src_node_type="data_asset",
                            src_identity=ref_name,
                            dst_node_type="app.http_endpoint",
                            dst_identity=ep_identity,
                            attrs={"direction": "request"},
                            evidence=ev,
                            confidence=0.95,
                        )
                    )

            resp_refs: set[str] = set()
            _collect_schema_refs(op_body.get("responses"), resp_refs)
            for ref_name in sorted(resp_refs):
                if ref_name in data_asset_names:
                    edges.append(
                        ParsedArtifactEdge(
                            edge_type="data_flow",
                            src_node_type="app.http_endpoint",
                            src_identity=ep_identity,
                            dst_node_type="data_asset",
                            dst_identity=ref_name,
                            attrs={"direction": "response"},
                            evidence=ev,
                            confidence=0.95,
                        )
                    )

    return sort_parse_result(
        fmt="openapi",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=(),
    )


def _strip_graphql_comments(content: str) -> str:
    # Strip # comments and triple-quoted descriptions conservatively line-by-line
    cleaned = re.sub(r'"""[\s\S]*?"""', "", content)
    lines: list[str] = []
    for raw in cleaned.splitlines():
        in_str = False
        esc = False
        cut = len(raw)
        for i, ch in enumerate(raw):
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
            elif ch == "#" and not in_str:
                cut = i
                break
        lines.append(raw[:cut])
    return "\n".join(lines)


def _check_balanced_delimiters(text: str, *, filename: str) -> None:
    depth_curly = 0
    depth_paren = 0
    for ch in text:
        if ch == "{":
            depth_curly += 1
        elif ch == "}":
            depth_curly -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren -= 1
        if depth_curly < 0 or depth_paren < 0:
            raise ValidationError(f"Syntax error (unmatched delimiter) in GraphQL '{filename}'")
    if depth_curly != 0 or depth_paren != 0:
        raise ValidationError(f"Syntax error (unclosed block or arguments) in GraphQL '{filename}'")


def _base_gql_type(type_expr: str) -> str:
    return type_expr.replace("[", "").replace("]", "").replace("!", "").strip()


def _extract_directive_names(raw: str) -> list[str]:
    return [d.lower() for d in re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", raw)]


def parse_graphql_sdl(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse GraphQL SDL into operations, auth hints, and data shape nodes (FR-D-2)."""
    stripped = _strip_graphql_comments(content)
    if not stripped.strip():
        raise ValidationError(f"GraphQL schema '{filename}' is empty")
    _check_balanced_delimiters(stripped, filename=filename)

    lines = content.splitlines()
    blocks: list[tuple[str, str, str, list[str], int]] = []
    pos = 0
    for m in _GQL_DEF_RE.finditer(stripped):
        prefix = stripped[pos : m.start()]
        _ = prefix
        keyword_match = re.match(r"^(?:type|input|interface|enum)\b", m.group(0).strip())
        kind_kw = keyword_match.group(0) if keyword_match else "type"
        type_name = m.group(1)
        dirs_raw = m.group("dirs") or ""
        body_start = m.end()
        depth = 1
        idx = body_start
        while idx < len(stripped) and depth > 0:
            if stripped[idx] == "{":
                depth += 1
            elif stripped[idx] == "}":
                depth -= 1
            idx += 1
        body = stripped[body_start : idx - 1]
        start_line = _find_line(lines, f"{kind_kw} {type_name}")
        blocks.append((kind_kw, type_name, body, _extract_directive_names(dirs_raw), start_line))
        pos = idx

    scalars = [m.group(1) for m in _GQL_SCALAR_RE.finditer(stripped)]
    if not blocks and not scalars:
        raise ValidationError(f"No valid GraphQL definitions found in '{filename}'")

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []
    shape_names: set[str] = set()

    # Pass 1: Register non-operation data shapes (types, inputs, interfaces, enums)
    for kind_kw, type_name, body, _type_dirs, start_line in blocks:
        if type_name in _OP_TYPES:
            continue
        field_names: list[str] = []
        if kind_kw == "enum":
            field_names = [ln.strip().split()[0] for ln in body.splitlines() if ln.strip()]
        else:
            for fline in body.splitlines():
                fm = _GQL_FIELD_RE.match(fline.strip())
                if fm:
                    field_names.append(fm.group(1))
        ev = ArtifactEvidenceSpec(
            kind="document",
            ref=filename,
            line_start=start_line,
            line_end=start_line,
            spec_path=f"#/types/{type_name}",
            excerpt=f"GraphQL {kind_kw} {type_name} fields={field_names[:8]}",
        )
        nodes.append(
            ParsedArtifactNode(
                stable_identity=type_name,
                node_type="data_asset",
                name=type_name,
                layer=Layer.DATA,
                attrs={
                    "kind": kind_kw,
                    "fields": field_names,
                    "spec_path": f"#/types/{type_name}",
                },
                evidence=ev,
                confidence=0.95,
            )
        )
        shape_names.add(type_name)
        classes = classify_data_field_classes(field_names)
        if classes:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type="data_asset",
                    subject_identity=type_name,
                    key="data.classes",
                    value=classes,
                    status=FactStatus.PROPOSED,
                    confidence=0.9,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:graphql",
                    layer=Layer.DATA,
                    evidence=(ev,),
                )
            )

    # Pass 2: Extract Query, Mutation, Subscription entry points
    searched_gql = ("graphql.operation.directives", "graphql.parent_type.directives")
    for _kind_kw, type_name, body, type_dirs, _start_line in blocks:
        if type_name not in _OP_TYPES:
            continue
        for fline in body.splitlines():
            clean_f = fline.strip()
            if not clean_f:
                continue
            fm = _GQL_FIELD_RE.match(clean_f)
            if not fm:
                continue
            field_name = fm.group(1)
            args_raw = fm.group(2) or ""
            return_expr = fm.group(3)
            tail_dirs = _extract_directive_names(fm.group(4) or "")
            all_dirs = set(type_dirs) | set(tail_dirs)

            op_id = f"{type_name}.{field_name}"
            line_no = _find_line(lines, f"{field_name}")
            spec_ptr = f"#/types/{type_name}/{field_name}"
            ev = ArtifactEvidenceSpec(
                kind="document",
                ref=filename,
                line_start=line_no,
                line_end=line_no,
                spec_path=spec_ptr,
                excerpt=f"{op_id}: {return_expr}",
            )

            auth_val: Any = {"unknown": True}
            auth_status = FactStatus.UNKNOWN
            auth_conf = 0.45
            if all_dirs & _AUTH_DIRECTIVES:
                auth_val = True
                auth_status = FactStatus.PROPOSED
                auth_conf = 0.9
            elif all_dirs & _PUBLIC_DIRECTIVES:
                auth_val = False
                auth_status = FactStatus.PROPOSED
                auth_conf = 0.9

            nodes.append(
                ParsedArtifactNode(
                    stable_identity=op_id,
                    node_type="entry_point.graphql",
                    name=op_id,
                    layer=Layer.APIS_INTEGRATIONS,
                    attrs={
                        "operation_type": type_name.lower(),
                        "field": field_name,
                        "return_type": _base_gql_type(return_expr),
                        "directives": sorted(all_dirs),
                        "spec_path": spec_ptr,
                        "extraction_tier": "generic",
                    },
                    evidence=ev,
                    confidence=0.95,
                )
            )
            facts.append(
                ParsedArtifactFact(
                    subject_kind="node",
                    subject_node_type="entry_point.graphql",
                    subject_identity=op_id,
                    key="authn.required",
                    value=auth_val,
                    status=auth_status,
                    confidence=auth_conf,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:graphql",
                    layer=Layer.IDENTITY_ACCESS,
                    evidence=(ev,),
                    searched=(
                        searched_gql
                        if auth_status == FactStatus.UNKNOWN or auth_val is False
                        else None
                    ),
                )
            )

            if args_raw:
                for arg_part in args_raw.split(","):
                    if ":" not in arg_part:
                        continue
                    _, _, arg_type_raw = arg_part.partition(":")
                    arg_base = _base_gql_type(arg_type_raw.split("=")[0])
                    if arg_base in shape_names:
                        edges.append(
                            ParsedArtifactEdge(
                                edge_type="data_flow",
                                src_node_type="data_asset",
                                src_identity=arg_base,
                                dst_node_type="entry_point.graphql",
                                dst_identity=op_id,
                                attrs={"direction": "input"},
                                evidence=ev,
                                confidence=0.9,
                            )
                        )

            ret_base = _base_gql_type(return_expr)
            if ret_base in shape_names:
                edges.append(
                    ParsedArtifactEdge(
                        edge_type="data_flow",
                        src_node_type="entry_point.graphql",
                        src_identity=op_id,
                        dst_node_type="data_asset",
                        dst_identity=ret_base,
                        attrs={"direction": "output"},
                        evidence=ev,
                        confidence=0.9,
                    )
                )

    return sort_parse_result(
        fmt="graphql",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
