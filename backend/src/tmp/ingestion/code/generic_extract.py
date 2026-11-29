"""Generic structural extraction from OpenAPI, route dumps, ingress/gateway, and ports.

Requirements: FR-C-6, FR-C-11, FR-M-2, AGENTS.md Rules 1 & 2.
"""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

import yaml

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import (
    AdapterExtractionResult,
    CodeEvidence,
    ExtractedEdgeSpec,
    ExtractedEntryPoint,
    ExtractedFactSpec,
    ExtractedNodeSpec,
)
from tmp.ingestion.code.python_ast import has_object_id_param, normalize_route_path

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_ROUTE_LINE_RE = re.compile(
    r"^\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|ANY)\s+(/[^\s]*)(?:\s+(\S+))?",
    re.IGNORECASE,
)
_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)$", re.IGNORECASE)
_NGINX_LISTEN_RE = re.compile(r"\blisten\s+([^;\s]+)(?:\s+([^;]+))?;", re.IGNORECASE)
_NGINX_LOC_RE = re.compile(r"\blocation\s+(?:[=~*]+\s+)?(/[^\s{]*)", re.IGNORECASE)


def _find_line(entry: FileEntry, needle: str, default: int = 1) -> int:
    lowered = needle.lower()
    for idx, line in enumerate(entry.content.splitlines(), start=1):
        if lowered in line.lower():
            return idx
    return default


def _ev(entry: FileEntry, line_no: int) -> CodeEvidence:
    safe = max(1, line_no)
    return CodeEvidence(
        ref=entry.rel_path,
        start_line=safe,
        end_line=safe,
        excerpt=entry.line_excerpt(safe, safe),
    )


def _load_structured(entry: FileEntry) -> dict[str, Any] | list[Any] | None:
    suffix = PurePosixPath(entry.rel_path).suffix.lower()
    try:
        if suffix == ".json":
            loaded = json.loads(entry.content)
        else:
            loaded = yaml.safe_load(entry.content)
    except (json.JSONDecodeError, yaml.YAMLError):
        return None
    if isinstance(loaded, dict | list):
        return loaded
    return None


def map_openapi_scheme(scheme_obj: Any) -> str | None:
    """Normalize an OpenAPI 3.x / Swagger securityScheme entry to a canonical authn mechanism."""
    if not isinstance(scheme_obj, dict):
        return None
    stype = str(scheme_obj.get("type", "")).lower()
    if stype == "oauth2":
        return "oauth2"
    if stype == "openidconnect":
        return "oidc"
    if stype == "apikey":
        return "api_key"
    if stype == "http":
        http_scheme = str(scheme_obj.get("scheme", "")).lower()
        if http_scheme == "bearer":
            bearer_fmt = str(scheme_obj.get("bearerFormat", "")).lower()
            return "jwt" if not bearer_fmt or "jwt" in bearer_fmt else bearer_fmt
        if http_scheme == "basic":
            return "basic"
    if stype == "mutualtls":
        return "mtls"
    return None


def _map_openapi_scheme(scheme_obj: Any) -> str | None:
    return map_openapi_scheme(scheme_obj)


def _extract_openapi(
    entry: FileEntry,
    doc: dict[str, Any],
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
) -> None:
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return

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
    if not sec_schemes and isinstance(doc.get("securityDefinitions"), dict):
        sec_schemes = doc["securityDefinitions"]
    global_security = doc.get("security")

    searched_openapi = (
        "openapi.operation.security",
        "openapi.global_security",
        "components.securitySchemes",
    )

    for raw_path, ops in paths.items():
        if not isinstance(raw_path, str) or not isinstance(ops, dict):
            continue
        full_path = normalize_route_path(base_prefix, raw_path)
        for method_key, op_body in ops.items():
            method = str(method_key).lower()
            if method not in _HTTP_METHODS or not isinstance(op_body, dict):
                continue

            line_no = _find_line(entry, raw_path)
            ev = _ev(entry, line_no)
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
                    auth_conf = 0.85
                else:
                    auth_val = True
                    auth_status = FactStatus.PROPOSED
                    auth_conf = 0.9
                    for req in op_sec:
                        if isinstance(req, dict):
                            for scheme_key in req:
                                mechanism = _map_openapi_scheme(sec_schemes.get(scheme_key))
                                if mechanism:
                                    break
                        if mechanism:
                            break

            http_method = method.upper()
            stable_key = f"app.http_endpoint:{http_method} {full_path}"
            endpoints[stable_key] = ExtractedEntryPoint(
                method=http_method,
                path=full_path,
                handler_name=str(op_body.get("operationId", f"{method}_{full_path}")),
                stable_key=stable_key,
                framework="generic:openapi",
                evidence=ev,
                has_object_id_param=has_object_id_param(full_path),
                meta={
                    "extraction_tier": "generic",
                    "source_kind": "openapi",
                    "auth_required": auth_val if isinstance(auth_val, bool) else None,
                    "mechanism": mechanism,
                },
            )
            facts.append(
                ExtractedFactSpec(
                    subject_stable_key=stable_key,
                    subject_kind="node",
                    key="authn.required",
                    value=auth_val,
                    status=auth_status,
                    confidence=auth_conf,
                    layer=Layer.IDENTITY_ACCESS,
                    extractor="generic:openapi",
                    evidence=(ev,),
                    searched=searched_openapi
                    if auth_status == FactStatus.UNKNOWN or auth_val is False
                    else None,
                )
            )
            if mechanism is not None:
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=stable_key,
                        subject_kind="node",
                        key="authn.mechanism",
                        value=mechanism,
                        status=FactStatus.PROPOSED,
                        confidence=0.85,
                        layer=Layer.IDENTITY_ACCESS,
                        extractor="generic:openapi",
                        evidence=(ev,),
                    )
                )


def _add_generic_endpoint(
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
    method: str,
    path: str,
    source_kind: str,
    handler_name: str,
    ev: CodeEvidence,
    searched: tuple[str, ...],
    node_type: str = "app.http_endpoint",
    identity_override: str | None = None,
) -> None:
    ident = identity_override or f"{method.upper()} {path}"
    stable_key = f"{node_type}:{ident}"
    if stable_key in endpoints:
        return
    endpoints[stable_key] = ExtractedEntryPoint(
        method=method.upper(),
        path=path,
        handler_name=handler_name,
        stable_key=stable_key,
        framework=f"generic:{source_kind}",
        node_type=node_type,
        evidence=ev,
        has_object_id_param=has_object_id_param(path),
        meta={
            "extraction_tier": "generic",
            "source_kind": source_kind,
            "auth_required": None,
        },
    )
    facts.append(
        ExtractedFactSpec(
            subject_stable_key=stable_key,
            subject_kind="node",
            key="authn.required",
            value={"unknown": True},
            status=FactStatus.UNKNOWN,
            confidence=0.4,
            layer=Layer.IDENTITY_ACCESS,
            extractor=f"generic:{source_kind}",
            evidence=(ev,),
            searched=searched,
        )
    )


def _extract_ingress_yaml(
    entry: FileEntry,
    doc: dict[str, Any],
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
) -> None:
    kind = str(doc.get("kind", "")).lower()
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return

    if kind == "ingress":
        rules = spec.get("rules", [])
        if not isinstance(rules, list):
            return
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            http = rule.get("http", {})
            paths = http.get("paths", []) if isinstance(http, dict) else []
            if not isinstance(paths, list):
                continue
            for item in paths:
                if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                    continue
                path_val = normalize_route_path("", item["path"])
                ev = _ev(entry, _find_line(entry, item["path"]))
                _add_generic_endpoint(
                    endpoints=endpoints,
                    facts=facts,
                    method="ANY",
                    path=path_val,
                    source_kind="ingress",
                    handler_name="k8s_ingress",
                    ev=ev,
                    searched=("ingress.annotations.auth", "ingress.spec.rules"),
                )
    elif kind == "httproute":
        rules = spec.get("rules", [])
        if not isinstance(rules, list):
            return
        for rule in rules:
            matches = rule.get("matches", []) if isinstance(rule, dict) else []
            if not isinstance(matches, list):
                continue
            for match in matches:
                path_obj = match.get("path", {}) if isinstance(match, dict) else {}
                raw_p = path_obj.get("value") if isinstance(path_obj, dict) else None
                if isinstance(raw_p, str):
                    path_val = normalize_route_path("", raw_p)
                    ev = _ev(entry, _find_line(entry, raw_p))
                    _add_generic_endpoint(
                        endpoints=endpoints,
                        facts=facts,
                        method="ANY",
                        path=path_val,
                        source_kind="ingress",
                        handler_name="gateway_httproute",
                        ev=ev,
                        searched=("httproute.filters", "gateway.policy"),
                    )


def _extract_route_dump_json(
    entry: FileEntry,
    parsed: dict[str, Any] | list[Any],
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
) -> None:
    items = parsed if isinstance(parsed, list) else parsed.get("routes")
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method", "ANY")).upper()
        raw_path = item.get("path") or item.get("uri") or item.get("url")
        if not isinstance(raw_path, str):
            continue
        norm_p = normalize_route_path("", raw_path)
        ev = _ev(entry, _find_line(entry, raw_path))
        _add_generic_endpoint(
            endpoints=endpoints,
            facts=facts,
            method=method,
            path=norm_p,
            source_kind="route_dump",
            handler_name=str(item.get("handler", "route_dump")),
            ev=ev,
            searched=("route_dump_auth_metadata",),
        )


def _extract_compose_ports(
    entry: FileEntry,
    doc: dict[str, Any],
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
) -> None:
    services = doc.get("services")
    if not isinstance(services, dict):
        return
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict) or not isinstance(svc_cfg.get("ports"), list):
            continue
        for p_item in svc_cfg["ports"]:
            raw = str(p_item).strip()
            container_port = raw.split(":")[-1].split("/")[0]
            if not container_port.isdigit():
                continue
            ev = _ev(entry, _find_line(entry, raw))
            _add_generic_endpoint(
                endpoints=endpoints,
                facts=facts,
                method="PORT",
                path=f"/{container_port}",
                source_kind="container_port",
                handler_name=str(svc_name),
                ev=ev,
                searched=("compose_ports", "network_policy"),
                node_type="entry_point.port",
                identity_override=f"tcp/{container_port}",
            )


def _extract_text_based_sources(
    entry: FileEntry,
    *,
    endpoints: dict[str, ExtractedEntryPoint],
    facts: list[ExtractedFactSpec],
) -> None:
    fname = PurePosixPath(entry.rel_path).name.lower()
    if fname == "dockerfile" or fname.startswith("dockerfile."):
        for idx, line in enumerate(entry.content.splitlines(), start=1):
            m = _EXPOSE_RE.match(line)
            if m is None:
                continue
            for token in m.group(1).split():
                port_part, _, proto = token.partition("/")
                if not port_part.isdigit():
                    continue
                protocol = proto.lower() if proto else "tcp"
                _add_generic_endpoint(
                    endpoints=endpoints,
                    facts=facts,
                    method="PORT",
                    path=f"/{port_part}",
                    source_kind="container_port",
                    handler_name="dockerfile_expose",
                    ev=_ev(entry, idx),
                    searched=("dockerfile_expose", "runtime_tls_wrapper"),
                    node_type="entry_point.port",
                    identity_override=f"{protocol}/{port_part}",
                )
    elif fname.endswith(".conf"):
        for idx, line in enumerate(entry.content.splitlines(), start=1):
            loc_m = _NGINX_LOC_RE.search(line)
            if loc_m:
                path_val = normalize_route_path("", loc_m.group(1))
                _add_generic_endpoint(
                    endpoints=endpoints,
                    facts=facts,
                    method="ANY",
                    path=path_val,
                    source_kind="ingress",
                    handler_name="nginx_location",
                    ev=_ev(entry, idx),
                    searched=("nginx.auth_request", "nginx.allow_deny"),
                )
            lis_m = _NGINX_LISTEN_RE.search(line)
            if lis_m:
                port_num = lis_m.group(1).rsplit(":", 1)[-1]
                if port_num.isdigit():
                    _add_generic_endpoint(
                        endpoints=endpoints,
                        facts=facts,
                        method="PORT",
                        path=f"/{port_num}",
                        source_kind="container_port",
                        handler_name="nginx_listen",
                        ev=_ev(entry, idx),
                        searched=("nginx.ssl_certificate", "nginx.auth_request"),
                        node_type="entry_point.port",
                        identity_override=f"tcp/{port_num}",
                    )
    elif "route" in fname and fname.endswith(".txt"):
        for idx, line in enumerate(entry.content.splitlines(), start=1):
            m = _ROUTE_LINE_RE.match(line)
            if m:
                method = m.group(1).upper()
                path_val = normalize_route_path("", m.group(2))
                handler = m.group(3) or "route_dump"
                _add_generic_endpoint(
                    endpoints=endpoints,
                    facts=facts,
                    method=method,
                    path=path_val,
                    source_kind="route_dump",
                    handler_name=handler,
                    ev=_ev(entry, idx),
                    searched=("route_dump_auth_metadata",),
                )


def extract_generic_sources(tree: FileTree) -> AdapterExtractionResult:
    """Extract endpoints and facts generically from OpenAPI, routes, ingress, and ports."""
    endpoints: dict[str, ExtractedEntryPoint] = {}
    facts: list[ExtractedFactSpec] = []
    nodes: list[ExtractedNodeSpec] = []
    edges: list[ExtractedEdgeSpec] = []

    for entry in tree.iter_files():
        fname = PurePosixPath(entry.rel_path).name.lower()
        suffix = PurePosixPath(entry.rel_path).suffix.lower()

        if suffix in {".yaml", ".yml", ".json"}:
            parsed = _load_structured(entry)
            if isinstance(parsed, dict):
                if ("openapi" in parsed or "swagger" in parsed) and "paths" in parsed:
                    _extract_openapi(entry, parsed, endpoints=endpoints, facts=facts)
                if str(parsed.get("kind", "")).lower() in {"ingress", "httproute"}:
                    _extract_ingress_yaml(entry, parsed, endpoints=endpoints, facts=facts)
                if "services" in parsed and "compose" in fname:
                    _extract_compose_ports(entry, parsed, endpoints=endpoints, facts=facts)
                if "route" in fname and "routes" in parsed:
                    _extract_route_dump_json(entry, parsed, endpoints=endpoints, facts=facts)
            elif isinstance(parsed, list) and "route" in fname:
                _extract_route_dump_json(entry, parsed, endpoints=endpoints, facts=facts)

        _extract_text_based_sources(entry, endpoints=endpoints, facts=facts)

    sorted_eps = tuple(sorted(endpoints.values(), key=lambda e: e.stable_key))
    return AdapterExtractionResult(
        adapter="generic",
        confidence=0.8 if sorted_eps else 0.0,
        entry_points=sorted_eps,
        nodes=tuple(nodes),
        edges=tuple(edges),
        facts=tuple(facts),
    )
