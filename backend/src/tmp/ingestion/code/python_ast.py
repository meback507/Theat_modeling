"""Shared static Python AST helpers for framework adapters (data layer, calls, paths).

Requirements: FR-C-5, AGENTS.md Rule 5.
"""

from __future__ import annotations

import ast
import re
from urllib.parse import urlparse

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import (
    CodeEvidence,
    ExtractedEdgeSpec,
    ExtractedFactSpec,
    ExtractedNodeSpec,
)

_OBJECT_ID_RE = re.compile(
    r"(\{[^}]*(?:id|pk|uuid|key)[^}]*\}|<[^>]*?(?:id|pk|uuid)[^>]*>)",
    re.IGNORECASE,
)

_HTTP_CLIENT_CALLS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "urllib.request.urlopen",
    "urlopen",
}


def parse_python_module(entry: FileEntry) -> ast.Module | None:
    """Statically parse Python source text into an AST without executing anything."""
    try:
        return ast.parse(entry.content, filename=entry.rel_path)
    except SyntaxError:
        return None


def evidence_for_node(entry: FileEntry, node: ast.AST) -> CodeEvidence:
    """Create valid 1-based file:line evidence for any AST node."""
    start = max(1, int(getattr(node, "lineno", 1)))
    end = max(start, int(getattr(node, "end_lineno", start)))
    return CodeEvidence(
        ref=entry.rel_path,
        start_line=start,
        end_line=end,
        excerpt=entry.line_excerpt(start, min(end, start + 3)),
    )


def call_name(node: ast.AST) -> str:
    """Return dotted attribute/identifier string for a Call func or Attribute expression."""
    if isinstance(node, ast.Call):
        return call_name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def extract_string_literal(node: ast.AST | None) -> str | None:
    """Extract constant string literal if AST expression is a plain str literal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def extract_string_list(node: ast.AST | None) -> list[str]:
    """Extract string items from a list/tuple/set AST literal."""
    if not isinstance(node, ast.List | ast.Tuple | ast.Set):
        return []
    out: list[str] = []
    for elt in node.elts:
        val = extract_string_literal(elt)
        if val is not None:
            out.append(val)
    return out


def normalize_route_path(prefix: str, route: str) -> str:
    """Combine optional router/blueprint prefix and route path into clean URL path."""
    p = prefix.strip("/")
    r = route.strip("/")
    if not p and not r:
        return "/"
    if not p:
        return f"/{r}"
    if not r:
        return f"/{p}"
    return f"/{p}/{r}"


def has_object_id_param(path: str) -> bool:
    """Return True if path contains an object/resource identifier segment."""
    return bool(_OBJECT_ID_RE.search(path))


def detect_python_imports(
    tree: FileTree,
    prefixes: tuple[str, ...],
) -> tuple[CodeEvidence, ...]:
    """Detect Python imports whose root or dotted module matches any configured prefix."""
    evidence: list[CodeEvidence] = []
    for entry in tree.iter_files(suffix=".py"):
        mod = parse_python_module(entry)
        if mod is None:
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if any(alias.name == p or alias.name.startswith(f"{p}.") for p in prefixes):
                        evidence.append(evidence_for_node(entry, node))
                        break
            elif isinstance(node, ast.ImportFrom) and node.module:
                if any(node.module == p or node.module.startswith(f"{p}.") for p in prefixes):
                    evidence.append(evidence_for_node(entry, node))
    return tuple(evidence)


def _infer_datastore_engine(target: str) -> tuple[str, str]:
    lowered = target.lower()
    if "postgres" in lowered:
        return "postgres-db", "postgresql"
    if "mysql" in lowered:
        return "mysql-db", "mysql"
    if "sqlite" in lowered:
        return "sqlite-db", "sqlite"
    if "redis" in lowered:
        return "redis-store", "redis"
    if "mongo" in lowered:
        return "mongodb-store", "mongodb"
    return "primary-db", "sql"


def _add_datastore(
    stores: dict[str, ExtractedNodeSpec],
    edges: dict[tuple[str, str, str], ExtractedEdgeSpec],
    *,
    identity: str,
    name: str,
    engine: str,
    ev: CodeEvidence,
    node_type: str = "datastore",
) -> str:
    stable_key = f"{node_type}:{identity}"
    existing = stores.get(stable_key)
    evs = tuple((*existing.evidence, ev)) if existing else (ev,)
    stores[stable_key] = ExtractedNodeSpec(
        node_type=node_type,
        identity=identity,
        name=name,
        layer=Layer.DATA if node_type == "datastore" else Layer.OPERATIONS,
        trust_zone_key="trust_boundary:data-zone",
        attrs={"engine": engine},
        evidence=evs[:5],
    )
    edge_key = ("data_flow", "component:application", stable_key)
    if edge_key not in edges:
        edges[edge_key] = ExtractedEdgeSpec(
            edge_type="data_flow",
            src_stable_key="component:application",
            dst_stable_key=stable_key,
            attrs={"protocol": engine},
            evidence=(ev,),
        )
    return stable_key


def extract_python_data_layer(
    tree: FileTree,
    *,
    extractor: str,
) -> tuple[
    tuple[ExtractedNodeSpec, ...],
    tuple[ExtractedEdgeSpec, ...],
    tuple[ExtractedFactSpec, ...],
]:
    """Identify datastores, ORM models, and queues across Python ASTs cleanly."""
    stores: dict[str, ExtractedNodeSpec] = {}
    edges: dict[tuple[str, str, str], ExtractedEdgeSpec] = {}
    facts: list[ExtractedFactSpec] = []

    for entry in tree.iter_files(suffix=".py"):
        mod = parse_python_module(entry)
        if mod is None:
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.Call):
                cname = call_name(node)
                if cname.endswith(("create_engine", "create_async_engine", "connect")):
                    dsn = extract_string_literal(node.args[0]) if node.args else None
                    ident, eng = _infer_datastore_engine(dsn or cname)
                    _add_datastore(
                        stores,
                        edges,
                        identity=ident,
                        name=ident,
                        engine=eng,
                        ev=evidence_for_node(entry, node),
                    )
                elif cname.endswith(("SQLAlchemy", "Redis")):
                    ident, eng = _infer_datastore_engine(cname)
                    _add_datastore(
                        stores,
                        edges,
                        identity=ident,
                        name=ident,
                        engine=eng,
                        ev=evidence_for_node(entry, node),
                    )
                elif cname.endswith("Celery"):
                    _add_datastore(
                        stores,
                        edges,
                        identity="celery-broker",
                        name="celery-broker",
                        engine="amqp/redis",
                        ev=evidence_for_node(entry, node),
                        node_type="queue",
                    )
            elif isinstance(node, ast.ClassDef):
                bases = {call_name(b) for b in node.bases}
                if bases & {"Model", "models.Model", "db.Model", "Base", "DeclarativeBase"}:
                    _add_datastore(
                        stores,
                        edges,
                        identity="primary-db",
                        name="primary-db",
                        engine="orm",
                        ev=evidence_for_node(entry, node),
                    )
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "DATABASES":
                        snippet = ast.unparse(node.value)
                        ident, eng = _infer_datastore_engine(snippet)
                        _add_datastore(
                            stores,
                            edges,
                            identity=ident,
                            name=ident,
                            engine=eng,
                            ev=evidence_for_node(entry, node),
                        )

    for stable_key, spec in sorted(stores.items()):
        if spec.node_type == "datastore":
            facts.append(
                ExtractedFactSpec(
                    subject_stable_key=stable_key,
                    subject_kind="node",
                    key="data.encrypted_at_rest",
                    value={"unknown": True},
                    status=FactStatus.UNKNOWN,
                    confidence=0.4,
                    layer=Layer.DATA,
                    extractor=extractor,
                    evidence=spec.evidence[:2],
                    searched=(
                        "create_engine_tls_args",
                        "settings.DATABASES",
                        "encryption_at_rest_config",
                    ),
                )
            )

    return tuple(stores.values()), tuple(edges.values()), tuple(facts)


def extract_python_outbound_calls(
    tree: FileTree,
    *,
    extractor: str,
) -> tuple[
    tuple[ExtractedNodeSpec, ...],
    tuple[ExtractedEdgeSpec, ...],
    tuple[ExtractedFactSpec, ...],
]:
    """Identify outbound HTTP client calls and classify target endpoints + TLS transport."""
    nodes: dict[str, ExtractedNodeSpec] = {}
    edges: dict[str, ExtractedEdgeSpec] = {}
    facts: list[ExtractedFactSpec] = []

    for entry in tree.iter_files(suffix=".py"):
        mod = parse_python_module(entry)
        if mod is None:
            continue
        for node in ast.walk(mod):
            if not isinstance(node, ast.Call):
                continue
            cname = call_name(node)
            if cname not in _HTTP_CLIENT_CALLS and not cname.endswith(
                (".get", ".post", ".put", ".patch", ".delete")
            ):
                continue
            if not (
                cname in _HTTP_CLIENT_CALLS
                or cname.startswith(("client.", "session.", "http_client."))
            ):
                continue

            url_node = node.args[0] if node.args else None
            url_str = extract_string_literal(url_node)
            ev = evidence_for_node(entry, node)
            if url_str and url_str.startswith(("http://", "https://")):
                parsed = urlparse(url_str)
                host = parsed.hostname or "external-http"
                scheme = parsed.scheme.lower()
                encrypted: bool | dict[str, bool] = scheme == "https"
            else:
                host = "dynamic-http-target"
                scheme = "unknown"
                encrypted = {"unknown": True}

            ext_key = f"external_system:{host}"
            if ext_key not in nodes:
                nodes[ext_key] = ExtractedNodeSpec(
                    node_type="external_system",
                    identity=host,
                    name=host,
                    layer=Layer.APIS_INTEGRATIONS,
                    trust_zone_key="trust_boundary:external",
                    attrs={"protocol": scheme},
                    evidence=(ev,),
                )

            edge_stable = f"call:component:application->{ext_key}"
            if edge_stable not in edges:
                edges[edge_stable] = ExtractedEdgeSpec(
                    edge_type="call",
                    src_stable_key="component:application",
                    dst_stable_key=ext_key,
                    attrs={"protocol": scheme, "client": cname},
                    evidence=(ev,),
                )
                status = FactStatus.UNKNOWN if isinstance(encrypted, dict) else FactStatus.PROPOSED
                searched = (
                    ("url_scheme", "tls_enforcement", "httpx_verify_flag")
                    if encrypted is False or isinstance(encrypted, dict)
                    else None
                )
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=edge_stable,
                        subject_kind="edge",
                        key="transport.encrypted",
                        value=encrypted,
                        status=status,
                        confidence=0.9 if status == FactStatus.PROPOSED else 0.4,
                        layer=Layer.DATA,
                        extractor=extractor,
                        evidence=(ev,),
                        searched=searched,
                    )
                )

    return tuple(nodes.values()), tuple(edges.values()), tuple(facts)
