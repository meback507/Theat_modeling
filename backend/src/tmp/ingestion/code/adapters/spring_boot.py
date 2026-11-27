"""Pure static Java Spring Boot framework adapter backed by tree-sitter-java.

Requirements: FR-C-5, FR-M-2, AGENTS.md Rule 5.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

import tree_sitter
import tree_sitter_java

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.adapters.base import AdapterDetection
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import (
    CodeEvidence,
    ExtractedEdgeSpec,
    ExtractedEntryPoint,
    ExtractedFactSpec,
    ExtractedNodeSpec,
    RepoInventory,
)
from tmp.ingestion.code.python_ast import has_object_id_param, normalize_route_path

_JAVA_LANGUAGE = tree_sitter.Language(tree_sitter_java.language())

_MAPPING_METHODS: dict[str, str] = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "PatchMapping": "PATCH",
    "DeleteMapping": "DELETE",
}
_CONTROLLER_ANNS = {"RestController", "Controller"}
_SECURITY_AUTH_ANNS = {"PreAuthorize", "Secured", "RolesAllowed"}
_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_REQ_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)")
_SPRING_IMPORT_RE = re.compile(r"\bimport\s+org\.springframework\.")
_HTTP_URL_RE = re.compile(r'"(https?://[^"]+)"')


@dataclass(frozen=True)
class _SecurityConfigSignals:
    any_request_authenticated: bool
    mechanism: str | None
    evidence: CodeEvidence | None


def _node_text(node: tree_sitter.Node) -> str:
    return (node.text or b"").decode("utf-8", errors="replace")


def _node_evidence(entry: FileEntry, node: tree_sitter.Node) -> CodeEvidence:
    start = node.start_point[0] + 1
    end = max(start, node.end_point[0] + 1)
    return CodeEvidence(
        ref=entry.rel_path,
        start_line=start,
        end_line=min(entry.line_count or end, end),
        excerpt=entry.line_excerpt(start, min(end, start + 3)),
    )


def _walk_nodes(root: tree_sitter.Node, kind: str) -> list[tree_sitter.Node]:
    found: list[tree_sitter.Node] = []
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type == kind:
            found.append(cur)
        stack.extend(reversed(cur.children))
    return found


def _parse_annotations(modifiers: tree_sitter.Node | None) -> list[tuple[str, str]]:
    if modifiers is None:
        return []
    out: list[tuple[str, str]] = []
    for child in modifiers.children:
        if child.type in {"marker_annotation", "annotation"}:
            text = _node_text(child).lstrip("@").strip()
            name = text.split("(", 1)[0].rsplit(".", 1)[-1].strip()
            out.append((name, text))
    return out


def _first_child(node: tree_sitter.Node, child_type: str) -> tree_sitter.Node | None:
    for child in node.children:
        if child.type == child_type:
            return child
    return None


def _extract_mapping_routes(
    annotations: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Return list of (HTTP_METHOD, path) from Spring Mapping annotations."""
    routes: list[tuple[str, str]] = []
    for ann_name, ann_text in annotations:
        if ann_name in _MAPPING_METHODS:
            strs = _QUOTED_STR_RE.findall(ann_text)
            path = strs[0] if strs else ""
            routes.append((_MAPPING_METHODS[ann_name], path))
        elif ann_name == "RequestMapping":
            strs = _QUOTED_STR_RE.findall(ann_text)
            path = strs[0] if strs else ""
            methods = _REQ_METHOD_RE.findall(ann_text) or ["GET"]
            for m in methods:
                routes.append((m.upper(), path))
    return routes


def _inspect_security_config(tree: FileTree) -> _SecurityConfigSignals:
    for entry in tree.iter_files(suffix=".java"):
        text = entry.content
        if "HttpSecurity" not in text and "SecurityFilterChain" not in text:
            continue
        any_auth = "anyRequest().authenticated()" in text or "authenticated()" in text
        mech: str | None = None
        if "oauth2ResourceServer" in text or ".jwt(" in text:
            mech = "jwt"
        elif "httpBasic(" in text:
            mech = "basic"
        elif "formLogin(" in text:
            mech = "session"
        if any_auth or mech:
            line = 1
            for idx, raw in enumerate(text.splitlines(), start=1):
                if "authenticated()" in raw or "oauth2ResourceServer" in raw or "httpBasic" in raw:
                    line = idx
                    break
            ev = CodeEvidence(
                ref=entry.rel_path,
                start_line=line,
                end_line=line,
                excerpt=entry.line_excerpt(line, line),
            )
            return _SecurityConfigSignals(
                any_request_authenticated=any_auth,
                mechanism=mech,
                evidence=ev,
            )
    return _SecurityConfigSignals(any_request_authenticated=False, mechanism=None, evidence=None)


def _infer_spring_db_engine(text: str) -> tuple[str, str]:
    lowered = text.lower()
    if "postgresql" in lowered:
        return "postgres-db", "postgresql"
    if "mysql" in lowered:
        return "mysql-db", "mysql"
    if "mongodb" in lowered:
        return "mongodb-store", "mongodb"
    if "redis" in lowered:
        return "redis-store", "redis"
    return "primary-db", "jpa/jdbc"


class SpringBootAdapter:
    """Pure static Spring Boot / Java adapter backed by tree-sitter-java (FR-C-5)."""

    name = "spring_boot"
    version = "1.0"

    def detect(
        self,
        tree: FileTree,
        inventory: RepoInventory | None = None,
    ) -> AdapterDetection:
        if inventory is not None:
            for fw in inventory.frameworks:
                if fw.name == "spring_boot":
                    return AdapterDetection(
                        matched=True,
                        confidence=fw.confidence,
                        evidence=fw.evidence,
                    )
        evs: list[CodeEvidence] = []
        for entry in tree.iter_files(suffix=".java"):
            for idx, line in enumerate(entry.content.splitlines(), start=1):
                if _SPRING_IMPORT_RE.search(line) or "@RestController" in line:
                    evs.append(
                        CodeEvidence(
                            ref=entry.rel_path,
                            start_line=idx,
                            end_line=idx,
                            excerpt=entry.line_excerpt(idx, idx),
                        )
                    )
                    break
        return AdapterDetection(
            matched=bool(evs), confidence=0.9 if evs else 0.0, evidence=tuple(evs)
        )

    def entry_points(self, tree: FileTree) -> tuple[ExtractedEntryPoint, ...]:
        parser = tree_sitter.Parser(_JAVA_LANGUAGE)
        sec_cfg = _inspect_security_config(tree)
        results: dict[str, ExtractedEntryPoint] = {}

        for entry in tree.iter_files(suffix=".java"):
            parsed = parser.parse(entry.content.encode("utf-8", errors="replace"))
            for cls_node in _walk_nodes(parsed.root_node, "class_declaration"):
                cls_mods = _first_child(cls_node, "modifiers")
                cls_anns = _parse_annotations(cls_mods)
                cls_names = {a[0] for a in cls_anns}
                if not (cls_names & (_CONTROLLER_ANNS | {"RequestMapping"})):
                    continue

                cls_prefix = ""
                for ann_name, ann_text in cls_anns:
                    if ann_name == "RequestMapping":
                        strs = _QUOTED_STR_RE.findall(ann_text)
                        if strs:
                            cls_prefix = strs[0]
                cls_auth: bool | None = None
                if "PermitAll" in cls_names:
                    cls_auth = False
                elif cls_names & _SECURITY_AUTH_ANNS:
                    cls_auth = True

                body = _first_child(cls_node, "class_body")
                if body is None:
                    continue
                for m_node in _walk_nodes(body, "method_declaration"):
                    m_mods = _first_child(m_node, "modifiers")
                    m_anns = _parse_annotations(m_mods)
                    m_routes = _extract_mapping_routes(m_anns)
                    if not m_routes:
                        continue

                    m_names = {a[0] for a in m_anns}
                    m_texts = " ".join(a[1] for a in m_anns)
                    auth_val: bool | None = cls_auth
                    if "PermitAll" in m_names or "permitAll" in m_texts:
                        auth_val = False
                    elif m_names & _SECURITY_AUTH_ANNS:
                        auth_val = True
                    elif auth_val is None and sec_cfg.any_request_authenticated:
                        auth_val = True

                    id_node = _first_child(m_node, "identifier")
                    method_id = _node_text(id_node) if id_node is not None else "handler"
                    ev = _node_evidence(entry, m_node)
                    has_owner_expr = (
                        "authentication.principal" in m_texts or "principal.id" in m_texts
                    )

                    for http_method, sub_route in m_routes:
                        full_path = normalize_route_path(cls_prefix, sub_route)
                        stable_key = f"app.http_endpoint:{http_method} {full_path}"
                        results[stable_key] = ExtractedEntryPoint(
                            method=http_method,
                            path=full_path,
                            handler_name=method_id,
                            stable_key=stable_key,
                            framework=self.name,
                            evidence=ev,
                            has_object_id_param=has_object_id_param(full_path),
                            meta={
                                "auth_required": auth_val,
                                "mechanism": sec_cfg.mechanism,
                                "has_authz_guard": has_owner_expr,
                                "extraction_tier": "adapter",
                            },
                        )

        return tuple(sorted(results.values(), key=lambda e: e.stable_key))

    def auth_facts(
        self,
        tree: FileTree,
        entry_points: Sequence[ExtractedEntryPoint],
    ) -> tuple[ExtractedFactSpec, ...]:
        _ = tree
        facts: list[ExtractedFactSpec] = []
        searched = (
            "@PreAuthorize",
            "@Secured",
            "@RolesAllowed",
            "@PermitAll",
            "SecurityFilterChain",
        )
        for ep in entry_points:
            auth_val = ep.meta.get("auth_required")
            if auth_val is True:
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=ep.stable_key,
                        subject_kind="node",
                        key="authn.required",
                        value=True,
                        status=FactStatus.PROPOSED,
                        confidence=0.9,
                        layer=Layer.IDENTITY_ACCESS,
                        extractor=f"adapter:{self.name}",
                        extractor_version=self.version,
                        evidence=(ep.evidence,),
                    )
                )
                mech = ep.meta.get("mechanism")
                if isinstance(mech, str) and mech:
                    facts.append(
                        ExtractedFactSpec(
                            subject_stable_key=ep.stable_key,
                            subject_kind="node",
                            key="authn.mechanism",
                            value=mech,
                            status=FactStatus.PROPOSED,
                            confidence=0.85,
                            layer=Layer.IDENTITY_ACCESS,
                            extractor=f"adapter:{self.name}",
                            extractor_version=self.version,
                            evidence=(ep.evidence,),
                        )
                    )
            elif auth_val is False:
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=ep.stable_key,
                        subject_kind="node",
                        key="authn.required",
                        value=False,
                        status=FactStatus.PROPOSED,
                        confidence=0.85,
                        layer=Layer.IDENTITY_ACCESS,
                        extractor=f"adapter:{self.name}",
                        extractor_version=self.version,
                        evidence=(ep.evidence,),
                        searched=searched,
                    )
                )
            else:
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=ep.stable_key,
                        subject_kind="node",
                        key="authn.required",
                        value={"unknown": True},
                        status=FactStatus.UNKNOWN,
                        confidence=0.45,
                        layer=Layer.IDENTITY_ACCESS,
                        extractor=f"adapter:{self.name}",
                        extractor_version=self.version,
                        evidence=(ep.evidence,),
                        searched=searched,
                    )
                )

            if ep.has_object_id_param:
                has_guard = bool(ep.meta.get("has_authz_guard", False))
                facts.append(
                    ExtractedFactSpec(
                        subject_stable_key=ep.stable_key,
                        subject_kind="node",
                        key="authz.object_level_check",
                        value=True if has_guard else {"unknown": True},
                        status=FactStatus.PROPOSED if has_guard else FactStatus.UNKNOWN,
                        confidence=0.8 if has_guard else 0.4,
                        layer=Layer.IDENTITY_ACCESS,
                        extractor=f"adapter:{self.name}",
                        extractor_version=self.version,
                        evidence=(ep.evidence,),
                        searched=None
                        if has_guard
                        else ("@PreAuthorize#principal", "SecurityContextHolder"),
                    )
                )

        return tuple(facts)

    def data_layer(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        stores: dict[str, ExtractedNodeSpec] = {}
        edges: dict[str, ExtractedEdgeSpec] = {}

        def _add_store(identity: str, engine: str, ev: CodeEvidence) -> None:
            stable = f"datastore:{identity}"
            if stable not in stores:
                stores[stable] = ExtractedNodeSpec(
                    node_type="datastore",
                    identity=identity,
                    name=identity,
                    layer=Layer.DATA,
                    trust_zone_key="trust_boundary:data-zone",
                    attrs={"engine": engine},
                    evidence=(ev,),
                )
                edges[stable] = ExtractedEdgeSpec(
                    edge_type="data_flow",
                    src_stable_key="component:application",
                    dst_stable_key=stable,
                    attrs={"protocol": engine},
                    evidence=(ev,),
                )

        for entry in tree.iter_files():
            lowered_name = entry.rel_path.rsplit("/", 1)[-1].lower()
            if lowered_name.startswith("application.") and (
                lowered_name.endswith((".yml", ".yaml", ".properties"))
            ):
                for idx, line in enumerate(entry.content.splitlines(), start=1):
                    if "datasource" in line.lower() or "jdbc:" in line.lower():
                        ident, eng = _infer_spring_db_engine(line)
                        _add_store(
                            ident,
                            eng,
                            CodeEvidence(
                                ref=entry.rel_path,
                                start_line=idx,
                                end_line=idx,
                                excerpt=entry.line_excerpt(idx, idx),
                            ),
                        )
            elif lowered_name.endswith(".java"):
                for idx, line in enumerate(entry.content.splitlines(), start=1):
                    if any(
                        tok in line
                        for tok in ("@Entity", "@Repository", "JpaRepository", "JdbcTemplate")
                    ):
                        _add_store(
                            "primary-db",
                            "jpa/jdbc",
                            CodeEvidence(
                                ref=entry.rel_path,
                                start_line=idx,
                                end_line=idx,
                                excerpt=entry.line_excerpt(idx, idx),
                            ),
                        )
                        break

        facts = tuple(
            ExtractedFactSpec(
                subject_stable_key=key,
                subject_kind="node",
                key="data.encrypted_at_rest",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                confidence=0.4,
                layer=Layer.DATA,
                extractor=f"adapter:{self.name}",
                extractor_version=self.version,
                evidence=spec.evidence[:2],
                searched=("spring.datasource.url", "application.yml", "kms_config"),
            )
            for key, spec in sorted(stores.items())
        )
        return tuple(stores.values()), tuple(edges.values()), facts

    def outbound_calls(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        nodes: dict[str, ExtractedNodeSpec] = {}
        edges: dict[str, ExtractedEdgeSpec] = {}
        facts: list[ExtractedFactSpec] = []

        client_markers = ("RestTemplate", "WebClient", "@FeignClient", "HttpClient")
        for entry in tree.iter_files(suffix=".java"):
            if not any(m in entry.content for m in client_markers):
                continue
            for idx, line in enumerate(entry.content.splitlines(), start=1):
                url_match = _HTTP_URL_RE.search(line)
                if not url_match:
                    continue
                url_str = url_match.group(1)
                parsed = urlparse(url_str)
                host = parsed.hostname or "external-http"
                scheme = parsed.scheme.lower()
                ext_key = f"external_system:{host}"
                ev = CodeEvidence(
                    ref=entry.rel_path,
                    start_line=idx,
                    end_line=idx,
                    excerpt=entry.line_excerpt(idx, idx),
                )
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
                        attrs={"protocol": scheme},
                        evidence=(ev,),
                    )
                    encrypted = scheme == "https"
                    facts.append(
                        ExtractedFactSpec(
                            subject_stable_key=edge_stable,
                            subject_kind="edge",
                            key="transport.encrypted",
                            value=encrypted,
                            status=FactStatus.PROPOSED,
                            confidence=0.9,
                            layer=Layer.DATA,
                            extractor=f"adapter:{self.name}",
                            extractor_version=self.version,
                            evidence=(ev,),
                            searched=None if encrypted else ("url_scheme", "ssl_bundle"),
                        )
                    )

        return tuple(nodes.values()), tuple(edges.values()), tuple(facts)
