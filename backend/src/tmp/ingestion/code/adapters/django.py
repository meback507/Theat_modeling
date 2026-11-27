"""Pure static Django / Django REST Framework adapter.

Requirements: FR-C-5, FR-M-2.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.adapters.base import AdapterDetection
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.models import (
    ExtractedEdgeSpec,
    ExtractedEntryPoint,
    ExtractedFactSpec,
    ExtractedNodeSpec,
    RepoInventory,
)
from tmp.ingestion.code.python_ast import (
    call_name,
    detect_python_imports,
    evidence_for_node,
    extract_python_data_layer,
    extract_python_outbound_calls,
    extract_string_list,
    extract_string_literal,
    has_object_id_param,
    normalize_route_path,
    parse_python_module,
)

_CBV_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
_AUTH_DECORATORS = {"login_required", "permission_required", "user_passes_test"}


@dataclass(frozen=True)
class _DjangoViewInfo:
    name: str
    methods: tuple[str, ...]
    auth_required: bool | None
    searched: tuple[str, ...]


def _parse_class_permissions(cls_node: ast.ClassDef) -> bool | None:
    for stmt in cls_node.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "permission_classes":
                    raw = ast.unparse(stmt.value)
                    if "AllowAny" in raw:
                        return False
                    if "IsAuthenticated" in raw or "IsAdminUser" in raw:
                        return True
    return None


def _collect_views(tree: FileTree) -> tuple[dict[str, _DjangoViewInfo], bool | None]:
    views: dict[str, _DjangoViewInfo] = {}
    default_auth: bool | None = None

    for entry in tree.iter_files(suffix=".py"):
        mod = parse_python_module(entry)
        if mod is None:
            continue
        for node in mod.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "REST_FRAMEWORK":
                        raw = ast.unparse(node.value)
                        if "AllowAny" in raw:
                            default_auth = False
                        elif "IsAuthenticated" in raw:
                            default_auth = True
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                dec_names = [call_name(d) for d in node.decorator_list]
                has_auth = any(d.rsplit(".", 1)[-1] in _AUTH_DECORATORS for d in dec_names)
                methods: list[str] = []
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and call_name(dec.func).endswith("api_view"):
                        if dec.args:
                            methods = [m.upper() for m in extract_string_list(dec.args[0])]
                if not methods:
                    methods = ["ANY"]
                views[node.name] = _DjangoViewInfo(
                    name=node.name,
                    methods=tuple(methods),
                    auth_required=True if has_auth else None,
                    searched=("@login_required", "@permission_required", "api_view"),
                )
            elif isinstance(node, ast.ClassDef):
                cls_methods = tuple(
                    stmt.name.upper()
                    for stmt in node.body
                    if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef)
                    and stmt.name.lower() in _CBV_HTTP_METHODS
                )
                if cls_methods:
                    perm = _parse_class_permissions(node)
                    views[node.name] = _DjangoViewInfo(
                        name=node.name,
                        methods=cls_methods,
                        auth_required=perm,
                        searched=(
                            "permission_classes",
                            "REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES",
                        ),
                    )
    return views, default_auth


def _extract_view_symbol(expr: ast.AST) -> str:
    if isinstance(expr, ast.Call) and call_name(expr.func).endswith(".as_view"):
        return call_name(expr.func).rsplit(".", 1)[0].rsplit(".", 1)[-1]
    return call_name(expr).rsplit(".", 1)[-1]


class DjangoAdapter:
    """Framework adapter extracting Django urls, DRF APIViews, permissions, models."""

    name = "django"
    version = "1.0"

    def detect(
        self,
        tree: FileTree,
        inventory: RepoInventory | None = None,
    ) -> AdapterDetection:
        if inventory is not None:
            for fw in inventory.frameworks:
                if fw.name == "django":
                    return AdapterDetection(
                        matched=True,
                        confidence=fw.confidence,
                        evidence=fw.evidence,
                    )
        evs = detect_python_imports(tree, ("django", "rest_framework"))
        return AdapterDetection(matched=bool(evs), confidence=0.9 if evs else 0.0, evidence=evs)

    def entry_points(self, tree: FileTree) -> tuple[ExtractedEntryPoint, ...]:
        views_map, default_auth = _collect_views(tree)
        results: dict[str, ExtractedEntryPoint] = {}

        for entry in tree.iter_files(suffix=".py"):
            mod = parse_python_module(entry)
            if mod is None:
                continue
            for node in ast.walk(mod):
                if not isinstance(node, ast.Call):
                    continue
                fn_short = call_name(node.func).rsplit(".", 1)[-1]
                if fn_short not in {"path", "re_path"} or len(node.args) < 2:
                    continue
                route_lit = extract_string_literal(node.args[0])
                if route_lit is None:
                    continue
                symbol = _extract_view_symbol(node.args[1])
                view_info = views_map.get(symbol)
                methods = view_info.methods if view_info else ("ANY",)
                auth_req = view_info.auth_required if view_info else default_auth
                searched = (
                    view_info.searched
                    if view_info
                    else ("@login_required", "permission_classes", "DEFAULT_PERMISSION_CLASSES")
                )

                clean_path = normalize_route_path("", route_lit)
                if route_lit.endswith("/") and clean_path != "/" and not clean_path.endswith("/"):
                    clean_path = f"{clean_path}/"
                ev = evidence_for_node(entry, node)

                for method in methods:
                    stable_key = f"app.http_endpoint:{method} {clean_path}"
                    results[stable_key] = ExtractedEntryPoint(
                        method=method,
                        path=clean_path,
                        handler_name=symbol or "view",
                        stable_key=stable_key,
                        framework=self.name,
                        evidence=ev,
                        has_object_id_param=has_object_id_param(clean_path),
                        meta={
                            "auth_required": auth_req,
                            "searched": list(searched),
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
        for ep in entry_points:
            auth_req = ep.meta.get("auth_required")
            searched = tuple(str(x) for x in ep.meta.get("searched", [])) or (
                "@login_required",
                "permission_classes",
            )
            if auth_req is True:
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
            elif auth_req is False:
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
        return tuple(facts)

    def data_layer(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        return extract_python_data_layer(tree, extractor=f"adapter:{self.name}")

    def outbound_calls(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        return extract_python_outbound_calls(tree, extractor=f"adapter:{self.name}")
