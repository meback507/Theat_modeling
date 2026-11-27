"""Pure static Flask framework adapter.

Requirements: FR-C-5, FR-M-2.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence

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

_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
_AUTH_DECORATORS = {
    "login_required",
    "jwt_required",
    "auth.login_required",
    "token_required",
    "roles_required",
    "permission_required",
}


class FlaskAdapter:
    """Framework adapter extracting Flask routes, Blueprints, and auth decorators."""

    name = "flask"
    version = "1.0"

    def detect(
        self,
        tree: FileTree,
        inventory: RepoInventory | None = None,
    ) -> AdapterDetection:
        if inventory is not None:
            for fw in inventory.frameworks:
                if fw.name == "flask":
                    return AdapterDetection(
                        matched=True,
                        confidence=fw.confidence,
                        evidence=fw.evidence,
                    )
        evs = detect_python_imports(tree, ("flask", "flask_login", "flask_jwt_extended"))
        return AdapterDetection(matched=bool(evs), confidence=0.9 if evs else 0.0, evidence=evs)

    def entry_points(self, tree: FileTree) -> tuple[ExtractedEntryPoint, ...]:
        bp_prefixes: dict[str, str] = {}
        reg_prefixes: dict[str, str] = {}
        before_request_auth: set[str] = set()

        for entry in tree.iter_files(suffix=".py"):
            mod = parse_python_module(entry)
            if mod is None:
                continue
            for node in ast.walk(mod):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    if call_name(node.value.func).rsplit(".", 1)[-1] == "Blueprint":
                        prefix = ""
                        for kw in node.value.keywords:
                            if kw.arg == "url_prefix":
                                prefix = extract_string_literal(kw.value) or ""
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                bp_prefixes[target.id] = prefix
                elif isinstance(node, ast.Call) and call_name(node.func).endswith(
                    ".register_blueprint"
                ):
                    if node.args and isinstance(node.args[0], ast.Name):
                        bp_name = node.args[0].id
                        for kw in node.keywords:
                            if kw.arg == "url_prefix":
                                val = extract_string_literal(kw.value)
                                if val:
                                    reg_prefixes[bp_name] = val
                elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    src = ast.unparse(node).lower()
                    for dec in node.decorator_list:
                        dname = call_name(dec)
                        if dname.endswith(".before_request") and any(
                            k in src for k in ("current_user", "verify_jwt", "abort(401)")
                        ):
                            obj = dname.rsplit(".", 1)[0]
                            before_request_auth.add(obj)

        results: dict[str, ExtractedEntryPoint] = {}
        for entry in tree.iter_files(suffix=".py"):
            mod = parse_python_module(entry)
            if mod is None:
                continue
            for node in ast.walk(mod):
                if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                dec_names = [call_name(d) for d in node.decorator_list]
                has_auth = any(
                    d in _AUTH_DECORATORS or d.rsplit(".", 1)[-1] in _AUTH_DECORATORS
                    for d in dec_names
                )
                for dec in node.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    attr = dec.func.attr.lower()
                    obj_name = call_name(dec.func.value)
                    methods: list[str] = []
                    if attr == "route":
                        for kw in dec.keywords:
                            if kw.arg == "methods":
                                methods = [m.upper() for m in extract_string_list(kw.value)]
                        if not methods:
                            methods = ["GET"]
                    elif attr in _HTTP_METHODS:
                        methods = [attr.upper()]
                    else:
                        continue

                    route_lit = extract_string_literal(dec.args[0]) if dec.args else None
                    if route_lit is None:
                        continue

                    prefix = reg_prefixes.get(obj_name) or bp_prefixes.get(obj_name, "")
                    full_path = normalize_route_path(prefix, route_lit)
                    ev = evidence_for_node(entry, node)
                    for method in methods:
                        stable_key = f"app.http_endpoint:{method} {full_path}"
                        results[stable_key] = ExtractedEntryPoint(
                            method=method,
                            path=full_path,
                            handler_name=node.name,
                            stable_key=stable_key,
                            framework=self.name,
                            evidence=ev,
                            has_object_id_param=has_object_id_param(full_path),
                            meta={
                                "auth_decorator": has_auth or obj_name in before_request_auth,
                                "decorators": dec_names,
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
        searched_patterns = (
            "@login_required",
            "@jwt_required",
            "@auth.login_required",
            "@before_request",
        )
        for ep in entry_points:
            has_auth = bool(ep.meta.get("auth_decorator", False))
            if has_auth:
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
                        searched=searched_patterns,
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
