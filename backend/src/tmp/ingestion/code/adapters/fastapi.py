"""Pure static FastAPI framework adapter.

Requirements: FR-C-5, FR-M-2.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from dataclasses import dataclass

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.adapters.base import AdapterDetection
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.models import (
    CodeEvidence,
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

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_AUTHZ_MARKERS = ("assert_owner", "current_user.id", "require_role", "has_role", "authorize")
_OBJ_ARG_RE = re.compile(r"^(?:[a-z0-9_]+_(?:id|uuid|pk|key)|id|uuid)$", re.IGNORECASE)


def _has_object_id_arg(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for arg in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]:
        if _OBJ_ARG_RE.match(arg.arg):
            return True
    return False


def _extract_depends_names(expr: ast.AST | None) -> list[str]:
    names: list[str] = []
    if expr is None:
        return names
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            fn = call_name(sub.func)
            if fn in {"Depends", "Security"}:
                arg_label = call_name(sub.args[0]) if sub.args else "dependency"
                names.append(arg_label or "dependency")
    return names


@dataclass(frozen=True)
class _AuthSignals:
    depends: tuple[str, ...]
    has_authz_guard: bool


def _function_auth_signals(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> _AuthSignals:
    depends: list[str] = []
    for default in [*fn.args.defaults, *(d for d in fn.args.kw_defaults if d is not None)]:
        depends.extend(_extract_depends_names(default))
    for arg in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]:
        if arg.annotation is not None:
            depends.extend(_extract_depends_names(arg.annotation))

    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "dependencies":
                    depends.extend(_extract_depends_names(kw.value))

    source = ast.unparse(fn).lower()
    has_authz = any(marker in source for marker in _AUTHZ_MARKERS)
    return _AuthSignals(
        depends=tuple(sorted(set(depends))),
        has_authz_guard=has_authz,
    )


def _detect_security_schemes(tree: FileTree) -> tuple[str | None, CodeEvidence | None]:
    scheme_map = {
        "OAuth2PasswordBearer": "oauth2",
        "OAuth2AuthorizationCodeBearer": "oauth2",
        "HTTPBearer": "jwt",
        "APIKeyHeader": "api_key",
        "APIKeyCookie": "api_key",
        "APIKeyQuery": "api_key",
        "HTTPBasic": "basic",
    }
    for entry in tree.iter_files(suffix=".py"):
        mod = parse_python_module(entry)
        if mod is None:
            continue
        for node in ast.walk(mod):
            if isinstance(node, ast.Call):
                cname = call_name(node.func).rsplit(".", 1)[-1]
                if cname in scheme_map:
                    return scheme_map[cname], evidence_for_node(entry, node)
    return None, None


class FastAPIAdapter:
    """Framework adapter extracting FastAPI routes, Depends auth, stores, and calls."""

    name = "fastapi"
    version = "1.0"

    def detect(
        self,
        tree: FileTree,
        inventory: RepoInventory | None = None,
    ) -> AdapterDetection:
        if inventory is not None:
            for fw in inventory.frameworks:
                if fw.name == "fastapi":
                    return AdapterDetection(
                        matched=True,
                        confidence=fw.confidence,
                        evidence=fw.evidence,
                    )
        evs = detect_python_imports(tree, ("fastapi",))
        return AdapterDetection(matched=bool(evs), confidence=0.9 if evs else 0.0, evidence=evs)

    def entry_points(self, tree: FileTree) -> tuple[ExtractedEntryPoint, ...]:
        router_prefixes: dict[str, str] = {}
        router_deps: dict[str, list[str]] = {}
        include_prefixes: dict[str, str] = {}
        include_deps: dict[str, list[str]] = {}

        parsed_files: list[tuple[FileTree | object, object]] = []
        modules: list[tuple[str, ast.Module]] = []

        for entry in tree.iter_files(suffix=".py"):
            mod = parse_python_module(entry)
            if mod is None:
                continue
            modules.append((entry.rel_path, mod))
            for node in ast.walk(mod):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    cname = call_name(node.value.func).rsplit(".", 1)[-1]
                    if cname in {"APIRouter", "FastAPI"}:
                        prefix = ""
                        deps: list[str] = []
                        for kw in node.value.keywords:
                            if kw.arg == "prefix":
                                prefix = extract_string_literal(kw.value) or ""
                            elif kw.arg == "dependencies":
                                deps.extend(_extract_depends_names(kw.value))
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                router_prefixes[target.id] = prefix
                                if deps:
                                    router_deps[target.id] = deps
                elif isinstance(node, ast.Call) and call_name(node.func).endswith(
                    ".include_router"
                ):
                    if node.args and isinstance(node.args[0], ast.Name):
                        rname = node.args[0].id
                        inc_prefix = ""
                        inc_deps: list[str] = []
                        for kw in node.keywords:
                            if kw.arg == "prefix":
                                inc_prefix = extract_string_literal(kw.value) or ""
                            elif kw.arg == "dependencies":
                                inc_deps.extend(_extract_depends_names(kw.value))
                        if inc_prefix:
                            include_prefixes[rname] = inc_prefix
                        if inc_deps:
                            include_deps[rname] = inc_deps

        _ = (parsed_files, modules)
        results: dict[str, ExtractedEntryPoint] = {}
        for entry in tree.iter_files(suffix=".py"):
            mod = parse_python_module(entry)
            if mod is None:
                continue
            for node in ast.walk(mod):
                if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                signals = _function_auth_signals(node)
                for dec in node.decorator_list:
                    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                        continue
                    attr = dec.func.attr.lower()
                    obj_name = call_name(dec.func.value)
                    methods: list[str] = []
                    if attr in _HTTP_METHODS:
                        methods = [attr.upper()]
                    elif attr == "api_route":
                        for kw in dec.keywords:
                            if kw.arg == "methods":
                                methods = [m.upper() for m in extract_string_list(kw.value)]
                        if not methods:
                            methods = ["GET"]
                    else:
                        continue

                    route_lit = extract_string_literal(dec.args[0]) if dec.args else None
                    if route_lit is None:
                        continue

                    base_prefix = normalize_route_path(
                        include_prefixes.get(obj_name, ""),
                        router_prefixes.get(obj_name, ""),
                    )
                    full_path = normalize_route_path(
                        base_prefix if base_prefix != "/" else "", route_lit
                    )
                    merged_depends = sorted(
                        {
                            *signals.depends,
                            *router_deps.get(obj_name, []),
                            *include_deps.get(obj_name, []),
                        }
                    )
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
                            has_object_id_param=(
                                has_object_id_param(full_path) or _has_object_id_arg(node)
                            ),
                            meta={
                                "depends": merged_depends,
                                "has_authz_guard": signals.has_authz_guard,
                            },
                        )

        return tuple(sorted(results.values(), key=lambda e: e.stable_key))

    def auth_facts(
        self,
        tree: FileTree,
        entry_points: Sequence[ExtractedEntryPoint],
    ) -> tuple[ExtractedFactSpec, ...]:
        facts: list[ExtractedFactSpec] = []
        scheme_name, scheme_ev = _detect_security_schemes(tree)
        searched_patterns = (
            "fastapi.Depends",
            "fastapi.Security",
            "APIRouter.dependencies",
            "include_router.dependencies",
        )

        for ep in entry_points:
            depends = list(ep.meta.get("depends", []))
            if depends:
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
                if scheme_name is not None:
                    ev_list = (ep.evidence, scheme_ev) if scheme_ev else (ep.evidence,)
                    facts.append(
                        ExtractedFactSpec(
                            subject_stable_key=ep.stable_key,
                            subject_kind="node",
                            key="authn.mechanism",
                            value=scheme_name,
                            status=FactStatus.PROPOSED,
                            confidence=0.85,
                            layer=Layer.IDENTITY_ACCESS,
                            extractor=f"adapter:{self.name}",
                            extractor_version=self.version,
                            evidence=ev_list,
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
                        else ("assert_owner", "current_user.id", "authorize"),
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
