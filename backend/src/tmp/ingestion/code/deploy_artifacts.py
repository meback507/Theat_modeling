"""Static deployment artifact parsers mapping IaC and CI/CD configs into canonical facts.

Requirements: FR-C-9, FR-C-13, FR-E-1, FR-E-2, FR-M-2, AGENTS.md Rules 1, 2, 5.
Never runs helm, terraform, kubectl, or any cloud CLI/SDK; zero cloud credentials required.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict

from tmp.core.llm.redaction import Redactor
from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import (
    CodeEvidence,
    ExtractedEdgeSpec,
    ExtractedFactSpec,
    ExtractedNodeSpec,
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:secret|password|passwd|token|api[_-]?key|private[_-]?key|credential)"
)
_HELM_DIRECTIVE_LINE_RE = re.compile(r"^\s*\{\{-?.*?-?\}\}\s*$")
_HELM_INLINE_RE = re.compile(r"\{\{-?.*?-?\}\}")
_TF_BLOCK_HEAD_RE = re.compile(
    r'^\s*(resource|data|module|provider|terraform)\b(?:\s+"([^"]+)")?(?:\s+"([^"]+)")?\s*\{'
)
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}\b")
_BRANCH_PIN_RE = re.compile(r"@(?:main|master|latest|v\d+)\b")
_COMPOSE_PORT_PUBLIC_RE = re.compile(r"^(?:0\.0\.0\.0:)?\d+:\d+")


class DeploymentArtifactsResult(BaseModel):
    """Pure output produced by parsing deployment and CI/CD artifacts in FileTree."""

    model_config = ConfigDict(frozen=True)

    nodes: tuple[ExtractedNodeSpec, ...] = ()
    edges: tuple[ExtractedEdgeSpec, ...] = ()
    facts: tuple[ExtractedFactSpec, ...] = ()
    parsers_matched: tuple[str, ...] = ()
    env_items_count: int = 0


@dataclass
class _ScalarCandidate:
    value: Any
    status: FactStatus
    confidence: float
    layer: Layer
    extractor: str
    evidence: list[CodeEvidence] = field(default_factory=list)
    searched: tuple[str, ...] | None = None
    priority: int = 0


@dataclass
class _Collector:
    redactor: Redactor = field(default_factory=Redactor)
    parsers: set[str] = field(default_factory=set)
    artifact_nodes: dict[str, tuple[str, str, dict[str, Any], CodeEvidence]] = field(
        default_factory=dict
    )
    runtime_ev: list[CodeEvidence] = field(default_factory=list)
    pipeline_ev: list[CodeEvidence] = field(default_factory=list)
    scalar_facts: dict[tuple[str, str], _ScalarCandidate] = field(default_factory=dict)
    privileges: list[str] = field(default_factory=list)
    privilege_ev: list[CodeEvidence] = field(default_factory=list)
    privilege_extractor: str = "deploy:runtime"

    def make_ev(
        self,
        entry: FileEntry,
        start_line: int,
        end_line: int | None = None,
    ) -> CodeEvidence:
        s_line = max(1, min(start_line, max(1, entry.line_count)))
        e_line = max(s_line, min(end_line or s_line, max(1, entry.line_count)))
        excerpt = self.redactor.redact(entry.line_excerpt(s_line, e_line)).text
        return CodeEvidence(ref=entry.rel_path, start_line=s_line, end_line=e_line, excerpt=excerpt)

    def register_artifact(
        self,
        *,
        identity: str,
        name: str,
        attrs: dict[str, Any],
        ev: CodeEvidence,
        is_pipeline: bool = False,
    ) -> None:
        if identity not in self.artifact_nodes:
            self.artifact_nodes[identity] = (identity, name, attrs, ev)
        if is_pipeline:
            self.pipeline_ev.append(ev)
        else:
            self.runtime_ev.append(ev)

    def record_scalar(
        self,
        *,
        subject_stable_key: str,
        key: str,
        value: Any,
        layer: Layer,
        extractor: str,
        ev: CodeEvidence | None,
        confidence: float = 0.85,
        status: FactStatus = FactStatus.PROPOSED,
        searched: tuple[str, ...] | None = None,
        priority: int = 50,
    ) -> None:
        fkey = (subject_stable_key, key)
        existing = self.scalar_facts.get(fkey)
        if existing is None or priority > existing.priority:
            self.scalar_facts[fkey] = _ScalarCandidate(
                value=value,
                status=status,
                confidence=confidence,
                layer=layer,
                extractor=extractor,
                evidence=[ev] if ev is not None else [],
                searched=searched,
                priority=priority,
            )
        elif priority == existing.priority and ev is not None and len(existing.evidence) < 10:
            existing.evidence.append(ev)

    def add_privilege(self, item: str, *, extractor: str, ev: CodeEvidence) -> None:
        if item not in self.privileges:
            self.privileges.append(item)
        if len(self.privilege_ev) < 10:
            self.privilege_ev.append(ev)
        self.privilege_extractor = extractor


def _find_line(entry: FileEntry, needle: str, default: int = 1) -> int:
    lowered = needle.lower()
    for idx, line in enumerate(entry.content.splitlines(), start=1):
        if lowered in line.lower():
            return idx
    return default


def _parse_dockerfile(entry: FileEntry, col: _Collector) -> None:
    col.parsers.add("dockerfile")
    first_ev = col.make_ev(entry, 1, 1)
    col.register_artifact(
        identity="container/dockerfile",
        name=f"Dockerfile ({entry.rel_path})",
        attrs={"format": "dockerfile", "path": entry.rel_path},
        ev=first_ev,
    )
    user_seen = False
    for idx, raw_line in enumerate(entry.content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        ev = col.make_ev(entry, idx, idx)
        if upper.startswith("USER "):
            user_seen = True
            target = stripped[5:].strip().split(":", 1)[0].strip().lower()
            is_root = target in {"root", "0"}
            col.record_scalar(
                subject_stable_key="component:application",
                key="deploy.runs_as_root",
                value=is_root,
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:dockerfile",
                ev=ev,
                confidence=0.9,
                searched=None if is_root else ("dockerfile_user_directive",),
                priority=90 if is_root else 75,
            )
            if is_root:
                col.add_privilege("user:root", extractor="deploy:dockerfile", ev=ev)
        elif upper.startswith("ENV "):
            decl = stripped[4:].strip()
            key_name = decl.split("=", 1)[0].split(None, 1)[0]
            if _SENSITIVE_KEY_RE.search(key_name):
                col.record_scalar(
                    subject_stable_key="env_item:runtime",
                    key="secrets.store",
                    value="env",
                    layer=Layer.DEPLOYMENT_ENV,
                    extractor="deploy:dockerfile",
                    ev=ev,
                    confidence=0.8,
                    priority=60,
                )
        elif upper.startswith("EXPOSE "):
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.hosting",
                value="paas",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:dockerfile",
                ev=ev,
                confidence=0.65,
                priority=20,
            )

    if not user_seen:
        # Dockerfile default USER is root unless overridden in base image; record UNKNOWN carefully
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value={"unknown": True},
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:dockerfile",
            ev=first_ev,
            confidence=0.45,
            status=FactStatus.UNKNOWN,
            searched=("dockerfile_user_directive",),
            priority=10,
        )


def _record_compose_service(
    entry: FileEntry,
    svc_name: str,
    cfg: dict[str, Any],
    col: _Collector,
) -> None:
    svc_line = _find_line(entry, f"{svc_name}:")
    svc_ev = col.make_ev(entry, svc_line, svc_line)
    if cfg.get("privileged") is True:
        priv_ev = col.make_ev(entry, _find_line(entry, "privileged", svc_line))
        col.add_privilege("privileged", extractor="deploy:compose", ev=priv_ev)
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value=True,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=priv_ev,
            confidence=0.9,
            priority=92,
        )
    if isinstance(cfg.get("cap_add"), list):
        cap_ev = col.make_ev(entry, _find_line(entry, "cap_add", svc_line))
        for cap in cfg["cap_add"]:
            col.add_privilege(f"cap:{cap}", extractor="deploy:compose", ev=cap_ev)

    user_val = cfg.get("user")
    if isinstance(user_val, str) and user_val.strip():
        uid = user_val.strip().split(":", 1)[0].lower()
        is_root = uid in {"root", "0"}
        u_ev = col.make_ev(entry, _find_line(entry, "user:", svc_line))
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value=is_root,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=u_ev,
            confidence=0.88,
            searched=None if is_root else ("compose_service_user",),
            priority=85 if is_root else 75,
        )

    ports = cfg.get("ports")
    if isinstance(ports, list) and ports:
        p_ev = col.make_ev(entry, _find_line(entry, "ports:", svc_line))
        is_public = any(
            str(p).strip().startswith("0.0.0.0:")
            or (
                _COMPOSE_PORT_PUBLIC_RE.match(str(p).strip()) is not None
                and not str(p).strip().startswith("127.0.0.1:")
            )
            for p in ports
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.exposure",
            value="internet" if is_public else "local",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=p_ev,
            confidence=0.82,
            priority=70 if is_public else 45,
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.ingress_path",
            value="compose_ports",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=p_ev,
            confidence=0.8,
            priority=35,
        )

    env_block = cfg.get("environment")
    has_env_secret = False
    if isinstance(env_block, list):
        has_env_secret = any(_SENSITIVE_KEY_RE.search(str(item)) for item in env_block)
    elif isinstance(env_block, dict):
        has_env_secret = any(_SENSITIVE_KEY_RE.search(str(k)) for k in env_block)
    if has_env_secret:
        env_ev = col.make_ev(entry, _find_line(entry, "environment", svc_line))
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="env",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=env_ev,
            confidence=0.82,
            priority=65,
        )

    if isinstance(cfg.get("secrets"), list) and cfg["secrets"]:
        sec_ev = col.make_ev(entry, _find_line(entry, "secrets", svc_line))
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="file",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=sec_ev,
            confidence=0.85,
            priority=75,
        )

    if cfg.get("logging") is not None:
        log_ev = col.make_ev(entry, _find_line(entry, "logging", svc_line))
        col.record_scalar(
            subject_stable_key="component:application",
            key="ops.logging.audit_events",
            value=True,
            layer=Layer.OPERATIONS,
            extractor="deploy:compose",
            ev=log_ev,
            confidence=0.7,
            priority=45,
        )
    _ = svc_ev


def _parse_compose(entry: FileEntry, doc: dict[str, Any], col: _Collector) -> None:
    col.parsers.add("compose")
    ev = col.make_ev(entry, 1, 1)
    col.register_artifact(
        identity="compose/stack",
        name=f"Docker Compose ({entry.rel_path})",
        attrs={"format": "compose", "path": entry.rel_path},
        ev=ev,
    )
    col.record_scalar(
        subject_stable_key="env_item:runtime",
        key="deploy.config_management",
        value="compose",
        layer=Layer.DEPLOYMENT_ENV,
        extractor="deploy:compose",
        ev=ev,
        confidence=0.85,
        priority=55,
    )
    col.record_scalar(
        subject_stable_key="env_item:runtime",
        key="deploy.hosting",
        value="paas",
        layer=Layer.DEPLOYMENT_ENV,
        extractor="deploy:compose",
        ev=ev,
        confidence=0.7,
        priority=30,
    )

    services = doc.get("services")
    if isinstance(services, dict):
        for svc_name, cfg in services.items():
            if isinstance(cfg, dict):
                _record_compose_service(entry, str(svc_name), cfg, col)

    networks = doc.get("networks")
    if isinstance(networks, dict) and any(
        isinstance(ncfg, dict) and ncfg.get("internal") is True for ncfg in networks.values()
    ):
        net_ev = col.make_ev(entry, _find_line(entry, "internal:"))
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.network_segmented",
            value=True,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:compose",
            ev=net_ev,
            confidence=0.85,
            priority=75,
        )


def _strip_helm_templates(raw_text: str) -> str:
    cleaned_lines: list[str] = []
    for line in raw_text.splitlines():
        if _HELM_DIRECTIVE_LINE_RE.match(line):
            cleaned_lines.append("# helm-directive")
        else:
            cleaned_lines.append(_HELM_INLINE_RE.sub("helm_tpl", line))
    return "\n".join(cleaned_lines)


def _inspect_k8s_security_context(
    entry: FileEntry,
    ctx: Any,
    col: _Collector,
    line_hint: int,
) -> None:
    if not isinstance(ctx, dict):
        return
    if ctx.get("privileged") is True:
        ev = col.make_ev(entry, _find_line(entry, "privileged", line_hint))
        col.add_privilege("privileged", extractor="deploy:kubernetes", ev=ev)
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value=True,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.92,
            priority=95,
        )
    if ctx.get("runAsUser") == 0 or ctx.get("runAsNonRoot") is False:
        ev = col.make_ev(entry, _find_line(entry, "runAs", line_hint))
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value=True,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.9,
            priority=92,
        )
    elif ctx.get("runAsNonRoot") is True or (
        isinstance(ctx.get("runAsUser"), int) and ctx["runAsUser"] > 0
    ):
        ev = col.make_ev(entry, _find_line(entry, "runAs", line_hint))
        col.record_scalar(
            subject_stable_key="component:application",
            key="deploy.runs_as_root",
            value=False,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.9,
            searched=("pod_security_context", "container_security_context"),
            priority=80,
        )
    caps = ctx.get("capabilities")
    if isinstance(caps, dict) and isinstance(caps.get("add"), list):
        cap_ev = col.make_ev(entry, _find_line(entry, "capabilities", line_hint))
        for cap in caps["add"]:
            col.add_privilege(f"cap:{cap}", extractor="deploy:kubernetes", ev=cap_ev)


def _walk_k8s_pod_spec(entry: FileEntry, spec: Any, col: _Collector, base_line: int) -> None:
    if not isinstance(spec, dict):
        return
    _inspect_k8s_security_context(entry, spec.get("securityContext"), col, base_line)
    containers = spec.get("containers")
    if isinstance(containers, list):
        for container in containers:
            if isinstance(container, dict):
                _inspect_k8s_security_context(
                    entry, container.get("securityContext"), col, base_line
                )
                for env_item in container.get("env") or ():
                    if (
                        isinstance(env_item, dict)
                        and isinstance(env_item.get("valueFrom"), dict)
                        and "secretKeyRef" in env_item["valueFrom"]
                    ):
                        sec_ev = col.make_ev(entry, _find_line(entry, "secretKeyRef", base_line))
                        col.record_scalar(
                            subject_stable_key="env_item:runtime",
                            key="secrets.store",
                            value="env",
                            layer=Layer.DEPLOYMENT_ENV,
                            extractor="deploy:kubernetes",
                            ev=sec_ev,
                            confidence=0.78,
                            priority=55,
                        )
    if isinstance(spec.get("volumes"), list):
        for vol in spec["volumes"]:
            if isinstance(vol, dict) and "secret" in vol:
                vol_ev = col.make_ev(entry, _find_line(entry, "secret", base_line))
                col.record_scalar(
                    subject_stable_key="env_item:runtime",
                    key="secrets.store",
                    value="file",
                    layer=Layer.DEPLOYMENT_ENV,
                    extractor="deploy:kubernetes",
                    ev=vol_ev,
                    confidence=0.8,
                    priority=62,
                )


def _parse_k8s_manifest(entry: FileEntry, doc: dict[str, Any], col: _Collector) -> None:
    kind_raw = str(doc.get("kind", "")).strip()
    kind = kind_raw.lower()
    if not kind:
        return
    col.parsers.add("kubernetes")
    line_hint = _find_line(entry, f"kind: {kind_raw}")
    ev = col.make_ev(entry, line_hint, line_hint)
    col.register_artifact(
        identity="k8s/cluster",
        name="Kubernetes Environment",
        attrs={"format": "kubernetes", "kind": kind_raw},
        ev=ev,
    )
    col.record_scalar(
        subject_stable_key="env_item:runtime",
        key="deploy.hosting",
        value="k8s",
        layer=Layer.DEPLOYMENT_ENV,
        extractor="deploy:kubernetes",
        ev=ev,
        confidence=0.95,
        priority=95,
    )
    if "/templates/" in entry.rel_path.lower():
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.config_management",
            value="helm",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:helm",
            ev=ev,
            confidence=0.9,
            priority=85,
        )
    else:
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.config_management",
            value="gitops",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.75,
            priority=45,
        )

    spec = _as_dict(doc.get("spec"))
    meta = _as_dict(doc.get("metadata"))

    if kind in {"deployment", "statefulset", "daemonset", "replicaset", "job"}:
        tmpl = _as_dict(spec.get("template"))
        _walk_k8s_pod_spec(entry, tmpl.get("spec"), col, line_hint)
    elif kind == "pod":
        _walk_k8s_pod_spec(entry, spec, col, line_hint)
    elif kind in {"ingress", "httproute", "gateway"}:
        anns = _as_dict(meta.get("annotations"))
        ann_blob = " ".join(f"{k}:{v}".lower() for k, v in anns.items())
        ingress_cls = str(spec.get("ingressClassName", "")).lower()
        ingress_path = "gateway_api" if kind in {"httproute", "gateway"} else "nginx_ingress"
        if "alb" in ann_blob or "alb" in ingress_cls:
            ingress_path = "alb"
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.exposure",
            value="internet",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.92,
            priority=90,
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.ingress_path",
            value=ingress_path,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.9,
            priority=88,
        )
    elif kind == "service":
        svc_type = str(spec.get("type", "ClusterIP")).lower()
        if svc_type == "loadbalancer":
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internet",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:kubernetes",
                ev=ev,
                confidence=0.9,
                priority=85,
            )
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.ingress_path",
                value="load_balancer",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:kubernetes",
                ev=ev,
                confidence=0.85,
                priority=75,
            )
        elif svc_type == "nodeport":
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internal",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:kubernetes",
                ev=ev,
                confidence=0.8,
                priority=55,
            )
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.ingress_path",
                value="nodeport",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:kubernetes",
                ev=ev,
                confidence=0.8,
                priority=70,
            )
    elif kind == "networkpolicy":
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.network_segmented",
            value=True,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.92,
            priority=90,
        )
    elif kind in {"clusterrole", "role"}:
        rules = doc.get("rules")
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                verbs = rule.get("verbs") or ()
                resources = rule.get("resources") or ()
                if "*" in verbs or "*" in resources:
                    col.add_privilege("rbac:*", extractor="deploy:kubernetes", ev=ev)
    elif kind in {"externalsecret", "secretstore", "clustersecretstore"}:
        ref = _as_dict(spec.get("secretStoreRef"))
        store_text = (str(ref.get("name", "")) + " " + entry.content.lower()).lower()
        store_kind = "vault" if "vault" in store_text else "kms"
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value=store_kind,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.92,
            priority=92,
        )
    elif kind == "sealedsecret":
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="kms",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.88,
            priority=86,
        )
    elif kind == "secret":
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="env",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.72,
            priority=50,
        )
    elif kind in {"servicemonitor", "podmonitor", "prometheusrule"}:
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="ops.monitoring.alerting",
            value=True,
            layer=Layer.OPERATIONS,
            extractor="deploy:kubernetes",
            ev=ev,
            confidence=0.9,
            priority=90,
        )


def _parse_helm_files(entry: FileEntry, doc: dict[str, Any], col: _Collector) -> None:
    fname = PurePosixPath(entry.rel_path).name.lower()
    ev = col.make_ev(entry, 1, 1)
    if fname == "chart.yaml":
        col.parsers.add("helm")
        col.register_artifact(
            identity="helm/chart",
            name=f"Helm Chart ({doc.get('name', 'app')})",
            attrs={"format": "helm", "chart_name": str(doc.get("name", ""))},
            ev=ev,
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.hosting",
            value="k8s",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:helm",
            ev=ev,
            confidence=0.92,
            priority=90,
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.config_management",
            value="helm",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:helm",
            ev=ev,
            confidence=0.92,
            priority=90,
        )
    elif fname.startswith("values") and ("/helm/" in entry.rel_path.lower() or "chart" in str(doc)):
        col.parsers.add("helm")
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.config_management",
            value="helm",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:helm",
            ev=ev,
            confidence=0.88,
            priority=85,
        )
        _inspect_k8s_security_context(entry, doc.get("podSecurityContext"), col, 1)
        _inspect_k8s_security_context(entry, doc.get("securityContext"), col, 1)
        ingress = doc.get("ingress")
        if isinstance(ingress, dict) and ingress.get("enabled") is True:
            cls = str(ingress.get("className", "nginx")).lower()
            ing_path = "alb" if "alb" in cls else "nginx_ingress"
            ing_ev = col.make_ev(entry, _find_line(entry, "ingress"))
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internet",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:helm",
                ev=ing_ev,
                confidence=0.88,
                priority=85,
            )
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.ingress_path",
                value=ing_path,
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:helm",
                ev=ing_ev,
                confidence=0.85,
                priority=80,
            )


def _iter_hcl_blocks(content: str) -> list[tuple[str, str, str, int, int, str]]:
    """Extract top-level HCL2 blocks with exact 1-based line ranges."""
    lines = content.splitlines()
    blocks: list[tuple[str, str, str, int, int, str]] = []
    idx = 0
    total = len(lines)
    while idx < total:
        m = _TF_BLOCK_HEAD_RE.match(lines[idx])
        if m is None:
            idx += 1
            continue
        kind = m.group(1)
        r_type = m.group(2) or ""
        r_name = m.group(3) or ""
        start_line = idx + 1
        depth = 0
        end_idx = idx
        for cur in range(idx, total):
            depth += lines[cur].count("{") - lines[cur].count("}")
            end_idx = cur
            if depth <= 0 and cur >= idx:
                break
        block_text = "\n".join(lines[idx : end_idx + 1])
        blocks.append((kind, r_type, r_name, start_line, end_idx + 1, block_text))
        idx = end_idx + 1
    return blocks


def _evaluate_tf_resource(
    *,
    entry: FileEntry,
    kind: str,
    r_type: str,
    start_line: int,
    end_line: int,
    body_lower: str,
    col: _Collector,
) -> None:
    ev = col.make_ev(entry, start_line, min(end_line, start_line + 8))
    if any(
        tok in r_type
        for tok in (
            "eks_cluster",
            "container_cluster",
            "kubernetes_cluster",
            "kubernetes_deployment",
        )
    ):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.hosting",
            value="k8s",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.95,
            priority=95,
        )
    elif any(
        tok in r_type for tok in ("lambda_function", "cloudfunctions_function", "function_app")
    ):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.hosting",
            value="serverless",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.9,
            priority=88,
        )
    elif any(tok in r_type for tok in ("ecs_service", "ecs_cluster", "cloud_run", "apprunner")):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.hosting",
            value="paas",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.88,
            priority=82,
        )
    elif any(tok in r_type for tok in ("aws_instance", "compute_instance", "virtual_machine")):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.hosting",
            value="vm",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.85,
            priority=75,
        )

    if any(tok in r_type for tok in ("aws_lb", "aws_alb", "apigateway", "api_gateway")):
        is_internal = bool(re.search(r"\binternal\s*=\s*true\b", body_lower))
        if "apigateway" in r_type or "api_gateway" in r_type:
            ing_path = "api_gateway"
        elif "application" in body_lower or "alb" in r_type:
            ing_path = "alb"
        else:
            ing_path = "load_balancer"
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.exposure",
            value="internal" if is_internal else "internet",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.92,
            priority=75 if is_internal else 92,
        )
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="deploy.ingress_path",
            value=ing_path,
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.9,
            priority=90,
        )

    if "security_group" in r_type or "firewall" in r_type or "network_policy" in r_type:
        if "0.0.0.0/0" in body_lower or "::/0" in body_lower:
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internet",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:terraform",
                ev=ev,
                confidence=0.88,
                priority=88,
            )
        elif "ingress" in body_lower or "network_policy" in r_type:
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.network_segmented",
                value=True,
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:terraform",
                ev=ev,
                confidence=0.85,
                priority=80,
            )

    if ("iam_policy" in r_type or "iam_role" in r_type or "_iam_" in r_type or kind == "data") and (
        '"*"' in body_lower or "'*'" in body_lower or '\\"*\\"' in body_lower
    ):
        col.add_privilege("iam:*", extractor="deploy:terraform", ev=ev)

    if any(
        tok in r_type
        for tok in (
            "secretsmanager_secret",
            "kms_key",
            "secret_manager_secret",
            "key_vault",
        )
    ):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="kms",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.92,
            priority=92,
        )
    elif r_type.startswith("vault_"):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="secrets.store",
            value="vault",
            layer=Layer.DEPLOYMENT_ENV,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.92,
            priority=94,
        )

    if any(tok in r_type for tok in ("cloudwatch_metric_alarm", "datadog_monitor", "alert")):
        col.record_scalar(
            subject_stable_key="env_item:runtime",
            key="ops.monitoring.alerting",
            value=True,
            layer=Layer.OPERATIONS,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.9,
            priority=90,
        )
    if any(tok in r_type for tok in ("cloudtrail", "cloudwatch_log_group", "audit_log")):
        col.record_scalar(
            subject_stable_key="component:application",
            key="ops.logging.audit_events",
            value=True,
            layer=Layer.OPERATIONS,
            extractor="deploy:terraform",
            ev=ev,
            confidence=0.85,
            priority=82,
        )


def _parse_terraform_file(entry: FileEntry, col: _Collector) -> None:
    col.parsers.add("terraform")
    first_ev = col.make_ev(entry, 1, 1)
    col.register_artifact(
        identity="iac/terraform",
        name=f"Terraform ({entry.rel_path})",
        attrs={"format": "terraform", "path": entry.rel_path},
        ev=first_ev,
    )
    col.record_scalar(
        subject_stable_key="env_item:runtime",
        key="deploy.config_management",
        value="terraform",
        layer=Layer.DEPLOYMENT_ENV,
        extractor="deploy:terraform",
        ev=first_ev,
        confidence=0.92,
        priority=90,
    )

    if entry.rel_path.lower().endswith(".tf.json"):
        try:
            doc = json.loads(entry.content)
        except json.JSONDecodeError:
            return
        if isinstance(doc, dict) and isinstance(doc.get("resource"), dict):
            for r_type, r_map in doc["resource"].items():
                body = json.dumps(r_map).lower()
                _evaluate_tf_resource(
                    entry=entry,
                    kind="resource",
                    r_type=str(r_type).lower(),
                    start_line=1,
                    end_line=max(1, entry.line_count),
                    body_lower=body,
                    col=col,
                )
        return

    for kind, r_type, _r_name, start_l, end_l, block_text in _iter_hcl_blocks(entry.content):
        _evaluate_tf_resource(
            entry=entry,
            kind=kind.lower(),
            r_type=r_type.lower(),
            start_line=start_l,
            end_line=end_l,
            body_lower=block_text.lower(),
            col=col,
        )


def _as_dict(raw: Any) -> dict[str, Any]:
    return raw if isinstance(raw, dict) else {}


def _is_cloudformation_doc(doc: dict[str, Any]) -> bool:
    if "AWSTemplateFormatVersion" in doc:
        return True
    resources = doc.get("Resources")
    if isinstance(resources, dict):
        return any(
            isinstance(v, dict) and str(v.get("Type", "")).startswith("AWS::")
            for v in resources.values()
        )
    return False


def _parse_cloudformation(entry: FileEntry, doc: dict[str, Any], col: _Collector) -> None:
    col.parsers.add("cloudformation")
    ev = col.make_ev(entry, 1, 1)
    col.register_artifact(
        identity="iac/cloudformation",
        name=f"CloudFormation ({entry.rel_path})",
        attrs={"format": "cloudformation", "path": entry.rel_path},
        ev=ev,
    )
    col.record_scalar(
        subject_stable_key="env_item:runtime",
        key="deploy.config_management",
        value="cloudformation",
        layer=Layer.DEPLOYMENT_ENV,
        extractor="deploy:cloudformation",
        ev=ev,
        confidence=0.92,
        priority=88,
    )

    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return
    for res_name, res_def in resources.items():
        if not isinstance(res_def, dict):
            continue
        r_type = str(res_def.get("Type", ""))
        r_line = _find_line(entry, str(res_name))
        r_ev = col.make_ev(entry, r_line, r_line)
        props = _as_dict(res_def.get("Properties"))

        if r_type.startswith("AWS::EKS::"):
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.hosting",
                value="k8s",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.95,
                priority=95,
            )
        elif r_type in {"AWS::Serverless::Function", "AWS::Lambda::Function"}:
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.hosting",
                value="serverless",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.92,
                priority=90,
            )
        elif r_type.startswith("AWS::ECS::"):
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.hosting",
                value="paas",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.88,
                priority=82,
            )
        elif r_type == "AWS::EC2::Instance":
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.hosting",
                value="vm",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.85,
                priority=75,
            )

        if r_type in {"AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api"}:
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internet",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.9,
                priority=88,
            )
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.ingress_path",
                value="api_gateway",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.9,
                priority=88,
            )
        elif r_type == "AWS::ElasticLoadBalancingV2::LoadBalancer":
            scheme = str(props.get("Scheme", "internet-facing")).lower()
            is_internal = scheme == "internal"
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.exposure",
                value="internal" if is_internal else "internet",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.9,
                priority=75 if is_internal else 90,
            )
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="deploy.ingress_path",
                value="alb",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.88,
                priority=86,
            )
        elif r_type in {"AWS::SecretsManager::Secret", "AWS::KMS::Key"}:
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="secrets.store",
                value="kms",
                layer=Layer.DEPLOYMENT_ENV,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.9,
                priority=90,
            )
        elif r_type.startswith("AWS::IAM::") and '"*"' in json.dumps(props):
            col.add_privilege("iam:*", extractor="deploy:cloudformation", ev=r_ev)
        elif r_type == "AWS::CloudWatch::Alarm":
            col.record_scalar(
                subject_stable_key="env_item:runtime",
                key="ops.monitoring.alerting",
                value=True,
                layer=Layer.OPERATIONS,
                extractor="deploy:cloudformation",
                ev=r_ev,
                confidence=0.9,
                priority=90,
            )


def _is_ci_config_path(rel_path: str) -> bool:
    lowered = rel_path.lower()
    fname = PurePosixPath(lowered).name
    return (
        (lowered.startswith(".github/workflows/") and fname.endswith((".yml", ".yaml")))
        or fname in {".gitlab-ci.yml", ".gitlab-ci.yaml", "jenkinsfile", "azure-pipelines.yml"}
        or lowered == ".circleci/config.yml"
    )


def _parse_ci_config(entry: FileEntry, col: _Collector) -> None:
    col.parsers.add("cicd")
    first_ev = col.make_ev(entry, 1, 1)
    col.register_artifact(
        identity="pipeline",
        name="CI/CD Pipeline",
        attrs={"format": "cicd", "path": entry.rel_path},
        ev=first_ev,
        is_pipeline=True,
    )

    text_lower = entry.content.lower()
    unsafe_markers: list[str] = []
    if "pull_request_target" in text_lower:
        unsafe_markers.append("pull_request_target")
    if re.search(r"curl\s+[^|\n]*\|\s*(?:bash|sh)\b", text_lower):
        unsafe_markers.append("pipe_to_shell")
    if _BRANCH_PIN_RE.search(entry.content) and "uses:" in text_lower:
        unsafe_markers.append("unpinned_action_ref")

    has_env_gate = bool(
        re.search(r"\benvironment\s*:", text_lower)
        or "when: manual" in text_lower
        or "input(" in text_lower
    )
    has_sha_pin = bool(_SHA_PIN_RE.search(entry.content))
    has_signing = "cosign" in text_lower or "slsa" in text_lower or "provenance" in text_lower

    searched = ("ci_workflow_triggers", "pinned_actions", "approval_gates", "artifact_signing")
    if unsafe_markers:
        bad_line = _find_line(entry, unsafe_markers[0])
        col.record_scalar(
            subject_stable_key="env_item:pipeline",
            key="build.pipeline_protected",
            value=False,
            layer=Layer.SUPPLY_CHAIN,
            extractor="deploy:cicd",
            ev=col.make_ev(entry, bad_line, bad_line),
            confidence=0.88,
            searched=searched,
            priority=90,
        )
    elif has_env_gate or (has_sha_pin and has_signing):
        gate_needle = "environment:" if "environment:" in text_lower else "cosign"
        good_line = _find_line(entry, gate_needle)
        col.record_scalar(
            subject_stable_key="env_item:pipeline",
            key="build.pipeline_protected",
            value=True,
            layer=Layer.SUPPLY_CHAIN,
            extractor="deploy:cicd",
            ev=col.make_ev(entry, good_line, good_line),
            confidence=0.85,
            priority=80,
        )
    else:
        # Neutral CI config: never invent protected=True without explicit gate/pinning evidence
        col.record_scalar(
            subject_stable_key="env_item:pipeline",
            key="build.pipeline_protected",
            value={"unknown": True},
            layer=Layer.SUPPLY_CHAIN,
            extractor="deploy:cicd",
            ev=first_ev,
            confidence=0.45,
            status=FactStatus.UNKNOWN,
            searched=searched,
            priority=40,
        )


def _load_yaml_docs(content: str, *, allow_helm: bool) -> list[Any]:
    text = _strip_helm_templates(content) if (allow_helm and "{{" in content) else content
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return []


def extract_deployment_artifacts(tree: FileTree) -> DeploymentArtifactsResult:
    """Parse Dockerfile, Compose, K8s/Helm, Terraform, CloudFormation, and CI configs (FR-C-9)."""
    col = _Collector()

    for entry in tree.iter_files():
        rel_lower = entry.rel_path.lower()
        fname = PurePosixPath(rel_lower).name

        if (
            fname == "dockerfile"
            or fname.startswith("dockerfile.")
            or fname.endswith(".dockerfile")
        ):
            _parse_dockerfile(entry, col)
            continue

        if fname.endswith((".tf", ".tf.json")):
            _parse_terraform_file(entry, col)
            continue

        if _is_ci_config_path(entry.rel_path):
            _parse_ci_config(entry, col)
            continue

        if fname.endswith((".yaml", ".yml", ".json", ".template")):
            is_helm_file = "/templates/" in rel_lower or fname in {"chart.yaml", "chart.yml"}
            docs: list[Any]
            if fname.endswith(".json"):
                try:
                    loaded = json.loads(entry.content)
                    docs = [loaded]
                except json.JSONDecodeError:
                    docs = []
            else:
                docs = _load_yaml_docs(
                    entry.content, allow_helm=is_helm_file or "{{" in entry.content
                )

            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                if "services" in doc and "compose" in fname:
                    _parse_compose(entry, doc, col)
                elif "apiVersion" in doc and "kind" in doc:
                    _parse_k8s_manifest(entry, doc, col)
                elif fname in {"chart.yaml", "chart.yml"} or fname.startswith("values"):
                    _parse_helm_files(entry, doc, col)
                elif _is_cloudformation_doc(doc):
                    _parse_cloudformation(entry, doc, col)

    nodes: list[ExtractedNodeSpec] = []
    edges: list[ExtractedEdgeSpec] = []

    if col.runtime_ev:
        nodes.append(
            ExtractedNodeSpec(
                node_type="env_item",
                identity="runtime",
                name="Deployment Runtime",
                layer=Layer.DEPLOYMENT_ENV,
                trust_zone_key="trust_boundary:app-zone",
                attrs={"parsers": sorted(col.parsers)},
                evidence=tuple(col.runtime_ev[:10]),
            )
        )
        edges.append(
            ExtractedEdgeSpec(
                edge_type="contains",
                src_stable_key="trust_boundary:app-zone",
                dst_stable_key="env_item:runtime",
                evidence=tuple(col.runtime_ev[:3]),
            )
        )

    for identity, name, attrs, ev in sorted(col.artifact_nodes.values(), key=lambda x: x[0]):
        is_pipe = identity == "pipeline"
        nodes.append(
            ExtractedNodeSpec(
                node_type="env_item",
                identity=identity,
                name=name,
                layer=Layer.SUPPLY_CHAIN if is_pipe else Layer.DEPLOYMENT_ENV,
                parent_stable_key="system:application" if is_pipe else None,
                trust_zone_key=None if is_pipe else "trust_boundary:app-zone",
                attrs=attrs,
                evidence=(ev,),
            )
        )
        edges.append(
            ExtractedEdgeSpec(
                edge_type="contains",
                src_stable_key="system:application" if is_pipe else "trust_boundary:app-zone",
                dst_stable_key=f"env_item:{identity}",
                evidence=(ev,),
            )
        )

    facts: list[ExtractedFactSpec] = []
    for (subj_key, fact_key), cand in sorted(col.scalar_facts.items()):
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=subj_key,
                subject_kind="node",
                key=fact_key,
                value=cand.value,
                status=cand.status,
                confidence=cand.confidence,
                layer=cand.layer,
                extractor=cand.extractor,
                extractor_version="1.0",
                evidence=tuple(cand.evidence),
                searched=cand.searched,
            )
        )

    if col.privileges:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key="component:application",
                subject_kind="node",
                key="deploy.runtime_identity_privileges",
                value=sorted(col.privileges),
                status=FactStatus.PROPOSED,
                confidence=0.88,
                layer=Layer.DEPLOYMENT_ENV,
                extractor=col.privilege_extractor,
                extractor_version="1.0",
                evidence=tuple(col.privilege_ev[:10]),
            )
        )

    return DeploymentArtifactsResult(
        nodes=tuple(nodes),
        edges=tuple(edges),
        facts=tuple(facts),
        parsers_matched=tuple(sorted(col.parsers)),
        env_items_count=len(nodes),
    )
