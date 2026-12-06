"""Declarative YAML rule loader, JSON Schema validator, manifest hasher, and test loader.

Notice (`AGENTS.md`, `import-linter`): `tmp.core.kb` must NOT import `tmp.core.model`.
Requirements: FR-K-2, FR-K-4, FR-T-1.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

import jsonschema
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ValidationError
from tmp.core.kb.repositories import KBRepository

_RULE_SCHEMA_PATH_NAME = "rule.schema.json"


class RuleTagSpec(BaseModel):
    """Framework tag linked to a threat rule (e.g., STRIDE:I, CWE-639)."""

    model_config = ConfigDict(frozen=True)

    scheme: str
    code: str


class ThreatRuleSpec(BaseModel):
    """Schema-validated YAML threat generation rule (`10-KNOWLEDGE-RULES.md` §2)."""

    model_config = ConfigDict(frozen=True)

    id: str
    version: int
    pack: str
    title: str
    layer: str
    applies_to: dict[str, Any]
    requires_facts: list[str] = Field(default_factory=list)
    condition: dict[str, Any]
    unknown_handling: Literal["emit", "skip", "emit_with_needs_info"]
    severity_hint: Literal["critical", "high", "medium", "low", "info"]
    weakness_class: str
    attack_vector: str
    tags: list[RuleTagSpec]
    scenario_template: str
    mitigation_refs: list[str]
    test_hints: list[str] = Field(default_factory=list)


class RulePackManifest(BaseModel):
    """Deterministic SHA-256 manifest summary for one rule pack."""

    model_config = ConfigDict(frozen=True)

    id: str
    version: str
    manifest_hash: str
    rule_count: int
    enabled: bool = True


class RulePackManifestSet(BaseModel):
    """Combined deterministic manifest set across all active rule packs."""

    model_config = ConfigDict(frozen=True)

    packs: list[RulePackManifest]
    combined_hash: str


class SignedRulePackManifest(BaseModel):
    """Cryptographically signed rule pack manifest (`FR-K-3`)."""

    model_config = ConfigDict(frozen=True)

    algorithm: Literal["hmac-sha256", "ed25519"]
    signer_id: str
    combined_hash: str
    signature: str
    packs: list[RulePackManifest] = Field(default_factory=list)


class RuleTestEvidenceSpec(BaseModel):
    kind: str = "file"
    ref: str = "app/main.py"
    range: dict[str, Any] | None = None
    excerpt_redacted: str | None = None


class RuleTestNode(BaseModel):
    """Lightweight node fixture model decoupling `core/kb` from `core/model`."""

    id: uuid.UUID
    version_id: uuid.UUID
    stable_key: str
    type: str
    name: str
    parent_node_id: uuid.UUID | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    layer: str | None = None
    evidence: list[RuleTestEvidenceSpec] = Field(default_factory=list)


class RuleTestEdge(BaseModel):
    id: uuid.UUID
    version_id: uuid.UUID
    stable_key: str
    type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: list[RuleTestEvidenceSpec] = Field(default_factory=list)


class RuleTestFact(BaseModel):
    id: uuid.UUID
    version_id: uuid.UUID
    subject_kind: Literal["node", "edge", "project"]
    subject_id: uuid.UUID
    key: str
    value: Any
    source_type: str = "deterministic"
    confidence: float = 0.85
    status: str = "confirmed"
    searched: list[str] | None = None
    evidence: list[RuleTestEvidenceSpec] = Field(default_factory=list)
    layer: str | None = None


class RuleTestCase(BaseModel):
    """Parsed unit test case from `<RULE_ID>.test.yaml`."""

    name: str
    project_id: uuid.UUID
    nodes: list[RuleTestNode]
    edges: list[RuleTestEdge]
    facts: list[RuleTestFact]
    expect_emitted: int
    expect_needs_info: bool | None = None
    covers_unknown: bool = False
    supporting_confidences: list[float] = Field(default_factory=list)


class RuleTestSuite(BaseModel):
    cases: list[RuleTestCase]


def default_rules_dir() -> Path:
    """Return built-in backend/rules directory."""
    return Path(__file__).resolve().parents[4] / "rules"


def _load_rule_schema(rules_dir: Path) -> dict[str, Any]:
    schema_path = rules_dir / _RULE_SCHEMA_PATH_NAME
    if not schema_path.is_file():
        raise ValidationError(f"Rule schema file missing: {schema_path}")
    parsed = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValidationError("rule.schema.json must be a JSON object")
    return parsed


def discover_rule_files(rules_dir: Path | None = None) -> list[Path]:
    """Discover threat rule YAML files (excluding semgrep ingestion rules and *.test.yaml)."""
    root = rules_dir or default_rules_dir()
    if not root.is_dir():
        return []
    discovered: list[Path] = []
    for pack_dir in sorted(root.iterdir()):
        if not pack_dir.is_dir():
            continue
        if pack_dir.name in {"semgrep", "fixtures"}:
            continue
        for yml_path in sorted([*pack_dir.glob("*.yaml"), *pack_dir.glob("*.yml")]):
            if yml_path.name.endswith(".test.yaml") or yml_path.name.endswith(".test.yml"):
                continue
            discovered.append(yml_path)
    return discovered


def validate_rule_payload(raw: Any, rules_dir: Path | None = None) -> ThreatRuleSpec:
    """Validate a single YAML mapping against rule.schema.json and ThreatRuleSpec."""
    if not isinstance(raw, dict):
        raise ValidationError("Rule definition must be a YAML mapping")
    root = rules_dir or default_rules_dir()
    schema = _load_rule_schema(root)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(raw), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        raise ValidationError(f"Rule schema validation failed: {first.message}")
    return ThreatRuleSpec.model_validate(raw)


def load_all_starter_rules(rules_dir: Path | None = None) -> list[ThreatRuleSpec]:
    """Load and validate every declarative threat rule against rule.schema.json (FR-K-2)."""
    root = rules_dir or default_rules_dir()
    rule_files = discover_rule_files(root)
    if not rule_files:
        return []
    schema = _load_rule_schema(root)
    validator = jsonschema.Draft202012Validator(schema)

    loaded: list[ThreatRuleSpec] = []
    seen_ids: set[str] = set()
    for path in rule_files:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValidationError(f"Rule file {path} must define a YAML mapping")
        errors = sorted(validator.iter_errors(raw), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            raise ValidationError(f"Rule schema validation failed for {path.name}: {first.message}")
        rule = ThreatRuleSpec.model_validate(raw)
        if rule.id in seen_ids:
            raise ValidationError(f"Duplicate threat rule id '{rule.id}' in {path}")
        seen_ids.add(rule.id)
        loaded.append(rule)

    loaded.sort(key=lambda r: r.id)
    return loaded


def compute_rule_pack_manifests(rules: Sequence[ThreatRuleSpec]) -> RulePackManifestSet:
    """Compute canonical order-independent SHA-256 hashes per rule pack and overall."""
    grouped: dict[str, list[ThreatRuleSpec]] = {}
    for rule in rules:
        grouped.setdefault(rule.pack, []).append(rule)

    packs: list[RulePackManifest] = []
    for pack_id in sorted(grouped):
        pack_rules = sorted(grouped[pack_id], key=lambda r: (r.id, r.version))
        max_ver = max(r.version for r in pack_rules)
        canonical_payload = json.dumps(
            [r.model_dump(mode="json") for r in pack_rules],
            sort_keys=True,
            separators=(",", ":"),
        )
        pack_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        packs.append(
            RulePackManifest(
                id=pack_id,
                version=f"v{max_ver}",
                manifest_hash=pack_hash,
                rule_count=len(pack_rules),
                enabled=True,
            )
        )

    combined_payload = json.dumps(
        [p.model_dump(mode="json") for p in packs],
        sort_keys=True,
        separators=(",", ":"),
    )
    combined_hash = hashlib.sha256(combined_payload.encode("utf-8")).hexdigest()
    return RulePackManifestSet(packs=packs, combined_hash=combined_hash)


def _canonical_manifest_bytes(manifests: RulePackManifestSet) -> bytes:
    payload = {
        "combined_hash": manifests.combined_hash,
        "packs": [p.model_dump(mode="json") for p in sorted(manifests.packs, key=lambda p: p.id)],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_rule_pack_manifest(
    manifests: RulePackManifestSet,
    *,
    hmac_key: bytes | None = None,
    ed25519_private_key: Ed25519PrivateKey | None = None,
    signer_id: str = "platform-default",
) -> SignedRulePackManifest:
    """Sign a canonical rule-pack manifest set using HMAC-SHA256 or Ed25519 (`FR-K-3`)."""
    body = _canonical_manifest_bytes(manifests)
    if ed25519_private_key is not None:
        sig = base64.b64encode(ed25519_private_key.sign(body)).decode("ascii")
        return SignedRulePackManifest(
            algorithm="ed25519",
            signer_id=signer_id,
            combined_hash=manifests.combined_hash,
            signature=sig,
            packs=list(manifests.packs),
        )
    if hmac_key is None or not hmac_key:
        raise ValidationError("Either hmac_key or ed25519_private_key is required to sign")
    digest = hmac.new(hmac_key, body, hashlib.sha256).hexdigest()
    return SignedRulePackManifest(
        algorithm="hmac-sha256",
        signer_id=signer_id,
        combined_hash=manifests.combined_hash,
        signature=digest,
        packs=list(manifests.packs),
    )


def verify_rule_pack_manifest(
    *,
    manifests: RulePackManifestSet,
    signed: SignedRulePackManifest,
    hmac_key: bytes | None = None,
    ed25519_public_key: Ed25519PublicKey | None = None,
) -> None:
    """Verify signed rule-pack manifest integrity & reject tampering (`FR-K-3`)."""
    if manifests.combined_hash != signed.combined_hash:
        raise ValidationError("Signed manifest combined_hash does not match active rule packs")
    body = _canonical_manifest_bytes(manifests)
    if signed.algorithm == "hmac-sha256":
        if hmac_key is None or not hmac_key:
            raise ValidationError("HMAC verification key is required")
        expected = hmac.new(hmac_key, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signed.signature):
            raise ValidationError("Rule pack manifest HMAC signature verification failed")
        return
    if ed25519_public_key is None:
        raise ValidationError("Ed25519 public key is required")
    try:
        raw_sig = base64.b64decode(signed.signature.encode("ascii"), validate=True)
        ed25519_public_key.verify(raw_sig, body)
    except (InvalidSignature, ValueError) as exc:
        raise ValidationError("Rule pack manifest Ed25519 signature verification failed") from exc


def assert_rule_pack_pin_matches(
    *,
    manifests: RulePackManifestSet,
    pinned_combined_hash: str | None = None,
    pinned_packs: Mapping[str, str] | None = None,
) -> None:
    """Enforce per-project pinned rule pack hash and pack versions (`FR-K-3`)."""
    if pinned_combined_hash and pinned_combined_hash.strip():
        clean_hash = pinned_combined_hash.strip()
        if not hmac.compare_digest(clean_hash, manifests.combined_hash):
            raise ValidationError(
                f"Project rule pack pin mismatch: pinned combined hash '{clean_hash[:12]}' "
                f"does not match active '{manifests.combined_hash[:12]}'"
            )
    if pinned_packs:
        pack_map = {p.id: p for p in manifests.packs}
        for pack_id, expected_ver_or_hash in sorted(pinned_packs.items()):
            pack = pack_map.get(pack_id)
            if pack is None:
                raise ValidationError(f"Pinned rule pack '{pack_id}' is not installed/active")
            expected = expected_ver_or_hash.strip()
            if expected and expected not in {pack.version, pack.manifest_hash}:
                raise ValidationError(
                    f"Pinned rule pack '{pack_id}' expects '{expected}' "
                    f"(found version='{pack.version}', hash='{pack.manifest_hash[:12]}')"
                )


def sync_rule_packs_to_db(
    *,
    session: Session,
    manifests: RulePackManifestSet,
) -> int:
    """Idempotently persist active rule pack manifest hashes into `rule_packs`."""
    repo = KBRepository(session)
    for pack in manifests.packs:
        repo.upsert_rule_pack(
            pack_id=pack.id,
            version=pack.version,
            manifest_hash=pack.manifest_hash,
            enabled=pack.enabled,
        )
    return len(manifests.packs)


def _stable_uuid(seed: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"tmp-rule-fixture:{seed}")


def parse_rule_test_graph(
    raw_graph: dict[str, Any],
) -> tuple[
    uuid.UUID,
    list[RuleTestNode],
    list[RuleTestEdge],
    list[RuleTestFact],
]:
    """Parse an inline rule test graph dict into RuleTestNode/Edge/Fact models."""
    return _parse_graph_payload(raw_graph)


def _parse_graph_payload(
    raw_graph: dict[str, Any],
) -> tuple[
    uuid.UUID,
    list[RuleTestNode],
    list[RuleTestEdge],
    list[RuleTestFact],
]:
    ver_id = _stable_uuid(str(raw_graph.get("version_key", "v1")))
    proj_id = _stable_uuid(str(raw_graph.get("project_key", "project-1")))

    node_id_by_ref: dict[str, uuid.UUID] = {}
    raw_nodes = list(raw_graph.get("nodes") or ())
    for n in raw_nodes:
        key = str(n.get("stable_key") or f"{n['type']}:{n['name']}")
        node_id_by_ref[key] = _stable_uuid(f"node:{key}")
        if "id" in n:
            node_id_by_ref[str(n["id"])] = node_id_by_ref[key]

    nodes: list[RuleTestNode] = []
    for n in raw_nodes:
        key = str(n.get("stable_key") or f"{n['type']}:{n['name']}")
        nid = node_id_by_ref[key]
        parent_ref = n.get("parent") or n.get("parent_node_id")
        parent_id = node_id_by_ref.get(str(parent_ref)) if parent_ref else None
        ev_raw = n.get("evidence") or [{"kind": "file", "ref": "app/main.py"}]
        nodes.append(
            RuleTestNode(
                id=nid,
                version_id=ver_id,
                stable_key=key,
                type=str(n["type"]),
                name=str(n.get("name") or key),
                parent_node_id=parent_id,
                attrs=dict(n.get("attrs") or {}),
                layer=str(n["layer"]) if n.get("layer") else None,
                evidence=[RuleTestEvidenceSpec.model_validate(e) for e in ev_raw],
            )
        )

    edge_id_by_ref: dict[str, uuid.UUID] = {}
    edges: list[RuleTestEdge] = []
    for e in raw_graph.get("edges") or ():
        etype = str(e.get("type", "data_flow"))
        src_ref = str(e["src"])
        dst_ref = str(e["dst"])
        src_id = node_id_by_ref[src_ref]
        dst_id = node_id_by_ref[dst_ref]
        ekey = str(e.get("stable_key") or f"{etype}:{src_ref}->{dst_ref}")
        eid = _stable_uuid(f"edge:{ekey}")
        edge_id_by_ref[ekey] = eid
        if "id" in e:
            edge_id_by_ref[str(e["id"])] = eid
        ev_raw = e.get("evidence") or [{"kind": "file", "ref": "app/routes.py"}]
        edges.append(
            RuleTestEdge(
                id=eid,
                version_id=ver_id,
                stable_key=ekey,
                type=etype,
                src_node_id=src_id,
                dst_node_id=dst_id,
                attrs=dict(e.get("attrs") or {}),
                evidence=[RuleTestEvidenceSpec.model_validate(ev) for ev in ev_raw],
            )
        )

    facts: list[RuleTestFact] = []
    for idx, f in enumerate(raw_graph.get("facts") or ()):
        skind = str(f.get("subject_kind", "node"))
        sref = str(f["subject"])
        if skind == "project":
            sid = proj_id
        elif skind == "edge":
            sid = edge_id_by_ref[sref]
        else:
            sid = node_id_by_ref[sref]
        fkey = str(f["key"])
        fval = f.get("value")
        status = str(f.get("status", "unknown" if fval == {"unknown": True} else "confirmed"))
        searched = list(f["searched"]) if f.get("searched") is not None else None
        if status == "unknown" and searched is None:
            searched = ["rule_fixture_search"]
        if fval is False and not searched:
            searched = ["rule_fixture_verified_absent"]
        ev_raw = (
            []
            if status == "unknown"
            else (f.get("evidence") or [{"kind": "file", "ref": "app/main.py"}])
        )
        facts.append(
            RuleTestFact(
                id=_stable_uuid(f"fact:{idx}:{skind}:{sref}:{fkey}"),
                version_id=ver_id,
                subject_kind=skind,  # type: ignore[arg-type]
                subject_id=sid,
                key=fkey,
                value=fval,
                source_type=str(f.get("source_type", "deterministic")),
                confidence=float(f.get("confidence", 0.35 if status == "unknown" else 0.90)),
                status=status,
                searched=searched,
                evidence=[RuleTestEvidenceSpec.model_validate(ev) for ev in ev_raw],
                layer=str(f["layer"]) if f.get("layer") else None,
            )
        )

    return proj_id, nodes, edges, facts


def load_rule_test_cases(test_path: Path) -> RuleTestSuite:
    """Load `<RULE-ID>.test.yaml` cases with inline or file-based fixture graphs."""
    raw = yaml.safe_load(test_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("cases"), list):
        raise ValidationError(f"Rule test file {test_path} must define a 'cases' list")

    parsed_cases: list[RuleTestCase] = []
    for entry in raw["cases"]:
        name = str(entry["name"])
        graph_ref = entry["graph"]
        if isinstance(graph_ref, str):
            fixture_path = (test_path.parent / graph_ref).resolve()
            if fixture_path.suffix == ".json":
                graph_data = json.loads(fixture_path.read_text(encoding="utf-8"))
            else:
                graph_data = yaml.safe_load(fixture_path.read_text(encoding="utf-8"))
        elif isinstance(graph_ref, dict):
            graph_data = graph_ref
        else:
            raise ValidationError(f"Invalid graph fixture in {test_path}: {name}")

        proj_id, nodes, edges, facts = _parse_graph_payload(graph_data)
        expect = dict(entry.get("expect") or {})
        has_unknown_fact = any(f.status == "unknown" or f.value == {"unknown": True} for f in facts)
        covers_unknown = bool(
            entry.get("covers_unknown")
            or expect.get("needs_info") is True
            or has_unknown_fact
            or "unknown" in name.lower()
            or "missing" in name.lower()
        )
        parsed_cases.append(
            RuleTestCase(
                name=name,
                project_id=proj_id,
                nodes=nodes,
                edges=edges,
                facts=facts,
                expect_emitted=int(expect.get("emitted", 0)),
                expect_needs_info=(bool(expect["needs_info"]) if "needs_info" in expect else None),
                covers_unknown=covers_unknown,
                supporting_confidences=[float(f.confidence) for f in facts],
            )
        )
    return RuleTestSuite(cases=parsed_cases)
