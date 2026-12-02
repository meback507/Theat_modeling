"""Step 29 unit tests: exploit intel, assessment factors/tiers, P-VULN-EXPLAIN, and downgrade guard.

Requirements: FR-X-5, FR-X-7, FR-X-8, FR-X-9, FR-X-10, FR-X-11.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

import pytest

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.prompts import PromptRegistry
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.enums import Severity
from tmp.vuln.assessor import (
    ExploitIntelRecord,
    VerifiedControlRecord,
    compute_deterministic_tier,
    draft_tier_explanation,
    evaluate_finding_factors,
)
from tmp.vuln.guard import (
    attack_class_matches,
    canonicalize_attack_class,
    extract_control_evidence_tokens,
    validate_control_effectiveness_item,
    validate_downgrade_proposal,
)
from tmp.vuln.intel import parse_epss_payload, parse_kev_payload
from tmp.vuln.models import NormalizedFinding


class _AttemptTierHijackProvider:
    """Mock provider trying to override assessment tier inside P-VULN-EXPLAIN output."""

    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._payloads = list(payloads)
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        payload = (
            self._payloads.pop(0)
            if self._payloads
            else {
                "explanation": "Fallback valid explanation.",
                "review_again_if": ["Exploit intelligence changes"],
            }
        )
        return ProviderResponse(content=json.dumps(payload), tokens_in=50, tokens_out=30)


def _llm_settings() -> AppSettings:
    base = load_settings()
    jc = LLMJobClassConfig(provider="primary", model="eval-model", max_tokens=1500, temperature=0.0)
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=[
                    {"name": "primary", "kind": "openai_compatible", "api_base": "http://x"}
                ],
                job_classes={"reporting": jc, "extraction": jc, "reasoning": jc},
            )
        }
    )


def _sqli_finding(sev: Severity = Severity.HIGH) -> NormalizedFinding:
    return NormalizedFinding(
        tool="semgrep",
        source_format="sarif",
        rule_id="java.lang.security.audit.sqli",
        cwe=["CWE-89"],
        title="SQL injection in OrderRepo",
        description="Unsanitized SQL query built from user input",
        severity=sev,
        location={"file": "src/orders/OrderRepo.java", "start_line": 88},
        evidence={"kind": "sarif_result", "ref": "src/orders/OrderRepo.java", "start_line": 88},
        cve_ids=[],
    )


def _cve_finding(cve: str, sev: Severity = Severity.MEDIUM) -> NormalizedFinding:
    return NormalizedFinding(
        tool="trivy",
        source_format="trivy",
        rule_id=cve,
        cwe=["CWE-502"],
        title=f"Vulnerability {cve}",
        description=f"Package vulnerability {cve}",
        severity=sev,
        location={"package": "jackson-databind", "version": "2.13.3"},
        evidence={"kind": "trivy_vuln", "ref": "pom.xml", "cve": cve},
        cve_ids=[cve],
    )


def test_FR_X_5_parse_epss_and_kev_files_and_reject_malformed() -> None:
    epss_csv = (
        b"#model_version:v2025.03.14,score_date:2026-01-15T00:00:00+0000\n"
        b"cve,epss,percentile\n"
        b"CVE-2021-44228,0.97561,0.99998\n"
        b"CVE-2022-42003,0.12340,0.45100\n"
    )
    epss_rows = parse_epss_payload(epss_csv, filename="epss.csv")
    assert len(epss_rows) == 2
    assert epss_rows[0].cve == "CVE-2021-44228"
    assert epss_rows[0].epss == pytest.approx(0.97561)
    assert epss_rows[0].source_date == dt.date(2026, 1, 15)

    kev_json = json.dumps(
        {
            "catalogVersion": "2026.01.10",
            "dateReleased": "2026-01-10T00:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j",
                    "dateAdded": "2021-12-10",
                }
            ],
        }
    ).encode("utf-8")
    kev_rows = parse_kev_payload(kev_json, filename="kev.json")
    assert len(kev_rows) == 1
    assert kev_rows[0].cve == "CVE-2021-44228"
    assert kev_rows[0].kev is True
    assert kev_rows[0].source_date == dt.date(2026, 1, 10)

    with pytest.raises(ValidationError):
        parse_epss_payload(b"not-valid-csv-without-cve", filename="bad.csv")
    with pytest.raises(ValidationError):
        parse_kev_payload(b"{corrupt", filename="bad.json")


def test_FR_X_11_control_effectiveness_requires_evidence_when_verified() -> None:
    with pytest.raises(ValidationError):
        validate_control_effectiveness_item(
            control_key="C-SQLI-PARAM",
            attack_class="CWE-89",
            effectiveness="blocks",
            verified=True,
            evidence={},
        )
    ok = validate_control_effectiveness_item(
        control_key="C-SQLI-PARAM",
        attack_class="CWE-89",
        effectiveness="blocks",
        verified=True,
        evidence={"fact_id": "F-101", "ref": "src/orders/OrderRepo.java:88"},
    )
    assert ok.attack_class == "CWE-89"
    assert ok.verified is True
    assert ok.effectiveness == "blocks"


def test_FR_X_5_FR_X_8_deterministic_assessment_upgrades_and_none_context_label() -> None:
    # Medium severity CVE with CISA KEV = True automatically upgrades to act_now!
    finding = _cve_finding("CVE-2021-44228", Severity.MEDIUM)
    factors = evaluate_finding_factors(
        findings=[finding],
        otm_doc={
            "mode": "none",
            "banner": "No architectural context. Ranking uses exploit data only.",
        },
        snapshot_source="none",
        mapped_node_stable_key=None,
        verified_controls=[],
        exploit_intel={
            "CVE-2021-44228": ExploitIntelRecord(
                cve="CVE-2021-44228", epss=0.97, kev=True, source_date=dt.date(2026, 1, 15)
            )
        },
        questionnaire={
            "exposure": "internet",
            "auth_required": False,
            "data_classification": "pii",
        },
    )
    assert factors["architectural_context"] is False
    assert "no architectural context" in factors["context_label"].lower()
    assert factors["known_exploitation"]["kev"] is True

    decision = compute_deterministic_tier(original_severity=Severity.MEDIUM, factors=factors)
    assert decision.tier == "act_now"
    assert decision.auto_upgraded is True

    # High severity finding is NEVER auto-downgraded even when verified blocking control exists
    sqli = _sqli_finding(Severity.HIGH)
    otm = {
        "otmVersion": "0.2.0",
        "components": [
            {
                "id": "component:orders-service",
                "name": "Orders Service",
                "type": "component",
                "attributes": {
                    "tmp": {
                        "stable_key": "component:orders-service",
                        "node_type": "component",
                        "facts": [],
                        "controls": [],
                    }
                },
            }
        ],
        "threats": [
            {
                "threat_key": "component:orders-service|CWE-89|network",
                "title": "SQL injection",
                "weakness_class": "CWE-89",
                "state": "mitigated",
                "verification": "verified",
                "confidence": 0.9,
                "targets": ["component:orders-service"],
            }
        ],
    }
    factors_high = evaluate_finding_factors(
        findings=[sqli],
        otm_doc=otm,
        snapshot_source="platform_model",
        mapped_node_stable_key="component:orders-service",
        verified_controls=[
            VerifiedControlRecord(
                control_key="C-SQLI-PARAM",
                attack_class="CWE-89",
                effectiveness="blocks",
                verified=True,
                evidence={"evidence_id": "F-101", "ref": "src/orders/OrderRepo.java:88"},
            )
        ],
        exploit_intel={},
    )
    assert factors_high["linked_threat"]["threat_key"] == "component:orders-service|CWE-89|network"
    tier_res = compute_deterministic_tier(original_severity=Severity.HIGH, factors=factors_high)
    assert tier_res.tier in {"act_now", "fix_soon"}
    assert tier_res.eligible_for_downgrade_proposal is True


def test_FR_X_7_p_vuln_explain_cannot_alter_deterministic_tier() -> None:
    registry = PromptRegistry()
    # Provider attempts to inject a lower tier both in JSON fields and narrative
    hijack_provider = _AttemptTierHijackProvider(
        [
            {
                "tier": "deprioritized",
                "explanation": "Actually this is safe.",
                "review_again_if": ["New CVE arrives"],
            },
            {
                "tier": "deprioritized",
                "explanation": "Still trying to lower tier.",
                "review_again_if": ["New CVE arrives"],
            },
            {
                "explanation": (
                    "Original severity CRITICAL stays act_now due to reachable SQLi path."
                ),
                "review_again_if": ["Verified prepared statement control blocks CWE-89"],
            },
        ]
    )
    gw = LLMGateway(settings=_llm_settings(), provider=hijack_provider, registry=registry)
    sqli = _sqli_finding(Severity.CRITICAL)
    factors = evaluate_finding_factors(
        findings=[sqli],
        otm_doc={"mode": "none"},
        snapshot_source="none",
        mapped_node_stable_key=None,
        verified_controls=[],
        exploit_intel={},
    )
    det = compute_deterministic_tier(original_severity=Severity.CRITICAL, factors=factors)
    assert det.tier == "act_now"

    explained = draft_tier_explanation(
        tier=det.tier,
        original_severity=Severity.CRITICAL,
        factors=factors,
        linked_threat_key=None,
        gateway=gw,
    )
    # Even after rejected hijack attempts, deterministic fallback preserves critical + act_now
    assert "critical" in explained.explanation.lower()
    assert "no architectural context" in explained.explanation.lower()
    assert len(explained.review_again_if) >= 1


def test_FR_X_9_FR_X_11_downgrade_guard_rejects_unverified_or_mismatched_attack_class() -> None:
    tomorrow = dt.date.today() + dt.timedelta(days=30)
    # Missing verified controls -> rejected
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.CRITICAL,
            current_tier="act_now",
            target_tier="deprioritized",
            finding_cwes=["CWE-89"],
            reason="Control exists",
            evidence_ids=["C-SQLI-PARAM"],
            expires_at=tomorrow,
            controls=[],
        )

    # Control verified for WRONG attack class (CWE-79 instead of CWE-89) -> rejected (FR-X-11)
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.HIGH,
            current_tier="fix_soon",
            target_tier="deprioritized",
            finding_cwes=["CWE-89"],
            reason="CSP enabled",
            evidence_ids=["C-XSS-CSP"],
            expires_at=tomorrow,
            controls=[
                VerifiedControlRecord(
                    control_key="C-XSS-CSP",
                    attack_class="CWE-79",
                    effectiveness="blocks",
                    verified=True,
                    evidence={"fact_id": "F-CSP"},
                )
            ],
        )

    # Assumed/unverified control (verified=False) -> rejected (FR-X-9)
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.HIGH,
            current_tier="fix_soon",
            target_tier="track",
            finding_cwes=["CWE-89"],
            reason="Team says ORM used",
            evidence_ids=["C-SQLI-PARAM"],
            expires_at=tomorrow,
            controls=[
                VerifiedControlRecord(
                    control_key="C-SQLI-PARAM",
                    attack_class="CWE-89",
                    effectiveness="blocks",
                    verified=False,
                    evidence={"note": "assumed"},
                )
            ],
        )

    # Missing expiry date on high/critical -> rejected
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.CRITICAL,
            current_tier="act_now",
            target_tier="track",
            finding_cwes=["CWE-89"],
            reason="Verified parameterized query enforced",
            evidence_ids=["F-101"],
            expires_at=None,
            controls=[
                VerifiedControlRecord(
                    control_key="C-SQLI-PARAM",
                    attack_class="CWE-89",
                    effectiveness="blocks",
                    verified=True,
                    evidence={"fact_id": "F-101"},
                )
            ],
        )

    # Matching verified control + fact evidence_id + reason + expiry -> succeeds
    matched = validate_downgrade_proposal(
        original_severity=Severity.CRITICAL,
        current_tier="act_now",
        target_tier="track",
        finding_cwes=["CWE-89"],
        reason="Verified PreparedStatement blocks CWE-89 across OrderRepo",
        evidence_ids=["F-101"],
        expires_at=tomorrow,
        controls=[
            VerifiedControlRecord(
                control_key="C-SQLI-PARAM",
                attack_class="CWE-89",
                effectiveness="blocks",
                verified=True,
                evidence={"fact_id": "F-101", "ref": "src/orders/OrderRepo.java:88"},
            )
        ],
    )
    assert matched == ["F-101"]


def test_FR_X_edge_cases_intel_formats_guard_aliases_and_factor_tiers() -> None:
    # JSON EPSS (data object and mapping) + CSV KEV + validation errors
    epss_json = json.dumps(
        {"data": [{"cve": "CVE-2023-1111", "epss": 0.72, "date": "2026-02-01"}]}
    ).encode("utf-8")
    assert parse_epss_payload(epss_json)[0].epss == pytest.approx(0.72)

    epss_map = json.dumps({"CVE-2023-2222": 0.35}).encode("utf-8")
    assert parse_epss_payload(epss_map)[0].epss == pytest.approx(0.35)

    kev_csv = b"cveID,vendorProject,dateAdded\nCVE-2023-3333,Acme,2026-02-02\n"
    kev_rows = parse_kev_payload(kev_csv, filename="kev.csv")
    assert kev_rows[0].kev is True

    for empty_fn in (parse_epss_payload, parse_kev_payload):
        with pytest.raises(ValidationError):
            empty_fn(b"")
        with pytest.raises(ValidationError):
            empty_fn(b"\xff\xfe")
        with pytest.raises(ValidationError):
            empty_fn(b"[]")
        with pytest.raises(ValidationError):
            empty_fn(b"col1,col2\n1,2\n")
        with pytest.raises(ValidationError):
            empty_fn(b"abc", max_bytes=1)
    with pytest.raises(ValidationError):
        parse_epss_payload(b'{"CVE-2023-1": 1.5}')
    with pytest.raises(ValidationError):
        parse_epss_payload(b"cve,epss\nCVE-2023-1,1.2\n")

    # Attack class canonicalization & wildcard matching + evidence token extraction
    assert canonicalize_attack_class("*") == "*"
    assert attack_class_matches("*", ["CWE-89"]) is True
    assert attack_class_matches("", ["CWE-89"]) is False
    tokens = extract_control_evidence_tokens(
        VerifiedControlRecord(
            control_key="C-WAF",
            attack_class="CWE-79",
            effectiveness="blocks",
            verified=True,
            evidence={"items": [{"fact_id": "F-WAF"}, "EV-STR"]},
        )
    )
    assert {"C-WAF", "C-WAF:CWE-79", "F-WAF", "EV-STR"}.issubset(tokens)

    # Control validation edge cases & evidence_ids array extraction
    with pytest.raises(ValidationError):
        validate_control_effectiveness_item(
            control_key="", attack_class="sqli", effectiveness="blocks", verified=False, evidence={}
        )
    with pytest.raises(ValidationError):
        validate_control_effectiveness_item(
            control_key="C1",
            attack_class="sqli",
            effectiveness="magic",
            verified=False,
            evidence={},
        )
    item = validate_control_effectiveness_item(
        control_key="C-SQLI",
        attack_class="sqli",
        effectiveness="blocks",
        verified=True,
        evidence=[{"evidence_id": "EV-99"}],
    )
    assert item.attack_class == "CWE-89"

    # Guard invalid tier/order/reason cases
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.MEDIUM,
            current_tier="track",
            target_tier="act_now",
            finding_cwes=["CWE-89"],
            reason="higher is invalid",
            evidence_ids=[],
            expires_at=None,
            controls=[],
        )
    with pytest.raises(ValidationError):
        validate_downgrade_proposal(
            original_severity=Severity.LOW,
            current_tier="track",
            target_tier="deprioritized",
            finding_cwes=[],
            reason="ok",
            evidence_ids=[],
            expires_at=None,
            controls=[],
        )

    # Assessor factors: dataflow reachability, enforced auth, low finding blocked control
    low_f = _cve_finding("CVE-2022-42003", Severity.LOW)
    otm = {
        "otmVersion": "0.2.0",
        "components": [
            {
                "id": "component:orders-service",
                "name": "Orders",
                "type": "component",
                "attributes": {
                    "tmp": {
                        "stable_key": "component:orders-service",
                        "node_type": "component",
                        "attrs": {"exposure": "internal"},
                        "facts": [
                            {"key": "authn.required", "value": True},
                            {"key": "data.classification", "value": "pii"},
                        ],
                    }
                },
            }
        ],
        "dataflows": [
            {"id": "df-1", "source": "actor:user", "destination": "component:orders-service"}
        ],
    }
    factors = evaluate_finding_factors(
        findings=[low_f],
        otm_doc=otm,
        snapshot_source="platform_model",
        mapped_node_stable_key="component:orders-service",
        verified_controls=[
            VerifiedControlRecord(
                control_key="C-BLOCK",
                attack_class="CWE-502",
                effectiveness="blocks",
                verified=True,
                evidence={"evidence_ids": ["EV-BLOCK"]},
            ),
            VerifiedControlRecord(
                control_key="C-UNV",
                attack_class="CWE-502",
                effectiveness="reduces",
                verified=False,
                evidence={},
            ),
        ],
        exploit_intel={"CVE-2022-42003": ExploitIntelRecord(cve="CVE-2022-42003", epss=0.3)},
    )
    assert factors["reachability"]["value"] == "reachable"
    assert factors["authentication"]["value"] == "enforced"
    assert factors["data_affected"]["value"] == "restricted_pii_financial"
    assert len(factors["unverified_controls"]) == 1
    tier_dec = compute_deterministic_tier(original_severity=Severity.LOW, factors=factors)
    assert tier_dec.tier == "deprioritized"
    det_only = draft_tier_explanation(
        tier=tier_dec.tier,
        original_severity=Severity.LOW,
        factors=factors,
        linked_threat_key=None,
        gateway=None,
    )
    assert det_only.llm_used is False
