"""Downgrade guard and per-attack-class verified control validation (FR-X-9, FR-X-11).

Guarantees high and critical findings can never be downgraded without verified
controls for the matching attack class, explicit rationale, evidence references,
expiry/re-review policy, and `security_lead` sign-off.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import Severity

TIER_ORDER: dict[str, int] = {
    "deprioritized": 1,
    "track": 2,
    "fix_soon": 3,
    "act_now": 4,
}
VALID_TIERS = frozenset(TIER_ORDER)
VALID_EFFECTIVENESS = frozenset({"none", "reduces", "blocks"})

_CWE_NUM_RE = re.compile(r"CWE[-_:\s]*(\d+)", re.IGNORECASE)
_ALIAS_TO_CWE: dict[str, str] = {
    "sqli": "CWE-89",
    "sql_injection": "CWE-89",
    "sql injection": "CWE-89",
    "xss": "CWE-79",
    "cross_site_scripting": "CWE-79",
    "deserialization": "CWE-502",
    "insecure_deserialization": "CWE-502",
    "cmdi": "CWE-78",
    "command_injection": "CWE-78",
    "os_command_injection": "CWE-78",
    "path_traversal": "CWE-22",
    "directory_traversal": "CWE-22",
    "ssrf": "CWE-918",
    "idor": "CWE-639",
    "broken_object_level_authorization": "CWE-639",
    "bola": "CWE-639",
    "csrf": "CWE-352",
    "xxe": "CWE-611",
    "secrets": "CWE-798",
    "hardcoded_secrets": "CWE-798",
}


@dataclass(frozen=True, slots=True)
class VerifiedControlRecord:
    """Normalized control-effectiveness record for a frozen snapshot."""

    control_key: str
    attack_class: str
    effectiveness: str
    verified: bool
    evidence: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ValidatedControlItem:
    """Validated payload item ready to persist into `vuln_control_effectiveness`."""

    control_key: str
    attack_class: str
    effectiveness: str
    verified: bool
    evidence: dict[str, Any]


def canonicalize_attack_class(raw: str) -> str:
    """Normalize attack classes (CWE identifiers and common aliases) deterministically."""
    clean = raw.strip()
    if not clean:
        return ""
    if clean in {"*", "all", "ALL"}:
        return "*"
    m = _CWE_NUM_RE.search(clean)
    if m:
        return f"CWE-{int(m.group(1))}"
    lowered = re.sub(r"[^a-z0-9]+", "_", clean.lower()).strip("_")
    if lowered in _ALIAS_TO_CWE:
        return _ALIAS_TO_CWE[lowered]
    return clean.upper()


def attack_class_matches(
    control_attack_class: str,
    finding_cwes: Sequence[str],
    *,
    rule_id: str = "",
) -> bool:
    """Return True strictly when a control applies to the finding's attack class (FR-X-11)."""
    canon_ctrl = canonicalize_attack_class(control_attack_class)
    if not canon_ctrl:
        return False
    if canon_ctrl == "*":
        return True
    targets = {canonicalize_attack_class(c) for c in finding_cwes if c and c.strip()}
    if rule_id.strip():
        targets.add(canonicalize_attack_class(rule_id))
    return canon_ctrl in targets


def _has_meaningful_evidence(evidence: Any) -> bool:
    if isinstance(evidence, list):
        return any(_has_meaningful_evidence(item) for item in evidence)
    if isinstance(evidence, dict):
        if not evidence:
            return False
        for key, val in evidence.items():
            if not str(key).strip():
                continue
            if isinstance(val, str) and val.strip():
                return True
            if isinstance(val, (list, dict)) and _has_meaningful_evidence(val):
                return True
            if isinstance(val, bool) and val:
                return True
            if isinstance(val, (int, float)):
                return True
        return False
    return isinstance(evidence, str) and bool(evidence.strip())


def validate_control_effectiveness_item(
    *,
    control_key: str,
    attack_class: str,
    effectiveness: str,
    verified: bool,
    evidence: Any,
) -> ValidatedControlItem:
    """Validate one control effectiveness entry, enforcing evidence whenever `verified=True`."""
    clean_key = control_key.strip()
    if not clean_key:
        raise ValidationError("control_key must not be empty")

    canon_attack = canonicalize_attack_class(attack_class)
    if not canon_attack:
        raise ValidationError("attack_class must not be empty")

    clean_eff = effectiveness.strip().lower()
    if clean_eff not in VALID_EFFECTIVENESS:
        raise ValidationError(
            f"effectiveness must be one of {sorted(VALID_EFFECTIVENESS)}, got '{effectiveness}'"
        )

    if verified and not _has_meaningful_evidence(evidence):
        raise ValidationError(
            f"Control '{clean_key}' ({canon_attack}) verified=True requires non-empty evidence"
        )

    if isinstance(evidence, dict):
        norm_evidence = dict(evidence)
    elif isinstance(evidence, list):
        norm_evidence = {"items": evidence}
    elif evidence is None:
        norm_evidence = {}
    else:
        norm_evidence = {"ref": str(evidence)}

    return ValidatedControlItem(
        control_key=clean_key,
        attack_class=canon_attack,
        effectiveness=clean_eff,
        verified=bool(verified),
        evidence=norm_evidence,
    )


def extract_control_evidence_tokens(control: VerifiedControlRecord) -> set[str]:
    """Return every identifier string that validly cites this verified control."""
    tokens: set[str] = {
        control.control_key.strip(),
        f"{control.control_key.strip()}:{control.attack_class.strip()}",
    }
    ev = control.evidence or {}
    for field in ("fact_id", "evidence_id", "id", "ref"):
        raw = ev.get(field)
        if isinstance(raw, str) and raw.strip():
            tokens.add(raw.strip())
    for list_field in ("evidence_ids", "fact_ids", "ids"):
        raw_list = ev.get(list_field)
        if isinstance(raw_list, list):
            for item in raw_list:
                if str(item).strip():
                    tokens.add(str(item).strip())
    raw_items = ev.get("items")
    if isinstance(raw_items, list):
        for entry in raw_items:
            if isinstance(entry, dict):
                for field in ("fact_id", "evidence_id", "id", "ref"):
                    raw = entry.get(field)
                    if isinstance(raw, str) and raw.strip():
                        tokens.add(raw.strip())
            elif str(entry).strip():
                tokens.add(str(entry).strip())
    return {t for t in tokens if t}


def validate_downgrade_proposal(
    *,
    original_severity: Severity,
    current_tier: str,
    target_tier: str,
    finding_cwes: Sequence[str],
    reason: str | None,
    evidence_ids: Sequence[str],
    expires_at: dt.date | None,
    controls: Sequence[VerifiedControlRecord],
    rule_id: str = "",
    today: dt.date | None = None,
) -> list[str]:
    """Enforce FR-X-9 and 08-API-SPEC §9 downgrade guard before creating/signing a downgrade."""
    clean_current = current_tier.strip().lower()
    clean_target = target_tier.strip().lower()
    if clean_current not in VALID_TIERS:
        raise ValidationError(f"Unsupported current tier '{current_tier}'")
    if clean_target not in VALID_TIERS:
        raise ValidationError(
            f"target_tier must be one of {sorted(VALID_TIERS)}, got '{target_tier}'"
        )
    if TIER_ORDER[clean_target] >= TIER_ORDER[clean_current]:
        raise ValidationError(
            f"Downgrade target '{clean_target}' must be lower than current '{clean_current}'"
        )

    clean_reason = (reason or "").strip()
    if len(clean_reason) < 3:
        raise ValidationError("Downgrade proposal requires a descriptive reason")

    is_high_or_crit = original_severity in {Severity.HIGH, Severity.CRITICAL}
    clean_eids = [str(e).strip() for e in evidence_ids if str(e).strip()]
    if is_high_or_crit:
        if not clean_eids:
            raise ValidationError(
                "Downgrading a high or critical finding requires verified control evidence_id(s)"
            )
        ref_today = today or dt.date.today()
        if expires_at is None or expires_at <= ref_today:
            raise ValidationError(
                "Downgrading a high or critical finding requires a future expires_at review date"
            )

    if clean_eids:
        eligible_tokens: set[str] = set()
        for ctrl in controls:
            if not ctrl.verified:
                continue
            if ctrl.effectiveness not in {"reduces", "blocks"}:
                continue
            if not attack_class_matches(ctrl.attack_class, finding_cwes, rule_id=rule_id):
                continue
            eligible_tokens.update(extract_control_evidence_tokens(ctrl))

        missing_or_unverified = [eid for eid in clean_eids if eid not in eligible_tokens]
        if missing_or_unverified:
            raise ValidationError(
                "Evidence id(s) "
                + ", ".join(missing_or_unverified)
                + " do not refer to a verified control protecting the finding's attack class"
            )
    elif is_high_or_crit:
        raise ValidationError(
            "Verified control evidence is required to downgrade high/critical findings"
        )

    return clean_eids


__all__ = [
    "TIER_ORDER",
    "VALID_EFFECTIVENESS",
    "VALID_TIERS",
    "ValidatedControlItem",
    "VerifiedControlRecord",
    "attack_class_matches",
    "canonicalize_attack_class",
    "extract_control_evidence_tokens",
    "validate_control_effectiveness_item",
    "validate_downgrade_proposal",
]
