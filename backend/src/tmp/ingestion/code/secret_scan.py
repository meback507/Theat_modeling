"""Repository secret scanner detecting hardcoded credentials without storing values.

Requirements: FR-C-13, FR-M-2, AGENTS.md Rules 1, 2, 7.
"""

from __future__ import annotations

import logging
import re

from detect_secrets.core.scan import scan_line
from detect_secrets.settings import transient_settings

from tmp.core.llm.redaction import Redactor
from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.models import CodeEvidence, ExtractedFactSpec

logger = logging.getLogger(__name__)

_NAMED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}(?:_[A-Z0-9]+)?\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("stripe_key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_]{16,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "hardcoded_credential",
        re.compile(
            r"(?i)\b(?:aws_secret_access_key|api_key|apikey|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
)

_DS_PLUGINS = [
    {"name": "AWSKeyDetector"},
    {"name": "GitHubTokenDetector"},
    {"name": "JwtTokenDetector"},
    {"name": "PrivateKeyDetector"},
    {"name": "SlackDetector"},
    {"name": "StripeDetector"},
    {"name": "BasicAuthDetector"},
]


def _classify_secret_line(line: str, ds_type: str | None = None) -> str:
    for kind, pattern in _NAMED_SECRET_PATTERNS:
        if pattern.search(line):
            return kind
    if ds_type:
        return ds_type.lower().replace(" ", "_")
    return "generic_secret"


def scan_repository_secrets(tree: FileTree) -> list[ExtractedFactSpec]:
    """Scan all FileTree text entries for hardcoded secrets; store type & location ONLY."""
    redactor = Redactor()
    findings: list[dict[str, str]] = []
    evidence: list[CodeEvidence] = []
    seen_locations: set[tuple[str, str]] = set()
    first_entry_ev: CodeEvidence | None = None

    with transient_settings({"plugins_used": _DS_PLUGINS}):
        for entry in tree.iter_files():
            if first_entry_ev is None and entry.line_count >= 1:
                first_entry_ev = CodeEvidence(
                    ref=entry.rel_path,
                    start_line=1,
                    end_line=1,
                    excerpt=redactor.redact(entry.line_excerpt(1, 1)).text,
                )

            for idx, line in enumerate(entry.content.splitlines(), start=1):
                matched_kinds: list[str] = []
                for kind, pattern in _NAMED_SECRET_PATTERNS:
                    if pattern.search(line):
                        matched_kinds.append(kind)

                for secret in scan_line(line):
                    if secret.secret_value and len(secret.secret_value) >= 8:
                        matched_kinds.append(_classify_secret_line(line, secret.type))

                if not matched_kinds:
                    continue

                location = f"{entry.rel_path}:{idx}"
                safe_excerpt = redactor.redact(entry.line_excerpt(idx, idx)).text
                for secret_kind in sorted(set(matched_kinds)):
                    dedupe_key = (secret_kind, location)
                    if dedupe_key in seen_locations:
                        continue
                    seen_locations.add(dedupe_key)
                    findings.append({"type": secret_kind, "location": location})
                evidence.append(
                    CodeEvidence(
                        ref=entry.rel_path,
                        start_line=idx,
                        end_line=idx,
                        excerpt=safe_excerpt,
                    )
                )

    scanned_count = len(tree.paths())
    # Log aggregate counts only — never log raw secret strings or line text
    logger.info(
        "Repository secret scan completed",
        extra={"scanned_files": scanned_count, "findings_count": len(findings)},
    )

    if findings:
        return [
            ExtractedFactSpec(
                subject_stable_key="component:application",
                subject_kind="node",
                key="secrets.hardcoded",
                value=findings,
                status=FactStatus.PROPOSED,
                confidence=0.95,
                layer=Layer.SUPPLY_CHAIN,
                extractor="secret_scan:detect_secrets",
                extractor_version="1.0",
                evidence=tuple(evidence[:25]),
            )
        ]

    searched = ("detect_secrets", f"secret_patterns:{scanned_count}_files")
    if first_entry_ev is None:
        return [
            ExtractedFactSpec(
                subject_stable_key="component:application",
                subject_kind="node",
                key="secrets.hardcoded",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                confidence=0.4,
                layer=Layer.SUPPLY_CHAIN,
                extractor="secret_scan:detect_secrets",
                extractor_version="1.0",
                evidence=(),
                searched=searched,
            )
        ]

    return [
        ExtractedFactSpec(
            subject_stable_key="component:application",
            subject_kind="node",
            key="secrets.hardcoded",
            value=[],
            status=FactStatus.PROPOSED,
            confidence=0.9,
            layer=Layer.SUPPLY_CHAIN,
            extractor="secret_scan:detect_secrets",
            extractor_version="1.0",
            evidence=(first_entry_ev,),
            searched=searched,
        )
    ]
