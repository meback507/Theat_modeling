"""Parsers for FIRST EPSS and CISA KEV exploit intelligence files.

Requirements: FR-X-5, FR-X-8.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
from dataclasses import dataclass
from typing import Any

from tmp.core.common.exceptions import ValidationError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_SCORE_DATE_RE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")
_DEFAULT_MAX_BYTES = 25 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ExploitIntelEntry:
    """Normalized EPSS or KEV row ready to upsert into `vuln_exploit_intel`."""

    cve: str
    epss: float | None
    kev: bool | None
    source_date: dt.date


def _parse_iso_date(raw: Any, default: dt.date) -> dt.date:
    txt = str(raw or "").strip()
    if not txt:
        return default
    prefix = txt[:10]
    try:
        return dt.date.fromisoformat(prefix)
    except ValueError:
        return default


def _normalize_cve(raw: Any) -> str | None:
    txt = str(raw or "").strip().upper()
    if not txt or not _CVE_RE.match(txt):
        return None
    return txt


def parse_epss_payload(
    content: bytes,
    *,
    filename: str = "epss.csv",
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> list[ExploitIntelEntry]:
    """Parse FIRST EPSS CSV (with optional `#score_date` comment) or JSON payloads (FR-X-5)."""
    if not content:
        raise ValidationError(f"EPSS file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"EPSS file '{filename}' exceeds size limit")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"EPSS file '{filename}' must be valid UTF-8") from exc

    stripped = text.lstrip()
    today = dt.date.today()
    entries: dict[str, ExploitIntelEntry] = {}

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid EPSS JSON '{filename}': {exc.msg}") from exc
        if isinstance(doc, dict) and isinstance(doc.get("data"), list):
            rows_iter: list[Any] = doc["data"]
        elif isinstance(doc, list):
            rows_iter = doc
        elif isinstance(doc, dict):
            rows_iter = [{"cve": k, "epss": v} for k, v in doc.items()]
        else:
            raise ValidationError(f"Unsupported EPSS JSON structure in '{filename}'")

        for item in rows_iter:
            if not isinstance(item, dict):
                continue
            cve = _normalize_cve(item.get("cve") or item.get("cveID"))
            if cve is None:
                continue
            raw_epss = item.get("epss", item.get("score"))
            if raw_epss is None:
                continue
            try:
                epss_val = float(raw_epss)
            except (TypeError, ValueError):
                continue
            if not (0.0 <= epss_val <= 1.0):
                raise ValidationError(f"EPSS score out of [0,1] range for {cve}")
            sdate = _parse_iso_date(item.get("date") or item.get("source_date"), today)
            entries[cve] = ExploitIntelEntry(
                cve=cve, epss=round(epss_val, 5), kev=None, source_date=sdate
            )
    else:
        default_date = today
        csv_lines: list[str] = []
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                m = _SCORE_DATE_RE.search(line)
                if m:
                    default_date = _parse_iso_date(m.group(1), today)
                continue
            if line.strip():
                csv_lines.append(line)

        if len(csv_lines) < 2:
            raise ValidationError(f"EPSS CSV '{filename}' has no data rows")
        reader = csv.DictReader(io.StringIO("\n".join(csv_lines)))
        fieldnames = {f.strip().lower(): f for f in (reader.fieldnames or []) if f}
        cve_col = fieldnames.get("cve") or fieldnames.get("cveid")
        epss_col = fieldnames.get("epss") or fieldnames.get("score")
        date_col = (
            fieldnames.get("date") or fieldnames.get("score_date") or fieldnames.get("source_date")
        )
        if not cve_col or not epss_col:
            raise ValidationError(f"EPSS CSV '{filename}' missing required 'cve'/'epss' columns")

        for row in reader:
            cve = _normalize_cve(row.get(cve_col))
            if cve is None:
                continue
            try:
                epss_val = float(str(row.get(epss_col) or "").strip())
            except ValueError:
                continue
            if not (0.0 <= epss_val <= 1.0):
                raise ValidationError(f"EPSS score out of [0,1] range for {cve}")
            sdate = _parse_iso_date(row.get(date_col) if date_col else None, default_date)
            entries[cve] = ExploitIntelEntry(
                cve=cve,
                epss=round(epss_val, 5),
                kev=None,
                source_date=sdate,
            )

    if not entries:
        raise ValidationError(f"EPSS file '{filename}' contained zero valid CVE rows")
    return list(entries.values())


def parse_kev_payload(
    content: bytes,
    *,
    filename: str = "kev.json",
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> list[ExploitIntelEntry]:
    """Parse CISA KEV catalog JSON or CSV payloads (FR-X-5)."""
    if not content:
        raise ValidationError(f"KEV file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"KEV file '{filename}' exceeds size limit")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"KEV file '{filename}' must be valid UTF-8") from exc

    stripped = text.lstrip()
    today = dt.date.today()
    entries: dict[str, ExploitIntelEntry] = {}

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid KEV JSON '{filename}': {exc.msg}") from exc
        has_catalog_date = False
        catalog_date = today
        if isinstance(doc, dict):
            has_catalog_date = bool(str(doc.get("dateReleased") or "").strip())
            catalog_date = _parse_iso_date(doc.get("dateReleased"), today)
            raw_vulns = doc.get("vulnerabilities")
            vulns = raw_vulns if isinstance(raw_vulns, list) else []
        elif isinstance(doc, list):
            vulns = doc
        else:
            raise ValidationError(f"Unsupported KEV JSON structure in '{filename}'")

        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve = _normalize_cve(item.get("cveID") or item.get("cve"))
            if cve is None:
                continue
            sdate = (
                catalog_date
                if has_catalog_date
                else _parse_iso_date(item.get("dateAdded"), catalog_date)
            )
            entries[cve] = ExploitIntelEntry(cve=cve, epss=None, kev=True, source_date=sdate)
    else:
        reader = csv.DictReader(io.StringIO(text))
        fieldnames = {f.strip().lower(): f for f in (reader.fieldnames or []) if f}
        cve_col = fieldnames.get("cveid") or fieldnames.get("cve")
        date_col = (
            fieldnames.get("dateadded") or fieldnames.get("date") or fieldnames.get("source_date")
        )
        if not cve_col:
            raise ValidationError(f"KEV CSV '{filename}' missing required 'cveID'/'cve' column")
        for row in reader:
            cve = _normalize_cve(row.get(cve_col))
            if cve is None:
                continue
            sdate = _parse_iso_date(row.get(date_col) if date_col else None, today)
            entries[cve] = ExploitIntelEntry(cve=cve, epss=None, kev=True, source_date=sdate)

    if not entries:
        raise ValidationError(f"KEV file '{filename}' contained zero valid CVE rows")
    return list(entries.values())


__all__ = ["ExploitIntelEntry", "parse_epss_payload", "parse_kev_payload"]
