"""Safe parsers and normalizers for Vulnerability Context scanner/SBOM files (FR-X-1, FR-X-2).

Supports SARIF 2.x, CycloneDX (JSON/XML), SPDX (JSON), Trivy JSON, OWASP Dependency-Check
JSON, and OWASP ZAP (JSON/XML). Strictly forbids XXE/external entities and redacts text.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, cast

import defusedxml.ElementTree as DefusedET
from defusedxml import DefusedXmlException

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element  # nosec B405

from tmp.core.common.exceptions import ValidationError
from tmp.core.common.redaction import Redactor
from tmp.core.model.enums import Severity
from tmp.vuln.dedupe import (
    assign_root_cause_keys,
    extract_vuln_ids,
    normalize_cwe_list,
    normalize_file_path,
)
from tmp.vuln.models import NormalizedFinding, ParsedFindingsFile

SUPPORTED_FORMATS: frozenset[str] = frozenset(
    {
        "sarif",
        "cyclonedx",
        "spdx",
        "trivy",
        "dependency_check",
        "zap_json",
        "zap_xml",
    }
)

_FORMAT_ALIASES: dict[str, str] = {
    "zap": "zap_json",
    "depcheck": "dependency_check",
    "dependency-check": "dependency_check",
    "cdx": "cyclonedx",
}

_REDACTOR = Redactor()
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _redact_clean(value: str | None, *, strip_html: bool = False) -> str:
    if not value:
        return ""
    txt = _HTML_TAG_RE.sub(" ", value) if strip_html else value
    txt = " ".join(txt.split())
    return _REDACTOR.redact(txt).text


def _normalize_severity(raw: str | int | float | None, *, score: float | None = None) -> Severity:
    if score is not None:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        if score > 0.0:
            return Severity.LOW
        return Severity.INFO

    if raw is None:
        return Severity.INFO
    val = str(raw).strip().lower()
    if val in {"critical", "crit", "4"}:
        return Severity.CRITICAL
    if val in {"high", "error", "err", "3"} or val.startswith("high"):
        return Severity.HIGH
    if val in {"medium", "moderate", "med", "warning", "warn", "2"} or val.startswith("medium"):
        return Severity.MEDIUM
    if val in {"low", "note", "1"} or val.startswith("low"):
        return Severity.LOW
    if val in {"info", "informational", "none", "0", "unknown"}:
        return Severity.INFO
    return Severity.MEDIUM


def _slug_tool(name: str | None, fallback: str) -> str:
    clean = re.sub(r"[^a-z0-9_.-]+", "_", (name or fallback).strip().lower()).strip("_")
    return clean or fallback


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _parse_json_bytes(content: bytes, *, label: str) -> Any:
    try:
        return json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Malformed {label} JSON file") from exc


def _parse_xml_bytes(content: bytes, *, label: str) -> Element:
    try:
        return cast("Element", DefusedET.fromstring(content.decode("utf-8")))
    except (UnicodeDecodeError, DefusedXmlException, SyntaxError) as exc:
        raise ValidationError(f"Unsafe or malformed {label} XML file") from exc


def _local_tag(elem: Element) -> str:
    tag = str(elem.tag)
    if "}" in tag:
        return tag.rsplit("}", 1)[-1].lower()
    return tag.lower()


def _xml_child_text(elem: Element, tag_name: str) -> str:
    want = tag_name.lower()
    for child in elem:
        if _local_tag(child) == want and child.text:
            return child.text.strip()
    return ""


def _xml_find_all(elem: Element, tag_name: str) -> list[Element]:
    want = tag_name.lower()
    return [node for node in elem.iter() if _local_tag(node) == want]


def _parse_sarif(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    data = _parse_json_bytes(content, label="SARIF")
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValidationError("Invalid SARIF document: missing 'runs' list")

    findings: list[NormalizedFinding] = []
    tools_seen: list[str] = []

    for run_idx, run in enumerate(data["runs"]):
        if not isinstance(run, dict):
            raise ValidationError(f"Invalid SARIF run entry at index {run_idx}")
        tool_obj = _as_dict(run.get("tool"))
        driver = _as_dict(tool_obj.get("driver"))
        tool_name = _slug_tool(str(driver.get("name") or ""), "sarif")
        if tool_name not in tools_seen:
            tools_seen.append(tool_name)

        rules_list = _as_list(driver.get("rules"))
        rules_by_id: dict[str, dict[str, Any]] = {}
        for r in rules_list:
            if isinstance(r, dict) and r.get("id"):
                rules_by_id[str(r["id"])] = r

        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise ValidationError("Invalid SARIF run: 'results' must be a list")

        for res_idx, result in enumerate(results):
            if not isinstance(result, dict):
                raise ValidationError("Invalid SARIF result entry")
            rule_id = str(result.get("ruleId") or "").strip()
            rule_meta: dict[str, Any] = {}
            if rule_id and rule_id in rules_by_id:
                rule_meta = rules_by_id[rule_id]
            elif isinstance(result.get("ruleIndex"), int):
                idx = result["ruleIndex"]
                if 0 <= idx < len(rules_list) and isinstance(rules_list[idx], dict):
                    rule_meta = rules_list[idx]
                    rule_id = rule_id or str(rule_meta.get("id") or "")
            if not rule_id:
                rule_id = f"{tool_name}-rule-{res_idx}"

            props = _as_dict(rule_meta.get("properties"))
            res_props = _as_dict(result.get("properties"))
            cwe_candidates: list[str | int] = []
            for p_src in (props, res_props):
                for key in ("cwe", "cwes", "tags"):
                    val = p_src.get(key)
                    if isinstance(val, list):
                        cwe_candidates.extend(val)
                    elif isinstance(val, str):
                        cwe_candidates.append(val)
            cwes = normalize_cwe_list(cwe_candidates)

            sec_score: float | None = None
            for p_src in (res_props, props):
                raw_sec = p_src.get("security-severity")
                if raw_sec is not None:
                    try:
                        sec_score = float(raw_sec)
                        break
                    except (TypeError, ValueError):
                        pass
            sev = _normalize_severity(result.get("level"), score=sec_score)

            msg_obj = _as_dict(result.get("message"))
            short_desc_obj = _as_dict(rule_meta.get("shortDescription"))
            short_desc = short_desc_obj.get("text") or ""
            title = _redact_clean(str(short_desc or msg_obj.get("text") or rule_id))[:240]
            desc = _redact_clean(str(msg_obj.get("text") or short_desc or ""))

            locs = _as_list(result.get("locations"))
            loc_dict: dict[str, Any] = {"file": filename, "line": 1}
            snippet_txt = ""
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation")
                if isinstance(phys, dict):
                    art = _as_dict(phys.get("artifactLocation"))
                    reg = _as_dict(phys.get("region"))
                    norm_uri = normalize_file_path(str(art.get("uri") or "")) or filename
                    start_line = int(reg.get("startLine") or 1)
                    loc_dict = {"file": norm_uri, "line": start_line}
                    if isinstance(reg.get("endLine"), int):
                        loc_dict["end_line"] = reg["endLine"]
                    snip = _as_dict(reg.get("snippet"))
                    snippet_txt = _redact_clean(str(snip.get("text") or ""))[:240]

            cves = extract_vuln_ids(rule_id, title, desc)
            findings.append(
                NormalizedFinding(
                    tool=tool_name,
                    source_format="sarif",
                    rule_id=rule_id,
                    cwe=cwes,
                    title=title,
                    description=desc,
                    severity=sev,
                    location=loc_dict,
                    evidence={
                        "kind": "scanner_sarif",
                        "ref": f"{filename}#runs[{run_idx}].results[{res_idx}]",
                        "sha256": sha256,
                        "snippet": snippet_txt,
                    },
                    raw={
                        "ruleId": rule_id,
                        "level": result.get("level"),
                        "location": loc_dict,
                    },
                    cve_ids=cves,
                )
            )

    primary_tool = tools_seen[0] if len(tools_seen) == 1 else "sarif"
    return ParsedFindingsFile(
        format="sarif",
        tool=primary_tool,
        sha256=sha256,
        findings=findings,
    )


def _cdx_component_coords(comp: dict[str, Any] | None) -> tuple[str, str, str]:
    if not comp:
        return "unknown", "", ""
    name = str(comp.get("name") or "").strip()
    group = str(comp.get("group") or "").strip()
    full_name = (
        f"{group}:{name}" if group and name and ":" not in name else (name or group or "unknown")
    )
    version = str(comp.get("version") or "").strip()
    purl = str(comp.get("purl") or "").strip()
    return full_name, version, purl


def _cdx_rating_to_sev(ratings: list[Any]) -> Severity:
    best_sev = Severity.MEDIUM
    order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    saw_rating = False
    for r in ratings:
        if not isinstance(r, dict):
            continue
        saw_rating = True
        score_raw = r.get("score")
        score_val: float | None = None
        if score_raw is not None:
            try:
                score_val = float(score_raw)
            except (TypeError, ValueError):
                score_val = None
        cand = _normalize_severity(r.get("severity"), score=score_val)
        if order[cand] > order[best_sev] or best_sev == Severity.MEDIUM:
            best_sev = cand
    return best_sev if saw_rating else Severity.MEDIUM


def _parse_cyclonedx(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    stripped = content.lstrip()
    if stripped.startswith(b"<"):
        return _parse_cyclonedx_xml(filename=filename, content=content, sha256=sha256)

    data = _parse_json_bytes(content, label="CycloneDX")
    if (
        not isinstance(data, dict)
        or data.get("bomFormat") != "CycloneDX"
        or not isinstance(data.get("components"), list)
    ):
        raise ValidationError(
            "Invalid CycloneDX JSON: missing bomFormat='CycloneDX' or 'components'"
        )

    comp_map: dict[str, dict[str, Any]] = {}
    for comp in data.get("components") or []:
        if isinstance(comp, dict):
            ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "")
            if ref:
                comp_map[ref] = comp

    vulns = data.get("vulnerabilities") or []
    if not isinstance(vulns, list):
        raise ValidationError("Invalid CycloneDX JSON: 'vulnerabilities' must be a list")

    findings: list[NormalizedFinding] = []
    for v_idx, v in enumerate(vulns):
        if not isinstance(v, dict) or not v.get("id"):
            raise ValidationError("Invalid CycloneDX vulnerability entry")
        vuln_id = str(v["id"]).strip()
        cwes = normalize_cwe_list(_as_list(v.get("cwes")))
        sev = _cdx_rating_to_sev(_as_list(v.get("ratings")))
        desc = _redact_clean(str(v.get("description") or v.get("detail") or ""))
        affects = _as_list(v.get("affects"))
        targets = [str(a.get("ref") or "") for a in affects if isinstance(a, dict) and a.get("ref")]
        if not targets:
            targets = [""]

        for ref_key in targets:
            pkg_name, ver, purl = _cdx_component_coords(comp_map.get(ref_key))
            if pkg_name == "unknown" and ref_key:
                pkg_name = ref_key
            loc: dict[str, Any] = {"package": pkg_name, "version": ver}
            if purl:
                loc["purl"] = purl
            cves = extract_vuln_ids(vuln_id, desc) or [vuln_id.upper()]
            findings.append(
                NormalizedFinding(
                    tool="cyclonedx",
                    source_format="cyclonedx",
                    rule_id=vuln_id,
                    cwe=cwes,
                    title=f"{vuln_id} in {pkg_name} {ver}".strip()[:240],
                    description=desc,
                    severity=sev,
                    location=loc,
                    evidence={
                        "kind": "sbom_cyclonedx",
                        "ref": f"{filename}#vulnerabilities[{v_idx}]",
                        "sha256": sha256,
                    },
                    raw={"id": vuln_id, "affects": ref_key, "location": loc},
                    cve_ids=cves,
                )
            )

    return ParsedFindingsFile(
        format="cyclonedx", tool="cyclonedx", sha256=sha256, findings=findings
    )


def _parse_cyclonedx_xml(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    root = _parse_xml_bytes(content, label="CycloneDX")
    if _local_tag(root) != "bom":
        raise ValidationError("Invalid CycloneDX XML: root element must be <bom>")

    comp_map: dict[str, dict[str, str]] = {}
    for comp in _xml_find_all(root, "component"):
        bom_ref = str(comp.attrib.get("bom-ref") or "").strip()
        name = _xml_child_text(comp, "name")
        version = _xml_child_text(comp, "version")
        purl = _xml_child_text(comp, "purl")
        key = bom_ref or purl or name
        if key:
            comp_map[key] = {"name": name or "unknown", "version": version, "purl": purl}

    findings: list[NormalizedFinding] = []
    for v_idx, v in enumerate(_xml_find_all(root, "vulnerability")):
        vuln_id = _xml_child_text(v, "id")
        if not vuln_id:
            raise ValidationError("Invalid CycloneDX XML vulnerability missing <id>")
        cwe_vals: list[str | int] = [
            c.text.strip() for c in _xml_find_all(v, "cwe") if c.text and c.text.strip()
        ]
        cwes = normalize_cwe_list(cwe_vals)
        ratings = _xml_find_all(v, "rating")
        rating_dicts: list[dict[str, Any]] = []
        for r in ratings:
            rating_dicts.append(
                {
                    "severity": _xml_child_text(r, "severity"),
                    "score": _xml_child_text(r, "score") or None,
                }
            )
        sev = _cdx_rating_to_sev(rating_dicts)
        desc = _redact_clean(_xml_child_text(v, "description") or _xml_child_text(v, "detail"))

        ref_nodes = _xml_find_all(v, "ref")
        refs = [rn.text.strip() for rn in ref_nodes if rn.text and rn.text.strip()] or [""]
        for ref_key in refs:
            cinfo = comp_map.get(ref_key) or {
                "name": ref_key or "unknown",
                "version": "",
                "purl": "",
            }
            loc: dict[str, Any] = {"package": cinfo["name"], "version": cinfo["version"]}
            if cinfo["purl"]:
                loc["purl"] = cinfo["purl"]
            findings.append(
                NormalizedFinding(
                    tool="cyclonedx",
                    source_format="cyclonedx",
                    rule_id=vuln_id,
                    cwe=cwes,
                    title=f"{vuln_id} in {cinfo['name']} {cinfo['version']}".strip()[:240],
                    description=desc,
                    severity=sev,
                    location=loc,
                    evidence={
                        "kind": "sbom_cyclonedx_xml",
                        "ref": f"{filename}#vulnerability[{v_idx}]",
                        "sha256": sha256,
                    },
                    raw={"id": vuln_id, "ref": ref_key, "location": loc},
                    cve_ids=extract_vuln_ids(vuln_id, desc) or [vuln_id.upper()],
                )
            )

    return ParsedFindingsFile(
        format="cyclonedx", tool="cyclonedx", sha256=sha256, findings=findings
    )


def _parse_spdx(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    data = _parse_json_bytes(content, label="SPDX")
    if (
        not isinstance(data, dict)
        or not str(data.get("spdxVersion") or "").startswith("SPDX-")
        or not isinstance(data.get("packages"), list)
    ):
        raise ValidationError("Invalid SPDX JSON: missing 'spdxVersion' or 'packages' list")

    findings: list[NormalizedFinding] = []
    for p_idx, pkg in enumerate(data["packages"]):
        if not isinstance(pkg, dict) or not pkg.get("name"):
            raise ValidationError("Invalid SPDX package entry")
        pkg_name = str(pkg["name"]).strip()
        version = str(pkg.get("versionInfo") or "").strip()
        purl = ""
        security_texts: list[str] = []

        for ref in pkg.get("externalRefs") or []:
            if not isinstance(ref, dict):
                continue
            rtype = str(ref.get("referenceType") or "").lower()
            loc_str = str(ref.get("referenceLocator") or "").strip()
            if rtype == "purl" and loc_str:
                purl = loc_str
            if str(ref.get("referenceCategory") or "").upper() == "SECURITY" and loc_str:
                security_texts.append(loc_str)

        ann_texts: list[str] = []
        for ann in pkg.get("annotations") or []:
            if isinstance(ann, dict) and ann.get("comment"):
                ann_texts.append(str(ann["comment"]))

        combined = " ".join(security_texts + ann_texts)
        cves = extract_vuln_ids(combined)
        cwes = normalize_cwe_list([combined])
        loc: dict[str, Any] = {"package": pkg_name, "version": version}
        if purl:
            loc["purl"] = purl

        sev = Severity.MEDIUM
        lower_comb = combined.lower()
        for label in ("critical", "high", "medium", "low"):
            if label in lower_comb:
                sev = _normalize_severity(label)
                break

        for cve in cves:
            desc = _redact_clean(combined)
            findings.append(
                NormalizedFinding(
                    tool="spdx",
                    source_format="spdx",
                    rule_id=cve,
                    cwe=cwes,
                    title=f"{cve} in {pkg_name} {version}".strip()[:240],
                    description=desc,
                    severity=sev,
                    location=loc,
                    evidence={
                        "kind": "sbom_spdx",
                        "ref": f"{filename}#packages[{p_idx}]",
                        "sha256": sha256,
                    },
                    raw={"cve": cve, "package": pkg_name, "version": version, "purl": purl},
                    cve_ids=[cve],
                )
            )

    return ParsedFindingsFile(format="spdx", tool="spdx", sha256=sha256, findings=findings)


def _parse_trivy(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    data = _parse_json_bytes(content, label="Trivy")
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValidationError("Invalid Trivy JSON: missing 'Results' list")

    findings: list[NormalizedFinding] = []
    for r_idx, res in enumerate(data["Results"]):
        if not isinstance(res, dict):
            raise ValidationError("Invalid Trivy result block")
        target = normalize_file_path(str(res.get("Target") or "")) or filename

        for v_idx, v in enumerate(res.get("Vulnerabilities") or []):
            if not isinstance(v, dict) or not v.get("VulnerabilityID"):
                continue
            vid = str(v["VulnerabilityID"]).strip()
            pkg_id = _as_dict(v.get("PkgIdentifier"))
            purl = str(pkg_id.get("PURL") or v.get("PkgID") or "").strip()
            pkg_name = str(v.get("PkgName") or "unknown").strip()
            installed = str(v.get("InstalledVersion") or "").strip()
            loc: dict[str, Any] = {
                "package": pkg_name,
                "version": installed,
                "file": target,
            }
            if v.get("FixedVersion"):
                loc["fixed_version"] = str(v["FixedVersion"]).strip()
            if purl.startswith("pkg:"):
                loc["purl"] = purl

            cwes = normalize_cwe_list(v.get("CweIDs") if isinstance(v.get("CweIDs"), list) else [])
            sev = _normalize_severity(v.get("Severity"))
            desc = _redact_clean(str(v.get("Description") or v.get("Title") or ""))
            title = _redact_clean(str(v.get("Title") or f"{vid} in {pkg_name}"))[:240]
            findings.append(
                NormalizedFinding(
                    tool="trivy",
                    source_format="trivy",
                    rule_id=vid,
                    cwe=cwes,
                    title=title,
                    description=desc,
                    severity=sev,
                    location=loc,
                    evidence={
                        "kind": "trivy_vuln",
                        "ref": f"{filename}#Results[{r_idx}].Vulnerabilities[{v_idx}]",
                        "sha256": sha256,
                    },
                    raw={"VulnerabilityID": vid, "PkgName": pkg_name, "location": loc},
                    cve_ids=extract_vuln_ids(vid, desc) or [vid.upper()],
                )
            )

        for m_idx, mc in enumerate(res.get("Misconfigurations") or []):
            if not isinstance(mc, dict) or not mc.get("ID"):
                continue
            mid = str(mc["ID"]).strip()
            cause = _as_dict(mc.get("CauseMetadata"))
            line = int(cause.get("StartLine") or 1)
            resource = str(cause.get("Resource") or target).strip()
            loc_mc: dict[str, Any] = {"resource": resource, "file": target, "line": line}
            sev = _normalize_severity(mc.get("Severity"))
            desc = _redact_clean(str(mc.get("Description") or mc.get("Message") or ""))
            title = _redact_clean(str(mc.get("Title") or mid))[:240]
            findings.append(
                NormalizedFinding(
                    tool="trivy",
                    source_format="trivy",
                    rule_id=mid,
                    cwe=normalize_cwe_list([str(mc.get("Title") or ""), desc]),
                    title=title,
                    description=desc,
                    severity=sev,
                    location=loc_mc,
                    evidence={
                        "kind": "trivy_misconfig",
                        "ref": f"{filename}#Results[{r_idx}].Misconfigurations[{m_idx}]",
                        "sha256": sha256,
                    },
                    raw={"ID": mid, "location": loc_mc},
                    cve_ids=[],
                )
            )

        for s_idx, sec in enumerate(res.get("Secrets") or []):
            if not isinstance(sec, dict) or not sec.get("RuleID"):
                continue
            rid = str(sec["RuleID"]).strip()
            line = int(sec.get("StartLine") or 1)
            loc_sec = {"file": target, "line": line}
            findings.append(
                NormalizedFinding(
                    tool="trivy",
                    source_format="trivy",
                    rule_id=rid,
                    cwe=["CWE-798"],
                    title=_redact_clean(str(sec.get("Title") or rid))[:240],
                    description="Hardcoded secret candidate detected (redacted).",
                    severity=_normalize_severity(sec.get("Severity") or "HIGH"),
                    location=loc_sec,
                    evidence={
                        "kind": "trivy_secret",
                        "ref": f"{filename}#Results[{r_idx}].Secrets[{s_idx}]",
                        "sha256": sha256,
                    },
                    raw={"RuleID": rid, "location": loc_sec},
                    cve_ids=[],
                )
            )

    return ParsedFindingsFile(format="trivy", tool="trivy", sha256=sha256, findings=findings)


def _parse_dependency_check(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    data = _parse_json_bytes(content, label="Dependency-Check")
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        raise ValidationError("Invalid Dependency-Check JSON: missing 'dependencies' list")

    findings: list[NormalizedFinding] = []
    for d_idx, dep in enumerate(data["dependencies"]):
        if not isinstance(dep, dict):
            continue
        file_name = str(dep.get("fileName") or "").strip()
        file_path = normalize_file_path(str(dep.get("filePath") or ""))
        pkgs = _as_list(dep.get("packages"))
        purl = ""
        for p in pkgs:
            if isinstance(p, dict) and str(p.get("id") or "").startswith("pkg:"):
                purl = str(p["id"]).strip()
                break

        for v_idx, v in enumerate(dep.get("vulnerabilities") or []):
            if not isinstance(v, dict) or not v.get("name"):
                continue
            vid = str(v["name"]).strip()
            cvss3 = _as_dict(v.get("cvssv3"))
            score_raw = cvss3.get("baseScore")
            score_val = float(score_raw) if isinstance(score_raw, (int, float)) else None
            sev = _normalize_severity(v.get("severity"), score=score_val)
            cwes = normalize_cwe_list(v.get("cwes") if isinstance(v.get("cwes"), list) else [])
            desc = _redact_clean(str(v.get("description") or ""))
            loc: dict[str, Any] = {
                "package": file_name or "unknown",
                "version": "",
                "file": file_path or file_name,
            }
            if purl:
                loc["purl"] = purl

            findings.append(
                NormalizedFinding(
                    tool="dependency_check",
                    source_format="dependency_check",
                    rule_id=vid,
                    cwe=cwes,
                    title=f"{vid} in {file_name or 'dependency'}"[:240],
                    description=desc,
                    severity=sev,
                    location=loc,
                    evidence={
                        "kind": "dependency_check",
                        "ref": f"{filename}#dependencies[{d_idx}].vulnerabilities[{v_idx}]",
                        "sha256": sha256,
                    },
                    raw={"name": vid, "fileName": file_name, "location": loc},
                    cve_ids=extract_vuln_ids(vid, desc) or [vid.upper()],
                )
            )

    return ParsedFindingsFile(
        format="dependency_check", tool="dependency_check", sha256=sha256, findings=findings
    )


def _parse_zap_json(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    data = _parse_json_bytes(content, label="OWASP ZAP")
    if not isinstance(data, dict) or "site" not in data:
        raise ValidationError("Invalid OWASP ZAP JSON: missing 'site'")

    raw_sites = data["site"]
    sites = (
        raw_sites
        if isinstance(raw_sites, list)
        else ([raw_sites] if isinstance(raw_sites, dict) else None)
    )
    if sites is None:
        raise ValidationError("Invalid OWASP ZAP JSON: invalid 'site' structure")

    findings: list[NormalizedFinding] = []
    for s_idx, site in enumerate(sites):
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or "").strip()
        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            continue
        for a_idx, alert in enumerate(alerts):
            if not isinstance(alert, dict):
                continue
            plugin_id = str(
                alert.get("pluginid") or alert.get("alertRef") or f"zap-{a_idx}"
            ).strip()
            title = _redact_clean(str(alert.get("alert") or alert.get("name") or plugin_id))[:240]
            desc = _redact_clean(str(alert.get("desc") or ""), strip_html=True)
            cwes = normalize_cwe_list([str(alert.get("cweid") or "")])
            sev = _normalize_severity(alert.get("riskcode") or alert.get("riskdesc"))
            instances = alert.get("instances") if isinstance(alert.get("instances"), list) else []
            if not instances:
                instances = [{"uri": site_name or "/", "method": "GET", "param": ""}]

            for i_idx, inst in enumerate(instances):
                if not isinstance(inst, dict):
                    continue
                uri = str(inst.get("uri") or site_name or "/").strip()
                method = str(inst.get("method") or "GET").strip().upper()
                param = str(inst.get("param") or "").strip()
                loc: dict[str, Any] = {"url": uri, "method": method}
                if param:
                    loc["param"] = param
                findings.append(
                    NormalizedFinding(
                        tool="owasp_zap",
                        source_format="zap_json",
                        rule_id=plugin_id,
                        cwe=cwes,
                        title=title,
                        description=desc,
                        severity=sev,
                        location=loc,
                        evidence={
                            "kind": "zap_dast",
                            "ref": f"{filename}#site[{s_idx}].alerts[{a_idx}].instances[{i_idx}]",
                            "sha256": sha256,
                            "snippet": _redact_clean(str(inst.get("evidence") or ""))[:160],
                        },
                        raw={"pluginid": plugin_id, "location": loc},
                        cve_ids=extract_vuln_ids(title, desc),
                    )
                )

    return ParsedFindingsFile(format="zap_json", tool="owasp_zap", sha256=sha256, findings=findings)


def _parse_zap_xml(*, filename: str, content: bytes, sha256: str) -> ParsedFindingsFile:
    root = _parse_xml_bytes(content, label="OWASP ZAP")
    if _local_tag(root) != "owaspzapreport":
        raise ValidationError("Invalid OWASP ZAP XML: root element must be <OWASPZAPReport>")

    findings: list[NormalizedFinding] = []
    for s_idx, site in enumerate(_xml_find_all(root, "site")):
        site_name = str(site.attrib.get("name") or "").strip()
        for a_idx, alert in enumerate(_xml_find_all(site, "alertitem")):
            plugin_id = _xml_child_text(alert, "pluginid") or f"zap-{a_idx}"
            title = _redact_clean(
                _xml_child_text(alert, "alert") or _xml_child_text(alert, "name") or plugin_id
            )[:240]
            desc = _redact_clean(_xml_child_text(alert, "desc"), strip_html=True)
            cwes = normalize_cwe_list([_xml_child_text(alert, "cweid")])
            sev = _normalize_severity(
                _xml_child_text(alert, "riskcode") or _xml_child_text(alert, "riskdesc")
            )
            instances = _xml_find_all(alert, "instance")
            if not instances:
                loc_default = {"url": site_name or "/", "method": "GET"}
                findings.append(
                    NormalizedFinding(
                        tool="owasp_zap",
                        source_format="zap_xml",
                        rule_id=plugin_id,
                        cwe=cwes,
                        title=title,
                        description=desc,
                        severity=sev,
                        location=loc_default,
                        evidence={
                            "kind": "zap_dast_xml",
                            "ref": f"{filename}#site[{s_idx}].alertitem[{a_idx}]",
                            "sha256": sha256,
                        },
                        raw={"pluginid": plugin_id, "location": loc_default},
                        cve_ids=extract_vuln_ids(title, desc),
                    )
                )
                continue

            for i_idx, inst in enumerate(instances):
                uri = _xml_child_text(inst, "uri") or site_name or "/"
                method = (_xml_child_text(inst, "method") or "GET").upper()
                param = _xml_child_text(inst, "param")
                loc: dict[str, Any] = {"url": uri, "method": method}
                if param:
                    loc["param"] = param
                findings.append(
                    NormalizedFinding(
                        tool="owasp_zap",
                        source_format="zap_xml",
                        rule_id=plugin_id,
                        cwe=cwes,
                        title=title,
                        description=desc,
                        severity=sev,
                        location=loc,
                        evidence={
                            "kind": "zap_dast_xml",
                            "ref": f"{filename}#site[{s_idx}].alertitem[{a_idx}].instance[{i_idx}]",
                            "sha256": sha256,
                        },
                        raw={"pluginid": plugin_id, "location": loc},
                        cve_ids=extract_vuln_ids(title, desc),
                    )
                )

    return ParsedFindingsFile(format="zap_xml", tool="owasp_zap", sha256=sha256, findings=findings)


def detect_finding_format(
    *,
    filename: str,
    content: bytes,
    format_hint: str | None = None,
) -> str:
    """Detect normalized finding file format from hint, XML tags, or JSON keys (FR-X-1)."""
    if format_hint and format_hint.strip():
        hint = _FORMAT_ALIASES.get(format_hint.strip().lower(), format_hint.strip().lower())
        if hint not in SUPPORTED_FORMATS:
            raise ValidationError(f"Unsupported finding file format '{format_hint}'")
        return hint

    stripped = content.lstrip()
    if stripped.startswith(b"<"):
        root = _parse_xml_bytes(content, label="XML")
        tag = _local_tag(root)
        if tag == "owaspzapreport":
            return "zap_xml"
        if tag == "bom":
            return "cyclonedx"
        raise ValidationError(f"Unsupported XML scanner report root element <{root.tag}>")

    data = _parse_json_bytes(content, label=filename or "findings")
    if not isinstance(data, dict):
        raise ValidationError("Findings file JSON root must be an object")
    if "runs" in data:
        return "sarif"
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if str(data.get("spdxVersion") or "").startswith("SPDX-"):
        return "spdx"
    if "Results" in data and ("SchemaVersion" in data or "ArtifactName" in data):
        return "trivy"
    if "dependencies" in data and ("reportSchema" in data or "projectInfo" in data):
        return "dependency_check"
    if "site" in data and ("@version" in data or "alerts" in json.dumps(data.get("site"))):
        return "zap_json"
    raise ValidationError(f"Unrecognized finding report schema in '{filename}'")


def parse_findings_file(
    *,
    filename: str,
    content: bytes,
    format_hint: str | None = None,
    tool_override: str | None = None,
    max_bytes: int = 100 * 1024 * 1024,
) -> ParsedFindingsFile:
    """Validate, parse, normalize, fingerprint, and group findings from raw bytes (FR-X-1..3)."""
    if not content or not content.strip():
        raise ValidationError(f"Finding file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"Finding file '{filename}' exceeds size limit of {max_bytes} bytes")

    sha256 = hashlib.sha256(content).hexdigest()
    fmt = detect_finding_format(filename=filename, content=content, format_hint=format_hint)

    parsers = {
        "sarif": _parse_sarif,
        "cyclonedx": _parse_cyclonedx,
        "spdx": _parse_spdx,
        "trivy": _parse_trivy,
        "dependency_check": _parse_dependency_check,
        "zap_json": _parse_zap_json,
        "zap_xml": _parse_zap_xml,
    }
    parsed = parsers[fmt](filename=filename, content=content, sha256=sha256)

    clean_findings = parsed.findings
    if tool_override and tool_override.strip():
        ov = _slug_tool(tool_override, parsed.tool)
        from dataclasses import replace

        clean_findings = [replace(f, tool=ov) for f in clean_findings]
        tool_name = ov
    else:
        tool_name = parsed.tool

    grouped = assign_root_cause_keys(clean_findings)
    return ParsedFindingsFile(
        format=parsed.format,
        tool=tool_name,
        sha256=sha256,
        findings=grouped,
    )
