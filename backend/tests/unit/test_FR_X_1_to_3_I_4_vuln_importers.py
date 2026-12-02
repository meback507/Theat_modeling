"""Step 27 unit tests: Vulnerability Context importers, normalization, grouping, CLI.

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import httpx
import pytest

from tmp.cli.main import main as cli_main
from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import Severity
from tmp.vuln.dedupe import assign_root_cause_keys, compute_finding_fingerprint
from tmp.vuln.parsers import parse_findings_file


def _sarif_semgrep_bytes() -> bytes:
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "java.lang.security.sqli",
                                "shortDescription": {"text": "SQL injection via concatenation"},
                                "properties": {
                                    "tags": ["security", "external/cwe/cwe-89"],
                                    "security-severity": "9.1",
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "java.lang.security.sqli",
                        "level": "error",
                        "message": {"text": "Untrusted query string passed to executeQuery."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/orders/OrderRepo.java"},
                                    "region": {
                                        "startLine": 88,
                                        "endLine": 88,
                                        "snippet": {"text": "stmt.executeQuery(sql);"},
                                    },
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _sarif_codeql_bytes() -> bytes:
    payload = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "java/sql-injection",
                                "shortDescription": {
                                    "text": "Query built from user-controlled source"
                                },
                                "properties": {"cwe": ["CWE-89"], "security-severity": "8.6"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "java/sql-injection",
                        "ruleIndex": 0,
                        "level": "error",
                        "message": {"text": "User input flows to SQL sink without binding."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./src/orders/OrderRepo.java"},
                                    "region": {"startLine": 89},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _cyclonedx_json_bytes() -> bytes:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "type": "library",
                "name": "log4j-core",
                "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2021-44228",
                "cwes": [917, 502],
                "ratings": [{"severity": "critical", "score": 10.0}],
                "description": "Remote JNDI lookup RCE in Log4j2.",
                "affects": [{"ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _cyclonedx_xml_bytes() -> bytes:
    return (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
        b"<components>"
        b'<component type="library" bom-ref="comp-1">'
        b"<name>lodash</name><version>4.17.20</version>"
        b"<purl>pkg:npm/lodash@4.17.20</purl>"
        b"</component>"
        b"</components>"
        b"<vulnerabilities>"
        b"<vulnerability>"
        b"<id>CVE-2021-23337</id>"
        b"<cwes><cwe>94</cwe></cwes>"
        b"<ratings><rating><severity>high</severity></rating></ratings>"
        b"<description>Command injection via template.</description>"
        b"<affects><target><ref>comp-1</ref></target></affects>"
        b"</vulnerability>"
        b"</vulnerabilities>"
        b"</bom>"
    )


def _spdx_json_bytes() -> bytes:
    payload = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "checkout-sbom",
        "packages": [
            {
                "SPDXID": "SPDXRef-Pkg-log4j",
                "name": "log4j-core",
                "versionInfo": "2.14.1",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    },
                    {
                        "referenceCategory": "SECURITY",
                        "referenceType": "advisory",
                        "referenceLocator": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    },
                ],
                "annotations": [
                    {
                        "annotationType": "REVIEW",
                        "comment": "CVE-2021-44228 CWE-917 critical remote code execution",
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _trivy_json_bytes() -> bytes:
    payload = {
        "SchemaVersion": 2,
        "ArtifactName": "checkout-service",
        "Results": [
            {
                "Target": "pom.xml",
                "Class": "lang-pkgs",
                "Type": "pom",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-44228",
                        "PkgName": "org.apache.logging.log4j:log4j-core",
                        "InstalledVersion": "2.14.1",
                        "FixedVersion": "2.17.1",
                        "Severity": "CRITICAL",
                        "CweIDs": ["CWE-917", "CWE-502"],
                        "Title": "Log4j2 JNDI injection",
                        "Description": "Apache Log4j2 JNDI features allow RCE.",
                        "PkgIdentifier": {
                            "PURL": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
                        },
                    }
                ],
            },
            {
                "Target": "infra/main.tf",
                "Class": "config",
                "Type": "terraform",
                "Misconfigurations": [
                    {
                        "ID": "AVD-AWS-0086",
                        "Title": "S3 bucket allows public read ACL",
                        "Description": "Bucket ACL allows public access.",
                        "Severity": "HIGH",
                        "PrimaryURL": "https://avd.aquasec.com/misconfig/avd-aws-0086",
                        "CauseMetadata": {"StartLine": 14, "Resource": "aws_s3_bucket.uploads"},
                    }
                ],
            },
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _dependency_check_json_bytes() -> bytes:
    payload = {
        "reportSchema": "1.1",
        "projectInfo": {"name": "checkout"},
        "dependencies": [
            {
                "fileName": "log4j-core-2.14.1.jar",
                "filePath": "/app/lib/log4j-core-2.14.1.jar",
                "packages": [{"id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
                "vulnerabilities": [
                    {
                        "name": "CVE-2021-44228",
                        "severity": "CRITICAL",
                        "cwes": ["CWE-917"],
                        "description": "Improper input validation allows JNDI injection.",
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _zap_json_bytes() -> bytes:
    payload = {
        "@version": "2.14.0",
        "site": [
            {
                "@name": "https://checkout.example.com",
                "alerts": [
                    {
                        "pluginid": "40012",
                        "alert": "Cross Site Scripting (Reflected)",
                        "riskcode": "3",
                        "riskdesc": "High (Medium)",
                        "cweid": "79",
                        "desc": "<p>Reflected XSS on search query.</p>",
                        "instances": [
                            {
                                "uri": "https://checkout.example.com/search?q=test",
                                "method": "GET",
                                "param": "q",
                                "evidence": "<script>alert(1)</script>",
                            }
                        ],
                    }
                ],
            }
        ],
    }
    return json.dumps(payload).encode("utf-8")


def _zap_xml_bytes() -> bytes:
    return (
        b'<?xml version="1.0"?>'
        b'<OWASPZAPReport version="2.14.0">'
        b'<site name="https://checkout.example.com">'
        b"<alerts><alertitem>"
        b"<pluginid>40012</pluginid>"
        b"<alert>Cross Site Scripting (Reflected)</alert>"
        b"<riskcode>3</riskcode>"
        b"<cweid>79</cweid>"
        b"<desc>Reflected XSS on search endpoint</desc>"
        b"<instances><instance>"
        b"<uri>https://checkout.example.com/search?q=other</uri>"
        b"<method>GET</method>"
        b"<param>q</param>"
        b"</instance></instances>"
        b"</alertitem></alerts></site></OWASPZAPReport>"
    )


def test_FR_X_1_X_2_parse_all_supported_formats_normalized() -> None:
    """FR-X-1, FR-X-2: All 7 formats parse into evidence-backed normalized Findings."""
    cases = [
        ("semgrep.sarif", _sarif_semgrep_bytes(), None, "sarif", Severity.CRITICAL, "CWE-89"),
        ("codeql.sarif", _sarif_codeql_bytes(), "sarif", "sarif", Severity.HIGH, "CWE-89"),
        ("sbom.cdx.json", _cyclonedx_json_bytes(), None, "cyclonedx", Severity.CRITICAL, "CWE-917"),
        ("sbom.cdx.xml", _cyclonedx_xml_bytes(), "cyclonedx", "cyclonedx", Severity.HIGH, "CWE-94"),
        ("sbom.spdx.json", _spdx_json_bytes(), None, "spdx", Severity.CRITICAL, "CWE-917"),
        ("trivy.json", _trivy_json_bytes(), None, "trivy", Severity.CRITICAL, "CWE-917"),
        (
            "dependency-check-report.json",
            _dependency_check_json_bytes(),
            None,
            "dependency_check",
            Severity.CRITICAL,
            "CWE-917",
        ),
        ("zap-report.json", _zap_json_bytes(), None, "zap_json", Severity.HIGH, "CWE-79"),
        ("zap-report.xml", _zap_xml_bytes(), None, "zap_xml", Severity.HIGH, "CWE-79"),
    ]
    for filename, payload, fmt_hint, expected_fmt, expected_sev, expected_cwe in cases:
        res = parse_findings_file(filename=filename, content=payload, format_hint=fmt_hint)
        assert res.format == expected_fmt
        assert len(res.sha256) == 64
        assert len(res.findings) >= 1
        first = res.findings[0]
        assert first.tool
        assert first.rule_id
        assert expected_cwe in first.cwe
        assert first.severity == expected_sev
        assert first.location
        assert first.evidence["ref"]
        assert first.fingerprint == compute_finding_fingerprint(first)


def test_FR_X_3_cross_tool_duplicates_group_into_single_root_cause() -> None:
    """FR-X-3: Trivy, CycloneDX, Dependency-Check, Semgrep/CodeQL, ZAP JSON/XML group cleanly."""
    cdx = parse_findings_file(filename="sbom.cdx.json", content=_cyclonedx_json_bytes()).findings
    trivy = parse_findings_file(filename="trivy.json", content=_trivy_json_bytes()).findings
    depcheck = parse_findings_file(
        filename="depcheck.json", content=_dependency_check_json_bytes()
    ).findings
    spdx = parse_findings_file(filename="sbom.spdx.json", content=_spdx_json_bytes()).findings

    grouped_deps = assign_root_cause_keys([cdx[0], trivy[0], depcheck[0], spdx[0]])
    assert len({f.root_cause_key for f in grouped_deps}) == 1
    assert len({f.fingerprint for f in grouped_deps}) >= 3

    semgrep = parse_findings_file(filename="semgrep.sarif", content=_sarif_semgrep_bytes()).findings
    codeql = parse_findings_file(filename="codeql.sarif", content=_sarif_codeql_bytes()).findings
    grouped_sast = assign_root_cause_keys(semgrep + codeql)
    assert len({f.root_cause_key for f in grouped_sast}) == 1

    zap_j = parse_findings_file(filename="zap.json", content=_zap_json_bytes()).findings
    zap_x = parse_findings_file(filename="zap.xml", content=_zap_xml_bytes()).findings
    grouped_dast = assign_root_cause_keys(zap_j + zap_x)
    assert len({f.root_cause_key for f in grouped_dast}) == 1

    # Unrelated CWE/rule or distant line does NOT falsely collapse with SQLi line 88
    assert grouped_deps[0].root_cause_key != grouped_sast[0].root_cause_key
    assert trivy[1].root_cause_key != trivy[0].root_cause_key


def test_FR_X_1_malformed_and_xxe_files_rejected_cleanly() -> None:
    """FR-X-1: Empty, corrupt JSON/XML, XXE bombs, wrong schemas & oversize inputs rejected."""
    xxe_zap = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<OWASPZAPReport><site><alerts><alertitem><name>&xxe;</name>"
        b"</alertitem></alerts></site></OWASPZAPReport>"
    )
    bad_inputs: list[tuple[str, bytes, str | None]] = [
        ("empty.sarif", b"", None),
        ("broken.json", b"{not json", None),
        ("sarif_no_runs.sarif", b'{"version":"2.1.0","runs":"nope"}', "sarif"),
        ("trivy_bad.json", b'{"SchemaVersion": 2}', "trivy"),
        ("cdx_bad.json", b'{"bomFormat": "CycloneDX"}', "cyclonedx"),
        ("spdx_bad.json", b'{"spdxVersion": "SPDX-2.3"}', "spdx"),
        ("depcheck_bad.json", b'{"projectInfo": {}}', "dependency_check"),
        ("xxe.xml", xxe_zap, None),
        ("unknown.xml", b"<root><hello/></root>", None),
    ]
    for fname, body, hint in bad_inputs:
        with pytest.raises(ValidationError):
            parse_findings_file(filename=fname, content=body, format_hint=hint)

    with pytest.raises(ValidationError):
        parse_findings_file(
            filename="huge.sarif",
            content=_sarif_semgrep_bytes(),
            max_bytes=64,
        )


def test_FR_I_4_cli_findings_import_sends_multipart_to_vuln_api(tmp_path: Path) -> None:
    """FR-I-4: `tmp findings import --snapshot S FILE...` calls `/api/v1/vuln/imports`."""
    f1 = tmp_path / "trivy.json"
    f2 = tmp_path / "sbom.cdx.json"
    f1.write_bytes(_trivy_json_bytes())
    f2.write_bytes(_cyclonedx_json_bytes())

    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/vuln/imports" and request.method == "POST":
            captured["auth"] = request.headers.get("Authorization")
            captured["body"] = request.read()
            return httpx.Response(
                202,
                json={
                    "import_id": "018f0000-0000-7000-8000-000000000701",
                    "status": "completed",
                    "status_url": "/api/v1/vuln/imports/018f0000-0000-7000-8000-000000000701",
                    "snapshot_id": "018f0000-0000-7000-8000-000000000700",
                    "total_findings": 3,
                    "total_groups": 2,
                    "deduplicated_count": 1,
                    "imports": [],
                },
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "missing"}})

    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = cli_main(
        [
            "--server",
            "http://testserver",
            "--token",
            "tok_secret",
            "findings",
            "import",
            "--snapshot",
            "018f0000-0000-7000-8000-000000000700",
            str(f1),
            str(f2),
        ],
        transport=httpx.MockTransport(handler),
        stdout=stdout,
        stderr=stderr,
    )
    assert rc == 0, stderr.getvalue()
    assert captured["auth"] == "Bearer tok_secret"
    raw_body = captured["body"]
    assert isinstance(raw_body, bytes)
    assert b"trivy.json" in raw_body
    assert b"sbom.cdx.json" in raw_body
    out_json = json.loads(stdout.getvalue())
    assert out_json["total_findings"] == 3
    assert out_json["deduplicated_count"] == 1


def test_FR_X_edge_cases_trivy_secrets_zap_no_instances_and_cli_missing_file(
    tmp_path: Path,
) -> None:
    """FR-X-1, FR-X-2: Redacted Trivy secrets, ZAP fallback instance, & CLI missing file error."""
    trivy_sec = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "config/.env",
                    "Secrets": [
                        {
                            "RuleID": "aws-access-key-id",
                            "Title": "AWS Access Key ID AKIAIOSFODNN7EXAMPLE",
                            "Severity": "CRITICAL",
                            "StartLine": 2,
                            "Match": "AKIAIOSFODNN7EXAMPLE",
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")
    parsed_sec = parse_findings_file(filename="trivy-sec.json", content=trivy_sec)
    assert len(parsed_sec.findings) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in parsed_sec.findings[0].title
    assert "AKIAIOSFODNN7EXAMPLE" not in parsed_sec.findings[0].description

    zap_no_inst = (
        b"<OWASPZAPReport><site name='https://api.example.com'>"
        b"<alerts><alertitem><pluginid>10021</pluginid><alert>X-Content-Type-Options</alert>"
        b"<riskcode>1</riskcode><cweid>693</cweid></alertitem></alerts>"
        b"</site></OWASPZAPReport>"
    )
    parsed_zap = parse_findings_file(filename="zap-min.xml", content=zap_no_inst)
    assert len(parsed_zap.findings) == 1
    assert parsed_zap.findings[0].severity == Severity.LOW

    err_buf = io.StringIO()
    rc = cli_main(
        [
            "--server",
            "http://testserver",
            "--token",
            "tok",
            "findings",
            "import",
            str(tmp_path / "does_not_exist.sarif"),
        ],
        stderr=err_buf,
    )
    assert rc == 1
    assert "Finding file not found" in err_buf.getvalue()
