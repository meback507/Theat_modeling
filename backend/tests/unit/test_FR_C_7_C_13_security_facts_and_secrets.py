"""Step 11 TDD unit tests: Semgrep-style rule engine & secret scanning with redaction.

Requirements: FR-C-7, FR-C-13, FR-M-2, AGENTS.md Rules 1, 2, 7.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from tmp.core.model.enums import FactStatus
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.secret_scan import scan_repository_secrets
from tmp.ingestion.code.semgrep_runner import (
    DEFAULT_SEMGREP_RULES_DIR,
    load_semgrep_rules,
    run_semgrep_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_FR_C_7_semgrep_yaml_rules_load_and_match_positive_and_negative_cases() -> None:
    """FR-C-7: Every project-owned YAML rule validates positive & negative fixtures."""
    rules = load_semgrep_rules(DEFAULT_SEMGREP_RULES_DIR)
    rule_ids = {r.id for r in rules}
    expected_rules = {
        "tmp-sink-sql",
        "tmp-sink-os-command",
        "tmp-sink-file-path",
        "tmp-sink-template",
        "tmp-sink-deserialization",
        "tmp-sink-ssrf",
        "tmp-sink-xml",
        "tmp-sink-redirect",
        "tmp-authz-checks",
        "tmp-session-cookie-flags",
        "tmp-output-verbose-errors",
        "tmp-output-field-filtering",
        "tmp-http-security-headers",
        "tmp-input-pagination-limit",
        "tmp-authn-password-hashing",
    }
    assert expected_rules <= rule_ids

    # Positive vulnerable Python + Java fixture covering all rule families
    pos_tree = FileTree.from_dict(
        {
            "app/routes.py": (
                "import hashlib, os, pickle, subprocess, xml.etree.ElementTree as ET\n"
                "import httpx\n"
                "from flask import Flask, make_response, redirect\n"
                "from flask import render_template_string, request\n"
                "app = Flask(__name__)\n"
                "DEBUG = True\n"
                "def hash_pw(pw: str) -> str:\n"
                "    return hashlib.md5(pw.encode()).hexdigest()\n"
                "@app.post('/orders/<int:order_id>')\n"
                "def run_order(order_id: int, target_url: str, raw_blob: bytes, tpl: str):\n"
                "    cur.execute(f'SELECT * FROM orders WHERE id = {order_id}')\n"
                "    subprocess.run(f'echo {order_id}', shell=True)\n"
                "    with open(request.args['path']) as f:\n"
                "        _ = f.read()\n"
                "    render_template_string(tpl)\n"
                "    pickle.loads(raw_blob)\n"
                "    httpx.get(target_url)\n"
                "    ET.fromstring('<root/>')\n"
                "    resp = make_response(redirect(request.args['next']))\n"
                "    resp.set_cookie('sid', '123', httponly=False, secure=False)\n"
                "    rows = session.query(Order).all()\n"
                "    return rows.to_dict()\n"
            ),
            "app/errors.py": (
                "import traceback\n"
                "def err_handler():\n"
                "    return {'trace': traceback.format_exc()}\n"
            ),
            "app/AdminController.java": (
                "import org.springframework.security.access.prepost.PreAuthorize;\n"
                "public class AdminController {\n"
                "    @PreAuthorize(\"hasRole('ADMIN')\")\n"
                "    public String deleteItem(String id) {\n"
                '        stmt.executeQuery("SELECT * FROM items WHERE id=" + id);\n'
                "        return id;\n"
                "    }\n"
                "}\n"
            ),
        }
    )

    pos_facts = run_semgrep_rules(pos_tree, rules=rules)
    by_key: dict[str, list[object]] = {}
    for fact in pos_facts:
        by_key.setdefault(fact.key, []).append(fact)
        if fact.status == FactStatus.UNKNOWN:
            assert fact.searched
        else:
            assert len(fact.evidence) >= 1
        for ev in fact.evidence:
            assert pos_tree.resolve_evidence(ev.ref, ev.start_line, ev.end_line)

    sink_facts = pos_facts_for(pos_facts, "input.reaches_sink")
    detected_sinks = {
        item["sink_type"]
        for f in sink_facts
        if isinstance(f.value, list)
        for item in f.value
        if isinstance(item, dict)
    }
    assert {
        "sql",
        "os_command",
        "file",
        "template",
        "deserialization",
        "ssrf",
        "xml",
        "redirect",
    } <= detected_sinks

    assert "authz.function_level_check" in by_key or "authz.object_level_check" in by_key
    assert "session.cookie_flags" in by_key
    assert "output.verbose_errors" in by_key
    assert "output.field_filtering" in by_key
    assert "input.pagination_limit" in by_key
    assert "authn.password_hashing" in by_key
    hash_fact = next(f for f in pos_facts if f.key == "authn.password_hashing")
    assert hash_fact.value == "weak"

    # Negative safe fixture must emit ZERO input.reaches_sink or verbose_error=True facts
    neg_tree = FileTree.from_dict(
        {
            "app/safe.py": (
                "import json, os, subprocess\n"
                "from pathlib import Path\n"
                "from argon2 import PasswordHasher\n"
                "import yaml\n"
                "from defusedxml import ElementTree as SafeET\n"
                "DEBUG = False\n"
                "ph = PasswordHasher()\n"
                "def safe_ops(base_dir: Path, payload: str, xml_str: str):\n"
                "    cur.execute('SELECT * FROM orders WHERE id = %s', (1,))\n"
                "    subprocess.run(['/bin/echo', 'ok'], shell=False)\n"
                "    cfg = yaml.safe_load(payload)\n"
                "    SafeET.fromstring(xml_str)\n"
                "    safe_path = (base_dir / 'data.txt').resolve()\n"
                "    assert safe_path.is_relative_to(base_dir)\n"
                "    resp.set_cookie('sid', '123', secure=True, httponly=True, samesite='Lax')\n"
                "    resp.headers['Content-Security-Policy'] = \"default-src 'self'\"\n"
                "    resp.headers['Strict-Transport-Security'] = 'max-age=31536000'\n"
                "    return json.dumps(cfg)\n"
            )
        }
    )
    neg_facts = run_semgrep_rules(neg_tree, rules=rules)
    assert pos_facts_for(neg_facts, "input.reaches_sink") == []
    verbose_neg = [f for f in neg_facts if f.key == "output.verbose_errors" and f.value is True]
    assert verbose_neg == []
    assert any(f.key == "http.security_headers" for f in neg_facts)
    assert any(f.key == "authn.password_hashing" and f.value == "argon2" for f in neg_facts)


def pos_facts_for(facts: Sequence[Any], key: str) -> list[Any]:
    return [f for f in facts if getattr(f, "key", None) == key]


def test_FR_C_13_secret_scanning_detects_and_redacts_all_outputs_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """FR-C-13: Hardcoded secrets raise supply-chain facts with values redacted everywhere."""
    caplog.set_level(logging.DEBUG)
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "9xAbCdEfGhIjKlMnOpQrStUvWxYz1234"
    fake_pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + "MIIEowIBAAKCAQEAtestfixturebody\n"
        + "-----END "
        + "RSA PRIVATE KEY-----\n"
    )
    fake_pw = "Tr0ub4dor" + "&3FixturePwd!"

    tree = FileTree.from_dict(
        {
            "config/creds.py": (
                f'AWS_KEY = "{fake_aws}"\nGITHUB_TOKEN = "{fake_gh}"\nDB_PASSWORD = "{fake_pw}"\n'
            ),
            "keys/dev.pem": fake_pem,
            "clean/app.py": "def ok():\n    return 200\n",
        }
    )

    facts = scan_repository_secrets(tree)
    assert len(facts) == 1
    sec_fact = facts[0]
    assert sec_fact.key == "secrets.hardcoded"
    assert isinstance(sec_fact.value, list)
    assert len(sec_fact.value) >= 3
    for item in sec_fact.value:
        assert "type" in item and "location" in item
        assert "value" not in item

    serialized = sec_fact.model_dump_json()
    for raw_secret in (fake_aws, fake_gh, fake_pw, "MIIEowIBAAKCAQEAtestfixturebody"):
        assert raw_secret not in serialized
        for ev in sec_fact.evidence:
            assert raw_secret not in ev.excerpt
        assert raw_secret not in caplog.text

    # Clean tree records absence only with non-empty searched[] list
    clean_tree = FileTree.from_dict({"app.py": "def ok():\n    return 200\n"})
    clean_facts = scan_repository_secrets(clean_tree)
    assert len(clean_facts) == 1
    assert clean_facts[0].value == []
    assert clean_facts[0].searched

    # Empty-only tree records UNKNOWN with searched[] evidence list (Rule 2)
    empty_tree = FileTree.from_dict({"empty.py": ""})
    unknown_facts = scan_repository_secrets(empty_tree)
    assert len(unknown_facts) == 1
    assert unknown_facts[0].status == FactStatus.UNKNOWN
    assert unknown_facts[0].searched


def test_FR_C_7_semgrep_loader_edge_cases_password_hashes_and_optional_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-7: Exercise loader edge cases, hash variants, and optional CLI runner."""
    from tmp.ingestion.code.semgrep_runner import _run_optional_semgrep_cli

    assert load_semgrep_rules(tmp_path / "missing_rules_dir") == ()
    assert run_semgrep_rules(FileTree.from_dict({"a.py": "x = 1\n"}), rules=()) == []

    bad_dir = tmp_path / "rules"
    bad_dir.mkdir()
    (bad_dir / "not_a_dict.yaml").write_text("- just\n- a_list\n", encoding="utf-8")
    (bad_dir / "missing_id.yaml").write_text("rules:\n  - severity: LOW\n", encoding="utf-8")
    assert load_semgrep_rules(bad_dir) == ()

    rules = load_semgrep_rules(DEFAULT_SEMGREP_RULES_DIR)
    for mod_code, expected_alg in (
        ("import bcrypt\nbcrypt.hashpw(b'p', b's')\n", "bcrypt"),
        ("import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2, r=8, p=1)\n", "scrypt"),
        ("import hashlib\nhashlib.pbkdf2_hmac('sha256', b'p', b's', 1000)\n", "pbkdf2"),
    ):
        tree = FileTree.from_dict({"auth.py": mod_code})
        facts = run_semgrep_rules(tree, rules=rules)
        assert any(f.key == "authn.password_hashing" and f.value == expected_alg for f in facts)

    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert _run_optional_semgrep_cli(rules_dir=DEFAULT_SEMGREP_RULES_DIR, repo_dir=tmp_path) == []

    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/semgrep")
    payload = json.dumps(
        {"results": [{"check_id": "p.tmp-sink-sql", "path": "a.py", "start": {"line": 2}}]}
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=[], returncode=0, stdout=payload, stderr=""
        ),
    )
    cli_hits = _run_optional_semgrep_cli(rules_dir=DEFAULT_SEMGREP_RULES_DIR, repo_dir=tmp_path)
    assert cli_hits == [("tmp-sink-sql", "a.py", 2)]

    # Invalid JSON / empty stdout from CLI degrade safely without raising
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="not-json", stderr=""
        ),
    )
    assert _run_optional_semgrep_cli(rules_dir=DEFAULT_SEMGREP_RULES_DIR, repo_dir=tmp_path) == []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="   ", stderr=""
        ),
    )
    use_cli_facts = run_semgrep_rules(
        FileTree.from_dict({"app/a.py": "x = 1\n", "README.md": "# doc\n"}),
        rules=rules,
        repo_dir=tmp_path,
        use_cli=True,
    )
    assert use_cli_facts == []
