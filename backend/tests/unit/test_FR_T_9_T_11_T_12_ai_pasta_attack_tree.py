"""Step 34 TDD unit tests: AI/LLM OWASP & ATLAS analysis, PASTA workflow, and attack trees.

Requirements: FR-T-9, FR-T-11, FR-T-12, FR-K-2.
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from tmp.core.kb.importer import load_builtin_kb_bundles
from tmp.core.kb.rules_loader import load_all_starter_rules, load_rule_test_cases
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState
from tmp.engine.attack_tree import build_attack_tree_for_threat
from tmp.engine.candidates import RuleTagRef, ThreatCandidate
from tmp.engine.evaluator import evaluate_rules_on_graph
from tmp.engine.merge import merge_threat_candidates
from tmp.engine.methodology import PASTA_STAGE_DEFINITIONS, build_pasta_workflow_plan
from tmp.ingestion.code.ai_detect import detect_ai_components
from tmp.ingestion.code.file_tree import FileEntry, FileTree

REPO_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = REPO_ROOT / "backend" / "rules"
KB_DIR = REPO_ROOT / "backend" / "kb"

EXPECTED_LLM_RULE_IDS = {"AI-001", "AI-002", "AI-003", "AI-004", "AI-005"}


def test_FR_T_9_ai_detection_rules_and_kb_owasp_llm_atlas() -> None:
    """FR-T-9: Detect AI/LLM apps/agents/RAG, load full OWASP-LLM/ATLAS KB, and pass AI-* rules."""
    bundles = {b.source.id: b for b in load_builtin_kb_bundles(KB_DIR)}
    llm_codes = {item.code for item in bundles["owasp_llm"].items}
    atlas_codes = {item.code for item in bundles["atlas"].items}
    assert {"LLM01", "LLM02", "LLM03", "LLM05", "LLM06", "LLM08", "LLM10"} <= llm_codes
    assert {"AML.T0051", "AML.T0054", "AML.T0048", "AML.T0029"} <= atlas_codes

    rules = load_all_starter_rules(RULES_DIR)
    by_id = {r.id: r for r in rules}
    assert EXPECTED_LLM_RULE_IDS <= set(by_id)
    for rid in sorted(EXPECTED_LLM_RULE_IDS):
        rule = by_id[rid]
        suite = load_rule_test_cases(RULES_DIR / "llm" / f"{rid}.test.yaml")
        assert any(case.covers_unknown for case in suite.cases)
        for case in suite.cases:
            cands = evaluate_rules_on_graph(
                rules=[rule],
                nodes=case.nodes,
                edges=case.edges,
                facts=case.facts,
                project_id=case.project_id,
            )
            assert len(cands) == case.expect_emitted, f"{rid}/{case.name}"

    py_src = (
        "from fastapi import FastAPI\n"
        "from openai import OpenAI\n"
        "from langchain.agents import AgentExecutor\n"
        "app = FastAPI()\n"
        "client = OpenAI()\n"
        "@app.post('/chat')\n"
        "def chat(user_prompt: str):\n"
        "    return client.responses.create(model='gpt-4o', input=f'Answer: {user_prompt}')\n"
    )
    req_txt = "fastapi==0.115.0\nopenai==1.50.0\nlangchain==0.3.0\n"
    tree = FileTree(
        entries={
            "app/ai_chat.py": FileEntry(
                rel_path="app/ai_chat.py",
                content=py_src,
                line_count=len(py_src.splitlines()),
                sha256=hashlib.sha256(py_src.encode()).hexdigest(),
            ),
            "requirements.txt": FileEntry(
                rel_path="requirements.txt",
                content=req_txt,
                line_count=len(req_txt.splitlines()),
                sha256=hashlib.sha256(req_txt.encode()).hexdigest(),
            ),
        }
    )
    detected = detect_ai_components(tree)
    fact_keys = {f.key: f for f in detected.facts}
    assert "ai.component.type" in fact_keys
    assert fact_keys["ai.component.type"].value in {"agent", "llm_app"}
    assert "ai.prompt_input_untrusted" in fact_keys
    assert fact_keys["ai.prompt_input_untrusted"].value is True
    assert all(f.evidence for f in detected.facts)

    # Non-AI repo emits zero AI facts; RAG with unclear prompt emits unknown fact with searched[]
    plain_src = "from fastapi import FastAPI\napp = FastAPI()\n"
    plain_tree = FileTree(
        entries={
            "app/main.py": FileEntry(
                rel_path="app/main.py",
                content=plain_src,
                line_count=2,
                sha256=hashlib.sha256(plain_src.encode()).hexdigest(),
            )
        }
    )
    assert detect_ai_components(plain_tree).facts == ()

    rag_src = "import chromadb\nclient = chromadb.Client()\n"
    rag_tree = FileTree(
        entries={
            "app/rag.py": FileEntry(
                rel_path="app/rag.py",
                content=rag_src,
                line_count=2,
                sha256=hashlib.sha256(rag_src.encode()).hexdigest(),
            )
        }
    )
    rag_facts = {f.key: f for f in detect_ai_components(rag_tree).facts}
    assert rag_facts["ai.component.type"].value == "rag"
    assert rag_facts["ai.prompt_input_untrusted"].status.value == "unknown"
    assert rag_facts["ai.prompt_input_untrusted"].searched


def test_FR_T_12_pasta_workflow_organizes_seven_stages_preserving_stride_default() -> None:
    """FR-T-12: PASTA template organizes analysis across Stages 1-7; STRIDE stays default."""
    assert len(PASTA_STAGE_DEFINITIONS) == 7

    cand_ai = ThreatCandidate(
        canonical_threat_key="tk:ai-prompt-001",
        rule_id="AI-001",
        rule_version=1,
        pack="llm",
        title="Prompt injection in support agent",
        scenario="Untrusted user text hijacks LLM agent instructions.",
        layer=Layer.AI_COMPONENTS,
        weakness_class="prompt_injection",
        attack_vector="untrusted_prompt_control_hijack",
        severity_hint=Severity.HIGH,
        target_kind="node",
        target_id=uuid.uuid4(),
        target_stable_key="component:support-agent",
        target_name="support-agent",
        target_links=[("node", uuid.uuid4())],
        supporting_fact_ids=[uuid.uuid4()],
        evidence=[],
        confidence=0.85,
        tags=[
            RuleTagRef(scheme="OWASP-LLM", code="LLM01"),
            RuleTagRef(scheme="ATLAS", code="AML.T0051"),
        ],
        mitigation_refs=["MIT-LLM-GUARD"],
        test_hints=["prompt_injection_delimiters_and_schema_enforced"],
    )
    # Attach real EvidenceInput cleanly for merge acceptance
    from tmp.core.model.provenance import EvidenceInput

    cand_ai = cand_ai.model_copy(
        update={
            "evidence": [
                EvidenceInput(
                    kind="file",
                    ref="app/ai_chat.py",
                    range={"start_line": 7, "end_line": 8},
                    excerpt_redacted="input=f'Answer: {user_prompt}'",
                )
            ]
        }
    )

    merged_pasta = merge_threat_candidates(
        [cand_ai], methodology="pasta", selected_taxonomies=["owasp_llm", "atlas"]
    )
    assert len(merged_pasta) == 1
    assert any(scheme == "PASTA" for scheme, _ in merged_pasta[0].tags)

    merged_stride = merge_threat_candidates(
        [cand_ai], methodology="stride", selected_taxonomies=["stride"]
    )
    assert len(merged_stride) == 1
    assert not any(scheme == "PASTA" for scheme, _ in merged_stride[0].tags)

    plan = build_pasta_workflow_plan(
        methodology="pasta",
        nodes=[
            {
                "stable_key": "component:support-agent",
                "name": "support-agent",
                "type": "component",
                "layer": "ai_components",
            },
            {
                "stable_key": "boundary:edge",
                "name": "API Edge",
                "type": "trust_boundary",
                "layer": "ai_components",
            },
        ],
        edges=[{"stable_key": "flow:1", "type": "data_flow"}],
        facts=[
            {"key": "ai.component.type", "value": "agent", "layer": "ai_components"},
            {"key": "biz.invariant", "value": "no_unauth_payout", "layer": "business_context"},
        ],
        threats=[
            {
                "id": str(uuid.uuid4()),
                "threat_key": "tk:ai-prompt-001",
                "title": cand_ai.title,
                "weakness_class": "CWE-77",
                "attack_vector": cand_ai.attack_vector,
                "layer": "ai_components",
                "risk_level": "high",
                "verification": "plausible",
                "tags": [("ATLAS", "AML.T0051"), {"scheme": "CWE", "code": "CWE-77"}],
                "control_count": 0,
            },
            {
                "id": str(uuid.uuid4()),
                "threat_key": "tk:biz-001",
                "title": "Business Abuse Chain",
                "weakness_class": "abuse",
                "attack_vector": "abuse_chain",
                "layer": "business_context",
                "risk_level": "medium",
                "verification": "verified",
                "tags": [{"scheme": "CAPEC", "code": "CAPEC-115"}],
                "control_count": 1,
            },
        ],
    )
    assert len(plan.stages) == 7
    assert plan.methodology == "pasta"
    stage_ids = [s.stage_id for s in plan.stages]
    assert stage_ids[0] == "pasta_1_objectives"
    assert stage_ids[3] == "pasta_4_threat_analysis"
    assert stage_ids[6] == "pasta_7_risk_impact"
    assert plan.stages[0].element_count == 1
    assert plan.stages[2].element_count == 2
    assert plan.stages[4].threat_count >= 2


def test_FR_T_11_attack_tree_derivation_respects_facts_controls_and_unknowns() -> None:
    """FR-T-11: Attack trees reflect real target facts, verified controls, and unknowns."""
    tid = uuid.uuid4()
    open_tree = build_attack_tree_for_threat(
        threat_id=tid,
        threat_key="tk:ai-001",
        title="Prompt Injection on Support Agent",
        weakness_class="prompt_injection",
        attack_vector="untrusted_prompt_control_hijack",
        state=ThreatState.PROPOSED,
        verification=VerificationState.PLAUSIBLE,
        target_names=["component:support-agent"],
        facts=[
            {
                "key": "ai.prompt_input_untrusted",
                "value": True,
                "status": "confirmed",
                "searched": [],
                "evidence_refs": ["app/ai_chat.py:7-8"],
            },
            {
                "key": "input.validation",
                "value": "none",
                "status": "confirmed",
                "searched": ["app/ai_chat.py"],
                "evidence_refs": ["app/ai_chat.py:7"],
            },
        ],
        controls=[],
        tags=[("OWASP-LLM", "LLM01"), ("ATLAS", "AML.T0051")],
        requirements=[],
    )
    assert open_tree.root.kind == "goal"
    assert open_tree.root.status == "open"
    assert "graph TD" in open_tree.mermaid_diagram
    assert any("AML.T0051" in line or "Prompt" in line for line in [open_tree.mermaid_diagram])

    mitigated_tree = build_attack_tree_for_threat(
        threat_id=tid,
        threat_key="tk:ai-001",
        title="Prompt Injection on Support Agent",
        weakness_class="prompt_injection",
        attack_vector="untrusted_prompt_control_hijack",
        state=ThreatState.MITIGATED,
        verification=VerificationState.VERIFIED,
        target_names=["component:support-agent"],
        facts=[
            {
                "key": "ai.prompt_input_untrusted",
                "value": True,
                "status": "confirmed",
                "searched": [],
                "evidence_refs": ["app/ai_chat.py:7-8"],
            }
        ],
        controls=[
            {
                "control_id": "MIT-LLM-GUARD",
                "status": "verified",
                "standard_refs": ["owasp_llm:LLM01"],
            }
        ],
        tags=[("OWASP-LLM", "LLM01"), ("ATLAS", "AML.T0051")],
        requirements=[{"title": "Enforce DataBlock delimiting and schema guard", "status": "done"}],
    )
    assert mitigated_tree.root.status == "mitigated"
    assert any(
        node.kind == "mitigation" and node.control_id == "MIT-LLM-GUARD"
        for node in mitigated_tree.flatten_nodes()
    )
