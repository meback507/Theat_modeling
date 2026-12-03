"""Deterministic AI/LLM component & untrusted-prompt detector for static repos (FR-T-9).

Emits grounded `ai.component.type`, `ai.prompt_input_untrusted`, `rate_limit.present`,
and `output.encoding` facts strictly from manifest/import/AST evidence.
"""

from __future__ import annotations

import re

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.manifests import extract_dependencies
from tmp.ingestion.code.models import (
    AdapterExtractionResult,
    CodeEvidence,
    ExtractedFactSpec,
)

# Priority order: agent > rag > llm_app > ml_model
_AI_PACKAGE_TO_TYPE: dict[str, tuple[str, int]] = {
    "langchain": ("agent", 4),
    "langchain-core": ("agent", 4),
    "langgraph": ("agent", 4),
    "autogen": ("agent", 4),
    "pyautogen": ("agent", 4),
    "crewai": ("agent", 4),
    "llama-index": ("rag", 3),
    "llamaindex": ("rag", 3),
    "chromadb": ("rag", 3),
    "pinecone": ("rag", 3),
    "pinecone-client": ("rag", 3),
    "qdrant-client": ("rag", 3),
    "faiss-cpu": ("rag", 3),
    "pgvector": ("rag", 3),
    "openai": ("llm_app", 2),
    "anthropic": ("llm_app", 2),
    "litellm": ("llm_app", 2),
    "ollama": ("llm_app", 2),
    "spring-ai": ("llm_app", 2),
    "google-generativeai": ("llm_app", 2),
    "transformers": ("ml_model", 1),
    "torch": ("ml_model", 1),
    "vllm": ("ml_model", 1),
}

_IMPORT_TOKEN_RE = re.compile(
    r"(?m)^\s*(?:from|import)\s+([A-Za-z0-9_]+)|"
    r"require\(\s*['\"]([^'\"]+)['\"]\s*\)|"
    r"from\s+['\"]([^'\"]+)['\"]",
)
_PROMPT_SINK_RE = re.compile(
    r"(?:\.(?:create|invoke|complete|chat|generate|ainvoke)\s*\(|"
    r"\b(?:input|prompt|messages)\s*=\s*(?:f[\"']|[^\n]*\+|\S+\.format\())",
    re.IGNORECASE,
)
_UNTRUSTED_VAR_RE = re.compile(
    r"(?:user_prompt|prompt_text|query|question|user_input|request\.|body\.|message)",
    re.IGNORECASE,
)
_OUTPUT_SANITIZE_RE = re.compile(
    r"(?:model_validate_json|json\.loads\(|bleach\.clean|html\.escape|sanitize_)",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(
    r"(?:RateLimiter|@limiter\.limit|slowapi|token_bucket|max_tokens)",
    re.IGNORECASE,
)


def _line_ev(entry: FileEntry, line_no: int) -> CodeEvidence:
    safe_line = max(1, line_no)
    return CodeEvidence(
        ref=entry.rel_path,
        start_line=safe_line,
        end_line=safe_line,
        excerpt=entry.line_excerpt(safe_line, safe_line),
    )


def detect_ai_components(
    tree: FileTree,
    *,
    subject_stable_key: str = "component:application",
) -> AdapterExtractionResult:
    """Detect AI/LLM frameworks and prompt/guardrail signals across code and manifests."""
    best_kind: str | None = None
    best_priority = 0
    best_ev: CodeEvidence | None = None

    # 1. Inspect manifest dependencies
    for dep in extract_dependencies(tree):
        norm_pkg = dep.name.strip().lower().replace("_", "-")
        hit = _AI_PACKAGE_TO_TYPE.get(norm_pkg)
        if hit is not None:
            ai_kind, prio = hit
            if prio > best_priority:
                best_kind = ai_kind
                best_priority = prio
                best_ev = dep.evidence

    # 2. Inspect source imports and prompt-handling call sites
    prompt_hit_ev: CodeEvidence | None = None
    prompt_searched: list[str] = []
    has_rate_limit = False
    has_output_guard = False

    for entry in tree.iter_files():
        if not entry.rel_path.endswith((".py", ".pyi", ".java", ".kt", ".js", ".ts", ".tsx")):
            continue
        lines = entry.content.splitlines()
        for match in _IMPORT_TOKEN_RE.finditer(entry.content):
            raw_mod = (match.group(1) or match.group(2) or match.group(3) or "").lower()
            mod = raw_mod.split("/", 1)[0].replace("_", "-")
            hit = _AI_PACKAGE_TO_TYPE.get(mod)
            if hit is not None:
                ai_kind, prio = hit
                if prio > best_priority or best_ev is None:
                    best_kind = ai_kind
                    best_priority = prio
                    line_no = entry.content[: match.start()].count("\n") + 1
                    best_ev = _line_ev(entry, line_no)

        if (
            "agentexecutor" in entry.content.lower()
            or "create_react_agent" in entry.content.lower()
        ):
            best_kind = "agent"
            best_priority = 4

        prompt_searched.append(entry.rel_path)
        for idx, line in enumerate(lines, start=1):
            if _PROMPT_SINK_RE.search(line) and _UNTRUSTED_VAR_RE.search(entry.content):
                if prompt_hit_ev is None:
                    prompt_hit_ev = _line_ev(entry, idx)
            elif (
                _UNTRUSTED_VAR_RE.search(line)
                and any(tok in line.lower() for tok in ("f'", 'f"', ".format(", " + "))
                and prompt_hit_ev is None
            ):
                prompt_hit_ev = _line_ev(entry, idx)
        if _OUTPUT_SANITIZE_RE.search(entry.content):
            has_output_guard = True
        if _RATE_LIMIT_RE.search(entry.content):
            has_rate_limit = True

    if best_kind is None or best_ev is None:
        return AdapterExtractionResult(adapter="ai_detect", confidence=0.0)

    facts: list[ExtractedFactSpec] = [
        ExtractedFactSpec(
            subject_stable_key=subject_stable_key,
            subject_kind="node",
            key="ai.component.type",
            value=best_kind,
            status=FactStatus.CONFIRMED,
            confidence=0.9,
            layer=Layer.AI_COMPONENTS,
            extractor="ai_detect",
            evidence=(best_ev,),
        )
    ]

    if prompt_hit_ev is not None:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=subject_stable_key,
                subject_kind="node",
                key="ai.prompt_input_untrusted",
                value=True,
                status=FactStatus.CONFIRMED,
                confidence=0.85,
                layer=Layer.AI_COMPONENTS,
                extractor="ai_detect",
                evidence=(prompt_hit_ev,),
            )
        )
    else:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=subject_stable_key,
                subject_kind="node",
                key="ai.prompt_input_untrusted",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                confidence=0.35,
                layer=Layer.AI_COMPONENTS,
                extractor="ai_detect",
                searched=tuple(sorted(set(prompt_searched))[:10]) or ("src/**/*.py",),
                evidence=(best_ev,),
            )
        )

    if not has_output_guard:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=subject_stable_key,
                subject_kind="node",
                key="output.encoding",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                confidence=0.4,
                layer=Layer.DESIGN_CODE,
                extractor="ai_detect",
                searched=tuple(sorted(set(prompt_searched))[:10]) or ("src/**/*.py",),
                evidence=(best_ev,),
            )
        )
    if not has_rate_limit:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=subject_stable_key,
                subject_kind="node",
                key="rate_limit.present",
                value={"unknown": True},
                status=FactStatus.UNKNOWN,
                confidence=0.4,
                layer=Layer.OPERATIONS,
                extractor="ai_detect",
                searched=tuple(sorted(set(prompt_searched))[:10]) or ("src/**/*.py",),
                evidence=(best_ev,),
            )
        )

    return AdapterExtractionResult(
        adapter="ai_detect",
        confidence=0.9,
        facts=tuple(facts),
    )
