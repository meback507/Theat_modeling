"""Versioned prompt registry and nonce-delimited prompt assembler.

Mirrors docs/spec/09-LLM-PROMPTS.md.
Requirements: FR-L-3, FR-L-7, FR-V-7.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from tmp.core.common.exceptions import NotFoundError

DEFAULT_PROMPTS_ROOT = Path(__file__).resolve().parents[4] / "prompts"


class DataBlock(BaseModel):
    """Untrusted input excerpt supplied to an LLM prompt."""

    kind: str
    ref: str
    start_line: int | None = None
    end_line: int | None = None
    content: str


class PromptMeta(BaseModel):
    """Prompt metadata loaded from meta.yaml."""

    prompt_id: str
    version: str
    job_class: str
    temperature: float = 0.0
    max_input_tokens: int = 3000
    max_retries: int = 2
    allow_tools: bool = False
    unknown_template: dict[str, Any] = Field(default_factory=dict)


class PromptSpec(BaseModel):
    """Loaded versioned prompt bundle."""

    prompt_id: str
    version: str
    system_preamble: str
    template: str
    output_schema: dict[str, Any]
    meta: PromptMeta


class AssembledPrompt(BaseModel):
    """Final prompt text ready for provider invocation."""

    system_prompt: str
    user_prompt: str
    nonce: str
    evidence_blocks: dict[str, DataBlock]
    truncated: bool = False


def _neutralize_data_tags(content: str) -> str:
    """Prevent untrusted data from forging closing or opening <data> tags."""
    neutralized = content.replace("</data", "&lt;/data").replace("</DATA", "&lt;/DATA")
    return neutralized.replace("<data", "&lt;data").replace("<DATA", "&lt;DATA")


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


class PromptRegistry:
    """Loads versioned prompts (`v<N>.md`, `schema.json`, `meta.yaml`) from disk."""

    def __init__(self, prompts_root: Path | None = None) -> None:
        self._root = prompts_root or DEFAULT_PROMPTS_ROOT

    def load(self, prompt_id: str, version: str = "v1") -> PromptSpec:
        """Load prompt template, JSON schema, metadata, and shared SP-0 preamble."""
        prompt_dir = self._root / prompt_id
        template_path = prompt_dir / f"{version}.md"
        if not template_path.is_file():
            raise NotFoundError(f"Prompt {prompt_id} {version} not found")

        schema_path = prompt_dir / f"{version}.schema.json"
        if not schema_path.is_file():
            schema_path = prompt_dir / "schema.json"
        meta_path = prompt_dir / f"{version}.meta.yaml"
        if not meta_path.is_file():
            meta_path = prompt_dir / "meta.yaml"
        sp0_path = self._root / "_shared" / "sp0.md"

        if not schema_path.is_file() or not meta_path.is_file() or not sp0_path.is_file():
            raise NotFoundError(f"Incomplete prompt bundle for {prompt_id} {version}")

        output_schema = json.loads(schema_path.read_text(encoding="utf-8"))
        meta_raw = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
        meta = PromptMeta.model_validate(meta_raw)
        return PromptSpec(
            prompt_id=prompt_id,
            version=version,
            system_preamble=sp0_path.read_text(encoding="utf-8").strip(),
            template=template_path.read_text(encoding="utf-8").strip(),
            output_schema=output_schema,
            meta=meta,
        )


_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _render_template(template: str, variables: dict[str, Any]) -> str:
    """Substitute only simple `{identifier}` placeholders with tag-neutralized text."""

    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        val = str(variables.get(key, ""))
        if key == "data_blocks":
            return val
        return _neutralize_data_tags(val)

    return _PLACEHOLDER_RE.sub(_sub, template)


def _safe_block_ref(block: DataBlock) -> str:
    """Sanitize untrusted block reference metadata for delimiter attributes."""
    line_range = (
        f":{block.start_line}-{block.end_line}"
        if block.start_line is not None and block.end_line is not None
        else ""
    )
    cleaned_ref = _neutralize_data_tags(
        block.ref.replace('"', "'").replace("\r", " ").replace("\n", " ")
    )
    return f"{cleaned_ref}{line_range}"


def assemble_prompt(
    *,
    spec: PromptSpec,
    variables: dict[str, Any],
    data_blocks: list[DataBlock],
) -> AssembledPrompt:
    """Render template with nonce-delimited <data> blocks and enforce max_input_tokens."""
    nonce = secrets.token_hex(6)
    evidence_map: dict[str, DataBlock] = {}
    rendered_blocks: list[str] = []

    for idx, block in enumerate(data_blocks, start=1):
        ev_id = f"E{idx}"
        evidence_map[ev_id] = block
        safe_ref = _safe_block_ref(block)
        safe_content = _neutralize_data_tags(block.content)
        block_id = f"blk_{nonce}_{idx}"
        rendered_blocks.append(
            f'<data id="{ev_id}" block="{block_id}" kind="{block.kind}" '
            f'ref="{safe_ref}">\n{safe_content}\n</data block="{block_id}">'
        )

    safe_vars = dict(variables)
    safe_vars["data_blocks"] = "\n\n".join(rendered_blocks) if rendered_blocks else "(none)"
    user_prompt = _render_template(spec.template, safe_vars)

    max_chars = spec.meta.max_input_tokens * 4
    truncated = False
    if len(user_prompt) > max_chars and rendered_blocks:
        truncated = True
        # Preserve template + facts/context prefix; trim untrusted data_blocks budget first
        prefix_only = _render_template(spec.template, {**variables, "data_blocks": ""})
        remaining_chars = max(128, max_chars - len(prefix_only) - 64)
        per_block = max(64, remaining_chars // len(data_blocks))
        trimmed_blocks: list[str] = []
        for idx, block in enumerate(data_blocks, start=1):
            ev_id = f"E{idx}"
            safe_ref = _safe_block_ref(block)
            safe_content = _neutralize_data_tags(block.content)[:per_block]
            block_id = f"blk_{nonce}_{idx}"
            trimmed_blocks.append(
                f'<data id="{ev_id}" block="{block_id}" kind="{block.kind}" '
                f'ref="{safe_ref}">\n'
                f'{safe_content}\n[TRUNCATED]\n</data block="{block_id}">'
            )
        user_prompt = _render_template(
            spec.template,
            {**variables, "data_blocks": "\n\n".join(trimmed_blocks)},
        )[:max_chars]

    schema_json = json.dumps(spec.output_schema, separators=(",", ":"))
    system_prompt = f"{spec.system_preamble}\n\nRequired JSON Schema:\n{schema_json}"

    return AssembledPrompt(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        nonce=nonce,
        evidence_blocks=evidence_map,
        truncated=truncated,
    )
