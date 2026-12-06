"""JSON output preprocessing helpers without relaxing structural validation."""

from __future__ import annotations


def strip_json_fence(raw: str) -> str:
    """Strip a single outer Markdown code fence (```json ... ``` or ``` ... ```)."""
    text = raw.strip()
    if not text.startswith("```"):
        return text
    lines = text.splitlines()
    if len(lines) >= 2 and lines[0].lstrip().startswith("```"):
        end_idx = len(lines)
        if lines[-1].strip() == "```":
            end_idx -= 1
        return "\n".join(lines[1:end_idx]).strip()
    return text
