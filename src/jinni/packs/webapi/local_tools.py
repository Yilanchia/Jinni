"""纯本地无网变换校验与脱敏 Artifact 分页读取工具（v3.2.0 Slice 1，严禁 import jinni.ledger）。"""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import re
from typing import Any, Literal
from urllib.parse import quote, unquote

_MAX_REGEX_PATTERN_LEN = 256
_MAX_REGEX_INPUT_LEN = 65_536
_MAX_READ_LINES = 200
_MAX_READ_BYTES = 16_384
_MAX_GREP_MATCHES = 30
_MAX_ARTIFACT_OUTPUT_PREVIEW = 2_048


def slice_text_range(text: str, range_spec: dict[str, Any] | None) -> str:
    """按 lines=[start, end](1-indexed 闭区间) 或 bytes=[start, end] 切片脱敏文本。"""
    if not range_spec:
        return text
    if "lines" in range_spec and range_spec["lines"] is not None:
        raw_pair = range_spec["lines"]
        if not isinstance(raw_pair, (list, tuple)) or len(raw_pair) != 2:
            raise ValueError("range.lines must be [start, end]")
        start_ln = max(1, int(raw_pair[0]))
        end_ln = max(start_ln, int(raw_pair[1]))
        all_lines = text.splitlines(keepends=True)
        return "".join(all_lines[start_ln - 1 : min(len(all_lines), end_ln)])
    if "bytes" in range_spec and range_spec["bytes"] is not None:
        raw_pair = range_spec["bytes"]
        if not isinstance(raw_pair, (list, tuple)) or len(raw_pair) != 2:
            raise ValueError("range.bytes must be [start, end]")
        start_b = max(0, int(raw_pair[0]))
        end_b = max(start_b, int(raw_pair[1]))
        raw_bytes = text.encode("utf-8", errors="replace")
        return raw_bytes[start_b:end_b].decode("utf-8", errors="replace")
    raise ValueError("range must contain 'lines' or 'bytes'")


def _resolve_input_text(
    *,
    literal: str | None,
    artifact_text: str | None,
    input_range: dict[str, Any] | None,
) -> str:
    if artifact_text is not None:
        return slice_text_range(artifact_text, input_range)
    if literal is not None:
        return slice_text_range(literal, input_range)
    raise ValueError("input requires literal or artifact_text")


def _b64_url_decode_json(segment: str) -> Any:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def _resolve_json_path(obj: Any, path_expr: str) -> Any:
    cur = obj
    clean = str(path_expr or "").strip()
    if clean.startswith("$"):
        clean = clean[1:].lstrip(".")
    if not clean:
        return cur
    for part in clean.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                idx = int(part)
            except ValueError:
                return None
            if not (0 <= idx < len(cur)):
                return None
            cur = cur[idx]
        else:
            return None
    return cur


def _compile_bounded_regex(pattern: str, *, flags: int = 0) -> re.Pattern[str]:
    pat = str(pattern or "")
    if not pat or len(pat) > _MAX_REGEX_PATTERN_LEN:
        raise ValueError(f"regex pattern must be 1..{_MAX_REGEX_PATTERN_LEN} chars")
    try:
        return re.compile(pat, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex pattern: {exc}") from exc


def _cap_result_text(result: dict[str, Any], key: str = "output") -> dict[str, Any]:
    val = result.get(key)
    if isinstance(val, str) and len(val) > _MAX_ARTIFACT_OUTPUT_PREVIEW:
        result[key] = val[:_MAX_ARTIFACT_OUTPUT_PREVIEW]
        result["truncated"] = True
    return result


def local_transform(
    op: str,
    *,
    literal: str | None = None,
    artifact_text: str | None = None,
    input_range: dict[str, Any] | None = None,
    right_literal: str | None = None,
    right_artifact_text: str | None = None,
    right_range: dict[str, Any] | None = None,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """纯本地无网数据校验与结构变换（支持直接字面量或脱敏 Artifact 切片引用）。"""
    opt = dict(args or {})
    norm_op = str(op or "").strip().lower()

    if norm_op == "text_diff":
        left = _resolve_input_text(
            literal=literal, artifact_text=artifact_text, input_range=input_range
        )
        right = _resolve_input_text(
            literal=right_literal, artifact_text=right_artifact_text, input_range=right_range
        )
        diff_lines = list(
            difflib.unified_diff(
                left.splitlines(),
                right.splitlines(),
                fromfile="left",
                tofile="right",
                lineterm="",
                n=2,
            )
        )
        diff_text = "\n".join(diff_lines[:120])
        return _cap_result_text(
            {
                "op": norm_op,
                "identical": left == right,
                "diff_line_count": len(diff_lines),
                "output": diff_text,
            }
        )

    text = _resolve_input_text(
        literal=literal, artifact_text=artifact_text, input_range=input_range
    )

    if norm_op == "length":
        byte_len = len(text.encode("utf-8", errors="replace"))
        max_len = opt.get("max_len")
        out: dict[str, Any] = {"op": norm_op, "char_len": len(text), "byte_len": byte_len}
        if max_len is not None:
            out["within_max"] = len(text) <= int(max_len)
        return out

    if norm_op == "regex_test":
        if len(text) > _MAX_REGEX_INPUT_LEN:
            raise ValueError(f"regex_test input exceeds {_MAX_REGEX_INPUT_LEN} chars")
        flags = re.IGNORECASE if bool(opt.get("ignore_case", False)) else 0
        compiled = _compile_bounded_regex(str(opt.get("pattern") or ""), flags=flags)
        matches = compiled.findall(text)
        flat_matches: list[str] = []
        for item in matches[:20]:
            flat_matches.append(item if isinstance(item, str) else str(item))
        return {
            "op": norm_op,
            "matched": bool(matches),
            "match_count": len(matches),
            "matches_sample": flat_matches,
        }

    if norm_op == "b64_encode":
        encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return _cap_result_text({"op": norm_op, "output": encoded})

    if norm_op == "b64_decode":
        cleaned = text.strip()
        padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
        try:
            raw = base64.b64decode(padded.encode("ascii"), validate=False)
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError(f"invalid base64 input: {exc}") from exc
        return _cap_result_text(
            {"op": norm_op, "output": raw.decode("utf-8", errors="replace"), "byte_len": len(raw)}
        )

    if norm_op == "url_encode":
        return _cap_result_text({"op": norm_op, "output": quote(text, safe="")})

    if norm_op == "url_decode":
        return _cap_result_text({"op": norm_op, "output": unquote(text)})

    if norm_op == "json_parse":
        parsed = json.loads(text)
        return {
            "op": norm_op,
            "type": type(parsed).__name__,
            "keys": sorted(str(k) for k in parsed)[:50] if isinstance(parsed, dict) else None,
            "value": parsed if len(text) <= _MAX_ARTIFACT_OUTPUT_PREVIEW else None,
            "truncated": len(text) > _MAX_ARTIFACT_OUTPUT_PREVIEW,
        }

    if norm_op == "json_path":
        parsed = json.loads(text)
        extracted = _resolve_json_path(parsed, str(opt.get("path") or ""))
        return {"op": norm_op, "path": str(opt.get("path") or ""), "value": extracted}

    if norm_op == "jwt_decode":
        parts = text.strip().split(".")
        if len(parts) < 2:
            raise ValueError("invalid JWT format: expected at least 2 dot-separated segments")
        header = _b64_url_decode_json(parts[0])
        payload = _b64_url_decode_json(parts[1])
        return {
            "op": norm_op,
            "alg": header.get("alg") if isinstance(header, dict) else None,
            "exp": payload.get("exp") if isinstance(payload, dict) else None,
            "header": header,
            "payload": payload,
            "note": "仅解码供只读观测，不校验亦不签发令牌",
        }

    if norm_op == "hash":
        algo = str(opt.get("algo") or "sha256").strip().lower()
        if algo not in ("sha256", "sha1", "md5"):
            raise ValueError("hash algo must be sha256, sha1, or md5")
        h = hashlib.new(algo, text.encode("utf-8", errors="replace")).hexdigest()
        return {"op": norm_op, "algo": algo, "digest": h}

    raise ValueError(f"unsupported local_transform op: {op!r}")


def read_redacted_text(
    text: str,
    *,
    mode: Literal["lines", "bytes", "grep"] = "lines",
    start: int = 1,
    limit: int = _MAX_READ_LINES,
    pattern: str | None = None,
    context_lines: int = 2,
    max_matches: int = _MAX_GREP_MATCHES,
) -> dict[str, Any]:
    """分页/正则检索脱敏 CAS 文本视图（单次严格限量）。"""
    raw_bytes = text.encode("utf-8", errors="replace")
    all_lines = text.splitlines()
    total_lines = len(all_lines)
    total_bytes = len(raw_bytes)

    if mode == "lines":
        s_idx = max(1, int(start))
        cap = max(1, min(_MAX_READ_LINES, int(limit)))
        chunk = all_lines[s_idx - 1 : s_idx - 1 + cap]
        joined = "\n".join(chunk)
        if len(joined.encode("utf-8", errors="replace")) > _MAX_READ_BYTES:
            joined = joined.encode("utf-8", errors="replace")[:_MAX_READ_BYTES].decode(
                "utf-8", errors="replace"
            )
            chunk = joined.splitlines()
        next_cur = s_idx + len(chunk)
        return {
            "mode": "lines",
            "content": "\n".join(chunk),
            "next_cursor": next_cur if next_cur <= total_lines else None,
            "total_lines": total_lines,
            "total_bytes": total_bytes,
            "view": "redacted",
            "matches": [],
        }

    if mode == "bytes":
        s_b = max(0, int(start))
        cap_b = max(1, min(_MAX_READ_BYTES, int(limit)))
        sub = raw_bytes[s_b : s_b + cap_b]
        next_b = s_b + len(sub)
        return {
            "mode": "bytes",
            "content": sub.decode("utf-8", errors="replace"),
            "next_cursor": next_b if next_b < total_bytes else None,
            "total_lines": total_lines,
            "total_bytes": total_bytes,
            "view": "redacted",
            "matches": [],
        }

    if mode == "grep":
        compiled = _compile_bounded_regex(str(pattern or ""))
        cap_m = max(1, min(_MAX_GREP_MATCHES, int(max_matches)))
        ctx = max(0, min(5, int(context_lines)))
        matches: list[dict[str, Any]] = []
        for idx, line in enumerate(all_lines, start=1):
            if len(line) > _MAX_REGEX_INPUT_LEN:
                continue
            if compiled.search(line):
                lo = max(1, idx - ctx)
                hi = min(total_lines, idx + ctx)
                matches.append(
                    {
                        "line": idx,
                        "text": line[:300],
                        "context": [
                            f"{n}: {all_lines[n - 1][:240]}" for n in range(lo, hi + 1)
                        ],
                    }
                )
                if len(matches) >= cap_m:
                    break
        return {
            "mode": "grep",
            "content": "",
            "next_cursor": None,
            "total_lines": total_lines,
            "total_bytes": total_bytes,
            "view": "redacted",
            "matches": matches,
        }

    raise ValueError(f"unsupported read mode: {mode!r}")
