"""ULID 风格 ID 的编码与前缀校验（纯函数，不读时钟/随机源）。"""

from __future__ import annotations

import re
from typing import Annotated

from pydantic import AfterValidator

from jinni.common.errors import InvalidIdError

# Crockford Base32（无 I L O U）
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ULID_LEN = 26
_ULID_BODY = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")

PREFIXES: frozenset[str] = frozenset(
    {
        "tsk",  # task
        "art",  # artifact
        "int",  # step intent
        "rcp",  # step receipt
        "snp",  # snapshot
        "hyp",  # hypothesis
        "obs",  # observation
        "res",  # resolution
        "ev",  # gateway evidence
        "fnd",  # finding
        "ctr",  # verification contract
        "bud",  # budget
    }
)

_MAX_TS_MS = (1 << 48) - 1
_MAX_RAND = (1 << 80) - 1


def encode_ulid(ts_ms: int, randomness: int) -> str:
    """48 位时间戳 + 80 位随机数 → 26 字符 Crockford Base32。"""
    if not 0 <= ts_ms <= _MAX_TS_MS:
        raise ValueError("ts_ms out of 48-bit range")
    if not 0 <= randomness <= _MAX_RAND:
        raise ValueError("randomness out of 80-bit range")
    value = (ts_ms << 80) | randomness
    chars = []
    for _ in range(ULID_LEN):
        chars.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def decode_ulid(body: str) -> tuple[int, int]:
    """反向解码，返回 (ts_ms, randomness)。"""
    if not _ULID_BODY.match(body):
        raise InvalidIdError(f"invalid ULID body: {body!r}")
    value = 0
    for ch in body:
        value = (value << 5) | _ALPHABET.index(ch)
    if value >> 130:
        raise InvalidIdError("ULID overflows 128 bits")
    return value >> 80, value & _MAX_RAND


def make_id(prefix: str, ulid: str) -> str:
    if prefix not in PREFIXES:
        raise InvalidIdError(f"unknown id prefix: {prefix!r}")
    if not _ULID_BODY.match(ulid):
        raise InvalidIdError(f"invalid ULID body: {ulid!r}")
    return f"{prefix}_{ulid}"


def validate_id(value: str, *prefixes: str) -> str:
    """校验 `<prefix>_<ulid>`；若给出 prefixes 则前缀必须在其中。返回原值。"""
    prefix, sep, body = value.partition("_")
    if not sep or prefix not in PREFIXES or not _ULID_BODY.match(body):
        raise InvalidIdError(f"malformed id: {value!r}")
    if prefixes and prefix not in prefixes:
        raise InvalidIdError(f"id {value!r} must have prefix in {sorted(prefixes)}")
    if decode_ulid(body)[0] > _MAX_TS_MS:  # pragma: no cover - 防御
        raise InvalidIdError("timestamp overflow")
    return value


def _checker(*prefixes: str) -> AfterValidator:
    def _check(v: str) -> str:
        return validate_id(v, *prefixes)

    return AfterValidator(_check)


# Pydantic 注解类型：字段声明时即做前缀校验
TaskId = Annotated[str, _checker("tsk")]
ArtifactId = Annotated[str, _checker("art")]
IntentId = Annotated[str, _checker("int")]
ReceiptId = Annotated[str, _checker("rcp")]
SnapshotId = Annotated[str, _checker("snp")]
HypothesisId = Annotated[str, _checker("hyp")]
EvidenceId = Annotated[str, _checker("ev")]
FindingId = Annotated[str, _checker("fnd")]
ContractId = Annotated[str, _checker("ctr")]
# SpanRef 可指向 Artifact 或网关证据
SpanArtifactId = Annotated[str, _checker("art", "ev")]
