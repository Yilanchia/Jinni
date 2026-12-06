"""M2-05: SessionVault 凭据加密保险库、源站严格绑定注入与脱敏兜底。

安全红线：
1. 凭据绝不入 SQLite；以独立密钥文件 + Encrypt-then-MAC 密文文件落盘。
2. 仅当目标 (scheme, host, port) 精确命中该 principal 的 allowed_origins 时才注入凭据；
   源站不匹配时拒绝注入并返回 origin_mismatch=True。
3. 提供金丝雀/凭据值脱敏兜底，确保响应头/体与 CAS 落盘及日志中零凭据明文。
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import struct
import subprocess
import threading
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinni.common.errors import JinniError
from jinni.packs.webapi.sanitize import make_redacted

_VAULT_MAGIC = b"JNV1"
_NONCE_LEN = 16
_TAG_LEN = 32
_KEY_LEN = 32
_MIN_SECRET_LEN = 3
_ORIGIN_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")


class VaultError(JinniError):
    """SessionVault 读写或解密校验错误。"""


class VaultCorruptError(VaultError):
    """密文被篡改或密钥不匹配。"""


def _normalize_origin_host(host: str) -> str:
    """规范化源站主机名：与 ScopeGuard 一致（去尾点、IDNA ASCII、IPv6 无括号压缩）。"""
    raw = host.strip()
    if not raw or "\\" in raw or "@" in raw or _ORIGIN_CONTROL_RE.search(raw):
        raise ValueError(f"invalid origin host: {host!r}")
    stripped_brackets = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    try:
        ip_obj = ipaddress.ip_address(stripped_brackets.split("%", 1)[0])
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        return str(ip_obj)
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or raw.startswith(".") or ".." in raw:
        raise ValueError(f"invalid origin domain: {host!r}")
    try:
        return raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA origin host: {host!r}") from exc


def normalize_origin(origin: str | tuple[str, str, int]) -> tuple[str, str, int]:
    """将 origin 规范化为 (scheme, host, port) 三元组（严格拒绝非根路径/userinfo）。"""
    if isinstance(origin, tuple):
        scheme, host, port = origin
        s = scheme.strip().lower()
        h = _normalize_origin_host(host)
        p = int(port)
        if s not in ("https", "http") or not h or not (1 <= p <= 65535):
            raise ValueError(f"invalid origin tuple: {origin!r}")
        return (s, h, p)

    raw_origin = origin.strip()
    if "\\" in raw_origin or _ORIGIN_CONTROL_RE.search(raw_origin):
        raise ValueError(f"invalid origin URL: {origin!r}")
    parsed = urlsplit(raw_origin)
    s = parsed.scheme.lower()
    if s not in ("https", "http") or not parsed.hostname:
        raise ValueError(f"invalid origin URL: {origin!r}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"origin URL must not contain userinfo: {origin!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"origin URL must not contain path/query/fragment: {origin!r}")
    h = _normalize_origin_host(parsed.hostname)
    p = parsed.port if parsed.port is not None else (443 if s == "https" else 80)
    if not (1 <= p <= 65535):
        raise ValueError(f"invalid port in origin: {origin!r}")
    return (s, h, p)


def _derive_subkeys(master_key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"jinni-vault-enc:" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"jinni-vault-mac:" + nonce, hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """基于 HMAC-SHA256 Counter Mode 的确定性流加密（纯标准库实现，无外部依赖）。"""
    out = bytearray(len(data))
    counter = 0
    offset = 0
    total = len(data)
    while offset < total:
        block = hmac.new(
            enc_key,
            nonce + struct.pack(">Q", counter),
            hashlib.sha256,
        ).digest()
        chunk_len = min(len(block), total - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def encrypt_blob(master_key: bytes, plaintext: bytes) -> bytes:
    if len(master_key) != _KEY_LEN:
        raise VaultError("master key must be 32 bytes")
    nonce = os.urandom(_NONCE_LEN)
    enc_key, mac_key = _derive_subkeys(master_key, nonce)
    ciphertext = _keystream_xor(enc_key, nonce, plaintext)
    body = _VAULT_MAGIC + nonce + ciphertext
    tag = hmac.new(mac_key, body, hashlib.sha256).digest()
    return body + tag


def decrypt_blob(master_key: bytes, blob: bytes) -> bytes:
    if len(master_key) != _KEY_LEN:
        raise VaultError("master key must be 32 bytes")
    min_len = len(_VAULT_MAGIC) + _NONCE_LEN + _TAG_LEN
    if len(blob) < min_len or not blob.startswith(_VAULT_MAGIC):
        raise VaultCorruptError("invalid vault header or truncated file")
    body = blob[:-_TAG_LEN]
    tag = blob[-_TAG_LEN:]
    nonce = body[len(_VAULT_MAGIC) : len(_VAULT_MAGIC) + _NONCE_LEN]
    ciphertext = body[len(_VAULT_MAGIC) + _NONCE_LEN :]
    enc_key, mac_key = _derive_subkeys(master_key, nonce)
    expected_tag = hmac.new(mac_key, body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise VaultCorruptError("vault integrity check failed")
    return _keystream_xor(enc_key, nonce, ciphertext)


def _restrict_windows_acl(path: Path) -> None:
    """在 Windows NTFS 上尽力收紧文件 ACL 为当前用户独占，避免 chmod(0o600) 失效。"""
    if os.name != "nt":
        return
    user = os.environ.get("USERNAME", "").strip()
    if not user:
        return
    domain = os.environ.get("USERDOMAIN", "").strip()
    principal = f"{domain}\\{user}" if domain else user
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with contextlib.suppress(Exception):
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(F)"],
            check=False,
            capture_output=True,
            timeout=5.0,
            creationflags=creationflags,
        )


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        _restrict_windows_acl(path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def load_or_create_keyfile(key_path: Path | str) -> bytes:
    """加载或生成独立 32 字节密钥文件（绝不存入 SQLite）。"""
    path = Path(key_path)
    if path.is_file():
        key = path.read_bytes()
        if len(key) != _KEY_LEN:
            raise VaultCorruptError(f"invalid keyfile length: {len(key)}")
        return key
    key = os.urandom(_KEY_LEN)
    _atomic_write_private(path, key)
    return key


@dataclass(frozen=True)
class VaultInjectionResult:
    """源站绑定凭据解析结果。"""

    headers: dict[str, str]
    injected: bool
    origin_mismatch: bool = False
    credential_not_found: bool = False

    def __repr__(self) -> str:
        return (
            f"VaultInjectionResult(injected={self.injected}, "
            f"origin_mismatch={self.origin_mismatch}, "
            f"credential_not_found={self.credential_not_found}, "
            f"header_count={len(self.headers)})"
        )


@dataclass(frozen=True)
class _VaultRecord:
    principal: str
    allowed_origins: tuple[tuple[str, str, int], ...]
    headers: dict[str, str]

    def __repr__(self) -> str:
        return (
            f"_VaultRecord(principal={self.principal!r}, "
            f"origins={len(self.allowed_origins)}, headers={len(self.headers)})"
        )


def _extract_secret_tokens(headers: Mapping[str, str]) -> set[str]:
    """提取头值及内部子串（含短凭据、带引号 Cookie、Basic 解码密码）供全链路脱敏兜底。"""
    tokens: set[str] = set()

    def _add(candidate: str) -> None:
        c = candidate.strip()
        if len(c) >= _MIN_SECRET_LEN:
            tokens.add(c)

    for name, value in headers.items():
        v = value.strip()
        _add(v)
        low_name = name.strip().lower()
        if low_name in ("authorization", "proxy-authorization"):
            parts = v.split(None, 1)
            if len(parts) == 2:
                scheme = parts[0].strip().lower()
                cred = parts[1].strip()
                _add(cred)
                if scheme == "basic":
                    padded = cred + "=" * ((4 - len(cred) % 4) % 4)
                    try:
                        decoded_bytes = base64.b64decode(padded, validate=False)
                        decoded = decoded_bytes.decode("utf-8", errors="ignore")
                    except (binascii.Error, ValueError):
                        decoded = ""
                    if decoded:
                        _add(decoded)
                        if ":" in decoded:
                            _, pwd = decoded.split(":", 1)
                            _add(pwd)
        if low_name == "cookie":
            for seg in v.split(";"):
                if "=" in seg:
                    _, cval = seg.split("=", 1)
                    cval_s = cval.strip()
                    _add(cval_s)
                    if len(cval_s) >= 2 and cval_s[0] == cval_s[-1] and cval_s[0] in ('"', "'"):
                        _add(cval_s[1:-1])
    return tokens


def scrub_secrets(text: str, secrets: Iterable[str]) -> str:
    """将文本中出现的任意已知凭据明文确定性替换为 «REDACTED:vault:<hash6>»。"""
    if not text:
        return text
    # 按长度降序替换，防止短子串破坏长令牌匹配
    ordered = sorted({s for s in secrets if len(s) >= _MIN_SECRET_LEN}, key=len, reverse=True)
    out = text
    for secret in ordered:
        if secret in out:
            out = out.replace(secret, make_redacted("vault", secret))
    return out


class SessionVault:
    """进程外网关凭据保险库：加密文件落盘 + 源站精确绑定注入 + 全链路脱敏。"""

    def __init__(
        self,
        vault_path: Path | str | None = None,
        key_path: Path | str | None = None,
        *,
        master_key: bytes | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._vault_path = Path(vault_path) if vault_path is not None else None
        self._key_path = Path(key_path) if key_path is not None else None
        if master_key is not None:
            if len(master_key) != _KEY_LEN:
                raise VaultError("master_key must be 32 bytes")
            self._key = master_key
        elif self._key_path is not None:
            self._key = load_or_create_keyfile(self._key_path)
        else:
            self._key = os.urandom(_KEY_LEN)
        self._records: dict[str, _VaultRecord] = {}
        self._vault_stat: tuple[int, int] | None = None
        if self._vault_path is not None and self._vault_path.is_file():
            st = self._vault_path.stat()
            self._load_unlocked()
            self._vault_stat = (st.st_mtime_ns, st.st_size)

    def reload_if_changed(self) -> bool:
        """以只读方式检测密文文件 mtime/size 变化并在校验通过后热重载。"""
        with self._lock:
            if self._vault_path is None or not self._vault_path.is_file():
                return False
            st = self._vault_path.stat()
            sig = (st.st_mtime_ns, st.st_size)
            if sig == self._vault_stat:
                return False
            self._load_unlocked()
            self._vault_stat = sig
            return True

    def __repr__(self) -> str:
        with self._lock:
            return f"SessionVault(principals={sorted(self._records.keys())})"

    def set_principal(
        self,
        principal: str,
        *,
        allowed_origins: Iterable[str | tuple[str, str, int]],
        headers: Mapping[str, str],
    ) -> None:
        """注册或更新主体凭据并加密落盘（若配置了 vault_path）。"""
        p = principal.strip().lower()
        if not p or p == "anon":
            raise ValueError("principal must be non-empty and cannot be 'anon'")
        norm_origins = tuple(sorted({normalize_origin(o) for o in allowed_origins}))
        if not norm_origins:
            raise ValueError("allowed_origins must be non-empty")
        clean_headers = {str(k): str(v) for k, v in headers.items() if str(k).strip()}
        if not clean_headers:
            raise ValueError("headers must be non-empty")

        with self._lock:
            if self._vault_path is not None and self._vault_path.is_file():
                self.reload_if_changed()
            self._records[p] = _VaultRecord(
                principal=p,
                allowed_origins=norm_origins,
                headers=clean_headers,
            )
            if self._vault_path is not None:
                self._save_unlocked()

    def remove_principal(self, principal: str) -> bool:
        with self._lock:
            if self._vault_path is not None and self._vault_path.is_file():
                self.reload_if_changed()
            removed = self._records.pop(principal.strip().lower(), None) is not None
            if removed and self._vault_path is not None:
                self._save_unlocked()
            return removed

    def has_principal(self, principal: str) -> bool:
        with self._lock:
            self.reload_if_changed()
            return principal.strip().lower() in self._records

    def list_principals(self) -> tuple[str, ...]:
        with self._lock:
            self.reload_if_changed()
            return tuple(sorted(self._records.keys()))

    def resolve_headers(
        self,
        principal: str,
        origin: str | tuple[str, str, int],
    ) -> VaultInjectionResult:
        """按 (scheme, host, port) 精确匹配决定是否注入凭据（Fail-Closed）。

        - `anon`：显式匿名主体，不注入凭据，正常放行。
        - 非 `anon` 且未在 SessionVault 登记的主体：Fail-Closed 拒绝，
          返回 credential_not_found=True（绝不静默降级为匿名）。
        - 已登记凭据的主体：
          - origin 精确命中 allowed_origins → 返回凭据头副本（injected=True）。
          - origin 未命中 → 绝不注入，返回 origin_mismatch=True。
        """
        p = principal.strip().lower()
        if p == "anon":
            return VaultInjectionResult(
                headers={},
                injected=False,
                origin_mismatch=False,
                credential_not_found=False,
            )
        norm_origin = normalize_origin(origin)
        with self._lock:
            self.reload_if_changed()
            rec = self._records.get(p)
            if rec is None:
                return VaultInjectionResult(
                    headers={},
                    injected=False,
                    origin_mismatch=False,
                    credential_not_found=True,
                )
            if norm_origin not in rec.allowed_origins:
                return VaultInjectionResult(
                    headers={},
                    injected=False,
                    origin_mismatch=True,
                    credential_not_found=False,
                )
            return VaultInjectionResult(
                headers=dict(rec.headers),
                injected=True,
                origin_mismatch=False,
                credential_not_found=False,
            )

    def secret_values(self) -> tuple[str, ...]:
        """返回用于脱敏兜底的已知凭据值集合（仅限网关内部脱敏管线调用）。"""
        with self._lock:
            self.reload_if_changed()
            tokens: set[str] = set()
            for rec in self._records.values():
                tokens.update(_extract_secret_tokens(rec.headers))
            return tuple(sorted(tokens, key=len, reverse=True))

    def scrub_text(self, text: str) -> str:
        return scrub_secrets(text, self.secret_values())

    def scrub_headers(self, headers: Mapping[str, str]) -> dict[str, str]:
        secrets = self.secret_values()
        return {k: scrub_secrets(v, secrets) for k, v in headers.items()}

    def _save_unlocked(self) -> None:
        assert self._vault_path is not None
        payload: dict[str, Any] = {
            "version": 1,
            "principals": {
                p: {
                    "allowed_origins": [list(o) for o in rec.allowed_origins],
                    "headers": rec.headers,
                }
                for p, rec in sorted(self._records.items())
            },
        }
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        encrypted = encrypt_blob(self._key, raw)
        _atomic_write_private(self._vault_path, encrypted)
        st = self._vault_path.stat()
        self._vault_stat = (st.st_mtime_ns, st.st_size)

    def _load_unlocked(self) -> None:
        assert self._vault_path is not None
        encrypted = self._vault_path.read_bytes()
        raw = decrypt_blob(self._key, encrypted)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptError("decrypted vault payload is not valid JSON") from exc
        if not isinstance(data, dict) or not isinstance(data.get("principals"), dict):
            raise VaultCorruptError("unexpected vault schema")

        loaded: dict[str, _VaultRecord] = {}
        for p, item in data["principals"].items():
            if not isinstance(item, dict):
                continue
            origins = tuple(
                normalize_origin((str(o[0]), str(o[1]), int(o[2])))
                for o in item.get("allowed_origins", [])
            )
            headers = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
            norm_p = str(p).strip().lower()
            if not norm_p or norm_p == "anon":
                continue
            loaded[norm_p] = _VaultRecord(
                principal=norm_p,
                allowed_origins=origins,
                headers=headers,
            )
        self._records = loaded
