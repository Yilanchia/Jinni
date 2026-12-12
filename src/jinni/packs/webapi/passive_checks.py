"""v3.1.0 Slice 1: 安全只读请求头校验与高准确率配置/策略实证器（严禁 import jinni.ledger）。"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Literal
from urllib.parse import urlsplit

from jinni.contracts._base import ContractModel
from jinni.contracts.egress import FORBIDDEN_REQUEST_HEADERS
from jinni.packs.webapi.fingerprint import HostBaseline, matches_soft404

SAFE_CUSTOM_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "origin",
        "accept",
        "accept-language",
        "x-requested-with",
        "x-api-version",
        "content-type",
    }
)

_HEADER_NAME_RE = re.compile(r"^[a-z0-9-]{1,40}$")
_CTRL_CHAR_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_ENV_SIGNATURE_RE = re.compile(
    r"^(?:APP_KEY|DB_PASSWORD|DATABASE_URL|SECRET_KEY|AWS_SECRET_ACCESS_KEY|REDIS_URL)\s*=",
    re.MULTILINE,
)


class AuditFinding(ContractModel):
    """配置与只读策略实证器的结构化输出。"""

    check_kind: Literal["cors_credentials", "open_redirect", "readonly_exposure"]
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    title: str
    target_url: str
    evidence_summary: str
    remediation: str


def sanitize_custom_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """仅放行受控只读自定义请求头，严禁透传 Authorization/Cookie/Host 覆写头或控制字符。"""
    if not headers:
        return {}
    if len(headers) > 8:
        raise ValueError("单次请求自定义请求头数量不能超过 8 个")
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in headers.items():
        name = str(raw_k or "").strip().lower()
        if not name or not _HEADER_NAME_RE.fullmatch(name):
            raise ValueError(f"非法请求头名称: {raw_k!r}")
        if name in FORBIDDEN_REQUEST_HEADERS:
            raise ValueError(f"禁止自定义敏感或路由覆写请求头: {name!r}")
        if name not in SAFE_CUSTOM_REQUEST_HEADERS:
            raise ValueError(f"请求头 {name!r} 不在安全只读白名单中")
        val = str(raw_v or "").strip()
        if not val or _CTRL_CHAR_RE.search(val) or len(val) > 200:
            raise ValueError(f"请求头 {name!r} 值非法或包含换行控制符")
        cleaned[name] = val
    return cleaned


def audit_cors_headers(
    origin_sent: str,
    response_headers: Mapping[str, str],
    *,
    target_url: str,
) -> AuditFinding | None:
    """检查响应是否同时反射不可信 Origin 与 Allow-Credentials: true（严格过滤无害通配符 *）。"""
    lowered = {str(k).lower(): str(v).strip() for k, v in response_headers.items()}
    acao = lowered.get("access-control-allow-origin", "")
    acac = lowered.get("access-control-allow-credentials", "").lower()
    if not acao or acac != "true":
        return None
    clean_sent = origin_sent.strip()
    if acao == clean_sent or acao.lower() == "null":
        return AuditFinding(
            check_kind="cors_credentials",
            severity="HIGH",
            title=f"[CORS] {target_url} 允许携带凭据的任意/空 Origin 跨域读取",
            target_url=target_url,
            evidence_summary=(
                f"发送 Origin={clean_sent} 时，响应返回 "
                f"Access-Control-Allow-Origin={acao} 且 Access-Control-Allow-Credentials=true。"
            ),
            remediation=(
                "禁止原样反射请求 Origin 或放行 null；改为严格匹配受信任域名静态白名单，"
                "并在无需跨域 Cookie 场景下移除 Allow-Credentials。"
            ),
        )
    return None


def audit_redirect_location(
    probe_domain: str,
    status_code: int,
    response_headers: Mapping[str, str],
    *,
    target_url: str,
) -> AuditFinding | None:
    """结合网关禁用重定向后的 3xx Location，核查是否跳往外部检测域名。"""
    if not 300 <= int(status_code) < 400:
        return None
    lowered = {str(k).lower(): str(v).strip() for k, v in response_headers.items()}
    loc = lowered.get("location", "")
    if not loc:
        return None
    cand = f"https:{loc}" if loc.startswith("//") else loc
    try:
        parsed = urlsplit(cand)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    needle = probe_domain.strip().lower()
    if host and (host == needle or host.endswith("." + needle)):
        return AuditFinding(
            check_kind="open_redirect",
            severity="MEDIUM",
            title=f"[Open Redirect] {target_url} 存在未经校验的外部重定向跳转",
            target_url=target_url,
            evidence_summary=(
                f"状态码 {status_code} 响应头 Location={loc[:160]} 直接指向外部测试域 {needle}。"
            ),
            remediation="对跳转目标 URL 实施同源或白名单域名精确校验，禁止直接透传外部重定向地址。",
        )
    return None


def audit_readonly_exposure(
    path: str,
    status_code: int,
    body: str,
    *,
    target_url: str,
    baseline: HostBaseline | None = None,
) -> AuditFinding | None:
    """使用严格内容指纹 + Soft-404 基线过滤，检测敏感配置/元数据/内省接口暴露。"""
    if int(status_code) != 200 or not body:
        return None
    if baseline is not None:
        matched_soft404, _ = matches_soft404(baseline, status_code, body)
        if matched_soft404:
            return None

    clean_path = path.split("?", 1)[0].strip().lower()
    trimmed = body.lstrip()

    if clean_path == "/.git/head" and trimmed.startswith("ref: refs/"):
        return AuditFinding(
            check_kind="readonly_exposure",
            severity="HIGH",
            title=f"[Exposure] {target_url} 暴露 .git/HEAD 源码仓库元信息",
            target_url=target_url,
            evidence_summary=f"200 响应命中 Git HEAD 指纹：{trimmed[:100]}。",
            remediation="在 Web 服务器/反向代理层全面禁止访问 /.git 及所有隐藏点文件目录。",
        )

    if clean_path == "/.env" and _ENV_SIGNATURE_RE.search(body):
        return AuditFinding(
            check_kind="readonly_exposure",
            severity="HIGH",
            title=f"[Exposure] {target_url} 暴露 .env 环境配置结构",
            target_url=target_url,
            evidence_summary="200 响应命中标准环境变量配置键特征（已自动脱敏预览）。",
            remediation="立即将 .env 移出 Web 根目录，在网关层拦截对点文件的访问并轮换受影响密钥。",
        )

    if trimmed.startswith("{"):
        try:
            doc = json.loads(trimmed)
        except ValueError:
            return None
        if not isinstance(doc, dict):
            return None

        data_obj = doc.get("data")
        if (
            clean_path.endswith("/graphql")
            and isinstance(data_obj, dict)
            and isinstance(data_obj.get("__schema"), dict)
        ):
            types = data_obj["__schema"].get("types")
            cnt = len(types) if isinstance(types, list) else 0
            return AuditFinding(
                check_kind="readonly_exposure",
                severity="MEDIUM",
                title=f"[GraphQL] {target_url} 开启未受限 Introspection Schema 内省",
                target_url=target_url,
                evidence_summary=(
                    f"只读 GraphQL 内省查询成功返回 __schema 结构（约 {cnt} 个类型）。"
                ),
                remediation="在生产环境关闭 GraphQL Introspection 或限制仅内部研发角色可见。",
            )

        if (
            ("openapi" in doc or "swagger" in doc)
            and isinstance(doc.get("paths"), dict)
            and clean_path in ("/openapi.json", "/swagger.json", "/v3/api-docs")
        ):
            return AuditFinding(
                check_kind="readonly_exposure",
                severity="LOW",
                title=f"[Exposure] {target_url} 公开暴露 OpenAPI/Swagger 接口规范",
                target_url=target_url,
                evidence_summary=f"200 响应包含完整 paths 定义（共 {len(doc['paths'])} 条路径）。",
                remediation="对外部生产环境关闭交互式文档端点或限制仅内网/授权开发者访问。",
            )

        if clean_path.startswith("/actuator/") and (
            "propertySources" in doc or "activeProfiles" in doc
        ):
            return AuditFinding(
                check_kind="readonly_exposure",
                severity="HIGH",
                title=f"[Actuator] {target_url} 暴露 Spring Boot 运行时环境配置",
                target_url=target_url,
                evidence_summary=(
                    "200 响应包含 Spring Actuator activeProfiles / propertySources 结构。"
                ),
                remediation="关闭或通过管理端口隔离 Actuator 敏感端点，仅保留受控健康探针。",
            )

    return None
