"""全局异常层级。"""

from __future__ import annotations


class JinniError(Exception):
    """所有 jinni 自定义异常的基类。"""


class InvalidIdError(JinniError, ValueError):
    """ID 格式或前缀不合法。"""


class InvalidLocatorError(JinniError, ValueError):
    """证据定位串（locator）无法解析。"""


class SpanOutOfRange(JinniError, ValueError):
    """证据片段超出允许范围（越界读取）。"""


class NotConfigured(JinniError):
    """依赖的可选组件（如 LLM 路由）在当前里程碑未配置。"""
