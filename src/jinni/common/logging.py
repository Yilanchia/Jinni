"""日志封装：统一 `jinni.*` 命名空间；幂等配置。"""

from __future__ import annotations

import logging as _logging

ROOT_LOGGER_NAME = "jinni"
_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def get_logger(name: str | None = None) -> _logging.Logger:
    """返回 `jinni` 命名空间下的 logger。"""
    if not name or name == ROOT_LOGGER_NAME:
        return _logging.getLogger(ROOT_LOGGER_NAME)
    if name.startswith(ROOT_LOGGER_NAME + "."):
        return _logging.getLogger(name)
    return _logging.getLogger(f"{ROOT_LOGGER_NAME}.{name}")


def configure_logging(level: int | str = "INFO") -> _logging.Logger:
    """配置根 `jinni` logger；重复调用不会叠加 handler。"""
    logger = get_logger()
    logger.setLevel(level)
    if not any(getattr(h, "_jinni", False) for h in logger.handlers):
        handler = _logging.StreamHandler()
        handler.setFormatter(_logging.Formatter(_FORMAT))
        handler._jinni = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.propagate = False
    return logger
