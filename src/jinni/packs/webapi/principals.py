"""多主体会话矩阵配置（仅逻辑代号与凭据引用，禁存明文，M1-19）。"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from jinni.contracts._base import ContractModel


class PrincipalEntry(ContractModel):
    principal: str
    credential_ref: str = ""
    role: str = "user"


class PrincipalsConfig(ContractModel):
    shared_tenancy: Literal["NO", "YES", "UNKNOWN"] = "UNKNOWN"
    principals: tuple[PrincipalEntry, ...] = ()

    def other_principals(self, owner: str) -> tuple[str, ...]:
        return tuple(
            p.principal
            for p in self.principals
            if p.principal not in (owner, "anon")
        )


def parse_principals_toml(text: str) -> PrincipalsConfig:
    data = tomllib.loads(text)
    shared = str(data.get("shared_tenancy", "UNKNOWN")).upper()
    if shared not in ("NO", "YES", "UNKNOWN"):
        raise ValueError(f"invalid shared_tenancy: {shared!r}")
    raw_list = data.get("principals", [])
    if not isinstance(raw_list, list):
        raise ValueError("principals must be a list")
    entries = tuple(
        PrincipalEntry(
            principal=str(item["principal"]),
            credential_ref=str(item.get("credential_ref", "")),
            role=str(item.get("role", "user")),
        )
        for item in raw_list
        if isinstance(item, dict) and "principal" in item
    )
    return PrincipalsConfig(shared_tenancy=shared, principals=entries)  # type: ignore[arg-type]


def load_principals_toml(path: Path | str) -> PrincipalsConfig:
    return parse_principals_toml(Path(path).read_text(encoding="utf-8"))
