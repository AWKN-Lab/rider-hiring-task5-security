"""RBAC：角色 × 城市/站点作用域。

角色：
  admin    —— 全城市全站点，可读写、可 detokenize、可执行清理；
  operator —— 仅限被授权的 (city, site)，可读写、可 detokenize（需理由）；
  auditor  —— 只读审计日志（全城市），不可读候选人 PII、不可 detokenize、不可写。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Action = Literal["read_pii", "write_pii", "detokenize", "read_audit", "run_cleanup", "withdraw_consent"]

ROLE_ACTIONS: dict[str, set[str]] = {
    "admin": {"read_pii", "write_pii", "detokenize", "read_audit", "run_cleanup", "withdraw_consent"},
    "operator": {"read_pii", "write_pii", "detokenize"},
    "auditor": {"read_audit"},
}


class AccessDenied(PermissionError):
    """越权访问。HTTP 层映射为 403。"""

    def __init__(self, role: str, action: str, city: str = "", site: str = ""):
        self.role, self.action, self.city, self.site = role, action, city, site
        super().__init__(f"角色 {role} 无权执行 {action}（city={city}, site={site}）")


@dataclass
class Principal:
    actor: str
    role: str
    city: str = ""   # operator 的授权城市
    site: str = ""   # operator 的授权站点


def check(principal: Principal, action: Action, *, city: str = "", site: str = "") -> None:
    """通过则返回；越权抛 AccessDenied（API 层转 403）。"""
    allowed = ROLE_ACTIONS.get(principal.role, set())
    if action not in allowed:
        raise AccessDenied(principal.role, action, city, site)
    if principal.role == "operator":
        if city and principal.city != city:
            raise AccessDenied(principal.role, action, city, site)
        if site and principal.site != site:
            raise AccessDenied(principal.role, action, city, site)
