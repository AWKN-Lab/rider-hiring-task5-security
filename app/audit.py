"""哈希链审计日志：追加 + 逐行校验。

链式定义：row_hash = sha256( prev_hash | ts | actor | role | action | resource | allowed | reason | detail )
首行 prev_hash = 64 个 '0'。任何一行被改（含删除中间行导致的断链）都会在校验时暴露。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog

GENESIS = "0" * 64


def _canon(ts: datetime, actor: str, role: str, action: str, resource: str,
           allowed: bool, reason: str, detail: str) -> str:
    payload = {
        "ts": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3],
        "actor": actor,
        "role": role,
        "action": action,
        "resource": resource,
        "allowed": bool(allowed),
        "reason": reason,
        "detail": detail,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_hash(prev_hash: str, ts: datetime, actor: str, role: str, action: str,
                 resource: str, allowed: bool, reason: str, detail: str) -> str:
    line = "|".join([prev_hash, _canon(ts, actor, role, action, resource, allowed, reason, detail)])
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def append_audit(session: Session, *, actor: str, role: str, action: str, resource: str = "",
                 allowed: bool = True, reason: str = "", detail: dict | None = None,
                 now: datetime | None = None) -> AuditLog:
    ts = now or datetime.utcnow()
    detail_json = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
    last = session.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last.row_hash if last else GENESIS
    row_hash = compute_hash(prev_hash, ts, actor, role, action, resource, allowed, reason, detail_json)
    entry = AuditLog(ts=ts, actor=actor, role=role, action=action, resource=resource,
                     allowed=allowed, reason=reason, detail=detail_json,
                     prev_hash=prev_hash, row_hash=row_hash)
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session) -> tuple[list[int], int]:
    """逐行校验。返回 (被篡改行号列表(按 id 排序的 1-based 序号), 总行数)。

    判定规则：
      1) 重算 row_hash 与存储值不符 → 该行被篡改；
      2) prev_hash 与前一行 row_hash 不衔接 → 断链，该行及后一行均报出。
    """
    rows = session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    tampered: list[int] = []
    prev_stored = GENESIS
    for idx, row in enumerate(rows, start=1):
        recomputed = compute_hash(row.prev_hash, row.ts, row.actor, row.role, row.action,
                                  row.resource, row.allowed, row.reason, row.detail)
        if recomputed != row.row_hash:
            if idx not in tampered:
                tampered.append(idx)
        if row.prev_hash != prev_stored:
            # 断链：本行 prev_hash 对不上前一行；前一行若因篡改已报则不重复
            if (idx - 1) >= 1 and (idx - 1) not in tampered:
                tampered.append(idx - 1)
            if idx not in tampered:
                tampered.append(idx)
        prev_stored = row.row_hash
    return sorted(set(tampered)), len(rows)
