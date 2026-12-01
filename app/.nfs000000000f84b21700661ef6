"""保留与删除：到期清理（删除/匿名化 + 留痕）与撤回同意立即删除。

时间全部通过注入的 now() 取得，测试用 freezegun 快进，演示脚本用显式时钟。
"""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import audit
from .models import CandidatePII, ConsentRecord, DeletionLog, TokenMap

_ANON_PREFIX = "ANONYMIZED"


def _hash_subject(subject_id: str) -> str:
    import hashlib

    return hashlib.sha256(subject_id.encode()).hexdigest()[:16]


def ensure_consent(session: Session, subject_id: str, given: bool = True,
                   now: datetime | None = None) -> ConsentRecord:
    now = now or datetime.utcnow()
    row = session.execute(select(ConsentRecord).where(ConsentRecord.subject_id == subject_id)).scalar_one_or_none()
    if row is None:
        row = ConsentRecord(subject_id=subject_id, consent_given=given, updated_at=now)
        session.add(row)
    else:
        row.consent_given = given
        row.updated_at = now
    session.flush()
    return row


def withdraw_consent(session: Session, *, subject_id: str, actor: str = "system",
                     now: datetime | None = None) -> int:
    """撤回同意：立即删除该主体的 PII 与 token 映射，写删除记录与审计。返回删除条数。"""
    now = now or datetime.utcnow()
    ensure_consent(session, subject_id, given=False, now=now)
    pii_rows = session.execute(select(CandidatePII).where(CandidatePII.subject_id == subject_id)).scalars().all()
    token_rows = session.execute(select(TokenMap).where(TokenMap.subject_id == subject_id)).scalars().all()
    removed = 0
    for row in pii_rows:
        session.add(DeletionLog(subject_id=subject_id, entity="candidate_pii", action="deleted",
                                performed_by=actor, detail=f"撤回同意，立即删除（城市={row.city}/站点={row.site}）", ts=now))
        removed += 1
    for row in token_rows:
        session.add(DeletionLog(subject_id=subject_id, entity="token_map", action="deleted",
                                performed_by=actor, detail=f"撤回同意，立即删除 token（{row.token}）", ts=now))
        removed += 1
    if pii_rows or token_rows:
        session.execute(delete(CandidatePII).where(CandidatePII.subject_id == subject_id))
        session.execute(delete(TokenMap).where(TokenMap.subject_id == subject_id))
    audit.append_audit(session, actor=actor, role="admin", action="consent_withdraw_delete",
                       resource=f"subject/{subject_id}", allowed=True,
                       reason="撤回同意，立即删除", detail={"removed": removed}, now=now)
    return removed


def run_cleanup(session: Session, *, now: datetime, retention_days: int,
                actor: str = "retention-job") -> dict:
    """到期清理：超过保留期的候选人数据匿名化（PII 字段置为 ANONYMIZED:<hash>），
    对应 token 映射删除，全部写 deletion_log 与审计。"""
    cutoff = now - timedelta(days=retention_days)
    expired = session.execute(select(CandidatePII).where(CandidatePII.created_at < cutoff)).scalars().all()
    stats = {"anonymized": 0, "tokens_deleted": 0}
    for row in expired:
        anon = f"{_ANON_PREFIX}:{_hash_subject(row.subject_id)}"
        row.name, row.phone, row.id_card, row.address = anon, anon, anon, anon
        session.add(DeletionLog(subject_id=row.subject_id, entity="candidate_pii", action="anonymized",
                                performed_by=actor,
                                detail=f"超过保留期 {retention_days} 天（创建于 {row.created_at:%Y-%m-%d}），已匿名化", ts=now))
        stats["anonymized"] += 1
        token_rows = session.execute(select(TokenMap).where(TokenMap.subject_id == row.subject_id)).scalars().all()
        for t in token_rows:
            session.add(DeletionLog(subject_id=row.subject_id, entity="token_map", action="deleted",
                                    performed_by=actor, detail=f"到期清理删除 token（{t.token}）", ts=now))
            stats["tokens_deleted"] += 1
        if token_rows:
            session.execute(delete(TokenMap).where(TokenMap.subject_id == row.subject_id))
    audit.append_audit(session, actor=actor, role="system", action="retention_cleanup",
                       resource="candidate_pii", allowed=True,
                       reason=f"保留期 {retention_days} 天到期清理",
                       detail={"cutoff": cutoff.strftime("%Y-%m-%d"), **stats}, now=now)
    return stats
