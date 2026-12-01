"""AC5：保留期清理（时间快进）与撤回同意立即删除。"""
from __future__ import annotations

from datetime import datetime, timedelta

from freezegun import freeze_time
from sqlalchemy import select

from app import retention, tokenization
from app.models import CandidatePII, DeletionLog, TokenMap

RETENTION_DAYS = 90


def test_expired_data_anonymized_with_deletion_log(db):
    t0 = datetime(2026, 1, 1, 9, 0, 0)
    with freeze_time(t0):
        tokenization.ensure_keyring(db)
        db.add(CandidatePII(subject_id="old-1", name="王小明", phone="13800138000",
                            id_card="110105199001010011", address="北京市海淀区中关村大街1号",
                            city="北京", site="望京站", created_at=datetime.utcnow()))
        tok = tokenization.tokenize(db, pii_type="phone", value="13800138000", subject_id="old-1")
        db.commit()

    # 快进 89 天：未到期，不动
    # 快进 89 天：未到期，不动；期间新增一条新数据
    with freeze_time(t0 + timedelta(days=89)):
        db.add(CandidatePII(subject_id="new-1", name="李小红", phone="13900139000",
                            city="北京", site="望京站", created_at=datetime.utcnow()))
        db.commit()
        stats = retention.run_cleanup(db, now=datetime.utcnow(), retention_days=RETENTION_DAYS)
        db.commit()
        assert stats["anonymized"] == 0
        row = db.execute(select(CandidatePII).where(CandidatePII.subject_id == "old-1")).scalar_one()
        assert row.phone == "13800138000"

    # 快进到第 91 天：到期 → 匿名化 + token 删除 + 删除记录
    with freeze_time(t0 + timedelta(days=91)):
        stats = retention.run_cleanup(db, now=datetime.utcnow(), retention_days=RETENTION_DAYS)
        db.commit()
        assert stats["anonymized"] == 1 and stats["tokens_deleted"] == 1
        old = db.execute(select(CandidatePII).where(CandidatePII.subject_id == "old-1")).scalar_one()
        assert old.phone.startswith("ANONYMIZED:") and old.name.startswith("ANONYMIZED:")
        assert "13800138000" not in old.phone
        assert db.execute(select(TokenMap).where(TokenMap.token == tok)).scalar_one_or_none() is None
        logs = db.execute(select(DeletionLog).where(DeletionLog.subject_id == "old-1")).scalars().all()
        actions = {l.action for l in logs}
        assert "anonymized" in actions and "deleted" in actions
        # 未到期数据不受影响
        new = db.execute(select(CandidatePII).where(CandidatePII.subject_id == "new-1")).scalar_one()
        assert new.phone == "13900139000"


def test_withdraw_consent_deletes_immediately(db):
    tokenization.ensure_keyring(db)
    db.add(CandidatePII(subject_id="w-1", name="王小明", phone="13800138000", city="北京", site="望京站"))
    tok = tokenization.tokenize(db, pii_type="phone", value="13800138000", subject_id="w-1")
    db.commit()

    removed = retention.withdraw_consent(db, subject_id="w-1", actor="op1")
    db.commit()
    assert removed == 2  # 1 条 PII + 1 条 token
    assert db.execute(select(CandidatePII).where(CandidatePII.subject_id == "w-1")).scalar_one_or_none() is None
    assert db.execute(select(TokenMap).where(TokenMap.token == tok)).scalar_one_or_none() is None
    logs = db.execute(select(DeletionLog).where(DeletionLog.subject_id == "w-1")).scalars().all()
    assert len(logs) == 2 and all(l.action == "deleted" for l in logs)
