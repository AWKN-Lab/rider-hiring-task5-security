"""AC3 + AC4：detokenize 拒绝双情形写审计；哈希链篡改检测。"""
from __future__ import annotations

import pytest
from sqlalchemy import select, text

from app import audit, tokenization
from app.tokenization import PermissionDenied, ReasonRequired


def _setup(db):
    tokenization.ensure_keyring(db)
    return tokenization.tokenize(db, pii_type="phone", value="13800138000", subject_id="s1")


def test_detokenize_denied_no_permission_audited(db):
    tok = _setup(db)
    db.commit()
    with pytest.raises(PermissionDenied):
        tokenization.detokenize(db, token=tok, actor="aud1", role="auditor", reason="想看看")
    db.commit()
    row = db.execute(select(audit.AuditLog).order_by(audit.AuditLog.id.desc()).limit(1)).scalar_one()
    assert row.action == "detokenize" and row.allowed is False
    assert "permission" in row.detail


def test_detokenize_denied_no_reason_audited(db):
    tok = _setup(db)
    db.commit()
    with pytest.raises(ReasonRequired):
        tokenization.detokenize(db, token=tok, actor="op1", role="operator", reason="")
    db.commit()
    row = db.execute(select(audit.AuditLog).order_by(audit.AuditLog.id.desc()).limit(1)).scalar_one()
    assert row.action == "detokenize" and row.allowed is False
    assert "reason_required" in row.detail


def test_chain_valid_after_normal_ops(db):
    _setup(db)
    db.commit()
    tampered, total = audit.verify_chain(db)
    assert tampered == [] and total >= 1


def test_tamper_detected_with_line_number(db):
    """篡改任意一行，校验脚本能指出被篡改的位置。"""
    _setup(db)
    for i in range(5):
        audit.append_audit(db, actor=f"user{i}", role="operator", action="read_pii", resource=f"cand/{i}")
    db.commit()

    rows = db.execute(select(audit.AuditLog).order_by(audit.AuditLog.id.asc())).scalars().all()
    assert len(rows) >= 6
    target = rows[2]  # 篡改第 3 行
    target.detail = '{"tampered": true}'
    db.commit()

    tampered, total = audit.verify_chain(db)
    expected_line = 3  # 1-based
    assert expected_line in tampered, f"应检出第 {expected_line} 行被篡改，实际: {tampered}"
    assert total == len(rows)


def test_tamper_middle_row_breaks_link_detection(db):
    """直接改库（绕过应用层）也能被发现：模拟攻击者 UPDATE。"""
    _setup(db)
    for i in range(4):
        audit.append_audit(db, actor=f"user{i}", role="operator", action="action{i}")
    db.commit()
    second = db.execute(text("SELECT id FROM audit_log ORDER BY id LIMIT 1 OFFSET 1")).scalar()
    db.execute(text("UPDATE audit_log SET actor = 'attacker' WHERE id = :i"), {"i": second})
    db.commit()
    tampered, _ = audit.verify_chain(db)
    assert 2 in tampered
