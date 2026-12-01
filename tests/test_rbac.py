"""AC6：RBAC——角色 × 城市/站点作用域，越权拒绝，每角色有用例。"""
from __future__ import annotations

import pytest

from app import rbac, tokenization
from app.models import CandidatePII


@pytest.fixture()
def seeded(db):
    tokenization.ensure_keyring(db)
    db.add(CandidatePII(subject_id="bj-wj-1", name="王小明", phone="13800138000",
                        city="北京", site="望京站"))
    db.commit()
    return db


def test_operator_own_scope_allowed(seeded):
    p = rbac.Principal("op1", "operator", city="北京", site="望京站")
    rbac.check(p, "read_pii", city="北京", site="望京站")  # 不抛即通过


def test_operator_other_city_denied(seeded):
    p = rbac.Principal("op1", "operator", city="北京", site="望京站")
    with pytest.raises(rbac.AccessDenied):
        rbac.check(p, "read_pii", city="上海", site="望京站")


def test_operator_other_site_denied(seeded):
    p = rbac.Principal("op1", "operator", city="北京", site="望京站")
    with pytest.raises(rbac.AccessDenied):
        rbac.check(p, "read_pii", city="北京", site="国贸站")


def test_auditor_cannot_read_pii_but_can_read_audit(seeded):
    p = rbac.Principal("aud1", "auditor")
    with pytest.raises(rbac.AccessDenied):
        rbac.check(p, "read_pii", city="北京", site="望京站")
    with pytest.raises(rbac.AccessDenied):
        rbac.check(p, "detokenize")
    rbac.check(p, "read_audit")  # 审计员可读审计日志（全城市）


def test_admin_full_access(seeded):
    p = rbac.Principal("ad1", "admin")
    rbac.check(p, "read_pii", city="上海", site="任意站")
    rbac.check(p, "run_cleanup")
    rbac.check(p, "withdraw_consent")


def test_operator_cannot_run_cleanup(seeded):
    p = rbac.Principal("op1", "operator", city="北京", site="望京站")
    with pytest.raises(rbac.AccessDenied):
        rbac.check(p, "run_cleanup")
