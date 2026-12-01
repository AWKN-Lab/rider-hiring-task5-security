"""API 层端到端：HTTP 403 越权、tokenize/detokenize 契约、审计校验接口。"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.api import app
from app.db import make_session_factory
from app.models import Base
from sqlalchemy import create_engine

from conftest import _URL


@pytest.fixture()
def client():
    eng = create_engine(_URL)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    eng.dispose()
    with TestClient(app) as c:
        yield c


H_OP = {"X-Actor": "op1", "X-Role": "operator", "X-City": "wangjing-city", "X-Site": "wangjing-site"}
H_OP_OTHER_CITY = {"X-Actor": "op2", "X-Role": "operator", "X-City": "xujiahui-city", "X-Site": "xujiahui-site"}
H_AUD = {"X-Actor": "aud1", "X-Role": "auditor"}
H_ADMIN = {"X-Actor": "ad1", "X-Role": "admin"}


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_tokenize_detokenize_flow(client):
    r = client.post("/tokenize", json={"pii_type": "phone", "value": "13800138000",
                                       "subject_id": "s1", "city": "wangjing-city", "site": "wangjing-site"},
                    headers=H_OP)
    assert r.status_code == 200
    token = r.json()["token"]
    r = client.post("/detokenize", json={"token": token, "reason": "回访拨号"}, headers=H_OP)
    assert r.status_code == 200 and r.json()["value"] == "13800138000"


def test_detokenize_without_reason_400_and_audited(client):
    r = client.post("/tokenize", json={"pii_type": "phone", "value": "13800138000", "subject_id": "s1"},
                    headers=H_ADMIN)
    token = r.json()["token"]
    r = client.post("/detokenize", json={"token": token, "reason": ""}, headers=H_OP)
    assert r.status_code == 400
    r = client.get("/audit", headers=H_ADMIN)
    assert any(e["action"] == "detokenize" and e["allowed"] is False for e in r.json())


def test_detokenize_auditor_403_and_audited(client):
    r = client.post("/tokenize", json={"pii_type": "phone", "value": "13800138000", "subject_id": "s1"},
                    headers=H_ADMIN)
    token = r.json()["token"]
    r = client.post("/detokenize", json={"token": token, "reason": "想看看"}, headers=H_AUD)
    assert r.status_code == 403
    r = client.get("/audit", headers=H_ADMIN)
    assert any(e["action"] == "detokenize" and e["allowed"] is False for e in r.json())


def test_rbac_cross_city_403(client):
    r = client.post("/candidates", json={"subject_id": "bj-1", "name": "王小明", "phone": "13800138000",
                                         "city": "wangjing-city", "site": "wangjing-site"}, headers=H_OP)
    assert r.status_code == 200
    r = client.get("/candidates/bj-1", headers=H_OP_OTHER_CITY)
    assert r.status_code == 403
    r = client.get("/candidates/bj-1", headers=H_OP)
    assert r.status_code == 200


def test_rbac_auditor_read_pii_403(client):
    client.post("/candidates", json={"subject_id": "bj-1", "name": "王小明",
                                     "city": "wangjing-city", "site": "wangjing-site"}, headers=H_OP)
    r = client.get("/candidates/bj-1", headers=H_AUD)
    assert r.status_code == 403


def test_audit_verify_endpoint(client):
    client.post("/tokenize", json={"pii_type": "phone", "value": "13800138000", "subject_id": "s1"},
                headers=H_ADMIN)
    r = client.get("/audit/verify", headers=H_ADMIN)
    assert r.status_code == 200 and r.json()["ok"] is True


def test_cleanup_forbidden_for_operator(client):
    r = client.post("/cleanup/run", headers=H_OP)
    assert r.status_code == 403
