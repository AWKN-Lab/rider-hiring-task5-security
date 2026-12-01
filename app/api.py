"""FastAPI 应用：把 tokenize / detokenize / 脱敏 / RBAC / 保留删除 / 审计串成 HTTP 契约。

认证说明（演示级）：请求头 X-Actor / X-Role / X-City / X-Site 携带身份与作用域；
生产环境应替换为 JWT/OIDC 并从令牌 claims 解析（见 docs/owasp-selfcheck.md A07）。
"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from . import audit, masking, rbac, retention, tokenization
from .db import make_session_factory
from .models import Base, CandidatePII

app = FastAPI(title="rider-hiring-task5-security", version="1.0.0")
_session_factory = None


def get_session():
    global _session_factory
    if _session_factory is None:
        _session_factory = make_session_factory()
    return _session_factory()


def principal(actor: str = Header("anonymous", alias="X-Actor"),
              role: str = Header("auditor", alias="X-Role"),
              city: str = Header("", alias="X-City"),
              site: str = Header("", alias="X-Site")) -> rbac.Principal:
    return rbac.Principal(actor=actor, role=role, city=city, site=site)


class TokenizeIn(BaseModel):
    pii_type: str = Field(..., description="phone/id_card/name/address/bank_card")
    value: str
    subject_id: str
    city: str = ""
    site: str = ""


class DetokenizeIn(BaseModel):
    token: str
    reason: str = ""


class MaskIn(BaseModel):
    text: str


class CandidateIn(BaseModel):
    subject_id: str
    name: str = ""
    phone: str = ""
    id_card: str = ""
    address: str = ""
    city: str = ""
    site: str = ""


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/tokenize")
def do_tokenize(body: TokenizeIn, p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "write_pii", city=body.city, site=body.site)
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    with get_session() as s:
        token = tokenization.tokenize(s, pii_type=body.pii_type, value=body.value,
                                      subject_id=body.subject_id, city=body.city, site=body.site,
                                      actor=p.actor, role=p.role)
        s.commit()
        return {"token": token}


@app.post("/detokenize")
def do_detokenize(body: DetokenizeIn, p: rbac.Principal = Depends(principal)):
    with get_session() as s:
        try:
            value = tokenization.detokenize(s, token=body.token, actor=p.actor, role=p.role,
                                            reason=body.reason)
            s.commit()
            return {"value": value}
        except tokenization.PermissionDenied as e:
            s.commit()  # 拒绝也要落审计
            raise HTTPException(status_code=403, detail=str(e))
        except tokenization.ReasonRequired as e:
            s.commit()
            raise HTTPException(status_code=400, detail=str(e))
        except ValueError as e:
            s.commit()
            raise HTTPException(status_code=404, detail=str(e))


@app.post("/mask")
def do_mask(body: MaskIn):
    masked, detections = masking.mask(body.text)
    return {"masked": masked,
            "detections": [{"type": d.type, "start": d.start, "end": d.end,
                            "value": d.value, "masked": d.masked} for d in detections]}


@app.post("/candidates")
def upsert_candidate(body: CandidateIn, p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "write_pii", city=body.city, site=body.site)
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    with get_session() as s:
        row = s.execute(select(CandidatePII).where(CandidatePII.subject_id == body.subject_id)).scalar_one_or_none()
        if row is None:
            row = CandidatePII(subject_id=body.subject_id)
            s.add(row)
        for f in ("name", "phone", "id_card", "address", "city", "site"):
            setattr(row, f, getattr(body, f))
        s.commit()
        return {"subject_id": body.subject_id, "saved": True}


@app.get("/candidates/{subject_id}")
def get_candidate(subject_id: str, p: rbac.Principal = Depends(principal)):
    with get_session() as s:
        row = s.execute(select(CandidatePII).where(CandidatePII.subject_id == subject_id)).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=404, detail="not found")
        try:
            rbac.check(p, "read_pii", city=row.city, site=row.site)
        except rbac.AccessDenied as e:
            raise HTTPException(status_code=403, detail=str(e))
        return {"subject_id": row.subject_id, "name": row.name, "phone": row.phone,
                "id_card": row.id_card, "address": row.address, "city": row.city, "site": row.site}


@app.post("/consent/{subject_id}/withdraw")
def withdraw(subject_id: str, p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "withdraw_consent")
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    with get_session() as s:
        removed = retention.withdraw_consent(s, subject_id=subject_id, actor=p.actor)
        s.commit()
        return {"subject_id": subject_id, "removed_records": removed}


@app.post("/cleanup/run")
def cleanup(p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "run_cleanup")
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    from .config import SETTINGS
    from datetime import datetime
    with get_session() as s:
        stats = retention.run_cleanup(s, now=datetime.utcnow(), retention_days=SETTINGS.retention_days)
        s.commit()
        return stats


@app.get("/audit")
def list_audit(p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "read_audit")
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    with get_session() as s:
        rows = s.execute(select(audit.AuditLog).order_by(audit.AuditLog.id.asc())).scalars().all()
        return [{"id": r.id, "ts": r.ts.isoformat(), "actor": r.actor, "role": r.role,
                 "action": r.action, "resource": r.resource, "allowed": r.allowed,
                 "reason": r.reason} for r in rows]


@app.get("/audit/verify")
def verify_audit(p: rbac.Principal = Depends(principal)):
    try:
        rbac.check(p, "read_audit")
    except rbac.AccessDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    with get_session() as s:
        tampered, total = audit.verify_chain(s)
        return {"total": total, "tampered_lines": tampered, "ok": not tampered}
