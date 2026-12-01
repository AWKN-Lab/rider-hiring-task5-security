"""tokenize / detokenize 契约实现。

- tokenize：随机 token（tok_ + 32 hex），原值用当前激活版本密钥 AES-256-GCM 加密入库；
- detokenize：需要权限（admin/operator）且必须写理由；两种拒绝都写审计（allowed=false）；
- 密钥轮换：keyring 表存多版本，旧密文按其 key_version 找回密钥解密，轮换后旧数据仍可解。
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import audit
from .crypto import aes_decrypt, aes_encrypt, master_unwrap, master_wrap
from .models import KeyringVersion, TokenMap

ALLOWED_PII_TYPES = {"phone", "id_card", "name", "address", "bank_card"}

# 有 detokenize 权限的角色；auditor 只读审计，不允许解密 PII。
DETOKENIZE_ROLES = {"admin", "operator"}


class PermissionDenied(Exception):
    """无权限执行 detokenize。"""


class ReasonRequired(Exception):
    """未写脱敏理由/用途。"""


def ensure_keyring(session: Session) -> int:
    """保证至少有一个激活密钥版本，返回当前激活版本号。"""
    active = session.execute(
        select(KeyringVersion).where(KeyringVersion.active.is_(True)).order_by(KeyringVersion.key_version.desc())
    ).scalar_one_or_none()
    if active:
        return active.key_version
    any_key = session.execute(select(KeyringVersion).order_by(KeyringVersion.key_version.desc()).limit(1)).scalar_one_or_none()
    if any_key:
        session.execute(update(KeyringVersion).where(KeyringVersion.id == any_key.id).values(active=True))
        return any_key.key_version
    key_material = secrets.token_bytes(32)
    row = KeyringVersion(key_version=1, key_material=master_wrap(key_material), active=True)
    session.add(row)
    session.flush()
    return 1


def rotate_key(session: Session) -> int:
    """新增一个密钥版本并激活；旧版本保留（不删除、不失效），旧密文仍可解。"""
    latest = session.execute(select(KeyringVersion).order_by(KeyringVersion.key_version.desc()).limit(1)).scalar_one()
    new_version = latest.key_version + 1
    session.execute(update(KeyringVersion).where(KeyringVersion.active.is_(True)).values(active=False))
    row = KeyringVersion(key_version=new_version, key_material=master_wrap(secrets.token_bytes(32)), active=True)
    session.add(row)
    session.flush()
    return new_version


def _key_bytes(session: Session, key_version: int) -> bytes:
    row = session.execute(select(KeyringVersion).where(KeyringVersion.key_version == key_version)).scalar_one()
    return master_unwrap(row.key_material)


def tokenize(session: Session, *, pii_type: str, value: str, subject_id: str,
             city: str = "", site: str = "", actor: str = "system", role: str = "admin",
             now: datetime | None = None) -> str:
    if pii_type not in ALLOWED_PII_TYPES:
        raise ValueError(f"不支持的 pii_type: {pii_type}")
    if not value:
        raise ValueError("value 不能为空")
    key_version = ensure_keyring(session)
    key = _key_bytes(session, key_version)
    token = "tok_" + secrets.token_hex(16)
    row = TokenMap(token=token, pii_type=pii_type, encrypted_value=aes_encrypt(key, value),
                   key_version=key_version, subject_id=subject_id, city=city, site=site)
    session.add(row)
    session.flush()
    audit.append_audit(session, actor=actor, role=role, action="tokenize", resource=f"token_map/{token}",
                       allowed=True, reason=f"录入 {pii_type}", detail={"pii_type": pii_type, "key_version": key_version}, now=now)
    return token


def detokenize(session: Session, *, token: str, actor: str, role: str, reason: str,
               now: datetime | None = None) -> str:
    """解密回原值。无权限 / 未写理由均拒绝并写审计。"""
    if role not in DETOKENIZE_ROLES:
        audit.append_audit(session, actor=actor, role=role, action="detokenize", resource=f"token_map/{token}",
                           allowed=False, reason=reason or "(未填写)", detail={"deny": "permission"}, now=now)
        raise PermissionDenied(f"角色 {role} 无 detokenize 权限")
    if not (reason or "").strip():
        audit.append_audit(session, actor=actor, role=role, action="detokenize", resource=f"token_map/{token}",
                           allowed=False, reason="", detail={"deny": "reason_required"}, now=now)
        raise ReasonRequired("detokenize 必须写明理由/用途")
    row = session.execute(select(TokenMap).where(TokenMap.token == token)).scalar_one_or_none()
    if row is None:
        raise ValueError(f"token 不存在: {token}")
    value = aes_decrypt(_key_bytes(session, row.key_version), row.encrypted_value)
    audit.append_audit(session, actor=actor, role=role, action="detokenize", resource=f"token_map/{token}",
                       allowed=True, reason=reason, detail={"pii_type": row.pii_type, "key_version": row.key_version}, now=now)
    return value


def export_token_rows(session: Session) -> list[dict]:
    """直查表用：返回 token_map 全部行的原始存储值（供断言无明文）。"""
    rows = session.execute(select(TokenMap)).scalars().all()
    return [
        {"token": r.token, "pii_type": r.pii_type, "encrypted_value": r.encrypted_value,
         "key_version": r.key_version, "subject_id": r.subject_id}
        for r in rows
    ]
