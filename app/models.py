"""SQLAlchemy 2.0 声明式模型。

表结构同时由 Alembic 迁移（alembic/versions/0001_initial.py）管理；
测试与演示用 metadata.create_all 快速建表，两者列定义保持一致。
刻意只用跨库兼容类型（String/DateTime/Integer/Boolean），便于 PG16 与 SQLite 双跑。
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def _dt() -> datetime:
    return datetime.utcnow()


class KeyringVersion(Base):
    """密钥环：多版本数据密钥。key_material 用主密钥（AES-GCM）加密后存放。"""

    __tablename__ = "keyring"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_version: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    key_material: Mapped[str] = mapped_column(String(256), nullable=False)  # base64(nonce+ct)
    active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)


class TokenMap(Base):
    """token ↔ 密文映射。库中只有随机 token 和 AES-256-GCM 密文，无任何明文。"""

    __tablename__ = "token_map"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    pii_type: Mapped[str] = mapped_column(String(32), nullable=False)
    encrypted_value: Mapped[str] = mapped_column(String(512), nullable=False)  # base64(nonce+ciphertext+tag)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    subject_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    city: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    site: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)


class AuditLog(Base):
    """哈希链审计日志：row_hash = sha256(prev_hash | 规范化行内容)。"""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    reason: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")  # JSON 文本
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class DeletionLog(Base):
    """删除/匿名化留痕：谁、何时、对哪条数据做了什么。"""

    __tablename__ = "deletion_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity: Mapped[str] = mapped_column(String(64), nullable=False)  # candidate_pii / token_map / ...
    action: Mapped[str] = mapped_column(String(32), nullable=False)  # deleted / anonymized
    performed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ts: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)


class ConsentRecord(Base):
    """同意记录：撤回后立即触发删除。"""

    __tablename__ = "consent"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    consent_given: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)


class CandidatePII(Base):
    """候选人 PII 明文表（业务侧）。受 RBAC 城市/站点作用域与保留期约束。"""

    __tablename__ = "candidate_pii"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    phone: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    id_card: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    address: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    city: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    site: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_dt, nullable=False)
