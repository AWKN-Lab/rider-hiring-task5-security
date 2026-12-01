"""数据库引擎与会话。默认 PostgreSQL 16（pg8000 驱动），可用 DATABASE_URL 覆盖。"""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from .config import SETTINGS


def make_engine(url: str | None = None):
    url = url or SETTINGS.database_url
    kwargs = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(url, **kwargs)


def make_session_factory(url: str | None = None) -> sessionmaker:
    return sessionmaker(bind=make_engine(url), expire_on_commit=False)
