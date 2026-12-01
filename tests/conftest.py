"""pytest 公共夹具。

数据库解析顺序：
  1) 环境变量 DATABASE_URL；
  2) 默认 PostgreSQL 16（postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring）；
  3) PG 不可达时自动降级 SQLite 文件库并打印提示（功能等价，验证记录如实标注）。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

PG_URL = "postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring"
SQLITE_URL = "sqlite:///./task5_test.db"


def _resolve_url() -> tuple[str, str]:
    env = os.environ.get("DATABASE_URL")
    if env:
        return env, f"env:{env}"
    try:
        eng = create_engine(PG_URL)
        with eng.connect():
            pass
        return PG_URL, "postgresql16"
    except Exception:
        return SQLITE_URL, "sqlite-fallback"


_URL, _BACKEND = _resolve_url()
os.environ["DATABASE_URL"] = _URL

print(f"[conftest] 测试数据库后端: {_BACKEND}")


@pytest.fixture()
def db():
    """每个测试用全新表结构。"""
    from app.db import make_session_factory
    from app.models import Base

    eng = create_engine(_URL)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    factory = make_session_factory(_URL)
    s = factory()
    yield s
    s.close()
    eng.dispose()
