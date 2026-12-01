"""集中配置：全部走环境变量，缺省值便于本地一键跑通。"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass
class Settings:
    # 数据库：默认 PostgreSQL 16（pg8000 纯 Python 驱动，BSD-3 许可）。
    # 本地无 PG 时可导出 DATABASE_URL=sqlite:///./task5.db 降级运行（测试套件自动降级并如实打印）。
    database_url: str = field(
        default_factory=lambda: _env(
            "DATABASE_URL", "postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring"
        )
    )
    # 主密钥：用于加密 keyring 表中的各版本数据密钥（生产应替换为 KMS/信封加密，见 docs/owasp-selfcheck.md）。
    master_key_hex: str = field(
        default_factory=lambda: _env(
            "PII_MASTER_KEY", "0f4e7b1c9a2d3e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7"
        )
    )
    # 保留期（天）：到期数据由清理任务删除或匿名化。
    retention_days: int = field(default_factory=lambda: int(_env("RETENTION_DAYS", "90")))
    # 时间注入点：测试用 freezegun / 演示脚本用显式时钟快进，业务代码只读 now()。
    tz_offset_hours: int = 8

    @property
    def master_key(self) -> bytes:
        return bytes.fromhex(self.master_key_hex)


SETTINGS = Settings()
