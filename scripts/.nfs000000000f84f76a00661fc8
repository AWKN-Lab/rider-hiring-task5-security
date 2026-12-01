#!/usr/bin/env python3
"""保留期清理演示：注入时钟快进（freezegun），到期数据被匿名化并留删除记录。

用法：python3 scripts/retention_demo.py
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from freezegun import freeze_time  # noqa: E402

from app import retention, tokenization  # noqa: E402
from app.db import make_session_factory  # noqa: E402
from app.models import Base, CandidatePII, DeletionLog  # noqa: E402

RETENTION_DAYS = 90


def main() -> None:
    session_factory = make_session_factory()
    with session_factory() as s:
        Base.metadata.create_all(s.bind)

    # T0：录入候选人（含 token 化）
    with freeze_time("2026-01-01 09:00:00") as clock:
        with session_factory() as s:
            tokenization.ensure_keyring(s)
            s.add(CandidatePII(subject_id="demo-001", name="王小明", phone="13800138000",
                               id_card="110105199001010011", address="北京市海淀区中关村大街1号",
                               city="北京", site="望京站", created_at=datetime.utcnow()))
            tokenization.tokenize(s, pii_type="phone", value="13800138000", subject_id="demo-001",
                                  city="北京", site="望京站")
            s.commit()
        print("T0 (2026-01-01)：已录入 demo-001 及其 token。")

        # 快进 89 天：未到期
        clock.tick(timedelta(days=89))
        with session_factory() as s:
            stats = retention.run_cleanup(s, now=datetime.utcnow(), retention_days=RETENTION_DAYS)
            s.commit()
            alive = s.query(CandidatePII).filter_by(subject_id="demo-001").count()
        print(f"T0+89 天：清理任务执行，anonymized={stats['anonymized']}，demo-001 仍在库: {bool(alive)}")

        # 快进到第 91 天：已到期
        clock.tick(timedelta(days=2))
        with session_factory() as s:
            stats = retention.run_cleanup(s, now=datetime.utcnow(), retention_days=RETENTION_DAYS)
            s.commit()
            row = s.query(CandidatePII).filter_by(subject_id="demo-001").first()
            logs = s.query(DeletionLog).filter_by(subject_id="demo-001").all()
        print(f"T0+91 天：清理任务执行，anonymized={stats['anonymized']}，tokens_deleted={stats['tokens_deleted']}")
        print(f"  demo-001 PII 字段现为: name={row.name}, phone={row.phone}")
        print(f"  删除记录 {len(logs)} 条: " + "; ".join(f"[{l.action}] {l.detail}" for l in logs))


if __name__ == "__main__":
    main()
