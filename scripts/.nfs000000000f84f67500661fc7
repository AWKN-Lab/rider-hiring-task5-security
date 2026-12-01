#!/usr/bin/env python3
"""审计日志哈希链校验（可独立运行）。

用法：
  python3 scripts/audit_verify.py                 # 校验数据库中的 audit_log
  python3 scripts/audit_verify.py --json          # 机器可读输出
退出码：0 = 链完整；1 = 发现篡改。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import audit  # noqa: E402
from app.db import make_session_factory  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args()

    session_factory = make_session_factory()
    with session_factory() as s:
        tampered, total = audit.verify_chain(s)
    result = {"total": total, "tampered_lines": tampered, "ok": not tampered}
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        if tampered:
            print(f"发现篡改！共 {total} 行，被篡改行号: {tampered}")
        else:
            print(f"校验通过：共 {total} 行，哈希链完整。")
    return 0 if not tampered else 1


if __name__ == "__main__":
    raise SystemExit(main())
