#!/usr/bin/env python3
"""脱敏效果报告：召回率（样本级）与误报率（负样本级 + span 级精确率）。

口径：
  召回率(T) = 含 T 类型 gold 区间的正样本中，至少命中一个与 gold 重叠的 T 检出的比例；
  误报率   = 负样本中被报出任何 PII 检出的比例（样本级）；
  span 精确率 = 与任一 gold 区间重叠的检出数 / 正样本中的检出总数。
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.masking import detect  # noqa: E402

TYPES = ["phone", "id_card", "name", "address"]


def main() -> int:
    data = Path(__file__).resolve().parents[1] / "data" / "samples.jsonl"
    samples = [json.loads(line) for line in data.read_text(encoding="utf-8").splitlines() if line.strip()]

    total: defaultdict = defaultdict(int)
    recall_hit: defaultdict = defaultdict(int)
    detected_pos = tp_span = 0
    fp_neg = 0
    failures: list[str] = []

    for idx, s in enumerate(samples):
        gold = s["spans"]
        dets = detect(s["text"])
        if gold:
            for d in dets:
                detected_pos += 1
                if any(d.type == g["type"] and d.start < g["end"] and g["start"] < d.end for g in gold):
                    tp_span += 1
        else:
            if dets:
                fp_neg += 1
                failures.append(f"[负样本误报 #{idx}] {s['text']} → {[(d.type, d.value) for d in dets]}")
        for t in TYPES:
            g_t = [g for g in gold if g["type"] == t]
            if not g_t:
                continue
            total[t] += 1
            if any(d.type == t and any(d.start < g["end"] and g["start"] < d.end for g in g_t) for d in dets):
                recall_hit[t] += 1
            else:
                failures.append(f"[漏报 {t} #{idx}] {s['text']}")

    lines = []
    lines.append("脱敏效果报告（数据：data/samples.jsonl，脚本：scripts/masking_report.py）")
    lines.append(f"样本总数 {len(samples)}；指标口径：召回率=样本级；误报率=负样本级")
    lines.append("-" * 60)
    req = {"phone": 1.00, "id_card": 1.00, "name": 0.95, "address": 0.95}
    all_pass = True
    for t in TYPES:
        r = recall_hit[t] / total[t] if total[t] else float("nan")
        ok = r >= req[t]
        all_pass &= ok
        lines.append(f"召回率 {t:8s}: {recall_hit[t]:3d}/{total[t]:3d} = {r:.3f}  (要求 ≥{req[t]:.2f}，{'达标' if ok else '未达标'})")
    span_p = tp_span / detected_pos if detected_pos else float("nan")
    lines.append(f"span 级精确率（参考）: {tp_span}/{detected_pos} = {span_p:.3f}")
    lines.append(f"误报率（负样本级）  : {fp_neg}/{len(samples) - sum(total.values()) and sum(1 for s in samples if not s['spans'])} "
                 f"= {fp_neg / max(1, sum(1 for s in samples if not s['spans'])):.3f}")
    lines.append("-" * 60)
    lines.append(f"结论: {'PASS' if all_pass else 'FAIL'}")
    report = "\n".join(lines)
    print(report)
    if failures:
        print("\n失败明细（前 20 条）：")
        for f in failures[:20]:
            print("  " + f)
    out = data.parent / "masking_report.txt"
    out.write_text(report + ("\n\n失败明细：\n" + "\n".join(failures) if failures else "\n无漏报/误报明细。"),
                   encoding="utf-8")
    print(f"报告已写入 {out}")
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
