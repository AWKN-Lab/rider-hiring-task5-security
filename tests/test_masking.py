"""AC2：脱敏工具——样本规模、边界用例、召回率/误报率门槛。"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from app.masking import detect, mask

DATA = Path(__file__).resolve().parents[1] / "data" / "samples.jsonl"
TYPES = ["phone", "id_card", "name", "address"]


def _samples():
    return [json.loads(l) for l in DATA.read_text(encoding="utf-8").splitlines() if l.strip()]


def test_samples_committed_and_200_plus():
    samples = _samples()
    assert len(samples) >= 200
    types = {g["type"] for s in samples for g in s["spans"]}
    assert types == {"phone", "id_card", "name", "address"}


def test_edge_cases():
    cases = [
        ("联系 138 0013 8000。", "phone"),
        ("电话：138-0013-8000。", "phone"),
        ("+86 13800138000，谢谢。", "phone"),
        ("证件号 110105 19900101 007X。", "id_card"),
        ("号码 110105-19900101-007X。", "id_card"),
        ("Applicant: Mary-Jane O'Brien called.", "name"),
        ("Applicant: José García submitted.", "name"),
        ("Applicant: Muhammad bin Abdullah will come.", "name"),
        ("现住北京市海淀区中关村大街1号。", "address"),
        ("Lives at 88 Yanping Road, Haidian District, Beijing.", "address"),
        ("地址：北京市 Haidian District 中关村大街1号。", "address"),
    ]
    for text, t in cases:
        dets = detect(text)
        assert any(d.type == t for d in dets), f"未检出 {t}: {text}"


def test_mask_output():
    masked, dets = mask("王小明，电话 13800138000。")
    assert "王小明" not in masked and "13800138000" not in masked
    assert "〔姓名〕" in masked and "〔手机号〕" in masked
    assert {d.type for d in dets} == {"name", "phone"}


def test_recall_and_false_positive_thresholds():
    """验收门槛：手机号/身份证召回 100%，姓名/地址 ≥95%，误报率如实计算。"""
    samples = _samples()
    total: defaultdict = defaultdict(int)
    hit: defaultdict = defaultdict(int)
    fp_neg = 0
    neg_total = 0
    for s in samples:
        dets = detect(s["text"])
        if s["spans"]:
            for t in TYPES:
                gold = [g for g in s["spans"] if g["type"] == t]
                if not gold:
                    continue
                total[t] += 1
                if any(d.type == t and any(d.start < g["end"] and g["start"] < d.end for g in gold)
                       for d in dets):
                    hit[t] += 1
        else:
            neg_total += 1
            if dets:
                fp_neg += 1
    assert hit["phone"] / total["phone"] == 1.0
    assert hit["id_card"] / total["id_card"] == 1.0
    assert hit["name"] / total["name"] >= 0.95
    assert hit["address"] / total["address"] >= 0.95
    fp_rate = fp_neg / neg_total
    assert fp_rate <= 0.05, f"误报率 {fp_rate:.3f} 超过 5%"
