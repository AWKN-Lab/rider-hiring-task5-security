"""脱敏工具：正则 + 规则引擎。

识别四类 PII：手机号、身份证号、姓名（中/外文）、地址（中/英文/混写）。
输出：脱敏后文本 + 命中明细。指标口径见 scripts/masking_report.py：
  召回率 = 样本级（正样本中至少命中一个对应类型 gold 区间）；
  误报率 = 负样本中被报出任何 PII 的比例（另附 span 级精确率）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .masking_lexicon import (
    CN_ADDR_KEYWORDS,
    CN_FULL_NAMES,
    CN_SURNAMES,
    EN_ADDR_KEYWORDS,
    FOREIGN_FULL_NAMES,
    FOREIGN_NAME_STOPWORDS,
    FOREIGN_PARTICLES,
)

# ---------- 手机号：支持 13800138000 / 138-0013-8000 / 138 0013 8000 / +86 前缀 ----------
PHONE_RE = re.compile(
    r"(?<![\d])(?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?![\d])"
)

# ---------- 身份证：18 位，允许空格/连字符分段，末位可为 X；带校验码验证 ----------
ID_RE = re.compile(r"(?<![0-9Xx])[0-9]{6}[\s-]?[0-9]{8}[\s-]?[0-9]{3}[0-9Xx](?![0-9Xx])")
_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK = "10X98765432"


def _id_checksum_ok(raw: str) -> bool:
    digits = re.sub(r"[\s-]", "", raw).upper()
    if len(digits) != 18:
        return False
    try:
        body = [int(c) for c in digits[:17]]
    except ValueError:
        return False
    s = sum(w * d for w, d in zip(_ID_WEIGHTS, body)) % 11
    return _ID_CHECK[s] == digits[17]


# ---------- 姓名 ----------
_CN_FULL_SET = set(CN_FULL_NAMES)
_FOREIGN_FULL_SET = set(FOREIGN_FULL_NAMES)
_CN_NAME_RE = re.compile(rf"(?<![一-龥A-Za-z])[{CN_SURNAMES}][一-龥]{{1,2}}(?![一-龥A-Za-z])")
# 外文姓名：两个首字母大写词（可带连字符/撇号/重音字母），中间可夹介词粒子
_FOREIGN_NAME_RE = re.compile(
    r"(?<![A-Za-zÀ-ÿ])"
    r"[A-ZÀ-Þ][A-Za-zÀ-ÿ'’\-]*"
    r"(?:\s+(?:van|von|de|der|del|bin|al)\s+"
    r"[A-ZÀ-Þ][A-Za-zÀ-ÿ'’\-]*)?"
    r"(?:\s+[A-ZÀ-Þ][A-Za-zÀ-ÿ'’\-]*)"
    r"(?![A-Za-zÀ-ÿ])"
)

# ---------- 地址 ----------
_SENT_SPLIT_RE = re.compile(r"[，。；！？,;!?“”\"（）()【】\[\]]")
_CN_ADDR_RE = re.compile(
    "(?:省|自治区|[" r"一-龥]{1,8}市|[" r"一-龥]{1,8}区|[" r"一-龥]{1,8}县|[" r"一-龥]{1,8}镇|"
    "[" r"一-龥]{1,8}路|[" r"一-龥]{1,8}街|[" r"一-龥]{1,8}巷|[" r"一-龥]{1,8}弄|"
    "[" r"一-龥]{1,8}大道|[" r"一-龥]{1,8}大街|[" r"一-龥]{1,8}小区|[" r"一-龥]{1,8}大厦|[" r"一-龥]{1,8}广场|"
    "[" r"一-龥]{1,8}园区|[" r"一-龥]{1,8}号楼|[" r"一-龥]{1,8}栋|[" r"一-龥]{1,8}幢|[" r"一-龥]{1,8}单元)"
)
_EN_ADDR_RE = re.compile(
    r"(?:Street|St\.|Road|Rd\.|Avenue|Ave\.|Blvd|District|Building|Bldg|Floor|Suite|Room|No\.)",
    re.IGNORECASE,
)


@dataclass
class Detection:
    type: str      # phone / id_card / name / address
    start: int
    end: int
    value: str
    masked: str


_TYPE_LABEL = {"phone": "手机号", "id_card": "身份证号", "name": "姓名", "address": "地址"}


def _detect_addresses(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _SENT_SPLIT_RE.finditer(text):
        pass
    # 按标点切段，段内命中地址关键词则整段视为地址
    seg_start = 0
    for m in list(_SENT_SPLIT_RE.finditer(text)) + [None]:
        seg_end = m.start() if m else len(text)
        seg = text[seg_start:seg_end]
        has_digit = any(c.isdigit() for c in seg)
        if seg.strip() and has_digit and (_CN_ADDR_RE.search(seg) or _EN_ADDR_RE.search(seg)):
            # 去掉段首段尾空白，得到实际 span
            lead = len(seg) - len(seg.lstrip())
            trail = len(seg) - len(seg.rstrip())
            spans.append((seg_start + lead, seg_end - trail))
        seg_start = seg_end + (1 if m else 0)
    return spans


def _detect_names(text: str, addr_spans: list[tuple[int, int]]) -> list[tuple[int, int, str]]:
    def in_addr(s: int, e: int) -> bool:
        return any(a <= s and e <= b for a, b in addr_spans)

    found: list[tuple[int, int, str]] = []
    # 1) 全名词典（最长优先，避免子串误命中）
    for name in sorted(list(_CN_FULL_SET) + list(_FOREIGN_FULL_SET), key=len, reverse=True):
        start = 0
        while True:
            idx = text.find(name, start)
            if idx < 0:
                break
            span = (idx, idx + len(name), name)
            if not in_addr(span[0], span[1]) and not any(
                s <= span[0] and span[1] <= e for s, e, _ in found
            ):
                found.append(span)
            start = idx + len(name)
    # 2) 中文规则：姓氏 + 1~2 汉字
    for m in _CN_NAME_RE.finditer(text):
        span = (m.start(), m.end(), m.group())
        if in_addr(*span[:2]) or any(s <= span[0] and span[1] <= e for s, e, _ in found):
            continue
        found.append(span)
    # 3) 外文规则：两个首字母大写词
    for m in _FOREIGN_NAME_RE.finditer(text):
        tokens = m.group().split()
        if any(t in FOREIGN_NAME_STOPWORDS for t in tokens):
            continue
        if any(t in FOREIGN_PARTICLES for t in (tokens[0], tokens[-1])):
            continue
        span = (m.start(), m.end(), m.group())
        if in_addr(*span[:2]) or any(s <= span[0] and span[1] <= e for s, e, _ in found):
            continue
        found.append(span)
    return found


def detect(text: str) -> list[Detection]:
    """返回按位置排序的 PII 命中明细。"""
    detections: list[Detection] = []
    occupied: list[tuple[int, int]] = []

    def free(s: int, e: int) -> bool:
        return not any(not (e <= a or s >= b) for a, b in occupied)

    # 地址先行（整段），姓名检测会避开地址区间
    addr_spans = _detect_addresses(text)
    for s, e in addr_spans:
        if free(s, e):
            detections.append(Detection("address", s, e, text[s:e], "〔地址〕"))
            occupied.append((s, e))

    for s, e, val in _detect_names(text, addr_spans):
        if free(s, e):
            detections.append(Detection("name", s, e, val, "〔姓名〕"))
            occupied.append((s, e))

    for m in PHONE_RE.finditer(text):
        if free(m.start(), m.end()):
            detections.append(Detection("phone", m.start(), m.end(), m.group(), "〔手机号〕"))
            occupied.append((m.start(), m.end()))

    for m in ID_RE.finditer(text):
        if _id_checksum_ok(m.group()) and free(m.start(), m.end()):
            detections.append(Detection("id_card", m.start(), m.end(), m.group(), "〔身份证号〕"))
            occupied.append((m.start(), m.end()))

    detections.sort(key=lambda d: (d.start, -(d.end - d.start)))
    return detections


def mask(text: str) -> tuple[str, list[Detection]]:
    """返回 (脱敏后文本, 命中明细)。"""
    detections = detect(text)
    out = text
    for d in sorted(detections, key=lambda x: -x.start):
        out = out[: d.start] + d.masked + out[d.end :]
    return out, detections
