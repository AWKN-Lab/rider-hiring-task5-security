#!/usr/bin/env python3
"""生成 200+ 条合成样本（固定随机种子，可复现），写入 data/samples.jsonl。

边界覆盖：带空格/连字符的手机号与身份证号、中英文及混写地址、
外文姓名（连字符/撇号/介词粒子/重音字母）、少量词典外（OOV）生僻姓名。
每条样本带 gold 区间（type/start/end），供召回率/误报率度量。
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.masking_lexicon import CN_FULL_NAMES, FOREIGN_FULL_NAMES  # noqa: E402

SEED = 20261202

CN_CITIES = ["北京市", "上海市", "广州市", "深圳市", "杭州市", "成都市"]
CN_DISTRICTS = ["海淀区", "朝阳区", "浦东新区", "天河区", "西湖区", "武侯区", "静安区", "南山区"]
CN_ROADS = ["中关村大街", "望京路", "南京西路", "体育东路", "文三路", "人民南路", "平安大道", "中山路"]
CN_ESTATES = ["阳光小区", "翡翠湾小区", "恒昌大厦", "科创园区", "和谐家园小区"]
EN_CITIES = ["Beijing", "Shanghai", "Guangzhou", "Shenzhen", "Hangzhou", "Chengdu"]
EN_DISTRICTS = ["Haidian District", "Chaoyang District", "Jing'an District", "Futian District"]
EN_ROADS = ["Yanping Road", "Wangfujing Street", "Suzhou Ave.", "Jiulong Blvd"]

# 词典外（OOV）生僻姓氏：刻意不在 app/masking_lexicon.CN_SURNAMES 中，用于如实度量召回下限
OOV_CN_NAMES = ["逄晓东", "庹志强"]

OOV_FOREIGN_NAMES = ["Katarzyna Nowak", "Rasmus Holmgaard", "Ngozi Okafor"]

NEGATIVES = [
    "面试通过，下周一来门店报到。",
    "时薪 25 元，月休 4 天。",
    "工资 5500 元/月，发薪日为每月 10 日。",
    "订单号 20261102000123，请留存。",
    "请携带本人身份证原件和学历证明。",
    "体检报告请在周五前提交。",
    "工牌编号 ST-1024，工服尺码 L。",
    "培训教室在 3 楼会议室。",
    "请填写紧急联系人关系。",
    "入职材料一式两份，缺一不可。",
    "电动车充电请注意安全。",
    "雨天路滑，配送注意减速。",
    "系统升级将于周日凌晨进行。",
    "请核对考勤记录并签字确认。",
    "保温箱请在班后归还站点。",
    "月度之星评选结果已公示。",
    "请勿在配送途中闯红灯。",
    "新员工手册请自行阅读。",
    "头盔破损可到站点免费更换。",
    "投诉申诉请在 48 小时内发起。",
    "工资条明细可在 App 内查询。",
    "请确认银行账户信息无误。",
    "调度系统将自动派单。",
    "高峰时段补贴每小时 3 元。",
    "请提前 10 分钟到岗。",
    "满 30 天可申请转正。",
    "奖惩制度见员工手册附录。",
    "请保持手机畅通。",
    "餐箱温度需保持在 60 度以上。",
    "夜班补贴每晚 15 元。",
]


def gen_id_card(rng: random.Random) -> str:
    area = rng.choice(["110105", "310104", "440106", "510107", "330106", "120103"])
    year = rng.randint(1965, 2005)
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)
    seq = f"{rng.randint(0, 999):03d}"
    body = f"{area}{year}{month:02d}{day:02d}{seq}"
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check = "10X98765432"
    s = sum(w * int(d) for w, d in zip(weights, body))
    return body + check[s % 11]


def fmt_id(raw: str, style: int) -> str:
    if style == 0:
        return raw
    if style == 1:
        return f"{raw[:6]} {raw[6:14]} {raw[14:]}"
    return f"{raw[:6]}-{raw[6:14]}-{raw[14:]}"


def fmt_phone(p: str, style: int) -> str:
    if style == 0:
        return p
    if style == 1:
        return f"{p[:3]} {p[3:7]} {p[7:]}"
    if style == 2:
        return f"{p[:3]}-{p[3:7]}-{p[7:]}"
    if style == 3:
        return f"+86 {p}"
    return f"86-{p}"


def make_samples(rng: random.Random) -> list[dict]:
    samples: list[dict] = []

    def add(text: str, spans: list[tuple[str, int, int]]):
        samples.append({"text": text,
                        "spans": [{"type": t, "start": s, "end": e} for t, s, e in spans]})

    # --- 手机号 50 条 ---
    for i in range(50):
        p = f"1{rng.choice('3456789')}{rng.randint(0, 9):01d}" + "".join(str(rng.randint(0, 9)) for _ in range(8))
        p = p[:11]
        if not p.startswith("1") or p[1] in "012":
            p = "1" + rng.choice("3456789") + p[2:]
        styled = fmt_phone(p, i % 5)
        lead = ["联系", "手机号 ", "电话：", "拨打 ", "联系电话 ", ""]
        text = lead[i % len(lead)] + styled + "。"
        off = len(lead[i % len(lead)])
        add(text, [("phone", off, off + len(styled))])

    # --- 身份证 50 条 ---
    for i in range(50):
        raw = gen_id_card(rng)
        styled = fmt_id(raw, i % 3)
        lead = ["证件号 ", "身份证：", "号码 ", "身份证号为 ", ""]
        text = lead[i % len(lead)] + styled + "。"
        off = len(lead[i % len(lead)])
        add(text, [("id_card", off, off + len(styled))])

    # --- 姓名 60 条（含 2 条 OOV 中文、3 条 OOV 外文）---
    cn_names = list(CN_FULL_NAMES)[:40]
    for i, name in enumerate(cn_names):
        text = f"候选人{i + 1}：{name}，已提交报名。"
        off = len(f"候选人{i + 1}：")
        add(text, [("name", off, off + len(name))])
    for name in OOV_CN_NAMES:
        text = f"候选人：{name}，已提交报名。"
        off = len("候选人：")
        add(text, [("name", off, off + len(name))])
    for i, name in enumerate(FOREIGN_FULL_NAMES):
        text = f"Applicant {i + 1}: {name} submitted the form."
        off = len(f"Applicant {i + 1}: ")
        add(text, [("name", off, off + len(name))])
    for name in OOV_FOREIGN_NAMES:
        text = f"Applicant: {name} submitted the form."
        off = len("Applicant: ")
        add(text, [("name", off, off + len(name))])
    # 补足 60 条：词典内中文姓名复用（不同句式）
    for i in range(7):
        name = CN_FULL_NAMES[40 + i] if 40 + i < len(CN_FULL_NAMES) else CN_FULL_NAMES[i]
        text = f"骑手{chr(0x4E00 + i)}：{name}通过初审。"
        off = len(f"骑手{chr(0x4E00 + i)}：")
        add(text, [("name", off, off + len(name))])

    # --- 地址 60 条：中文 / 英文 / 混写 ---
    for i in range(60):
        style = i % 3
        if style == 0:  # 中文
            addr = (f"{rng.choice(CN_CITIES)}{rng.choice(CN_DISTRICTS)}"
                    f"{rng.choice(CN_ROADS)}{rng.randint(1, 999)}号"
                    + (f"{rng.choice(CN_ESTATES)}{rng.randint(1, 30)}栋{rng.randint(101, 2203)}室"
                       if i % 2 else ""))
            text = f"现住{addr}。"
            off = len("现住")
            add(text, [("address", off, off + len(addr))])
        elif style == 1:  # 英文
            addr = f"{rng.randint(1, 200)} {rng.choice(EN_ROADS)}, {rng.choice(EN_DISTRICTS)}, {rng.choice(EN_CITIES)}"
            text = f"Lives at {addr}."
            off = len("Lives at ")
            add(text, [("address", off, off + len(addr))])
        else:  # 混写
            addr = (f"{rng.choice(CN_CITIES)} {rng.choice(EN_DISTRICTS)} "
                    f"{rng.choice(CN_ROADS)}{rng.randint(1, 99)}号")
            text = f"地址：{addr}。"
            off = len("地址：")
            add(text, [("address", off, off + len(addr))])

    # --- 组合样本 20 条（姓名+手机号+地址同句）---
    for i in range(20):
        name = CN_FULL_NAMES[i % len(CN_FULL_NAMES)]
        p = "1" + rng.choice("3456789") + "".join(str(rng.randint(0, 9)) for _ in range(9))
        addr = f"{rng.choice(CN_CITIES)}{rng.choice(CN_DISTRICTS)}{rng.choice(CN_ROADS)}{rng.randint(1, 99)}号"
        text = f"{name}，电话 {p}，住址{addr}。"
        spans = [("name", 0, len(name)),
                 ("phone", len(name) + len("，电话 "), len(name) + len("，电话 ") + 11),
                 ("address", len(name) + len("，电话 11 位占位") - len("11 位占位") + len(p) + len("，住址"),
                  len(text) - 1)]
        # 精确重算
        s_name = 0
        s_phone = len(name) + len("，电话 ")
        s_addr = s_phone + len(p) + len("，住址")
        spans = [("name", s_name, s_name + len(name)),
                 ("phone", s_phone, s_phone + len(p)),
                 ("address", s_addr, len(text) - 1)]
        add(text, spans)

    # --- 负样本 ---
    for text in NEGATIVES:
        samples.append({"text": text, "spans": []})

    return samples


def main() -> None:
    rng = random.Random(SEED)
    samples = make_samples(rng)
    out = Path(__file__).resolve().parents[1] / "data" / "samples.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as f:
        for s in samples:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    pos = sum(1 for s in samples if s["spans"])
    print(f"样本总数: {len(samples)}（正样本 {pos} / 负样本 {len(samples) - pos}）→ {out}")


if __name__ == "__main__":
    main()
