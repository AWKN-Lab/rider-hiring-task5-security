# rider-hiring-task5-security — 数据安全与合规模块（ClawHunt #1804 · 任务 5/5）

骑手招聘 Agent 化信息收集平台的安全底座：**PII 全程加密（token 化）、脱敏引擎、
哈希链审计日志、保留期与撤回同意删除、RBAC 城市/站点作用域**。

栈：FastAPI + PostgreSQL 16（SQLAlchemy 2 + Alembic）+ AES-256-GCM（cryptography）。

---

## 一键验证

```bash
# ① 单元测试 29 项（默认连 PG16，可用 DATABASE_URL 覆盖；PG 不可达自动降级 SQLite）
bash scripts/run_tests.sh
# 期望末行： 29 passed

# ② 脱敏指标：274 条合成样本（固定种子可复现）
python3 scripts/generate_samples.py && python3 scripts/masking_report.py
# 期望末行：  结论: PASS

# ③ 审计哈希链校验（篡改任意一行可定位行号）
python3 scripts/audit_verify.py
# 链完整：  校验通过：共 N 行，哈希链完整。
# 被篡改：  发现篡改！共 N 行，被篡改行号: [k]   （退出码 1）

# ④ 保留期清理演示（freezegun 时间快进）
python3 scripts/retention_demo.py
```

实测数字见 **docs/verification.md**；依赖扫描见 **docs/dependency-scan.md**；
OWASP Top 10 逐项核查见 **docs/owasp-selfcheck.md**。

## 核心设计

| 模块 | 实现 | 关键保证 |
|---|---|---|
| token 化（app/tokenization.py） | 随机 token + AES-256-GCM 密文映射；密钥多版本存 keyring 表（主密钥包裹） | 直查表无明文；轮换后旧数据可解 |
| 脱敏（app/masking.py） | 正则 + 规则引擎 + 随仓库词典；手机号/身份证/姓名/地址 | 手机号、身份证召回 100%；姓名 97.6%、地址 100%；误报率 0%（274 条样本） |
| 审计（app/audit.py） | SHA-256 哈希链，逐行链接 | 篡改任意一行 → 校验脚本定位行号 |
| 保留与删除（app/retention.py） | retention_days 配置 + 注入时钟；到期匿名化；撤回同意立即删除 | 全部动作写 deletion_log |
| RBAC（app/rbac.py） | admin / operator（city+site 作用域）/ auditor | 越权一律 403，每角色有用例 |

## 快速开始

```bash
docker compose up -d db        # 或本机 PG16：createdb rider_hiring
pip install -r requirements.txt
export DATABASE_URL="postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring"
alembic upgrade head
uvicorn app.api:app --reload   # http://127.0.0.1:8000/docs
```

API 速览（认证头 X-Actor / X-Role / X-City / X-Site，演示级，见 owasp-selfcheck A07）：

```bash
curl -X POST localhost:8000/tokenize -H 'X-Role: operator' -H 'X-City: beijing' -H 'X-Site: wangjing' \
  -H 'Content-Type: application/json' \
  -d '{"pii_type":"phone","value":"13800138000","subject_id":"s1","city":"beijing","site":"wangjing"}'
# → {"token":"tok_…"}
curl -X POST localhost:8000/detokenize -H 'X-Role: operator' -H 'Content-Type: application/json' \
  -d '{"token":"tok_…","reason":"回访拨号"}'
# → {"value":"13800138000"}；无理由 → 400；无权限 → 403（两种拒绝均写审计）
```

## 安全提示

- `PII_MASTER_KEY` 默认值仅用于本地演示，生产必须覆盖（KMS/信封加密）。
- 认证为模块级演示（请求头），生产替换点：`app/api.py::principal`。
- `freezegun` 仅测试用（LGPL 例外说明见 dependency-scan.md）。
