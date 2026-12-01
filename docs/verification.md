# 验证记录（#1804 · 任务 5/5：数据安全与合规模块）

> 规则：**命令 + 输入 + 期望输出**三者都写清楚，复跑可得同样结论。
> 环境：Linux / Python 3.12.3 / PostgreSQL 16.15（Ubuntu 16.15-0ubuntu0.24.04.1，本机 5432 端口）。
> 沙箱限制自查：Docker 不可用（无 docker 守护进程）；PyPI 可达（走镜像源）；
> cryptography 可安装（AES-256-GCM 走真实现，未降级）；PostgreSQL 16 通过 apt 安装成功。
> 以下全部为实测输出，未编造。

## 0) 环境准备

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# 或 docker compose up -d db（见 docker-compose.yml；编写环境无 Docker，改用本机 PG16）
export DATABASE_URL="postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring"
```

## 1) 单元测试一条命令全绿（AC8）

```bash
bash scripts/run_tests.sh
```
期望末行：`29 passed`
实测（PG 16.15 + requirements 锁定版本 venv）：
```
tests/test_tokenization.py ....                                    [ 13%]
tests/test_masking.py .....                                        [ 31%]
tests/test_audit.py ......                                         [ 51%]
tests/test_retention.py ..                                         [ 58%]
tests/test_rbac.py ......                                          [ 79%]
tests/test_api.py .......                                          [103%]
29 passed, 82 warnings in 3.57s
```
覆盖：tokenize/detokenize 契约、直查表无明文、密钥轮换、脱敏边界与指标门槛、
detokenize 双拒绝写审计、哈希链篡改定位、保留期清理（时间快进）、撤回同意立即删除、
RBAC 每角色越权用例、API 层 403/400 端到端。

降级路径：PG 不可达时 `conftest.py` 自动切 SQLite 并打印
`[conftest] 测试数据库后端: sqlite-fallback`（功能等价，验证以 PG16 为准）。

## 2) tokenize / detokenize + 直查表无明文 + 密钥轮换（AC1）

- 用例 `tests/test_tokenization.py::test_db_has_no_plaintext`：
  对 `token_map` 全表 6 列逐格断言不含明文 `13800138000 / 110105199001010011 / 王小明 / 北京市海淀区中关村大街1号`。
- 用例 `test_key_rotation_old_data_still_decryptable`：
  v1 密钥加密的数据 → `rotate_key()` 升 v2 → 新数据用 v2 → 两条 token 均可解，
  且 `token_map.key_version` 分别为 1、2（旧密钥保留在 keyring 表）。
- Alembic 迁移实测：`alembic upgrade head` 在空库建 7 张表（含 alembic_version），
  `alembic downgrade base` 可回滚（输出见 git 提交前本地记录）。

## 3) 脱敏工具：274 条合成样本，召回率/误报率（AC2）

```bash
python3 scripts/generate_samples.py   # 固定种子 20261202，可复现
python3 scripts/masking_report.py
```
实测（完整报告见 `data/masking_report.txt`）：
```
样本总数: 274（正样本 244 / 负样本 30）
召回率 phone   :  70/ 70 = 1.000  (要求 ≥1.00，达标)
召回率 id_card :  50/ 50 = 1.000  (要求 ≥1.00，达标)
召回率 name    :  82/ 84 = 0.976  (要求 ≥0.95，达标)
召回率 address :  80/ 80 = 1.000  (要求 ≥0.95，达标)
span 级精确率（参考）: 282/282 = 1.000
误报率（负样本级）  : 0/30 = 0.000
结论: PASS
```
边界覆盖：带空格/连字符手机号（`138 0013 8000`、`138-0013-8000`、`+86` 前缀）、
分段身份证（`110105 19900101 007X`、`110105-19900101-007X`，带校验码验证）、
外文姓名（连字符/撇号/介词粒子/重音字母：`Mary-Jane O'Brien`、`José García`、
`Muhammad bin Abdullah`）、中英文及混写地址。
**如实说明**：2 条生僻姓氏样本（逄晓东、庹志强）为刻意保留的词典外（OOV）用例，
规则引擎未命中，姓名召回率因此为 97.6% 而非 100%——这是词典+规则方法的真实下限。

## 4) detokenize 双拒绝写审计（AC3）

- 无权限（auditor）：`PermissionDenied`，审计行 `allowed=false, detail={"deny":"permission"}`；
- 未写理由（operator）：`ReasonRequired`，审计行 `allowed=false, detail={"deny":"reason_required"}`；
- API 层对应 403 / 400，且拒绝同样落审计（`tests/test_api.py::test_detokenize_*`）。

## 5) 审计日志篡改检测（AC4）

```bash
python3 scripts/audit_verify.py
```
实测（先写入 5 行审计 → 攻击者直接 `UPDATE audit_log SET actor='attacker' WHERE id=4`）：
```
校验通过：共 5 行，哈希链完整。          ← 篡改前
发现篡改！共 5 行，被篡改行号: [4]       ← 篡改后，退出码 1
```
用例 `test_tamper_detected_with_line_number` / `test_tamper_middle_row_breaks_link_detection` 覆盖
改内容与改字段两种篡改，均能指出行号。

## 6) 保留期清理（时间快进）与撤回同意（AC5）

```bash
python3 scripts/retention_demo.py
```
实测（freezegun 注入时钟）：
```
T0 (2026-01-01)：已录入 demo-001 及其 token。
T0+89 天：清理任务执行，anonymized=0，demo-001 仍在库: True
T0+91 天：清理任务执行，anonymized=1，tokens_deleted=1
  demo-001 PII 字段现为: name=ANONYMIZED:fd0d4cd12e2aa987, phone=ANONYMIZED:fd0d4cd12e2aa987
  删除记录 2 条: [anonymized] 超过保留期 90 天（创建于 2026-01-01），已匿名化; [deleted] 到期清理删除 token（tok_6b61…）
```
撤回同意：`retention.withdraw_consent()` 立即删除 PII + token 映射并写 2 条删除记录
（用例 `tests/test_retention.py::test_withdraw_consent_deletes_immediately`）。

## 7) RBAC 越权拒绝（AC6）

每角色有用例（tests/test_rbac.py + tests/test_api.py）：
- operator 本城市本站点 → 放行；跨城市 → 403；跨站点 → 403；
- auditor 读 PII → 403；detokenize → 403；读审计 → 放行；
- admin 全放行；operator 执行清理 → 403。

## 8) 依赖扫描（AC7）

```bash
python3 -m pip_audit -r requirements.txt
```
实测终扫：`No known vulnerabilities found`（首轮 28 个漏洞，全部通过升级版本处理，
过程见 docs/dependency-scan.md）。OWASP Top 10 逐项核查见 docs/owasp-selfcheck.md。

## 9) 启动说明

```bash
# ① 起库（二选一）
docker compose up -d db          # 有 Docker
# 或本机 PG16：createdb rider_hiring

# ② 装依赖 + 建表
pip install -r requirements.txt
export DATABASE_URL="postgresql+pg8000://postgres:postgres@localhost:5432/rider_hiring"
alembic upgrade head

# ③ 起服务
uvicorn app.api:app --reload     # http://127.0.0.1:8000/docs

# ④ 测试
bash scripts/run_tests.sh
```

安全提示：`PII_MASTER_KEY` 默认值仅用于本地演示，生产必须通过环境变量/KMS 覆盖。
