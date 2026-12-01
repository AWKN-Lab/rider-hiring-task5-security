# OWASP Top 10 自测报告

> 范围：本仓库（rider-hiring-task5-security）。每项给出核查方式与结论。
> 演示级认证的边界如实标注（见 A07），不夸大覆盖面。

| # | 类别 | 核查方式 | 结论 |
|---|---|---|---|
| A01 | Broken Access Control | RBAC 三角色 × 城市/站点作用域，越权返回 403；每角色有用例（tests/test_rbac.py，tests/test_api.py::test_rbac_*）；detokenize 双重门槛（角色 + 理由） | ✅ 通过（演示级认证头，生产需替换 JWT/OIDC 后保持同一 check() 入口） |
| A02 | Cryptographic Failures | PII 用 AES-256-GCM（cryptography 50.0.0）加密后入库；token 为随机 128-bit；密钥多版本存 keyring 表且以主密钥包裹；直查表断言无明文（tests/test_tokenization.py::test_db_has_no_plaintext）；密钥轮换后旧数据可解（test_key_rotation_old_data_still_decryptable） | ✅ 通过。已知限制：主密钥经环境变量注入，生产应换 KMS/信封加密；keyring 与数据同库，防 DBA 级威胁需 HSM |
| A03 | Injection | 全部 SQL 经 SQLAlchemy 参数化/ORM，无字符串拼接（grep 验证：app/ 下无 f-string SQL）；脱敏引擎输入不进入 SQL/命令 | ✅ 通过 |
| A04 | Insecure Design | 保留期/删除/撤回同意为独立模块（app/retention.py），删除动作全部留痕（deletion_log）；审计不可抵赖（哈希链） | ✅ 通过 |
| A05 | Security Misconfiguration | 配置集中 app/config.py，密钥不硬编码在代码（默认值仅用于本地演示，README 明示生产必须覆盖）；debug 默认关闭；docker-compose 不暴露 DB 端口到宿主以外的网卡 | ✅ 通过（默认主密钥仅限本地演示，见 README 安全提示） |
| A06 | Vulnerable Components | pip-audit 扫描，锁定版本无已知漏洞（docs/dependency-scan.md） | ✅ 通过 |
| A07 | Identification & Authentication Failures | ⚠️ 如实说明：本仓库为模块级交付，认证采用请求头（X-Actor/X-Role/X-City/X-Site）演示 RBAC 语义，**不是**生产认证。生产接入点：将 `principal()` 依赖替换为 JWT/OIDC claims 解析，RBAC 判定逻辑不变。无密码/会话逻辑，故不存在弱口令/会话固定类问题 | ⚠️ 有边界（已标注，替换点明确） |
| A08 | Software & Data Integrity Failures | 审计日志哈希链（SHA-256 逐行链接），篡改任意一行可定位行号（tests/test_audit.py，scripts/audit_verify.py 实测输出）；依赖经 pip-audit + 锁定版本 | ✅ 通过 |
| A09 | Logging & Monitoring Failures | detokenize 拒绝（无权限/无理由）均写审计（allowed=false）；tokenize/detokenize/清理/撤回同意全量留痕；审计可校验完整性 | ✅ 通过 |
| A10 | SSRF | 无对外 HTTP 出站调用（grep 验证：app/ 无 requests/httpx 出站请求），SSRF 面不存在 | ✅ 不适用 |

## 已知限制（如实）

1. A07：认证为演示级请求头，生产需替换为 JWT/OIDC（替换点：`app/api.py::principal`）。
2. A02：主密钥来自环境变量；keyring 表与业务数据同库。生产建议 KMS + 独立密钥库。
3. 审计日志未做防删除的物理保护（如 WORM 存储）；哈希链可检测篡改，但整表删除需靠数据库备份/权限控制兜底。
