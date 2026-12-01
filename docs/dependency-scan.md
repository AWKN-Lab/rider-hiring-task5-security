# 依赖扫描记录（AC7）

> 工具：pip-audit 2.10.1（PyPI 官方漏洞库）。命令与输出均可复跑。

## 1) 扫描命令

```bash
python3 -m pip_audit -r requirements.txt
```

## 2) 首轮扫描（发现 28 个已知漏洞，全部通过升级版本处理）

| 包 | 首扫版本 | 漏洞 | 处理 | 现版本 |
|---|---|---|---|---|
| starlette（经 fastapi 引入） | 0.41.3 | PYSEC-2026-161 / -248 / -249 / -1941 / -1942 / -2280 / -2281 | fastapi 升至 0.165.0（starlette 1.10.0） | 1.10.0 |
| cryptography | 43.0.3 | PYSEC-2026-35 / -1284 / -2141 / -3553 / -3554 / GHSA-537c-gmf6-5ccf / PYSEC-2026-3552 | 升至 50.0.0 | 50.0.0 |
| pg8000 | 1.30.1 | PYSEC-2026-1766 | 升至 1.31.7 | 1.31.7 |
| pytest | 8.3.4 | PYSEC-2026-1845 | 升至 9.2.0 | 9.2.0 |

## 3) 终扫结果（requirements.txt 锁定版本）

```text
$ python3 -m pip_audit -r requirements.txt
No known vulnerabilities found
（退出码 0）
```

**结论：无未处理的高危项。**

## 4) 许可说明

运行时依赖许可：fastapi(MIT)、uvicorn(BSD-3)、pydantic(MIT)、sqlalchemy(MIT)、
alembic(MIT)、pg8000(BSD-3)、cryptography(Apache-2.0/BSD-3)、httpx(BSD-3)。
刻意不使用 psycopg/psycopg2（LGPL），改用纯 Python 的 pg8000。

例外：`freezegun`（LGPL-3.0）仅用于测试（时间快进），不随运行时分发、不进入生产镜像；
如需严格规避，可在生产环境以注入时钟替代（本仓库业务代码已通过注入 `now` 支持该做法）。
