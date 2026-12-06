# Project Rules (`vitabridge-server`)

`vitabridge-server` 是 [VitaBridge](https://github.com/Loo1015/VitaBridge) 的独立开源在线热缓存与只读 MCP / REST API 后端（FastAPI + SQLite WAL + Docker + Nginx）。客户端与服务端故意拆分为双仓；**本仓库的 Pydantic Schema 与 `contracts/openapi.v1.json` 是 `/v1/` 接口契约的唯一真源**。

## `/v1/` 接口契约守卫与跨仓索引

- **只增不删（Additive-only）**：`/v1/*` 与 `schema_version = 1` 内只允许新增**带默认值的可选字段**或新只读端点；严禁删除、重命名、更改字段类型，或把可选字段收紧为必填。破坏性改动必须升级 `/v2/` 或递增 `schema_version`。
- **更新快照**：改动 `app/auth/router.py`、`app/ingest/schemas.py`、`app/ingest/router.py`、`app/mcp_server/rest_router.py` 或 `app/main.py` 中的路由/模型后，**必须**运行：
  ```bash
  python scripts/export_openapi.py
  pytest -q
  ruff check app tests scripts
  ```
  `tests/test_contract_guard.py` 会拦截未同步的 `contracts/openapi.v1.json` 漂移；PR 合并到 `main` 时 `.github/workflows/ci.yml` 会通过 `oasdiff` 拦截 OpenAPI 破坏性变更（`fail-on: ERR`）。
- **黄金样本同步**：修改 5 类入库白名单 payload 字段时，同步核对 `contracts/ingest_v1_golden.json` 与 `app/mcp_server/queries.py`。
- **跨仓配对文件（Android 端 `D:\Studio\projects\VitaBridge`）**：
  - `app/auth/router.py` ↔ `VitaBridge/app/src/main/java/.../vitabridge/VitaBridgeCloudClient.kt`
  - `app/ingest/schemas.py` / `app/ingest/router.py` ↔ `VitaBridgeCloudClient.kt`、`VitaBridgeCloudPayloadBuilder.kt`
  - `app/mcp_server/queries.py` ↔ `VitaBridgeCloudPayloadBuilder.kt`、`VitaBridgeCloudCollector.kt`
  - `contracts/ingest_v1_golden.json` ↔ `VitaBridge/app/src/testVitabridge/.../vitabridge/VitaBridgeCloudV1Test.kt`

## 核心安全与架构红线

- **真·1A 静态加密**：SQLite 健康表**严禁**新增体重、心率、睡眠时长等明文健康数值列；业务数值只进 `payload_json`（配置 `DATA_ENCRYPTION_KEY` 时 AES-256-GCM 加密，`enc:v1:` 前缀 + AAD，读取兼容明密文混存）。
- **诚实安全表述**：本服务提供 HTTPS 传输加密 + 可选服务端数据库静态加密 + 30 天滚动热缓存（手机本地为唯一真源），**严禁虚标为端到端加密（E2EE）**。
- **双 TTL 与静默补推**：清理严格按 `expires_at < now`（禁止按 `recorded_at`）；`mode=backfill` 绝不写入 `health_events`，UPSERT 保持 `MAX(旧值, 新值)`。
- **禁止日志泄密**：严禁在异常处理器、中间件或访问日志中打印请求体、Bearer Token 或 query string（`uvicorn --no-access-log`，`nginx.conf.example` 仅记录 `$uri` 彻底剥离全部 query string）。
- **入库黑名单**：`route` GPS 逐秒经纬度、原始分钟/秒级传感器数组、真实蓝牙 MAC 及个人隐私字段由 `BLACKLISTED_PAYLOAD_KEYS` 二次兜底丢弃。
