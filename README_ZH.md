<h1 align="center">vitabridge-server</h1>

<p align="center">
  <strong><a href="https://github.com/Loo1015/VitaBridge">VitaBridge</a> 配套开源后端：滚动热缓存 · 远程 MCP Server · 只读 REST API · 可编程 Web 看板接口</strong><br/>
  接收 Android 客户端通过 HTTPS 同步的结构化健康数据，为个人 AI 助理与静态 Web 看板提供只读健康查询及可控看板接口
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0EA5E9.svg?style=flat-square" alt="License: MIT" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-0284C7.svg?style=flat-square" alt="Python 3.12+" /></a>
  <a href="#mcp-工具与-api-接口"><img src="https://img.shields.io/badge/MCP_Server-9_Tools-0284C7.svg?style=flat-square" alt="MCP Server: 9 Tools" /></a>
  <a href="#隐私与安全边界"><img src="https://img.shields.io/badge/Storage-SQLite_WAL_%C2%B7_AES--256--GCM-16A34A.svg?style=flat-square" alt="Storage: SQLite WAL · AES-256-GCM" /></a>
  <a href="https://github.com/Loo1015/VitaBridge"><img src="https://img.shields.io/badge/Companion-VitaBridge_v0.1.0-475569.svg?style=flat-square" alt="Companion: VitaBridge v0.1.0" /></a>
</p>

<div align="center">

[![M8ven Score](https://m8ven.ai/badge/mcp/loo1015-vitabridge-server-gectp2?v=d3b36592279aa50aa902ebc11b908e8a)](https://m8ven.ai/mcp/loo1015-vitabridge-server-gectp2?s=readme)

</div>

<p align="center">
  <a href="README.md">English</a> &nbsp;|&nbsp; <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://vitabridge.org/">官网</a> &nbsp;·&nbsp;
  <a href="#快速部署5-分钟自托管">快速部署</a> &nbsp;·&nbsp;
  <a href="#连接-app-与-ai-助理">连接 AI</a> &nbsp;·&nbsp;
  <a href="#mcp-工具与-api-接口">接口列表</a> &nbsp;·&nbsp;
  <a href="#web-数据看板与-api-控制接口v1dashboard">看板接口</a> &nbsp;·&nbsp;
  <a href="#隐私与安全边界">隐私与安全</a> &nbsp;·&nbsp;
  <a href="https://vitabridge.org/legal/privacy/">隐私政策</a> &nbsp;·&nbsp;
  <a href="#本地开发">本地开发</a> &nbsp;·&nbsp;
  <a href="#参与贡献">参与贡献</a>
</p>

> [!TIP]
> **只想把手机连上 AI 助理、不想折腾服务器？** VitaBridge App 已内置官方节点 **`https://api.vitabridge.org`**，直接去 [VitaBridge](https://github.com/Loo1015/VitaBridge) 下载安装即可；本仓库面向**自托管部署**与**开发者审计或二次开发**。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/architecture-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/architecture-zh-light.svg" />
    <img src="assets/readme/architecture-zh-light.svg" alt="vitabridge-server 数据流架构：VitaBridge App 携带 Sync JWT 经 gzip 写入 /v1/ingest → Nginx TLS 反代与入库过滤 → 可选 AES-256-GCM 静态加密与 SQLite WAL 30 天滚动缓存 → AI 助理凭只读 vb_mcp_* 密钥访问 /mcp（9 个工具）与 /v1/health/* REST API" width="100%" />
  </picture>
</p>

---

## 核心特性

- 🔌 **远程 MCP + 只读 REST 双协议** — 无状态 Streamable HTTP `/mcp`（9 个只读工具）与 `/v1/health/*` 共用同一查询层；提供免鉴权自描述文档 `/v1/health/guide`（支持 Markdown 与 `?format=json`）
- 📊 **CORS 就绪的 Web 看板接口** — 内置可配置 `CORSMiddleware`（生产默认仅放行 `https://vitabridge.org`）与 `/v1/dashboard/*` 聚合/曲线/配置接口，支持纯静态官网直连；开启 `can_write_dashboard=true` 的密钥可推送置顶洞察卡片或调整看板布局
- 🔑 **读写隔离 & 分级密钥** — 手机同步使用短期 JWT（`scope=sync`，60 分钟）+ 轮换 Refresh Token；AI 助理密钥默认严格只读（健康写入与账号接口恒返 `403`，`can_write_dashboard` 默认为 `false`），单账号默认最多 **10 把**带标签密钥，可单独改权或撤销
- ⏳ **30 天滚动热缓存，非云备份** — 手机本地数据库是唯一真源；日常同步默认保留 **30 天**，按需历史补推保留 **7 天**，均按 `expires_at` 自动清理（补推不会缩短已有 30 天记录，也不产生事件通知）
- 🔐 **可选静态加密 & 零明文邮箱** — 配置 `DATA_ENCRYPTION_KEY` 后健康明细与邮箱均以 AES-256-GCM 加密落盘；SQLite 不存明文健康数值列，邮箱查找仅存 HMAC-SHA256 哈希
- 🐳 **单容器轻量运行** — FastAPI + SQLite WAL，提供 GHCR 多架构预构建镜像（`linux/amd64`、`linux/arm64`），无需外置数据库；默认仅监听 `127.0.0.1:8000`，以非 root 只读文件系统运行（`512 MB` 内存 / `1.0` CPU 上限）

---

## 快速部署（5 分钟自托管）

> 环境要求：Docker Engine（含 `docker compose` 插件）、`git`，以及一个域名（或 Tailscale `*.ts.net` 地址）。完整方案对比、备份与排障见 **[`docs/SELF_HOSTING_ZH.md`](docs/SELF_HOSTING_ZH.md)**。

### 1. 生成 `.env` 配置与随机密钥

```bash
git clone https://github.com/Loo1015/vitabridge-server.git
cd vitabridge-server

# 自动生成 chmod 600 的 .env：含随机 64 位 hex JWT_SECRET 与 DATA_ENCRYPTION_KEY、
# 免邮箱匿名认证（AUTH_ALLOW_ANONYMOUS=true）以及个人专属 VB-... 邀请码
./scripts/init-selfhost.sh
```

也支持非交互参数一键生成（可选模式：`tunnel`、`caddy`、`tailscale`、`proxy`）：

```bash
./scripts/init-selfhost.sh --mode caddy --domain vb.example.com --non-interactive
```

### 2. 按接入方式启动

- **Cloudflare Tunnel（免开端口 — 家庭 NAS / 无公网 IP 首选）** — 在 `.env` 填入 `CLOUDFLARE_TUNNEL_TOKEN`，将域名指向 `http://vitabridge-server:8000`，并在 Cloudflare 开启 **Always Use HTTPS**：

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.cloudflared.yml up -d
  ```

- **Caddy v2（自动 HTTPS — 有公网 80/443 端口的 Linux VPS）**：

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
  ```

- **Tailscale Serve / Funnel**：

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml up -d
  tailscale serve --bg 8000   # 仅 Tailscale 私网访问；如需公网 HTTPS 改用 tailscale funnel --bg 8000
  ```

- **宿主机已有 Nginx**：先启动 `compose.selfhost.yml`，再按下方步骤配置宿主机 Nginx。

检查服务状态：

```bash
curl -sS http://127.0.0.1:8000/healthz
```

正常返回示例：

```json
{"status":"ok","version":"0.1.0","encryption_enabled":true,"retention_days":30,"backfill_retention_days":7}
```

### 手动源码构建与宿主机 Nginx

如需配置多人邮箱验证码注册、直接基于源码构建（根目录 `docker-compose.yml` + `./data:/app/data`），或使用宿主机 Nginx + Certbot：

<details>
<summary><strong>展开手动配置 <code>.env</code>、源码构建与 <code>nginx.conf.example</code> 步骤</strong></summary>

1. 复制 `.env.example`（多人邮箱）或 `.env.selfhost.example`（个人免邮箱）为 `.env`，填入 `PUBLIC_BASE_URL` 并生成密钥：

   ```bash
   cp .env.example .env
   python3 -c "import secrets; print('JWT_SECRET=' + secrets.token_hex(32))"
   python3 -c "import secrets; print('DATA_ENCRYPTION_KEY=' + secrets.token_hex(32))"
   ```

   按场景**二选一**配置认证模式（`APP_ENV=production` 下若同时保留 `AUTH_ALLOW_EMAIL=true` 与 `MAIL_PROVIDER=console`，启动校验会直接退出）：

   - **个人免邮箱**：`AUTH_ALLOW_EMAIL=false`、`AUTH_ALLOW_ANONYMOUS=true`，并将 `INVITE_CODE` 改为非占位符的个人邀请码。
   - **多人邮箱验证码 + 密码**：`AUTH_ALLOW_EMAIL=true`、`AUTH_ALLOW_ANONYMOUS=false`、`MAIL_PROVIDER=smtp`（或 `resend`）、`MAIL_FROM`，并补齐 SMTP（`SMTP_HOST` / `SMTP_USERNAME` / `SMTP_PASSWORD`）或 `RESEND_API_KEY`。

2. 本地源码构建启动：

   ```bash
   docker compose up -d --build
   curl -sS http://127.0.0.1:8000/healthz
   ```

3. 在 Ubuntu/Debian 安装 [`nginx.conf.example`](nginx.conf.example) + Certbot（强制 TLS 1.2/1.3、仅记录 `$uri` 剥离 query string、IP 掩码与边缘限流）：

   ```bash
   sudo apt update && sudo apt install -y nginx certbot python3-certbot-nginx
   sudo mkdir -p /var/www/certbot
   sudo certbot certonly --standalone \
     --pre-hook "systemctl stop nginx" \
     --post-hook "systemctl start nginx" \
     -d api.your-domain.com
   sudo cp nginx.conf.example /etc/nginx/sites-available/vitabridge.conf
   sudo sed -i 's/api\.example\.com/api.your-domain.com/g' /etc/nginx/sites-available/vitabridge.conf
   sudo ln -sf /etc/nginx/sites-available/vitabridge.conf /etc/nginx/sites-enabled/vitabridge.conf
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot renew --dry-run
   ```

   首次签发生效后，可运行 `sudo certbot certonly --webroot -w /var/www/certbot -d api.your-domain.com --deploy-hook "systemctl reload nginx"` 切换为不停机续期。

</details>

> [!WARNING]
> **请妥善保管 `DATA_ENCRYPTION_KEY`**：更换或丢失该密钥会导致服务器上已加密的历史缓存无法解密（返回 `payload_decryption_error`）。手机本地数据不受影响，清空服务端缓存并重新同步即可恢复。

<details>
<summary><strong>常用环境变量一览（完整注释见 <code>.env.example</code>）</strong></summary>

| 分类 | 变量名 | 默认值 | 说明 |
| --- | --- | --- | --- |
| 服务 | `PUBLIC_BASE_URL` | `http://127.0.0.1:8000` | 对外 HTTPS 地址，用于 `/v1/health/guide` 生成示例 |
| 密钥 | `JWT_SECRET` | — | 生产环境必填，高熵随机串（`≥ 32` 字符） |
| 加密 | `DATA_ENCRYPTION_KEY` | 空 | 32 字节 AES-256 密钥（64 位 hex 或 base64）；留空则明文存 JSON（读取兼容明密文混存） |
| 认证 | `AUTH_ALLOW_EMAIL` / `AUTH_ALLOW_ANONYMOUS` | `true` / `false` | 至少开启其一 |
| 认证 | `INVITE_CODE` | 空 | 可选注册邀请码 |
| 邮件 | `MAIL_PROVIDER` / `MAIL_FROM` | `console` / — | `smtp` / `resend` / `console`（生产开启邮箱注册时不可用 `console`） |
| 防滥用 | `EMAIL_CODE_GLOBAL_MAX_PER_DAY` | `500` | 全局每日（UTC）验证码熔断上限，`0` 为关闭；建议略低于发信商日额度 |
| 防滥用与限额 | `MAX_TOTAL_ACCOUNTS` / `MAX_DAILY_NEW_ACCOUNTS` / `INGEST_RATE_LIMIT_PER_HOUR` / `MAX_STORAGE_BYTES_PER_ACCOUNT` | `300` / `50` / `60` / `20 MiB` | 内测总名额/每日名额上限（满员可登记 `/v1/auth/waitlist`）、单账号每小时同步限流与存储配额（`0` 不限） |
| 防滥用 | `EMAIL_BLOCKED_DOMAINS` | 空 | 逗号分隔的拦截邮箱域名（如一次性邮箱） |
| 缓存 | `RETENTION_DAYS` / `BACKFILL_RETENTION_DAYS` | `30` / `7` | 日常同步与历史补推的滚动过期天数（每 `PURGE_INTERVAL_MINUTES=60` 分钟全局清理一次） |
| 配额 | `MAX_INGEST_BYTES` / `MAX_INGEST_ITEMS` | `1048576` / `500` | 单批入库字节上限（压缩与解压后均受限）与条目上限 |
| 配额 | `MAX_RECORDS_PER_ACCOUNT` / `MAX_MCP_TOKENS_PER_ACCOUNT` | `50000` / `10` | 单账号未过期记录上限 & 同时生效的只读密钥上限 |
| MCP | `ALLOW_QUERY_TOKEN` | `false` | 仅在客户端无法发送自定义 Header 时开启 `?token=`（需确保反代不记录 query string） |
| MCP | `MCP_ALLOWED_HOSTS` | 空 | 逗号分隔的 Host 白名单；非空时启用 MCP SDK DNS rebinding 防护 |
| Demo | `DEMO_MCP_TOKEN` / `DEMO_RATE_LIMIT_PER_MINUTE` / `DEMO_GLOBAL_RATE_LIMIT_PER_MINUTE` | 空 / `30` / `300` | 可选公开只读体验密钥（`vb_mcp_demo_*`），基于每日按 UTC 刷新的独立只读内存库提供脱敏合成样本（留空默认关闭） |

</details>

---

## 设备诊断与维护后台

App 可通过 HTTPS 向 `POST /v1/diagnostics/reports` 提交结构化诊断，无需注册或登录。请求使用不超过 32 KiB 的未压缩 JSON，重试沿用原 `report_id`。服务端保留首次提交的内容及 30 天有效期。应用层每个 IP 每分钟最多 6 次请求，每个进程合计最多 60 次，随附的 Nginx 配置也在代理层限流。

管理员后台默认关闭。请在服务端 `.env` 设置独立的随机 `ADMIN_SECRET`（参见 `.env.example`），重新创建容器，再通过 HTTPS 打开 `/admin`。在浏览器登录框输入用户名 `admin`，密码为配置的密钥。概览页展示账号、同步与匿名存储统计，支持免重启一键切换维护模式与热改注册名额上限；`/admin/waitlist` 可查看候补名单并导出 CSV（`/admin/waitlist.csv`）；`/admin/reports` 提供设备诊断报告筛选与时间线详情。配置 `DATA_ENCRYPTION_KEY` 后，诊断描述、候补邮箱与事件详情在数据库中均加密保存。

---

## 连接 App 与 AI 助理

### 1. 在 VitaBridge App 切换自托管节点

打开 App → **「设置 → 导出与推送」** → 展开 **「高级：自托管服务器」**（在 **「云端账号」** 与登录/注册页内也可展开）→ 填入 `https://api.your-domain.com` 并注册登录。登录完成后，App 会自动同步近 30 天摘要，并生成可直接复制的只读 `vb_mcp_*` 密钥与一句话接入指令。

### 2. 远程 MCP 客户端配置（Streamable HTTP）

适用于 Claude Code、Cursor 等支持自定义远程 MCP 与 Bearer 请求头的客户端（服务端采用无状态 JSON 响应，无需长连接 SSE；精确路径 `/mcp` 会内部重写，不触发 `307` 跳转）：

```json
{
  "mcpServers": {
    "vitabridge": {
      "type": "http",
      "url": "https://api.your-domain.com/mcp",
      "headers": {
        "Authorization": "Bearer vb_mcp_your_read_only_key"
      }
    }
  }
}
```

### 3. REST 快速连通性测试

```bash
# 读取免鉴权接口说明（适合不支持 MCP 的 Agent）
curl -sS "https://api.your-domain.com/v1/health/guide"

# 测试只读密钥与最近 7 天概况
curl -sS -H "Authorization: Bearer vb_mcp_your_read_only_key" \
  "https://api.your-domain.com/v1/health/overview?days=7"
```

> 响应中的 `meta` 字段包含 `available_from`、`truncated`、`cursor_expired` 与 `hint`；编写查询脚本或 Prompt 时建议先读取这些提示，再判断某个日期是否真的无数据。

### 4. 免注册体验公开只读 Demo Key（可选）

若公开节点配置了 `DEMO_MCP_TOKEN`（自托管默认留空关闭），访问 `GET /v1/health/guide`（或 `?format=json`）即可获取可直接复制的 `vb_mcp_demo_*` 体验密钥与 MCP 配置片段。Demo 请求完全路由至每日按 UTC 刷新的独立只读内存快照（`PRAGMA query_only=ON`），与真实用户数据库零接触，受单 IP 与全局限流保护（`429 demo_rate_limited`），且所有看板修改、数据写入与账号接口均返回 `403`。

---

## MCP 工具与 API 接口

### 只读健康查询（9 个 MCP 工具 ↔ REST 端点）

除 `/v1/health/guide` 免鉴权外，以下接口与 `POST /mcp` 均使用 `Authorization: Bearer vb_mcp_xxx`。支持 `granularity=auto` 的接口会自动降采样：`≤ 90` 天按天、`91–365` 天按周、`> 365` 天按月。

| REST 端点 | 对应 MCP 工具 | 说明与常用参数 |
| --- | --- | --- |
| `GET /v1/health/overview` | `get_health_overview` | 步数、距离、热量、活动分钟、静息/平均/最值心率、HRV、血氧、压力、睡眠、体重/体脂与运动次数（`days=7`、`start_date`、`end_date`、`granularity=auto`） |
| `GET /v1/health/sleep` | `get_sleep_analysis` | 睡眠记录与深/浅/REM/清醒时长、清醒次数、小睡、睡眠心率；传 `include_stages=true` 返回逐晚分期时间轴（`days=14`、`include_naps=true`、`include_stages=false`） |
| `GET /v1/health/body-composition` | `get_body_composition` | 体脂秤称重趋势：体重、BMI、校准/平滑体脂率、瘦体重、肌肉/水分/骨量、BMR 与区间变化（`days=30`） |
| `GET /v1/health/workouts` | `get_workouts` | 运动记录：类别、时长、热量、心率与 Z1–Z5 区间、距离/配速、无坐标分段 `km_splits`、力量动作组次（含递减组）、可选手写备注与可选简化轨迹（`days=14`、`category`、`limit=50`） |
| `GET /v1/health/workouts/{record_key}/series` | `get_workout_series` | 单次运动高频曲线（`t_sec`、`hr`、`pace_sec_per_km`、`altitude_m`、`cadence_spm`），来自日常滚动缓存（`max_points=360`，上限 `3600`） |
| `GET /v1/health/intraday` | `get_intraday_series` | 单日日内曲线（`metric=hr\|steps\|stress\|spo2`，`resolution=1h\|15m\|5m\|1m`，默认 `15m`；`1m` 返回省略空值的 `[minute_offset, value]` 紧凑对） |
| `GET /v1/health/vitals` | `get_vitals` | 单指标趋势查询（`metric` 必填，`days=30`，`granularity=auto`） |
| `GET /v1/health/events` | `get_recent_events` | 实时事件游标流（`scale_weighed`、`morning_wakeup`、`device_synced`、`test_ping`）；省略或游标过期时仅返回近 24 小时，空数组可静默跳过（`cursor`、`since`、`types`、`limit=20`） |
| `GET /v1/health/devices` | `get_devices_status` | 已配对穿戴/体脂秤最新状态快照（名称、类型、电量、连接态；仅含截断地址哈希，无真实蓝牙 MAC） |

`get_vitals` 支持的 21 个 `metric` 值：`steps`、`distance`、`active_kcal`、`total_kcal`、`resting_kcal`、`active_minutes`、`resting_hr`、`avg_hr`、`min_hr`、`max_hr`、`hrv`、`spo2`、`stress`、`hydration`、`elevation_gained`、`respiratory_rate`、`vo2_max`、`blood_pressure`、`blood_glucose`、`body_temperature`、`skin_temperature`。

### Web 数据看板与 API 控制接口（`/v1/dashboard/*`）

为 `https://vitabridge.org/dashboard/`（及自托管静态前端）提供单次聚合快照、轻量曲线查询与可编程看板配置（通过 `DASHBOARD_RATE_LIMIT_PER_MINUTE` 按账号限流）。`dashboard_states` 表遵循真·1A 静态加密（AAD 绑定 `{account_id}:dashboard`，无明文业务数值列）；即使某把 `vb_mcp_*` 密钥开启了 `can_write_dashboard=true`，它也**仅能更新看板视图与置顶洞察**，绝不能修改或删除底层健康记录。

| 方法与路径 | 鉴权要求 | 说明 |
| --- | --- | --- |
| `GET /v1/dashboard/snapshot` | 账号 JWT 或任意 `vb_mcp_*` | 单次请求聚合返回账号缓存配额、看板状态、概况、睡眠、体脂趋势、运动记录、日内曲线、设备与事件流 |
| `GET /v1/dashboard/intraday` | 账号 JWT 或任意 `vb_mcp_*` | 轻量单日日内曲线查询（`hr` / `steps` / `stress` / `spo2`），无需重载整份快照 |
| `GET /v1/dashboard/workouts/{record_key}/series` | 账号 JWT 或任意 `vb_mcp_*` | 轻量单次运动高频曲线查询，账号 JWT 与 `vb_mcp_*` 会话均可用 |
| `GET /v1/dashboard/state` | 账号 JWT 或任意 `vb_mcp_*` | 读取当前看板标题、默认天数、焦点指标、模块顺序、每日目标、横幅与置顶卡片 |
| `PATCH /v1/dashboard/state`（亦支持 `PUT` / `DELETE`） | 账号 JWT 或开启 `can_write_dashboard` 的 `vb_mcp_*` | 局部更新看板布局、目标阈值或顶部状态横幅；`DELETE` 一键恢复默认看板状态 |
| `POST /v1/dashboard/pins` | 账号 JWT 或开启 `can_write_dashboard` 的 `vb_mcp_*` | AI 助理或自动化脚本幂等置顶/更新洞察卡片（上限 20 张） |
| `DELETE /v1/dashboard/pins/{pin_id}`（或 `DELETE /v1/dashboard/pins`） | 账号 JWT 或开启 `can_write_dashboard` 的 `vb_mcp_*` | 删除单张或清空全部置顶洞察卡片 |

<details>
<summary><strong>查看系统、认证、密钥管理、入库与账号接口（其余 20 个 HTTP 端点）</strong></summary>

| 分类 | 方法与路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| 系统 | `GET /healthz` | 公开 | 存活检查、加密开关与保留天数 |
| 系统 | `GET /v1/health/guide` | 公开 | 面向 AI 助理的自描述文档（`?format=markdown\|json`） |
| 系统 | `GET /v1/auth/capabilities` | 公开 | 当前节点开启的认证方式与是否需要邀请码 |
| 认证 | `POST /v1/auth/email/send-code` | 公开 | 发送 6 位邮箱验证码（注册或重置密码，10 分钟有效） |
| 认证 | `POST /v1/auth/email/register` | 公开 | 邮箱 + 验证码 + 密码注册（可选 `INVITE_CODE`），签发初始 `vb_mcp_*` |
| 认证 | `POST /v1/auth/email/login` | 公开 | 邮箱 + 密码登录 |
| 认证 | `POST /v1/auth/email/reset-password` | 公开 | 邮箱 + 验证码重置密码 |
| 认证 | `POST /v1/auth/register` | 公开* | 匿名账号注册（`account_id` + `recovery_code`，需开启 `AUTH_ALLOW_ANONYMOUS`） |
| 认证 | `POST /v1/auth/login` | 公开* | 匿名账号恢复会话（需开启 `AUTH_ALLOW_ANONYMOUS`） |
| 认证 | `POST /v1/auth/refresh` | 公开 | 轮换 `refresh_token` 并换取新 `access_token` |
| 认证 | `POST /v1/auth/logout` | Sync JWT | 吊销 Refresh Token |
| 密钥 | `GET /v1/mcp/tokens` | Sync JWT | 列出当前账号下生效的 `vb_mcp_*` 密钥（掩码前缀、标签与 `can_write_dashboard` 状态） |
| 密钥 | `POST /v1/mcp/tokens` | Sync JWT | 新建一把带标签的 `vb_mcp_*` 密钥（可选 `can_write_dashboard`，默认 `false`，明文仅返回一次） |
| 密钥 | `PATCH /v1/mcp/tokens/{token_id}` | Sync JWT | 动态修改单把密钥的标签或切换 `can_write_dashboard` 看板写权限 |
| 密钥 | `DELETE /v1/mcp/tokens/{token_id}` | Sync JWT | 单独撤销指定密钥，不影响其他 Agent |
| 密钥 | `GET /v1/mcp/credentials` | Sync JWT | 查询密钥摘要、配额与 `available_from` |
| 密钥 | `POST /v1/mcp/credentials/rotate` | Sync JWT | 一次性撤销全部旧密钥并生成 1 把新密钥 |
| 入库 | `POST /v1/ingest` | Sync JWT | 原子批量 UPSERT（支持 `gzip`，按 `delivery_id` 幂等，单批 `≤ 500` 条 / `≤ 1 MiB`，单条 `≤ 256 KiB`） |
| 账号 | `DELETE /v1/account/data` | Sync JWT | 清空云端全部健康记录、事件与设备快照 |
| 账号 | `DELETE /v1/account` | Sync JWT | 物理删除账号并级联清除所有数据与密钥 |

</details>

---

## 隐私与安全边界

> **本服务不是端到端加密（E2EE）。**

- **传输与静态加密**：生产环境通过 Caddy、Cloudflare Tunnel、Tailscale 或 Nginx 强制 HTTPS（TLS 1.2/1.3）；配置 `DATA_ENCRYPTION_KEY` 后，数据库中的健康 `payload_json` 与邮箱字段采用 **AES-256-GCM**（随机 96-bit nonce + AAD 绑定账号与记录类型）加密存储。由于服务端需要在内存中短暂解密以执行范围聚合查询，**静态加密可防 SQLite 文件离线泄露，无法防备已被入侵的在线 VPS 或服务器运维者**——如需零第三方信任，请自托管，或在 App 内改用离线本地 JSONL 导出。
- **入库过滤与可选字段**：入库时按大小写无关规则递归剔除身份与通信隐私字段（蓝牙 MAC、姓名、电话、邮箱、头像、通知正文、闹钟、表盘文件）以及非结构化原始 GPS / 传感器键（`route`、`coordinates`、`lat`/`lng`、`samples`、`hr_series`、`speed_samples`、`deltas` 等）。仅接受有界的结构化字段：**运动手写备注**与**简化轨迹 `route_points`**（上限 300 点、App 端默认裁掉起终点各 200 米，服务端仅允许出现在顶层运动记录）均为**默认关闭的可选项**；分钟级日内曲线与高频运动曲线仅保存在日常滚动缓存窗口内。
- **账号与凭据**：密码使用 **Argon2id** 哈希；只读 `vb_mcp_*` 密钥仅存 **SHA-256** 哈希；邮箱不存明文（仅保留用于唯一索引的 HMAC-SHA256 哈希与加密后的掩码展示字段）。
- **零正文 / Token 日志**：Uvicorn 以 `--no-access-log` 运行，异常处理器仅记录 HTTP 方法、路径与异常类名；[`nginx.conf.example`](nginx.conf.example) 与 [`deploy/Caddyfile`](deploy/Caddyfile) 均在访问日志中彻底剥离 query string、掩码 IP（IPv4 `/24`、IPv6 `/48`），不记录 `Authorization`、`Cookie` 或 `Referer`。
- **防爆与随时可删**：`POST /v1/ingest` 采用流式读体与有界 gzip 解压（防压缩包炸弹），拒绝 `NaN`/`Infinity` 与超深嵌套 JSON；随时可在 App 内一键清空云端缓存或物理注销账号，不影响手机本地记录。
- **隐私政策**：详见 [PRIVACY.md](PRIVACY.md) 与官网完整条款 [vitabridge.org/legal/privacy/](https://vitabridge.org/legal/privacy/)。

---

## 本地开发

使用 [uv](https://docs.astral.sh/uv/)（Python `>= 3.12`）：

```bash
uv sync --group dev
uv run uvicorn app.main:get_app --factory --reload --port 8000

# 运行测试与代码检查
uv run pytest -q
uv run ruff check app tests scripts
```

本地开发默认 `APP_ENV=development`、`MAIL_PROVIDER=console`（验证码会直接打印到控制台），无需配置真实发信服务。

如果修改了路由或 Pydantic 请求/响应模型，请同步刷新 OpenAPI 快照（CI 会通过 `export_openapi.py --check` 与 `oasdiff` 校验 `/v1/` 兼容性）：

```bash
uv run python scripts/export_openapi.py
```

---

## 参与贡献

欢迎通过 Issue 或 PR 参与改进：

- **欢迎的方向**：自托管部署文档与反代模板、发信适配器、MCP 客户端兼容性修复与测试用例。
- **先聊再动手**：较大改动或新接口建议先开 Issue 讨论；`/v1/` 接口保持向后兼容（仅新增带默认值的可选字段或新只读端点）。
- **提交前自检**：核心代码在 `app/`，测试在 `tests/`，提交前跑通 `uv run pytest -q` 与 `uv run ruff check app tests scripts`（涉及接口变更时同步 `contracts/openapi.v1.json`）。

---

## 相关项目与开源协议

- **[VitaBridge](https://github.com/Loo1015/VitaBridge)** — Android 穿戴与体脂秤伴侣 App（基于 Gadgetbridge，AGPLv3）
- 本仓库采用 [MIT License](LICENSE) 开源。
