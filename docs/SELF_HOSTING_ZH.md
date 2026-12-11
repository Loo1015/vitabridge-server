# 自托管部署指南

使用 GitHub Container Registry（GHCR）预构建的多架构镜像（`linux/amd64`、`linux/arm64`），几分钟内即可在 NAS、树莓派、迷你主机或 Linux VPS 上跑起个人私有 `vitabridge-server`。

> **安全边界说明**：`vitabridge-server` 提供传输层 HTTPS 加密与可选的 **AES-256-GCM** 数据库静态加密（`DATA_ENCRYPTION_KEY`）。由于服务端需要在内存中短暂解密以完成时间范围聚合查询，**本服务不是端到端加密（E2EE）**。

---

## 1. 选择接入方式

| 方案 | Compose 启动组合 | 需要公网 IP / 开放端口？ | 官网看板（`vitabridge.org/dashboard/`） | 适用场景 |
| --- | --- | --- | --- | --- |
| **Cloudflare Tunnel** | `compose.selfhost.yml` + `compose.cloudflared.yml` | 不需要（纯出站） | 正常直连 | 家庭 NAS、树莓派、无公网 IP / 内网穿透 |
| **Caddy v2（自动 HTTPS）** | `compose.selfhost.yml` + `compose.caddy.yml` | 需要（`80/tcp`、`443/tcp`、`443/udp`） | 正常直连 | 有公网 IP 与域名的 Linux VPS |
| **Tailscale Serve / Funnel** | `compose.selfhost.yml` + 宿主机 `tailscale` | Serve：不需要 · Funnel：不需要 | Funnel：正常 · Serve：见下方 PNA 说明 | 已有 Tailscale 组网的用户 |
| **宿主机 Nginx + Certbot** | `compose.selfhost.yml`（或根目录 `docker-compose.yml`） | 需要（`80/tcp`、`443/tcp`） | 正常直连 | 已部署宿主机 Nginx 的服务器 |

> [!CAUTION]
> **严禁把 `8000` 端口改成 `0.0.0.0:8000:8000` 直接暴露公网。** `deploy/compose.selfhost.yml` 默认仅绑定 `127.0.0.1:8000:8000`。因 Uvicorn 启用了 `--proxy-headers --forwarded-allow-ips=*`，公网直连 `8000` 端口会让攻击者伪造 `X-Forwarded-Proto: https` 与客户端 IP。

---

## 2. 5 分钟快速部署

环境要求：Docker Engine（含 `docker compose` 插件）、`git`，以及一个域名（或 Tailscale `*.ts.net` 地址）。

```bash
git clone https://github.com/Loo1015/vitabridge-server.git
cd vitabridge-server

# 交互生成 .env（chmod 600）：随机 64 位 hex JWT_SECRET 与 DATA_ENCRYPTION_KEY、
# 免邮箱匿名认证、以及个人专属 VB-... 邀请码
./scripts/init-selfhost.sh
```

如遇 `Permission denied`（或在 Windows / WSL 环境下），可先执行 `chmod +x scripts/init-selfhost.sh` 或直接用 `bash scripts/init-selfhost.sh` 运行。

也可以使用非交互参数一键生成：

```bash
./scripts/init-selfhost.sh --mode caddy --domain vb.example.com --non-interactive
```

### 按所选方案启动

#### 方案 A：Cloudflare Tunnel（免开端口，NAS / 内网首选）

1. 在 Cloudflare Zero Trust → **Networks → Tunnels** 创建隧道，将获得的 Token 填入 `.env` 的 `CLOUDFLARE_TUNNEL_TOKEN=...`。
2. 添加 Public Hostname，将域名（如 `vb.example.com`）转发到 `http://vitabridge-server:8000`。
3. **务必开启**：在 Cloudflare 控制台 → **SSL/TLS → Edge Certificates** 开启 **Always Use HTTPS**（否则访客的明文 `http://` 请求会带着 `X-Forwarded-Proto: http` 穿过隧道进入后端）。
4. 启动服务：

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.cloudflared.yml up -d
```

#### 方案 B：Caddy v2（自动申请并续期 HTTPS 证书）

确认 `VITABRIDGE_DOMAIN` 的 DNS `A`/`AAAA` 记录已指向当前主机，且防火墙放行 `80/tcp`、`443/tcp`、`443/udp`：

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
```

[`deploy/Caddyfile`](../deploy/Caddyfile) 默认配置了 HSTS、剥离全部 query string 的 JSON 访问日志、IP 掩码（IPv4 `/24`、IPv6 `/48`）、日志剔除 `Authorization` / `Cookie` / `Referer`、对 `/v1/diagnostics/reports*` 剥离 `Authorization`，并覆写 `X-Real-IP` 为 `{remote_host}`。

#### 方案 C：Tailscale Serve / Funnel

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml up -d

# 仅限 Tailscale 私网内访问（适合个人手机 App 与本地 MCP）：
tailscale serve --bg 8000

# 或通过 Tailscale Funnel 公网暴露 HTTPS：
tailscale funnel --bg 8000
```

> [!NOTE]
> **`tailscale serve` 的浏览器 PNA 限制**：`tailscale serve` 使用私网 CGNAT IP（`100.64.0.0/10`）。VitaBridge Android App 与本地 MCP 客户端均可正常连接；但在现代 Chromium 内核浏览器中打开 `https://vitabridge.org/dashboard/` 直连私网地址时，可能会被 Private Network Access（PNA）策略拦截。如需在官网看板直连，请改用 **Cloudflare Tunnel**、**Caddy** 或 **`tailscale funnel`**。

#### 方案 D：宿主机已有 Nginx

仅启动本地监听 `127.0.0.1:8000` 的容器：

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml up -d
```

随后参考 [README_ZH.md](../README_ZH.md#手动源码构建与宿主机-nginx) 安装 [`nginx.conf.example`](../nginx.conf.example) 并使用 Certbot 签发证书。

---

## 3. 健康检查与连接 App

```bash
curl -sS http://127.0.0.1:8000/healthz
curl -sS https://vb.example.com/healthz
```

正常返回：

```json
{"status":"ok","version":"0.1.0","encryption_enabled":true,"retention_days":30,"backfill_retention_days":7}
```

在 **VitaBridge Android App** 中连接：

1. 打开 **「设置 → 导出与推送 → 高级：自托管服务器」**（**「云端账号」** 与登录/注册页内也可展开）。
2. 填入 `https://vb.example.com`，注册时输入 `init-selfhost.sh` 生成的 `INVITE_CODE`（保存在 `.env` 中）。
3. **务必妥善保存 App 展示的 `account_id` 与 `recovery_code`**：个人自建默认启用免邮箱匿名模式（`AUTH_ALLOW_EMAIL=false`、`AUTH_ALLOW_ANONYMOUS=true`），无法通过邮箱找回账号。

---

## 4. 可选功能与多人邮箱模式

- **维护者后台（`/admin`）**：执行 `init-selfhost.sh --with-admin`，或在 `.env` 中填入至少 32 位非空格可见 ASCII 的随机 `ADMIN_SECRET` 并重建容器。通过 HTTPS 打开 `https://vb.example.com/admin`，浏览器登录用户名为 `admin`、密码为 `ADMIN_SECRET`（HTTP 访问直接返回 `404`）。
- **开启邮箱验证码注册（多人节点）**：在 `.env` 设置 `AUTH_ALLOW_EMAIL=true`、`AUTH_ALLOW_ANONYMOUS=false`、`MAIL_PROVIDER=smtp`（或 `resend`）、`MAIL_FROM` 及对应发信凭据（完整字段见 [`.env.example`](../.env.example)）。
- **`MCP_ALLOWED_HOSTS` 说明**：仅在明确需要 MCP SDK 的 DNS rebinding 防护时再填写。一旦非空，MCP SDK 会将 `allowed_origins` 设为空列表，携带 `Origin` 请求头的浏览器/WebView MCP 客户端会被拒（403），且 `Host` 须精确匹配（含端口或 `:*`）。

---

## 5. 备份与升级

### 备份要点

- **核心备份对象是 `.env`（尤其是 `DATA_ENCRYPTION_KEY`）**。手机本地数据库才是健康数据的唯一真源，服务端只是 30 天滚动热缓存。如果丢失或更换 `DATA_ENCRYPTION_KEY`，数据库里已加密的历史记录将无法解密（报错 `payload_decryption_error`）；此时只能清空服务端缓存并从手机重新同步。
- **SQLite WAL 正确备份方式**：数据库默认使用 WAL 模式（`vitabridge.db`、`vitabridge.db-wal`、`vitabridge.db-shm`）。切勿在容器运行时直接 `cp vitabridge.db`（会遗漏 WAL 日志导致损坏）；请先停容器再打包卷，或使用 `sqlite3 .backup`：

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml stop vitabridge-server
docker run --rm -v vitabridge_vitabridge_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/vitabridge-data.tar.gz -C /data .
docker compose --env-file .env -f deploy/compose.selfhost.yml start vitabridge-server
```

### 升级镜像

升级时保持与启动时一致的 `-f` 参数组合：

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml pull
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
```

> [!NOTE]
> **维护者 / Fork 提示**：GitHub 个人账号首次推送到 GHCR 的新镜像包默认可能为 Private。发布后请在 GitHub Packages 中确认将 `vitabridge-server` 设为 **Public**，否则其他用户无登录执行 `docker compose pull` 会报 `403 denied`。

### 既有生产 VPS（根目录 `docker-compose.yml`）

如果当前 VPS 使用根目录 [`docker-compose.yml`](../docker-compose.yml)（本地源码构建 + `./data:/app/data` 绑定挂载），可继续沿用原命令零中断升级：

```bash
git pull --ff-only && docker compose up -d --build
```

镜像内已显式固定 `vitabridge` 用户为 UID/GID `999:999`，且仅对 `/app/data` 设置写权限，与既有 `./data` 属主完全兼容。

---

## 6. 常见排障

| 现象 | 原因 | 解决方法 |
| --- | --- | --- |
| 启动报错 `INVITE_CODE must not use a template placeholder` | `.env` 仍保留 `replace-with-*` 占位符 | 运行 `./scripts/init-selfhost.sh` 或手动替换 `INVITE_CODE`、`JWT_SECRET`、`DATA_ENCRYPTION_KEY` |
| 启动报错 `MAIL_PROVIDER=console is not allowed in production` | `AUTH_ALLOW_EMAIL=true` 且仍使用 `MAIL_PROVIDER=console` | 改为 `AUTH_ALLOW_EMAIL=false` + `AUTH_ALLOW_ANONYMOUS=true`，或配置 `smtp` / `resend` |
| `docker compose` 报找不到 `deploy/.env` | 在未生成仓库根目录 `.env` 的情况下直接运行了 `compose.selfhost.yml` | 先在仓库根目录运行 `./scripts/init-selfhost.sh`；若单独拷贝了 `deploy/` 目录，设置 `VITABRIDGE_ENV_FILE=.env` |
| `vitabridge.org/dashboard/` 无法连上自建节点 | 未保留 `CORS_ALLOW_ORIGINS=https://vitabridge.org`，或在 Chromium 中直连了私网 `tailscale serve`（触发 PNA 拦截） | 核对 `.env` 中的 `CORS_ALLOW_ORIGINS`，或改用 Funnel / Caddy / Cloudflare Tunnel |
| `/admin` 返回 `404` | 未设置 `ADMIN_SECRET`，或请求以明文 HTTP 到达后端 | 设置 `>= 32` 位 `ADMIN_SECRET` 并确保外层反代启用 HTTPS（Cloudflare 务必开启 Always Use HTTPS） |
| 接口返回 `payload_decryption_error`（500） | `DATA_ENCRYPTION_KEY` 被修改或丢失 | 恢复原密钥，或清空云端缓存（`DELETE /v1/account/data` / 重建数据卷）后由手机端重新同步 |
