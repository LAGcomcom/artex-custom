# ARTEX 能力补齐与存储预算（自用版）

日期：2026-12-16

## 0. 结论

- 补齐分三块：**P0 worker-full（每任务）**、**P1 toolbox（按需）**、**P2 按需镜像**。不要把 150+ 工具全塞进默认 worker。
- 软件/镜像本身：P0 约 12–18 GB；P0+P1 约 20–30 GB；全量约 45–65 GB。
- 运行数据（证据、流量、截图、日志）：100 GB 起，推荐 300–500 GB，长期 1 TB。
- 建议整机空闲磁盘：**P0 50 GB；P0+P1 150–200 GB；全量 400–600 GB；长期 1 TB+**。
- 当前机器 C 剩 15.2 GB、D 剩 31.7 GB（单块 477 GB SSD，24 GB RAM）。只够 P0 精简版，且一两个月就会满；上 P1/全量需要加一块 1 TB SSD 或换到有 200 GB+ 空闲的 Linux 主机。

## 1. 当前机器与运行方式

| 项 | 现状 | 影响 |
|---|---|---|
| CPU | Ryzen 7 5800H，8C/16T | 够用；并发 worker 建议 2–3 个 |
| RAM | 23.4 GB | 够用；Docker Desktop 分 8 GB，单 worker 默认 2 GB |
| 磁盘 | 单块 477 GB SSD；C 200 GB（剩 15.2），D 276 GB（剩 31.7） | 最大瓶颈 |
| Docker/WSL | Docker CLI 未安装；WSL 无发行版 | 先装 WSL2 + Docker Desktop，或改用 Linux 主机 |
| 已有安装 | D:\ARTEX 约 1 GB（Windows 原生） | 可继续用 `ARTEX_SANDBOX=off` 验证，但不适合长期全量 |

## 2. 补齐架构

### 2.1 P0：worker-full（1–2 天）

主 `Dockerfile` 的 `tools` 阶段已经固定并校验了：

- nuclei v3.11.1
- httpx v1.12.0
- subfinder v2.17.0
- katana v1.8.0
- ffuf v2.3.0
- dalfox v3.2.4
- sqlmap 1.9.9（commit 固定）
- nuclei-templates v10.5.1（>10000 模板）

运行阶段 apt 已包含：`nmap`、`hashcat`、`hydra`、`john`、`ncrack`、`python3-impacket`、`python3-scapy`、`sshpass`、`ssh-audit` 等。

做法：

1. 新建 `Dockerfile.worker-full`：
   - `wrap-build` 阶段照抄 `Dockerfile.worker`（`artex-exec-wrap`、`artex-nmap` shim、ADB、Android surface）。
   - 复制主 `Dockerfile` 的 `tools` 阶段整段（nuclei/httpx/subfinder/katana/ffuf/dalfox/sqlmap/模板）。
   - final 阶段基于 `debian:bookworm-slim`，安装主 Dockerfile 的运行阶段 apt 包，再补 `seclists`、`nikto`、`whatweb`、`wafw00f`、`gobuster`、`feroxbuster`、`jwt_tool`、`ysoserial`、`graphql-cop` 等。
   - `COPY --from=tools /out/ /usr/local/bin/`、`/opt/sqlmap`、`/opt/nuclei-templates`。
   - 保留 `USER 10001:10001`、`/workspace`、`/mnt/extra`、`sleep infinity`、`NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`。
2. 构建：
   ```bash
   docker build -f Dockerfile.worker-full -t artex-worker-full:local .
   ```
3. `.env`：
   ```ini
   ARTEX_WORKER_IMAGE=artex-worker-full:local
   ARTEX_SANDBOX=required
   ```
4. 注意：
   - `/usr/local/bin/nmap` 是 ARTEX 的 TCP-connect shim，保留它；真 nmap 装成 `nmap-real`，否则会绕过 scope/egress 代理。
   - worker 是只读 rootfs、`cap_drop ALL`；`/tmp` 512 MB、`/home/exec` 128 MB tmpfs。工具缓存写到 `/workspace/.cache` 或 `/tmp`。
   - Nuclei 模板烤进镜像，运行时不联网更新。
   - SecLists 解压约 4–5 GB，建议放数据盘并挂载，不烤进镜像。

### 2.2 P1：toolbox（1–2 周）

单独容器，`network_mode: host` + `cap_add: NET_RAW, NET_ADMIN`，装：

- Metasploit / msfvenom
- Impacket、NetExec（nxc）、smbclient、smbmap、enum4linux-ng、ldap-utils、krb5-user、kerbrute
- BloodHound.py / SharpHound、Certipy、Rubeus、Mimikatz、Responder、mitm6、ntlmrelayx
- chisel、ligolo-ng、proxychains4、sshuttle、socat、evil-winrm
- linpeas、winPEAS、PowerUp、PrivescCheck、pspy

只给内网/AD 任务挂载，通过 HTTP MCP 或 SSH 暴露给 ARTEX。这样 raw socket、Responder、SYN/UDP 扫描可用，worker 仍保持轻量。

### 2.3 协议层：proxychains wrapper

worker 的任务网络是 `internal: true`，只有 egress proxy 可达。HTTP 工具走 `HTTP_PROXY`；nmap、hydra、sqlmap 等非 HTTP 工具需要包装：

```bash
#!/bin/sh
# /usr/local/bin/px
proxy="${ALL_PROXY#socks5h://}"
host="${proxy%%:*}"
port="${proxy##*:}"
cat > /tmp/proxychains.conf <<EOF
strict_chain
proxy_dns
[ProxyList]
socks5 $host $port
EOF
exec proxychains4 -q -f /tmp/proxychains.conf "$@"
```

用法：`px nmap -sT ...`、`px hydra ...`、`px sqlmap ...`。raw socket 工具仍走 toolbox。

### 2.4 证据盘

- `./data` 包含 task workspace、流量索引、截图、transcript、egress audit；这是增长最快的部分。
- 把 compose 的 `./data:/app/data` 改成 `${ARTEX_DATA_DIR}:/app/data`，runner 的 `./data/tasks`、`./data/egress-audit` 同步改。
- 建议独立数据盘，和 Docker 镜像盘分开；定期 `pg_dump` + 任务归档。

## 3. 存储预算

### 3.1 软件/镜像

| 项目 | 安装后占用 | 说明 |
|---|---:|---|
| WSL2 + Docker Desktop | 4–6 GB | Docker Desktop 程序在 C，数据 vhdx 可放 D/外置 |
| ARTEX 栈（panel/runner/PostgreSQL/proxy） | 2–3 GB | 面板镜像自带一套工具 |
| worker-full P0（不含 SecLists） | 3–5 GB | 复用面板 tools 阶段 |
| SecLists（解压） | 4–5 GB | 建议数据盘挂载 |
| P1 toolbox（MSF/AD/隧道/提权） | 6–10 GB | Metasploit 约 1.5 GB，其余 2–4 GB |
| P2 按需镜像（云/K8s/C2/无线/移动/RE） | 15–25 GB | 按项目拉取，不常驻 |
| 构建缓存/旧层 | 5–10 GB | `docker builder prune` 可回收 |
| **软件小计** | **P0 12–18 GB；全量 45–65 GB** | |

### 3.2 运行数据

| 项目 | 占用 | 说明 |
|---|---:|---|
| 单任务工作区/截图/日志 | 20 MB–2 GB | 取决于流量和截图量 |
| 100 个任务 | 20–100 GB | 中等强度 |
| 流量录制/证据长期 | 300 GB–1 TB | 重流量任务 1–5 GB/个 |
| PostgreSQL 元数据 | 1–5 GB | 多年 |
| 备份/快照 | +30% | pg_dump + data 快照 |

### 3.3 建议空闲磁盘

| 档位 | 软件 | 数据 | 建议空闲 |
|---|---:|---:|---:|
| P0 轻量 Web/API | 12–18 GB | 30–50 GB | **50 GB** |
| P0+P1 内网/AD | 20–30 GB | 100–200 GB | **150–200 GB** |
| P0+P1+P2 全量 | 45–65 GB | 300–500 GB | **400–600 GB** |
| 长期 + 本地模型/知识库 | 65–90 GB | 1 TB | **1–1.5 TB** |

## 4. 当前机器的落地建议

1. **加一块 1 TB SSD**（内置第二 M.2 优先，否则 USB 3.2 外置）。这是最省事的解法。
2. Docker Desktop → Settings → Resources → Advanced → Disk image location 指到新盘（如 `E:\docker-data`）。
3. ARTEX 的 `data` 也放新盘（如 `E:\artex-data`），项目源码留在 D。
4. 分区参考：Docker 镜像 200 GB、ARTEX 数据 500 GB、其余留空。
5. 不加盘：D 的 31.7 GB 只够 P0 精简版 + 少量证据；先跑 `ARTEX_SANDBOX=off` 用面板工具验证，但不要长期把证据堆在 D。

## 5. 落地顺序

| 阶段 | 时间 | 做什么 | 存储增量 |
|---|---|---|---|
| 1 | 今天 | 装 WSL2 + Docker Desktop；把 Docker data 指到新盘 | 4–6 GB |
| 2 | 1–2 天 | 建 `Dockerfile.worker-full`（P0），跑一个 Web 目标 | 12–18 GB |
| 3 | 1–2 周 | P1 toolbox + proxychains wrapper | +8–12 GB |
| 4 | 2–4 周 | session/loot/pivot、输出解析器、planner 持久化 | +1–5 GB（DB） |
| 5 | 按需 | P2 云/K8s/C2/无线/移动/RE 镜像 | +15–25 GB |
