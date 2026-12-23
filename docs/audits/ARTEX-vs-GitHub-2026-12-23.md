# ARTEX 当前工作区 vs GitHub 基线：攻击能力与攻击面对比

- 日期：2026-12-23
- GitHub 基线：`origin/main` = `e984eb4b`（2026-12-20，包含 `68c3e82f` 的定制基线）
- 当前版本：`D:\artex-定制版` 工作区（HEAD 仍为 `e984eb4b`，另有未提交修改与未跟踪文件）
- 对比口径：基线取 `D:\artex-baseline` 干净 worktree；当前取工作区（排除 `.local-deploy`、`.build`、`node_modules`、`web/.next`、截图与临时日志）。`data/tools` 的第三方安装包本体不计入代码量，但计入本机可用的攻击工具面。

## 0. 结论（先看这里）

**不是“又补了几个工具”，而是把最缺的执行层补齐了：从“会规划、会发 HTTP 的 Web 验证工作台”，变成“有本机执行、浏览器、重工具和可回放多步链的攻击执行系统”。**

工程估算（不是 benchmark）：

| 指标 | 保守 | 中性 | 激进 | 说明 |
|---|---:|---:|---:|---|
| 综合攻击能力 | 1.4x | **1.7x** | 2.0x | 按授权摩擦、工具、协议、浏览器、重工具、链、证据、持久性加权 |
| 对目标攻击面（可打范围） | 1.7x | **2.2x** | 2.8x | 工具广度 × 协议/执行器 × 运行镜像，几何平均口径（未计 browser/native 的 0→1 质变） |
| 平台自身暴露面（默认 Docker） | 1.0x | **1.05x** | 1.1x | 仅 +2 个 API；主要是默认开启流量捕获 |
| 平台自身暴露面（启用 native） | 1.8x | **2.0x** | 2.5x | 容器隔离 → 宿主进程/PTY，属质变，不是线性增长 |

一句话：**平台整体约 1.7 倍；Web/API 利用链和浏览器/主机执行这两块约 2–3 倍；AD/云/K8s/C2/无线/移动基本没变。**

## 1. 基线取证

```text
GitHub origin/main : e984eb4b 2026-12-20 19:09:29 +0800
自定义基线 commit  : 68c3e82f 2026-12-20 13:27:01 +0800
```

当前工作区相对 `origin/main`：

| 项目 | 数值 |
|---|---:|
| 已修改跟踪文件 | 67 |
| 未跟踪文件 | 75+ |
| 跟踪文件 diff | +1,217 / -162 行 |
| 未跟踪文件总行数 | 约 14,200 行 |
| 新增 Go 文件 | 79 个（46 生产 + 33 测试） |
| 新增生产 Go 代码 | 8,032 行 |
| 新增测试代码 | 4,834 行 |
| Go 总 LOC | 374,689 → 388,355（+3.7%） |
| 测试函数 | 4,043 → 4,219（+176） |
| API 路由（`s.handle(mux,...)`） | 353 → 355（+2） |
| Web 页面 | 29 → 29（0） |
| 内置 skill 包 | 26 → 26（0） |

> 如果你说的“之前上传 GitHub”是更早的 `68c3e82f` 定制基线，那么还要加上 `e984eb4b` 的 38 文件 / +2,237 行加固；当前相对它会变成 95 文件 / +3,439 行跟踪 diff（另加未跟踪文件），结论不变，倍数略高。

## 2. 硬增量清单

| 项 | GitHub 基线 | 当前 | 增量 |
|---|---:|---:|---:|
| 可调用工具并集（BuiltinToolSeeds） | 93 | 103 | **+10** |
| Worker 工具 | 67 | 77 | **+10** |
| MainAgent / Planner 工具 | 31 / 42 | 31 / 42 | 0 |
| 链 probe 协议 | 4（http/ssrf/redis/mysql） | 8（+command/artifact/browser/tool） | **+4** |
| 运行镜像（worker + MCP） | 3（worker×2 + mcp-rea） | 6（worker×4 + mcp×2） | **+3** |
| 专用利用 CLI | 1（sqlmap） | 5（+commix、SSTImap、ysoserial、phpggc） | **+4** |
| 浏览器运行路径 | 0 | 2（worker-web-browser + MCP Playwright） | **+2** |
| 外部归档源（url_history） | 0 | 4（Wayback/Common Crawl/OTX/URLScan） | **+4** |
| Arsenal 链 | 8 | 9（+jwt-to-admin） | +1 |
| Arsenal payload | 30 | 30 | 0 |
| Wordlist | 6 | 6 | 0 |
| API 路由 | 353 | 355（+skills manifest/verify） | +2 |

新增的 10 个 Worker 工具：

```text
param_discover   隐藏参数发现（Arjun 风格 baseline/chunk/confirm）
jwt_forge        JWT alg=none / 弱密钥 / claims 伪造
graphql_audit    GraphQL introspection/GraphiQL/GET mutation/trace/alias
oauth_probe      OAuth redirect_uri/state/PKCE 配置检查
url_history      Wayback/Common Crawl/OTX/URLScan 历史 URL
commix_scan      命令注入验证（worker 内 commix）
ssti_scan        SSTI 验证（worker 内 SSTImap）
java_payload     ysoserial Java 反序列化 payload 生成
php_payload      phpggc PHP 反序列化/PHAR payload 生成
chain_replay     flowengine trace 的确定性回放
```

## 3. 攻击能力评分卡

权重是工程判断，不是官方 benchmark。分数 0–5，5 为当前可实现的最佳状态。

| 维度 | 权重 | 基线 | 当前 | 倍数 | 依据 |
|---|---:|---:|---:|---:|---|
| 授权/审批摩擦 | 20% | 2.0 | 5.0 | 2.5x | `network_access` 从 approval_pending 改成立即 AddOperatorScope/in_scope；scope 从“最小授权墙”改成“账本”；mainagent 不再问是否注册 goal |
| Web/API 工具广度 | 15% | 4.0 | 4.5 | 1.13x | 93→103 工具；新增 8 类利用/侦察原语 |
| 协议/执行器种类 | 15% | 2.0 | 4.5 | 2.25x | chain probe 4→8；新增 native 宿主后端、browser/artifact/command/tool 执行器 |
| 浏览器/SPA | 10% | 1.0 | 4.5 | 4.5x | 基线只有 playwright-cli 技能、无 worker 运行时；当前有 worker-web-browser + MCP Playwright + flowengine browser probe |
| 重工具链 | 10% | 3.0 | 4.5 | 1.5x | 默认只有 sqlmap；plus 镜像增加 commix/SSTImap/ysoserial/phpggc/gau |
| 多步攻击链 | 10% | 3.0 | 4.5 | 1.5x | chain 可调用任意域工具、command/artifact/browser；trace+replay；8→9 条链 |
| 后渗透/攻击状态 | 5% | 4.0 | 4.0 | 1.0x | loot/session/pivot/webshell/authz matrix 基线已有，本轮基本未动 |
| 证据链/确认 | 10% | 4.0 | 5.0 | 1.25x | 流量捕获和 agent traffic binding 默认开启；finding 必须报告+verified poe>=3 才能 Confirmed |
| 持久性/抗超时 | 5% | 3.0 | 4.5 | 1.5x | 终局 planner 固定 4 分钟；prove_goal 验证脱离过期 context；任务时限可移除 |

加权结果：

```text
基线 = 2.85 / 5
当前 = 4.675 / 5
综合攻击能力倍数 = 4.675 / 2.85 = 1.64x ≈ 1.7x
```

保守口径把新增能力打折、把基线算高：约 1.4x；
激进口径按“plus+browser+native 全部启用、授权摩擦全算收益”：约 2.0x。

## 4. 真正的五个质变

### 4.1 工具 → 可执行利用原语

基线不是没有 Web 技能，而是很多技能只能靠 prompt + Bash 拼命令。当前把高价值缺口做成了原生工具：

- `param_discover`：Arjun 风格隐藏参数发现，走 recording proxy / target gate / named identity；
- `graphql_audit`：6 类 GraphQL 暴露检查；
- `oauth_probe`：redirect_uri 变体、state 缺失、PKCE 降级；
- `jwt_forge`：alg=none、弱 HMAC secret、claims 重签；
- `commix_scan` / `ssti_scan` / `java_payload` / `php_payload`：命令注入、SSTI、Java/PHP 反序列化 payload。

这 8 类原语把“知道该测什么”变成了“能稳定地测出来”。

### 4.2 链执行器：从 4 种协议到 8 种

基线 `chain_run` 只能跑 HTTP/SSRF/Redis/MySQL。当前 `arsenal.Probe` 增加：

- `command`：在 worker 内执行注册程序；
- `artifact`：调用 artifact generator；
- `browser`：执行 Playwright 脚本；
- `tool`：按名字调用任意 ARTEX 域工具（param_discover、jwt_forge 等）。

并且 `chain_run` 会写 flowengine trace，`chain_replay` 可以无执行器回放。多步链从“HTTP 编排”升级为“任意工具/命令/浏览器编排”。

### 4.3 浏览器从 0 到 2 条运行路径

基线只有 `skills/playwright-cli` 的说明，官方 worker 镜像不带 Chromium。当前：

- `Dockerfile.worker-web-browser`：Node + @playwright/cli + Playwright + Chromium；
- `Dockerfile.mcp-playwright` + `deploy/mcp-profiles.browser.json`：任务级 Playwright MCP 容器，内存 3GB，非 root；
- `internal/flowengine/executor_browser.go`：browser probe，产物自动收集。

这让 DOM XSS、SPA 路由、postMessage、HAR、console、截图从“技能描述”变成真实执行。

### 4.4 Native 宿主后端：Docker-only → Docker + 宿主进程

新增 `sandbox/native*.go` 约 5,832 行（生产 3,496 行），提供：

- Windows Job Object（KILL_ON_JOB_CLOSE、内存/进程/CPU 限额）；
- Linux 进程组 + Landlock（可选 enforce/required）；
- 每任务 ACL / deny-write / 磁盘配额 / 状态恢复；
- PTY（`Pty` + Stdin），支持交互式 shell；
- `data/tools` 目录前置到 PATH，本机可直接调用 sqlmap、python、bash 等。

这意味着**不再必须把工具塞进 Docker 镜像**；本机工具链就是攻击面。代价是平台自身从“容器隔离”降为“宿主账户隔离”，只适合单操作员/自用，不适合多租户。

### 4.5 审批与 scope：从“人工白名单”到“自动扩账本”

这是本轮最影响实战的变更，也是“攻击面”倍数最难线性表达的部分：

- `agent/network_access.go`：基线返回 `approval_pending`，要操作员去 Task → Overview → Test scope 手工加 host；当前直接 `AddAgentScope` + `AddOperatorScope`，返回 `in_scope`，同一 step 继续打。
- `agent/constraints.go` / `goals.go` / `worker.go` / `untrusted_prompt.go`：scope 从“最小授权墙”改成“账本”；发现新 host/subdomain/IP/CIDR 时自己 `add_task_scope`，说明理由后继续执行；只有显式 deny 才停。
- `agent/mainagent.go`：基线在目标全部完成后会问“要不要注册成正式 goal”；当前直接 `set_goals` + `add_intent`，不再等人确认。
- `agent/taskclock.go`：终局 planner 轮固定 `FinalPlannerRoundBudget = 4 * time.Minute`，不再被任务 deadline 压成 1 秒；`prove_goal` 的证据校验用 `context.WithoutCancel` + 20 秒独立预算，避免 wrap-up 时“明明能证明却因 context deadline 失败”。
- `server/manager.go`：`traffic_capture` 和 `agent_traffic_binding` 默认从 false 改为 true；否则新装 HTTP 任务会出现“有 finding、有流量、0 个 goal 关闭”的死局（代码注释记录了实测：8 findings / 4066 exchanges / 0 goals）。

## 5. 攻击面量化

### 5.1 对目标攻击面（Offensive reach）

用四个可比指标的几何平均：

```text
worker 工具 67→77           = 1.15x
chain 协议 4→8              = 2.00x
运行镜像 3→6（worker+MCP）  = 2.00x
专用利用 CLI 1→5            = 5.00x
几何平均 = (1.15 × 2.00 × 2.00 × 5.00)^(1/4) = 2.19x ≈ 2.2x
```

这个 2.2x 是“工具面 × 协议面 × 运行环境”的广度指数，不代表单次任务成功率；如果只用默认 worker-web 镜像（不启用 plus/browser），增量主要是 5 个原生 Web 工具，倍数约 1.15–1.25x。

### 5.2 平台自身暴露面（Platform exposure）

| 项 | 基线 | 当前 | 影响 |
|---|---|---|---|
| API 路由 | 353 | 355 | +2：`GET /api/skills/manifest`、`POST /api/skills/verify`，均为 Authenticated |
| 特权执行路径 | Docker/K8s | + native 宿主进程 | 启用 `ARTEX_RUNNER_BACKEND=native` 后，任务可执行 runner 账户权限内的宿主命令；Windows 文档明确可读该账户可读的其他主机文件 |
| 交互式 shell | 容器内 tmux | + native PTY | `shell_open/shell_send` 可在宿主进程上开交互会话 |
| 工具目录 | 无 | `data/tools` 前置 PATH | 本机放置可执行文件即可被任务调用，属本机信任边界 |
| 流量留存 | 默认关闭 | 默认开启 | 请求/响应（含 token/cookie）默认落盘，证据能力提升、数据暴露面增加 |
| 技能上传 | zip 解压 | + skills.lock.json 校验 + 原子提交 | 完整性增强，未新增端点；仍应视为可执行提示词/脚本的供应链入口 |

**结论：默认 Docker 部署的平台自身暴露面几乎不变（约 1.05x）；native 模式是质变（约 2x），应只在单机自用/受控环境开启。**

## 6. 没有变的部分（避免自嗨）

- **AD / Windows 域 / Kerberos / 云 / K8s / 无线 / OSINT / C2**：基本没有新增专用工具或协议；campaign/loot/session/pivot/webshell 是基线已有的账本层。
- **内置 skill 仍然 26 个**，没有新增知识包；新增的是执行器和工具，不是“新漏洞类型知识”。
- **Web 页面 29 个未变**，面板功能是体验/编排增强，不是攻击面扩张。
- **Arsenal payload 仍 30 条**，只多了一条 `jwt-to-admin` 链。
- **Wordlist 仍 6 个**，没有新增字典。

## 7. 最终判断

如果按“整体平台”算：**约 1.7 倍**。
如果按“Web/API 利用 + 浏览器 + 多步链”算：**约 2–3 倍**。
如果按“可打目标范围”算：**从人工白名单变成自动扩账本，理论上是无上限**；2.2x 只是技术工具面的保守量化，不包含 scope 自动扩张带来的实际可达目标增长。

最值得注意的 5 个增强：

1. `chain_run` 的 command/artifact/browser/tool 四类执行器 + trace/replay；
2. 10 个新 Worker 工具（param/jwt/graphql/oauth/url_history/commix/ssti/java/php/chain_replay）；
3. worker-web-plus 的 5 个重工具 + worker-web-browser/MCP Playwright；
4. native 宿主机后端（PTY/ACL/quota/Landlock/tool dir）；
5. `network_access` 自助入 scope + 终局 planner 4 分钟 + traffic/binding 默认开启，解决“持续进攻被审批/超时/证据链卡死”。

仍短的 3 块：

1. AD/云/K8s/无线/移动/OSINT 没有实质性新增；
2. 默认镜像不装重工具，plus/browser 需要手工构建并设置 `ARTEX_WORKER_IMAGE`；
3. native 模式是宿主账户隔离，不是容器级安全边界，多租户/对外服务不适合直接开。

## 附录：复现命令

```powershell
# 基线/当前整体 diff
git diff --stat origin/main
git status --porcelain

# 工具动态枚举（临时 Go 测试，跑完删除）
# baseline: main=31 planner=42 worker=67 union=93
# current : main=31 planner=42 worker=77 union=103

# 路由数
(Select-String -Path server\*.go -Pattern 's\.handle\(mux,').Count

# 测试函数
(Get-ChildItem -Recurse -Filter *_test.go -File | Select-String '^func Test').Count
```

主要证据文件：

- `agent/tools_insert.go`（WorkerTools 新增 10 个工具）
- `agent/heavy_tools.go`（commix/SSTImap/ysoserial/phpggc）
- `agent/param_discovery.go`、`agent/graphql_audit.go`、`agent/oauth_probe.go`、`agent/url_history.go`
- `arsenal/probe.go`（command/artifact/browser/tool probe）
- `agent/chain_flowengine.go`、`agent/chain_tool_probe.go`、`agent/chain_trace.go`
- `internal/flowengine/`（engine/executor/replay）
- `sandbox/native*.go`（native backend）
- `agent/network_access.go`、`agent/constraints.go`、`agent/goals.go`、`agent/worker.go`、`agent/untrusted_prompt.go`、`agent/mainagent.go`
- `agent/taskclock.go`、`agent/tools.go`（FinalPlannerRoundBudget / prove_goal 脱离过期 context）
- `server/manager.go`（traffic capture / binding 默认开启）
- `Dockerfile.worker-web-plus`、`Dockerfile.worker-web-browser`、`Dockerfile.mcp-playwright`

---

## 8. 附录 A：逐项证据与独立复核（gap-audit）

> 本附录补充主文第 2–5 节的取证细节：所有“基线 → 当前”判断均可在两个 worktree 复核；评分以主文第 3 节为准，本附录不另立结论。

### A.1 基线与 diff 取证

| 项 | 数值 |
|---|---|
| 基线 commit | `e984eb4bb0705a7ed471e24b30d1653c17a5138c`（origin/main，2026-12-20T19:09:29+08:00） |
| 当前 HEAD | 同一 commit；工作区 67 个跟踪文件已修改 |
| 未跟踪状态项 | 审计起点 75 条，展开 100 个文件；本报告写入后为 76 条/101 个文件（+本报告） |
| 跟踪文件 diff | 67 files changed, +1,217 / -162 |
| 产品代码 | 1,997 文件 / 476,447 行 → 2,079 文件 / 490,228 行（+82 文件 / +13,781 行） |
| Go 代码 | 1,528 文件 / 374,689 行 → 1,607 文件 / 388,355 行（+79 文件 / +13,666 行） |
| 未跟踪文本 | 93 个文件 / 约 14,100 行；其中 Go 79 文件 / 12,866 行 |

未跟踪代码按子系统（扩展名口径）：

| 子系统 | 文件数 | 行数 |
|---|---:|---:|
| `sandbox/native*` | 32 | 5,832 |
| `agent/*` 新增工具/链路 | 20 | 2,796 |
| `internal/flowengine` | 18 | 2,446 |
| `internal/skillpack` | 2 | 721 |
| `internal/toolmw` | 2 | 521 |
| `server`（skills manifest） | 2 | 271 |
| `cmd/artex-skills` | 2 | 229 |
| `skills/skills.lock.json` | 1 | 571 |
| 文档/脚本/部署/其他 | 11 | 901 |
| `cmd/lab-pentest`（本机验收脚本，不计产品能力） | 1 | 50 |
| `data/tools` 插槽机制（不含 sqlmap 本体） | 2 | 31 |

### A.2 授权摩擦：基线 5 类 8 处 → 当前 0 处

| # | 基线人工确认/授权点 | 基线证据 | 当前状态 | 当前证据 |
|---|---|---|---|---|
| 1 | `network_access` 新主机返回 `approval_pending`，需 operator 在 Task → Overview → Test scope 手工加 host | `agent/network_access.go:33-34,141-143` | 自声明即 `in_scope`；同一调用 `AddOperatorScope` 写入并继续执行 | `agent/network_access.go:34,142-150` |
| 2 | “Minimal-scope principle”：只登记用户明确指定的目标，禁止自行扩大 | `agent/goals.go:58` | “Seed-scope principle”：目标只是起点，运行中自行 `add_task_scope` | `agent/goals.go:58` |
| 3 | 发现范围外目标必须记为 out-of-scope fact 并跳过 | `agent/constraints.go:54` | 发现即登记并继续，只有明确 deny 才停止 | `agent/constraints.go:54` |
| 4 | 所有目标达成后新增目标要先问用户是否注册为正式 goal | `agent/mainagent.go:96` | 直接 `set_goals` + `add_intent`，不再询问 | `agent/mainagent.go:96` |
| 5 | auto 提示 “Operate only within the authorized scope” | `agent/promptcatalog.go:33` | “Scope is a ledger ...” | `agent/promptcatalog.go:33` |
| 6 | pentest 提示 “Operate only within the authorized scope / Never touch out-of-scope targets” | `agent/promptcatalog.go:43` | “Scope is a ledger, not a wall ...” | `agent/promptcatalog.go:43` |
| 7 | worker 提示 “Operate only within the authorized scope” | `agent/worker.go:291` | “Scope is a ledger you maintain ...” | `agent/worker.go:291` |
| 8 | `network_access` 工具描述中的 `approval_pending` 状态机 | `agent/network_access.go:34,141-143` | 描述改为 `in_scope`，无 pending 状态 | `agent/network_access.go:34,150` |

> 当前仍保留 operator 明确 deny（block rule / runner hard deny）；变化的是“发现新目标后的默认动作”，不是取消 deny。

### A.3 Kill chain 逐项增量

#### A.3.1 侦察 / 资产发现

| 能力 | 基线 | 当前新增 | 证据 |
|---|---|---|---|
| 历史 URL | 无内置工具 | `url_history`：gau 查询 Wayback/Common Crawl/OTX/URLScan，去静态资源、去重、写 JSON artifact | `agent/url_history.go:23-28,36-55` |
| 隐藏参数 | 仅 `param_probe` 单参数探测 | `param_discover`：Arjun 风格 baseline/chunk/confirm，默认 800/最多 2,000 参数，4 线程/5 rps | `agent/param_discovery.go:22-28,31-48` |
| JS/OpenAPI 面 | 基线已有 `js_surface`/`openapi_ingest` | 不变；新工具共享录制代理与 target gate | `agent/tools_insert.go:761-767` |
| 指纹/子域/端口 | 基线 worker-web 已有 subfinder/dnsx/naabu/whatweb | 不变；plus 镜像保持同一套 | `Dockerfile.worker-web-plus:41-54` |

#### A.3.2 Web/API 漏洞利用

| 类型 | 基线 | 当前新增 | 证据 |
|---|---|---|---|
| SQLi/XSS/SSRF/上传/XXE/业务逻辑 | 基线已有 `http_request`/`authz_diff`/`param_probe`/`upload_probe`/`authz_sweep` | 不变 | `agent/tools_insert.go:736-745,793-796` |
| 命令注入 | 无专用执行器 | `commix_scan`：worker 内 commix，`--batch --url/--data/--param/--oob` | `agent/heavy_tools.go:27-76` |
| SSTI | 无专用执行器 | `ssti_scan`：SSTImap，默认 `--os-cmd id`，`uid=` 为强证据 | `agent/heavy_tools.go:78-118` |
| Java 反序列化 | 无 payload 生成 | `java_payload`：ysoserial chain，base64/raw 输出，不发送 | `agent/heavy_tools.go:120-143` |
| PHP 反序列化/PHAR | 无 payload 生成 | `php_payload`：phpggc，raw/base64/url 编码 | `agent/heavy_tools.go:145-171` |
| GraphQL | 无专用 | `graphql_audit`：introspection/GraphiQL/GET mutation/field suggestion/trace/alias bomb | `agent/graphql_audit.go:19-58` |
| OAuth | 无专用 | `oauth_probe`：redirect_uri/state/PKCE 检查 | `agent/oauth_probe.go:17-58` |
| JWT | 仅 `jwt_inspect` 解码/配置风险 | `jwt_forge`：alg=none/弱 HS* secret/claims 伪造 | `agent/jwt_tools.go:1-150` |
| 多步 JWT 链 | 无 | `jwt-to-admin` chain：inspect → forge → admin endpoint replay | `arsenal/data/arsenal.json`（jwt-to-admin，新增 56 行） |

#### A.3.3 浏览器自动化与流量

| 能力 | 基线 | 当前新增 | 证据 |
|---|---|---|---|
| 浏览器 worker | 无（仅技能文档） | `Dockerfile.worker-web-browser`：Node 24 + @playwright/cli 0.1.25 + Playwright 1.65.1 + Chromium | `Dockerfile.worker-web-browser:11-36` |
| 浏览器执行器 | 无 | flowengine `BrowserExecutor` + `CLIBrowserRunner`；chain `browser` probe | `internal/flowengine/executor_browser.go:20-80`；`agent/chain_protocols.go:46-47` |
| 浏览器 MCP | 基线仅 mcp-rea | `Dockerfile.mcp-playwright` + `deploy/mcp-profiles.browser.json`（3 GiB） | `Dockerfile.mcp-playwright:1-52`；`deploy/mcp-profiles.browser.json:1-8` |
| 进程/artifact 执行器 | 无 | flowengine process/artifact executor；受控目录与输出上限 | `internal/flowengine/engine.go:43-45`；`executor_process.go:19-27`；`executor_artifact.go:12-21` |
| Trace/Replay | 无 | `chain_run` 写 `.trace.json`；`chain_replay` 无执行器回放 | `agent/chain_trace.go:41-108,279-313`；`internal/flowengine/replay.go:149-154` |
| 流量默认值 | capture/binding 默认关闭 | 默认开启；设置页默认值同步 | `server/manager.go:358-370,648`；`web/src/app/(main)/system/settings/_state/system-settings-page.reducer.ts:55-56` |

#### A.3.4 工具执行与工具中间件

| 组件 | 基线 | 当前新增 | 证据 |
|---|---|---|---|
| toolmw | 无 | `Chain/Wrap/Observe/Timeout/Recover`；接入全部 agent 工具，慢调用/失败日志，panic 转工具错误 | `internal/toolmw/middleware.go:14-25,68-124`；`agent/assembly.go:95-113` |
| heavy_tools | 无 | commix_scan/ssti_scan/java_payload/php_payload 四个包装器 | `agent/heavy_tools.go:27-197` |
| tool_probe | 无 | chain step 按名字调用 worker 域工具，黑名单 chain_run/arsenal_* | `agent/chain_tool_probe.go:14-77` |
| tool_result | 无统一 envelope | `toolEnvelope{ok,summary,findings,evidence,vars,data,artifacts,raw}` | `agent/tool_result.go:29-45` |
| skillpack | 仅技能目录 | manifest/verify/install；SHA-256、事务提交、备份回滚、排除符号链接 | `internal/skillpack/skillpack.go:1-35,107-...` |
| skills manifest API | 无 | `GET /api/skills/manifest`、`POST /api/skills/verify`；上传 zip 支持 root-level lock 校验 | `server/server.go:1185-1186`；`server/skills_manifest.go:15-52`；`server/server_mgmt.go:1648-1765` |
| 工具插槽 | 无 | `data/tools/{bin,data,manifests,cache}`；bin 前置 PATH；状态脚本只读扫描 | `data/tools/README.md:1-28`；`scripts/tools-status.ps1:1-89`；`sandbox/native_config.go:50-51,155-157` |

#### A.3.5 执行环境

| 能力 | 基线 | 当前新增 | 证据 |
|---|---|---|---|
| Native 后端 | 仅 Docker | `NativeBackend`：Windows Job Object / Linux 进程组 | `sandbox/native.go:22-82` |
| PTY | 无 | Linux 真 PTY（120×40）；Windows `pty_supported=false` | `sandbox/native_pty_unix.go:23-58`；`sandbox/native_pty.go:12-25` |
| Windows ACL | 无 | 受保护 DACL（OWNER RIGHTS/SYSTEM/Administrators），默认 on | `sandbox/native_acl_windows.go:13-24` |
| 磁盘配额 | 无 | 任务目录用量监控，超限 kill | `sandbox/native_quota.go:50-117` |
| Landlock | 基线有 landlock 包 | Linux native 通过 `artex-exec-wrap` 应用，enforce/required/off | `sandbox/native_landlock_linux.go:18-80` |
| PathMap | 无 | `ARTEX_NATIVE_PATH_MAP` 容器路径→宿主目录，逐 argv/env 值替换 | `sandbox/native_pathmap.go:21-71` |
| 能力探测 | Docker 镜像探测 | `GET /v1/capabilities` 返回 `native-host`、命令/路径/工具目录/PTY | `sandbox/native_probe.go:28-90` |

#### A.3.6 后渗透 / 移动 / 逆向 / MCP

| 项 | 基线 | 当前 | 证据 |
|---|---|---|---|
| 攻击状态/loot/session/pivot/webshell | 基线已有 campaign 层 | 基本不变 | `agent/tools_insert.go:808-832` |
| 交互式 shell | 无（只有命令执行） | Linux native PTY | `sandbox/native_pty_unix.go:23-58` |
| C2/AD/隧道 | 无 | 无新增 | 对比 `agent/tools_insert.go:733-863` |
| Android/Ghidra | 基线已有 | 无代码变化 | `agent/tools_insert.go:802-804,837-840` |
| MCP 容器 | 基线 mcp-rea | +mcp-playwright + browser profile | `Dockerfile.mcp-playwright:1-52`；`deploy/mcp-profiles.browser.json:1-8` |

#### A.3.7 规划 / 持久化 / 抗超时

| 项 | 基线 | 当前 | 证据 |
|---|---|---|---|
| 终局 planner 预算 | 被 clamp 到 1s 地板 | `FinalPlannerRoundBudget = 4min` | `agent/taskclock.go:104-112`；`agent/planner.go:787-795` |
| prove_goal 验证 | 绑定 run deadline | `context.WithoutCancel` + 20s 独立预算 | `agent/tools.go:1873-1884` |
| 链状态 | 变量记忆（已有） | +trace 文件 +chain_replay | `agent/chain_trace.go:41-108` |

#### A.3.8 证据链 / 发现验证

| 项 | 基线 | 当前 | 证据 |
|---|---|---|---|
| Traffic 默认 | 关闭 | 开启；自动绑定开启 | `server/manager.go:358-370,648` |
| Finding Confirmed 门 | UI 可直接确认 | 详细报告非空 + verified + poe_level>=3 | `server/finding_verification.go:221-245`；`server/server.go:3162-3177,3284-3325` |
| Retest → POE | 只改 verification_status | reproduced/fixed 时 poe_level 抬到 >=3 | `db/finding_retests.go:259-268` |

### A.4 动态工具计数（可复现）

在 baseline/current 的 `agent` 包各放临时 `zz_tool_inventory_test.go`，调用 `BuiltinToolSeeds()`、`MainAgentTools()`、`PlannerTools()`、`WorkerTools()`，输出 JSON 后删除临时文件。

| Agent | 基线 | 当前 | 增量 |
|---|---:|---:|---:|
| mainagent | 31 | 31 | 0 |
| planner | 42 | 42 | 0 |
| worker | 67 | 77 | +10 |
| 并集（BuiltinToolSeeds） | 93 | 103 | +10 |

新增 worker 工具：`param_discover`、`jwt_forge`、`graphql_audit`、`oauth_probe`、`url_history`、`commix_scan`、`ssti_scan`、`java_payload`、`php_payload`、`chain_replay`。删除 0，改名 0。

其他计数：skill 目录 26→26；skills.lock 0→1（26 条目）；MCP profile 0→1；worker 镜像定义 2→4；MCP 镜像 1→2；Web 页面 29→29；API 路由 353→355；arsenal payload 30→30、chains 8→9；wordlist 5→5（清单文件另计 README）。

### A.5 平台自身攻击面：新增端点与特权操作

| 项 | 基线 | 当前 | Gate/校验 | 净增暴露 |
|---|---|---|---|---|
| `GET /api/skills/manifest` | 无 | 有 | `perm.Authenticated`，只读 | 低 |
| `POST /api/skills/verify` | 无 | 有 | `perm.Authenticated`，只读 | 低 |
| Native 宿主执行 | 无 | `ARTEX_RUNNER_BACKEND=native` | runner token；ACL/Landlock/quota；无隔离需 `ALLOW_UNISOLATED=1` | 高（宿主账户） |
| Native PTY | 无 | Linux 有，Windows 无 | 同一 exec API | 高（交互 shell） |
| `data/tools/bin` PATH | 无 | 有 | 文件写权限 + 可执行扩展名；manifest 不强制校验 | 高（runner 账户代码执行） |
| `ARTEX_NATIVE_PATH_MAP` | 无 | 有 | 启动时环境变量 | 中（宿主文件读面） |
| `worker-web-plus` | 无 | 有 | Docker 隔离；需显式选择 | 中 |
| `worker-web-browser` | 无 | 有 | Docker 隔离；需显式选择 | 中 |
| Playwright MCP profile | 无 | 有 | 管理员 profile；task-scoped；3 GiB | 中 |
| 技能上传 zip | 已有 | 有 lock 校验 + 回滚 | 路径/大小/条目限制；失败不落地 | 净减 |
| Traffic capture | 默认关 | 默认开 | 设置可关 | 中（明文留存） |

### A.6 方法论与局限

- 评分 rubric：0 无、1 仅文档/人工、2 基础原语、3 可独立完成标准任务、4 多路径/可编排、5 默认闭环。权重按“自主攻击完成度的杠杆”分配，主文第 3 节已列。
- 保守口径：只计直接代码增量、可选镜像未部署、人工可快速批准；中性按默认部署；激进按 plus/browser/native 全启用、授权摩擦全算收益。
- **LOC ≠ 能力**：约 1.4 万行新增中 native 5,832 行、flowengine 2,446 行，含大量隔离/测试/错误处理；**工具数 ≠ 实战效果**：4 个 payload/重工具包装器的效果取决于镜像与目标匹配。
- 未跑全量测试、未构建 Docker 镜像；Linux native/Landlock/PTY 只做代码与交叉编译检查，未在真实内核运行；Windows PTY 明确不支持。
- 平台自身攻击面 1.4–1.8×（native 模式）为主观加权；默认 Docker 部署仅约 1.05×。

### A.7 复现命令与未核验项

```powershell
git -C D:\artex-定制版 rev-parse HEAD
git -C D:\artex-定制版 status --porcelain
git -C D:\artex-定制版 diff --shortstat
# 动态工具枚举：go test ./agent -run TestZZToolInventory -count=1 -v
# baseline: main=31 planner=42 worker=67 union=93
# current : main=31 planner=42 worker=77 union=103
(Select-String -Path D:\artex-定制版\server\*.go -Pattern 's\.handle\(').Count  # 355
(Select-String -Path D:\artex-baseline\server\*.go -Pattern 's\.handle\(').Count  # 353
```

未完全核验：Docker 镜像构建与 smoke、Linux native/Landlock 实机、Playwright 端到端、平台暴露面加权模型。
