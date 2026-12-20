# ARTEX 与真实渗透测试的差距分析

> 分析对象：`D:\artex-定制版`（ARTEX 定制版）
> 对照基准：PTES / OSSTMM / NIST SP 800-115 / OWASP WSTG 的公开流程，以及 BHIS、Sam Curry、SpecterOps 等公开真实案例与 2026 年行业数据。
> 结论先行：**ARTEX 是一套做得相当扎实的“Web/API 自动化漏洞验证与证据工作台”，不是端到端红队操作系统，也不能直接替代真实渗透项目。** 它最强的双图、证据快照、审批审计、复测，恰好是真实项目最容易被忽视的环节；但它缺的正好是真实项目最花时间、最依赖人的那几层：项目治理、业务上下文、后渗透、客户交付。

---

## 1. 真实渗透测试到底怎么跑

### 1.1 标准流程收敛为七段

PTES、OSSTMM、NIST SP 800-115、OWASP WSTG 的叫法不同，实际都收敛为：

1. **授权与范围**：授权书、Rules of Engagement（RoE）、测试窗口、联系人、禁止项、第三方托管资产边界、出事停手规则。
2. **情报与资产**：域名/子域/端口/服务/应用/接口/账号/凭证/跳板机，确认资产归属。
3. **威胁建模**：哪些是皇冠上的明珠，哪些攻击路径值得优先验证，哪些业务逻辑最可能出问题。
4. **漏洞验证**：把扫描告警变成可复现 PoC，排除误报，量化影响。
5. **利用与后渗透**：多步攻击链、提权、凭据收集、横向、AD/云/内网、C2、隧道、持久化、影响证明。
6. **报告与复测**：技术版 + 高管版，业务影响、修复建议、优先级、证据附件、签核；修复后复测。
7. **全程治理**：客户沟通、进度同步、证据链、保密、异常处置、停手判断。

真实项目交付的不是“漏洞列表”，而是：**可复现证据 + 业务影响 + 修复建议 + 风险接受依据 + 复测结论**。

### 1.2 三个真实案例说明“路程”长什么样

- **BHIS 物理红队**：先定目标“物理进入 + 第一台机器植入 C2”；为绕过应用白名单和杀软自研 WEvade；行动日尾随员工进楼，Bash Bunny 被 HID 策略挡住后改 USB 存储，payload 服务器只返回 index.html 差点翻车，最终建 C2；客户管理员收到 USB 告警上楼时团队刚离开。**物理、社工、运气、自定义免杀、临场判断，没有一项是自动化平台能覆盖的。**
- **Sam Curry 团队的 BMW/Rolls-Royce SSO 接管**：`gau` + `ffuf` 指纹 → 数小时 fuzz 命中 `/rest/api/application.wadl` → 枚举 REST 接口 → `GET /reset/api/users/example*` 通配符枚举用户 → `/rest/api/chains/accounts/{id}/totp` 直接返回 7 位动态码 → 结合忘记密码流程重置任意账户 → 接管 SSO。**整条链没有单个高危 CVE，全是业务逻辑与权限设计缺陷。**
- **SpecterOps 的 AD CS “Certified Pre-Owned”**：低权限域用户 → 枚举企业 CA 与证书模板（Certify/PSPKIAudit）→ 发现 ESC1 模板允许请求者指定 SAN 且普通用户可注册 → 以域管理员 SAN 申请证书 → PKINIT 拿到域管 TGT → DCSync 导出哈希 → 域控。**价值不在漏洞，而在配置语义、AD 协议知识、后渗透取证。**

### 1.3 时间与自动化边界（2026 年公开数据）

- HackerOne 2026：安全团队验证一个 critical 发现平均要 **30 小时**。
- Cobalt 2026：传统厂商排期常以月计，报告在测试结束后数周才交付；头部组织高风险发现“半衰期”10 天，落后者 249 天。
- AutoPenBench：全自主 agent 成功率 **21%**，人助 agent **64%**；真实场景全自主仅 1 个任务成功。
- Cobalt 从业者调查：只有 **2%** 敢让 AI 无监督地把已知漏洞扩成多步攻击；**94%** 仍认为至少一种人主导模式在复杂业务逻辑/链式利用上更强。
- Intruder 2026-12-15 对 ARTEX 的第三方实测：8 个 Web 应用实验室，ARTEX 找到 29 个 critical/high，Intruder AI 找到 48 个；ARTEX **漏掉 21 个严重问题**，其中 12 个无需登录或开放注册即可触达；修复后 ARTEX 仅剩 1 个 critical。

**一句话：AI 已经吃掉“执行”，还没吃掉“判断与责任”。**

---

## 2. ARTEX 现在是什么

### 2.1 真正的强项

- **双图架构**：资产图（company → domain → subdomain → service → endpoint）+ 探索图（goal / intent / fact / finding / hint 的 lineage），finding 通过 anchors 绑定资产。
- **证据链**：录制 MITM 代理、浏览器扩展、traffic replay、finding 绑定请求/响应、evidence version、SHA-256。
- **可审计执行**：intercept 审批、target gate、Turbo、activity history、budget、noise governor、untrusted-output boundary。
- **复测**：专用 retester agent，记录 `Still reproducible / Fixed / Cannot confirm`。
- **工程化**：约 1,374 个 Go 文件、880 个测试文件；PostgreSQL + 单二进制面板 + sandbox runner/worker/egress proxy。

这些在真实项目里确实值钱，尤其是“证据 + 复测 + 审批轨迹”。

### 2.2 但它的默认形态是“Web/API 漏洞验证工作台”

- 默认 worker 镜像只有 bash/curl/dnsutils/git/jq/nc/nmap/openssh/perl/python/tmux + ffuf + frida + adb（[Dockerfile.worker](Dockerfile.worker#L61-L72)、[Dockerfile.worker](Dockerfile.worker#L122-L145)）。
- 默认只对 `api-recon` 和 `android-surface` 两个技能可见（[db/db.go](db/db.go#L435-L438)）。
- 默认 traffic capture 关闭（[server/manager.go](server/manager.go#L310)），自动 traffic 绑定关闭（[server/server.go](server/server.go#L4368)）。
- 报告只有 Markdown/CSV/JSON（[server/server.go](server/server.go#L2943-L2973)），任务报告只渲染 Summary / Findings / Coverage gaps（[report/report.go](report/report.go#L79-L163)）。

它离“真实渗透项目”差的不是某个工具，而是**项目层、人的 layer、后渗透层、客户交付层**。

---

## 3. 逐阶段对比

| 真实流程环节 | ARTEX 现状 | 关键缺口 / 真实影响 |
|---|---|---|
| 授权、RoE、范围、测试窗口 | 只有 task 级 scope、target gate、intercept rules；`guard/guard.go` 明确写“RoE authorization-scope mechanism was removed” | 没有 engagement 对象、授权文件、测试时间窗、客户联系人、禁止技术、应急停手联系人；真实项目开始不了 |
| 资产发现 / ASM | `enrich` 只做 DNS A/AAAA/CNAME + HTTP status/length/title；ScopeSentry 是可选外部导入 | 无内置子域枚举、证书透明、ASM 持续监控、资产归属/变更历史；只能靠外部命令或人工导入 |
| 服务/端口/指纹 | worker `nmap` 是自研 TCP connect shim，只支持 `-sT -Pn -n -p`，单次最多 1024 个探测、5 分钟、默认 1000 端口；无 SYN/UDP/-sV/NSE | 默认环境跑不了 `nmap -sV -sC -p-`；指纹靠外部 httpx/nuclei，而它们不在 worker 镜像 |
| Web 漏洞发现 | nuclei/ffuf/sqlmap/dalfox/bbot 在面板镜像里有，worker 镜像没有；技能 `bbot-recon` 却宣称“installed in the image” | 默认沙箱跑不了这些工具；要么改镜像、关沙箱、挂 `/mnt/extra`，要么只做手工 curl/ffuf |
| 漏洞验证 | finding 的 `verified` 只检查“bound traffic 的响应体包含 agent 提交的 quote”，`poe_level` 由 agent 自报；不重放、不对比 baseline、不校验 impact | 正常 200 页面里一行普通文本也能“verified”；误报仍可进报告；HackerOne 30 小时/临界发现的验证工作并没有被真正自动化 |
| 利用 / 后渗透 | 无 AD、凭据收集、提权、横向、C2、隧道、持久化技能；唯一“pivot”是 `chain_perceptor` 的启发式建议 | 拿 shell 之后无法提权、抓凭据、横向、打 AD；真实红队“后渗透”大半缺失 |
| 业务逻辑 / 链式攻击 | 有 exploration graph 的 lineage 和 planner todolist，但 planner 每轮新建 session、todo 存内存、每轮最多 4 个 intent | 跨轮/重启丢战略上下文；跨主机串行链路易丢；难复现 Sam Curry 那种跨接口业务链 |
| 报告 / 交付 | Markdown/CSV/JSON；reporter prompt 要求全程英文；task report 的 detailed report 最多内联 8 KiB；最多 1000 条 finding | 没有 PDF/HTML/DOCX、执行摘要、总体风险评级、方法论、范围、附录、签字页、中文模板；不是客户交付件 |
| 复测 | retester agent 可重跑 finding，记录三种状态，可自动置 Fixed | 这是强项；但复测仍以单 finding 为中心，缺“修复语义 + 回归范围 + 客户确认” |
| 团队协作 / 审批 | intercept + Turbo + ask_operator + chat bridge + notify；无 comments/mentions/assignments；无报告签核 | 所有登录用户基本等同管理员；不能做 MSSP/客户隔离/多团队；没有 report review/sign-off |
| 证据 / 保密 | evidence 文件 0600、SHA-256、traffic retention；但 traffic 包注释写明“Full capture, plaintext (no redaction), target HTTP only”；README 却称“encrypted at rest” | Cookie/Token/Authorization/业务数据明文落盘；客户数据泄露风险高；文档与实现不一致 |
| 操作台 | 流量查看、回放、tamper hooks、activity SSE；无 xterm/live terminal；攻击链图是 goal/intent/fact 的探索图，不是主机/权限/ATT&CK 路径图 | 不能像 Cobalt Strike/Burp 那样接管 shell 或 live intercept；操作员体验偏“看报表” |
| 规模 / 运维 | 默认任务超时 0、预算默认关闭；planner 每轮加载 5000 边/300 intent/1000 finding/1000 fact；UI 2–5 秒全量轮询；sandbox E2E 默认跳过 | 长任务可能无限烧 token；大图下 planner 每轮开销高、UI 压 DB；核心沙箱路径无 CI 自动验证 |

---

## 4. 缺点清单（按严重度）

### P0：不修就不能称为“可交付的渗透平台”

1. **默认证据链不闭环**
   - traffic capture 默认关闭（[server/manager.go](server/manager.go#L310)）；自动 traffic 绑定默认关闭（[server/server.go](server/server.go#L4368)）。
   - `report_finding` 必填字段只有 `vulnclass/name/severity/summary`，`evidence` 可空（[agent/tools.go](agent/tools.go#L1902-L1912)）。
   - 但 `prove_goal` 又要求 HTTP finding 至少有一个匹配资产 host 的 verified traffic_ref（[agent/tools.go](agent/tools.go#L1815-L1825)）。
   - 结果是：默认部署下 **“发现得了、结不了案”**；或者登记一条没有 PoC 的“confirmed finding”。这直接破坏“证据驱动”的核心卖点。

2. **`prove_goal` 的 fact 通道可被 summary 绕过**
   - `tool_output` fact 只校验 evidence 行是否出现在某个 recorded tool_result 中，不校验 summary 与 evidence 的语义关系（[agent/tools.go](agent/tools.go#L1781-L1807)）。
   - agent 可以写 `summary="已取得管理员权限"`，evidence 引用任意一条 12 字符以上的 `HTTP/1.1 200 OK`，就能证明任意 goal。
   - 这不是“误报漏洞”，而是 **“自证目标完成”**，比 finding 误报更严重。

3. **默认 worker 工具链残缺，nmap 不是 nmap**
   - `Dockerfile.worker` 只装 bash/curl/dnsutils/git/jq/nc/nmap/openssh/perl/python/tmux + ffuf + frida + adb（[Dockerfile.worker](Dockerfile.worker#L61-L72)、[Dockerfile.worker](Dockerfile.worker#L122-L145)）。
   - worker 里的 `nmap` 是 `cmd/artex-nmap` 的 TCP connect shim，只支持 `-sT -Pn -n -p`，无 `-sV/-sC/-p-`、无 UDP/SYN/NSE（[cmd/artex-nmap/main.go](cmd/artex-nmap/main.go#L1-L15)、[cmd/artex-nmap/main.go](cmd/artex-nmap/main.go#L53-L67)）。
   - nuclei/sqlmap/bbot/httpx/subfinder/katana/dalfox 只装进面板镜像（[Dockerfile](Dockerfile#L208-L242)、[Dockerfile](Dockerfile#L244-L285)），不在默认 worker。
   - `skills/bbot-recon/SKILL.md` 宣称 bbot “installed in the image”，与 worker 实际镜像矛盾。真实项目通常只能改镜像、关沙箱或挂 `/mnt/extra`。

4. **后渗透能力基本空白**
   - `WorkerTools` 几乎全是资产、事实、证据、审批、coverage 工具（[agent/tools_insert.go](agent/tools_insert.go#L734-L783)）。
   - 16 个技能没有 AD、横向、提权、凭据收集、C2、隧道类；`Dockerfile:173` 的 `python3-impacket` 只是 Python 库，没有封装，也不在 worker 镜像。
   - 平台能做 Web 漏洞确认，但拿 shell 后无法提权、横向、抓凭据、建隧道、打 AD；真实红队工作流的“后渗透”大半缺失。

### P1：影响真实项目可用性

5. **finding 验证只是“引文包含”，不是复现**
   - `assessFindingVerification` 只检查 bound response body 是否包含 quote；quote 长度门槛 8 字符，POE 由 agent 自报（[server/finding_verification.go](server/finding_verification.go#L22-L30)、[server/finding_verification.go](server/finding_verification.go#L140-L210)）。
   - 不重放请求、不对比 baseline、不校验 quote 是否真的证明 impact；只有 CORS 有额外 header 校验。
   - 验证状态更像“引文一致性检查”，不是“漏洞可利用性验证”。

6. **没有 engagement / RBAC / 多租户**
   - `users` 表没有 role 字段（[db/migrations/0029_users.sql](db/migrations/0029_users.sql)）；路由权限只有 `Public` / `Authenticated` 两级（[server/routes.go](server/routes.go#L43-L60)）。
   - `listTasks` 不按用户过滤（[server/server.go](server/server.go#L1372-L1397)）；没有 org/tenant，资产图全局共享。
   - 所有登录用户事实上都是管理员；不能做 MSSP、客户隔离、多团队协作，也没有 engagement 级的范围审批、测试时间窗、交付对象模型。当前 task 被当成 engagement，但缺了 RoE 这一层。

7. **客户级报告交付不成立**
   - task report 只有 Summary / Findings / Coverage gaps（[report/report.go](report/report.go#L79-L163)），接口直接输出 `text/markdown`（[server/server.go](server/server.go#L5257-L5264)）。
   - 导出只有 `md-single/md-zip/csv/json`（[server/server.go](server/server.go#L2880-L2882)），没有 HTML/PDF/DOCX。
   - 没有执行摘要、总体风险评级、方法论、测试范围、附录、签字页；detailed report 在任务报告里最多内联 8 KiB（[report/quality.go](report/quality.go#L168-L208)），任务报告最多 1000 条 finding（[server/server.go](server/server.go#L5225)）。
   - reporter prompt 明确要求全程英文（[agent/promptcatalog.go](agent/promptcatalog.go#L139)）。中文客户还要人工重写、排版、补执行摘要和风险评级。

8. **planner 不是长程规划器**
   - planner 每轮新建 session，没有 `resumeSession`；`resumeSession` 只用于 chat/main/worker（[agent/planner.go](agent/planner.go#L819)、[agent/session.go](agent/session.go#L43-L52)）。
   - planner 的 TodoStore 存在内存 map（[agent/planner.go](agent/planner.go#L65-L74)、[agent/planner.go](agent/planner.go#L140-L147)），重启即丢；每轮最多提交 4 个 intent（[agent/planner.go](agent/planner.go#L574)），默认 heartbeat 10 分钟（[server/engine.go](server/engine.go#L1034-L1037)）。
   - README 说的“durable attack chains”实际是进程内 todo，不是持久计划；跨轮攻击链靠重新读图维持，长任务/重启后容易重复探测、漏掉串行步骤。

9. **审批、RoE 与数据安全默认失效**
   - `guard/guard.go` 开篇写“The RoE authorization-scope mechanism was removed; a replacement may be added later”（[guard/guard.go](guard/guard.go#L4-L7)）。
   - LLM fallback judge 默认关闭（[intercept/intercept.go](intercept/intercept.go#L694)）；target gate 只对创建时带 company/intercept rules 的 scoped task 默认开启；Turbo 在 API 省略时默认 true（[server/server.go](server/server.go#L2007-L2095)），前端初始值也是 true（[create-task-sheet.reducer.ts](web/src/app/(main)/function/tasks/_state/create-task-sheet.reducer.ts#L123)），README 却写“off by default”（[README.md](README.md#L307)）。
   - `traffic/traffic.go` 明确写“Full capture, plaintext (no redaction), target HTTP only”（[traffic/traffic.go](traffic/traffic.go#L4)），evidence blob 是普通 0600 文件（[evidence/store.go](evidence/store.go#L61-L116)），但 README 宣称“traffic snapshots kept encrypted at rest”（[README.md](README.md#L289-L290)）。
   - 典型 URL 任务既没有 target gate，又默认自动接受审批；抓到的 Cookie、Token、Authorization、业务数据以明文落盘，客户数据泄露风险高。

10. **覆盖与质量指标失真**
    - coverage 只是资产数量百分比，代码注释明确说“rough estimate for reference only”（[agent/tools.go](agent/tools.go#L858-L864)）。
    - 不区分资产价值、漏洞风险、攻击面可达性；没有 WSTG/PTES/ATT&CK 测试用例覆盖矩阵。
    - 没有误报率、验证率、报告周期、复测通过率等客户价值指标；默认技能只绑定 api-recon/android-surface，大量好技能默认不可见。
    - 第三方实测 ARTEX 漏掉 21 个严重问题（其中 12 个无需登录），说明“能打进去”和“覆盖全、少漏报”仍是两件事。

### P2：工程与体验债

11. **可靠性与可运维性**
    - 默认任务超时 0（[db/tasks.go](db/tasks.go#L46)），预算默认关闭（[agent/budget.go](agent/budget.go#L17-L21)）。
    - planner 每轮加载 5000 条边、300 个 intent、1000 条 finding、1000 条 fact（[agent/tools.go](agent/tools.go#L596)、[agent/tools.go](agent/tools.go#L627)、[agent/tools.go](agent/tools.go#L676-L677)）。
    - UI 大量 2–5 秒全量轮询（[dashboard/page.tsx](web/src/app/(main)/dashboard/page.tsx#L150)、[tasks/page.tsx](web/src/app/(main)/function/tasks/page.tsx#L1746)、[findings/page.tsx](web/src/app/(main)/function/findings/page.tsx#L531)）。
    - `server/server.go` 约 5255 行、`agent/tools.go` 约 3016 行、`sandbox/docker.go` 约 1967 行；Docker/k8s E2E 测试默认跳过（[sandbox/docker_e2e_test.go](sandbox/docker_e2e_test.go#L15-L18)、[.github/workflows/ci.yml](.github/workflows/ci.yml#L235)），`server/server.go:5276` 的 GC 还是 no-op。
12. **协作与操作台不足**
    - 没有 comments/mentions/assignments 等团队协作模型；findings 页面没有评论功能。
    - 没有 xterm/live terminal，只有 sessions tab 的 SSE 活动流；不能像 Cobalt Strike/Burp 那样接管 shell 或 live intercept。
    - “攻击链图”是 goal/intent/fact/finding/digest 的探索工作流图（[exploration-graph.tsx](web/src/components/exploration-graph.tsx#L74-L102)、[exploration-graph.tsx](web/src/components/exploration-graph.tsx#L687)），不是按主机、权限、协议、ATT&CK 阶段组织的攻击路径图。
13. **部署复杂、攻击面大**
    - 完整栈需要 PostgreSQL、artex、artex-runner、artex-worker、artex-egress-proxy；runner 必须挂 `docker.sock`（[docker-compose.yml](docker-compose.yml#L151)、[INSTALL.md](INSTALL.md#L18)），这是 root-equivalent 攻击面。
    - “单二进制”只适用于面板本身；Landlock 仅 Linux 有效，非 Linux 是 no-op（[landlock/landlock_other.go](landlock/landlock_other.go#L1-L10)）。

---

## 5. 哪些是“定位问题”，哪些是“工程 bug”

### 定位问题（不一定要补，但不要对外这么说）

- ARTEX 不是“替代渗透测试团队”的产品；它最适合作为 **人主导项目里的执行与证据层**：渗透工程师定方向、做业务判断、签报告，ARTEX 负责跑工具、留证据、管覆盖率、做复测。
- 它也不是“全栈红队平台”：Web/API 是主战场，AD/内网/物理/社工/云/无线不是它的强项。
- 对客户卖点应该是：**可审计、可复现、可复测的漏洞验证与证据链**，而不是“AI 自动打穿”。

### 工程 bug（应该直接修）

- 默认 traffic capture / auto binding 关闭，与“证据驱动”卖点冲突。
- `report_finding` 的 `evidence` 可空，`prove_goal` 的 tool_output summary 不校验语义。
- worker 镜像缺 nuclei/sqlmap/bbot，nmap 是 shim；技能文档与实际镜像矛盾。
- Turbo API 默认 true 与 README “off by default” 矛盾。
- traffic/evidence 明文落盘与 README “encrypted at rest” 矛盾。
- `users` 表存在但未接入登录/权限；所有登录用户等同管理员。
- planner session/todo 不持久化；重启丢计划。
- 报告 8 KiB 截断、英文固定、无 PDF/HTML。

---

## 6. 修复优先级

### P0（1–2 周，先让“证据链”自洽）

1. 默认开启 `traffic_capture` 与 `agent_traffic_binding`；或在创建任务时强制选择，不能静默关闭。
2. `report_finding` 对 HTTP finding 要求至少一个 `traffic_ref` 或明确标记 `unverified`；`prove_goal` 对 tool_output fact 增加 summary 与 evidence 的语义绑定（至少要求 summary 中的关键结论出现在 evidence 引用中）。
3. worker 镜像补齐 nuclei/sqlmap/bbot/httpx/subfinder/katana；或提供官方“full”worker 镜像并在 UI 明示。
4. 修复 README/代码不一致：Turbo 默认值、加密声明、bbot 安装声明。
5. 默认 target gate 对 URL 任务也开启；Turbo 默认改回 false，或在 UI 显著提示。

### P1（1–2 个月，补“项目层 + 客户交付”）

6. 新增 `engagement` 实体：授权文件、RoE、测试窗口、联系人、禁止技术、应急停手联系人、客户/合同信息；task 挂在 engagement 下。
7. RBAC + 多租户：role（admin/lead/tester/viewer/client）、org/tenant、任务与资产隔离、报告签核。
8. 报告模板：HTML/PDF、执行摘要、总体风险评级、方法论、范围、CVSS/CWE、修复建议、附录、签字页、中文模板；task report 不再 8 KiB 截断。
9. 验证引擎：请求重放、baseline 对比、impact 量化、quote 与结论语义校验；POE 由系统评估而非 agent 自报。
10. 方法论覆盖矩阵：WSTG/PTES/ATT&CK 测试用例 → coverage ledger，不再只算资产百分比。
11. 后渗透技能包：AD/BloodHound、Impacket、提权、凭据、隧道、C2；至少先做“内网/AD”一条线。

### P2（3–6 个月，补“规模化 + 操作体验”）

12. planner 持久化 session + todo；支持跨重启恢复、跨主机攻击链编排。
13. 操作员 live terminal / Burp 式 live intercept / 团队 comments、assignments、review。
14. 性能与运维：planner 增量加载、UI 改 SSE/增量、默认任务超时与预算、sandbox E2E 进 CI、GC 实装、拆分巨型文件。
15. 多引擎 worker（Docker/K8s）与远程节点，支持内网跳板/多网段。

---

## 7. 结论

**ARTEX 的亮点是真的：** 双图、证据快照、审批审计、复测，这些恰好对应真实项目最容易被忽视的“证据链 + 复测”环节。它不是玩具，工程量和测试量都不小。

**但它现在的短板也是真的：** 默认证据链不闭环、默认 worker 工具链残缺、后渗透空白、没有 engagement/RBAC、报告不是客户交付物、planner 不是长程规划器。把它当“自动渗透测试平台”卖，会直接撞上真实项目的边界；把它当“人主导项目里的可审计执行与证据层”，它的价值反而清晰。

**一句话建议：** 先别加更多“AI 自动打”的功能，先把 **项目层（engagement/RoE）、证据层（默认闭环 + 复现验证）、交付层（客户级报告）** 补起来。这三层补完，ARTEX 才真正像一个能进生产项目的渗透平台，而不是一个演示效果很好的 AI 漏洞扫描器。

---

## 8. 三层缺口：工具层 / 协议层 / 技能层

### 8.1 工具层：扫描器够用，缺“拿到立足点之后”的工具

**已有：**
- 编排/图/证据工具：`graph_overview`、`list_findings`、`list_facts`、`node_detail`、`add_intent`、`add_hint`、`set_goals`、`set_constraints`、`prove_goal`、`report_finding`、`record_fact`、`record_coverage`、`insert_assets`、`list_assets`、`task_brief`、`knowledge_lookup`、`steer_work`、`kill_work`、worker trace 查询、`lease_status` / `wait_for_lease`、`network_access`。
- 专用工具：`ingest_scan_output`（nmap XML / nuclei JSONL / httpx JSONL / ffuf JSON）、`ingest_bbot`、`ingest_android_surface`、`ghidra_*`（7 个）、`save_task_credential` / `list_task_credentials`、`traffic_search` / `traffic_get` / `traffic_blob` / `traffic_messages`、`bind_finding_traffic` / `get_finding_traffic`、`update_finding_report`、`dnslog`。
- 通用执行：Bash、Read/Write/Edit/MultiEdit/LS/Glob/Grep、WebFetch、`shell_open` / `shell_write` / `shell_close`。
- 扩展：custom tool 支持 `command` / `script` / `http` / `shell`；MCP 支持 Streamable HTTP、legacy SSE、stdio。

**缺：**
1. **默认 worker 的 offensive CLI 不全**：nuclei / sqlmap / httpx / subfinder / katana / dalfox / bbot 只在面板镜像（`Dockerfile`），不在默认 worker 镜像（`Dockerfile.worker`）；worker 只有 bash/curl/dnsutils/git/jq/nc/nmap shim/openssh/perl/python/tmux + ffuf + frida + adb。`nmap` 是 `cmd/artex-nmap` 的 TCP connect shim，只支持 `-sT -Pn -n -p`，无 `-sV/-sC/-p-`、无 UDP/SYN/NSE。
2. **没有 exploitation / post-exploitation 工具层**：无 PoC/exploit 管理、payload 生成、listener、C2 session、shell 管理；`shell_open` 是单次 PTY，不是 operator 可接管的持久 session。
3. **没有凭据/身份工具**：`save_task_credential` 只收 `domain` / `username` / `password`（`agent/tools_creds.go`），没有 hash、ticket、private key、cookie/token、证书类型；没有凭据复用、身份切换、权限矩阵、会话继承。
4. **没有 AD/内网工具封装**：无 BloodHound/SharpHound、Certipy/Certify、Rubeus、Impacket 脚本封装、Responder/ntlmrelayx、chisel/ligolo/proxychains。
5. **没有云/容器工具**：无 AWS/Azure/GCP CLI 封装、无 Kubernetes 攻击工具、无 CI/CD 供应链工具。
6. **没有协议客户端**：worker 没有 smbclient、ldap-utils、krb5-user、redis-cli、mysql/psql/sqlcmd、snmp、mqtt 等；即使 Bash 能跑，也缺默认安装、输出解析和证据绑定。
7. **结构化解析器只有 4 类**：nmap XML、nuclei JSONL、httpx JSONL、ffuf JSON；sqlmap、hydra、Impacket、Burp XML、BloodHound JSON 都不进结构化资产/证据。大量工具只能“看原始输出”，不能“算成图”。
8. **没有批量/分布式执行**：worker 是 per-task 单容器，没有多节点 worker、批量资产 campaign、跨网段并发队列；大范围扫描只能一个 worker 慢慢跑。

**直接后果：** 工具层的强项集中在 Web/API 的发现与证据编排；一旦进入“拿 shell 之后”的提权、凭据、横向、AD、C2，工具层基本为空。且大量工具装在面板镜像而不是默认 worker 镜像，导致文档宣称的能力和默认部署实际能力不一致。

### 8.2 协议层：HTTP 是一等公民，其他协议只是隧道

**已有：**
- HTTP/HTTPS MITM 录制、replay、rewrite、HAR 导出；WebSocket 消息与 SSE 事件记录（`traffic_messages`）。
- SOCKS5 CONNECT raw TCP、SOCKS5 UDP ASSOCIATE（均 opt-in）；DNSLog / Interactsh OAST。
- MCP 的 Streamable HTTP / legacy SSE / stdio 传输。
- Egress proxy 的 HTTP CONNECT + SOCKS5、DNS pinning、CIDR/域名 allowlist 与 deny 规则。

**缺：**
1. **非 HTTP 协议没有结构化建模**：SMB、LDAP、Kerberos、RPC/MSRPC、RDP、WinRM、SSH、MySQL/PostgreSQL/MSSQL/Oracle/Redis 等只能走 raw TCP relay，记录为不透明字节；`traffic.ReadEvidence` 只读 `exchanges` 表（`traffic/evidence.go:72-100`），raw TCP/UDP 不进 `traffic_evidence_snapshots` / `finding_traffic_bindings`，因此不能像 HTTP 一样搜索、replay、绑定 finding、按字段抽取。非 HTTP finding 只能靠 `tool_output` fact 证明，证据强度低。
2. **没有 AD 协议栈**：NTLM/Kerberos 认证、LDAP 查询、SMB 共享/命名管道、MSRPC、AD CS 注册、DCSync 所需协议都没有一等公民支持；`python3-impacket` 只在面板镜像且只是 Python 库。
3. **没有数据库/云/无线/OT 协议**：无 DB wire protocol 客户端与解析、无云 API/元数据操作、无 802.11/Bluetooth/RFID/NFC、无 Modbus/MQTT/CoAP/BACnet/CAN。
4. **没有 L2/L3 攻击面**：ARP/LLMNR/NBNS/mDNS spoofing、DHCP、VLAN hopping、IPv6 RA、Responder 类攻击都依赖 raw socket；worker 的 nmap shim 明确拒绝 raw SYN/UDP/ICMP，默认容器也没有相应工具。
5. **HTTP 高级协议测试不足**：HTTP/2 主要作为传输处理，缺 HTTP/2 request smuggling / HPACK 专项；无 HTTP/3/QUIC、gRPC/Protobuf 解析；WebSocket 有消息记录，但没有内建 fuzz/replay 工作流。
6. **工具协议层**：MCP 覆盖不错，但缺 OpenAPI/Swagger 自动转 tool、A2A/agent-to-agent 协议、统一工具注册/版本/依赖管理；custom tool 的 http 类型要手写 schema，接入成本高。

**直接后果：** 平台能“过”非 HTTP 流量，但不能“理解”非 HTTP 流量；能跑一个 Impacket 命令，但不能把 SMB/LDAP 会话变成可搜索、可复现、可绑定 finding 的证据。AD/内网/数据库项目即使勉强跑起来，证据链也会降级成“命令输出”。

### 8.3 技能层：Web/API/RE 够深，攻击链后半段缺 playbook

**已有 16 个技能：**
- Web/API：`api-recon`（301 行，带 7 个可执行脚本）、`api-security`（REST/GraphQL/WebSocket/SOAP，含 BOLA/IDOR/JWT/OAuth/业务逻辑）、`ai-app-security`、`bbot-recon`、`nuclei-scan`。
- 代码/二进制：`codeaudit`、`gsc-sast`、`patch-diff`、`ghidra`、`rea`、`android-surface`、`edr-bypass-re`、`third-party-code-review`。
- 平台/证据：`finding-evidence`、`scopesentry`、`playwright-cli`。

**缺：**
1. **AD/Windows 技能包**：BloodHound 采集与分析、AD CS ESC1–ESC8、Kerberoasting/AS-REP、DCSync、ACL/信任/GPO/LAPS/delegation、NTLM relay、Mimikatz/LSASS、WinRM/WMI/SMB 横向。
2. **内网/横向/隧道技能**：pivot、port forwarding、SOCKS、chisel/ligolo、proxychains、SSH tunnel、VPN。
3. **提权技能**：Linux SUID/capabilities/cron/systemd/Docker escape；Windows token/UAC/service/unquoted path/DLL hijack/SeImpersonate；云 IAM privesc。
4. **凭据攻击技能**：password spraying、credential stuffing、hashcat/john 规则、Kerberos ticket abuse、MFA fatigue、OTP interception、secrets harvesting。
5. **C2/后渗透技能**：listener、beacon、payload staging、persistence、exfil、cleanup、OPSEC。
6. **云/K8s/CI-CD 技能**：AWS/Azure/GCP 枚举与提权、Kubernetes 攻击、供应链/CI-CD 攻击。
7. **数据库技能**：MySQL/PostgreSQL/MSSQL/Oracle/Redis/MongoDB 利用、NoSQL 注入、DB 提权。
8. **业务逻辑技能**：业务流程状态机、竞态条件、支付/退款/优惠券逻辑、多租户隔离、权限矩阵；`api-security` 只覆盖 API 层面的 BOLA/IDOR/JWT，不是完整业务逻辑测试。
9. **客户端/浏览器技能**：DOM XSS、CSP bypass、postMessage、prototype pollution、service worker、Electron；`playwright-cli` 是通用浏览器自动化，不是安全测试 playbook。
10. **移动动态技能**：worker 有 Frida，但没有 Frida 动态测试 skill；`android-surface` 只做静态 surface，iOS 动态没有。
11. **无线/物理/社工技能**：WiFi WPA/PMKID、evil twin、Bluetooth、RFID/badge clone、phishing、pretexting、USB drop。
12. **方法论/交付技能**：engagement scoping/RoE、threat modeling、WSTG/PTES/ATT&CK coverage matrix、客户报告写作、debrief、remediation verification。`finding-evidence` 是 ARTEX 证据规范，不是客户报告方法论。
13. **技能可见性与可执行性**：默认只绑定 `api-recon` 和 `android-surface`（`db/db.go:435-438`），其余 14 个要手动开启；技能索引只有名字，没有基于 intent 的自动选择；除 `api-recon` 外，其他技能基本是 Markdown 提示词，没有脚本、环境检查、输出断言和失败回退。

**直接后果：** 技能层能把 Web/API 和代码/二进制测试做得比较深，但真实红队最关键的内网/AD/提权/凭据/C2/云/业务逻辑/交付几乎没有 playbook。模型即使有 Bash，也不知道该按什么顺序打、何时停手、如何验证。

### 8.4 补齐顺序建议

**P0：先补“内网/AD 一条线”**
- worker 镜像加 Impacket、BloodHound/SharpHound、Certipy、Rubeus、Responder、chisel/ligolo、smbclient、ldap-utils、krb5-user、sshpass。
- 协议层加 SMB/LDAP/Kerberos/MSRPC 的结构化解析和 finding 证据绑定。
- 技能层加 `ad-enum`、`ad-cs`、`kerberos`、`ntlm-relay`、`lateral-movement`、`windows-privesc`、`linux-privesc`、`credential-access`。

**P1：补“凭据/会话/云/数据库/业务逻辑”**
- 凭据模型从 username/password 扩展到 hash、ticket、key、cookie/token、证书；加身份/权限矩阵和会话继承。
- 云/K8s/DB 技能包与协议客户端。
- 业务逻辑测试框架：状态机、竞态、支付/多租户/权限矩阵。

**P2：补“无线/物理/社工/OT + 交付层”**
- 无线/物理/社工技能与硬件接口。
- 报告/签核/复测/客户门户。
- 工具协议：OpenAPI 自动导入、工具版本/依赖管理、A2A。

---

## 参考来源

- PTES: http://www.pentest-standard.org/index.php/PTES_Technical_Guidelines
- OSSTMM 3: https://www.isecom.org/OSSTMM.3.pdf
- NIST SP 800-115: https://csrc.nist.gov/pubs/sp/800/115/final
- OWASP WSTG: https://wstg.owasp.org/v4.2/
- MITRE ATT&CK Adversary Emulation Plans: https://attack.mitre.org/resources/adversary-emulation-plans/
- BHIS, A Pentester's Voyage: https://www.blackhillsinfosec.com/a-pentesters-voyage-the-first-few-hours/
- BHIS, Red Teaming: A Story From the Trenches: https://www.blackhillsinfosec.com/red-teaming-a-story-from-the-trenches/
- BHIS, Your Reporting Matters: https://www.blackhillsinfosec.com/your-reporting-matters-how-to-improve-pen-test-reporting/
- Sam Curry, Web Hackers vs. The Auto Industry: https://samcurry.net/web-hackers-vs-the-auto-industry
- SpecterOps, Certified Pre-Owned: https://specterops.io/blog/2021/06/17/certified-pre-owned/
- HackerOne Security Research Report 2026: https://www.hackerone.com/report/hacker-powered-security
- Cobalt, 2026 State of Pentesting: https://www.cobalt.io/blog/5-key-takeaways-from-the-2026-state-of-pentesting-report
- Cobalt, Autonomous Pentesting Pulse Report: https://www.cobalt.io/blog/5-takeaways-from-the-autonomous-pentesting-pulse-report
- AutoPenBench: https://arxiv.org/abs/2410.03225
- Intruder, ARTEX test: https://www.intruder.io/blog/artex-doesnt-need-a-new-defense-a-pentest-can-stop-it
- ARTEX: https://github.com/BaaRai/ARTEX
