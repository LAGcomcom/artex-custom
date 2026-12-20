# ARTEX 收口计划（Master Plan）

> 日期：2026-12-17
> 基线：`e9d4217e` + 工作区未提交的战役层改动（migration 0040–0047）
> 定位：**人主导项目里的可审计执行与证据层**，不是"AI 一键打穿"。
> **范围（2026-12-17 起）：只打网站（Web/API）。** 内网/AD、端口服务识别不再投入；详见 [artex-web-only-plan.md](artex-web-only-plan.md)。
> 原则：只改源码与镜像定义，不引入新的外部系统；每项都能单独编译、单独测试、单独回滚。

---

## 执行进度（2026-12-19）

| 项 | 状态 | 落地 |
|---|---|---|
| S1.1 Skill Router | ✅ 已完成 | `agent/skillmeta.go`、`agent/skillrouter.go`（BM25 + 硬过滤 + 加权）、worker 系统尾注入、21 个技能补 phase/keywords；单测覆盖 BOLA/SQLi/XSS/SSRF/上传与无匹配 |
| S1.2 Phase Engine | ✅ 已完成 | `db/migrations/0048_task_phases.sql`、`db/phases.go`、`agent/phase.go`、`agent/phase_tools.go`；任务创建 seed 六阶段；`add_intent` 绑定当前阶段；`graph_overview` 输出 phase 块；planner prompt 加阶段说明 |
| S2.1 worker 内网客户端 | ⛔ 保留不投入 | 镜像里的包保留，Web-only 不再扩展 |
| S2.2 九个内网/AD 技能 | ⛔ 保留不投入 | 技能留在仓库，不参与 Web 路线 |
| S2.3 解析器扩展 | ⛔ 取消 | kerbrute / netexec-ldap 不再做 |
| S3 扫描精度 | ⛔ 取消 | 只打网站，不做 nmap -sV / UDP |
| W1.1 认证会话层 | ✅ 已完成（2026-12-17） | `http_identity` / `http_login` + `http_request`/`authz_diff`/`param_probe` 的 identity 参数；migration 0049、`db/http_identities.go`、`agent/web_identity_tools.go` |
| S4.2 报告升级 | ✅ 已完成（2026-12-17） | 去 8 KiB 截断（正文全文 + 附录 A）、`report/html.go` 单文件 HTML（内联 CSS/目录/打印样式）、`GET /api/report?format=html`、报告 tab 的下载按钮 |
| S4.1/S4.3 engagement/RoE | ⏳ 未做 | 单人自用暂不需要，会牵动 target gate 与报告模板 |
| S5.2 campaign 前端 | ✅ 已完成（2026-12-17） | 任务详情新增 Attack state / Attack paths / Campaign 三个 tab（第三张图、路径就绪度、loot/session/pivot/authz/protocol evidence、HTTP 身份），全部复用原生组件 |
| S5.1 planner todo 落库 | ✅ 已完成（2026-12-19） | `db/migrations/0052_task_plan_todos.sql`、`db/plan_todos.go`；`Planner.todoFor` 首次创建时从库恢复，`persistTodos` 每轮结束回写；重启/暂停恢复不丢计划 |
| S5.3 默认值收口 | ✅ 已完成（2026-12-19） | 任务默认 24h（显式 0 = 不限时），面板默认 1440 分钟；`ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TOKENS` 默认 20M / 2M（显式 0 关闭） |

验证：`go build ./...`、`go vet ./agent ./db ./server` 通过；`db` 阶段测试（seed/advance/并发/跳过/重开/级联删除）在真实 PostgreSQL 17 上全绿。

操作台（S5.2）与交付层（S4.2）落地后：`go build ./...`、`go vet ./server ./agent ./report ./db`、`go test ./report ./agent`、战役层 `db` 子集（attack state/paths、六阶段、loot/session/pivot/authz、protocol evidence、http identities）在 PostgreSQL 17 上全绿；`npx tsc --noEmit`、`npm run test:reducers`（225）、`npm run test:i18n`（15）、`npm run build`（静态导出 33 页）全绿。详见 [artex-native-ui-plan.md](artex-native-ui-plan.md)。

---

## 0. 一句话判断

底盘已经够厚（三张图、证据链、31 个技能、47 个迁移、6 万行 agent 代码），现在缺的不是"更多功能"，而是**把已有能力接上电**：

1. 31 个技能写好了，但模型不会自己选（历史 485 条 trace，Skill 调用 0 次）；
2. 战役层建好了，但 planner 没有阶段约束，会跳步/重复/长程失焦；
3. Web/API 能打，**内网/AD 基本为零**——这是和专门攻击项目比最大的差距；
4. 扫描器只有 connect 扫描，没有服务识别，发现阶段靠猜端口；
5. 报告是 8 KiB 截断的 markdown，不是能交给客户的交付物。

---

## 1. 已完成底盘（不要再重做）

| 层 | 内容 | 代码 |
|---|---|---|
| 资产图 | companies / company_scope / assets / task_scope | `db/assets.go` 等 |
| 探索图 | explorations / nodes / activity / intent / coverage | `db/exploration.go` |
| 战役层 | attack state / attack paths / loot / sessions / pivots / authz matrix / protocol evidence | `db/attackstate.go`、`db/attackpaths.go`、`db/task_*.go` |
| Web 攻击原语 | `http_request` / `authz_diff` / `param_probe` | `agent/webtools.go` |
| 解析器 | nmap XML / nuclei / httpx / ffuf / bbot / sqlmap / netexec / hashcat pot / certipy / bloodhound | `agent/scan_ingest.go`、`agent/campaign_parsers.go` |
| 技能 | 31 个：17 个原有 + 14 个 web-* 专项 | `skills/` |
| 证据 | traffic 录制/重放/绑定、协议证据、报告 | `traffic/`、`db/finding_traffic.go`、`report/` |
| 沙箱 | Docker、egress proxy、target gate、审批、Landlock | `sandbox/`、`egress/`、`guard/` |

---

## 2. 五个 Sprint（历史记录；2026-12-17 起 S2/S3 已取消）

> Web-only 范围调整后，S2（内网/AD）与 S3（nmap -sV）不再投入；当前路线见 [artex-web-only-plan.md](artex-web-only-plan.md)。以下保留为历史记录。

### Sprint 1：让技能被调用 + 给 planner 装骨架（3 天）

**S1.1 Skill Router（最高杠杆，纯代码）**

问题：`agent/deferred.go` 的 `SkillIndexBlock` 只把技能名拼进 system prompt（上限 1200 字节，21 个技能名就占满），模型看不到"什么时候该用哪个"。

改动：
- 新增 `agent/skillmeta.go`：解析 `skills/*/SKILL.md` 的 YAML frontmatter，支持可选字段 `phase` / `applies_to.kinds` / `applies_to.technologies` / `applies_to.keywords` / `requires_tools` / `produces` / `success_check`；缺字段时回退到 name+description（保证 31 个技能零改动也能工作）。
- 新增 `agent/skillrouter.go`：复用 `toolrag.go` 的 `tokenize` + BM25；硬过滤（phase 不符 / requires_tools 不可用）+ 加权（kind +2、tech +3、phase +2）；Top-K=3，Top1 注入正文（>12 KiB 截前 120 行）。
- 接线：`agent/worker.go` 在 `renderIntentTask` 后追加 `[Skill for this intent]` 块；`server/assembly.go` 构建 Router（只含当前 agent 可见技能）。
- `agent/deferred.go`：SkillIndexBlock 从"名字列表"改为"名字 + 一行 description"（在 1200 字节内按相关度截断）。

验收：
- 单测：intent 含 `BOLA/IDOR` → Top1 `api-security`；含 `SQL injection` → Top1 `web-sqli`；含 `ESC1` → Top1 `ad-cs`（Sprint 2 加技能后回归）。
- 无匹配时返回空，不阻塞 worker。
- 现有 `skill_index_test.go`、`deferred_test.go` 全绿。

**S1.2 Phase Engine（给 planner 长程结构）**

设计已写在 `docs/research/artex-3-layer-source-plan.md` §2，直接照做：
- `db/migrations/0048_task_phases.sql`：`task_phases(task_id, phase, status, gate, evidence, skip_reason, entered_at, completed_at)` + 唯一活跃索引；
- `db/phases.go`：Seed / List / Current / Advance / Skip / Reopen；
- `agent/phase_gate.go`：六阶段门禁纯函数（recon→surface→vuln→exploit→post→report），只返回 missing 列表，不硬拦；
- `agent/phase_tools.go`：`phase_control`（advance/skip/reopen），只给 Planner + MainAgent，worker 不给；
- `agent/tools.go`：`add_intent` 增加 `phase` 字段并校验；`graph_overview` 增加 `phase` 块（current/next/gate/history）；
- 任务创建时 seed 六阶段（`db/tasks.go`）。

验收：
- 单测：并发 advance 只有一个成功；跳阶段被拒；evidence 不足返回 missing 列表；
- 端到端：一个任务从 recon 走到 report，每步 `graph_overview` 都能看到 phase 变化。

---

### Sprint 2：内网/AD 纵深（5 天，补齐最大战力缺口）

**S2.1 worker 镜像补内网客户端（`Dockerfile.worker`）**

现在只有 bash/curl/nmap(shim)/nmap(real 无路由)/nikto/whatweb/impacket/scapy/frida。补：

```dockerfile
smbclient ldap-utils krb5-user sshpass proxychains4 ncat rpcbind \
python3-pip python3-venv libkrb5-dev gcc
```

pip 层补（固定版本 + hash）：`bloodhound.py` / `certipy-ad` / `impacket`（若 apt 版本太旧）。

不做：chisel/ligolo 二进制（AGPL/体积，且可用 ssh -L 替代），Responder（需要 raw socket，沙箱不允许）。

**S2.2 九个技能包（纯 Markdown playbook）**

`skills/` 新增：
| 技能 | 覆盖 | 关键工具 |
|---|---|---|
| `ad-enum` | 域发现、用户/组/ACL、BloodHound 采集 | netexec、ldapsearch、bloodhound.py |
| `ad-cs` | ESC1–ESC8、证书模板、CA 滥用 | certipy |
| `kerberos` | Kerberoasting、AS-REP、委派、票据 | impacket、rubeus（Windows） |
| `ntlm-relay` | Responder/ntlmrelayx 的**条件与限制**、SMB signing | impacket |
| `lateral-movement` | SMB/WinRM/WMI/SSH 横向、凭据复用 | netexec、impacket |
| `windows-privesc` | token、服务、UAC、DLL、SeImpersonate | winpeas、juicy potato 变体 |
| `linux-privesc` | SUID、capabilities、cron、systemd、容器逃逸 | linpeas、GTFOBins |
| `credential-access` | LSASS、SAM、DPAPI、密码喷洒、hashcat | mimikatz、secretsdump、hashcat |
| `pivot-tunnel` | SSH -L/-R/-D、proxychains、双网段 | ssh、proxychains4 |

每个技能遵守 `web-sqli` 的写法：Boundaries / Checklist / Evidence / Stop conditions，必须写"什么算证明"和"什么时候停"。

**S2.3 解析器扩展（`agent/campaign_parsers.go`）**

新增 4 个确定性解析器：
- `netexec smb/ldap/winrm` 文本（已有部分，扩展 ldap 的 `[+] domain\user:pass`）；
- `ldapsearch -o ldif-wrap=no` 的 LDIF 输出 → identity / group / ACL 实体；
- `kerbrute` 输出 → 有效用户名 / 可 AS-REP  roast 的账号；
- `certipy find -json` → ESC 模板 → finding 线索（已有 certipy 分支，核对字段）。

验收：
- 每个解析器有 golden file 单测；
- `campaign_ingest` 对新格式返回实体计数，不报 finding。

---

### Sprint 3：扫描精度（4 天）

**S3.1 `nmap -sV` 原生服务识别（`cmd/artex-nmap`）**

现在 `-sV` 只是按 `/usr/share/nmap/nmap-services` 的端口名表猜（`method="table"`）。改为：
- 新增 `internal/scan/serviceprobe.go`：连接后先读 banner（超时 3s），按协议发最小 probe（HTTP GET / TLS ClientHello / SSH version / SMTP EHLO / FTP / MySQL handshake / Redis PING / SMB negotiate），用正则签名库匹配；
- 签名库先用 40–60 条覆盖最常见服务（nginx/apache/IIS/OpenSSH/MySQL/PostgreSQL/MSSQL/Redis/RabbitMQ/Elasticsearch/...）；
- `-sV` 输出 `service name + version + confidence`，XML 里 `method="probed"`。

**S3.2 UDP 子集（不依赖 raw socket）**

DNS(53)、NTP(123)、SNMP(161)、DHCP(67) 用 connected UDP socket + 超时判定，输出 `open|filtered` 并明确标注"connect-based, not raw"。

**S3.3 指纹字段回填**

`ingest_scan_output` 把 `service/version` 写进 assets 的 `technologies`，让后续 skill router 能用技术栈匹配（S1.1 的 `applies_to.technologies`）。

验收：本机起 nginx/postgres/redis 三个容器，`nmap -sV` 识别正确；无 `-sV` 时行为不变。

---

### Sprint 4：交付层（5 天）

**S4.1 engagement 实体（新迁移 `0049_engagements.sql`）**

```sql
CREATE TABLE engagements (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  authorization_ref TEXT NOT NULL DEFAULT '',   -- 授权书编号/文件路径
  roe JSONB NOT NULL DEFAULT '{}',              -- 测试窗口/禁止技术/应急联系人
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE tasks ADD COLUMN engagement_id BIGINT REFERENCES engagements(id);
```

- `db/engagements.go`：CRUD + `EngagementOfTask`；
- server API：`/api/engagements`；
- 创建任务时可挂 engagement；没挂的保持现状（不破坏旧数据）。

**S4.2 报告升级（`report/`）**

- 去掉 `quality.go` 的 8 KiB 硬截断：改为"正文全文 + 附录分页"，导出时按 section 流式写；
- 新增 HTML 导出（`report/html.go`）：单文件、内联 CSS、目录、CVSS/CWE 表、证据截图引用；
- 中文模板：执行摘要/范围/方法论/发现/修复建议/附录。

**S4.3 RoE 门禁（`guard/`）**

- engagement.roe 里的 `denied_techniques`（如 `destructive`、`dos`、`social`）在 `target_gate` / `customtool` 执行前检查；
- 超窗口时间自动拒绝（返回明确原因，不是静默）。

验收：建 engagement → 建 task → 跑一个 finding → 导出 HTML 报告，含 RoE 页。

---

### Sprint 5：长程可靠性 + 操作台（4 天）

**S5.1 planner 持久化**

- `agent/planner.go` 的 `todos map[int64]*actool.TodoStore` 落库：新表 `task_plan_todos`（task_id, todo_id, text, status, updated_at）；
- 启动时按 task 恢复；`Planner.todoFor` 先读 DB；
- planner session 用 `resumeSession` 复用（现在每轮新建）。

**S5.2 campaign 前端页（`web/src/app/(main)/function/campaign`）**

- 四个 tab：Loot / Sessions / Pivots / Authz Matrix；
- 数据来自已实现的 `/api/campaign/*`；
- 默认脱敏，点"显示"调 `?reveal=1`（记审计）。

**S5.3 默认值收口**

- 任务默认超时从 0 改为 24h（可关）；
- 预算默认开启（可关）；
- README 与代码不一致处一次性对齐（Turbo 默认、加密声明、bbot 安装声明）。

---

## 3. 依赖关系

```text
S1.1 Skill Router ──┐
                    ├──> S2.2 技能包（技能需要 router 才能被选中）
S1.2 Phase Engine ──┘

S2.1 镜像 ──> S2.3 解析器（解析器依赖工具输出格式）

S3.1 -sV ──> S3.3 技术栈回填 ──> S1.1 的 technologies 匹配

S4.1 engagement ──> S4.3 RoE 门禁
S4.2 报告独立

S5.1 / S5.2 独立
```

---

## 4. 不做什么（明确边界）

1. **不做 C2 全家桶**：listener/beacon/stager 属于另一个产品形态；ARTEX 的 session 是"操作员接管"，不是"植入"。
2. **不做无线/物理/硬件**：没有相应射频与接口，做了也是玩具。
3. **不放开 raw socket**：`CapDrop: ALL` 是沙箱的信任边界，不为扫描便利拆掉；用 connect + probe 覆盖 90% 需求。
4. **不重写 sandbox / egress**：现有实现是资产，不是债务。
5. **不追求"全自动打穿"**：所有门禁都留 operator override，最终签字的是人。

---

## 5. 总工期与里程碑

| Sprint | 内容 | 工期 | 里程碑 |
|---|---|---|---|
| S1 | Skill Router + Phase Engine | 3 天 | 技能调用率 > 0，planner 有阶段 |
| S2 | 内网/AD | 5 天 | 能跑完一条 AD 攻击链 |
| S3 | 扫描精度 | 4 天 | `-sV` 可用，技术栈进资产 |
| S4 | 交付层 | 5 天 | 一份客户级 HTML 报告 |
| S5 | 可靠性 + 前端 | 4 天 | 重启不丢计划，campaign 可视 |

合计约 **4 周**（单人；可并行压缩到 2.5 周）。

---

## 6. 验收口径（整体）

一个真实项目跑完，必须能回答：

1. 我测了什么？（assets + coverage ledger + WSTG 映射）
2. 我证明了什么？（finding + traffic/protocol evidence + 重放）
3. 我现在拥有什么？（attack state + loot/session/pivot）
4. 我下一步能做什么？（attack path + phase gate）
5. 客户拿到什么？（HTML/PDF 报告 + RoE 记录 + 复测结果）

五问全答上，ARTEX 才算"做好"。
