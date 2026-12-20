# ARTEX 自用战斗力评估：缺什么工具、差在哪、够不够强

> 评估日期：2026-12-16
> 前提：**自用，不考虑商业化、多租户、报告签核、RBAC、计费等产品层**。只看一件事：把 ARTEX 当成个人渗透/红队工作站，它现在能打多深，补什么才能全面且强力。

---

## 0. 结论（TL;DR）

**ARTEX 的“脑子”不差，甚至比大多数 GitHub 同类项目更讲证据和规划；它缺的是“手”和“脚”——工具、会话、后渗透。**

- **探索深度**：Web/API 单目标中上；全栈/多主机/跨协议不够。
- **攻击强度**：Web/API 发现能力尚可，利用深度一般；内网/AD 很弱；后渗透/C2 基本为零；云/K8s/DB 基本为零。
- **和 GitHub 头部项目比**：工具层落后一整代（10 个左右 vs 100–150+），后渗透层落后一整层；规划/证据层并不落后，甚至领先。
- **最快提升**：把默认 worker 从“精简 Debian”换成“全量 Kali”，立刻从 ~10 个工具变成 100+；再补 AD/内网、Metasploit、隧道、C2 和 session/loot/pivot 模型。
- **一句话**：现在的 ARTEX 是“证据做得很好的 Web/API 漏洞验证器”，不是“全面强力的红队平台”。要变成后者，缺的不是一个功能，是“执行层 + 后渗透层 + 攻击状态图”三块。

---

## 1. 评估口径：自用只看五件事

| 维度 | 问题 |
|---|---|
| 侦察广度 | 能不能把域名、子域、端口、服务、API、云资产、AD 对象都摸出来 |
| 漏洞深度 | 能不能从“扫描告警”走到“可复现 PoC” |
| 利用能力 | 有没有 exploit 框架、PoC 库、payload、浏览器/HTTP 重放 |
| 后渗透 | 拿到 shell 后能不能提权、抓凭据、横向、打 AD、建隧道、做 C2 |
| 规划/记忆 | 能不能把多步攻击链记住、回溯、跨会话复用 |

商业化那套（engagement、RoE、RBAC、客户报告、多租户）不在此文范围。

---

## 2. 和 GitHub 头部项目对比

数据取自各仓库 README 与 GitHub API（2026-12-16）。星数只作参考，不代表能力。

| 项目 | 定位 | 工具/执行层 | 规划/记忆层 | 后渗透/AD/云 | 证据/复现 |
|---|---|---|---|---|---|
| **ARTEX** | 自托管多智能体，双图 + 证据 | **默认 worker 仅 ~10 个工具**；面板镜像有 nuclei/sqlmap/httpx/subfinder/katana/dalfox/bbot/nmap/hashcat/hydra/john/impacket 库等，但 worker 用不到 | 强：goal/intent/fact/finding 图、hypothesis、capability、8 条 chain 规则、coverage frontier、serial todo；但 planner 每轮新 session、todo 在内存 | **弱/无**：无 Metasploit、无 AD 工具链、无 session/loot/pivot、无 C2 | **强**：MITM 录制、traffic binding、SHA-256、retest、审计 |
| **Strix** | 开发者优先的 AI 渗透 CLI/平台 | **全套**：Caido HTTP 拦截、浏览器、shell、Python exploit runtime、recon/OSINT、SAST/DAST | 多智能体、任务图；偏执行编排，不是长期项目记忆 | 中：有 shell/exploit runtime，但 AD/内网/云不突出 | 中：PoC 验证强，证据图/复测弱 |
| **PentAGI** | 自托管多智能体 | **Kali 镜像 + 20+ 工具**，含 Metasploit、sqlmap；可自定义 Docker 镜像 | 强：planner/adviser/reflector/execution monitor；pgvector + Graphiti 知识图记忆 | 中：Kali 工具能做，但 AD/云技能不如 RedAmon/Dark-Moon | 中：报告强，证据绑定不如 ARTEX |
| **RedAmon** | 自托管“全栈”AI 渗透平台 | **100+ 工具 + Kali sandbox + 持久 Metasploit console + xterm PTY**；OpenVAS 170k NVT | 强：Neo4j attack surface graph + **EvoGraph 持久攻击链图**；46 个 reference skills | **强**：AD、云、K8s、后渗透、隧道、Metasploit sessions | 强：图 + 审计 + 证据；XBOW 101/104（自报） |
| **Dark-Moon** | 自托管/本地 LLM 的自主渗透 | **140+ MCP 工具 + 50 个 specialist agents**，覆盖 Web/API/AD/K8s/云/CI-CD/DB/IoT/AI-LLM | 强：按技术栈分派 specialist agents；evidence-checked attack-path graph | **强**：AD/K8s/云/DB/IoT 都有专门 agent | 强：证据 + attack path；Pro 有 retest |
| **HexStrike** | MCP 工具服务器（不是平台） | **150+ 工具**，12+ agents，进程管理/缓存 | 无平台级规划/记忆，靠外部 agent | 中：有 NetExec/Evil-WinRM/Responder 等，但无完整 AD 链 | 无 |
| **PentestGPT** | CTF/渗透 agent CLI | 依赖宿主机/Claude Code/Codex，工具 breadth 一般 | 中：多阶段 pipeline、PTT（legacy）、session persistence | 弱：CTF 为主 | 弱 |

### 2.1 ARTEX 真正领先的地方

1. **确定性证据链**：traffic capture → finding binding → evidence version → SHA-256 → retest；这是大多数项目没有做透的。
2. **规划纪律**：hypothesis ledger、capability ledger、gate_constant、mutation lease、coverage frontier、serial chain todo——这些不是“多智能体”噱头，是真能防止模型乱打/重复打/自证。
3. **可控性**：scope gate、intercept、budget、noise governor、untrusted output boundary；自用时意味着“不会失控”。
4. **UI 完整**：任务、图、流量、findings、复测都在一个面板里。

### 2.2 ARTEX 真正落后的地方

1. **默认执行层太薄**：worker 只有 bash/curl/dnsutils/git/jq/nc/nmap shim/openssh/perl/python3/tmux + ffuf + frida + adb。连 nuclei/sqlmap 都没有。
2. **没有 exploit 框架**：无 Metasploit、无 searchsploit、无 PoC 管理、无 payload 生成、无持久 session。
3. **没有后渗透模型**：没有 shell/session/loot/credential graph/pivot/C2。
4. **没有 AD/云/DB/无线**：工具、协议、技能三缺。
5. **工具输出不进图**：`ingest_scan_output` 只支持 nmap XML、nuclei JSONL、httpx JSON、ffuf JSON 四种；Metasploit/Impacket/Certipy/NetExec/BloodHound/Trivy/Prowler 的输出只能当文本。
6. **非 HTTP 证据不进 evidence store**：`traffic.ReadEvidence` 只读 `exchanges` 表；SMB/LDAP/Kerberos/DB 的 raw TCP 流进不了 finding 绑定。

---

## 3. 深度诊断

### 3.1 探索深度：Web/API 中上，全栈不够

**做得好的（确实比多数项目深）：**

- `agent/planner.go` 明确要求“depth over coverage”，不是铺资产，而是沿高价值入口往深打。
- `upsert_hypothesis` + `closed_hypotheses`：假设生命周期，防止反复试同一个死路。
- `record_capability` + `capabilities_held/required/closed`：把“我拿到了什么权限/能力”显式记下来，再规划下一步。
- `chain_perceptor.go` 的 8 条链规则：LFI→密钥/RCE、SSRF→内网/元数据、SQLi→凭据/执行、BOLA 矩阵、XSS→ATO、Upload→RCE/XSS、AI surface→prompt injection、capability bridge。
- `coverage_frontier` + `record_coverage` 五件套：防止“跑了几个 404 就说打完了”。
- `mutation lease`：对有状态目标避免并发写崩。
- `serial exploit chain`：强依赖链一步一步走，不并行空转。

**不够的：**

1. **平面 intent frontier，不是通用攻击树**：没有 AND/OR 攻击树、没有 precondition/effect 搜索、没有成本/风险启发式。`chain_perceptor` 注释自己都说“固定 8 条规则，不做规划”。
2. **没有持久 planner session**：每轮新建 session；todo 存在内存 map（`agent/planner.go:65-70`），重启即丢。图里的 facts 能恢复，但“原计划第 3 步”恢复不了。
3. **每轮最多 4 个 intent**：`add_intent` 批量上限 4；长链要很多轮，默认 heartbeat 300s，速度慢。
4. **没有攻击状态模型**：图节点是 goal/intent/fact/finding/hint，不是 host/user/privilege/session/credential。它能记录“我试过什么”，但不能机器化回答“我现在在哪些主机上有什么权限、还差哪一步到域控”。
5. **coverage 是资产覆盖率，不是测试用例覆盖率**：不映射 WSTG/PTES/ATT&CK，无法证明“这一类漏洞测过”。
6. **没有跨协议推理**：SMB→LDAP→Kerberos 这种链，没有结构化节点/边，只能靠自然语言 fact。

**结论：** 对单目标 Web/API，ARTEX 的探索深度是**中上**，比“扫描器 + LLM 总结”强得多；对多主机/AD/云/跨协议，探索深度**不够**，因为它的世界模型里没有“主机/权限/会话”这些对象。

### 3.2 攻击强度：Web/API 中等，内网/后渗透很弱

| 能力 | 现状 | 说明 |
|---|---|---|
| Web/API 侦察 | 中 | 有 ffuf/curl，但 worker 没有 httpx/subfinder/katana/nuclei；面板镜像有，默认用不到 |
| Web/API 漏洞发现 | 中 | 有 nuclei（面板）、sqlmap（面板）、dalfox（面板），worker 没有；默认只能 curl/ffuf 手工 |
| Web/API 利用 | 弱-中 | 没有 exploit runtime、没有浏览器自动化编排、没有 PoC 管理；靠 Bash + Python 手写 |
| 网络/端口/服务 | 弱 | worker 的 nmap 是 TCP connect shim，只支持 `-sT -Pn -n -p`；无 `-sV/-sC/-p-`、无 UDP/SYN/NSE |
| AD/内网 | 极弱 | 无 Impacket 脚本、无 BloodHound、无 Certipy、无 Responder、无 NetExec、无 chisel/ligolo |
| 凭据 | 弱 | 只有 `save_task_credential` 的 username/password；无 hash/ticket/key/cookie；无 hashcat/john/hydra（worker） |
| 后渗透 | 无 | 无 session 管理、无提权工具、无 loot、无 pivot、无 C2 |
| 云/K8s | 无 | 无 AWS/Azure/GCP CLI、无 Pacu/ScoutSuite/Prowler、无 kubectl/kube-hunter |
| 数据库 | 无 | worker 无 sqlmap、无 psql/mysql/sqlcmd/redis-cli |
| 无线/物理 | 无 | 无 aircrack-ng/hcxdumptool/bettercap；无硬件接口 |
| 二进制/移动 | 中 | Ghidra sidecar、Frida、ADB 有；无 radare2/gdb/pwndbg/objection/apktool/jadx |

### 3.3 评分卡（工程判断，不是 benchmark）

| 维度 | 分数 | 说明 |
|---|---:|---|
| Web/API 发现深度 | 8/10 | 规划/证据强，工具拖后腿 |
| Web/API 利用深度 | 6/10 | 缺 exploit runtime / Metasploit / 浏览器编排 |
| 内网/AD | 2/10 | 工具、协议、技能三缺 |
| 后渗透/C2 | 1/10 | 基本为零 |
| 云/K8s/DB | 1/10 | 基本为零 |
| 长程规划 | 5/10 | 规则强，但无持久 session/攻击状态图 |
| 证据/复现 | 9/10 | 强项 |
| **综合“全面强力”** | **4/10** | 单点 Web/API 可用，全栈红队不够 |

---

## 4. 工具缺口清单（自用版）

### P0：先让默认 worker 变成“全量 Kali”（1–2 周，收益最大）

**基础镜像**：`kalilinux/kali-rolling` + `kali-linux-headless`，或 Debian + Kali 源；保留 `artex-exec-wrap`、`ffuf`、wordlists、skills。

| 类别 | 必装工具 | 解决什么 |
|---|---|---|
| 资产/侦察 | `nmap`（真·nmap，支持 `-sV -sC -p-`/NSE）、`masscan`、`rustscan`、`naabu`、`subfinder`、`amass`、`dnsx`、`httpx`、`katana`、`gau`、`waybackurls`、`whatweb`、`wafw00f` | 从域名到端口到 URL 的完整发现 |
| Web/API | `nuclei` + templates、`sqlmap`、`ffuf`、`feroxbuster`、`gobuster`、`dirsearch`、`dalfox`、`arjun`、`paramspider`、`x8`、`commix`、`tplmap`、`ssrfmap`、`jwt_tool`、`ysoserial`、`graphql-cop`、`wpscan`、`nikto`、`testssl.sh`、`sslscan` | 从扫描到可复现 PoC |
| 利用/框架 | `metasploit-framework`、`exploitdb`/`searchsploit`、`pwntools`、`pocsuite3` | exploit 执行、payload、PoC 复用 |
| 凭据 | `hashcat`、`john`、`hydra`、`medusa`、`ncrack`、`sshpass` | 口令/哈希/服务爆破 |
| 浏览器 | `chromium`、`playwright`（已有）、`mitmproxy`（ARTEX 自带录制代理） | SPA/JS/登录流程/客户端漏洞 |
| 词表 | `seclists`、`payloadsallthethings`、`fuzzdb`、ARTEX `wordlists/` | 目录/参数/载荷 |

> 说明：ARTEX 的**面板镜像**其实已经包含 `nuclei/sqlmap/httpx/subfinder/katana/dalfox/bbot/nmap/hashcat/hydra/john/impacket 库` 等；但**默认 worker 镜像**没有。最快验证方式是 `ARTEX_SANDBOX=off` 用面板工具跑一遍；长期方案是构建 `artex-worker-full` 并设置 `ARTEX_WORKER_IMAGE`。

### P1：内网/AD/后渗透（2–4 周）

| 类别 | 工具 | 解决什么 |
|---|---|---|
| AD/Windows | `impacket`（`secretsdump`/`psexec`/`wmiexec`/`smbexec`/`GetNPUsers`/`GetUserSPNs`/`ticketer`）、`netexec`（nxc）、`smbclient`、`smbmap`、`enum4linux-ng`、`rpcclient`、`ldap-utils`、`krb5-user`、`kerbrute` | 枚举、认证、票据、横向 |
| AD 深度 | `bloodhound.py`/`SharpHound`、`certipy`、`rubeus`（Windows 二进制）、`mimikatz`（Windows 二进制）、`responder`、`mitm6`、`ntlmrelayx` | AD 路径、AD CS、Kerberos、NTLM relay、凭据 |
| 横向 | `evil-winrm`、`wmiexec`、`psexec`、`sshpass`、`socat` | 远程执行 |
| 隧道 | `chisel`、`ligolo-ng`、`proxychains4`、`sshuttle`、`frp` | 内网 pivot |
| 提权 | `linpeas`、`LinEnum`、`pspy`、`deepce`、`winPEAS`、`PowerUp`、`PrivescCheck`、`linux-exploit-suggester`、`windows-exploit-suggester` | Linux/Windows 本地提权 |
| 会话/凭证 | `metasploit` sessions、`sliver`/`havoc`/`mythic`（C2，下一步） | 持久控制、loot、横向 |

### P2：云/K8s/DB/C2/无线/移动/OSINT（按需）

| 类别 | 工具 |
|---|---|
| 云 | `awscli`、`azure-cli`、`gcloud`、`pacu`、`scoutsuite`、`prowler`、`cloudmapper` |
| K8s/容器 | `kubectl`、`helm`、`kube-hunter`、`kube-bench`、`trivy`、`kubeaudit`、`peirates` |
| 数据库 | `sqlmap`、`odat`、`redis-cli`、`psql`、`mysql`、`sqlcmd`、`mongosh`、`nosqlmap` |
| C2 | `sliver`、`havoc`、`mythic`、`msfvenom`、`donut`、`mangle` |
| 无线 | `aircrack-ng`、`hcxdumptool`、`hcxtools`、`bettercap`、`kismet`、`bluetoothctl`、`ubertooth` |
| 移动 | `frida`（已有）、`objection`、`apktool`、`jadx`、`mobsf`、`adb`（已有） |
| 二进制/RE | `ghidra`（已有）、`radare2`、`rizin`、`gdb`、`pwndbg`、`binwalk`、`checksec`、`ropgadget`、`ropper`、`angr`、`pwntools` |
| OSINT | `theharvester`、`spiderfoot`、`recon-ng`、`sherlock`、`holehe`、`gitleaks`、`trufflehog` |

### P3：可选/按项目装

- `openvas`/`gvm`（重型网络漏扫）
- `nessus`（商业）
- `burp suite`/`caido`（手工 Web）
- `cobalt strike`（商业 C2）
- `maltego`（商业 OSINT）

---

## 5. 不是“装工具”就行：还要补的 6 个机制

### 5.1 全量 worker 镜像

- 现在：`Dockerfile.worker` 只有 ~10 个工具，`nmap` 还是 shim。
- 改法：新增 `Dockerfile.worker-full`，基于 Kali/Debian + `kali-linux-headless`；设置 `ARTEX_WORKER_IMAGE=artex-worker-full:local`（`sandbox/types.go:18` 已支持）。
- 注意：worker 默认 `cap_drop ALL`，raw socket（SYN/UDP/ARP/Responder）仍不行；需要单独的特权 toolbox 或 `ARTEX_SANDBOX=off`。

### 5.2 工具网关（MCP sidecar）

- 不要把 150 个工具全塞进 worker：镜像会巨大、依赖冲突、启动慢。
- 更优：把 **HexStrike AI**（150+ 工具 MCP server）或自建 Kali toolbox 作为独立容器/HTTP MCP，挂到任务网络；ARTEX 通过 `mcp` 工具调用。
- 好处：工具升级独立、worker 保持轻量、不同任务可挂不同工具集。

### 5.3 输出解析器

- 现在：`ingest_scan_output` 只支持 4 种格式（`agent/scan_ingest.go`）。
- 要补：`sqlmap`、`hydra`、`impacket`、`netexec`、`certipy`、`bloodhound`、`metasploit`、`trivy`、`prowler`、`kube-hunter` 的 JSON/XML 解析。
- 目标：工具输出 → `assets` / `findings` / `credentials` / `sessions`，而不是一段文本 fact。

### 5.4 Session / Loot / Pivot 模型

- 现在：`shell_open` 是单次 PTY，不是可接管的 session。
- 要补：
  - `sessions` 表：host、protocol、user、privilege、tool、status、last_seen。
  - `loot` 表：hash、ticket、key、cookie、token、certificate、source、host。
  - `pivots` 表：from_host、to_host、method、proxy/port。
  - 工具：`session_open/list/exec/close`、`loot_add/list`、`pivot_add/list`。
- 这是从“Web 扫描器”到“红队平台”的分水岭。

### 5.5 攻击状态图

- 现在：exploration graph 记录“试过什么”，不是“我现在有什么”。
- 要补：host/user/privilege/session/capability 节点与边；能和现有 exploration graph 通过 anchors 关联。
- 参考：RedAmon 的 EvoGraph、PentAGI 的 Graphiti、Dark-Moon 的 attack-path graph。
- 最小实现：在现有 `exploration_nodes` 里加 `subtype=capability` 已经有了；再补 `host`/`user`/`privilege`/`session` 节点和 `enables` 边即可。

### 5.6 Planner 持久化 + 通用攻击树

- 现在：planner 每轮新 session，todo 在内存；只有 8 条固定 chain 规则。
- 要补：
  - `planner_sessions` / `planner_todos` 落库，重启恢复。
  - AND/OR 攻击树 + precondition/effect 模型；至少把 `chain_perceptor` 从 8 条规则升级为可配置规则库。
  - 每轮 intent 上限从 4 提高（或动态），支持更多并行探索。
  - ATT&CK/WSTG coverage matrix，替代“资产百分比”。

---

## 6. 三条落地路线

### 路线 A：最快见效（1 天）

```bash
# 在隔离的 Kali VM / 专用主机上运行 ARTEX
ARTEX_SANDBOX=off
```

- 用面板镜像的全套工具（nuclei/sqlmap/httpx/subfinder/katana/dalfox/bbot/nmap/hashcat/hydra/john/impacket 库/arp-scan/...）。
- 优点：零代码，立刻从 ~10 个工具变 ~20+。
- 缺点：失去容器隔离；不建议对不可信目标长期使用。

### 路线 B：最平衡（1–2 周）

- 新增 `Dockerfile.worker-full`（Kali headless + P0 工具）。
- `ARTEX_WORKER_IMAGE=artex-worker-full:local`。
- 保留 sandbox；用 `proxychains4` 让 TCP 工具走 egress proxy。
- 优点：隔离 + 工具全；缺点：raw socket 工具仍受限。

### 路线 C：最强（2–4 周）

- 独立 “Kali toolbox” 容器：`network_mode: host` + `cap_add: NET_RAW, NET_ADMIN`，装 Metasploit/Impacket/BloodHound/Certipy/Responder/chisel/ligolo。
- 暴露 HTTP MCP（HexStrike 或自建）给 ARTEX；ARTEX 只做规划/证据/图。
- 优点：raw socket/AD/Responder 全可用；缺点：需要维护两套容器，网络边界要自己管。

---

## 7. 建议顺序

| 阶段 | 时间 | 做什么 | 得到什么 |
|---|---|---|---|
| 1 | 1 天 | `ARTEX_SANDBOX=off` 跑一次完整 Web/API 目标 | 验证“脑子”是否够用 |
| 2 | 1–2 周 | `Dockerfile.worker-full` + P0 工具 | 默认 worker 从 10 → 100+ 工具 |
| 3 | 2–4 周 | Metasploit + Impacket + BloodHound/Certipy + chisel/ligolo + session/loot/pivot | 能打内网/AD，能接管 shell |
| 4 | 1–2 月 | 输出解析器 + 攻击状态图 + planner 持久化 | 多步链可记忆、可回溯、可复现 |
| 5 | 2–4 月 | 云/K8s/DB/C2/无线/移动/RE 按需 | 真正“全面” |

---

## 8. 不该做的事

1. **不要把 150+ 工具全塞进默认 worker**：镜像 10GB+、依赖冲突、每任务启动慢；用 toolbox/MCP 网关。
2. **不要长期 `ARTEX_SANDBOX=off` 打不可信目标**：面板进程持有 DB/LLM key/全部数据；自用实验室可以，生产/客户环境不行。
3. **不要先补商业化层**：engagement/RBAC/报告签核对自用没有战斗力收益。
4. **不要只装工具不改 prompt/skills**：模型不知道怎么用，装了也白装。
5. **不要用“资产覆盖率”骗自己**：没有 ATT&CK/WSTG 用例矩阵，覆盖率高不代表打得多。

---

## 9. 参考项目

- ARTEX: https://github.com/BaaRai/ARTEX
- Strix: https://github.com/usestrix/strix
- PentAGI: https://github.com/vxcontrol/pentagi
- RedAmon: https://github.com/samugit83/redamon
- Dark-Moon: https://github.com/ASCIT31/Dark-Moon
- HexStrike AI: https://github.com/0x4m4/hexstrike-ai
- PentestGPT: https://github.com/GreyDGL/PentestGPT
- CAI（已归档，仅供参考）: https://github.com/aliasrobotics/cai
