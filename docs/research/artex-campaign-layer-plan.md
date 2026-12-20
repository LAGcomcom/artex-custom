# ARTEX 战役层（Campaign Layer）源码落地方案

> 目标：把 ARTEX 从「按事实反应」升级为「按目标规划一场入侵」。
> 结论：**不再加技能，按「证明 → 状态 → 路径 → 阶段 → 身份矩阵 → 后渗透」六步加。前两步是核心。**
> 对应上一轮判断：ARTEX 的上半场（怎么想一个洞）成熟，下半场（怎么想一场入侵）空白。

---

## 0. 设计原则

1. **只加状态和关系，不加更多工具。** 工具已经够用；缺的是「我现在拥有什么、下一步缺什么」。
2. **单一事实源。** 所有状态落 PostgreSQL；prompt 只是视图。计划不能放在 planner 的 session 内存里，否则跨轮/重启就丢。
3. **每步可独立上线、可回退。** 先只读后写入，先单任务后全局。
4. **先补认识论漏洞。** 现有 `prove_goal` 的 fact 通道可被任意 12 字符 quote 满足（见 artex-gap-analysis P0-2）；如果「目标达成」可以被自证，后面所有战略层都是假的。

---

## 1. 第 0 步：补证明漏洞（P0，必须先做）

### 改动

- `prove_goal` 对非 HTTP goal 只接受两类证据：
  1. `record_capability` 产生的 `verified=true` 的 capability（holder/verb/object 三要素齐全，且有 proving finding/fact/traffic）；
  2. operator 的明确确认（main agent 的 `operator_confirm_goal`，写 activity 审计）。
- 普通 fact 的 `summary` 不再能证明 goal；fact 只能作为 capability 的 proving_id。
- 对 HTTP goal，维持现有 bound traffic 校验，但增加「quote 必须出现在响应体且请求 host 与 goal 资产 host 一致」的硬校验。

### 文件

- `agent/tools.go`：`proveGoal` 的证据分支
- `agent/capability.go`：capability 的 verified 规则
- `agent/tools_test.go` / `agent/p43_proof_gate_test.go`：补负向用例

### 完成后作用

目标状态可信。后面 attack path 的 achieved/failed 判断才有意义。

---

## 2. 第 1 步：Attack State（第三张图）

### 2.1 概念

现在有两张图：

- **资产图**：世界上有什么（company → domain → subdomain → service → endpoint）
- **探索图**：我们试过什么、知道什么（goal / intent / fact / finding / hint）

新增第三张：

- **控制图（Attack State）**：我们现在拥有什么（host / service / identity / credential / session / privilege / pivot）

这不是资产图的重复：资产图是「目标有什么」，控制图是「我们拿到了什么」。没有这张图，planner 永远只能从「试过什么」推，不能从「拥有什么」推。

### 2.2 SQL（`db/migrations/0040_attack_state.sql`）

```sql
CREATE TABLE IF NOT EXISTS attack_entities (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN (
                       'host','service','identity','credential','session','privilege','pivot','cloud_role')),
    entity_key       TEXT NOT NULL,
    label            TEXT NOT NULL DEFAULT '',
    asset_id         BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    credential_id    BIGINT REFERENCES task_credentials(id) ON DELETE SET NULL,
    props            JSONB NOT NULL DEFAULT '{}',
    confidence       TEXT NOT NULL DEFAULT 'observed'
                     CHECK (confidence IN ('observed','inferred')),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    first_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, entity_key)
);
CREATE INDEX IF NOT EXISTS idx_attack_entities_task ON attack_entities(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_attack_entities_asset ON attack_entities(asset_id) WHERE asset_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS attack_edges (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_id           BIGINT NOT NULL REFERENCES attack_entities(id) ON DELETE CASCADE,
    dst_id           BIGINT NOT NULL REFERENCES attack_entities(id) ON DELETE CASCADE,
    rel              TEXT NOT NULL CHECK (rel IN (
                       'runs_on','has_service','authenticates_as','has_session',
                       'holds_privilege','pivots_to','member_of','trusts',
                       'reachable_from','exploits')),
    props            JSONB NOT NULL DEFAULT '{}',
    confidence       TEXT NOT NULL DEFAULT 'observed'
                     CHECK (confidence IN ('observed','inferred')),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    UNIQUE (task_id, src_id, rel, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_attack_edges_src ON attack_edges(task_id, src_id);
CREATE INDEX IF NOT EXISTS idx_attack_edges_dst ON attack_edges(task_id, dst_id);
```

同时 `db/schema.sql` 同步。

### 2.3 实体 key 规范（必须统一，否则无法去重）

| kind | entity_key | 例子 |
|---|---|---|
| host | `host:<ip 或小写主机名>` | `host:10.0.0.5` |
| service | `svc:<host>:<port>/<proto>` | `svc:10.0.0.5:445/tcp` |
| identity | `id:<domain>\\<user>` | `id:corp\\svc_sql` |
| credential | `cred:<task_credentials.id>` | `cred:7` |
| session | `sess:<proto>:<host>:<identity>` | `sess:smb:10.0.0.5:svc_sql` |
| privilege | `priv:<host>:<verb>:<holder>` | `priv:10.0.0.5:local_admin:svc_sql` |
| pivot | `pivot:<from_host>-><cidr>` | `pivot:10.0.0.5->10.0.1.0/24` |

规则：host 一律小写；IP 用规范形式；Windows 域用户用 `domain\\user`；不把明文密码放进任何 key/props。

### 2.4 Go API（`db/attackstate.go`）

```go
type AttackEntity struct {
    ID, TaskID int64
    Kind, Key, Label string
    AssetID, CredentialID *int64
    Props map[string]any
    Confidence string
    EvidenceNodeID *int64
}
type AttackEdge struct { ID, TaskID, SrcID, DstID int64; Rel string; Props map[string]any; Confidence string; EvidenceNodeID *int64 }

type AttackOverview struct {
    Hosts []map[string]any
    Services []map[string]any
    Identities []map[string]any
    Credentials []map[string]any  // 不含 secret
    Sessions []map[string]any
    Privileges []map[string]any
    Pivots []map[string]any
    Edges []map[string]any
}

func (d *DB) AttackState(taskID int64) *AttackStore
func (s *AttackStore) UpsertEntities(ctx context.Context, es []AttackEntity) error
func (s *AttackStore) UpsertEdges(ctx context.Context, es []AttackEdge) error
func (s *AttackStore) Overview(ctx context.Context, depth int) (*AttackOverview, error)
func (s *AttackStore) ByHost(ctx context.Context, host string) ([]AttackEntity, []AttackEdge, error)
```

### 2.5 Tools（`agent/state_tools.go`）

`state_query`

```json
{
  "kind": "host|service|identity|credential|session|privilege|pivot|all",
  "host": "10.0.0.5",
  "depth": 2
}
```

`state_update`

```json
{
  "action": "upsert",
  "entities": [
    {"kind":"host","key":"host:10.0.0.5","label":"DC01","asset_id":42},
    {"kind":"credential","key":"cred:7","credential_id":7,"props":{"type":"ntlm","username":"svc_sql","verified":true}}
  ],
  "edges": [
    {"src":"cred:7","rel":"has_session","dst":"host:10.0.0.5","evidence_node_id":123}
  ]
}
```

约束：

- `asset_id` 必须在 task scope 内（复用 `GetByIDsInScope`）；
- `credential_id` 必须属于该 task；
- `confidence=observed` 必须有 `evidence_node_id` 或 `traffic_ref`，否则降为 `inferred`；
- 未知 kind/rel 直接拒绝；
- `props` 不接受 `password/secret/token` 等字段，凭据明文只走 `task_credentials`。

`credential_material`（可选，worker-only）

- 入参 `credential_id`；返回解密后的 secret；
- 每次调用写一条 activity（谁、哪个任务、哪个 credential）；
- 只在 worker 执行 task 且 credential.task_id 匹配时可用。

注册：

- worker：`state_query`、`state_update`、`credential_material`
- planner：`state_query`
- main agent：`state_query`

### 2.6 prompt 注入

`agent/tools.go` 的 `overviewTaskFields` 增加：

```go
if st := t.attackStateOverview(ctx); st != nil {
    out["attack_state"] = st
    out["attack_state_note"] = "what you currently own, not what you tried. Use state_update after obtaining a session/credential/privilege."
}
```

`agent/task_brief.go` 增加 `AttackState` 字段（精简版：hosts/services/identities/credentials/sessions/privileges 计数 + 最近变化）。

worker prompt 增加一段：

> Before touching a host, call state_query to see what you already own there. After obtaining a session, credential, or privilege, call state_update immediately — a capability that is not in the attack state does not exist for the planner.

planner prompt 的 Decision flow 第 1 步改为：

> Read attack_state first: what do we own? Then derive the next move from what we own, not only from what we tried.

### 2.7 chain_perceptor 升级

现有 8 条规则只看 facts/findings。增加基于 attack state 的规则：

| rule | 条件 | next_action |
|---|---|---|
| `credential_reuse` | 有 credential + 目标 host 有 smb/ssh/winrm 服务 | 用该凭据尝试登录，验证权限 |
| `post_exploitation_ready` | 有 session + 该 identity 对 host 有 admin_of | 抓取本地凭据/哈希，更新 attack state |
| `domain_escalation` | 有 domain identity + trusts/member_of 边 | 枚举域内高价值对象，找提权路径 |
| `pivot_scan` | 有 pivot 边指向新 CIDR | 对新网段做存活/端口发现 |

每条规则输出 preconditions + next_action + evidence ids，不进模型上下文之外做决定。

### 2.8 验收

- 单测：key 规范化、scope 校验、secret 拒绝、credential 归属。
- 集成：一个带两个账号的 Web 靶场，worker 注册第二个账号并登录，`state_update` 写入 identity/session；planner 下一轮 overview 看到它；BOLA intent 能引用该 session。
- 安全：任何 prompt/trace/日志中不出现 secret 明文。

### 2.9 完成后作用

- planner 第一次能回答「我现在有什么」；
- 不再重复验证已有的 session/credential；
- chain_perceptor 的规则有实体可挂，不再只是文字建议；
- 为 attack path 提供状态基座。

---

## 3. 第 2 步：Attack Path（战役层）

### 3.1 表（`db/migrations/0041_attack_paths.sql`）

```sql
CREATE TABLE IF NOT EXISTS attack_paths (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    goal_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    objective   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','achieved','abandoned')),
    priority    INT NOT NULL DEFAULT 0,
    created_by  TEXT NOT NULL DEFAULT 'strategist' CHECK (created_by IN ('strategist','planner','operator')),
    confidence  TEXT NOT NULL DEFAULT 'inferred' CHECK (confidence IN ('observed','inferred')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attack_paths_task ON attack_paths(task_id, status);

CREATE TABLE IF NOT EXISTS attack_steps (
    id               BIGSERIAL PRIMARY KEY,
    path_id          BIGINT NOT NULL REFERENCES attack_paths(id) ON DELETE CASCADE,
    seq              INT NOT NULL,
    title            TEXT NOT NULL,
    action           TEXT NOT NULL,
    preconditions    JSONB NOT NULL DEFAULT '[]',
    effects          JSONB NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','ready','running','done','failed','skipped')),
    intent_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes            TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (path_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_attack_steps_path ON attack_steps(path_id, seq);
```

### 3.2 谓词求值（`agent/pathpred.go`）

preconditions/effects 是 JSON 数组，支持白名单谓词：

```json
[
  {"has_entity": {"kind": "credential", "key": "cred:7"}},
  {"has_service": {"host": "10.0.0.5", "port": 445}},
  {"has_session": {"host": "10.0.0.5"}},
  {"has_privilege": {"host": "10.0.0.5", "verb": "local_admin"}},
  {"has_finding": {"vulnclass": "ssrf"}},
  {"goal_open": {}}
]
```

```go
type Predicate map[string]any
func EvalPredicates(state *db.AttackOverview, preds []Predicate) (ok bool, missing []string)
```

未知谓词返回 false 并把「unknown predicate」写进 missing，不静默通过。

### 3.3 Strategist（`agent/strategist.go`）

新增一个一次性角色，不是常驻 agent：

- **触发**：任务创建后（goals/scope 已就绪）、新增 goal、operator 要求重新规划。
- **输入**：goal、constraints、scope、asset overview、最近 facts（精简）、可用技能名（不加载正文）、attack state（初始为空）。
- **输出**：调用 `create_attack_path`，1–3 条路径，每条 2–6 步。

提示词核心：

> Think like a campaign planner, not a scanner. Start from the objective and work backwards: to achieve X, what must be true? To make that true, what must we obtain first? Produce 1–3 candidate paths with different mechanisms. The first step must be executable with current knowledge; later steps may be hypotheses. Prefer paths that reuse capabilities we already hold. Every step needs concrete action + expected effects. Never invent assets or tools outside scope/catalog.

### 3.4 Planner 职责

planner prompt 增加：

- 每轮先读 `attack_paths`（含每步 status / missing preconditions）；
- 对每条 active path，找 **最早的 ready step**，为它发一个 intent；
- 如果某步 preconditions 未满足，只发「产生该 precondition 的那一步」的 intent；
- **不允许跳过前序步骤**（step N+1 不得在 step N done 前 dispatch）；
- 每轮根据 attack_state 重新评估：effects 已出现 → step done；证据反驳 → failed；路径目标被 prove_goal → achieved。

工具：

- `create_attack_path`（strategist/planner）
- `update_attack_step`（planner：status/notes/intent_id）
- `list_attack_paths`（all）

`add_intent` 增加可选 `path_id`/`step_id`，用于把 intent 挂到路径上。

### 3.5 与现有 TodoWrite 的关系

- 跨轮、跨 worker 的串行链：一律用 attack_steps，DB 持久化；
- TodoWrite 只保留给单轮内部的临时清单；
- 这样 planner 每轮新 session、任务重启都不会丢链。

### 3.6 验收

- CTF 场景：3 步链（例如 SSRF → 内网 admin → 凭据 → 登录）。strategist 必须生成 3 步；step 2 不能在 step 1 完成前被 dispatch；step 1 完成后下一轮 dispatch step 2；最终 goal 只能由 finding/capability 证明。
- 重启测试：planner 重启后路径与步骤状态仍在。
- 负向测试：precondition 永远不满足时，路径应被 abandoned 并写 reason，而不是无限重试。

### 3.7 完成后作用

- 从「反应式」变成「目标反推」；
- 多步链有持久状态，不再靠提示词记忆；
- planner 每轮知道「下一步缺什么」，而不是「还能试什么」；
- 这是「入侵思路」真正的分水岭。

---

## 4. 第 3 步：Phase（派生视图，不建状态机）

### 4.1 设计

不建 `task_phases` 表。phase 由 attack state + findings + goals 计算：

| 条件 | phase |
|---|---|
| 无 host/service | recon |
| 有 host/service，无 endpoint/param | surface |
| 有 endpoint/param，无 confirmed finding/capability | vuln |
| 有 finding/capability，无 session/privilege | exploit |
| 有 session/privilege，goal 未 met | post |
| 所有 goal met | report |

`agent/phase.go`：

```go
func DerivePhase(state *db.AttackOverview, findings, goals []*db.Node) Phase
func (t *ToolSet) phaseOverview(ctx context.Context) map[string]any
```

planner overview 增加：

```json
{
  "phase": {
    "current": "vuln",
    "next": "exploit",
    "gaps": ["no verified capability held", "3 high findings unproven"]
  }
}
```

### 4.2 门禁

- 只做提示，不硬阻塞（真实项目会跳阶段）；
- `report` 阶段是唯一硬锁：所有 finding 必须有 report 才能结案；
- `add_intent` 写 phase 标签，planner 可看到「这个 intent 属于哪个阶段」。

### 4.3 完成后作用

- 不需要手工维护阶段表，phase 永远和实际状态一致；
- planner 能看到「离下一阶段还差什么」；
- 报告/交付有明确入口。

---

## 5. 第 4 步：身份/权限矩阵（Web/API 的主战场）

### 5.1 扩展 task_credentials

```sql
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS credential_type TEXT NOT NULL DEFAULT 'password';
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL;
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS privilege TEXT NOT NULL DEFAULT '';
```

### 5.2 authz_matrix 表

```sql
CREATE TABLE IF NOT EXISTS authz_matrix (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    identity_entity_id BIGINT NOT NULL REFERENCES attack_entities(id) ON DELETE CASCADE,
    asset_id           BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    method             TEXT NOT NULL,
    path_pattern       TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'unknown'
                       CHECK (status IN ('allow','deny','unknown')),
    expected_role      TEXT NOT NULL DEFAULT '',
    observed_role      TEXT NOT NULL DEFAULT '',
    traffic_ref        TEXT NOT NULL DEFAULT '',
    evidence_node_id   BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, identity_entity_id, asset_id, method, path_pattern)
);
```

### 5.3 工具行为

- `authz_diff` 每次执行后自动写两行（identity_a / identity_b）到 authz_matrix，verdict 为 different 时把 status 标成 `allow/deny` 候选并提示人工确认；
- 新增 `authz_matrix_query`：按 asset/role 查已测/未测组合；
- planner overview 增加 `authz_coverage: {pairs_tested, untested, high_value_untested}`。

### 5.4 完成后作用

- BOLA/BFLA 从「手工填两个 Cookie」变成「身份 × 接口 × 方法」的可查询矩阵；
- 越权覆盖率可度量，不再靠 planner 拍脑袋；
- 与 attack state 的 identity/session 直接打通。

---

## 6. 第 5 步：后渗透（条件触发，不要先做）

只在 scope 包含 host/IP 或任务类型为内网/AD 时启用：

- 技能：`linux-privesc`、`windows-privesc`、`ad-enum`、`adcs`、`kerberos`、`lateral-movement`、`tunneling`；
- 工具镜像：netexec、impacket、certipy、bloodhound-python、chisel/ligolo；
- attack state 已支持 session/privilege/pivot，这些工具直接往里写；
- 不做 C2/勒索/持久化全家桶——那会改变产品定位和风险面。

### 完成后作用

从「证明能进」到「真正在里面活动」。这是另一个产品阶段，不建议和战役层一起上。

---

## 7. 顺序、工作量与作用

| 步骤 | 内容 | 工作量 | 完成后作用 |
|---|---|---|---|
| 0 | prove_goal 证明加固 | 2–4h | 目标可信，后面才不是沙上建塔 |
| 1 | Attack State 第三张图 + state tools | 2–3d | 知道「我现在拥有什么」 |
| 2 | Attack Path + Strategist | 3–5d | 知道「下一步打哪」，多步链不丢 |
| 3 | 派生 Phase + 门禁提示 | 0.5–1d | 知道「现在到哪、离下一阶段差什么」 |
| 4 | 身份/权限矩阵 | 2–3d | 越权测试可度量 |
| 5 | 后渗透技能与工具链 | 1–2w | 真正打进内网 |

**MVP（3 天内）**：0 + 1 + 单路径线性 attack_steps（不做多路径/复杂谓词）+ planner block。仅这一步就能把行为从「反应式」变成「目标导向」。

---

## 8. 不要做什么

- **不要新增独立的 campaign agent 常驻上下文**：它会和主图漂移；Strategist 只写路径，planner 每轮读。
- **不要把 Phase 做成硬门禁**：真实项目会跳阶段；用派生视图 + 提示，report 才硬锁。
- **不要在 attack_entities.props 存明文密码**：credential 只存 id，secret 走 task_credentials 加密字段。
- **不要先加更多技能**：技能是战术，路径是战略；没有状态，技能越多越乱。
- **不要一开始就做 AD/后渗透**：先把 Web/API 的「状态 → 路径」跑通，再扩内网。

---

## 9. 验收场景（端到端）

1. **Web 双账号 BOLA**：worker 注册账号 B → state_update 写 identity/session → planner 看到 → authz_diff 写矩阵 → finding 证明越权。
2. **三步链**：SSRF 打内网 → 拿内网 admin → 用凭据登录 → goal 达成。strategist 生成 3 步；planner 严格按序 dispatch；重启后继续。
3. **负向**：某路径 precondition 永远不满足 → path abandoned，planner 不再重复派发。
4. **证明漏洞回归**：普通 fact summary 不能 prove_goal；只有 verified capability/finding/operator confirm 可以。
