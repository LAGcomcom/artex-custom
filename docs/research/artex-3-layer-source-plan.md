# ARTEX 三层补强源码方案

> 目标：把 ARTEX 从「planner 发 intent、通用 worker 执行」升级为「技能可调度、阶段有门禁、攻击状态可查询」的渗透执行系统。
> 范围：只改源码层，不新增外部 CLI，不把 150 个工具塞进 worker。
> 对应上一轮结论：技能路由层、阶段门禁层、攻击状态层。

---

## 0. 总览

三层不是三个独立功能，而是一条链：

~~~text
intent 产生
  → Skill Router 按 intent/资产/阶段选技能并注入 worker
  → Phase Engine 限制 intent 属于当前阶段，阶段推进有 gate
  → Attack State 记录 host/service/identity/credential/session/privilege
  → Planner 下一轮读 phase + attack state，而不是只读“试过什么”
~~~

推荐落地顺序：

1. **Skill Router**（改动最小，先解决“有技能不用”）
2. **Phase Engine**（把 intent 队列变成阶段机）
3. **Attack State**（让 planner 知道“现在有什么”）

---

## 1. Skill Router 层

### 1.1 现状

- agent/deferred.go:40-75 只把可见技能名拼进 system prompt，完整描述留在 Skill 工具里。
- 代码注释记录过：36 个技能、485 条 trace、Skill 调用 0 次。
- 没有“按 intent 自动选技能”的代码；Skill 是否调用完全靠模型自觉。
- 技能文件只有 name/description，缺少 phase、适用技术、所需工具、产出类型、成功判据。

### 1.2 技能元数据

在现有 SKILL.md frontmatter 上增加可选字段（Norma 不认识也没关系，ARTEX 自己解析）：

~~~yaml
---
name: api-security
description: "REST/GraphQL/WebSocket/SOAP API security testing"
phase: [vuln, exploit]
applies_to:
  kinds: [endpoint, service]
  technologies: [rest, graphql, websocket, soap]
  keywords: [bola, idor, bfla, jwt, oauth, mass-assignment]
requires_tools: [http_request, authz_diff, param_probe]
produces: [finding, fact]
success_check: "second identity/role proves the boundary is real"
---
~~~

新增 agent/skillmeta.go：

~~~go
type SkillMeta struct {
    Name          string
    Description   string
    Phase         []string
    AppliesTo     struct {
        Kinds        []string
        Technologies []string
        Keywords     []string
    }
    RequiresTools []string
    Produces      []string
    SuccessCheck  string
    Body          string // SKILL.md 正文，供选中的技能注入
}

func LoadSkillMeta(root string) (map[string]SkillMeta, error)
~~~

解析逻辑：

- 遍历 skills/*/SKILL.md；
- 用 gopkg.in/yaml.v3 解析 frontmatter；
- 正文保留为 Body；
- 解析失败只跳过该技能，不阻塞启动。

### 1.3 SkillRouter

新增 agent/skillrouter.go：

~~~go
type SkillQuery struct {
    Phase        string
    IntentText   string
    AssetKinds   []string
    Technologies []string
    Available    map[string]bool // 当前 worker 可用工具名
}

type SkillMatch struct {
    Meta   SkillMeta
    Score  float64
    Reason string
}

type SkillRouter struct {
    metas []SkillMeta
}

func NewSkillRouter(metas []SkillMeta) *SkillRouter
func (r *SkillRouter) Rank(q SkillQuery, k int) []SkillMatch
func RenderSkillBlock(matches []SkillMatch, fullTop1 bool) string
~~~

排序建议：

1. **硬过滤**：
   - phase 不含当前 phase 的排除；
   - requires_tools 里有当前不可用工具的排除（可用工具集合由 worker 的 ToolSet 提供）；
2. **评分**：
   - intent 文本 + 资产类型 + 技术栈做 tokenize；
   - 对 name + description + keywords + technologies 做 BM25（可直接复用 agent/toolrag.go 的 tokenize 和同一套 BM25 公式）；
   - 命中 applies_to.kinds +2，命中 technologies +3，phase 完全匹配 +2；
3. **Top-K**：默认 3；低于阈值返回 0 个，交给阶段默认技能包；
4. **注入**：
   - Top1 注入完整 Body（超过 12 KB 则截断到前 120 行，并提示可继续用 Skill 工具加载全文）；
   - Top2–3 只注入一行描述 + Skill 调用提示。

### 1.4 接线点

| 文件 | 改动 |
|---|---|
| agent/skillmeta.go | 新增：解析 frontmatter |
| agent/skillrouter.go | 新增：Rank / RenderSkillBlock |
| agent/deferred.go | SkillIndexBlock 改为 name + 单行 description，不再只列名字 |
| agent/worker.go | Worker 增加 skillSelector 字段和 SetSkillSelector；execute 在 renderIntentTask 后追加技能块 |
| server/assembly.go | 构建 SkillRouter（只含当前 agent 可见技能）；把可见技能名/元数据放进 DeferredInfo |
| server/task_llm.go | wk.SetSkillSelector(s.selectSkillsForWorker) |
| db/db.go | 默认可见技能继续扩充，但不再作为核心手段 |
| server/skill_usage.go | 记录 selected_by=router|manual、匹配的 intent id，便于后续评估 |

agent/worker.go 具体插入位置：在 dynamicTail += renderIntentTask(intent) 之后、assembleWorkerSystem 之前：

~~~go
if block := w.selectSkills(ctx, taskID, intent, as); block != "" {
    dynamicTail += "\n\n" + block
}
~~~

Worker.selectSkills 逻辑：

1. 从 intent.Payload 取 summary；
2. 从 as 取 intent 锚定资产的 type/technologies；
3. 从 ToolSet.WorkerTools() 取可用工具名；
4. 调 SkillRouter.Rank；
5. 返回 RenderSkillBlock。

### 1.5 验收

- 单测：intent 含 BOLA/IDOR 时 Top1 必须是 api-security；
- intent 含 AD CS/ESC1 时 Top1 必须是 ad-windows（新增技能后）；
- 无匹配技能时返回空，不阻塞 worker；
- 同一 intent 的 system prompt 中出现技能正文，且 Skill 工具仍可调用；
- 现有 skill_index_test.go、deferred_test.go 全绿。

---

## 2. Phase Engine 层

### 2.1 状态模型

固定六阶段（可按任务模板裁剪）：

~~~text
recon → surface → vuln → exploit → post → report
~~~

- recon：资产/子域/端口/服务/技术栈；
- surface：URL/接口/参数/入口/认证面；
- vuln：漏洞类探测与可复现候选；
- exploit：利用链、影响证明、后渗透前置；
- post：提权/凭据/横向/隧道/C2；无 foothold 可 skip；
- report：finding 报告、复测、交付。

每个任务同时只有一个 active 阶段；intent 必须属于 active/允许的阶段。

### 2.2 SQL

新增 db/migrations/0040_phase_attack_state.sql，并同步 db/schema.sql：

~~~sql
CREATE TABLE IF NOT EXISTS task_phases (
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    phase        TEXT NOT NULL CHECK (phase IN ('recon','surface','vuln','exploit','post','report')),
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','active','done','skipped')),
    gate         JSONB NOT NULL DEFAULT '{}',
    evidence     JSONB NOT NULL DEFAULT '[]',
    skip_reason  TEXT NOT NULL DEFAULT '',
    entered_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, phase)
);

-- 每个 task 只能有一个 active 阶段
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_phase_active
    ON task_phases(task_id) WHERE status = 'active';

ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS phase TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_expnodes_phase
    ON exploration_nodes(exploration_id, phase, kind);
~~~

### 2.3 DB API

新增 db/phases.go：

~~~go
type TaskPhase struct {
    TaskID      int64
    Phase       string
    Status      string
    Gate        map[string]any
    Evidence    []int64
    SkipReason  string
    EnteredAt   *time.Time
    CompletedAt *time.Time
}

func (d *DB) SeedTaskPhases(taskID int64, phases []string) error
func (d *DB) TaskPhases(taskID int64) ([]TaskPhase, error)
func (d *DB) CurrentTaskPhase(taskID int64) (*TaskPhase, error)
func (d *DB) AdvanceTaskPhase(taskID int64, from, to string, evidence []int64) error
func (d *DB) SkipTaskPhase(taskID int64, phase, reason string) error
~~~

db.CreateTaskWithOptions 在同一个事务里插入 6 行 task_phases，recon 置为 active，其余 pending。

### 2.4 phase_control 工具

新增 agent/phase_tools.go：

~~~go
func (t *ToolSet) PhaseControl() actool.CoreTool
~~~

输入：

~~~json
{
  "action": "advance|skip|reopen",
  "phase": "surface",
  "evidence": [123, 456],
  "reason": "no foothold; operator approved skip"
}
~~~

行为：

- advance：校验当前 active 阶段 == from，调 phaseGate 检查 evidence；通过后当前阶段 done，下一阶段 active；
- skip：只允许 post 或 operator 显式授权；写入 skip_reason；
- reopen：把已完成阶段改回 active，必须给 reason 和 evidence；
- 每次调用写一条 record_fact，保证审计轨迹。

注册：

- PlannerTools() 加 t.PhaseControl()；
- MainAgentTools() 加，供人工操作；
- WorkerTools() 不加（worker 不能自己推进阶段）。

### 2.5 add_intent 的 phase 约束

agent/tools.go 的 intentItem 增加：

~~~go
Phase string // json:"phase"
~~~

addOneIntent 中：

1. 读当前 active phase；
2. it.Phase == "" 时默认当前 phase；
3. it.Phase != current 时直接拒绝，错误信息给出当前阶段和允许阶段；
4. payload 写入 phase；
5. AddIntent 时把 phase 落到 exploration_nodes.phase（需要给 AddNode/SQL 增加字段）。

Planner prompt 的 graph_overview 增加：

~~~json
{
  "phase": {
    "current": "vuln",
    "status": "active",
    "next": "exploit",
    "gate": {"required": ["coverage_ledger"], "satisfied": false},
    "history": ["recon:done", "surface:done", "vuln:active"]
  }
}
~~~

### 2.6 阶段门禁

新增 agent/phase_gate.go，每个阶段一个纯函数：

~~~go
type PhaseGate func(ctx context.Context, t *ToolSet) (ok bool, evidence []int64, missing []string)
~~~

建议初始规则：

| 阶段 | 进入下一阶段的条件 |
|---|---|
| recon | 有至少 1 个 scope 资产；或 record_coverage 的 recon artifact 完整 |
| surface | discovery_gate 的五项 artifact 齐全（wordlist_run / nested_paths / parameters_tested / method_matrix / static_docs_js_reviewed） |
| vuln | coverage_ledger 覆盖当前任务 risk class 的最低集合；或所有资产都有“无测试面”的负向 fact |
| exploit | 所有 high/critical 候选都有 finding 或带证据的负向 fact；至少一条 PoC 可重放 |
| post | capabilities_held 非空；无 foothold 时允许 skip + operator reason |
| report | 所有 finding 有 report 且 report_state != pending；retest 不强制 |

这些规则都可以先用“缺失列表”返回，不阻塞流程，只在 phase_control 时报错。

### 2.7 代码改动清单

| 文件 | 改动 |
|---|---|
| db/schema.sql | 新增 task_phases、exploration_nodes.phase |
| db/migrations/0040_phase_attack_state.sql | 对应迁移 |
| db/phases.go | 新增：阶段 CRUD、当前阶段 |
| db/tasks.go | CreateTaskWithOptions 事务内 seed 六阶段 |
| agent/phases.go | 阶段常量、顺序、渲染 block |
| agent/phase_gate.go | 阶段门禁函数 |
| agent/phase_tools.go | phase_control 工具 |
| agent/tools.go | intentItem 加 phase；graphOverviewDataFor 加 phase state |
| agent/tools_insert.go | Planner/Main 注册 phase_control |
| agent/worker.go | worker prompt 注入 [Current phase] + gate 提醒 |
| server/task_llm.go | 无需额外，ToolSet 读 DB 即可 |
| server/server.go | 可选：GET /api/tasks/{id}/phase、POST /api/tasks/{id}/phase |
| web/src/.../tasks | 可选：显示当前阶段/门禁状态 |

---

## 3. Attack State 层

### 3.1 要回答的问题

Planner 每轮必须能回答：

- 我有哪些 host/service？
- 我有哪些 identity/credential？哪些已验证？
- 我有哪些 session？shell/DB/cloud 分别在哪台 host？
- 我持有哪些 privilege？谁能做什么？
- 从哪台 host 能 pivot 到哪个网段？
- 哪些 finding 证明了哪条攻击路径？

### 3.2 SQL

在同一迁移中新增：

~~~sql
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
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, entity_key)
);

CREATE TABLE IF NOT EXISTS attack_edges (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_id     BIGINT NOT NULL REFERENCES attack_entities(id) ON DELETE CASCADE,
    dst_id     BIGINT NOT NULL REFERENCES attack_entities(id) ON DELETE CASCADE,
    rel        TEXT NOT NULL CHECK (rel IN (
                 'runs_on','has_service','authenticates_as','has_session',
                 'holds_privilege','pivots_to','member_of','trusts',
                 'reachable_from','exploits')),
    props      JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, src_id, rel, dst_id)
);
~~~

凭据不重复存明文：attack_entities.kind='credential' 通过 credential_id 指向 task_credentials；task_credentials 继续用 sealSecret 加密。props 里不放 secret，只放 type/domain/privilege 等元数据。

### 3.3 扩展 task_credentials

db/task_credentials.go 的 TaskCredential 增加：

~~~go
Type        string // password | ntlm | kerberos_ticket | ssh_key | cookie | token | certificate
Domain      string
Username    string
Secret      string // 加密
AssetID     *int64
Verified    bool
Privilege   string
~~~

迁移：

~~~sql
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS credential_type TEXT NOT NULL DEFAULT 'password';
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL;
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE task_credentials ADD COLUMN IF NOT EXISTS privilege TEXT NOT NULL DEFAULT '';
~~~

### 3.4 state_query / state_update 工具

新增 agent/state_tools.go：

~~~go
func (t *ToolSet) StateQuery() actool.CoreTool
func (t *ToolSet) StateUpdate() actool.CoreTool
~~~

state_query 输入：

~~~json
{
  "kind": "host|credential|session|privilege|pivot|all",
  "host": "10.0.0.5",
  "depth": 2,
  "include_secrets": false
}
~~~

返回：

~~~json
{
  "hosts": [{"key":"10.0.0.5","services":["smb/445","winrm/5985"]}],
  "credentials": [{"type":"ntlm","username":"svc_sql","verified":true}],
  "sessions": [{"kind":"smb","host":"10.0.0.5","identity":"svc_sql"}],
  "privileges": [{"holder":"svc_sql","verb":"admin","object":"10.0.0.5"}],
  "edges": [{"src":"svc_sql","rel":"has_session","dst":"10.0.0.5"}]
}
~~~

state_update 输入：

~~~json
{
  "action": "upsert",
  "entities": [
    {"kind":"host","key":"10.0.0.5","label":"DC01","asset_id":42},
    {"kind":"credential","key":"corp\\svc_sql:ntlm","credential_id":7,"props":{"privilege":"local_admin"}}
  ],
  "edges": [
    {"src":"corp\\svc_sql:ntlm","rel":"has_session","dst":"10.0.0.5"}
  ]
}
~~~

约束：

- asset_id 必须在 task scope 内（复用 GetByIDsInScope）；
- credential_id 必须属于该 task；
- 所有写入带 evidence_node_id 或 traffic_ref，否则 confidence=inferred；
- 未知 kind/rel 直接拒绝。

### 3.5 prompt 注入

ToolSet.overviewTaskFields 增加：

~~~go
if state := t.attackStateOverview(ctx); state != nil {
    out["attack_state"] = state
    out["attack_state_note"] = "This is what you currently own, not what you tried. Use state_update to keep it current."
}
~~~

Worker 的 renderWorkerGraphOverview 或 renderWorkerIntentProjection 会自然带出 attack_state 字段；同时在 worker system prompt 加一句：

~~~text
When you obtain a shell, credential, session, or privilege, update attack state via state_update before continuing.
~~~

Planner prompt 的 graph_overview 直接显示 attack_state，并用它来决定下一 intent：

- 有 credential 未验证 → 派验证 intent；
- 有 session 但 privilege 低 → 派提权 intent；
- 有 host 可达但无 service → 派端口/服务 intent；
- 有 pivot → 派横向 intent。

### 3.6 与 capability ledger 的关系

不重建 capability：record_capability 继续记录 holder/verb/object/evidence。state_update 在写 privilege 实体时自动带 capability_fact_id，让两者互相引用。这样：

- 现有 capabilities_held 仍是 planner 的能力视图；
- attack state 补上 host/session/credential 的结构化关系；
- finding/evidence 仍然是证据源。

### 3.7 代码改动清单

| 文件 | 改动 |
|---|---|
| db/migrations/0040_phase_attack_state.sql | attack_entities/attack_edges + task_credentials 扩展 |
| db/schema.sql | 同步 |
| db/attack_state.go | 新增：实体/边 CRUD、聚合查询 |
| db/task_credentials.go | 扩展类型、asset_id、verified、privilege |
| agent/state_tools.go | 新增：state_query/state_update |
| agent/tools_insert.go | Planner/Worker 注册 state 工具 |
| agent/tools.go | overviewTaskFields 加 attack_state |
| agent/worker.go | worker prompt 加 state 更新纪律 |
| server/task_llm.go | 无额外；ToolSet 直接读 DB |
| web/src/.../tasks | 可选：攻击状态面板 |

---

## 4. 实施顺序与工期

| 阶段 | 内容 | 预计 |
|---|---|---|
| P0-1 | SkillMeta + SkillRouter + worker 注入 + 默认技能可见性 | 2–3 天 |
| P0-2 | task_phases + phase_control + add_intent phase 校验 + graph_overview phase | 4–6 天 |
| P1-1 | attack_entities/edges + task_credentials 扩展 + state 工具 | 5–8 天 |
| P1-2 | planner/worker prompt 与测试 | 2–3 天 |
| P2 | 独立 verifier、固定 recon pipeline、UI | 后续 |

总量约 2–3 周（单人），不含新增技能内容本身。

## 5. 测试与兼容

- 所有 schema 改动必须同时写 db/schema.sql 和编号迁移，保证旧库启动幂等；
- task_phases 对旧任务 lazy seed：CurrentTaskPhase 查不到时自动插入六行，默认 recon active，不阻塞旧任务；
- phase 对旧 intent 为空，视为当前阶段，避免旧数据被拒；
- skill metadata 解析失败只跳过该技能，不影响 Skill 工具；
- 新增工具加入 toolcatalog.go 的 BuiltinToolSeeds，否则 DB 的 tool resolver 可能过滤掉；
- 所有新工具走 guardPanic 和 ToolResolve 现有路径。

## 6. 不要做的事

1. 不要先做 100 个技能文件；先做 router，否则还是 0 次调用。
2. 不要做 22 阶段全硬编码流水线；ARTEX 要的是阶段 + 门禁，不是把 planner 变成 checklist。
3. 不要把 attack state 塞进 assets.props；凭证和会话必须 task 级、可审计、可删除。
4. 不要让 worker 自己推进阶段；阶段推进只给 planner/main/operator。
5. 不要用“资产覆盖率”替代阶段门禁；WSTG/ATT&CK 用例矩阵才是门禁依据。
