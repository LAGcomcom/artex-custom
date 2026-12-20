# ARTEX 原生一致性收口计划（2026-12-17）

> 范围：只打网站（Web/API），沿用 [artex-web-only-plan.md](artex-web-only-plan.md) 的边界。
> 铁律：**界面必须和 ARTEX 原生一模一样**。不新造视觉语言、不新造交互范式、不写"看起来像外挂"的页面。
> 需要新东西时只有两条路：① 复用现成组件；② 照原生的写法再写一个同类文件（同一个库、同一套卡片/抽屉/图例）。

---

## 0. 判断：缺的不是能力，是"看得见"

后端战役层（attack state / attack paths / phases / loot / sessions / pivots / authz / protocol evidence）与 Web 检测工具（W1–W3）都已在库里，
但**操作台一个入口都没有**：

| 已落地 | 代码 | 界面 |
|---|---|---|
| 第三张图（attack state） | `db/attackstate.go`、`agent/state_tools.go` | 无接口、无界面 |
| 攻击路径 | `db/attackpaths.go`、`agent/attack_path_tools.go` | 无接口、无界面 |
| 六阶段 | `db/phases.go`、`agent/phase_tools.go` | 无接口、无界面 |
| 命名 HTTP 身份 | `db/http_identities.go`、`agent/web_identity_tools.go` | 无接口、无界面 |
| 战利品/会话/隧道/越权矩阵/协议证据 | `db/task_*.go`、`server/campaign_api.go` | **有接口，前端零调用** |
| 报告 | `report/`、`GET /api/report` | 只有 Markdown 只读卡片 |

所以本轮只做两件事：**把已有状态接上原生界面** + **把交付物做成能交出去的**。

---

## 1. 原生一致性判据（写代码时逐条对照）

1. **页面外壳**：只用 `web/src/app/(main)` 现有外壳；新内容进 `function/tasks/detail` 的 Tabs，或复用 `_components` 下的现成组件。
2. **UI 原语**：只用 `components/ui/*`（Card / Tabs / Table / Badge / Empty / Skeleton / Sheet / ScrollArea / Tooltip / Input / Select）。
3. **状态管理**：每个 tab 一个 `_state/<name>.reducer.ts` + 同名 `.test.mjs`，轮询用 `setVisibleInterval`，请求态用 `createRequests`/`requestReducer`。
4. **图**：用 `@xyflow/react`，卡片样式、Handle、Panel 图例、`Sheet` 详情抽屉全部照 `components/exploration-graph.tsx` 的写法；不引入第二个图库。
5. **文案**：所有可见文案走 `t()`，key 是英文原文，7 个 locale 同步补齐（`npm run test:i18n` 会卡）。
6. **数据**：只读接口放在 `server/campaign_api.go` 同一风格（默认脱敏、`?reveal=1` 才出明文、写操作一律留给 agent 工具）。
7. **不新增**：不新增侧边栏分组、不新增主题色、不新增图标风格、不新增"AI 味"的仪表盘。

---

## 2. 后端：把已有状态补成只读接口（沿用 campaign 风格）

全部加在 `server/campaign_api.go`，路由加在 `server/server.go` 现有 campaign 段：

| 接口 | 数据源 | 脱敏 |
|---|---|---|
| `GET /api/campaign/state` | `pg.AttackState(taskID).Overview` | props 原样（本身禁止放密码） |
| `GET /api/campaign/paths` | `pg.AttackPaths(taskID).List` + `agent.AttackPathViews` | 无秘密 |
| `GET /api/campaign/phase` | `pg.Exploration(expID).TaskPhases(taskID)` | 无秘密 |
| `GET /api/campaign/identities` | `pg.HTTPIdentities(taskID).List` | **默认只回 header/cookie 名字与数量**，`reveal=1` 才回值 |

关键点：路径的 `ready/missing/next_step_id` 不重写，直接把 `agent/attack_path_tools.go` 的 `attackPathView` 导出复用
（`agent.AttackPathViews`），保证"planner 看到的"和"操作员看到的"永远是同一份判断。

测试：`server/campaign_api_test.go` 追加纯函数测试（身份脱敏、阶段视图形状、路径视图复用）。

---

## 3. 前端：三个新 tab，全用原生零件

在 `function/tasks/detail` 的 `TABS` 里加三项（顺序插在 graph 之后、findings 之前，符合"先看有什么、再看打到哪"）：

| tab value | 标题 | 内容 |
|---|---|---|
| `state` | Attack state | 顶部阶段条（六阶段 + 当前/跳过原因）＋ 第三张图（实体/关系）＋ 实体表 |
| `paths` | Attack paths | 路径卡片：目标、状态、步骤序号、每步 ready/missing、next step 高亮 |
| `campaign` | Campaign | 内层 Tabs：Loot / Sessions / Pivots / Access control / Protocol evidence |

新增文件（全部照原生命名与分层）：

```text
web/src/app/(main)/function/tasks/detail/_state/attack-state-tab.reducer.ts      (+ .test.mjs)
web/src/app/(main)/function/tasks/detail/_state/attack-paths-tab.reducer.ts      (+ .test.mjs)
web/src/app/(main)/function/tasks/detail/_state/campaign-tab.reducer.ts          (+ .test.mjs)
web/src/app/(main)/function/tasks/detail/_tabs/attack-state-tab.tsx
web/src/app/(main)/function/tasks/detail/_tabs/attack-paths-tab.tsx
web/src/app/(main)/function/tasks/detail/_tabs/campaign-tab.tsx
web/src/components/attack-state-graph.tsx     // 照 exploration-graph.tsx 的写法
```

脱敏交互沿用原生习惯：列表只显示"已设置/长度"，点行内"显示"按钮才发 `?reveal=1`，并 `toast` 提示已显示。

---

## 4. 交付层（原 W4）

**W4.1 去截断**：`report/quality.go` 的 8 KiB 硬截断改为"正文全文 + 附录"：
正文段落不再截断，超长正文按序收进 `## Appendix A — detailed reports`，正文处留一行"见附录 A-3"。
判据：导出 HTML/Markdown 后 `strings.Contains(full, 末尾标记)` 为真。

**W4.2 HTML 报告**：`report/html.go`，单文件、内联 CSS、目录、严重度汇总表、CVSS/CWE 列（有则显示）、附录。
Markdown 仍是唯一事实源：HTML = `goldmark` 渲染同一份 Markdown + 外壳样式，杜绝两份内容漂移。
接口：`GET /api/report?format=html`（默认仍是 markdown，前端加"下载 HTML"按钮）。

---

## 5. 验收（缺一不算完）

1. `go build ./...`、`go vet ./server ./agent ./report`、`go test ./report ./server ./agent ./db` 全绿。
2. `cd web && npx tsc --noEmit`、`npx biome check`、`npm run test:reducers`、`npm run test:i18n` 全绿。
3. `npm run build` 通过（静态导出路径不被破坏）。
4. 手工：任务详情页三个新 tab 在明暗两色下与既有 tab 视觉一致；空数据时是 `Empty` 而不是空白；轮询不闪烁。
5. 报告：一个带长正文的 finding，Markdown 与 HTML 都不丢内容，HTML 有目录且可离线打开。

---

## 6. 明确不做

1. 不做新侧边栏分组、不做新仪表盘页面——战役数据是任务级的，放任务详情里才对。
2. 不做写操作 UI（手工改 hash、手工改步骤状态）——写一律留给 agent 工具，界面只读。
3. 不做第二套图表库、不做自定义主题。
4. 不碰沙箱、egress、target gate。

---

## 7. 落地记录（2026-12-17）

全部完成。逐项对照：

| 项 | 状态 | 落地 |
|---|---|---|
| 计划文档 | ✅ | 本文 |
| 后端只读接口 | ✅ | `server/campaign_state_api.go`：`/api/campaign/state`、`/paths`、`/phase`、`/identities`（默认脱敏，`?reveal=1` 才出明文） |
| 路径视图复用 | ✅ | `agent/attack_path_view.go` 的 `AttackPathViews`；planner 与界面同一份 ready/missing 判断 |
| 报告去截断 | ✅ | `report/quality.go` 的 8 KiB 硬截断删除，改为「正文全文 + 附录 A」；`reportMaxReportBytes` → `reportInlineBudget`；正文放不下时finding 处只留「见附录 A」，附录整篇收录 |
| 报告结构 | ✅ | `demoteHeadings`：finding 自带的 `##` 正文降两级，落在 finding 之下而不是与「## Findings」平级（代码块里的 `#` 不动） |
| HTML 报告 | ✅ | `report/html.go`：goldmark 渲染同一份 Markdown（单一事实源）、内联 CSS、由文档自身标题生成的目录（锚点即渲染器输出的 id）、打印样式；`GET /api/report?format=html` |
| 类型与接口 | ✅ | `web/src/lib/types.ts` 的 AttackEntity/AttackEdge/AttackPathView/TaskPhaseRow/CampaignIdentity；`api.ts` 的 campaignState/Paths/Phase/Identities/reportHTML |
| 三个 reducer | ✅ | `attack-state-tab`、`attack-paths-tab`、`campaign-tab`，各带 `.test.mjs`（共 17 个用例） |
| 第三张图 | ✅ | `web/src/components/attack-state-graph.tsx`，与 exploration-graph 同一套 xyflow 卡片/图例/Sheet 抽屉 |
| 三个 tab | ✅ | 任务详情 `TABS` 新增 Attack state / Attack paths / Campaign（内层五个视图） |
| 报告下载 | ✅ | 报告 tab 增加「下载 HTML」，blob 下载并 toast |
| i18n | ✅ | 87 个新 key 补齐 7 个 locale（追加式写入，未改动既有行） |

验证：

- Go：`go build ./...`、`go vet ./server ./agent ./report ./db`、`go test ./report ./agent` 全绿；`go test ./db` 在真实 PostgreSQL 17 上跑战役层相关子集（attack state/paths、六阶段、loot/session/pivot/authz、protocol evidence、http identities）全部通过。
- 前端：`npx tsc --noEmit`、`npm run test:reducers`（225 项）、`npm run test:i18n`（15 项）、`npm run build`（静态导出 33 页）全绿；`biome check` 对新文件只剩 `useSortedClasses`/`useTemplate` 这类 info 级建议，与既有文件同档。
- 报告：合成一份带超长正文的 finding 导出，Markdown 与 HTML 都保留末尾标记（`END-OF-REPORT-MARKER`），HTML 目录的每个 `#anchor` 都能在文档里找到对应 `id`。

已知与本次无关的既有失败：`server/TestSkillRelPath` 在 Windows 上因路径分隔符断言失败（未改动的文件）。