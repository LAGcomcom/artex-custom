# ARTEX Web-only 计划（2026-12-17）

> 范围：**只打网站**——浏览器/API 可达的 HTTP(S) 资产。
> 明确不做：内网/AD、端口服务识别、无线/硬件、C2 植入。
> 基线：master plan 的 S1（Skill Router + Phase Engine）已落地；S2 的 AD 技能保留在仓库但不再投入；S3（nmap -sV）取消。
> 原则：只改源码与镜像定义；每项可单独编译、测试、回滚。

---

## 0. 现状：Web 攻击栈已经有什么

| 层 | 已有 | 代码/位置 |
|---|---|---|
| HTTP 原语 | `http_request` / `authz_diff` / `param_probe` | `agent/webtools.go` |
| 会话身份 | **`http_identity` / `http_login`（本次新增）** | `agent/web_identity_tools.go`、`db/http_identities.go` |
| Worker 工具链 | subfinder / httpx / katana / nuclei（1 万+ 模板）/ ffuf / dalfox / sqlmap / nikto / whatweb | `Dockerfile.worker` |
| 技能 | 18 个 web/api 专项（sqli xss ssrf xxe 上传 反序列化 走私 竞态 业务逻辑 GraphQL IDOR 重定向 参数污染 WAF 绕过…） | `skills/web-*`、`skills/api-*` |
| 覆盖模型 | web_api profile：route_discovery / authn_authz / idor_bola / injection / ssrf / business_logic / misconfig | `db/coverage_frontier.go` |
| 证据 | 录制代理、traffic 快照、重放、finding 绑定 | `traffic/`、`db/finding_traffic.go` |

结论：**工具不缺，缺的是"把一次 Web 项目从登录到报告串起来"的状态与结构化入口**。所以 Web-only 的投入全部放在"状态、入口、证明、交付"四件事上。

---

## Sprint W1：认证会话层（已完成）

**问题**：三个 HTTP 原语是无状态的。每次认证请求都要手抄 Cookie/Authorization；两身份差分要重复两遍；run context 一滚，会话就丢。

**落地**：
- `db/migrations/0049_task_http_identities.sql`：`task_http_identities(task_id, name, base_url, material, ...)`，material 是一个加密 JSON blob `{headers, cookies}`，AAD `task_http_identities.material`。
- `db/http_identities.go`：Upsert（默认 merge）/List/Get/Delete；名称白名单、header≤64、cookie≤128、单值≤8 KiB。
- `agent/web_identity_tools.go`：
  - `http_identity`：save / list / get / delete，按任务隔离。
  - `http_login`：GET 登录页 → 自动识别 hidden CSRF（csrf/token/authenticity）→ POST 表单或 JSON → 跟随跳转 → 抓 cookie jar → 存成命名身份；支持 success_contains/success_status 判定，失败不落库。
- `http_request` / `authz_diff` / `param_probe` 增加 `identity` 参数（authz_diff 的 identity_a/b 各自可指定），显式 header/cookie 覆盖身份值。

**验收**：`go build ./...` 通过；`TestDetectCSRFToken`、`TestNormalizeLoginIdentity`、`TestHTTPIdentityUpsertMergesAndSeals` 通过。
**下一步用法**：`http_login(identity="user_a") → authz_diff(identity_a={identity:"user_a"}, identity_b={identity:"user_b"})`。

---

## Sprint W2：攻击面抽取（W2.1、W2.2 已完成）

目标：把"站点有哪些路由/参数/JS 接口/API 定义"变成结构化数据，直接喂 coverage，而不是让模型从 HTML 里猜。

**W2.1 `js_surface`（纯 Go，最高杠杆）——已完成**
- 输入：一个页面 URL 或一组 JS URL（含 `identity`）。
- 抓取同源 `<script src>` 与内联脚本，正则+轻量解析提取：
  - 路由/接口：`/api/...`、`fetch("...")`、`axios.get("...")`、`baseURL`；
  - 参数名：query/body 的 key；
  - source map 引用（`.map`）；
  - 秘密模式：AWS AK、Google API key、JWT、私钥头、Bearer 字面量（只回显脱敏预览+hash）。
- 输出：`{endpoints:[{method,path,params,source}], secrets:[{kind,preview,sha256}], sourcemaps:[]}`；同时写 coverage `js_static_secrets` 与 `route_discovery` 候选。
- 验收：golden file 单测；不产生网络请求的解析函数独立测试。

**W2.2 `openapi_ingest`（纯 Go）——已完成**
- 输入：OpenAPI 3 / Swagger 2 的 JSON 或 YAML（URL 或本地路径，走 target gate/身份）。
- 解析 paths/methods/parameters/requestBody/securitySchemes → 每条 route 一个 coverage 单元（route_discovery），带 auth 要求的进 authn_authz。
- 输出端点清单 + 建议测试类（有 id 参数 → idor_bola；有 file → upload；有 url 参数 → ssrf）。
- 验收：OpenAPI 3.0 / Swagger 2.0 各一个 golden 文件。

**W2.3 外部工具解析器补齐——已完成（ffuf 原已有；新增 katana-jsonl / dalfox-json）**
- `campaign_ingest` 增加 `katana`（JSONL）、`dalfox`（JSON）、`ffuf`（JSON）三个确定性解析器：路由→coverage route_discovery，XSS/敏感路径→finding 线索，不直接生成 finding。
- 验收：每个解析器 golden file 单测。

**W2.4（可选）`web_crawl`**
- 内置同源 BFS 爬虫（带 identity、限页数/深度/速率），提取链接+表单（action/method/字段），产出 route/param 清单。
- 只有当 katana 在代理环境下不可用时才做；优先用现成二进制。

---

## Sprint W3：Web 检测与验证（3 天）

目标：把"可疑"变成"可证明"，补三类当前只能靠命令行工具的检测。

**W3.1 `jwt_inspect`（纯 Go）——已完成**
- 解码 header/payload（不校验签名），检查 alg=none、HS256 弱密钥字典、kid 路径穿越、jku/x5u 注入、过期/未生效声明。
- 输出：风险项 + 复现用的 header/payload；不做自动爆破。

**W3.2 `race_probe`（纯 Go）——已完成**
- 同一请求 N 并发（count 默认 10、上限 50；可配 header/body/identity），比较状态码、响应 pattern、JSON 叶子字段差异；支持 `success_contains` + `max_success` 统计业务成功次数。
- 输出：每次响应摘要、状态分布、响应 pattern、变化字段矩阵、verdict（uniform/variable/race_lead）；明确"差异是线索，不是结论"。
- 验收：并发 burst、success 超限、JSON 字段展开、Worker 注册测试通过。

**W3.3 `upload_probe`（纯 Go）——已完成**
- multipart 上传探测：plain、扩展名双写、Content-Type 伪装、图片 magic 头、注释型 .htaccess 五个变体；每次只上传带唯一 marker 的无害探测文件。
- 返回上传响应、候选访问 URL；`verify_url` 支持 `{filename}` 占位或尾斜杠自动拼接，GET 后校验 marker 是否可达。
- 验收：多变体 multipart、verify marker、文件名清洗、Worker 注册测试通过。

**W3.4 WAF 指纹——已完成**
- 从响应头、Set-Cookie、状态码与拦截页特征识别 Cloudflare / Akamai / Imperva / Sucuri / AWS WAF / F5 / Barracuda / ModSecurity / Wordfence / DataDome / PerimeterX / 阿里云 / 腾讯云 / 安全狗 / 360 / 百度云加速。
- 输出厂商、置信度、证据、`web-waf-bypass` 路由；不发 payload，不内置 payload 库。
- 验收：Cloudflare、Imperva、无 WAF 三组测试通过。

---

## Sprint W4：交付层（已完成 2026-12-17）

- **W4.1 报告去截断——已完成**：`report/quality.go` 的 8 KiB 硬截断删除，改为"正文全文 + 附录 A"：正文放不下时 finding 处留"见附录 A"，附录整篇收录（`report/report.go` 的 `writeAppendix`）。同时加 `demoteHeadings`，finding 自带的 `##` 正文降两级，落在 finding 之下而不是与"## Findings"平级。
- **W4.2 HTML 报告——已完成**：`report/html.go`，单文件、内联 CSS、目录（由文档自身标题生成，锚点即渲染器输出的 id）、打印样式；HTML 由同一份 Markdown 渲染，两份交付物不会漂移。接口 `GET /api/report?format=html`，前端报告 tab 有"下载 HTML"。
- **W4.3 engagement/RoE（可选）**：未做。单人自用暂不需要，且会牵动 target gate 与报告模板两处，留到真正多项目并行时再说。
- 未做项：CVSS/CWE 表与证据截图引用——finding 记录里目前没有 CVSS 向量，`knowledge_lookup` 的 CWE 是查询而非落库字段，硬塞一张空表反而更难读；等 finding 模型有这两个字段时再加。

**验收**：合成一份带超长正文的 finding 导出，Markdown 与 HTML 都保留正文末尾标记，HTML 目录的每个锚点都能在文档里找到对应 id（`report/html_contents_test.go`、`report/report_test.go`）。

---

## 依赖与顺序

```text
W1（已完成）──> W2.1 js_surface ──> W2.2 openapi_ingest ──> W2.3 解析器
                        └──> W3.1 jwt_inspect / W3.2 race_probe / W3.3 upload_probe / W3.4 waf_fingerprint
W4 独立，可随时做
```

## 不做（Web-only 边界）

1. 不做内网/AD/横向/提权——相关技能保留，不投入。
2. 不做 nmap -sV/UDP 服务识别——Web 只需要 80/443/8080 这类入口，connect 扫描已够。
3. 不做 C2/植入/持久化——Web 测试的终点是"证明影响"，不是"驻留"。
4. 不放开 raw socket——request smuggling 走 `ncat`/代理已有路径，不为它拆沙箱边界。
