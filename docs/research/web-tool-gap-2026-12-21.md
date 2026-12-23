# ARTEX 网站攻击面工具缺口 GitHub 调研

日期：2026-12-21
范围：只针对网站/Web API，不讨论 AD、云、移动端、社工等非 Web 攻击面。

## 结论

- 第 1、2、3、4 个缺口，GitHub 上有成熟项目，优先“装工具 + 写薄封装”，不需要改 ARTEX 的核心架构。
- 第 5 个缺口，没有可直接替换的通用 Web 攻击链引擎。现有项目要么只做侦察编排，要么只做 nuclei 模板串联；最合理的路线是扩展现有的 `arsenal.Chain` / `chain_run`。
- 不建议把所有工具塞进当前 `worker-web` 镜像。浏览器单独一个镜像，Java/PHP/重工具放一个 `worker-web-plus` 镜像，避免每个任务都拉 1GB+ 镜像。

## 项目对照

| 缺口 | 推荐项目 | License / 语言 | 它解决什么 | ARTEX 结合点 |
|---|---|---|---|---|
| 浏览器自动化 | [microsoft/playwright](https://github.com/microsoft/playwright) | Apache-2.0 / TypeScript | Chromium/Firefox/WebKit 自动化；DOM、SPA、postMessage、HAR、截图、console | 已有 `skills/playwright-cli`，补 Node + Playwright CLI + Chromium 到 worker |
| 浏览器自动化（AI 备选） | [browser-use/browser-use](https://github.com/browser-use/browser-use) | MIT / Python | 用自然语言驱动浏览器，适合探索式 SPA；确定性弱于直接 Playwright | 可作非核心辅助，不建议作为主执行器 |
| 参数发现 | [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | AGPL-3.0 / Python | GET/POST/JSON/XML 参数发现；基线响应 + 分块 wordlist + 异常比较；Wayback/OTX/CommonCrawl 被动插件 | 装成 CLI 或移植其 anomaly 算法；输出 JSON 后交给 `ffuf`/HTTP 工具 |
| 参数发现（快速） | [Sh1Yo/x8](https://github.com/Sh1Yo/x8) | GPL-3.0 / Rust | Rust 异步参数发现；支持 query/body/header 注入模板、JSON 输出 | 单文件二进制，适合 worker；`x8 -O json` 解析后转 native 结果 |
| 历史 URL | [lc/gau](https://github.com/lc/gau) | MIT / Go | 从 Wayback、CommonCrawl、OTX、URLScan 拉历史 URL，支持 JSON/过滤 | 装二进制；新增 `url_history` 工具；需允许归档 API 出网 |
| 历史 URL（备选） | [devanshbatham/ParamSpider](https://github.com/devanshbatham/ParamSpider) | MIT / Python | 从 Web Archive 挖 URL/参数 | 可作为 gau 的补充，不建议主路径 |
| JWT | [ticarpi/jwt_tool](https://github.com/ticarpi/jwt_tool) | GPL-3.0 / Python | 解码、HMAC 破解、alg:none、空白密钥、JWKS/kid 注入、claim 篡改、扫描 | 装 CLI 或调用其函数；新增 `jwt_test` 工具；输出结构化结果 |
| JWT（轻量备选） | [hahwul/jwt-hack](https://github.com/hahwul/jwt-hack) | MIT / Rust | JWT 解码、篡改、弱密钥测试 | 许可证更宽松，但覆盖不如 jwt_tool |
| OAuth | [cloudentity/oauth2c](https://github.com/cloudentity/oauth2c) | Apache-2.0 / Go | OAuth2/OIDC 各种 grant、PKCE、PAR、DPoP、JARM 的流程驱动和取 token | 做 `oauth_probe` 的流程底座；不是漏洞扫描器，redirect_uri/state/PKCE 逻辑要自己写 |
| 命令注入 | [commixproject/commix](https://github.com/commixproject/commix) | GPL-3.0 / Python | 结果/布尔/时间/文件/OOB 命令注入；`--report-json` 输出 | 装 CLI；wrapper 解析 JSON；可接入 chain probe |
| SSTI | [vladko312/SSTImap](https://github.com/vladko312/SSTImap) | GPL-3.0 / Python | tplmap 的活跃继任者；按模板引擎插件检测/利用；`--os-cmd` | 装 CLI；按插件组识别引擎；输出解析后记 finding |
| Java 反序列化 | [frohoff/ysoserial](https://github.com/frohoff/ysoserial) | MIT / Java | 按 gadget chain 生成 Java 序列化 payload | 需要 JRE；wrapper 只负责生成 payload，发送由 HTTP 工具完成 |
| PHP 反序列化 | [ambionics/phpggc](https://github.com/ambionics/phpggc) | Apache-2.0 / PHP | PHP gadget chain 生成；支持 base64/URL/PHAR/polyglot | 需要 php-cli；作为 payload generator 接入 |
| GraphQL | [dolevf/graphql-cop](https://github.com/dolevf/graphql-cop) | MIT / Python | 13 个 GraphQL 安全检查；JSON 输出；带 curl 复现命令 | 直接 `-o json` 解析；补现有 web-graphql 技能 |
| JNDI/Java 辅助 | [mbechler/marshalsec](https://github.com/mbechler/marshalsec) | MIT / Java | JNDI/LDAP/RMI 利用辅助 | 可选；先以 ysoserial 为主 |
| .NET 反序列化 | [pwntester/ysoserial.net](https://github.com/pwntester/ysoserial.net) | MIT / C# | .NET formatter gadget 生成 | Windows 目标再启用，避免默认镜像装 dotnet |
| 模板化扫描/编排 | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | MIT / Go | 模板扫描和 workflow 串联，已有 10000+ 模板 | 已有工具；只能做检测/模板串联，不能替代任意 exploit 链 |
| 递归侦察 | [blacklanternsecurity/bbot](https://github.com/blacklanternsecurity/bbot) | AGPL-3.0 / Python | 模块化递归扫描、资产发现、可调用 nuclei 等 | 更适合替代/补充 recon，不适合作为 Web exploit 链引擎 |

## 逐项实现分析

### 1. 浏览器自动化

**推荐：Playwright，不用 browser-use 做核心。**

- Playwright 的浏览器上下文可以直接记录 HAR、console、request/response、截图。
- DOM XSS 需要的不只是打开页面，还要在页面加载前注入 hook：
  - `context.add_init_script` 包 `eval`、`document.write`、`innerHTML`、`postMessage`；
  - 监听 `page.on('console')` 和 `page.on('request')`；
  - 对 SPA 做 route 遍历和点击后再 snapshot。
- ARTEX 目前已有 `skills/playwright-cli/SKILL.md` 和 `sandbox.ProbeCommands` 里的 `node`/`playwright-cli` 探针，缺的只是 worker 镜像里的运行时。

**代码落点：**

- `Dockerfile.worker-web`：加 Node 22 + `@playwright/cli` + `playwright` + Chromium；版本可复用 `Dockerfile` 里已有的 `PLAYWRIGHT_CLI_VERSION/PLAYWRIGHT_VERSION`。
- 新增 `Dockerfile.worker-web-browser`，避免所有 Web 任务都拉 Chromium。
- `sandbox/capabilities.go`：把 `playwright-cli` 保留在 `ProbeCommands`（已有），增加 `node` 的功能检查。
- `agent/worker_capabilities.go`：已有 `playwright-cli --version` 检查，补 `node --version`。
- 可选：新增 `browser_open`/`browser_snapshot`/`browser_har` native tool；MVP 直接复用 `playwright-cli` + Bash 即可。

**可行性：高。** 主要成本是镜像体积和 Chromium 沙箱参数（`--no-sandbox`、`--disable-dev-shm-usage`）。

### 2. 参数发现与历史 URL

**推荐组合：x8（主动，快）+ Arjun（被动插件/兜底）+ gau（历史 URL）。**

- Arjun 的实现核心是：
  1. 先发不带参数的基线请求；
  2. 把 wordlist 分块，逐块注入参数；
  3. 比较状态码、headers、body、行数、去 HTML 文本、重定向、参数/值反射；
  4. 对命中的块再做单参数验证，避免误报；
  5. `--passive` 会从 Wayback、OTX、CommonCrawl 拉参数名。
- x8 用 Rust 异步请求和请求模板，支持 query、body、header 注入点，输出 JSON；适合 worker 里快速跑。
- gau 只做历史 URL 收集，不做参数发现；它的价值是把 Wayback/CommonCrawl/OTX/URLScan 的 URL 喂给 x8/ffuf。

**代码落点：**

- `Dockerfile.worker-web`：加 `x8` 静态二进制、`gau` 二进制；Arjun 可选（AGPL 注意）。
- `sandbox/capabilities.go`：加入 `x8`、`gau`；若用 Arjun 加 `arjun`。
- `agent/tools.go` 或 `agent/arsenal_tools.go`：新增 `param_discover` 和 `url_history`：
  - `param_discover`：调用 `x8 -u URL -w WORDLIST -O json`，解析 `url/method/params`，写 JSON artifact；
  - `url_history`：调用 `gau --json DOMAIN`，去重、过滤静态资源，按 host/path 输出。
- `record_coverage` 可把结果接到现有 wordlist/URL 覆盖检查；发现的新参数可用 `ffuf` 做后续验证。
- **出网限制**：gau 依赖 Wayback/CommonCrawl/OTX/URLScan，worker 的任务代理如果只允许目标域名，需要加 allowlist，或把 `url_history` 放到 panel 侧执行。

**可行性：高。** 代码量不大，主要风险是第三方归档 API 出网和许可。

### 3. JWT / OAuth

**JWT：jwt_tool 覆盖最全；OAuth：oauth2c 是流程底座，不是漏扫。**

- jwt_tool 的实际能力：
  - 解码/查看 token；
  - `-C -d wordlist` 破解 HMAC 密钥；
  - `-X a` alg:none；
  - `-X n` 空签名；
  - `-X b` 空密码；
  - `-X k` 算法混淆（需要公钥）；
  - `-X s`/`-X i` JWKS 注入；
  - `-M at` 全量扫描、`-T` 篡改 claim。
- OAuth2c 支持 authorization code、hybrid、implicit、password、client credentials、refresh、JWT bearer、token exchange、device、PKCE、PAR、DPoP、JARM；它负责把流程跑通和拿 token，不负责判定 redirect_uri/state/PKCE 是否配置错误。

**代码落点：**

- `Dockerfile.worker-web`：加 `jwt_tool` 及依赖（requests、pycryptodomex、termcolor、ratelimit）；加 `oauth2c` 二进制。
- `sandbox/capabilities.go`：加入 `jwt_tool`、`oauth2c`。
- 新增 `jwt_test` native tool：
  - 输入 token/URL/wordlist；
  - 调 jwt_tool 或直接 Go 实现 HMAC/none/kid/JWKS；
  - 返回 `issues[]`，每条带 `evidence` 和 `curl_repro`。
- 新增 `oauth_probe` native tool：
  - 构造 authorize URL；
  - 测 redirect_uri 绕过（子域、userinfo、路径、fragment、开放重定向）；
  - 测 state 缺失、PKCE 降级、response_type=token、scope 提权；
  - 用 oauth2c 获取 token 后交给 jwt_test。

**可行性：JWT 高；OAuth 中。** OAuth 逻辑分散在 IdP 和业务回调，建议先做 redirect_uri/state/PKCE 三类高价值检查。

### 4. 进阶利用工具

- **commix**：已支持结果/布尔/时间/文件/OOB 四类技术，支持 GET/POST/header/cookie/JSON/XML/GraphQL，支持 `--report-json`。适合直接作为命令注入链的 executor。
- **SSTImap**：不是简单脚本；它按模板引擎插件分组（Jinja2、Twig、FreeMarker、Velocity、Smarty、Mako、Tornado、EJS、Nunjucks 等），每个插件定义探测 payload、渲染标记、命令执行方式。比原版 tplmap 更活跃，应选它而不是 tplmap。
- **ysoserial**：不是扫描器，是按 gadget chain 生成 Java 序列化 payload；必须先判断目标 classpath/框架版本，再选 chain。
- **phpggc**：PHP 版 gadget 库；生成 serialized/PHAR/polyglot payload，支持 base64/URL 编码。
- **graphql-cop**：13 个独立检查（introspection、GraphiQL、GET mutation、CSRF、trace、字段建议、批量/别名 DoS 等），输出 JSON + curl 复现。

**代码落点：**

- `Dockerfile.worker-web-plus`：apt 装 `default-jre-headless`、`php-cli`；pip/venv 装 commix、SSTImap、graphql-cop；复制 ysoserial jar 和 phpggc。
- `sandbox/capabilities.go`：加入 `commix`、`sstimap`、`graphql-cop`、`ysoserial`、`phpggc`（其中后两个已在列表里但镜像没装）。
- 新增 native/shell wrappers：
  - `command_injection_scan` -> commix `--batch --report-json`；
  - `ssti_scan` -> SSTImap `-u ... --os-cmd id`；
  - `graphql_scan` -> graphql-cop `-o json`；
  - `java_payload_gen` / `php_payload_gen` -> 只生成 payload，发送交给 HTTP 工具。
- 这些 wrapper 的返回值统一为 `{ok, findings, payload, evidence, command, artifact}`，方便 `record_fact` / `report_finding`。

**可行性：中高。** 工具本身成熟，成本在依赖、输出解析和镜像体积。

### 5. 通用多步链

**没有现成的“任意 Web 漏洞自动串链”项目。**

- nuclei workflow 只能在 nuclei 模板之间串联，不能执行任意 CLI、生成 JWT/序列化 payload、做多步登录。
- bbot 是递归侦察/模块编排，不是 exploit 链。
- Osmedeus、reNgine、Reconftw 更偏 recon，不是 Web 漏洞执行器。
- Shuffle 这类 SOAR 能做通用编排，但引入成本远高于在 ARTEX 里加一层。

**最合理的实现：扩展现有 `arsenal.Chain` / `chain_run`。**

当前问题不是“没有 chain JSON”，而是 `Step.Probe` 只支持 HTTP/Redis/MySQL/SSRF，18/38 步可执行。建议：

1. `arsenal.Probe` 增加：
   - `Protocol: "tool"`：调用白名单 worker tool（`param_discover`、`jwt_test`、`sstimap_scan` 等），参数走 `Args`，输出结构化结果；
   - `Protocol: "payload"`：调用 `ysoserial/phpggc` 生成 payload，下一步 HTTP 发送；
   - `Protocol: "browser"`：Playwright 步骤。
2. `chain_run.go` 的 `chainProtocolProbe()` 增加对应分支；每个 step 带 `assert`、`extract`、`next`（可选分支），支持失败后回到人工步骤。
3. `task_attack_paths` 与 chain 绑定：
   - `chain_run` 接收 `attack_path_id` / `step_id`；
   - 成功时调用 `AttackPathStore.UpdateStep(status=done, evidence_node_id=...)`；
   - 失败时标 `failed`，不要靠 planner 记忆。
4. 新增几条通用链：
   - `sqli-to-data`：SQLi 探测 -> 拖库 -> 登录 -> 证明权限；
   - `jwt-to-admin`：JWT 解码 -> 弱密钥/alg 攻击 -> 管理员接口验证；
   - `xss-to-session`：反射/存储 XSS -> 浏览器执行 -> 会话/Cookie 证据；
   - `ssti-to-rce`：SSTI 探测 -> 引擎识别 -> `id` 执行 -> webshell/证据；
   - `deserialization-to-rce`：识别序列化格式 -> 选 gadget -> 发送 -> 命令回显；
   - `graphql-idor`：introspection -> 另一个用户查询 -> 数据越权证明。

**可行性：中高，但这是自研工作，不是接一个 GitHub 项目。** 现有 `arsenal`、`chain_run`、`task_attack_paths` 已经把 70% 骨架搭好，剩下是协议扩展和 step 状态回写。

## 代码改动清单

| 文件 | 改动 |
|---|---|
| `Dockerfile.worker-web` | 加 `gau`、`x8`；可选 Arjun；保持轻量 |
| `Dockerfile.worker-web-plus`（新） | 加 `jwt_tool`、`commix`、`SSTImap`、`graphql-cop`、`ysoserial`、`phpggc`、JRE/PHP |
| `Dockerfile.worker-web-browser`（新） | Node 22 + Playwright CLI + Chromium |
| `sandbox/capabilities.go` | `ProbeCommands` 增加新命令；必要时加功能检查 |
| `agent/worker_capabilities.go` | 补 `node`、`playwright-cli` 等版本检查 |
| `agent/tools.go` / `agent/arsenal_tools.go` | 注册 `param_discover`、`url_history`、`jwt_test`、`oauth_probe`、`graphql_scan` 等 wrapper |
| `arsenal/probe.go` | `Probe` 增加 `tool/payload/browser` 协议字段 |
| `agent/chain_run.go` | `chainProtocolProbe` 增加分支；step 成功/失败回写 attack path |
| `arsenal/data/arsenal.json` | 新增 5-6 条通用 Web 链，把已有 payload 变成可执行 step |
| `skills/*/SKILL.md` | 补 `requires_commands` 和具体命令；没有工具时 fail-closed |

## 推荐实施顺序

1. **先做低风险高收益**：gau + x8 + jwt_tool + graphql-cop + commix + SSTImap 放进 `worker-web-plus`，只加 Bash 用法，不改 Go 核心。
2. **再做浏览器**：独立 `worker-web-browser`，先把 `playwright-cli` 跑通，再做 HAR/截图/JS hook。
3. **再做 native wrapper**：param_discover、url_history、jwt_test、graphql_scan 统一 JSON 输出，接 `record_fact`。
4. **最后做 chain 扩展**：`tool/payload/browser` 协议 + `task_attack_paths` 自动回写；这一步完成后第 5 个缺口才算真正闭合。

## 注意事项

- **License**：Arjun 是 AGPL-3.0，x8/jwt_tool/commix/SSTImap 是 GPL-3.0；如果 worker 镜像对外分发，需要按对应许可证处理源码提供义务。gau、Playwright、oauth2c、ysoserial、phpggc、graphql-cop 是 MIT/Apache，适合直接打包。
- **镜像体积**：Chromium、JRE、PHP 和 nuclei 模板是主要体积来源；建议拆镜像，不要全塞进现在的 worker-web。
- **出网**：gau 的归档 API、OAuth 的 IdP、外部 OAST 都可能被任务代理拦截，必须先在 egress 层加 allowlist 或放到 panel 侧执行。
- **证据链**：CLI 输出必须落到 artifact 或 tool_result 才能被 `record_fact` 引用；不要让 agent 手写结果。
