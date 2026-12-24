// ARTX operator extension for Pi (launcher built-in agent).
// Registers ARTX read tools (direct /api/agent GET) and write tools
// (operator confirm via ctx.ui.confirm, then POST /api/agent/dispatch).
import { Type } from "typebox";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";

const CFG_PATH = process.env.ARTX_AGENT_CONFIG || "";
const REQ_PATH = process.env.ARTX_AGENT_REQUESTS || "";
const RES_PATH = process.env.ARTX_AGENT_RESPONSES || "";
const AGENT_DIR = process.env.PI_CODING_AGENT_DIR || "";
const THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];

function readJSON(p, dflt) {
  if (!p) return dflt;
  try { return JSON.parse(readFileSync(p, "utf8")); } catch (e) { return dflt; }
}

function agentConfigSnapshot() {
  const config = readJSON(CFG_PATH, {});
  const modelsDoc = readJSON(join(AGENT_DIR, "models.json"), { providers: {} });
  const models = [];
  for (const [provider, p] of Object.entries(modelsDoc.providers || {})) {
    for (const m of (p.models || [])) {
      models.push({ provider: provider, id: m.id, name: m.name || m.id, contextWindow: m.contextWindow, maxTokens: m.maxTokens, reasoning: !!m.reasoning });
    }
  }
  return {
    config: config,
    effectiveModel: config.autoModel ? "auto/auto" : (config.model || ""),
    effectiveThinking: (!config.thinking || config.thinking === "auto") ? "medium" : config.thinking,
    thinkingLevels: THINKING_LEVELS,
    autoModel: !!config.autoModel,
    models: models,
  };
}

async function sendAgentRequest(req, timeoutMs) {
  if (!REQ_PATH || !RES_PATH) throw new Error("启动器未提供配置通道（ARTX_AGENT_REQUESTS 未设置）");
  const id = "req-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
  const file = readJSON(REQ_PATH, { requests: [] });
  const requests = Array.isArray(file.requests) ? file.requests : [];
  requests.push(Object.assign({ id: id }, req));
  mkdirSync(dirname(REQ_PATH), { recursive: true });
  writeFileSync(REQ_PATH, JSON.stringify({ requests: requests }, null, 2), "utf8");
  const deadline = Date.now() + (timeoutMs || 20000);
  while (Date.now() < deadline) {
    await new Promise(function (r) { setTimeout(r, 250); });
    const res = readJSON(RES_PATH, { responses: [] });
    const hit = (res.responses || []).find(function (x) { return x.id === id; });
    if (hit) return hit;
  }
  throw new Error("等待启动器响应超时");
}


const PANEL = String(process.env.ARTX_PANEL_URL || "http://127.0.0.1:8787").replace(/\/+$/, "");
const TOKEN = String(process.env.ARTX_AGENT_TOKEN || "");
const MAX_TEXT = 24000;

function clip(s, max) {
  if (max === undefined) max = MAX_TEXT;
  if (typeof s !== "string") s = JSON.stringify(s);
  if (s.length <= max) return s;
  return s.slice(0, max) + "\n...[truncated " + (s.length - max) + " chars]";
}

async function api(method, urlPath, body) {
  const headers = { "Authorization": "Bearer " + TOKEN, "Accept": "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let resp;
  try {
    resp = await fetch(PANEL + urlPath, {
      method: method,
      headers: headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(60000),
    });
  } catch (e) {
    throw new Error("ARTX panel unreachable (" + PANEL + urlPath + "): " + (e && e.message ? e.message : String(e)));
  }
  const text = await resp.text();
  let data = text;
  try { data = JSON.parse(text); } catch (e) { /* keep raw text */ }
  return { ok: resp.ok, status: resp.status, data: data };
}

function qs(params) {
  const u = new URLSearchParams();
  const src = params || {};
  for (const k of Object.keys(src)) {
    const v = src[k];
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) { for (const x of v) u.append(k, String(x)); }
    else u.set(k, String(v));
  }
  const s = u.toString();
  return s ? "?" + s : "";
}

function readResult(res) {
  if (!res.ok) {
    return { content: [{ type: "text", text: "ARTX error " + res.status + ": " + clip(res.data, 4000) }], details: { status: res.status, error: true } };
  }
  return { content: [{ type: "text", text: clip(res.data) }], details: { status: res.status } };
}

function readTool(name, label, description, parameters, urlFn) {
  return {
    name: name, label: label, description: description, parameters: parameters,
    async execute(_toolCallId, params) {
      const res = await api("GET", urlFn(params || {}));
      return readResult(res);
    },
  };
}

async function confirmWrite(ctx, toolName, params) {
  const message = "即将执行 ARTX 写操作：" + toolName + "\n参数：\n" + JSON.stringify(params, null, 2);
  try {
    if (!ctx || !ctx.ui || typeof ctx.ui.confirm !== "function") return false;
    return await ctx.ui.confirm("ARTX 写操作确认", message);
  } catch (e) {
    return false;
  }
}

function writeTool(name, label, description, parameters, action, buildParams, summarize) {
  return {
    name: name, label: label, description: description, parameters: parameters,
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const args = params || {};
      const summary = summarize ? summarize(args) : "";
      const shown = summary ? Object.assign({}, args, { _summary: summary }) : args;
      const approved = await confirmWrite(ctx, name + (summary ? " — " + summary : ""), shown);
      if (!approved) {
        return { content: [{ type: "text", text: "操作员拒绝了该写操作，未执行。" }], details: { denied: true } };
      }
      const dispatchParams = buildParams(args);
      const res = await api("POST", "/api/agent/dispatch", { action: action, params: dispatchParams });
      if (!res.ok) {
        return { content: [{ type: "text", text: "ARTX error " + res.status + ": " + clip(res.data, 4000) }], details: { status: res.status, error: true } };
      }
      return { content: [{ type: "text", text: clip(res.data) }], details: { status: res.status, ok: true } };
    },
  };
}

export default function (pi) {
  /* ---------------- read-only tools ---------------- */
  pi.registerTool(readTool("artx_overview", "ARTX Overview",
    "Instance snapshot: tasks by status, findings stats, pending approval count, traffic count/proxy, version.",
    Type.Object({}),
    () => "/api/agent/overview"));

  pi.registerTool(readTool("artx_pending_approvals", "ARTX Pending Approvals",
    "List pending tool-call interception approvals (read-only; decisions are operator-only in the ARTX UI).",
    Type.Object({}),
    () => "/api/agent/approvals"));

  pi.registerTool(readTool("artx_list_tasks", "ARTX List Tasks",
    "List all tasks (id, name, goal, status, findings counts, tokens, company_ids). Optional company=<id> filter.",
    Type.Object({ company: Type.Optional(Type.String({ description: "optional company id filter" })) }),
    (p) => "/api/agent/tasks" + qs({ company: p.company })));

  pi.registerTool(readTool("artx_get_task", "ARTX Task Brief",
    "One task card plus outcome, goals, constraints, scope, coverage/frontier and pending-approval summary.",
    Type.Object({ task_id: Type.String({ description: "task id (numeric string)" }) }),
    (p) => "/api/agent/tasks/" + encodeURIComponent(p.task_id)));

  pi.registerTool(readTool("artx_list_findings", "ARTX List Findings",
    "List findings. Filters: severity (critical|high|medium|low), status, task_id, vulnclass, verification_status, report_state, q (keyword), sort (severity|time), page, limit.",
    Type.Object({
      severity: Type.Optional(Type.String()),
      status: Type.Optional(Type.String()),
      task_id: Type.Optional(Type.String()),
      vulnclass: Type.Optional(Type.String()),
      verification_status: Type.Optional(Type.String()),
      report_state: Type.Optional(Type.String()),
      q: Type.Optional(Type.String()),
      sort: Type.Optional(Type.String()),
      page: Type.Optional(Type.Number()),
      limit: Type.Optional(Type.Number()),
      company: Type.Optional(Type.String()),
    }),
    (p) => "/api/agent/findings" + qs(p)));

  pi.registerTool(readTool("artx_get_finding", "ARTX Finding Dossier",
    "Full finding: DTO with report, bound traffic evidence metadata, retest history, and related findings (same task / same vuln class).",
    Type.Object({ finding_id: Type.String({ description: "finding id" }) }),
    (p) => "/api/agent/findings/" + encodeURIComponent(p.finding_id)));

  pi.registerTool(readTool("artx_get_evidence", "ARTX Finding Evidence",
    "Bound traffic evidence of a finding. Without binding: every binding with 4 KiB request/response previews. With binding: page one side (?side=request|response&offset=&length= up to 8192 bytes).",
    Type.Object({
      finding_id: Type.String(),
      binding: Type.Optional(Type.Number()),
      side: Type.Optional(Type.String()),
      offset: Type.Optional(Type.Number()),
      length: Type.Optional(Type.Number()),
    }),
    (p) => "/api/agent/findings/" + encodeURIComponent(p.finding_id) + "/evidence" + qs({ binding: p.binding, side: p.side, offset: p.offset, length: p.length })));

  pi.registerTool(readTool("artx_search_traffic", "ARTX Search Traffic",
    "Search recorded HTTP exchanges (metadata, never bodies). Filters: host, method, q, body (full-text), path, status (code or 4xx), task_id, rewritten, resp_min, resp_max, since/until (RFC3339), sort (ts|status|resp_len), order, page, size.",
    Type.Object({
      host: Type.Optional(Type.String()),
      method: Type.Optional(Type.String()),
      q: Type.Optional(Type.String()),
      body: Type.Optional(Type.String()),
      path: Type.Optional(Type.String()),
      status: Type.Optional(Type.String()),
      task_id: Type.Optional(Type.String()),
      rewritten: Type.Optional(Type.String()),
      resp_min: Type.Optional(Type.Number()),
      resp_max: Type.Optional(Type.Number()),
      since: Type.Optional(Type.String()),
      until: Type.Optional(Type.String()),
      sort: Type.Optional(Type.String()),
      order: Type.Optional(Type.String()),
      page: Type.Optional(Type.Number()),
      size: Type.Optional(Type.Number()),
    }),
    (p) => "/api/agent/traffic" + qs(p)));

  pi.registerTool(readTool("artx_get_exchange", "ARTX Exchange Detail",
    "One recorded exchange: metadata + request/response. Bodies are clipped unless full=1.",
    Type.Object({ exchange_id: Type.String(), full: Type.Optional(Type.Boolean()) }),
    (p) => "/api/agent/traffic/" + encodeURIComponent(p.exchange_id) + (p.full ? "?full=1" : "")));

  pi.registerTool(readTool("artx_search_assets", "ARTX Search Assets",
    "Search assets. Filters: type (root_domain|subdomain|ip|app|http_service|other_service|endpoint), dsl, task_id, company_id, company, limit, offset.",
    Type.Object({
      type: Type.Optional(Type.String()),
      dsl: Type.Optional(Type.String()),
      task_id: Type.Optional(Type.String()),
      company_id: Type.Optional(Type.String()),
      company: Type.Optional(Type.String()),
      limit: Type.Optional(Type.Number()),
      offset: Type.Optional(Type.Number()),
    }),
    (p) => "/api/agent/assets" + qs(p)));

  pi.registerTool(readTool("artx_get_logs", "ARTX Server Logs",
    "Recent server log lines (in-memory ring): since (sequence) and limit (default 500).",
    Type.Object({ since: Type.Optional(Type.Number()), limit: Type.Optional(Type.Number()) }),
    (p) => "/api/agent/logs" + qs(p)));

  pi.registerTool(readTool("artx_get_activity", "ARTX Task Activity",
    "Activity stream of one task: task (id, required), since (cursor), limit, intent (worker intent node id).",
    Type.Object({
      task: Type.String({ description: "task id" }),
      since: Type.Optional(Type.Number()),
      limit: Type.Optional(Type.Number()),
      intent: Type.Optional(Type.String()),
    }),
    (p) => "/api/agent/activity" + qs(p)));

  pi.registerTool(readTool("artx_get_report", "ARTX Task Report",
    "Generated task report document for one task (task=<id>).",
    Type.Object({ task: Type.String({ description: "task id" }) }),
    (p) => "/api/agent/report" + qs({ task: p.task })));

  /* ---------------- write tools (operator confirm) ---------------- */
  pi.registerTool(writeTool("artx_create_task", "ARTX Create Task",
    "Create and launch a new ARTX task. description + goal are required; goal must name a target (URL/host/IP/path) and be >= 80 chars, or include [targetless]. Optional: name, company_ids, source_task_ids, timeout_seconds, turbo, target_gate, seed_first_intent, credentials.",
    Type.Object({
      description: Type.String(),
      goal: Type.String(),
      name: Type.Optional(Type.String()),
      company_ids: Type.Optional(Type.Array(Type.Number())),
      source_task_ids: Type.Optional(Type.Array(Type.String())),
      timeout_seconds: Type.Optional(Type.Number()),
      turbo: Type.Optional(Type.Boolean()),
      target_gate: Type.Optional(Type.Boolean()),
      seed_first_intent: Type.Optional(Type.Boolean()),
      credentials: Type.Optional(Type.Array(Type.Object({
        domain: Type.String(), username: Type.String(), password: Type.Optional(Type.String()), note: Type.Optional(Type.String()),
      }))),
    }),
    "create_task",
    (p) => { const o = { description: p.description, goal: p.goal }; for (const k of ["name","company_ids","source_task_ids","timeout_seconds","turbo","target_gate","seed_first_intent","credentials"]) if (p[k] !== undefined) o[k] = p[k]; return o; },
    (p) => "新建任务: " + String(p.name || p.description || "").slice(0, 80)));

  pi.registerTool(writeTool("artx_control_task", "ARTX Control Task",
    "Pause, resume or resume planning of a task. action: pause | resume | resume_planning.",
    Type.Object({ task_id: Type.String(), action: Type.String({ description: "pause | resume | resume_planning" }) }),
    "control_task",
    (p) => ({ task_id: String(p.task_id), action: String(p.action) }),
    (p) => p.action + " task " + p.task_id));

  pi.registerTool(writeTool("artx_extend_task", "ARTX Extend Task",
    "Extend a running task time budget by seconds (1..3600).",
    Type.Object({ task_id: Type.String(), seconds: Type.Number() }),
    "extend_task",
    (p) => ({ task_id: String(p.task_id), seconds: Number(p.seconds) }),
    (p) => "task " + p.task_id + " +" + p.seconds + "s"));

  pi.registerTool(writeTool("artx_start_retest", "ARTX Start Retest",
    "Start a vulnerability retest session for a finding, with optional notes.",
    Type.Object({ finding_id: Type.Number(), notes: Type.Optional(Type.String()) }),
    "start_retest",
    (p) => ({ finding_id: Number(p.finding_id), notes: p.notes || "" }),
    (p) => "复测 finding " + p.finding_id));

  pi.registerTool(writeTool("artx_add_scope", "ARTX Add Scope",
    "Add an operator-approved task scope entry (grants egress/target access). kind: root_domain|subdomain|ip|cidr|keyword|app|company|collection; value: the domain/IP/CIDR/etc; reason: why.",
    Type.Object({ task_id: Type.String(), kind: Type.String(), value: Type.String(), reason: Type.String() }),
    "add_scope",
    (p) => ({ task_id: String(p.task_id), kind: String(p.kind), value: String(p.value), reason: String(p.reason) }),
    (p) => "task " + p.task_id + " scope " + p.kind + "=" + p.value));

  pi.registerTool(writeTool("artx_patch_finding", "ARTX Patch Finding",
    "Update a finding: status (pending|in_progress|confirmed|resolved|fixed|false_positive|ignored|duplicate|risk_accepted), severity, report_state, name, vulnclass. Note: confirmed requires a verified report (poe>=3) written by the reporter.",
    Type.Object({
      finding_id: Type.Number(),
      status: Type.Optional(Type.String()),
      severity: Type.Optional(Type.String()),
      report_state: Type.Optional(Type.String()),
      name: Type.Optional(Type.String()),
      vulnclass: Type.Optional(Type.String()),
    }),
    "patch_finding",
    (p) => { const o = { finding_id: Number(p.finding_id) }; for (const k of ["status","severity","report_state","name","vulnclass"]) if (p[k] !== undefined) o[k] = p[k]; return o; },
    (p) => "finding " + p.finding_id + (p.status ? " -> " + p.status : "")));
  /* ---------------- Agent 自配置 ---------------- */
  pi.registerTool({
    name: "artx_agent_config",
    label: "ARTX Agent Config",
    description: "读取当前 Agent 配置：模型、思考强度、是否自动选型，以及网关可用模型清单与思考档位。只读。",
    parameters: Type.Object({}),
    async execute() {
      const snap = agentConfigSnapshot();
      return { content: [{ type: "text", text: clip(snap) }], details: { status: 200 } };
    },
  });

  pi.registerTool({
    name: "artx_set_model",
    label: "ARTX Set Model",
    description: "切换 Agent 自身使用的模型（model 为网关模型 ID；auto/auto 表示交给网关路由）。会先请操作员确认。",
    parameters: Type.Object({
      model: Type.String({ description: "模型 ID，例如 auto/gpt-6.2-sol 或 auto/auto" }),
      provider: Type.Optional(Type.String({ description: "可选提供方，默认沿用当前配置" })),
      reason: Type.Optional(Type.String({ description: "为什么切换（会记入日志）" })),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const args = params || {};
      const approved = await confirmWrite(ctx, "artx_set_model", args);
      if (!approved) {
        return { content: [{ type: "text", text: "操作员拒绝了该写操作，未执行。" }], details: { denied: true } };
      }
      try {
        const res = await sendAgentRequest({ action: "set_model", model: args.model, provider: args.provider || "", reason: args.reason || "" }, 30000);
        if (!res.ok) {
          return { content: [{ type: "text", text: "切换失败：" + (res.error || "未知错误") }], details: { status: 500, error: true } };
        }
        return { content: [{ type: "text", text: "已切换模型：" + (res.applied || args.model) + "\n当前配置：" + clip(res.config || {}) }], details: { status: 200, ok: true } };
      } catch (e) {
        return { content: [{ type: "text", text: "切换失败：" + (e && e.message ? e.message : String(e)) }], details: { status: 500, error: true } };
      }
    },
  });

  pi.registerTool({
    name: "artx_set_thinking",
    label: "ARTX Set Thinking",
    description: "切换 Agent 自身的思考强度：off / minimal / low / medium / high / xhigh / max，或 auto。会先请操作员确认。",
    parameters: Type.Object({
      level: Type.String({ description: "off | minimal | low | medium | high | xhigh | max | auto" }),
      reason: Type.Optional(Type.String({ description: "为什么切换（会记入日志）" })),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const args = params || {};
      const approved = await confirmWrite(ctx, "artx_set_thinking", args);
      if (!approved) {
        return { content: [{ type: "text", text: "操作员拒绝了该写操作，未执行。" }], details: { denied: true } };
      }
      try {
        const res = await sendAgentRequest({ action: "set_thinking", level: String(args.level || "").toLowerCase(), reason: args.reason || "" }, 20000);
        if (!res.ok) {
          return { content: [{ type: "text", text: "切换失败：" + (res.error || "未知错误") }], details: { status: 500, error: true } };
        }
        return { content: [{ type: "text", text: "已切换思考强度：" + (res.applied || args.level) }], details: { status: 200, ok: true } };
      } catch (e) {
        return { content: [{ type: "text", text: "切换失败：" + (e && e.message ? e.message : String(e)) }], details: { status: 500, error: true } };
      }
    },
  });
}
