// ARTX launcher — PI provider catalog & provider connectivity test.
// Usage:
//   node catalog.mjs catalog <agentDir>
//   node catalog.mjs test <agentDir> <providerId> [modelId]
import { join } from "node:path";
import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import { getSupportedThinkingLevels } from "@earendil-works/pi-ai";
import { builtinProviders } from "@earendil-works/pi-ai/providers/all";

const [, , mode, agentDir, arg1, arg2] = process.argv;

function out(obj) {
  process.stdout.write(JSON.stringify(obj));
}

async function makeRuntime() {
  const rt = await ModelRuntime.create({
    authPath: join(agentDir, "auth.json"),
    modelsPath: join(agentDir, "models.json"),
    allowModelNetwork: false,
  });
  await rt.refresh({ allowNetwork: false });
  return rt;
}

async function cmdCatalog() {
  const builtin = new Set(builtinProviders().map((p) => p.id));
  const rt = await makeRuntime();
  const providers = rt.getProviders().map((p) => {
    const st = rt.getProviderAuthStatus(p.id) || {};
    const models = (rt.getModels(p.id) || []).map((m) => ({
      id: m.id,
      name: m.name || m.id,
      api: m.api || "",
      reasoning: !!m.reasoning,
      contextWindow: m.contextWindow || 0,
      maxTokens: m.maxTokens || 0,
      image: Array.isArray(m.input) && m.input.includes("image"),
      levels: getSupportedThinkingLevels(m),
    }));
    return {
      id: p.id,
      name: p.name || p.id,
      baseUrl: p.baseUrl || "",
      builtin: builtin.has(p.id),
      oauth: !!(p.auth && p.auth.oauth),
      apiKeyLogin: !!(p.auth && p.auth.apiKey && p.auth.apiKey.login),
      configured: !!st.configured,
      source: st.source || "",
      label: st.label || "",
      models,
    };
  });
  out({ ok: true, providers });
}

async function cmdTest() {
  const provider = String(arg1 || "").trim();
  const modelId = String(arg2 || "").trim();
  const rt = await makeRuntime();
  const model = (modelId && rt.getModel(provider, modelId)) || (rt.getModels(provider) || [])[0];
  if (!model) {
    out({ ok: false, error: "该 provider 下没有可用模型" });
    return;
  }
  try {
    await rt.completeSimple(model, { messages: [{ role: "user", content: "ping", timestamp: Date.now() }] });
    out({ ok: true, modelId: model.id });
  } catch (e) {
    out({ ok: false, modelId: model.id, error: e && e.message ? e.message : String(e) });
  }
}

try {
  if (mode === "catalog") await cmdCatalog();
  else if (mode === "test") await cmdTest();
  else { out({ ok: false, error: "unknown mode: " + mode }); process.exit(2); }
} catch (e) {
  out({ ok: false, error: e && e.message ? e.message : String(e) });
  process.exit(1);
}
