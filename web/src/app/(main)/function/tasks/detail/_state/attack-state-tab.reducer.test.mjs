import {
  attackStateTabReducer,
  graphEdges,
  initialAttackStateTabState,
  phaseProgress,
  visibleEntities,
} from "./attack-state-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const entity = (over) => ({
  id: 1,
  task_id: 1,
  kind: "host",
  key: "host:10.0.0.5",
  confidence: "observed",
  created_at: "",
  updated_at: "",
  ...over,
});

const snapshot = (entities, edges = []) => ({ entities, edges, counts: {} });

test("an unchanged poll keeps the same state object; a changed one does not", () => {
  const first = snapshot([entity({})]);
  const s = attackStateTabReducer(initialAttackStateTabState, { type: "stateLoaded", state: first });
  assert.equal(attackStateTabReducer(s, { type: "stateLoaded", state: structuredClone(first) }), s);
  const changed = snapshot([entity({ id: 2, key: "host:10.0.0.6" })]);
  assert.notEqual(attackStateTabReducer(s, { type: "stateLoaded", state: changed }), s);
});

test("a load clears a previous error so the banner does not stick", () => {
  const failed = attackStateTabReducer(initialAttackStateTabState, { type: "failed", error: "offline" });
  const loaded = attackStateTabReducer(failed, { type: "stateLoaded", state: snapshot([entity({})]) });
  assert.equal(loaded.error, "");
});

test("the phase block only re-renders when the spine actually moved", () => {
  const phase = { phases: [{ task_id: 1, phase: "recon", status: "active", updated_at: "" }], current: "recon" };
  const s = attackStateTabReducer(initialAttackStateTabState, { type: "phaseLoaded", phase });
  assert.equal(attackStateTabReducer(s, { type: "phaseLoaded", phase: structuredClone(phase) }), s);
  const moved = { phases: [{ task_id: 1, phase: "recon", status: "done", updated_at: "" }], current: "surface" };
  assert.notEqual(attackStateTabReducer(s, { type: "phaseLoaded", phase: moved }), s);
});

test("kind and query filter the table, and the graph never draws a dangling edge", () => {
  const host = entity({ id: 1, kind: "host", key: "host:10.0.0.5" });
  const cred = entity({ id: 2, kind: "credential", key: "cred:7", label: "svc_deploy" });
  const edge = { id: 1, task_id: 1, src_id: 1, dst_id: 2, src: "host:10.0.0.5", rel: "has", dst: "cred:7", confidence: "observed", created_at: "" };
  let s = attackStateTabReducer(initialAttackStateTabState, { type: "stateLoaded", state: snapshot([host, cred], [edge]) });
  assert.equal(visibleEntities(s).length, 2);
  assert.equal(graphEdges(s, visibleEntities(s)).length, 1);

  s = attackStateTabReducer(s, { type: "kindChanged", kind: "host" });
  assert.deepEqual(visibleEntities(s).map((e) => e.key), ["host:10.0.0.5"]);
  assert.equal(graphEdges(s, visibleEntities(s)).length, 0);

  s = attackStateTabReducer(s, { type: "kindChanged", kind: "all" });
  s = attackStateTabReducer(s, { type: "queryChanged", query: "svc_deploy" });
  assert.deepEqual(visibleEntities(s).map((e) => e.key), ["cred:7"]);
});

test("the query matches keys, labels and non-secret props", () => {
  const e = entity({ kind: "service", key: "service:10.0.0.5:443", label: "admin portal", props: { port: 443, proto: "https" } });
  const s = attackStateTabReducer(initialAttackStateTabState, { type: "stateLoaded", state: snapshot([e]) });
  for (const q of ["admin", "SERVICE:", "https"]) {
    assert.equal(visibleEntities(attackStateTabReducer(s, { type: "queryChanged", query: q })).length, 1, q);
  }
  assert.equal(visibleEntities(attackStateTabReducer(s, { type: "queryChanged", query: "nothing" })).length, 0);
});

test("phase progress is null for a task the phase engine never seeded", () => {
  assert.equal(phaseProgress(null), null);
  assert.equal(phaseProgress({ phases: [], current: "" }), null);
  const progress = phaseProgress({
    phases: [
      { task_id: 1, phase: "recon", status: "done", updated_at: "" },
      { task_id: 1, phase: "surface", status: "skipped", updated_at: "" },
      { task_id: 1, phase: "vuln", status: "active", updated_at: "" },
    ],
    current: "vuln",
  });
  assert.deepEqual(progress, { done: 2, total: 3, current: "vuln" });
});
