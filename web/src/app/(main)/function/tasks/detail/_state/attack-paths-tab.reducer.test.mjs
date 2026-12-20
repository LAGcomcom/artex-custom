import {
  attackPathsTabReducer,
  initialAttackPathsTabState,
  nextStep,
  pathProgress,
  sortPaths,
} from "./attack-paths-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const step = (over) => ({
  id: 1,
  seq: 1,
  title: "get a foothold",
  action: "exploit the upload",
  status: "pending",
  preconditions: [],
  effects: [],
  ready: false,
  ...over,
});

const path = (over) => ({
  id: 1,
  name: "upload to shell",
  objective: "own the app server",
  status: "active",
  priority: 0,
  steps: [step({})],
  ...over,
});

test("an unchanged poll keeps the state object so expanded cards stay open", () => {
  const first = [path({})];
  const s = attackPathsTabReducer(initialAttackPathsTabState, { type: "pathsLoaded", paths: first });
  assert.equal(attackPathsTabReducer(s, { type: "pathsLoaded", paths: structuredClone(first) }), s);
  const changed = [path({ steps: [step({ status: "done" })] })];
  assert.notEqual(attackPathsTabReducer(s, { type: "pathsLoaded", paths: changed }), s);
});

test("toggling a card flips only that card", () => {
  let s = attackPathsTabReducer(initialAttackPathsTabState, { type: "pathsLoaded", paths: [path({}), path({ id: 2 })] });
  s = attackPathsTabReducer(s, { type: "pathToggled", id: "1" });
  assert.deepEqual([...s.expanded], ["1"]);
  s = attackPathsTabReducer(s, { type: "pathToggled", id: "2" });
  assert.deepEqual([...s.expanded].sort(), ["1", "2"]);
  s = attackPathsTabReducer(s, { type: "pathToggled", id: "1" });
  assert.deepEqual([...s.expanded], ["2"]);
});

test("paths sort by status then priority: the next move comes first", () => {
  const sorted = sortPaths([
    path({ id: 3, status: "achieved", priority: 9 }),
    path({ id: 2, status: "active", priority: 1 }),
    path({ id: 1, status: "active", priority: 5 }),
    path({ id: 4, status: "abandoned", priority: 9 }),
  ]);
  assert.deepEqual(sorted.map((p) => p.id), [1, 2, 3, 4]);
});

test("the highlighted step is the backend's next step, never a console judgement", () => {
  const steps = [step({ id: 10, seq: 1, status: "done" }), step({ id: 11, seq: 2, status: "pending", ready: true }), step({ id: 12, seq: 3, status: "pending" })];
  assert.equal(nextStep(path({ steps, next_step_id: 11 })).id, 11);
  // Without next_step_id the first unfinished step is the one to show.
  assert.equal(nextStep(path({ steps })).id, 11);
  // A finished path highlights nothing.
  assert.equal(nextStep(path({ steps: [step({ id: 1, status: "done" })] })), undefined);
});

test("progress counts done and skipped steps", () => {
  const p = path({ steps: [step({ id: 1, status: "done" }), step({ id: 2, status: "skipped" }), step({ id: 3, status: "pending" })] });
  assert.deepEqual(pathProgress(p), { done: 2, total: 3 });
});
