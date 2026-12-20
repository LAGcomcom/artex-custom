import { setSlice } from "@/lib/reducers/slice";
import type { AttackEntity, AttackEntityKind, AttackStateOverview, TaskPhaseOverview } from "@/lib/types";

/** The kinds the graph and the table both group by, in reading order. */
export const ATTACK_ENTITY_KINDS: AttackEntityKind[] = [
  "host",
  "service",
  "identity",
  "credential",
  "session",
  "privilege",
  "pivot",
  "loot",
  "cloud_role",
];

export type AttackStateTabState = {
  /** Null until the first load succeeds; [] means the task owns nothing yet. */
  state: AttackStateOverview | null;
  phase: TaskPhaseOverview | null;
  /** Entity kind filter for the table ("all" = every kind). */
  kind: AttackEntityKind | "all";
  query: string;
  /** Last load error, shown above the table; a poll failure keeps the last good data. */
  error: string;
};

export type AttackStateTabAction =
  | { type: "stateLoaded"; state: AttackStateOverview }
  | { type: "phaseLoaded"; phase: TaskPhaseOverview }
  | { type: "kindChanged"; kind: AttackEntityKind | "all" }
  | { type: "queryChanged"; query: string }
  | { type: "failed"; error: string };

export const initialAttackStateTabState: AttackStateTabState = {
  state: null,
  phase: null,
  kind: "all",
  query: "",
  error: "",
};

export function attackStateTabReducer(state: AttackStateTabState, action: AttackStateTabAction): AttackStateTabState {
  switch (action.type) {
    case "stateLoaded": {
      // The tab polls; an unchanged snapshot returns the same object so React can
      // bail out of the update (and the graph keeps its dragged positions).
      if (!state.error && sameState(state.state, action.state)) return state;
      return { ...state, state: action.state, error: "" };
    }
    case "phaseLoaded": {
      if (!state.error && samePhase(state.phase, action.phase)) return state;
      return { ...state, phase: action.phase, error: "" };
    }
    case "kindChanged":
      return setSlice(state, "kind", action.kind);
    case "queryChanged":
      return setSlice(state, "query", action.query);
    case "failed":
      return setSlice(state, "error", action.error);
  }
}

function sameState(a: AttackStateOverview | null, b: AttackStateOverview): boolean {
  if (!a) return false;
  return JSON.stringify([a.entities, a.edges, a.counts]) === JSON.stringify([b.entities, b.edges, b.counts]);
}

function samePhase(a: TaskPhaseOverview | null, b: TaskPhaseOverview): boolean {
  if (!a) return false;
  return JSON.stringify([a.phases, a.current]) === JSON.stringify([b.phases, b.current]);
}

/** visibleEntities applies the kind filter and the free-text query. */
export function visibleEntities(state: AttackStateTabState): AttackEntity[] {
  const all = state.state?.entities ?? [];
  const q = state.query.trim().toLowerCase();
  return all.filter((e) => {
    if (state.kind !== "all" && e.kind !== state.kind) return false;
    if (!q) return true;
    return (
      e.key.toLowerCase().includes(q) ||
      (e.label ?? "").toLowerCase().includes(q) ||
      JSON.stringify(e.props ?? {})
        .toLowerCase()
        .includes(q)
    );
  });
}

/**
 * graphEdges keeps only the edges whose two ends are both visible, so the graph
 * never draws a dangling edge to a filtered-out entity.
 */
export function graphEdges(state: AttackStateTabState, visible: AttackEntity[]) {
  const keys = new Set(visible.map((e) => e.key));
  return (state.state?.edges ?? []).filter((e) => keys.has(e.src) && keys.has(e.dst));
}

/**
 * phaseProgress summarises the six-stage spine for the header strip: how many
 * stages are done and which one is current. A task with no phase rows reports
 * null so the UI can say "not tracked" instead of drawing a false 0/6.
 */
export function phaseProgress(
  phase: TaskPhaseOverview | null,
): { done: number; total: number; current: string } | null {
  if (!phase || phase.phases.length === 0) return null;
  return {
    done: phase.phases.filter((p) => p.status === "done" || p.status === "skipped").length,
    total: phase.phases.length,
    current: phase.current,
  };
}
