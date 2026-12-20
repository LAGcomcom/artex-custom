import { setSlice } from "@/lib/reducers/slice";
import type { AttackPathView } from "@/lib/types";

export type AttackPathsTabState = {
  /** Null until the first load succeeds; [] means no path was created yet. */
  paths: AttackPathView[] | null;
  /** Path ids whose steps are expanded (the next step is always visible). */
  expanded: Set<string>;
  error: string;
};

export type AttackPathsTabAction =
  | { type: "pathsLoaded"; paths: AttackPathView[] }
  | { type: "pathToggled"; id: string }
  | { type: "failed"; error: string };

export const initialAttackPathsTabState: AttackPathsTabState = {
  paths: null,
  expanded: new Set<string>(),
  error: "",
};

export function attackPathsTabReducer(state: AttackPathsTabState, action: AttackPathsTabAction): AttackPathsTabState {
  switch (action.type) {
    case "pathsLoaded": {
      // A poll that returns the same paths (readiness included) keeps the state
      // object, so an expanded card does not collapse under the operator.
      if (!state.error && JSON.stringify(state.paths) === JSON.stringify(action.paths)) return state;
      return { ...state, paths: action.paths, error: "" };
    }
    case "pathToggled": {
      const expanded = new Set(state.expanded);
      if (expanded.has(action.id)) expanded.delete(action.id);
      else expanded.add(action.id);
      return setSlice(state, "expanded", expanded);
    }
    case "failed":
      return setSlice(state, "error", action.error);
  }
}

/**
 * sortPaths orders by priority (higher first) then by id, matching the order the
 * planner considers them in. Achieved and abandoned paths sink to the bottom:
 * they are history, not the next move.
 */
export function sortPaths(paths: AttackPathView[]): AttackPathView[] {
  const rank = (p: AttackPathView) => (p.status === "active" ? 0 : p.status === "achieved" ? 1 : 2);
  return [...paths].sort((a, b) => rank(a) - rank(b) || b.priority - a.priority || a.id - b.id);
}

/**
 * nextStep returns the step the path is waiting on: the backend's next_step_id
 * when it set one, else the first step that is not done or skipped. The console
 * never re-judges readiness — that is the backend's call — it only picks which
 * step to highlight.
 */
export function nextStep(path: AttackPathView) {
  if (path.next_step_id !== undefined) {
    const byID = path.steps.find((s) => s.id === path.next_step_id);
    if (byID) return byID;
  }
  return path.steps.find((s) => s.status !== "done" && s.status !== "skipped");
}

/** pathProgress counts finished steps, for the card's header line. */
export function pathProgress(path: AttackPathView): { done: number; total: number } {
  return {
    done: path.steps.filter((s) => s.status === "done" || s.status === "skipped").length,
    total: path.steps.length,
  };
}
