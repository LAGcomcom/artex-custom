import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type {
  CampaignArsenalHit,
  CampaignAuthzCell,
  CampaignAuthzSummary,
  CampaignEvidence,
  CampaignIdentity,
  CampaignLoot,
  CampaignPivot,
  CampaignSession,
  CampaignTopology,
  CampaignWebshell,
} from "@/lib/types";

/** The read-only campaign views, as the inner tabs are ordered. */
export type CampaignView = "loot" | "sessions" | "webshells" | "arsenal" | "pivots" | "topology" | "authz" | "evidence";

export const CAMPAIGN_VIEWS: CampaignView[] = [
  "loot",
  "sessions",
  "webshells",
  "arsenal",
  "pivots",
  "topology",
  "authz",
  "evidence",
];

export type CampaignTabState = {
  view: CampaignView;
  /** Null until that view's first load succeeds. */
  loot: CampaignLoot[] | null;
  sessions: CampaignSession[] | null;
  webshells: CampaignWebshell[] | null;
  arsenal: CampaignArsenalHit[] | null;
  /** The worked/failed/unknown counts, from the same request as the rows. */
  arsenalSummary: Record<string, number> | null;
  topology: CampaignTopology | null;
  pivots: CampaignPivot[] | null;
  authz: { cells: CampaignAuthzCell[]; summary?: CampaignAuthzSummary } | null;
  evidence: CampaignEvidence[] | null;
  /** Which views have been asked for reveal=1 (the operator pressed "show"). */
  revealed: Record<"loot" | "pivots" | "evidence" | "identities" | "webshells", boolean>;
  /** The task's named HTTP identities, with material only when revealed. */
  identities: CampaignIdentity[] | null;
  /** Kind / status filters, kept per view so switching tabs does not reset them. */
  lootKind: string;
  sessionStatus: string;
  webshellStatus: string;
  arsenalResult: string;
  pivotStatus: string;
  authzVerdict: string;
  evidenceProto: string;
  error: string;
  requests: Requests<"reveal">;
};

export type CampaignTabAction =
  | RequestAction<"reveal">
  | { type: "viewChanged"; view: CampaignView }
  | { type: "lootLoaded"; loot: CampaignLoot[] }
  | { type: "sessionsLoaded"; sessions: CampaignSession[] }
  | { type: "webshellsLoaded"; webshells: CampaignWebshell[] }
  | { type: "arsenalLoaded"; hits: CampaignArsenalHit[]; summary: Record<string, number> }
  | { type: "topologyLoaded"; topology: CampaignTopology }
  | { type: "pivotsLoaded"; pivots: CampaignPivot[] }
  | { type: "authzLoaded"; cells: CampaignAuthzCell[]; summary?: CampaignAuthzSummary }
  | { type: "evidenceLoaded"; evidence: CampaignEvidence[] }
  | { type: "identitiesLoaded"; identities: CampaignIdentity[] }
  | { type: "revealChanged"; key: "loot" | "pivots" | "evidence" | "identities" | "webshells"; on: boolean }
  | {
      type: "filterChanged";
      patch: Partial<
        Pick<
          CampaignTabState,
          | "lootKind"
          | "sessionStatus"
          | "webshellStatus"
          | "arsenalResult"
          | "pivotStatus"
          | "authzVerdict"
          | "evidenceProto"
        >
      >;
    }
  | { type: "failed"; error: string };

export const initialCampaignTabState: CampaignTabState = {
  view: "loot",
  loot: null,
  sessions: null,
  webshells: null,
  arsenal: null,
  arsenalSummary: null,
  topology: null,
  pivots: null,
  authz: null,
  evidence: null,
  identities: null,
  revealed: { loot: false, pivots: false, evidence: false, identities: false, webshells: false },
  lootKind: "all",
  sessionStatus: "all",
  webshellStatus: "all",
  arsenalResult: "all",
  pivotStatus: "all",
  authzVerdict: "all",
  evidenceProto: "all",
  error: "",
  requests: createRequests(["reveal"]),
};

export function campaignTabReducer(state: CampaignTabState, action: CampaignTabAction): CampaignTabState {
  if (isRequestAction<"reveal">(action)) return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    // Every loader keeps the state object when the poll returned the same rows,
    // so a 15s poll cannot re-render (or re-sort) a table the operator is reading.
    case "viewChanged":
      return setSlice(state, "view", action.view);
    case "lootLoaded":
      return loaded(state, "loot", action.loot);
    case "sessionsLoaded":
      return loaded(state, "sessions", action.sessions);
    case "webshellsLoaded":
      return loaded(state, "webshells", action.webshells);
    case "arsenalLoaded":
      // The rows and their counts come from one request, so they are one slice:
      // a summary that disagreed with the table would be worse than no summary.
      return loaded({ ...state, arsenalSummary: action.summary }, "arsenal", action.hits);
    case "topologyLoaded":
      return loaded(state, "topology", action.topology);
    case "pivotsLoaded":
      return loaded(state, "pivots", action.pivots);
    case "authzLoaded":
      return loaded(state, "authz", { cells: action.cells, summary: action.summary });
    case "evidenceLoaded":
      return loaded(state, "evidence", action.evidence);
    case "identitiesLoaded":
      return loaded(state, "identities", action.identities);
    case "revealChanged":
      return setSlice(state, "revealed", { ...state.revealed, [action.key]: action.on });
    case "filterChanged":
      return { ...state, ...action.patch };
    case "failed":
      return setSlice(state, "error", action.error);
  }
}

function loaded<K extends keyof CampaignTabState>(
  state: CampaignTabState,
  key: K,
  next: CampaignTabState[K],
): CampaignTabState {
  if (!state.error && JSON.stringify(state[key]) === JSON.stringify(next)) return state;
  return { ...state, [key]: next, error: "" };
}

/**
 * activeRows is the row count of the current view, for the tab badges. It reads
 * the loaded slice only — an unloaded view reports 0 rather than triggering a
 * fetch from a pure function.
 */
export function activeRowCount(state: CampaignTabState): number {
  switch (state.view) {
    case "loot":
      return state.loot?.length ?? 0;
    case "sessions":
      return state.sessions?.length ?? 0;
    case "webshells":
      return state.webshells?.length ?? 0;
    case "arsenal":
      return state.arsenal?.length ?? 0;
    case "topology":
      return state.topology?.nodes.length ?? 0;
    case "pivots":
      return state.pivots?.length ?? 0;
    case "authz":
      return state.authz?.cells.length ?? 0;
    case "evidence":
      return state.evidence?.length ?? 0;
  }
}

/**
 * authzLeadCount counts the cells whose responses differed — leads, not
 * findings. The card header shows it so an operator sees "there is something to
 * look at" without opening the tab.
 */
export function authzLeadCount(state: CampaignTabState): number {
  return state.authz?.summary?.different?.length ?? 0;
}
