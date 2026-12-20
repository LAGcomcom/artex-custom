"use client";

import * as React from "react";

import { EyeIcon, EyeOffIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { http } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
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

import {
  activeRowCount,
  CAMPAIGN_VIEWS,
  type CampaignView,
  campaignTabReducer,
  initialCampaignTabState,
} from "../_state/campaign-tab.reducer";

type CampaignPageMeta = { total?: number; truncated?: boolean };

type LootResponse = { loot?: CampaignLoot[] | null; total?: number; truncated?: boolean };
type SessionsResponse = { sessions?: CampaignSession[] | null; total?: number; truncated?: boolean };
type WebshellsResponse = { webshells?: CampaignWebshell[] | null; total?: number; truncated?: boolean };
type ArsenalResponse = {
  hits?: CampaignArsenalHit[] | null;
  summary?: Record<string, number>;
  total?: number;
  truncated?: boolean;
};
type TopologyResponse = {
  nodes?: CampaignTopology["nodes"] | null;
  edges?: CampaignTopology["edges"] | null;
  count?: CampaignTopology["count"];
  total?: number;
  truncated?: boolean;
};
type PivotsResponse = { pivots?: CampaignPivot[] | null; total?: number; truncated?: boolean };
type AuthzResponse = {
  cells?: CampaignAuthzCell[] | null;
  summary?: CampaignAuthzSummary;
  total?: number;
  truncated?: boolean;
};
type EvidenceResponse = { evidence?: CampaignEvidence[] | null; total?: number; truncated?: boolean };
type IdentitiesResponse = { identities?: CampaignIdentity[] | null; total?: number; truncated?: boolean };
type EvidenceKindsResponse = { kinds?: string[] | null };

const asArray = <T,>(items: T[] | null | undefined): T[] => items ?? [];

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function campaignPath(path: string, taskId: string, params: Record<string, string | number | undefined> = {}): string {
  const query = new URLSearchParams();
  if (taskId) query.set("task", taskId);
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === "") continue;
    query.set(key, String(value));
  }
  const encoded = query.toString();
  return encoded ? `${path}?${encoded}` : path;
}

function readPageMeta(response: { total?: number; truncated?: boolean }): CampaignPageMeta {
  return {
    ...(typeof response.total === "number" ? { total: response.total } : {}),
    ...(response.truncated === true ? { truncated: true } : {}),
  };
}

// What the engagement obtained, as opposed to what it tried: loot, footholds,
// reachability, access-control coverage and non-HTTP protocol evidence.
//
// Read-only by design (the campaign API is read-only too): a human editing a
// hash or a bind password in the console is a corruption risk, and every write
// already has an agent tool the model has to justify. Values are redacted until
// the operator presses "show", which re-requests that view with reveal=1.
export function CampaignTab({ taskId, terminal = false }: { taskId: string; terminal?: boolean }) {
  // The page also keys this component by task id. Keying the stateful body here
  // keeps the reset correct even when a caller renders the tab without a key:
  // every slice, reveal toggle and in-flight request belongs to one task only.
  return <CampaignTabBody key={taskId} taskId={taskId} terminal={terminal} />;
}

function CampaignTabBody({ taskId, terminal }: { taskId: string; terminal: boolean }) {
  const [state, dispatch] = React.useReducer(campaignTabReducer, initialCampaignTabState);
  const {
    view,
    loot,
    sessions,
    webshells,
    arsenal,
    arsenalSummary,
    topology,
    pivots,
    authz,
    evidence,
    identities,
    revealed,
    error,
  } = state;
  const [pageMeta, setPageMeta] = React.useState<Partial<Record<CampaignView, CampaignPageMeta>>>({});

  const taskIdRef = React.useRef(taskId);
  React.useEffect(() => {
    taskIdRef.current = taskId;
  }, [taskId]);

  // Every request registers its controller here. Unmount (including the task-id
  // remount above) aborts all of them, so no late response can repaint the new
  // task with the old task's rows.
  const controllers = React.useRef<Set<AbortController>>(new Set());
  const requestSeq = React.useRef<Record<string, number>>({});
  React.useEffect(() => {
    const active = controllers.current;
    return () => {
      // A task switch remounts this body (key={taskId}), so this cleanup runs
      // for both an id change and a real unmount.
      for (const controller of active) controller.abort();
      active.clear();
      requestSeq.current = {};
    };
  }, []);

  // beginRequest returns both halves of the isolation: an AbortSignal for the
  // network layer and isCurrent() for the dispatch layer. A response is only
  // allowed to touch state when its task id and per-view sequence are still the
  // current ones; task switches and superseded filter changes both fail closed.
  const beginRequest = React.useCallback(
    (key: string) => {
      const controller = new AbortController();
      controllers.current.add(controller);
      const requestedTaskId = taskId;
      const sequence = (requestSeq.current[key] ?? 0) + 1;
      requestSeq.current[key] = sequence;
      return {
        controller,
        signal: controller.signal,
        isCurrent: () =>
          !controller.signal.aborted && taskIdRef.current === requestedTaskId && requestSeq.current[key] === sequence,
        finish: () => {
          controllers.current.delete(controller);
        },
      };
    },
    [taskId],
  );

  const loadLoot = React.useCallback(async () => {
    const request = beginRequest("loot");
    try {
      const response = await http<LootResponse>(
        campaignPath("/campaign/loot", taskId, {
          kind: state.lootKind !== "all" ? state.lootKind : undefined,
          reveal: revealed.loot ? "1" : undefined,
          limit: 200,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "lootLoaded", loot: asArray(response.loot) });
      setPageMeta((previous) => ({ ...previous, loot: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, revealed.loot, state.lootKind, taskId]);

  const loadSessions = React.useCallback(async () => {
    const request = beginRequest("sessions");
    try {
      const response = await http<SessionsResponse>(
        campaignPath("/campaign/sessions", taskId, {
          status: state.sessionStatus !== "all" ? state.sessionStatus : undefined,
          limit: 200,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "sessionsLoaded", sessions: asArray(response.sessions) });
      setPageMeta((previous) => ({ ...previous, sessions: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, state.sessionStatus, taskId]);

  const loadWebshells = React.useCallback(async () => {
    const request = beginRequest("webshells");
    try {
      const response = await http<WebshellsResponse>(
        campaignPath("/campaign/webshells", taskId, {
          status: state.webshellStatus !== "all" ? state.webshellStatus : undefined,
          reveal: revealed.webshells ? "1" : undefined,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "webshellsLoaded", webshells: asArray(response.webshells) });
      setPageMeta((previous) => ({ ...previous, webshells: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, revealed.webshells, state.webshellStatus, taskId]);

  // markWebshell records an operator check through the existing POST route.
  // Without this call that route had no caller anywhere in the console.
  const markWebshell = React.useCallback(
    async (id: number, status: "alive" | "dead") => {
      const request = beginRequest(`webshell-status-${id}`);
      try {
        await http<{ ok: boolean }>(campaignPath(`/campaign/webshells/${id}/status`, taskId), {
          method: "POST",
          body: JSON.stringify({ status, notes: "" }),
          signal: request.signal,
        });
        if (!request.isCurrent()) return;
        await loadWebshells();
      } catch (markError) {
        if (!request.isCurrent()) return;
        dispatch({ type: "failed", error: errorText(markError) });
      } finally {
        request.finish();
      }
    },
    [beginRequest, loadWebshells, taskId],
  );

  // Protocol options come from the backend enum, not a hardcoded list.
  const [evidenceKinds, setEvidenceKinds] = React.useState<string[]>([]);
  React.useEffect(() => {
    const request = beginRequest("evidence-kinds");
    void http<EvidenceKindsResponse>(campaignPath("/campaign/evidence/kinds", taskId), {
      signal: request.signal,
      cache: "no-store",
    })
      .then((response) => {
        if (request.isCurrent()) setEvidenceKinds(asArray(response.kinds));
      })
      .catch(() => {
        if (request.isCurrent()) setEvidenceKinds([]);
      })
      .finally(() => request.finish());
  }, [beginRequest, taskId]);

  const loadArsenal = React.useCallback(async () => {
    const request = beginRequest("arsenal");
    try {
      const response = await http<ArsenalResponse>(
        campaignPath("/campaign/arsenal", taskId, {
          result: state.arsenalResult !== "all" ? state.arsenalResult : undefined,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "arsenalLoaded", hits: asArray(response.hits), summary: response.summary ?? {} });
      setPageMeta((previous) => ({ ...previous, arsenal: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, state.arsenalResult, taskId]);

  const loadTopology = React.useCallback(async () => {
    const request = beginRequest("topology");
    try {
      const response = await http<TopologyResponse>(campaignPath("/campaign/topology", taskId), {
        signal: request.signal,
        cache: "no-store",
      });
      if (!request.isCurrent()) return;
      dispatch({
        type: "topologyLoaded",
        topology: {
          nodes: asArray(response.nodes),
          edges: asArray(response.edges),
          count: response.count ?? { sessions: 0, pivots: 0, loot: 0, webshells: 0 },
        },
      });
      setPageMeta((previous) => ({ ...previous, topology: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, taskId]);

  const loadPivots = React.useCallback(async () => {
    const request = beginRequest("pivots");
    try {
      const response = await http<PivotsResponse>(
        campaignPath("/campaign/pivots", taskId, {
          status: state.pivotStatus !== "all" ? state.pivotStatus : undefined,
          reveal: revealed.pivots ? "1" : undefined,
          limit: 200,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "pivotsLoaded", pivots: asArray(response.pivots) });
      setPageMeta((previous) => ({ ...previous, pivots: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, revealed.pivots, state.pivotStatus, taskId]);

  const loadAuthz = React.useCallback(async () => {
    const request = beginRequest("authz");
    try {
      const response = await http<AuthzResponse>(
        campaignPath("/campaign/authz", taskId, {
          verdict: state.authzVerdict !== "all" ? state.authzVerdict : undefined,
          limit: 500,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "authzLoaded", cells: asArray(response.cells), summary: response.summary });
      setPageMeta((previous) => ({ ...previous, authz: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, state.authzVerdict, taskId]);

  const loadEvidence = React.useCallback(async () => {
    const request = beginRequest("evidence");
    try {
      const response = await http<EvidenceResponse>(
        campaignPath("/campaign/evidence", taskId, {
          proto: state.evidenceProto !== "all" ? state.evidenceProto : undefined,
          reveal: revealed.evidence ? "1" : undefined,
          limit: 200,
        }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "evidenceLoaded", evidence: asArray(response.evidence) });
      setPageMeta((previous) => ({ ...previous, evidence: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, revealed.evidence, state.evidenceProto, taskId]);

  const loadIdentities = React.useCallback(async () => {
    const request = beginRequest("identities");
    try {
      const response = await http<IdentitiesResponse>(
        campaignPath("/campaign/identities", taskId, { reveal: revealed.identities ? "1" : undefined }),
        { signal: request.signal, cache: "no-store" },
      );
      if (!request.isCurrent()) return;
      dispatch({ type: "identitiesLoaded", identities: asArray(response.identities) });
      setPageMeta((previous) => ({ ...previous, identities: readPageMeta(response) }));
    } catch (loadError) {
      if (!request.isCurrent()) return;
      dispatch({ type: "failed", error: errorText(loadError) });
    } finally {
      request.finish();
    }
  }, [beginRequest, revealed.identities, taskId]);

  // Each view loads only while it is on screen: five tabs polling five endpoints
  // would be five times the work for data nobody is looking at. setVisibleInterval
  // additionally stops every timer while the browser tab is hidden. A terminal
  // task still gets its initial snapshot, but nothing polls it afterwards.
  React.useEffect(() => {
    if (view !== "loot") return;
    void loadLoot();
    if (terminal) return;
    return setVisibleInterval(loadLoot, 15000);
  }, [view, loadLoot, terminal]);
  React.useEffect(() => {
    if (view !== "sessions") return;
    void loadSessions();
    if (terminal) return;
    return setVisibleInterval(loadSessions, 15000);
  }, [view, loadSessions, terminal]);
  React.useEffect(() => {
    if (view !== "webshells") return;
    void loadWebshells();
    if (terminal) return;
    return setVisibleInterval(loadWebshells, 15000);
  }, [view, loadWebshells, terminal]);
  React.useEffect(() => {
    if (view !== "arsenal") return;
    void loadArsenal();
    if (terminal) return;
    return setVisibleInterval(loadArsenal, 20000);
  }, [view, loadArsenal, terminal]);
  React.useEffect(() => {
    if (view !== "topology") return;
    void loadTopology();
    if (terminal) return;
    return setVisibleInterval(loadTopology, 20000);
  }, [view, loadTopology, terminal]);
  React.useEffect(() => {
    if (view !== "pivots") return;
    void loadPivots();
    if (terminal) return;
    return setVisibleInterval(loadPivots, 15000);
  }, [view, loadPivots, terminal]);
  React.useEffect(() => {
    if (view !== "authz") return;
    void loadAuthz();
    if (terminal) return;
    return setVisibleInterval(loadAuthz, 15000);
  }, [view, loadAuthz, terminal]);
  React.useEffect(() => {
    if (view !== "evidence") return;
    void loadEvidence();
    if (terminal) return;
    return setVisibleInterval(loadEvidence, 15000);
  }, [view, loadEvidence, terminal]);
  React.useEffect(() => {
    if (view !== "sessions") return;
    void loadIdentities();
    if (terminal) return;
    return setVisibleInterval(loadIdentities, 15000);
  }, [view, loadIdentities, terminal]);

  return (
    <Card>
      <CardHeader className="gap-1">
        <CardTitle>{t("Campaign")}</CardTitle>
        <CardDescription>
          {t(
            "What this engagement obtained: collected material, footholds, reachability, access-control coverage and non-HTTP evidence. Values stay hidden until you show them.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        <Tabs value={view} onValueChange={(v) => dispatch({ type: "viewChanged", view: v as CampaignView })}>
          <TabsList variant="default">
            {CAMPAIGN_VIEWS.map((v) => (
              <TabsTrigger key={v} value={v}>
                {campaignViewLabel(v)}
                {state.view === v && activeRowCount(state) > 0 ? (
                  <span className="ml-1.5 text-muted-foreground text-xs tabular-nums">{activeRowCount(state)}</span>
                ) : null}
              </TabsTrigger>
            ))}
          </TabsList>

          <TabsContent value="loot" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.lootKind}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { lootKind: v } })}
              >
                <SelectTrigger size="sm" className="w-40">
                  <SelectValue placeholder={t("Kind")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All kinds")}</SelectItem>
                  {[
                    "password",
                    "ntlm",
                    "netntlm",
                    "sha1",
                    "sha512",
                    "kerberos_ticket",
                    "ssh_key",
                    "certificate",
                    "cookie",
                    "token",
                    "api_key",
                    "other",
                  ].map((k) => (
                    <SelectItem key={k} value={k}>
                      {k}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <RevealButton
                on={revealed.loot}
                onClick={() => dispatch({ type: "revealChanged", key: "loot", on: !revealed.loot })}
              />
            </div>
            {loot !== null && loot.length > 0 ? <TruncatedNote meta={pageMeta.loot} count={loot.length} /> : null}
            {loot === null ? (
              <Skeleton className="h-24 w-full" />
            ) : loot.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No material collected")}</EmptyTitle>
                  <EmptyDescription>
                    {t("The agent records hashes, tickets, keys, cookies and API keys with loot_add.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Kind")}</TableHead>
                      <TableHead>{t("Host")}</TableHead>
                      <TableHead>{t("Username")}</TableHead>
                      <TableHead>{t("Usable for")}</TableHead>
                      <TableHead>{t("Value")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {loot.map((l) => (
                      <TableRow key={l.id}>
                        <TableCell>
                          <Badge variant="outline">{l.kind}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">{l.host ?? "-"}</TableCell>
                        <TableCell className="font-mono text-xs">{l.username ?? "-"}</TableCell>
                        <TableCell className="max-w-56 truncate text-xs">{l.usable_for ?? "-"}</TableCell>
                        <TableCell className="max-w-64">
                          {l.value !== undefined ? (
                            <code className="block truncate rounded bg-muted px-2 py-0.5 text-xs">{l.value}</code>
                          ) : (
                            <span className="text-muted-foreground text-xs">{lootHiddenLabel(l)}</span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>

          <TabsContent value="sessions" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.sessionStatus}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { sessionStatus: v } })}
              >
                <SelectTrigger size="sm" className="w-36">
                  <SelectValue placeholder={t("Status")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All statuses")}</SelectItem>
                  <SelectItem value="open">{t("Open")}</SelectItem>
                  <SelectItem value="closed">{t("Closed")}</SelectItem>
                  <SelectItem value="lost">{t("Lost")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {sessions !== null && sessions.length > 0 ? (
              <TruncatedNote meta={pageMeta.sessions} count={sessions.length} />
            ) : null}
            {sessions === null ? (
              <Skeleton className="h-24 w-full" />
            ) : sessions.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No foothold recorded")}</EmptyTitle>
                  <EmptyDescription>
                    {t("A session is recorded with session_add right after authentication succeeds.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Protocol")}</TableHead>
                      <TableHead>{t("Host")}</TableHead>
                      <TableHead>{t("Identity")}</TableHead>
                      <TableHead>{t("Privilege")}</TableHead>
                      <TableHead>{t("Status")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sessions.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell className="font-mono text-xs">{s.proto}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.host}
                          {s.port ? ":" + s.port : ""}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{s.identity ?? "-"}</TableCell>
                        <TableCell className="text-xs">{s.privilege ?? "-"}</TableCell>
                        <TableCell>
                          <Badge variant={s.status === "open" ? "secondary" : "outline"}>{s.status}</Badge>
                          {s.has_shell ? (
                            <span className="text-muted-foreground ml-1.5 text-[11px]">{t("Interactive shell")}</span>
                          ) : null}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}

            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h4 className="text-sm font-medium">{t("HTTP identities")}</h4>
                <RevealButton
                  on={revealed.identities}
                  label={t("Show HTTP identities")}
                  onClick={() => dispatch({ type: "revealChanged", key: "identities", on: !revealed.identities })}
                />
              </div>
              <p className="text-muted-foreground text-xs">
                {t(
                  "Named authentication material the Web tools reference by name (http_identity / http_login). Header and cookie values stay hidden until you show them.",
                )}
              </p>
              {identities === null ? (
                <Skeleton className="h-16 w-full" />
              ) : identities.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyTitle>{t("No HTTP identity")}</EmptyTitle>
                    <EmptyDescription>
                      {t("Create one with http_login after a successful login, or with http_identity.")}
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <div className="flex flex-col divide-y rounded-md border">
                  {identities.map((it) => (
                    <div key={it.id} className="flex flex-wrap items-center gap-2 p-2.5">
                      <code className="text-sm font-medium">{it.name}</code>
                      <Badge variant={it.source === "agent" ? "secondary" : "outline"}>
                        {it.source === "agent" ? t("agent-recorded") : t("declared")}
                      </Badge>
                      {it.base_url ? (
                        <span className="text-muted-foreground font-mono text-xs">{it.base_url}</span>
                      ) : null}
                      <span className="text-muted-foreground ml-auto text-xs">
                        {it.headers
                          ? t("{count} headers, shown", { count: Object.keys(it.headers).length }) +
                            " · " +
                            t("{count} cookies, shown", { count: Object.keys(it.cookies ?? {}).length })
                          : it.material_set
                            ? t("stored, hidden")
                            : "-"}
                      </span>
                      {it.headers || it.cookies ? (
                        <code className="w-full truncate rounded bg-muted px-2 py-0.5 text-xs">
                          {[
                            ...Object.keys(it.headers ?? {}).map((k) => k + ": " + (it.headers?.[k] ?? "")),
                            ...Object.keys(it.cookies ?? {}).map((k) => k + "=" + (it.cookies?.[k] ?? "")),
                          ].join("  ")}
                        </code>
                      ) : (
                        <code className="w-full truncate text-muted-foreground text-xs">
                          {it.material_set ? t("stored, hidden") : "-"}
                        </code>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </TabsContent>

          <TabsContent value="arsenal" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.arsenalResult}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { arsenalResult: v } })}
              >
                <SelectTrigger size="sm" className="w-36">
                  <SelectValue placeholder={t("Result")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All")}</SelectItem>
                  <SelectItem value="worked">{t("Worked")}</SelectItem>
                  <SelectItem value="failed">{t("Failed")}</SelectItem>
                  <SelectItem value="unknown">{t("Unknown")}</SelectItem>
                </SelectContent>
              </Select>
              <span className="text-muted-foreground text-xs">
                {t("Worked {worked} · Failed {failed} · Unknown {unknown}", {
                  worked: arsenalSummary?.worked ?? 0,
                  failed: arsenalSummary?.failed ?? 0,
                  unknown: arsenalSummary?.unknown ?? 0,
                })}
              </span>
            </div>
            {arsenal === null ? (
              <Skeleton className="h-24 w-full" />
            ) : arsenal.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No payload tried yet")}</EmptyTitle>
                  <EmptyDescription>
                    {t(
                      "arsenal_record writes a row here once a payload settles a question, so the next run starts from what already worked.",
                    )}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Result")}</TableHead>
                      <TableHead>{t("Shelf entry")}</TableHead>
                      <TableHead>{t("Target")}</TableHead>
                      <TableHead>{t("Payload")}</TableHead>
                      <TableHead>{t("When")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {arsenal.map((h) => (
                      <TableRow key={h.id}>
                        <TableCell>
                          <Badge variant={h.result === "worked" ? "default" : "outline"}>{h.result}</Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="font-medium">{h.name || h.arsenal_id}</div>
                          <div className="font-mono text-muted-foreground">{h.arsenal_id}</div>
                        </TableCell>
                        <TableCell className="max-w-48 truncate font-mono text-xs">{h.target || "-"}</TableCell>
                        <TableCell className="max-w-80">
                          <code className="block max-h-16 overflow-hidden whitespace-pre-wrap break-all rounded bg-muted px-2 py-0.5 text-xs">
                            {h.payload || "-"}
                          </code>
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs">
                          {new Date(h.updated_at).toLocaleString()}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>
          <TabsContent value="webshells" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.webshellStatus}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { webshellStatus: v } })}
              >
                <SelectTrigger size="sm" className="w-36">
                  <SelectValue placeholder={t("Status")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All statuses")}</SelectItem>
                  <SelectItem value="alive">{t("Alive")}</SelectItem>
                  <SelectItem value="dead">{t("Dead")}</SelectItem>
                  <SelectItem value="untested">{t("Untested")}</SelectItem>
                </SelectContent>
              </Select>
              <RevealButton
                on={revealed.webshells}
                label={t("Show credentials")}
                onClick={() => dispatch({ type: "revealChanged", key: "webshells", on: !revealed.webshells })}
              />
            </div>
            {webshells === null ? (
              <Skeleton className="h-24 w-full" />
            ) : webshells.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No web shell")}</EmptyTitle>
                  <EmptyDescription>
                    {t(
                      "A shell is recorded with webshell_add as soon as it answers, so the next round finds it again.",
                    )}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("URL")}</TableHead>
                      <TableHead>{t("Type")}</TableHead>
                      <TableHead>{t("Privilege")}</TableHead>
                      <TableHead>{t("Credential")}</TableHead>
                      <TableHead>{t("Status")}</TableHead>
                      <TableHead>{t("Checked")}</TableHead>
                      <TableHead className="w-32" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {webshells.map((w) => (
                      <TableRow key={w.id}>
                        <TableCell className="max-w-72 truncate font-mono text-xs">{w.url}</TableCell>
                        <TableCell>
                          <Badge variant="outline">{w.shell_type}</Badge>
                        </TableCell>
                        <TableCell className="text-xs">{w.privilege || "-"}</TableCell>
                        <TableCell className="max-w-48">
                          {w.password !== undefined || w.key !== undefined ? (
                            <code className="block truncate rounded bg-muted px-2 py-0.5 text-xs">
                              {[w.password, w.key].filter(Boolean).join(" / ") || "(empty)"}
                            </code>
                          ) : (
                            <span className="text-muted-foreground text-xs">{t("hidden")}</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Badge variant={w.status === "alive" ? "secondary" : "outline"}>{w.status}</Badge>
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">
                          {w.last_checked_at ? new Date(w.last_checked_at).toLocaleString() : "-"}
                        </TableCell>
                        <TableCell>
                          {/* The operator's own check: the panel does not probe the
                              shell, it records what the operator saw and when. */}
                          <div className="flex gap-1">
                            <Button size="xs" variant="outline" onClick={() => void markWebshell(w.id, "alive")}>
                              {t("Alive")}
                            </Button>
                            <Button size="xs" variant="ghost" onClick={() => void markWebshell(w.id, "dead")}>
                              {t("Dead")}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>

          <TabsContent value="topology" className="mt-3 flex flex-col gap-3">
            <p className="text-muted-foreground text-xs">
              {t(
                "Derived from the campaign tables: footholds, the networks their pivots reach, web shells, and the material each host yielded. Nothing here is stored separately, so the map cannot drift from the tables.",
              )}
            </p>
            {topology === null ? (
              <Skeleton className="h-24 w-full" />
            ) : topology.nodes.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("Nothing reached yet")}</EmptyTitle>
                  <EmptyDescription>
                    {t("Footholds, pivots and web shells appear here as soon as the engagement holds one.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                {(["foothold", "network", "webshell", "loot"] as const).map((kind) => {
                  const rows = topology.nodes.filter((n) => n.kind === kind);
                  if (rows.length === 0) return null;
                  return (
                    <div key={kind} className="rounded-md border">
                      <div className="border-b px-3 py-2 text-xs font-medium">
                        {t(topologyKindLabel(kind))}
                        <span className="ml-1.5 text-muted-foreground tabular-nums">{rows.length}</span>
                      </div>
                      <div className="flex flex-col divide-y">
                        {rows.map((n) => (
                          <div key={n.id} className="flex items-center gap-2 px-3 py-1.5 text-xs">
                            <span className="min-w-0 flex-1 truncate font-mono">{n.label}</span>
                            {n.detail ? <span className="shrink-0 text-muted-foreground">{n.detail}</span> : null}
                            {n.state ? <Badge variant="outline">{n.state}</Badge> : null}
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </TabsContent>

          <TabsContent value="pivots" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.pivotStatus}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { pivotStatus: v } })}
              >
                <SelectTrigger size="sm" className="w-36">
                  <SelectValue placeholder={t("Status")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All statuses")}</SelectItem>
                  <SelectItem value="active">{t("Active")}</SelectItem>
                  <SelectItem value="stale">{t("Stale")}</SelectItem>
                  <SelectItem value="closed">{t("Closed")}</SelectItem>
                </SelectContent>
              </Select>
              <RevealButton
                on={revealed.pivots}
                onClick={() => dispatch({ type: "revealChanged", key: "pivots", on: !revealed.pivots })}
              />
            </div>
            {pivots !== null && pivots.length > 0 ? (
              <TruncatedNote meta={pageMeta.pivots} count={pivots.length} />
            ) : null}
            {pivots === null ? (
              <Skeleton className="h-24 w-full" />
            ) : pivots.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No pivot recorded")}</EmptyTitle>
                  <EmptyDescription>
                    {t("A tunnel or proxy is recorded with pivot_add once it actually works.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("From")}</TableHead>
                      <TableHead>{t("To")}</TableHead>
                      <TableHead>{t("Method")}</TableHead>
                      <TableHead>{t("Status")}</TableHead>
                      <TableHead>{t("Proxy")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {pivots.map((p) => (
                      <TableRow key={p.id}>
                        <TableCell className="font-mono text-xs">{p.from_host}</TableCell>
                        <TableCell className="font-mono text-xs">{p.to_cidr}</TableCell>
                        <TableCell className="text-xs">{p.method}</TableCell>
                        <TableCell>
                          <Badge variant={p.status === "active" ? "secondary" : "outline"}>{p.status}</Badge>
                        </TableCell>
                        <TableCell className="max-w-64">
                          {p.proxy ? (
                            <code className="block truncate rounded bg-muted px-2 py-0.5 text-xs">{p.proxy}</code>
                          ) : (
                            <span className="text-muted-foreground text-xs">{p.proxy_set ? t("set") : "-"}</span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>

          <TabsContent value="authz" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.authzVerdict}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { authzVerdict: v } })}
              >
                <SelectTrigger size="sm" className="w-40">
                  <SelectValue placeholder={t("Verdict")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All verdicts")}</SelectItem>
                  <SelectItem value="allowed">{t("Allowed")}</SelectItem>
                  <SelectItem value="denied">{t("Denied")}</SelectItem>
                  <SelectItem value="different">{t("Different")}</SelectItem>
                  <SelectItem value="unknown">{t("Unknown")}</SelectItem>
                </SelectContent>
              </Select>
              {authz?.summary ? (
                <span className="text-muted-foreground text-xs tabular-nums">
                  {t("{cells} cells · {urls} URLs · {identities} identities", {
                    cells: authz.summary.total,
                    urls: authz.summary.urls,
                    identities: authz.summary.identities,
                  })}
                </span>
              ) : null}
            </div>
            {authz !== null && authz.cells.length > 0 ? (
              <TruncatedNote meta={pageMeta.authz} count={authz.cells.length} />
            ) : null}
            {authz === null ? (
              <Skeleton className="h-24 w-full" />
            ) : authz.cells.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No access-control cell recorded")}</EmptyTitle>
                  <EmptyDescription>
                    {t("authz_diff writes one cell per identity × endpoint × method it compares.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Identity")}</TableHead>
                      <TableHead>{t("Method")}</TableHead>
                      <TableHead>{t("URL")}</TableHead>
                      <TableHead>{t("Status")}</TableHead>
                      <TableHead>{t("Verdict")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {authz.cells.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="font-mono text-xs">{c.identity}</TableCell>
                        <TableCell className="text-xs">{c.method}</TableCell>
                        <TableCell className="max-w-80 truncate font-mono text-xs">{c.url}</TableCell>
                        <TableCell className="tabular-nums text-xs">{c.status ?? "-"}</TableCell>
                        <TableCell>
                          <Badge variant={c.verdict === "different" ? "default" : "outline"}>{c.verdict}</Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </TabsContent>

          <TabsContent value="evidence" className="mt-3 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={state.evidenceProto}
                onValueChange={(v) => dispatch({ type: "filterChanged", patch: { evidenceProto: v } })}
              >
                <SelectTrigger size="sm" className="w-36">
                  <SelectValue placeholder={t("Protocol")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">{t("All protocols")}</SelectItem>
                  {evidenceKinds.map((p) => (
                    <SelectItem key={p} value={p}>
                      {p}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <RevealButton
                on={revealed.evidence}
                onClick={() => dispatch({ type: "revealChanged", key: "evidence", on: !revealed.evidence })}
              />
            </div>
            {evidence !== null && evidence.length > 0 ? (
              <TruncatedNote meta={pageMeta.evidence} count={evidence.length} />
            ) : null}
            {evidence === null ? (
              <Skeleton className="h-24 w-full" />
            ) : evidence.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("No protocol evidence")}</EmptyTitle>
                  <EmptyDescription>
                    {t("Non-HTTP captures (LDAP bind, SMB session, DNS) are recorded with evidence_record.")}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <div className="flex flex-col gap-2">
                {evidence.map((e) => (
                  <div key={e.id} className="rounded-md border p-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">{e.proto}</Badge>
                      {e.host ? (
                        <span className="font-mono text-xs">
                          {e.host}
                          {e.port ? ":" + e.port : ""}
                        </span>
                      ) : null}
                      {e.tool ? <span className="text-xs">{e.tool}</span> : null}
                      {e.exit_code !== undefined ? (
                        <span className="text-muted-foreground text-xs tabular-nums">exit {e.exit_code}</span>
                      ) : null}
                      <span className="text-muted-foreground ml-auto text-xs">{transcriptLabel(e)}</span>
                    </div>
                    {e.command ? (
                      <code className="mt-1.5 block truncate rounded bg-muted px-2 py-0.5 text-xs">{e.command}</code>
                    ) : null}
                    {e.transcript ? (
                      <pre className="bg-muted/50 mt-1.5 max-h-64 overflow-auto rounded-md border p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
                        {e.transcript}
                      </pre>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>
  );
}

// lootValueSet reads the redaction flag the campaign API now sends. The legacy
// value_len fallback keeps an older backend usable without ever rendering its
// byte count, which was never a meaningful size for a redacted secret.
function lootValueSet(l: CampaignLoot): boolean {
  if (typeof l.value_set === "boolean") return l.value_set;
  return (l.value_len ?? 0) > 0;
}

function evidenceTranscriptSet(e: CampaignEvidence): boolean {
  const row = e as CampaignEvidence & { transcript_set?: boolean };
  if (typeof row.transcript_set === "boolean") return row.transcript_set;
  return (e.transcript_bytes ?? 0) > 0;
}

function lootHiddenLabel(l: CampaignLoot): string {
  return lootValueSet(l) ? t("hidden") : "-";
}

function transcriptLabel(e: CampaignEvidence): string {
  if (e.transcript !== undefined) return t("shown");
  if (evidenceTranscriptSet(e)) return t("hidden");
  return "-";
}

// TruncatedNote appears only when the server says the page hit its limit. It
// names the number of rows actually rendered, never a fabricated total.
function TruncatedNote({ meta, count }: { meta?: CampaignPageMeta; count: number }) {
  if (!meta) return null;
  const truncated = meta.truncated === true || (typeof meta.total === "number" && meta.total > count);
  if (!truncated) return null;
  let label = t("showing first {count}", { count });
  if (typeof meta.total === "number" && meta.total > count) {
    label = t("showing first {count} of {total}", { count, total: meta.total });
  }
  return <p className="text-muted-foreground text-xs">{label}</p>;
}

// topologyKindLabel names one node kind of the reachability map.
function topologyKindLabel(kind: "foothold" | "network" | "webshell" | "loot"): string {
  switch (kind) {
    case "foothold":
      return "Footholds";
    case "network":
      return "Networks reached";
    case "webshell":
      return "Web shells";
    case "loot":
      return "Material collected";
  }
}

function campaignViewLabel(v: CampaignView): string {
  switch (v) {
    case "loot":
      return t("Loot");
    case "sessions":
      return t("Sessions");
    case "webshells":
      return t("Web shells");
    case "arsenal":
      return t("Arsenal");
    case "topology":
      return t("Topology");
    case "pivots":
      return t("Pivots");
    case "authz":
      return t("Access control");
    case "evidence":
      return t("Protocol evidence");
  }
}

// RevealButton is the one control that unmasks sealed values. It is a plain
// toggle rather than a menu so the state is always visible: an operator must
// never wonder whether a table is showing real secrets.
function RevealButton({ on, onClick, label }: { on: boolean; onClick: () => void; label?: string }) {
  return (
    <Button size="sm" variant={on ? "secondary" : "outline"} onClick={onClick}>
      {on ? <EyeOffIcon /> : <EyeIcon />}
      {label ?? t("Show values")}
    </Button>
  );
}
