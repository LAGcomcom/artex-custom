"use client";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { AppWindow, Building2, Globe, Link2, type LucideIcon, Radio, RefreshCw, Server, Waypoints } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { CoverageAssetRef, CoverageAssetRefs, CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

import { coverageGraphReducer, initCoverageGraphState } from "../_state/coverage-graph.reducer";

// Default number of children shown per kind under each parent; the rest fold away, and "Show more" pulls in this many each time.
const FOLD_LIMIT = 20;
const FOLD_STEP = 20;

// Layered left-to-right canvas geometry, matching the exploration graph.
const COL_W = 300;
const ROW_H = 118;

type Kind = CoverageGraphNode["kind"];

type KindMeta = { label: string; icon: LucideIcon; iconBg: string; hex: string };

const kindMeta: Record<Kind, KindMeta> = {
  company: { label: t("Company"), icon: Building2, iconBg: "bg-slate-500", hex: "#64748b" },
  root_domain: { label: t("Root domain"), icon: Globe, iconBg: "bg-indigo-500", hex: "#6366f1" },
  subdomain: { label: t("Subdomain"), icon: Waypoints, iconBg: "bg-blue-500", hex: "#3b82f6" },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600", hex: "#0891b2" },
  service: { label: t("Service"), icon: Radio, iconBg: "bg-amber-500", hex: "#f59e0b" },
  app: { label: t("App"), icon: AppWindow, iconBg: "bg-fuchsia-500", hex: "#d946ef" },
  endpoint: { label: t("Endpoint"), icon: Link2, iconBg: "bg-rose-500", hex: "#f43f5e" },
};

const FOLD_HEX = "#94a3b8";

// ---------------------------------------------------------------------------
// Folding: full graph → currently-visible node/edge set (top-down cascading fold).
// ---------------------------------------------------------------------------
type FoldNode = {
  fold: true;
  key: string;
  groupId: string;
  parentKey: string;
  kind: Kind;
  hidden: CoverageGraphNode[];
};
type AssetRenderNode = { fold: false; key: string; kind: Kind; node: CoverageGraphNode };
type RenderNode = AssetRenderNode | FoldNode;

function sortChildren(a: CoverageGraphNode, b: CoverageGraphNode): number {
  if (a.tested !== b.tested) return a.tested ? -1 : 1;
  return (a.label || "").localeCompare(b.label || "");
}

function computeVisible(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  expanded: Map<string, number>,
): { renderNodes: RenderNode[]; renderEdges: CoverageGraphEdge[] } {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  for (const e of edges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst)) continue;
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  const renderNodes: RenderNode[] = [];
  const visible = new Set<string>();
  const foldNodes: FoldNode[] = [];

  const queue: string[] = [];
  for (const n of nodes) {
    if (!parentOf.has(n.key)) {
      queue.push(n.key);
      visible.add(n.key);
    }
  }
  while (queue.length) {
    const key = queue.shift() as string;
    const node = byKey.get(key);
    if (!node) continue;
    renderNodes.push({ fold: false, key, kind: node.kind, node });

    const kids = (childrenOf.get(key) ?? [])
      .map((k) => byKey.get(k))
      .filter((n): n is CoverageGraphNode => !!n && !visible.has(n.key));
    kids.sort(sortChildren);
    const limit = expanded.get(key) ?? FOLD_LIMIT;
    const shown = kids.slice(0, limit);
    const hidden = kids.slice(limit);
    for (const kid of shown) {
      visible.add(kid.key);
      queue.push(kid.key);
    }
    if (hidden.length) {
      const groupId = key + "::fold";
      foldNodes.push({ fold: true, key: groupId, groupId, parentKey: key, kind: hidden[0].kind, hidden });
    }
  }

  const renderEdges = edges.filter(
    (e) => visible.has(e.src) && (visible.has(e.dst) || foldNodes.some((f) => f.parentKey === e.dst)),
  );
  return { renderNodes: [...renderNodes, ...foldNodes], renderEdges };
}

// Layered layout: children sit one column right of their parent, columns are
// ordered by test status then label. Cycle-safe (a node keeps its first depth).
function computePositions(
  renderNodes: RenderNode[],
  renderEdges: CoverageGraphEdge[],
): Map<string, { x: number; y: number }> {
  const keys = new Set(renderNodes.map((n) => n.key));
  const childrenOf = new Map<string, string[]>();
  const hasParent = new Set<string>();
  for (const e of renderEdges) {
    if (!keys.has(e.src) || !keys.has(e.dst)) continue;
    hasParent.add(e.src);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }
  const depth = new Map<string, number>();
  const roots = renderNodes.filter((n) => !hasParent.has(n.key)).map((n) => n.key);
  const start = roots.length ? roots : renderNodes.slice(0, 1).map((n) => n.key);
  for (const r of start) depth.set(r, 0);
  const queue = [...start];
  while (queue.length) {
    const key = queue.shift() as string;
    const d = depth.get(key) ?? 0;
    for (const child of childrenOf.get(key) ?? []) {
      if (depth.has(child)) continue;
      depth.set(child, d + 1);
      queue.push(child);
    }
  }
  for (const n of renderNodes) if (!depth.has(n.key)) depth.set(n.key, 0);

  const byDepth = new Map<number, RenderNode[]>();
  for (const n of renderNodes) {
    const d = depth.get(n.key) ?? 0;
    const arr = byDepth.get(d);
    if (arr) arr.push(n);
    else byDepth.set(d, [n]);
  }
  const maxCount = Math.max(1, ...[...byDepth.values()].map((v) => v.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const pos = new Map<string, { x: number; y: number }>();
  for (const [d, list] of byDepth) {
    list.sort((a, b) => {
      const at = a.fold ? 0 : a.node.tested ? 1 : 0;
      const bt = b.fold ? 0 : b.node.tested ? 1 : 0;
      if (at !== bt) return bt - at;
      const al = a.fold ? "\uffff" : a.node.label || "";
      const bl = b.fold ? "\uffff" : b.node.label || "";
      return al.localeCompare(bl);
    });
    const startY = midline - ((list.length - 1) * ROW_H) / 2;
    list.forEach((n, i) => {
      pos.set(n.key, { x: d * COL_W, y: startY + i * ROW_H });
    });
  }
  return pos;
}

// ---------------------------------------------------------------------------
// Node card: same visual language as the exploration graph (icon chip, label,
// status footer). Fold nodes are a dashed "N more" card.
// ---------------------------------------------------------------------------
type CovNodeData = { rn: RenderNode };
type CovRFNode = RFNode<CovNodeData, "coverage">;

function trunc(s: string, n = 34): string {
  return s.length > n ? s.slice(0, n - 1) + "\u2026" : s;
}

function CoverageNode({ data, selected }: NodeProps<CovRFNode>) {
  const rn = data.rn;
  const meta = kindMeta[rn.kind] ?? kindMeta.service;
  const Icon = meta.icon;

  if (rn.fold) {
    return (
      <div
        className={cn(
          "flex w-[220px] cursor-pointer items-center gap-2 rounded-2xl border-2 border-dashed border-neutral-300 bg-white/70 px-3 py-2.5 shadow-sm transition-colors hover:bg-white dark:border-neutral-700 dark:bg-neutral-900/70 dark:hover:bg-neutral-900",
          selected && "border-blue-500",
        )}
      >
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0"
        />
        <span className="flex size-6 shrink-0 items-center justify-center rounded-lg bg-neutral-400 text-white dark:bg-neutral-600">
          <span className="text-[13px] leading-none font-bold tracking-tighter">...</span>
        </span>
        <span className="min-w-0 flex-1 truncate text-[12px] text-neutral-500 dark:text-neutral-400">
          {t("{count} more {kind}", { count: rn.hidden.length, kind: kindMeta[rn.kind].label })}
        </span>
      </div>
    );
  }

  const node = rn.node;
  const inScope = node.in_scope;
  const tested = node.tested;
  return (
    <div
      className={cn(
        "w-[220px] cursor-pointer rounded-2xl border-2 transition-colors",
        selected ? "border-blue-500" : tested ? "border-emerald-400/70" : "border-transparent",
      )}
    >
      <div className="group relative rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
        <div className="flex items-center gap-2 px-3 pt-2.5 pb-1">
          <span
            className={cn(
              "flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm",
              inScope ? meta.iconBg : "bg-neutral-300 dark:bg-neutral-700",
            )}
          >
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[12px] font-semibold text-neutral-700 dark:text-neutral-100">
            {meta.label}
          </span>
          {!inScope && (
            <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px] text-neutral-500">
              {t("Out of scope")}
            </Badge>
          )}
        </div>
        <div
          className="truncate px-3 pb-1.5 font-mono text-[12px] text-neutral-600 dark:text-neutral-300"
          title={node.label}
        >
          {trunc(node.label || meta.label)}
        </div>
        <div className="flex items-center justify-between gap-2 px-3 pb-2">
          {inScope ? (
            <span
              className={cn(
                "inline-flex items-center gap-1 text-[10px] font-medium",
                tested ? "text-emerald-600 dark:text-emerald-400" : "text-neutral-400 dark:text-neutral-500",
              )}
            >
              <span className={cn("size-1.5 rounded-full", tested ? "bg-emerald-500" : "bg-neutral-400")} />
              {tested ? t("Tested") : t("Untested")}
            </span>
          ) : (
            <span className="text-[10px] text-neutral-400 dark:text-neutral-500">{t("Connecting node")}</span>
          )}
          {node.asset_id ? (
            <span className="shrink-0 font-mono text-[10px] text-neutral-400 dark:text-neutral-500">
              {"#" + node.asset_id}
            </span>
          ) : null}
        </div>
        <Handle
          type="source"
          position={Position.Right}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
      </div>
    </div>
  );
}

const nodeTypes = { coverage: CoverageNode };

// ---------------------------------------------------------------------------
// Drawers: asset nodes show details; fold nodes show the hidden list + "Show more".
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-16 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function RefList({ title, items }: { title: string; items: CoverageAssetRef[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="text-muted-foreground mb-1 text-xs font-medium">
        {title} ({items.length})
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => (
          <div
            key={r.kind + "-" + r.id}
            className="bg-muted/50 flex flex-wrap items-start gap-2 rounded-md px-2 py-1.5 text-xs"
          >
            <span className="text-muted-foreground shrink-0 font-mono">{"#" + r.id}</span>
            {r.state && (
              <span className="text-muted-foreground shrink-0">
                {statusMeta(r.kind === "intent" ? "intent" : "node", r.state).label}
              </span>
            )}
            <span className="text-foreground min-w-32 flex-1 break-words">{r.summary || "-"}</span>
            {r.inherited && r.source_task_id && (
              <Badge variant="outline" className="shrink-0">
                {t("Source #{id} · read-only", { id: r.source_task_id })}
              </Badge>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function AssetSheet({
  node,
  taskId,
  onOpenChange,
}: {
  node: CoverageGraphNode | null;
  taskId: string;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = node ? kindMeta[node.kind] : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);

  React.useEffect(() => {
    setRefs(null);
    if (!node?.asset_id) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, node.asset_id)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* no refs or an error occurred: skip this section */
      });
    return () => {
      cancelled = true;
    };
  }, [node, taskId]);
  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}
                >
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground truncate font-mono text-xs" title={node.label}>
                    {node.label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">{t("Properties")}</h4>
                  <DetailRow label={t("Type")}>{meta.label}</DetailRow>
                  <DetailRow label={t("Test status")}>
                    {node.in_scope ? (
                      node.tested ? (
                        <span className="text-emerald-600 dark:text-emerald-400">{t("Tested")}</span>
                      ) : (
                        <span className="text-neutral-500">{t("Untested")}</span>
                      )
                    ) : (
                      <span className="text-neutral-400">{t("Out of scope (connecting node)")}</span>
                    )}
                  </DetailRow>
                  <DetailRow label={t("Domain")}>{node.domain}</DetailRow>
                  <DetailRow label={t("Root domain")}>{node.root_domain}</DetailRow>
                  <DetailRow label="IP">{node.ip}</DetailRow>
                  <DetailRow label={t("Port")}>{node.port ? node.port : undefined}</DetailRow>
                  <DetailRow label="URL">
                    {node.url ? <span className="font-mono text-xs break-all">{node.url}</span> : undefined}
                  </DetailRow>
                  <DetailRow label={t("Title")}>{node.page_title}</DetailRow>
                  <DetailRow label={t("Status code")}>{node.status_code ? node.status_code : undefined}</DetailRow>
                  <DetailRow label={t("App")}>{node.app_name}</DetailRow>
                  <DetailRow label={t("Asset ID")}>
                    {node.asset_id ? <span className="font-mono text-xs">{node.asset_id}</span> : undefined}
                  </DetailRow>
                </section>
                {refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0) && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    <RefList title={t("Related intents")} items={refs.intents} />
                    <RefList title={t("Related facts")} items={refs.facts} />
                    <RefList title={t("Related findings")} items={refs.findings} />
                  </section>
                )}
                <section className="border-t pt-3">
                  <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{t("Raw data")}</h4>
                  <pre className="bg-muted/50 text-foreground max-w-full overflow-hidden rounded-md border p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function FoldSheet({
  fold,
  onOpenChange,
  onShowMore,
  onPick,
}: {
  fold: FoldNode | null;
  onOpenChange: (open: boolean) => void;
  onShowMore: (groupId: string) => void;
  onPick: (n: CoverageGraphNode) => void;
}) {
  const meta = fold ? kindMeta[fold.kind] : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={fold !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {fold && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle className="text-base">
                {t("Hidden {kind} ({count})", { kind: meta.label, count: fold.hidden.length })}
              </SheetTitle>
              <p className="text-muted-foreground text-xs">
                {t('Tested items are shown first. Click "Show more" to pull the next batch into the graph.')}
              </p>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex flex-col gap-1 p-3">
                {fold.hidden.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => onPick(n)}
                    className="hover:bg-accent flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm"
                  >
                    <span
                      className={cn(
                        "flex size-5 shrink-0 items-center justify-center rounded",
                        n.tested ? meta.iconBg : "bg-neutral-400 dark:bg-neutral-600",
                      )}
                    >
                      <Icon className="size-3 text-white" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={n.label}>
                      {n.label}
                    </span>
                    {n.tested && <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" />}
                  </button>
                ))}
              </div>
            </ScrollArea>
            <div className="border-t p-3">
              <Button className="w-full" variant="outline" onClick={() => onShowMore(fold.groupId)}>
                {t("Show more (+{count})", { count: FOLD_STEP })}
              </Button>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
function GraphInner({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  const [state, dispatch] = React.useReducer(coverageGraphReducer, undefined, initCoverageGraphState);
  const { data, expanded, loading } = state;
  const { asset: selectedAsset, foldId: selectedFoldId } = state.selection;

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<CovRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);

  const fetchGraph = React.useCallback(() => {
    dispatch({ type: "fetchStarted" });
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        // Asset coverage disabled (B1): the graph still renders (in-scope assets/company links remain visible), but
        // tested state is flattened away — no test progress and no tested highlight.
        const nodes = coverageEnabled ? (g.nodes ?? []) : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        dispatch({ type: "fetched", data: { nodes, edges: g.edges ?? [] } });
      })
      .catch(() => {
        /* keep the previous data */
      })
      .finally(() => dispatch({ type: "fetchFinished" }));
  }, [taskId, coverageEnabled]);

  React.useEffect(() => {
    fetchGraph();
  }, [fetchGraph]);

  const { renderNodes, renderEdges } = React.useMemo(
    () =>
      data
        ? computeVisible(data.nodes, data.edges, expanded)
        : { renderNodes: [] as RenderNode[], renderEdges: [] as CoverageGraphEdge[] },
    [data, expanded],
  );

  // Rebuild the canvas and re-layout only when the visible node/edge set changes
  // (a poll that returns the same structure must not move the view).
  const sig = React.useMemo(
    () =>
      renderNodes
        .map((n) => n.key + ":" + (n.fold ? "f" : n.node.tested ? "t" : "u"))
        .sort()
        .join(",") +
      "|" +
      renderEdges.length,
    [renderNodes, renderEdges],
  );

  const foldByKey = React.useMemo(
    () => new Map(renderNodes.filter((n): n is FoldNode => n.fold).map((n) => [n.key, n])),
    [renderNodes],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: sig is the structural signature; renderNodes/renderEdges are read through it deliberately.
  React.useEffect(() => {
    const positions = computePositions(renderNodes, renderEdges);
    const byKey = new Map(renderNodes.map((n) => [n.key, n]));
    setRfNodes(
      renderNodes.map((rn) => ({
        id: rn.key,
        type: "coverage" as const,
        position: positions.get(rn.key) ?? { x: 0, y: 0 },
        data: { rn },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
      })),
    );
    setRfEdges(
      renderEdges.map((e, i) => {
        const dst = byKey.get(e.dst);
        const color = dst && !dst.fold ? (kindMeta[dst.kind]?.hex ?? FOLD_HEX) : FOLD_HEX;
        return {
          id: "e" + i + "-" + e.src + "-" + e.dst,
          source: e.src,
          target: e.dst,
          type: "default",
          style: { stroke: color, strokeWidth: 1.6, strokeOpacity: 0.55 },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 12, height: 12 },
        } satisfies RFEdge;
      }),
    );
    // The structure signature is the only input that should move nodes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sig, setRfNodes, setRfEdges]);

  const showMore = React.useCallback((groupId: string) => {
    dispatch({ type: "foldExpanded", groupId, defaultShown: FOLD_LIMIT, step: FOLD_STEP });
  }, []);

  const selectedFold = selectedFoldId ? (foldByKey.get(selectedFoldId) ?? null) : null;

  const total = data?.nodes.length ?? 0;
  const tested = React.useMemo(() => (data ? data.nodes.filter((n) => n.in_scope && n.tested).length : 0), [data]);
  const emptyHint = t("No in-scope assets yet (anchor the task scope first)");

  return (
    <div className="relative flex h-full w-full flex-col">
      <div className="border-border/60 bg-card/60 flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2 text-xs">
        <span className="text-muted-foreground">
          {data ? (
            <>
              <span className="text-foreground font-semibold tabular-nums">{total}</span> {t("nodes")}
              {coverageEnabled && (
                <>
                  {" - "}
                  {t("Tested")}{" "}
                  <span className="font-semibold text-emerald-600 tabular-nums dark:text-emerald-400">{tested}</span>
                </>
              )}
            </>
          ) : (
            <span>{loading ? t("Loading...") : emptyHint}</span>
          )}
        </span>
        <Button variant="ghost" size="icon" className="size-6" onClick={fetchGraph} title={t("Refresh")}>
          <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
        </Button>
      </div>

      <div className="min-h-0 flex-1">
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={(_, node) => {
            const rn = node.data.rn;
            if (rn.fold) dispatch({ type: "foldSelected", foldId: rn.key });
            else dispatch({ type: "assetSelected", asset: rn.node });
          }}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          proOptions={{ hideAttribution: true }}
          onlyRenderVisibleElements
          minZoom={0.1}
          className="!bg-[#f0f2f7] dark:!bg-neutral-950"
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={16}
            size={1}
            className="text-neutral-400/50 dark:text-neutral-700/60"
          />
          <Controls
            showInteractive={false}
            className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
          />
          <MiniMap
            pannable
            zoomable
            className="!bg-card !rounded-lg !border !shadow-sm"
            maskColor="rgb(148 163 184 / 0.18)"
            nodeColor={(node) => {
              const rn = (node.data as CovNodeData | undefined)?.rn;
              return rn && !rn.fold ? (kindMeta[rn.kind]?.hex ?? FOLD_HEX) : FOLD_HEX;
            }}
            nodeStrokeWidth={0}
            nodeBorderRadius={4}
          />
          <Panel position="top-left">
            <div className="bg-card/95 flex flex-col gap-2 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
              {renderNodes.length === 0 && <span className="text-muted-foreground">{emptyHint}</span>}
              <div className="flex flex-wrap gap-x-3 gap-y-1.5">
                {(Object.keys(kindMeta) as Kind[]).map((k) => {
                  const m = kindMeta[k];
                  const Icon = m.icon;
                  return (
                    <span key={k} className="text-foreground inline-flex items-center gap-1.5">
                      <span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}>
                        <Icon className="size-2.5 text-white" />
                      </span>
                      {m.label}
                    </span>
                  );
                })}
              </div>
              <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
                {coverageEnabled && (
                  <>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="size-3 rounded-full bg-emerald-500" /> {t("Tested (highlighted)")}
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="size-3 rounded-full bg-neutral-400" /> {t("Untested")}
                    </span>
                  </>
                )}
                <span className="inline-flex items-center gap-1.5">
                  <span className="size-3 rounded-full border border-dashed border-neutral-400 bg-neutral-200" />{" "}
                  {t("Out of scope")}
                </span>
              </div>
            </div>
          </Panel>
        </ReactFlow>
      </div>

      <AssetSheet
        node={selectedAsset}
        taskId={taskId}
        onOpenChange={(o) => !o && dispatch({ type: "assetSelected", asset: null })}
      />
      <FoldSheet
        fold={selectedFold}
        onOpenChange={(o) => !o && dispatch({ type: "foldSelected", foldId: null })}
        onShowMore={showMore}
        onPick={(n) => dispatch({ type: "foldItemPicked", asset: n })}
      />
    </div>
  );
}

export function CoverageGraphTab({ taskId, coverageEnabled = true }: { taskId: string; coverageEnabled?: boolean }) {
  return (
    <Card>
      <CardContent className="p-0">
        <div className="h-[72vh] w-full overflow-hidden rounded-xl">
          <ReactFlowProvider>
            <GraphInner taskId={taskId} coverageEnabled={coverageEnabled} />
          </ReactFlowProvider>
        </div>
      </CardContent>
    </Card>
  );
}
