"use client";
"use no memo";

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

import {
  CloudIcon,
  DatabaseIcon,
  FingerprintIcon,
  GlobeIcon,
  KeyRoundIcon,
  type LucideIcon,
  PackageIcon,
  PlugZapIcon,
  ServerIcon,
  ShieldIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { t } from "@/i18n";
import type { AttackEdge, AttackEntity, AttackEntityKind } from "@/lib/types";
import { cn } from "@/lib/utils";

// The third graph: what the engagement OWNS (host / service / identity /
// credential / session / privilege / pivot / loot / cloud role), as opposed to
// the asset graph (what exists) and the exploration graph (what we tried).
//
// It is drawn with the same parts as the exploration graph — xyflow, the same
// card chrome, the same legend panel, the same detail sheet — because an
// operator reads all three graphs in one session and a second visual language
// would make the console feel like two products stitched together.

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  hex: string;
};

export const attackKindMeta: Record<AttackEntityKind, TypeMeta> = {
  host: { label: t("Host"), icon: ServerIcon, iconBg: "bg-slate-500", hex: "#64748b" },
  service: { label: t("Service"), icon: PlugZapIcon, iconBg: "bg-cyan-500", hex: "#06b6d4" },
  identity: { label: t("Identity"), icon: FingerprintIcon, iconBg: "bg-blue-500", hex: "#3b82f6" },
  credential: { label: t("Credential"), icon: KeyRoundIcon, iconBg: "bg-amber-500", hex: "#f59e0b" },
  session: { label: t("Session"), icon: GlobeIcon, iconBg: "bg-emerald-500", hex: "#10b981" },
  privilege: { label: t("Privilege"), icon: ShieldIcon, iconBg: "bg-violet-500", hex: "#8b5cf6" },
  pivot: { label: t("Pivot"), icon: PlugZapIcon, iconBg: "bg-rose-500", hex: "#f43f5e" },
  loot: { label: t("Loot"), icon: PackageIcon, iconBg: "bg-teal-500", hex: "#14b8a6" },
  cloud_role: { label: t("Cloud role"), icon: CloudIcon, iconBg: "bg-indigo-500", hex: "#6366f1" },
};

// fallbackMeta keeps an unknown kind (a newer writer) visible instead of blank.
const fallbackMeta: TypeMeta = { label: t("Entity"), icon: DatabaseIcon, iconBg: "bg-slate-500", hex: "#94a3b8" };

function metaOf(kind: string): TypeMeta {
  return attackKindMeta[kind as AttackEntityKind] ?? fallbackMeta;
}

// relLabel/relColor keep relationship names readable: the writers use a small
// closed set (has / on / via / grants / reaches), but an unknown rel is printed
// verbatim rather than hidden.
export const relLabel: Record<string, string> = {
  has: t("has"),
  on: t("on"),
  via: t("via"),
  grants: t("grants"),
  reaches: t("reaches"),
};

export const relColor: Record<string, string> = {
  has: "#f59e0b",
  on: "#06b6d4",
  via: "#3b82f6",
  grants: "#8b5cf6",
  reaches: "#f43f5e",
};

const COL_W = 300;
const ROW_H = 120;

// computeLayout layers entities left-to-right by their longest path along the
// edges (host → service → identity → session …), so "what we started from" sits
// on the left and "what we reached" on the right, exactly like the exploration
// graph reads. Cycles are broken by a DFS back-edge set.
function computeLayout(entities: AttackEntity[], edges: AttackEdge[]): Map<string, { x: number; y: number }> {
  const ids = entities.map((e) => e.key);
  const idset = new Set(ids);
  const valid = edges.filter((e) => idset.has(e.src) && idset.has(e.dst));

  const out = new Map<string, string[]>();
  const indeg = new Map<string, number>(ids.map((id) => [id, 0]));
  const back = new Set<string>();
  const state = new Map<string, 0 | 1 | 2>();
  for (const e of valid) {
    const list = out.get(e.src);
    if (list) list.push(e.dst);
    else out.set(e.src, [e.dst]);
  }
  for (const root of ids) {
    if ((state.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    state.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        state.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = state.get(v) ?? 0;
      if (s === 1) back.add(top.u + "->" + v);
      else if (s === 0) {
        state.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }
  for (const e of valid) {
    if (back.has(e.src + "->" + e.dst)) continue;
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }
  // Kahn's algorithm: depth = longest path from any source.
  const depth = new Map<string, number>(ids.map((id) => [id, 0]));
  const queue = ids.filter((id) => (indeg.get(id) ?? 0) === 0);
  const remaining = new Map(indeg);
  while (queue.length) {
    const u = queue.shift() as string;
    for (const v of out.get(u) ?? []) {
      if (back.has(u + "->" + v)) continue;
      depth.set(v, Math.max(depth.get(v) ?? 0, (depth.get(u) ?? 0) + 1));
      const left = (remaining.get(v) ?? 0) - 1;
      remaining.set(v, left);
      if (left === 0) queue.push(v);
    }
  }
  const columns: string[][] = [];
  for (const id of ids) {
    const d = depth.get(id) ?? 0;
    while (columns.length <= d) columns.push([]);
    columns[d].push(id);
  }
  const pos = new Map<string, { x: number; y: number }>();
  const tallest = columns.reduce((m, c) => Math.max(m, c.length), 0);
  const midline = ((tallest - 1) * ROW_H) / 2;
  columns.forEach((col, c) => {
    const startY = midline - ((col.length - 1) * ROW_H) / 2;
    col.forEach((id, i) => {
      pos.set(id, { x: c * COL_W, y: startY + i * ROW_H });
    });
  });
  return pos;
}

type EntityRFNode = RFNode<{ entity: AttackEntity }>;

// The node card is the same chrome as the exploration graph's: rounded card,
// icon chip, title line, one-line detail, footer badge + id.
function EntityNode({ data, selected }: NodeProps<EntityRFNode>) {
  const e = data.entity;
  const meta = metaOf(e.kind);
  const Icon = meta.icon;
  const detail = e.label || e.key;

  return (
    <div
      className={cn(
        "w-[220px] cursor-pointer rounded-2xl border-2 transition-colors",
        selected ? "border-blue-500" : "border-transparent",
      )}
    >
      <div className="group relative rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
        <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
          <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[13px] font-semibold text-neutral-700 dark:text-neutral-100">
            {meta.label}
          </span>
        </div>
        <div className="line-clamp-2 px-3 pb-2 text-[13px] leading-snug text-neutral-500 dark:text-neutral-400">
          {detail}
        </div>
        <div className="flex items-center justify-between gap-2 px-3 pb-2.5">
          <Badge variant="outline" className="max-w-32 truncate">
            {e.confidence === "observed" ? t("Observed") : t("Inferred")}
          </Badge>
          <span className="shrink-0 font-mono text-[10px] text-neutral-400 dark:text-neutral-500">{e.kind}</span>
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

const nodeTypes = { entity: EntityNode };

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground w-20 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function EntityDetailSheet({
  entity,
  edges,
  entitiesByKey,
  onSelect,
  onOpenChange,
}: {
  entity: AttackEntity | null;
  edges: AttackEdge[];
  entitiesByKey: Map<string, AttackEntity>;
  onSelect: (e: AttackEntity) => void;
  onOpenChange: (open: boolean) => void;
}) {
  if (!entity) return null;
  const meta = metaOf(entity.kind);
  const Icon = meta.icon;
  const touching = edges.filter((e) => e.src === entity.key || e.dst === entity.key);
  const props = Object.entries(entity.props ?? {});

  return (
    <Sheet open={!!entity} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        <SheetHeader className="border-b p-4">
          <div className="flex items-center gap-2.5 pr-8">
            <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
              <Icon className="size-4 text-white" />
            </span>
            <div className="min-w-0">
              <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
              <span className="text-muted-foreground font-mono text-xs">{entity.key}</span>
            </div>
            <Badge variant="outline" className="ml-auto shrink-0">
              {entity.confidence === "observed" ? t("Observed") : t("Inferred")}
            </Badge>
          </div>
        </SheetHeader>
        <ScrollArea className="min-h-0 flex-1">
          <div className="flex w-full min-w-0 flex-col gap-4 p-4">
            <div>
              {entity.label ? <DetailRow label={t("Label")}>{entity.label}</DetailRow> : null}
              <DetailRow label={t("Kind")}>
                <span className="font-mono text-xs">{entity.kind}</span>
              </DetailRow>
              {entity.credential_id ? (
                <DetailRow label={t("Credential")}>
                  <span className="font-mono text-xs">#{entity.credential_id}</span>
                </DetailRow>
              ) : null}
              {entity.loot_id ? (
                <DetailRow label={t("Loot")}>
                  <span className="font-mono text-xs">#{entity.loot_id}</span>
                </DetailRow>
              ) : null}
              {entity.evidence_node_id ? (
                <DetailRow label={t("Evidence")}>
                  <span className="font-mono text-xs">#{entity.evidence_node_id}</span>
                </DetailRow>
              ) : null}
            </div>

            {props.length > 0 && (
              <section className="border-t pt-3">
                <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{t("Properties")}</h4>
                <div className="flex flex-col gap-1.5">
                  {props.map(([k, v]) => (
                    <div key={k} className="flex items-start gap-2 text-xs">
                      <span className="text-muted-foreground w-24 shrink-0 font-mono">{k}</span>
                      <span className="min-w-0 flex-1 break-words font-mono">{formatProp(v)}</span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {touching.length > 0 && (
              <section className="border-t pt-3">
                <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{t("Relationships")}</h4>
                <div className="flex flex-col gap-1.5">
                  {touching.map((e) => {
                    const otherKey = e.src === entity.key ? e.dst : e.src;
                    const other = entitiesByKey.get(otherKey);
                    const otherMeta = other ? metaOf(other.kind) : fallbackMeta;
                    const OtherIcon = otherMeta.icon;
                    return (
                      <button
                        key={e.id}
                        type="button"
                        onClick={() => other && onSelect(other)}
                        className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                      >
                        <span
                          className={cn(
                            "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded",
                            otherMeta.iconBg,
                          )}
                        >
                          <OtherIcon className="size-3 text-white" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="text-foreground block text-xs leading-snug">
                            {e.src === entity.key ? "→ " : "← "}
                            {relLabel[e.rel] ?? e.rel} {other?.label || otherKey}
                          </span>
                          <span className="text-muted-foreground block font-mono text-[10px]">{otherKey}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}
          </div>
        </ScrollArea>
      </SheetContent>
    </Sheet>
  );
}

function formatProp(v: unknown): string {
  if (v === null || v === undefined) return "-";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

function AttackStateGraphInner({
  entities,
  edges,
  emptyHint = t("Nothing owned yet"),
}: {
  entities: AttackEntity[];
  edges: AttackEdge[];
  emptyHint?: string;
}) {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<EntityRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [selectedKey, setSelectedKey] = React.useState<string | null>(null);
  const entitiesByKey = React.useMemo(() => new Map(entities.map((e) => [e.key, e])), [entities]);
  const selected = selectedKey ? (entitiesByKey.get(selectedKey) ?? null) : null;
  const isEmpty = entities.length === 0;

  React.useEffect(() => {
    const layout = computeLayout(entities, edges);
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return entities.map((e) => ({
        id: e.key,
        type: "entity" as const,
        position: prevPos.get(e.key) ?? layout.get(e.key) ?? { x: 0, y: 0 },
        data: { entity: e },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
      }));
    });
    setRfEdges(
      edges.map((e, i) => {
        const color = relColor[e.rel] ?? "#94a3b8";
        return {
          id: "e" + i + "-" + e.src + "-" + e.dst,
          source: e.src,
          target: e.dst,
          label: relLabel[e.rel] ?? e.rel,
          type: "default",
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color },
          style: { stroke: color, strokeWidth: 2, strokeOpacity: 0.55 },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        } satisfies RFEdge;
      }),
    );
  }, [entities, edges, setRfNodes, setRfEdges]);

  return (
    <>
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => setSelectedKey(node.id)}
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
            const data = node.data as { entity?: AttackEntity } | undefined;
            return data?.entity ? metaOf(data.entity.kind).hex : "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={4}
        />
        <Panel position="top-left">
          <div className="bg-card/95 flex flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
            {isEmpty && <span className="text-muted-foreground">{emptyHint}</span>}
            <div className="flex flex-wrap gap-x-3 gap-y-1.5">
              {(Object.keys(attackKindMeta) as AttackEntityKind[]).map((k) => {
                const m = attackKindMeta[k];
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
              {Object.entries(relLabel).map(([k, v]) => (
                <span key={k} className="inline-flex items-center gap-1.5">
                  <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: relColor[k] }} />
                  {v}
                </span>
              ))}
            </div>
          </div>
        </Panel>
      </ReactFlow>
      <EntityDetailSheet
        entity={selected}
        edges={edges}
        entitiesByKey={entitiesByKey}
        onSelect={(e) => setSelectedKey(e.key)}
        onOpenChange={(o) => !o && setSelectedKey(null)}
      />
    </>
  );
}

// AttackStateGraph is the campaign-state canvas: the same wrapper contract as
// ExplorationGraph, so a tab can swap one for the other without layout work.
export function AttackStateGraph({
  entities,
  edges,
  className,
  emptyHint,
}: {
  entities: AttackEntity[];
  edges: AttackEdge[];
  className?: string;
  emptyHint?: string;
}) {
  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <AttackStateGraphInner entities={entities} edges={edges} emptyHint={emptyHint} />
      </ReactFlowProvider>
    </div>
  );
}
