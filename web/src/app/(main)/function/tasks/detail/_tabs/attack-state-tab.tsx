"use client";

import * as React from "react";

import { SearchIcon } from "lucide-react";

import { AttackStateGraph } from "@/components/attack-state-graph";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { AttackEntityKind } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  ATTACK_ENTITY_KINDS,
  attackStateTabReducer,
  graphEdges,
  initialAttackStateTabState,
  phaseProgress,
  visibleEntities,
} from "../_state/attack-state-tab.reducer";

// The third graph, on the task detail page: what this engagement owns right now
// (hosts, services, identities, credentials, sessions, privileges, pivots, loot,
// cloud roles) plus the six-stage spine above it. Everything here is read-only:
// the writes belong to the agent's state_update tool, so the console cannot
// corrupt the state by hand.
export function AttackStateTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(attackStateTabReducer, initialAttackStateTabState);
  const { state: overview, phase, kind, query, error } = state;

  const load = React.useCallback(() => {
    api
      .campaignState(taskId)
      .then((next) => dispatch({ type: "stateLoaded", state: next }))
      .catch((e) => dispatch({ type: "failed", error: (e as Error).message }));
    api
      .campaignPhase(taskId)
      .then((next) => dispatch({ type: "phaseLoaded", phase: next }))
      .catch(() => {
        /* the phase block is context; a failure keeps the last good spine */
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
    // A worker can write state at any moment during a run; a light poll keeps the
    // graph current without touching the DB hard.
    return setVisibleInterval(load, 10000);
  }, [load]);

  const entities = visibleEntities(state);
  const edges = graphEdges(state, entities);
  const progress = phaseProgress(phase);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="gap-1">
          <CardTitle>{t("Attack state")}</CardTitle>
          <CardDescription>
            {t(
              "What this engagement currently owns — hosts, services, identities, credentials, sessions, privileges, pivots and loot. Written by the agent's state_update tool; read-only here.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error ? <p className="text-destructive text-sm">{error}</p> : null}

          {progress === null ? (
            <p className="text-muted-foreground text-sm">
              {t("Phase tracking is not enabled for this task (it predates the phase engine).")}
            </p>
          ) : (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center gap-2">
                {(phase?.phases ?? []).map((p) => (
                  <span key={p.phase} className="inline-flex items-center gap-1.5">
                    <StatusBadge domain="phase" value={p.status} dot className="px-1.5 py-0 text-[11px]" />
                    <span
                      className={cn(
                        "text-xs",
                        p.phase === progress.current ? "text-foreground font-medium" : "text-muted-foreground",
                      )}
                    >
                      {p.phase}
                    </span>
                    {p.skip_reason ? (
                      <span className="text-muted-foreground max-w-40 truncate text-[10px]" title={p.skip_reason}>
                        {p.skip_reason}
                      </span>
                    ) : null}
                  </span>
                ))}
                <span className="text-muted-foreground ml-auto text-xs tabular-nums">
                  {t("{done}/{total} stages done", { done: progress.done, total: progress.total })}
                </span>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="gap-1">
          <CardTitle>{t("Owned entities")}</CardTitle>
          <CardDescription>
            {t("Click a node to see its properties and the relationships recorded against it.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          {overview === null ? (
            <div className="p-6">
              <Skeleton className="h-72 w-full" />
            </div>
          ) : overview.entities.length === 0 ? (
            <div className="p-6">
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>{t("Nothing owned yet")}</EmptyTitle>
                  <EmptyDescription>
                    {t(
                      "Entities appear here when the agent records a foothold, a credential or a session with state_update.",
                    )}
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            </div>
          ) : (
            <AttackStateGraph entities={entities} edges={edges} className="h-[56vh]" />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="gap-1">
          <CardTitle>{t("Entity list")}</CardTitle>
          <CardDescription>{t("The same entities as a table, filterable by kind.")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <InputGroup className="w-full sm:w-72">
              <InputGroupInput
                type="search"
                value={query}
                onChange={(event) => dispatch({ type: "queryChanged", query: event.target.value })}
                placeholder={t("Search entities")}
                aria-label={t("Search entities")}
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
            </InputGroup>
            <Select
              value={kind}
              onValueChange={(v) => dispatch({ type: "kindChanged", kind: v as AttackEntityKind | "all" })}
            >
              <SelectTrigger size="sm" className="w-40">
                <SelectValue placeholder={t("Kind")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("All kinds")}</SelectItem>
                {ATTACK_ENTITY_KINDS.map((k) => (
                  <SelectItem key={k} value={k}>
                    {k}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <span className="text-muted-foreground ml-auto text-xs tabular-nums">
              {t("{count} entities", { count: entities.length })}
            </span>
          </div>

          {overview === null ? (
            <Skeleton className="h-24 w-full" />
          ) : entities.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("No entity matches this filter")}</EmptyTitle>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Kind")}</TableHead>
                    <TableHead>{t("Key")}</TableHead>
                    <TableHead>{t("Label")}</TableHead>
                    <TableHead>{t("Confidence")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entities.map((e) => (
                    <TableRow key={e.id}>
                      <TableCell>
                        <Badge variant="outline">{e.kind}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{e.key}</TableCell>
                      <TableCell className="max-w-64 truncate">{e.label ?? "-"}</TableCell>
                      <TableCell>
                        <Badge variant={e.confidence === "observed" ? "secondary" : "outline"}>
                          {e.confidence === "observed" ? t("Observed") : t("Inferred")}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
