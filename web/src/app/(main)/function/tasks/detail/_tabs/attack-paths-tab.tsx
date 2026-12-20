"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, TargetIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { cn } from "@/lib/utils";

import {
  attackPathsTabReducer,
  initialAttackPathsTabState,
  nextStep,
  pathProgress,
  sortPaths,
} from "../_state/attack-paths-tab.reducer";

// The persisted attack paths: the multi-step chain the planner works through.
// Readiness is judged by the backend (the same renderer the planner reads), so
// this page never re-decides whether a step is executable — it highlights the
// step the backend pointed at.
export function AttackPathsTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(attackPathsTabReducer, initialAttackPathsTabState);
  const { paths, expanded, error } = state;

  const load = React.useCallback(() => {
    api
      .campaignPaths(taskId)
      .then((r) => dispatch({ type: "pathsLoaded", paths: sortPaths(r.paths) }))
      .catch((e) => dispatch({ type: "failed", error: (e as Error).message }));
  }, [taskId]);

  React.useEffect(() => {
    load();
    return setVisibleInterval(load, 10000);
  }, [load]);

  return (
    <Card>
      <CardHeader className="gap-1">
        <CardTitle>{t("Attack paths")}</CardTitle>
        <CardDescription>
          {t(
            "Persisted chains from what we hold to the objective. Each step lists its preconditions and effects; the highlighted one is the step whose preconditions hold now.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {paths === null ? (
          <Skeleton className="h-32 w-full" />
        ) : paths.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No attack path yet")}</EmptyTitle>
              <EmptyDescription>
                {t(
                  "The planner creates paths with create_attack_path once it has an unmet goal and a concrete next move.",
                )}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col gap-3">
            {paths.map((p) => {
              const open = expanded.has(String(p.id));
              const next = nextStep(p);
              const progress = pathProgress(p);
              return (
                <div key={p.id} className="rounded-lg border">
                  <div className="flex flex-wrap items-center gap-2 p-3">
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label={open ? t("Collapse steps") : t("Expand steps")}
                      onClick={() => dispatch({ type: "pathToggled", id: String(p.id) })}
                    >
                      {open ? <ChevronDownIcon /> : <ChevronRightIcon />}
                    </Button>
                    <TargetIcon className="text-muted-foreground size-4" />
                    <span className="text-sm font-medium">{p.name}</span>
                    <StatusBadge domain="attackPath" value={p.status} dot className="px-1.5 py-0 text-[11px]" />
                    {p.priority > 0 ? (
                      <Badge variant="outline" className="tabular-nums">
                        P{p.priority}
                      </Badge>
                    ) : null}
                    <span className="text-muted-foreground ml-auto text-xs tabular-nums">
                      {t("{done}/{total} steps", { done: progress.done, total: progress.total })}
                    </span>
                  </div>
                  <div className="px-3 pb-3">
                    <Progress value={progress.total ? (progress.done / progress.total) * 100 : 0} className="h-1" />
                    <p className="text-muted-foreground mt-2 text-xs">{p.objective}</p>
                    {next && !open ? (
                      <p className="mt-2 text-xs">
                        <span className="text-muted-foreground">{t("Next:")}</span>{" "}
                        <span className="font-medium">{next.title}</span>
                      </p>
                    ) : null}
                  </div>

                  {open ? (
                    <div className="flex flex-col divide-y border-t">
                      {p.steps.map((s) => {
                        const isNext = next?.id === s.id;
                        return (
                          <div key={s.id} className={cn("flex flex-col gap-1.5 p-3", isNext && "bg-muted/40")}>
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-muted-foreground w-6 shrink-0 font-mono text-xs tabular-nums">
                                {s.seq}
                              </span>
                              <span className="text-sm font-medium">{s.title}</span>
                              <StatusBadge
                                domain="attackStep"
                                value={s.status}
                                dot
                                className="px-1.5 py-0 text-[11px]"
                              />
                              {s.ready ? (
                                <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                                  {t("Ready")}
                                </Badge>
                              ) : null}
                              {s.intent_id ? (
                                <span className="text-muted-foreground font-mono text-[10px]">
                                  {t("intent #{id}", { id: s.intent_id })}
                                </span>
                              ) : null}
                            </div>
                            <p className="text-muted-foreground pl-8 text-xs">{s.action}</p>
                            {s.preconditions.length > 0 || s.effects.length > 0 ? (
                              <div className="flex flex-wrap gap-x-4 gap-y-1 pl-8 text-[11px]">
                                {s.preconditions.length > 0 ? (
                                  <span className="text-muted-foreground">
                                    {t("Needs:")}{" "}
                                    {s.preconditions.map((pre) => (
                                      <code
                                        key={pre}
                                        className={cn(
                                          "mr-1 rounded px-1 font-mono",
                                          s.missing?.includes(pre) ? "bg-amber-500/15 text-amber-600" : "bg-muted",
                                        )}
                                      >
                                        {pre}
                                      </code>
                                    ))}
                                  </span>
                                ) : null}
                                {s.effects.length > 0 ? (
                                  <span className="text-muted-foreground">
                                    {t("Produces:")}{" "}
                                    {s.effects.map((eff) => (
                                      <code key={eff} className="mr-1 rounded bg-muted px-1 font-mono">
                                        {eff}
                                      </code>
                                    ))}
                                  </span>
                                ) : null}
                              </div>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
