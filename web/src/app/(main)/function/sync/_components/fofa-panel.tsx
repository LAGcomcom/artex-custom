"use client";

import * as React from "react";

import { CheckCircle2Icon, DatabaseIcon, PlugZapIcon, RefreshCwIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AssetCollection, FofaRow, FofaStatus, FofaSyncResult } from "@/lib/types";

// FOFA data source: REST search, preview, then import into the asset graph and
// freeze the batch as a collection. The API key is a sealed setting: the browser
// only ever sees a hint, and sending the hint back means "keep the stored key".
export function FofaPanel() {
  const [status, setStatus] = React.useState<FofaStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);
  const [email, setEmail] = React.useState("");
  const [key, setKey] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const [query, setQuery] = React.useState("");
  const [previewLimit, setPreviewLimit] = React.useState(50);
  const [rows, setRows] = React.useState<FofaRow[]>([]);
  const [total, setTotal] = React.useState<number | null>(null);
  const [previewing, setPreviewing] = React.useState(false);

  const [importLimit, setImportLimit] = React.useState(1000);
  const [collectionName, setCollectionName] = React.useState("");
  const [importing, setImporting] = React.useState(false);
  const [result, setResult] = React.useState<FofaSyncResult | null>(null);

  const loadStatus = React.useCallback(async () => {
    setLoadingStatus(true);
    try {
      const s = await api.fofaStatus();
      setStatus(s);
      setEmail(s.email ?? "");
    } catch (e) {
      toast.error(t("Failed to load FOFA status: {error}", { error: (e as Error).message }));
    } finally {
      setLoadingStatus(false);
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const saveAccount = async () => {
    setSaving(true);
    try {
      const r = await api.fofaDatasource({ email: email.trim(), key: key.trim() });
      setKey("");
      toast.success(t("FOFA account saved"));
      setStatus({ configured: r.configured, reachable: false, error: "", email: r.email, key_hint: r.key_hint });
      void loadStatus();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const preview = async () => {
    if (!query.trim()) {
      toast.error(t("Enter a FOFA query first"));
      return;
    }
    setPreviewing(true);
    try {
      const r = await api.fofaQuery({ query: query.trim(), size: previewLimit });
      setRows(r.rows ?? []);
      setTotal(r.total ?? 0);
    } catch (e) {
      toast.error(t("Query failed: {error}", { error: (e as Error).message }));
    } finally {
      setPreviewing(false);
    }
  };

  const runImport = async () => {
    if (!query.trim()) {
      toast.error(t("Enter a FOFA query first"));
      return;
    }
    setImporting(true);
    setResult(null);
    try {
      const r = await api.fofaSync({
        query: query.trim(),
        size: importLimit,
        collection_name: collectionName.trim() || undefined,
      });
      setResult(r);
      if (r.assets_imported === 0) {
        toast.warning(t("Imported 0 assets; see the warnings below"));
      } else if (r.complete) {
        toast.success(t("Imported {count} assets", { count: r.assets_imported }));
      } else {
        toast.warning(t("Partially imported {count} assets", { count: r.assets_imported }));
      }
      void loadCollections();
    } catch (e) {
      toast.error(t("Import failed: {error}", { error: (e as Error).message }));
    } finally {
      setImporting(false);
    }
  };

  // ---- collections ----
  const [collections, setCollections] = React.useState<AssetCollection[]>([]);
  const [loadingCollections, setLoadingCollections] = React.useState(true);

  const loadCollections = React.useCallback(async () => {
    setLoadingCollections(true);
    try {
      setCollections(await api.collections());
    } catch (e) {
      toast.error(t("Failed to load collections: {error}", { error: (e as Error).message }));
    } finally {
      setLoadingCollections(false);
    }
  }, []);

  React.useEffect(() => {
    void loadCollections();
  }, [loadCollections]);

  const removeCollection = async (c: AssetCollection) => {
    const linked = c.task_refs > 0;
    const question = linked
      ? t(
          "Collection {name} is linked by {count} task(s); deleting it removes their collection scope row. Delete anyway?",
          {
            name: c.name,
            count: c.task_refs,
          },
        )
      : t("Delete collection {name} ({count} assets)?", { name: c.name, count: c.member_count });
    if (!window.confirm(question)) return;
    try {
      // force only after the operator confirmed the linked-task warning above.
      await api.deleteCollection(c.id, linked);
      toast.success(t("Collection deleted"));
      setCollections((prev) => prev.filter((x) => x.id !== c.id));
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  };

  const configured = status?.configured ?? false;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <PlugZapIcon className="size-4" />
            FOFA
            {configured ? (
              <Badge variant="secondary" className="gap-1">
                <CheckCircle2Icon className="size-3" />
                {t("Configured")}
              </Badge>
            ) : (
              <Badge variant="outline">{t("Not configured")}</Badge>
            )}
            {status?.reachable ? <Badge variant="secondary">{t("Reachable")}</Badge> : null}
            {loadingStatus ? <RefreshCwIcon className="size-3 animate-spin" /> : null}
          </CardTitle>
          <CardDescription>
            {t(
              "Direct FOFA REST search. The API key is stored encrypted (settings.fofa_key) and never echoed back; a saved key is shown only as a hint.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
          <div className="space-y-1.5">
            <Label htmlFor="fofa-email">{t("FOFA email")}</Label>
            <Input
              id="fofa-email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
              autoComplete="off"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="fofa-key">{t("API key")}</Label>
            <Input
              id="fofa-key"
              type="password"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder={status?.key_hint || t("Leave blank to keep the saved key")}
              autoComplete="off"
            />
          </div>
          <Button onClick={saveAccount} disabled={saving}>
            {saving ? <RefreshCwIcon className="size-4 animate-spin" /> : null}
            {t("Save")}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <SearchIcon className="size-4" />
            {t("Search and import")}
          </CardTitle>
          <CardDescription>
            {t(
              'FOFA syntax, e.g. app="nginx" && country="CN" && port="443". Imported assets land in the asset graph and are frozen as a collection you can attach to a task.',
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Textarea
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={'app="Hikvision-Webs" && country="CN"'}
            rows={2}
            className="font-mono text-sm"
          />
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1.5">
              <Label htmlFor="fofa-preview-limit">{t("Preview rows")}</Label>
              <Input
                id="fofa-preview-limit"
                type="number"
                min={1}
                max={100}
                value={previewLimit}
                onChange={(e) => setPreviewLimit(Number(e.target.value) || 50)}
                className="w-28"
              />
            </div>
            <Button variant="outline" onClick={preview} disabled={previewing || !configured}>
              {previewing ? <RefreshCwIcon className="size-4 animate-spin" /> : <SearchIcon className="size-4" />}
              {t("Preview")}
            </Button>
            <div className="space-y-1.5">
              <Label htmlFor="fofa-import-limit">{t("Import limit")}</Label>
              <Input
                id="fofa-import-limit"
                type="number"
                min={1}
                max={5000}
                value={importLimit}
                onChange={(e) => setImportLimit(Number(e.target.value) || 1000)}
                className="w-28"
              />
            </div>
            <div className="min-w-48 flex-1 space-y-1.5">
              <Label htmlFor="fofa-collection">{t("Collection name")}</Label>
              <Input
                id="fofa-collection"
                value={collectionName}
                onChange={(e) => setCollectionName(e.target.value)}
                placeholder={t("Defaults to the query")}
              />
            </div>
            <Button onClick={runImport} disabled={importing || !configured}>
              {importing ? <RefreshCwIcon className="size-4 animate-spin" /> : <DatabaseIcon className="size-4" />}
              {t("Import and freeze collection")}
            </Button>
          </div>

          {total !== null ? (
            <p className="text-muted-foreground text-sm">
              {t("FOFA reports {total} results; showing {shown}", { total, shown: rows.length })}
            </p>
          ) : null}

          {rows.length > 0 ? (
            <div className="max-h-80 overflow-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Host")}</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>{t("Port")}</TableHead>
                    <TableHead>{t("Protocol")}</TableHead>
                    <TableHead>{t("Domain")}</TableHead>
                    <TableHead>{t("Title")}</TableHead>
                    <TableHead>{t("Server")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((row, i) => (
                    <TableRow key={`${row.host}-${row.port}-${i}`}>
                      <TableCell className="font-mono text-xs">{row.host}</TableCell>
                      <TableCell className="font-mono text-xs">{row.ip}</TableCell>
                      <TableCell>{row.port}</TableCell>
                      <TableCell>{row.protocol}</TableCell>
                      <TableCell className="text-xs">{row.domain}</TableCell>
                      <TableCell className="max-w-64 truncate text-xs" title={row.title}>
                        {row.title}
                      </TableCell>
                      <TableCell className="max-w-40 truncate text-xs" title={row.server}>
                        {row.server}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : null}

          {result ? <FofaResult result={result} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <DatabaseIcon className="size-4" />
            {t("Asset collections")}
            {loadingCollections ? <RefreshCwIcon className="size-3 animate-spin" /> : null}
          </CardTitle>
          <CardDescription>
            {t(
              "A collection is a frozen explicit asset set. Attach one when creating a task: its members join the test-asset list and the coverage denominator, without changing company attribution. Linking it is coverage-only: reaching those hosts still needs a task scope approval (unless scope auto-approve is on).",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {collections.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No collections yet.")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Name")}</TableHead>
                  <TableHead>{t("Query")}</TableHead>
                  <TableHead>{t("Assets")}</TableHead>
                  <TableHead>{t("Source")}</TableHead>
                  <TableHead>{t("Linked tasks")}</TableHead>
                  <TableHead className="w-16" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {collections.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell className="max-w-96 truncate font-mono text-xs" title={c.query}>
                      {c.query}
                    </TableCell>
                    <TableCell>{c.member_count}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{c.source}</Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{c.task_refs}</TableCell>
                    <TableCell>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={t("Delete collection")}
                        onClick={() => removeCollection(c)}
                      >
                        <Trash2Icon className="size-4" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function FofaResult({ result }: { result: FofaSyncResult }) {
  const labels: Record<string, string> = {
    ip: "IP",
    domain: t("Domain"),
    subdomain: t("Subdomain"),
    service: t("Service"),
  };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap gap-2">
        {Object.entries(result.synced ?? {}).map(([k, v]) => (
          <Badge key={k} variant="secondary">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
        <Badge variant="outline">{t("Rows: {count}", { count: result.rows_processed })}</Badge>
        <Badge variant="outline">{t("Assets: {count}", { count: result.assets_imported })}</Badge>
        {result.members_total > 0 ? (
          <Badge variant="outline">{t("Collection total: {count}", { count: result.members_total })}</Badge>
        ) : null}
        {result.complete ? (
          <Badge variant="secondary">{t("Complete")}</Badge>
        ) : (
          <Badge variant="outline" className="text-amber-600">
            {t("Partial")}
          </Badge>
        )}
      </div>
      {result.collection ? (
        <p className="text-muted-foreground">
          {t("Collection {name}: {count} members", { name: result.collection.name, count: result.collection.members })}
        </p>
      ) : null}
      {result.warnings && result.warnings.length > 0 ? (
        <ul className="list-inside list-disc text-amber-600 dark:text-amber-400">
          {result.warnings.slice(0, 20).map((m, i) => (
            <li key={"warn-" + i}>{m}</li>
          ))}
        </ul>
      ) : null}
      {result.errors && result.errors.length > 0 ? (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((m, i) => (
            <li key={"err-" + i}>{m}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
