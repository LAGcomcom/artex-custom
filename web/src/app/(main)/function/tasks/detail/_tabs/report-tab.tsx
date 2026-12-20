"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { ScrollToEndArea } from "@/components/scroll-to-bottom-button";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";

// The deliverable tab. The Markdown stays the single source of truth and is
// rendered here; "Download HTML" asks the backend for the same report as one
// self-contained page (rendered from that same Markdown), so the two files can
// never disagree.
export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [downloading, setDownloading] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(t("Markdown copied"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("Copy failed; please select the text and copy it manually"));
    }
  }

  // downloadHTML fetches the single-file report and hands it to the browser as a
  // file. It goes through a blob rather than a plain link so a failure (the task
  // was archived mid-click) surfaces as a toast instead of a blank tab.
  // downloadWord fetches the .docx package the same way: one blob, one toast on
  // failure, so a mid-click archive does not open a blank download.
  async function downloadWord() {
    setDownloading(true);
    try {
      const blob = await api.reportDocx(taskId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `artex-report-${taskId}.docx`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(t("Word report downloaded"));
    } catch (e) {
      toast.error(t("Download failed: {error}", { error: (e as Error).message }));
    } finally {
      setDownloading(false);
    }
  }

  // downloadPDF follows the same path: one blob, one toast on failure, and the
  // server's own message when the installation has no font to embed.
  async function downloadPDF() {
    setDownloading(true);
    try {
      const blob = await api.reportPDF(taskId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `artex-report-${taskId}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(t("PDF report downloaded"));
    } catch (e) {
      toast.error(t("Download failed: {error}", { error: (e as Error).message }));
    } finally {
      setDownloading(false);
    }
  }
  async function downloadHTML() {
    setDownloading(true);
    try {
      const html = await api.reportHTML(taskId);
      const blob = new Blob([html], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `artex-report-${taskId}.html`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(t("HTML report downloaded"));
    } catch (e) {
      toast.error(t("Download failed: {error}", { error: (e as Error).message }));
    } finally {
      setDownloading(false);
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("Loading…")}
      </div>
    );
  } else if (report) {
    content = (
      <ScrollToEndArea contentKey={report} viewportClassName="max-h-[60vh] rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </ScrollToEndArea>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("No report yet")}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {t("Penetration test report (Markdown)")}
        </CardTitle>
        <div className="flex gap-2">
          {report && (
            <>
              <Button size="sm" variant="outline" onClick={copy}>
                {copied ? <CheckIcon /> : <CopyIcon />} {t("Copy")}
              </Button>
              <Button size="sm" variant="outline" onClick={downloadHTML} disabled={downloading}>
                <DownloadIcon /> {t("Download HTML")}
              </Button>
              <Button size="sm" variant="outline" onClick={downloadWord} disabled={downloading}>
                <DownloadIcon /> {t("Download Word")}
              </Button>
              <Button size="sm" variant="outline" onClick={downloadPDF} disabled={downloading}>
                <DownloadIcon /> {t("Download PDF")}
              </Button>
            </>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
