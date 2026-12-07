/**
 * Forensics++ (ForensicsPP.com)
 * Local-first browser forensics workbench
 *
 * Copyright (c) 2026 DyNooob. All rights reserved.
 * Author: DyNooob
 * Website: https://www.forensicspp.com
 * Platform: DigiForensics.cn
 * Project: https://github.com/DyNooob/ForensicsPP
 *
 * Forensics++ is an open-source, browser-side toolkit for CTF/MISC,
 * lightweight forensic triage, encoding/decoding, metadata inspection,
 * hashes, archive parsing, and local analysis.
 *
 * Do not use this project for unauthorized access, intrusion,
 * privacy infringement, or unlawful activity.
 *
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

import type { CaseNote, CaseReportMeta, Lang } from "../../models";
import { sha256Bytes } from "../../utils/sha256";
import { buildCasePackage } from "./casePackage";
import { assertCaseBundleCounts, MAX_CASE_BUNDLE_BYTES } from "./caseLimits";
import { buildReportHtml, buildReportMarkdown, caseNotesToCsv, caseReportBundle, caseReportIntegrityRows, type ReportLabels } from "./reportDocument";

export type ReportSnapshot = {
  notes: CaseNote[];
  meta: CaseReportMeta;
  labels: ReportLabels;
  lang: Lang;
  generatedAt: string;
};

export type ReportTaskMode = "integrity" | "markdown" | "html" | "csv" | "json" | "fppcase";
export type ReportTaskRequest = { snapshot: ReportSnapshot; mode: ReportTaskMode; analysisResults?: unknown[] };
export type ReportTaskResult = { kind: "integrity"; rows: [string, string][] }
  | { kind: "text"; text: string }
  | { kind: "package"; blob: Blob };

export function renderReportTask({ snapshot, mode, analysisResults = [] }: ReportTaskRequest): ReportTaskResult {
  const { notes, meta, labels, lang, generatedAt } = snapshot;
  if (mode === "html") return { kind: "text", text: buildReportHtml(notes, labels, meta, lang === "zh" ? "zh-CN" : "en", generatedAt) };
  if (mode === "csv") return { kind: "text", text: caseNotesToCsv(notes) };

  if (mode === "json" || mode === "fppcase") assertCaseBundleCounts(notes.length, analysisResults.length);
  const markdown = buildReportMarkdown(notes, labels, meta, generatedAt);
  if (mode === "markdown") return { kind: "text", text: markdown };
  if (mode === "integrity") {
    const sha256 = sha256Bytes(new TextEncoder().encode(markdown));
    return { kind: "integrity", rows: caseReportIntegrityRows(notes, meta, sha256, labels) };
  }

  const bundle = caseReportBundle(notes, meta, markdown, analysisResults, generatedAt);
  if (mode === "fppcase") {
    return { kind: "package", blob: new Blob([buildCasePackage(bundle)], { type: "application/vnd.forensicspp.case+zip" }) };
  }
  const text = JSON.stringify(bundle, null, 2);
  if (new Blob([text]).size > MAX_CASE_BUNDLE_BYTES) throw new Error("The report Bundle JSON exceeds the 32 MiB limit.");
  return { kind: "text", text };
}
