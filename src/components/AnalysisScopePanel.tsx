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

import React from "react";
import type { ToolId } from "../config/app";
import { findingPresentation, localizeAnalysisText, severityLabel, sortFindings } from "../core/analysisPresentation";
import { analysisCoverageLabel, type AnalysisEnvelope } from "../features/analysis/result";
import { currentWorkspaceAnalysisResult, subscribeAnalysisResult } from "../features/analysis/resultStore";
import { analysisSummaryForExport } from "../features/analysis/snapshot";
import type { Translation } from "../i18n";
import { downloadTextFile, formatBytes } from "../utils/files";
import { AButton } from "./ui";

export function AnalysisScopePanel({ toolId, t, english }: { toolId: ToolId; t: Translation; english: boolean }) {
  const subscribe = React.useCallback((onChange: () => void) => subscribeAnalysisResult(toolId, onChange), [toolId]);
  const getSnapshot = React.useCallback(() => currentWorkspaceAnalysisResult(toolId), [toolId]);
  const result = React.useSyncExternalStore(subscribe, getSnapshot);
  if (!result) return null;

  return <AnalysisScopeResult key={`${result.id}:${result.run.runId ?? ""}`} result={result} toolId={toolId} t={t} english={english} />;
}

function ScopeList<T>({ title, items, pageSize = 12, empty, render, t }: {
  title: string;
  items: readonly T[];
  pageSize?: number;
  empty?: string;
  render: (item: T) => React.ReactNode;
  t: Translation;
}) {
  const [page, setPage] = React.useState(0);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(items.length / pageSize) - 1));
  const start = currentPage * pageSize;
  const end = Math.min(start + pageSize, items.length);
  return <section aria-label={title}>
    <h3>{title}</h3>
    {items.length ? <ul>{items.slice(start, end).map((item, index) => <li key={start + index}>{render(item)}</li>)}</ul> : <p>{empty}</p>}
    {items.length > pageSize && <div className="analysis-scope-pages">
      <span role="status">{start + 1}–{end} / {items.length}</span>
      <AButton disabled={start === 0} onClick={() => setPage(currentPage - 1)}>{t.previous}</AButton>
      <AButton disabled={end === items.length} onClick={() => setPage(currentPage + 1)}>{t.next}</AButton>
    </div>}
  </section>;
}

function AnalysisScopeResult({ result, toolId, t, english }: {
  result: AnalysisEnvelope;
  toolId: ToolId;
  t: Translation;
  english: boolean;
}) {
  const { coverage, source, findings, limitations } = result;
  const status = analysisCoverageLabel(coverage, t);
  const review = findings.filter((finding) => finding.review);
  const sortedFindings = sortFindings([...review, ...findings.filter((finding) => !finding.review)]);
  const confidence = { high: t.analysisConfidenceHigh, medium: t.analysisConfidenceMedium, low: t.analysisConfidenceLow };
  const limitationDetails = new Set(limitations.map((item) => item.detail));
  const downloadSummary = () => {
    downloadTextFile(`${toolId}-analysis-summary.json`, JSON.stringify(analysisSummaryForExport(result), null, 2), "application/json;charset=utf-8");
  };

  return <details className="analysis-scope-panel">
    <summary>
      <strong>{t.analysisCoverage}</strong>
      <span className={coverage?.status === "partial" ? "analysis-scope-partial" : undefined}>{status}</span>
      {review.length > 0 && <span>{review.length} {t.analysisReviewCount}</span>}
    </summary>
    <div className="analysis-scope-body">
      {coverage?.bytesProcessed != null && <p className="analysis-scope-amount">
        {formatBytes(coverage.bytesProcessed)}{coverage.totalBytes != null && ` / ${formatBytes(coverage.totalBytes)}`}
      </p>}
      {source.length > 0 && <ScopeList title={t.analysisSource} items={source} t={t}
        render={(file) => <>
          <strong>{file.name}</strong> · {formatBytes(file.size)}
          {file.sha256 && <code>{file.sha256}</code>}
        </>}
      />}
      <ScopeList title={t.limitationsSection} items={limitations} empty={t.analysisNoLimitationsRecorded} t={t}
        render={(item) => <>
          {localizeAnalysisText(item.detail, english)} <code>{item.code}</code>
        </>}
      />
      {sortedFindings.length > 0 && <ScopeList title={t.findingsSection} items={sortedFindings} pageSize={6} t={t}
        render={(finding) => {
          const presented = findingPresentation(finding, english);
          return <>
            <span className="analysis-severity" data-severity={presented.level}>{severityLabel(presented.level, english)}</span>{" "}
            <strong>{presented.title}</strong>
            {finding.review && <span className="analysis-scope-partial"> · {t.analysisReviewCount}</span>}
            {finding.confidence && <span> · {t.analysisConfidence} {confidence[finding.confidence]}</span>}
            {!limitationDetails.has(finding.detail) && presented.detail && <div className="analysis-evidence">{presented.detail}</div>}
          </>;
        }}
      />}
      <AButton variant="outlined" onClick={downloadSummary}>{t.analysisSummaryJson}</AButton>
    </div>
  </details>;
}
