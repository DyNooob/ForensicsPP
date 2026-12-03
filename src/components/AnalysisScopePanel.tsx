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
import { findingPresentation, localizeAnalysisText } from "../core/analysisPresentation";
import { analysisCoverageLabel } from "../features/analysis/result";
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

  const { coverage, source, findings, limitations } = result;
  const status = analysisCoverageLabel(coverage, t);
  const pending = findings.filter((finding) => finding.review).length;
  const confidence = { high: t.analysisConfidenceHigh, medium: t.analysisConfidenceMedium, low: t.analysisConfidenceLow };
  const limitationDetails = new Set(limitations.map((item) => item.detail));
  const listedFindings = [...findings.filter((finding) => finding.review), ...findings.filter((finding) => !finding.review)].slice(0, 6);
  const downloadSummary = () => {
    downloadTextFile(`${toolId}-analysis-summary.json`, JSON.stringify(analysisSummaryForExport(result), null, 2), "application/json;charset=utf-8");
  };

  return <details className="analysis-scope-panel">
    <summary>
      <strong>{t.analysisCoverage}</strong>
      <span className={coverage?.status === "partial" ? "analysis-scope-partial" : undefined}>{status}</span>
      {pending > 0 && <span>{pending} {t.analysisReviewCount}</span>}
    </summary>
    <div className="analysis-scope-body">
      {coverage?.bytesProcessed != null && <p className="analysis-scope-amount">
        {formatBytes(coverage.bytesProcessed)}{coverage.totalBytes != null && ` / ${formatBytes(coverage.totalBytes)}`}
      </p>}
      {source.length > 0 && <section>
        <h3>{t.analysisSource} · {source.length}</h3>
        <ul>{source.slice(0, 12).map((file, index) => <li key={index}>
          <strong>{file.name}</strong> · {formatBytes(file.size)}
          {file.sha256 && <code>{file.sha256}</code>}
        </li>)}</ul>
      </section>}
      <section>
        <h3>{t.limitationsSection}</h3>
        {limitations.length ? <ul>{limitations.map((item, index) => <li key={`${item.code}-${index}`}>
          {localizeAnalysisText(item.detail, english)} <code>{item.code}</code>
        </li>)}</ul> : <p>{t.analysisNoLimitationsRecorded}</p>}
      </section>
      {listedFindings.length > 0 && <section>
        <h3>{t.findingsSection} · {listedFindings.length} / {findings.length}</h3>
        <ul>{listedFindings.map((finding, index) => {
          const presented = findingPresentation(finding, english);
          return <li key={index}>
            <strong>{presented.title}</strong>
            {finding.review && <span className="analysis-scope-partial"> · {t.analysisReviewCount}</span>}
            {finding.confidence && <span> · {t.analysisConfidence} {confidence[finding.confidence]}</span>}
            {!limitationDetails.has(finding.detail) && presented.detail && <div>{presented.detail}</div>}
          </li>;
        })}</ul>
      </section>}
      <AButton variant="outlined" onClick={downloadSummary}>{t.analysisSummaryJson}</AButton>
    </div>
  </details>;
}
