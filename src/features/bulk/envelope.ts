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

import { appVersion } from "../../config/app";
import type { CaseEvidenceFile } from "../../models";
import type { AnalysisArtifact, AnalysisEnvelope, AnalysisFinding, AnalysisIndicator, AnalysisLimitation } from "../analysis/result";
import type { BulkArtifact, BulkLocation, BulkScanResult } from "./analyzer";

export type BulkEnvelopeMeta = {
  startedAt?: string;
  completedAt?: string;
  sourceName?: string;
};

const ARTIFACT_CAP = 500;
const INDICATOR_CAP = 200;

const NETWORK_TYPES = new Set(["URL", "Email", "IPv4", "IPv6", "Domain"]);
const EXACT_TYPES = new Set(["PEM"]);

function confidenceFor(type: string): "low" | "medium" | "high" {
  if (EXACT_TYPES.has(type)) return "high";
  if (NETWORK_TYPES.has(type) && type !== "Domain") return "medium";
  return "low";
}

function formatLocation({ offset, endOffset, encoding }: BulkLocation) {
  return `0x${offset.toString(16).toUpperCase()}–0x${(endOffset - 1).toString(16).toUpperCase()} (${encoding})`;
}

function locationContext(item: BulkArtifact) {
  const first = formatLocation(item);
  return item.alternateLocation ? `${first} / ${formatLocation(item.alternateLocation)}` : first;
}

export function buildBulkEnvelope(result: BulkScanResult, meta: BulkEnvelopeMeta = {}): AnalysisEnvelope {
  const startedAt = meta.startedAt ?? new Date().toISOString();
  const completedAt = meta.completedAt ?? new Date().toISOString();
  const sourceName = meta.sourceName ?? result.name ?? "bulk scan";

  const ambiguousCount = result.items.filter((item) => item.alternateLocation).length;
  const artifacts: AnalysisArtifact[] = result.items.slice(0, ARTIFACT_CAP).map((item, index) => ({
    id: `artifact-${index}`,
    label: `${item.type}: ${item.value.slice(0, 120)}${item.alternateLocation ? ` · ${locationContext(item)}` : ""}`,
    kind: "bulk-artifact",
    ...(!item.alternateLocation && { offset: item.offset, size: item.endOffset - item.offset }),
    confidence: confidenceFor(item.type)
  }));

  const networkHits = result.items.filter((item) => NETWORK_TYPES.has(item.type));
  const indicators: AnalysisIndicator[] = networkHits
    .slice(0, INDICATOR_CAP)
    .map((item) => ({
      type: item.type.toLowerCase(),
      value: item.value,
      normalized: item.value,
      source: "bulk-scan",
      context: locationContext(item),
    }));

  const findings: AnalysisFinding[] = [];
  const typeCount = Object.keys(result.counts).length;
  findings.push({
    level: "info",
    title: "Bulk artifact scan",
    detail: `Retained ${result.items.length} matches across ${typeCount} types. The fully reported match starts cover the first ${result.scannedBytes} of ${result.size} bytes.`,
    category: "bulk-summary",
    confidence: "high"
  });
  if (result.truncated) {
    findings.push({
      level: "warn",
      title: "Scan truncated",
      detail: `The first ${result.itemLimit} matches were retained. More matches remain.`,
      category: "bulk-truncated",
      review: true,
      confidence: "medium"
    });
  }

  const limitations: AnalysisLimitation[] = [
    { code: "BULK_PATTERN_SCAN", detail: "Patterns run on single-byte and UTF-16 text views. All reported ranges refer to source file bytes." },
    { code: "BULK_CONFIDENCE", detail: "PEM matches identify BEGIN headers. Domain, package, and path matches are heuristic." }
  ];
  if (ambiguousCount) {
    limitations.push({ code: "BULK_AMBIGUOUS_ENCODING", detail: `${ambiguousCount} matches have two possible UTF-16 alignments.` });
  }
  if (artifacts.length < result.items.length || indicators.length < networkHits.length) {
    limitations.push({
      code: "BULK_REPORT_LIMIT",
      detail: `The report includes ${artifacts.length} of ${result.items.length} matches and ${indicators.length} of ${networkHits.length} network matches.`,
    });
  }

  const source: CaseEvidenceFile = {
    name: sourceName,
    size: result.size,
    type: "application/octet-stream",
    lastModified: ""
  };

  return {
    schemaVersion: "1",
    id: `bulk-${startedAt}-${Math.random().toString(36).slice(2, 8)}`,
    analyzer: { id: "bulk", version: appVersion },
    source: [source],
    run: { startedAt, completedAt, parameters: { scannedBytes: result.scannedBytes, itemLimit: result.itemLimit } },
    summary: {
      title: "Bulk artifact scan",
      text: `${result.items.length.toLocaleString()} artifact(s) across ${typeCount} type(s) from ${sourceName}.`,
      metrics: [
        { label: "Source", value: sourceName },
        { label: "Size", value: `${result.size.toLocaleString()} B` },
        { label: "Scanned", value: `${result.scannedBytes.toLocaleString()} B` },
        { label: "Artifacts", value: String(result.items.length) },
        { label: "Types", value: String(typeCount) },
        { label: "Truncated", value: result.truncated ? "yes" : "no" }
      ]
    },
    findings: findings.map((finding) => ({ ...finding, code: finding.code ?? finding.category ?? "bulk.finding" })),
    indicators,
    artifacts,
    timeline: [],
    coverage: { status: result.truncated ? "partial" : "complete", bytesProcessed: result.scannedBytes, totalBytes: result.size },
    limitations,
    data: {
      scannedBytes: result.scannedBytes,
      itemCount: result.items.length,
      ambiguousCount,
      itemLimit: result.itemLimit,
      counts: result.counts,
      truncated: result.truncated
    }
  };
}
