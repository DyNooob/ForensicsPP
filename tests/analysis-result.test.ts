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

import { describe, expect, it } from "vitest";
import { analysisResultText, envelopeReportMarkdown, type AnalysisEnvelope } from "../src/features/analysis/result";
import { clearAnalysisResult, currentAnalysisResult, publishAnalysisResult } from "../src/features/analysis/resultStore";
import { analysisSummaryForExport, serializeAnalysisSnapshot } from "../src/features/analysis/snapshot";
import { copy } from "../src/i18n";

describe("structured analysis result", () => {
  it("publishes a result independently from the rendered DOM", () => {
    const result: AnalysisEnvelope<{ value: number }> = {
      schemaVersion: "1",
      id: "test-result",
      analyzer: { id: "binary", version: "test" },
      source: [],
      run: { startedAt: "2026-01-01T00:00:00.000Z", completedAt: "2026-01-01T00:00:01.000Z" },
      summary: { title: "Binary analysis", text: "One embedded object", metrics: [{ label: "Objects", value: "1" }] },
      findings: [{ level: "warn", title: "Embedded", detail: "ZIP at 0x20" }],
      indicators: [],
      artifacts: [{ id: "a1", label: "ZIP", kind: "embedded-file", offset: 32, size: 64 }],
      timeline: [],
      limitations: [],
      data: { value: 1 }
    };
    publishAnalysisResult("binary", result);
    expect(currentAnalysisResult("binary")?.id).toBe("test-result");
    expect(analysisResultText(result)).toContain("ZIP @ 0x20");
    clearAnalysisResult("binary");
    expect(currentAnalysisResult("binary")).toBeNull();
    const archived = {
      ...result,
      run: { ...result.run, runId: "binary#4", sequence: 4, parameters: { mode: "full" } },
      coverage: { status: "partial" as const, bytesProcessed: 24, totalBytes: 40 },
      data: { typed: new Uint16Array([23, 45]), blob: new Blob(["data"]) },
    };
    const summary = analysisSummaryForExport(archived);
    expect(summary.run).toMatchObject({ runId: "binary#4", sequence: 4, parameters: { mode: "full" } });
    expect(summary.coverage).toEqual(archived.coverage);
    expect(summary).not.toHaveProperty("data");
    expect(serializeAnalysisSnapshot(archived).data).toEqual({
      typed: { type: "Uint16Array", byteLength: 4, retained: false },
      blob: { type: "Blob", byteLength: 4, retained: false },
    });
  });

  it("reports the text and Markdown artifact limits without reducing the JSON summary", () => {
    const artifacts = Array.from({ length: 201 }, (_, index) => ({
      id: String(index), label: `Artifact-${String(index + 1).padStart(3, "0")}`, kind: "extracted", offset: index
    }));
    const result = {
      schemaVersion: "1", id: "test-limit",
      analyzer: { id: "binary", version: "test" },
      source: [],
      run: { startedAt: "2026-01-01T00:00:00.000Z", completedAt: "2026-01-01T00:00:01.000Z" },
      summary: { title: "Binary analysis", text: "Artifacts" },
      findings: [], indicators: [], artifacts, timeline: [], limitations: [], data: {}
    } satisfies AnalysisEnvelope;
    const text = analysisResultText(result);
    const markdown = envelopeReportMarkdown(result, copy.zh);
    expect(text).toContain("first 100 of 201 artifacts");
    expect(text).toContain("Artifact-100");
    expect(text).not.toContain("Artifact-101");
    expect(markdown).toContain("前 200 项产物，共 201 项");
    expect(markdown).toContain("Artifact-200");
    expect(markdown).not.toContain("Artifact-201");
    expect(analysisSummaryForExport(result).artifacts).toEqual(artifacts);
    expect(envelopeReportMarkdown({ ...result, artifacts: artifacts.slice(1) }, copy.zh)).not.toContain("收录本次分析");
  });
});
