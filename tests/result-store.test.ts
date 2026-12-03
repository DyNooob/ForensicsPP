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

import { beforeEach, describe, expect, it } from "vitest";
import type { AnalysisEnvelope, AnalysisSource } from "../src/features/analysis/result";
import {
  analysisResultHistory,
  analysisResultSnapshots,
  clearAnalysisHistory,
  clearAnalysisResult,
  clearAnalysisResults,
  currentAnalysisResult,
  currentAnalysisSourceFiles,
  currentWorkspaceAnalysisResult,
  currentAnalysisResults,
  publishAnalysisResult,
  restoreAnalysisResultSnapshots,
  subscribeAnalysisResult
} from "../src/features/analysis/resultStore";

function makeResult(toolId: "binary", source: AnalysisSource[], label: string): AnalysisEnvelope {
  return {
    schemaVersion: "1",
    id: `${toolId}-${label}`,
    analyzer: { id: toolId, version: "test" },
    source,
    run: { startedAt: "2026-01-01T00:00:00.000Z", completedAt: "2026-01-01T00:00:01.000Z" },
    summary: { title: label, text: "" },
    findings: [],
    indicators: [],
    artifacts: [],
    timeline: [],
    limitations: [],
    data: null
  };
}

const evidenceA: AnalysisSource[] = [{ name: "a.bin", size: 10, type: "application/octet-stream", sha256: "a".repeat(64) }];
const evidenceB: AnalysisSource[] = [{ name: "b.bin", size: 20, type: "application/octet-stream", sha256: "b".repeat(64) }];

describe("result store — evidence + run dimensions (beta.6 P0-4)", () => {
  beforeEach(() => clearAnalysisResults());

  it("keeps runs of different evidence separate instead of collapsing history", () => {
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "run-a"));
    publishAnalysisResult("binary", makeResult("binary", evidenceB, "run-b"));
    expect(currentAnalysisResult("binary")?.id).toBe("binary-run-b");
    expect(analysisResultHistory("binary")).toHaveLength(2);
  });

  it("binds current source files without storing raw files in case snapshots", () => {
    const first = new File(["abc"], "sample.bin", { lastModified: 1000 });
    const second = new File(["xyz"], "sample.bin", { lastModified: 1000 });
    const source = [{ name: first.name, size: first.size, type: "application/octet-stream" }];
    publishAnalysisResult("binary", makeResult("binary", source, "first"), [first]);
    const firstResult = currentAnalysisResult("binary")!;
    expect(currentAnalysisSourceFiles("binary", firstResult)[0]).toBe(first);
    publishAnalysisResult("binary", makeResult("binary", source, "second"), [second]);
    const secondResult = currentAnalysisResult("binary")!;
    expect(currentAnalysisSourceFiles("binary", secondResult)[0]).toBe(second);
    expect(secondResult.source[0].id).not.toBe(firstResult.source[0].id);
    expect(currentAnalysisSourceFiles("binary", firstResult)).toEqual([]);
    expect(analysisResultSnapshots().map(({ result }) => result.source)).toEqual([
      firstResult.source,
      secondResult.source
    ]);
    expect(analysisResultHistory("binary")).toHaveLength(2);
    clearAnalysisResult("binary");
    expect(currentAnalysisSourceFiles("binary", secondResult)).toEqual([]);
  });

  it("leaves source metadata intact when the proposed file differs in name or size", () => {
    const source = [{ name: "sample.bin", size: 4, type: "application/octet-stream" }];
    publishAnalysisResult("binary", makeResult("binary", source, "first"), [new File(["abc"], "sample.bin")]);
    const result = currentAnalysisResult("binary")!;
    expect(currentAnalysisSourceFiles("binary", result)[0]).toBeUndefined();
    expect(result.source).toEqual(source);
  });

  it("numbers repeated runs of the same evidence and stamps a stable runId", () => {
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r2"));
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r3"));
    const history = analysisResultHistory("binary");
    expect(history).toHaveLength(3);
    expect(history.map((r) => r.run.sequence)).toEqual([3, 2, 1]);
    expect(history[0]?.run.runId).toBe(`sha256:${"a".repeat(64)}/binary#3`);
    expect(currentAnalysisResult("binary")?.run.sequence).toBe(3);
  });

  it("clearAnalysisResult drops the current but preserves run history", () => {
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r2"));
    clearAnalysisResult("binary");
    expect(currentAnalysisResult("binary")).toBeNull();
    expect(analysisResultHistory("binary")).toHaveLength(2);
  });

  it("clearAnalysisHistory retains the current result but empties history", () => {
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "r2"));
    clearAnalysisHistory("binary");
    expect(currentAnalysisResult("binary")?.id).toBe("binary-r2");
    expect(analysisResultHistory("binary")).toHaveLength(0);
  });

  it("currentAnalysisResults reflects only the latest per tool", () => {
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "a"));
    publishAnalysisResult("binary", makeResult("binary", evidenceB, "b"));
    const latest = currentAnalysisResults().find((row) => row.toolId === "binary");
    expect(latest?.result.id).toBe("binary-b");
  });

  it("tells wildcard subscribers which tool produced the result", () => {
    const notified: string[] = [];
    const unsubscribe = subscribeAnalysisResult("*", (toolId) => notified.push(toolId));
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "subscriber"));
    unsubscribe();
    expect(notified).toEqual(["binary"]);
  });

  it("keeps restored case history out of an open workspace and reports how each result arrived", () => {
    const notified: string[] = [];
    const unsubscribe = subscribeAnalysisResult("*", (_toolId, origin) => notified.push(origin));
    const file = new File([new Uint8Array(10)], "a.bin");
    publishAnalysisResult("binary", makeResult("binary", evidenceA, "live"), [file]);
    const live = currentWorkspaceAnalysisResult("binary")!;
    expect(restoreAnalysisResultSnapshots([{ toolId: "binary", result: makeResult("binary", evidenceB, "archived") }])).toBe(1);
    expect(currentWorkspaceAnalysisResult("binary")).toBe(live);
    expect(currentAnalysisSourceFiles("binary", live)).toEqual([file]);
    clearAnalysisResult("binary");
    expect(currentWorkspaceAnalysisResult("binary")).toBeNull();
    unsubscribe();
    expect(notified).toEqual(["workspace", "archive", "clear"]);
  });
});
