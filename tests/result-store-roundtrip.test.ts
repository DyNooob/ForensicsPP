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
import {
  analysisResultHistory,
  analysisResultSnapshots,
  clearAnalysisResults,
  clearAnalysisHistory,
  clearWorkspaceAnalysisResult,
  currentAnalysisSourceFiles,
  currentAnalysisResult,
  restoreAnalysisResultSnapshots,
  publishAnalysisResult,
  type AnalysisEnvelope,
  type AnalysisSource
} from "../src/features/analysis/resultStore";
import { rememberDroppedFilePath } from "../src/utils/filePaths";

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

const evidence: AnalysisSource[] = [{ name: "a.bin", size: 10, type: "application/octet-stream", sha256: "a".repeat(64) }];
const key = `sha256:${"a".repeat(64)}`;

describe("result store — multi-run export / import (beta.6 §10)", () => {
  beforeEach(() => clearAnalysisResults());

  it("exports the full run history, not just the latest per tool", () => {
    publishAnalysisResult("binary", makeResult("binary", evidence, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidence, "r2"));
    publishAnalysisResult("binary", makeResult("binary", evidence, "r3"));
    const snapshots = analysisResultSnapshots();
    expect(snapshots).toHaveLength(3);
    expect(snapshots.every((row) => row.toolId === "binary")).toBe(true);
  });

  it("preserves runId and sequence across a case round-trip", () => {
    publishAnalysisResult("binary", makeResult("binary", evidence, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidence, "r2"));
    publishAnalysisResult("binary", makeResult("binary", evidence, "r3"));
    const snapshots = analysisResultSnapshots();

    clearAnalysisResults();
    expect(analysisResultHistory("binary")).toHaveLength(0);

    const restored = restoreAnalysisResultSnapshots(snapshots);
    expect(restored).toBe(3);

    const history = analysisResultHistory("binary");
    expect(history).toHaveLength(3);
    expect(history.map((r) => r.run.sequence)).toEqual([3, 2, 1]);
    expect(history.map((r) => r.run.runId)).toEqual([
      `${key}/binary#3`,
      `${key}/binary#2`,
      `${key}/binary#1`
    ]);
    // The most recent run remains current after restore.
    expect(currentAnalysisResult("binary")?.id).toBe("binary-r3");
  });

  it("keeps only the last MAX_HISTORY_PER_TOOL runs and documents the retention", () => {
    for (let i = 1; i <= 10; i += 1) {
      publishAnalysisResult("binary", makeResult("binary", evidence, `r${i}`));
    }
    const history = analysisResultHistory("binary");
    expect(history).toHaveLength(8);
    expect(history[0]?.run.sequence).toBe(10);
    expect(history[history.length - 1]?.run.sequence).toBe(3);
  });

  it("keeps all retained entries when the same bundle is restored repeatedly", () => {
    for (let index = 1; index <= 8; index++) publishAnalysisResult("binary", makeResult("binary", evidence, `r${index}`));
    const snapshot = analysisResultSnapshots();
    clearAnalysisResults();
    expect(restoreAnalysisResultSnapshots(snapshot)).toBe(8);
    expect(restoreAnalysisResultSnapshots(snapshot)).toBe(0);
    expect(analysisResultHistory("binary").map((row) => row.run.sequence)).toEqual([8, 7, 6, 5, 4, 3, 2, 1]);
    expect(analysisResultSnapshots()).toHaveLength(8);
  });

  it("keeps distinct recordings from different sessions with the same evidence sequence", () => {
    const run = { ...makeResult("binary", evidence, "fixture").run, sequence: 1, runId: `${key}/binary#1` };
    const snapshots = ["session-a", "session-b"].map(label => ({
      toolId: "binary", result: { ...makeResult("binary", evidence, label), run }
    }));
    expect(restoreAnalysisResultSnapshots(snapshots)).toBe(2);
    expect(new Set(analysisResultHistory("binary").map(result => result.id))).toEqual(new Set(["binary-session-a", "binary-session-b"]));
  });

  it("counts only imported runs that remain after applying archive retention", () => {
    const snapshots = Array.from({ length: 10 }, (_, index) => {
      const sequence = index + 1;
      const result = makeResult("binary", evidence, `archive-${sequence}`);
      return { toolId: "binary", result: { ...result, run: { ...result.run, sequence } } };
    });
    expect(restoreAnalysisResultSnapshots(snapshots)).toBe(8);
    expect(analysisResultHistory("binary").map(result => result.run.sequence)).toEqual([10, 9, 8, 7, 6, 5, 4, 3]);
    expect(restoreAnalysisResultSnapshots([...snapshots].reverse(), { replaceArchive: true })).toBe(8);
  });

  it("does not reuse run identifiers after clearing the history of live evidence", () => {
    publishAnalysisResult("binary", makeResult("binary", evidence, "r1"));
    publishAnalysisResult("binary", makeResult("binary", evidence, "r2"));
    clearAnalysisHistory("binary");
    publishAnalysisResult("binary", makeResult("binary", evidence, "r3"));
    expect(currentAnalysisResult("binary")?.run.runId).toBe(`${key}/binary#3`);
  });

  it("retains the live result and its input across imports and skips invalid snapshots", () => {
    const file = new File([new Uint8Array(10)], "a.bin");
    publishAnalysisResult("binary", makeResult("binary", evidence, "live"), [file]);
    const live = currentAnalysisResult("binary")!;
    const archived = makeResult("binary", evidence, "archive");
    const invalid = { ...archived, id: "invalid", run: { ...archived.run, sequence: "bad sequence" } };
    expect(restoreAnalysisResultSnapshots([
      { toolId: "binary", result: invalid },
      { toolId: "binary", result: archived },
    ])).toBe(1);
    expect(currentAnalysisResult("binary")).toBe(live);
    expect(currentAnalysisSourceFiles("binary", live)).toEqual([file]);
    clearWorkspaceAnalysisResult("binary");
    expect(currentAnalysisSourceFiles("binary", live)).toEqual([]);
    expect(currentAnalysisResult("binary")).toBe(live);
  });

  it("preserves the relative path of the exact file supplied by the workspace", () => {
    const file = new File([new Uint8Array(10)], "a.bin");
    rememberDroppedFilePath(file, "Case Files/device-b/a.bin", {});
    publishAnalysisResult("binary", makeResult("binary", evidence, "dropped"), [file]);
    const result = currentAnalysisResult("binary")!;
    expect(result.source[0].name).toBe("Case Files/device-b/a.bin");
    expect(currentAnalysisSourceFiles("binary", result)).toEqual([file]);
    expect(analysisResultSnapshots()[0].result.source[0].name).toBe(result.source[0].name);
  });

  it("replaces a prior case archive without evicting workbench runs of the same evidence", () => {
    publishAnalysisResult("binary", makeResult("binary", evidence, "workbench"));
    const archived = Array.from({ length: 8 }, (_, index) => ({
      toolId: "binary",
      result: {
        ...makeResult("binary", evidence, `other-case-${index}`),
        run: { ...makeResult("binary", evidence, "").run, runId: `case-one-${index}`, sequence: index + 10 },
      },
    }));
    expect(restoreAnalysisResultSnapshots(archived)).toBe(8);
    expect(analysisResultSnapshots().some(row => row.result.id === "binary-workbench")).toBe(true);
    const replacement = { toolId: "binary", result: makeResult("binary", evidence, "new-case") };
    expect(restoreAnalysisResultSnapshots([replacement], { replaceArchive: true })).toBe(1);
    expect(analysisResultSnapshots().map(({ result }) => result.id)).toEqual(["binary-workbench", "binary-new-case"]);
    expect(restoreAnalysisResultSnapshots([replacement], { replaceArchive: true })).toBe(1);
    expect(analysisResultSnapshots().map(({ result }) => result.run.sequence)).toEqual([1, 2]);
  });

  it("rejects malformed nested snapshot fields and retains the next valid record", () => {
    const valid = makeResult("binary", evidence, "valid");
    const damaged = [
      { ...valid, source: [{ ...evidence[0], size: -1 }] },
      { ...valid, summary: { title: "Invalid", text: "", metrics: [null] } },
      { ...valid, findings: [null] },
      { ...valid, artifacts: [{ id: "a", label: "Broken offset", kind: "embedded", offset: {} }] },
      { ...valid, coverage: { status: "partial", bytesProcessed: 20, totalBytes: 10 } },
      { ...valid, timeline: [{ iso: "not an ISO date" }] },
    ];
    const snapshots = [...damaged, valid].map(result => ({ toolId: "binary", result }));
    expect(restoreAnalysisResultSnapshots(snapshots)).toBe(1);
    expect(analysisResultHistory("binary").map(row => row.id)).toEqual(["binary-valid"]);
  });
});
