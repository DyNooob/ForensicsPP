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

import { readFileSync } from "node:fs";
import { strToU8, unzipSync, zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { buildCasePackage, readCasePackageBytes } from "../src/features/reporter/casePackage";
import { MAX_CASE_NOTES } from "../src/features/reporter/caseLimits";
import { sha256Bytes } from "../src/utils/hash";

const FIXTURES = new URL("../tests/fixtures/", import.meta.url);

const source = {
  generatedAt: "2026-08-16T00:00:00.000Z",
  project: "https://github.com/DyNooob/ForensicsPP",
  meta: { caseName: "Case 001", examiner: "Examiner", organization: "Lab", evidenceId: "E-1", timezone: "UTC", classification: "", remarks: "" },
  notes: [{ id: "n1", tool: "SQLite", title: "Recovered row", content: "rowid=7", createdAt: "2026-08-16T00:00:00.000Z" }],
  timeline: [], evidenceFiles: [], analysisResults: [{ toolId: "firmware", result: { schemaVersion: "1", id: "a1", analyzer: { id: "firmware", version: "test" }, source: [], run: { startedAt: "2026-08-16T00:00:00.000Z", completedAt: "2026-08-16T00:00:01.000Z" }, summary: { title: "Firmware", text: "1 object" }, findings: [], indicators: [], artifacts: [], timeline: [], limitations: [], data: {} } }], markdown: "# Report\n"
};

describe(".fppcase", () => {
  it("round-trips more than forty notes with full text and analysis context", () => {
    const note = {
      ...source.notes[0],
      content: "A recovered row with its original context.\n".repeat(180),
      analysisRunId: "sample/sqlite#1",
      analysisResultId: "sqlite-run-one",
      coverage: { status: "partial" as const, bytesProcessed: 512, totalBytes: 1024 },
      limitations: [{ code: "FIXTURE_LIMIT", detail: "Only the first block was examined." }],
      findings: [{ level: "warn", title: "A candidate row", detail: "Fragment found", confidence: "low" as const, review: true }],
      artifacts: [{ id: "fragment-1", label: "Row fragment", kind: "fragment", offset: 512 }],
      indicators: [{ type: "label", value: "fixture" }],
    };
    const notes = Array.from({ length: 64 }, (_, index) => ({ ...note, id: `note-${index}` }));
    const imported = readCasePackageBytes(buildCasePackage({ ...source, notes }));
    expect(imported.notes).toHaveLength(64);
    expect(imported.notes[0]).toMatchObject(notes[0]);
    expect(imported.notes.at(-1)).toMatchObject(notes[63]);
  });

  it("rejects exports over the same note limit used by the importer", () => {
    const notes = Array.from({ length: MAX_CASE_NOTES + 1 }, (_, index) => ({ ...source.notes[0], id: `note-${index}` }));
    expect(() => buildCasePackage({ ...source, notes })).toThrow(`at most ${MAX_CASE_NOTES}`);
  });

  it("round-trips a reference-only case package", () => {
    const bytes = buildCasePackage(source);
    const imported = readCasePackageBytes(bytes);
    expect(imported.notes).toHaveLength(1);
    expect(imported.notes[0].title).toBe("Recovered row");
    expect(imported.meta.caseName).toBe("Case 001");
    expect(imported.analysisResults).toHaveLength(1);
  });


  it("still imports schema 1.0 packages without analysis.json", () => {
    const entries: Record<string, Uint8Array> = {
      "case.json": strToU8(JSON.stringify({ generatedAt: source.generatedAt, project: source.project, meta: source.meta, integrity: null })),
      "notes.json": strToU8(JSON.stringify(source.notes)),
      "timeline.json": strToU8("[]"),
      "evidence.json": strToU8("[]"),
      "reports/report.md": strToU8(source.markdown)
    };
    const manifest = {
      format: "Forensics++ Case Package",
      schemaVersion: "1.0",
      appVersion: "1.0.0-beta.2",
      createdAt: source.generatedAt,
      project: source.project,
      evidenceEmbedded: false,
      files: Object.entries(entries).map(([path, bytes]) => ({ path, size: bytes.length, sha256: sha256Bytes(bytes) }))
    };
    const legacy = zipSync({ "manifest.json": strToU8(JSON.stringify(manifest)), ...entries });
    const imported = readCasePackageBytes(legacy);
    expect(imported.notes[0].title).toBe("Recovered row");
    expect(imported.analysisResults ?? []).toHaveLength(0);
    const withUnregisteredAnalysis = zipSync({ ...unzipSync(legacy), "analysis.json": strToU8(JSON.stringify(source.analysisResults)) });
    expect(readCasePackageBytes(withUnregisteredAnalysis).analysisResults).toEqual([]);
  });

  it("rejects content changed without updating the manifest hash", () => {
    const entries = unzipSync(buildCasePackage(source)) as Record<string, Uint8Array>;
    entries["notes.json"] = strToU8("[]\n");
    const tampered = zipSync(entries);
    expect(() => readCasePackageBytes(tampered)).toThrow(/size mismatch|integrity check failed/i);
  });

  it("imports a committed schema 1.0 legacy .fppcase fixture (no analysis.json)", () => {
    const bytes = new Uint8Array(readFileSync(new URL("legacy-case-1.0.fppcase", FIXTURES)));
    const imported = readCasePackageBytes(bytes);
    expect(imported.notes).toHaveLength(1);
    expect(imported.notes[0].title).toBe("Recovered row");
    expect(imported.meta.caseName).toBe("Legacy Case 001");
    expect(imported.analysisResults ?? []).toHaveLength(0);
  });

  it("imports a committed schema 1.1 .fppcase fixture and round-trips analysis results", () => {
    const bytes = new Uint8Array(readFileSync(new URL("case-1.1.fppcase", FIXTURES)));
    const imported = readCasePackageBytes(bytes);
    expect(imported.notes).toHaveLength(1);
    expect(imported.analysisResults ?? []).toHaveLength(1);
    expect((imported.analysisResults ?? [])[0]).toMatchObject({ toolId: "firmware" });
  });

  it("imports a .fppcase produced by the beta.5 (defe2a0) exporter (historical-exporter fixture)", () => {
    // Generated by running the REAL beta.5 exporter code (tag v1.0.0-beta.5),
    // not the current exporter. Proves genuine backward compatibility.
    const bytes = new Uint8Array(readFileSync(new URL("historical-beta5-case.fppcase", FIXTURES)));
    const imported = readCasePackageBytes(bytes);
    expect(imported.notes).toHaveLength(1);
    expect(imported.meta.caseName).toBe("Historical beta.5 case");
    expect(imported.notes[0].content).toContain("beta.5 exporter");
    // beta.5 exporter emitted schema 1.1; importer accepts it.
    expect(imported.analysisResults ?? []).toHaveLength(0);
  });

  it("rejects a tampered .fppcase whose entry sha diverges from the manifest (malicious fixture)", () => {
    const bytes = new Uint8Array(readFileSync(new URL("malicious-tampered.fppcase", FIXTURES)));
    expect(() => readCasePackageBytes(bytes)).toThrow(/integrity check failed/i);
  });
});
