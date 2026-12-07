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
import { scanBulkArtifacts } from "../src/features/bulk/analyzer";
import { buildBulkBatchEnvelope, buildBulkEnvelope } from "../src/features/bulk/envelope";
import { clearAnalysisResults, currentAnalysisResult, publishAnalysisResult } from "../src/features/analysis/resultStore";

describe("buildBulkEnvelope", () => {
  it("maps scanned artifacts to offset-bearing artifacts and network indicators", async () => {
    const ascii = new TextEncoder().encode("mail analyst@example.org url https://example.org/a ip 198.51.100.7 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature");
    const scan = await scanBulkArtifacts(new Blob([ascii]), "sample.bin", { chunkSize: 64, maxItems: 100 });
    const envelope = buildBulkEnvelope(scan, {});
    expect(envelope.analyzer.id).toBe("bulk");
    expect(envelope.artifacts.length).toBeGreaterThanOrEqual(4);
    expect(envelope.artifacts.every((artifact) => typeof artifact.offset === "number" && artifact.offset >= 0)).toBe(true);
    expect(envelope.indicators.length).toBeGreaterThanOrEqual(3);
    expect(envelope.indicators.some((indicator) => indicator.type === "email")).toBe(true);
    expect(envelope.limitations.some((limitation) => limitation.code === "BULK_PATTERN_SCAN")).toBe(true);
  });

  it("records exact spans for PEM headers and keeps case-sensitive network values", async () => {
    const header = "-----BEGIN CERTIFICATE-----";
    const url = "https://example.org/CaseSensitive";
    const ascii = new TextEncoder().encode(`${header}\n${url}`);
    const scan = await scanBulkArtifacts(new Blob([ascii]), "cert.bin", { chunkSize: 64, maxItems: 100 });
    const envelope = buildBulkEnvelope(scan, {});
    const pem = envelope.artifacts.find((artifact) => artifact.label.startsWith("PEM:"));
    expect(pem).toMatchObject({ confidence: "high", offset: 0, size: header.length });
    expect(envelope.indicators).toContainEqual(expect.objectContaining({ value: url, normalized: url }));
  });

  it("shows both possible ranges without asserting one offset in a report artifact", async () => {
    const ascii = "https://example.org/path";
    const source = Buffer.concat([Buffer.of(0), Buffer.from(ascii, "utf16le")]);
    const scan = await scanBulkArtifacts(new Blob([source]), "ambiguous.bin");
    const envelope = buildBulkEnvelope(scan);
    const url = envelope.artifacts.find((artifact) => artifact.label.startsWith("URL:"));
    expect(url?.label).toMatch(/UTF-16BE.*UTF-16LE/);
    expect(url?.offset).toBeUndefined();
    expect(envelope.limitations).toContainEqual(expect.objectContaining({ code: "BULK_AMBIGUOUS_ENCODING" }));
  });

  it("carries coverage and report retention counts into a partial result", async () => {
    const file = new Blob(["203.0.113.9\n".repeat(503)]);
    const result = await scanBulkArtifacts(file, "limited.log", { maxItems: 501 });
    const envelope = buildBulkEnvelope(result);
    expect(envelope.coverage).toEqual({ status: "partial", bytesProcessed: 501 * "203.0.113.9\n".length, totalBytes: file.size });
    expect(envelope.data.itemLimit).toBe(501);
    expect(envelope.artifacts).toHaveLength(500);
    expect(envelope.indicators).toHaveLength(200);
    expect(envelope.limitations).toContainEqual({
      code: "BULK_REPORT_LIMIT",
      detail: "The structured result retains 500 of 501 matches and 200 of 501 network matches."
    });
  });

  it("does not fabricate indicators from benign text (negative)", async () => {
    const ascii = new TextEncoder().encode("Lorem ipsum dolor sit amet consectetur");
    const scan = await scanBulkArtifacts(new Blob([ascii]), "benign.txt", { chunkSize: 64, maxItems: 100 });
    expect(scan.items.length).toBe(0);
    const envelope = buildBulkEnvelope(scan, {});
    expect(envelope.artifacts.length).toBe(0);
    expect(envelope.indicators.length).toBe(0);
  });

  it("publishes under the bulk tool key with offset provenance", async () => {
    clearAnalysisResults();
    const ascii = new TextEncoder().encode("ip 203.0.113.9");
    const scan = await scanBulkArtifacts(new Blob([ascii]), "net.bin", { chunkSize: 64, maxItems: 100 });
    const envelope = buildBulkEnvelope(scan, { sourceName: "net.bin" });
    expect(envelope.source[0].name).toBe("net.bin");
    publishAnalysisResult("bulk", envelope);
    const stored = currentAnalysisResult("bulk");
    expect(stored).not.toBeNull();
    expect(stored?.run.runId).toContain("/bulk#");
    clearAnalysisResults();
  });

  it("associates same-name batch hits with their source and reports read failures separately", async () => {
    const original = await scanBulkArtifacts(new Blob(["203.0.113.1"]), "notes.log");
    const second = await scanBulkArtifacts(new Blob(["prefix: 203.0.113.2"]), "notes.log");
    const envelope = buildBulkBatchEnvelope([
      { path: "notes.log", size: original.size, result: original },
      { path: "notes.log", size: second.size, result: second },
      { path: "unreadable.log", size: 30, error: "Read failed" },
    ]);
    expect(envelope.source.map(file => file.name)).toEqual(["notes.log", "notes.log", "unreadable.log"]);
    expect(envelope.artifacts).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: "source-1-artifact-0", entryNumber: 1, path: "notes.log", offset: 0 }),
      expect.objectContaining({ id: "source-2-artifact-0", entryNumber: 2, path: "notes.log", offset: 8 }),
    ]));
    expect(envelope.coverage).toEqual({ status: "partial", bytesProcessed: original.size + second.size, totalBytes: original.size + second.size + 30 });
    expect(envelope.findings).toContainEqual(expect.objectContaining({ code: "bulk-source-failed", detail: "#3 · unreadable.log\nRead failed" }));
  });
});
