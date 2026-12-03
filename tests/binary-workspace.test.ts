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
import { analyzeFileBytes } from "../src/features/file/analyzer";
import { isBinaryWorkspace, MAX_PERSISTED_BINARY_BYTES, persistableBinaryAnalysis } from "../src/features/file/binaryWorkspace";
import { zipWithRepeatedNames } from "./fixtures/repeatedZipEntries";

function snapshot() {
  const bytes = zipWithRepeatedNames();
  const fileName = "fixture.zip";
  const analysis = analyzeFileBytes(bytes, fileName, bytes.byteLength);
  return { bytes, fileName, offsetInput: "0x20", viewLength: 64, analysis: persistableBinaryAnalysis(analysis) };
}

describe("binary workspace snapshots", () => {
  it("keeps legacy version 2 summaries readable without duplicating object bytes", () => {
    const saved = structuredClone(snapshot());
    expect(isBinaryWorkspace(saved)).toBe(true);
    expect(saved.analysis.embeddedSignatures).toEqual(expect.arrayContaining([
      expect.objectContaining({ virtualPath: "source!/notes-a.txt [#1]", preview: "entry one", bytes: new Uint8Array() }),
      expect.objectContaining({ virtualPath: "source!/notes-a.txt [#2]", preview: "entry two", bytes: new Uint8Array() })
    ]));
  });

  it("accepts metadata-only snapshots and retains source lineage when available", () => {
    const saved = snapshot();
    const size = MAX_PERSISTED_BINARY_BYTES + 1;
    const source = { name: saved.fileName, size, type: "application/zip", id: "evid:child", source: "handoff",
      lineage: { originEvidenceId: "evid:parent", originArtifactId: "embedded-0-32" } };
    expect(isBinaryWorkspace({
      ...saved, bytes: new Uint8Array(), analysis: { ...saved.analysis, size }, source
    })).toBe(true);
    expect(isBinaryWorkspace({ ...saved, source })).toBe(false);
  });

  it("retains trailer details while dropping the separate payload copy", () => {
    const bytes = Buffer.concat([
      Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64"),
      Buffer.from("trailer-marker")
    ]);
    const analysis = analyzeFileBytes(bytes, "trailer.gif", bytes.byteLength);
    const saved = persistableBinaryAnalysis(analysis);
    expect(Buffer.from(analysis.trailerBytes).toString()).toBe("trailer-marker");
    expect(saved.trailerPreview).toContain("trailer-marker");
    expect(saved.trailerRows).toEqual(analysis.trailerRows);
    expect(saved.trailerBytes.byteLength).toBe(0);
  });

  it("rejects invalid nested fields, partial source bytes, and out-of-range views", () => {
    const saved = snapshot();
    const item = saved.analysis.embeddedSignatures[0];
    expect(isBinaryWorkspace({ ...saved, analysis: { ...saved.analysis, sections: null } })).toBe(false);
    expect(isBinaryWorkspace({ ...saved, analysis: { ...saved.analysis, embeddedSignatures: [{ ...item, preview: null }] } })).toBe(false);
    expect(isBinaryWorkspace({ ...saved, bytes: saved.bytes.subarray(0, 1) })).toBe(false);
    expect(isBinaryWorkspace({ ...saved, viewLength: Infinity })).toBe(false);
    expect(isBinaryWorkspace({ ...saved, offsetInput: undefined })).toBe(false);
  });
});
