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

import { zipSync } from "fflate";
import { describe, expect, it, vi } from "vitest";
import * as carver from "../src/features/file/carver";
import { scanRecursiveCarvableObjects } from "../src/features/file/recursiveCarver";
import { zipWithRepeatedNames } from "./fixtures/repeatedZipEntries";

describe("recursive firmware/file carver", () => {
  it("expands nested ZIP entries without recursively re-adding the whole container forever", () => {
    const sqlite = new Uint8Array(256);
    sqlite.set(new TextEncoder().encode("SQLite format 3\0"));
    const inner = zipSync({ "evidence.db": sqlite });
    const outer = zipSync({ "nested.zip": inner });
    const rows = scanRecursiveCarvableObjects(outer, { maxDepth: 4, maxObjects: 64 });
    expect(rows.some((row) => row.virtualPath.includes("nested.zip") && row.origin === "archive-entry")).toBe(true);
    expect(rows.some((row) => row.virtualPath.includes("evidence.db") && row.label === "SQLite")).toBe(true);
    const parent = rows.find(row => row.virtualPath === "source!/nested.zip");
    const child = rows.find(row => row.virtualPath === "source!/nested.zip!/evidence.db");
    expect(child).toMatchObject({ parentKey: parent?.objectKey, sourceOffset: null, extent: "exact" });
    expect(rows.length).toBeLessThan(20);
  });

  it("reuses each expanded entry's signature scan for traversal", () => {
    const scan = vi.spyOn(carver, "scanCarvableObjects");
    try {
      const rows = scanRecursiveCarvableObjects(zipWithRepeatedNames());
      expect(rows.filter(row => row.origin === "archive-entry")).toHaveLength(2);
      expect(scan).toHaveBeenCalledTimes(3);
    } finally {
      scan.mockRestore();
    }
  });
});
