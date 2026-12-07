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

import type { ToolId } from "../../config/app";
import type { EvidenceInboxItem } from "./inbox";

type InboxFilter = {
  query: string;
  source: EvidenceInboxItem["source"] | "all";
  tool: ToolId | "all" | "unused";
  batch: number | null;
};

export function filterEvidenceInventory(items: readonly EvidenceInboxItem[], { query, source, tool, batch }: InboxFilter) {
  const needle = query.trim().toLowerCase();
  const acquisition = Number(/^#([1-9][0-9]*)$/.exec(needle)?.[1]);
  const hashPrefix = /^sha-?256:\s*/;
  const hashOnly = hashPrefix.test(needle);
  const digest = needle.replace(hashPrefix, "").replace(/\s+/g, "");
  const digestQuery = /^[a-f0-9]+$/.test(digest) ? digest : "";
  return items.filter((item) => {
    if (source !== "all" && item.source !== source) return false;
    if (batch !== null && item.batch !== batch) return false;
    if (tool === "unused" && item.usedByTools.length) return false;
    if (tool !== "all" && tool !== "unused" && !item.usedByTools.includes(tool)) return false;
    if (acquisition) return item.number === acquisition;
    const hashMatches = Boolean(digestQuery && item.sha256?.includes(digestQuery));
    if (hashOnly) return hashMatches;
    return !needle || item.name.toLowerCase().includes(needle) || hashMatches;
  });
}

export function createEvidenceInventory(items: readonly EvidenceInboxItem[], exportedAt = Date.now()) {
  return {
    format: "forensicspp-evidence-inventory",
    version: 1,
    exportedAt: new Date(exportedAt).toISOString(),
    count: items.length,
    files: items.map((item) => {
      const lastModified = new Date(item.file.lastModified);
      return {
        id: item.id,
        acquisition: item.number,
        batch: item.batch,
        batchSize: item.batchSize,
        name: item.name,
        size: item.size,
        mimeType: item.type,
        source: item.source,
        acquiredAt: new Date(item.acquiredAt).toISOString(),
        lastModified: Number.isFinite(lastModified.getTime()) ? lastModified.toISOString() : null,
        sha256: item.sha256 ?? null,
        fingerprintStatus: item.sha256 ? "calculated" : item.hashing ? "pending" : "unavailable",
        usedByTools: [...item.usedByTools],
      };
    }),
  };
}
