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

import type { CaseEvidenceFile } from "../../models";
import { isResolvedEvidenceId } from "../../core/evidence/identity";
import type { EvidenceVerificationStatus } from "../../core/evidence/identity";

export type { EvidenceVerificationStatus };

export type EvidenceVerificationRow = {
  registered: CaseEvidenceFile;
  uploaded?: CaseEvidenceFile;
  status: EvidenceVerificationStatus;
};

export type EvidenceVerificationResult = {
  rows: EvidenceVerificationRow[];
  unregisteredCount: number;
  matchedCount: number;
  mismatchCount: number;
  missingCount: number;
  unverifiedCount: number;
};

function fileNameKey(value: string) {
  return value.trim().replace(/^\*+/, "").replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";
}

function digest(file: CaseEvidenceFile) {
  return file.sha256 && /^[a-f0-9]{64}$/i.test(file.sha256) ? file.sha256.toLowerCase() : undefined;
}

function indexCandidate(buckets: Map<string, Set<number>>, key: string, index: number) {
  const bucket = buckets.get(key);
  if (bucket) bucket.add(index);
  else buckets.set(key, new Set([index]));
}

export function verifyEvidenceRegister(registered: CaseEvidenceFile[], uploaded: CaseEvidenceFile[]): EvidenceVerificationResult {
  const byName = new Map<string, Set<number>>();
  const bySize = new Map<string, Set<number>>();
  const byDigest = new Map<string, Set<number>>();
  const candidates = uploaded.map((file, index) => {
    const name = fileNameKey(file.name);
    const size = JSON.stringify([name, file.size]);
    const hash = digest(file);
    const exact = hash && JSON.stringify([name, file.size, hash]);
    indexCandidate(byName, name, index);
    indexCandidate(bySize, size, index);
    if (exact) indexCandidate(byDigest, exact, index);
    return { name, size, hash, exact };
  });
  const rows: EvidenceVerificationRow[] = registered.map((file) => ({ registered: file, status: "missing" }));
  let unregisteredCount = uploaded.length;
  const assign = (row: EvidenceVerificationRow, index: number, status: EvidenceVerificationStatus) => {
    const { name, size, exact } = candidates[index];
    byName.get(name)?.delete(index);
    bySize.get(size)?.delete(index);
    if (exact) byDigest.get(exact)?.delete(index);
    unregisteredCount -= 1;
    row.uploaded = uploaded[index];
    row.status = status;
  };
  const exactMatches = new Map<string, CaseEvidenceFile>();
  for (const row of rows) {
    const file = row.registered;
    const hash = digest(file);
    if (!hash) continue;
    const name = fileNameKey(file.name);
    const identity = isResolvedEvidenceId(file.id) ? JSON.stringify([file.id, name, file.size, hash]) : undefined;
    const alreadyMatched = identity ? exactMatches.get(identity) : undefined;
    if (alreadyMatched) {
      row.uploaded = alreadyMatched;
      row.status = "match";
      continue;
    }
    const index = byDigest.get(JSON.stringify([name, file.size, hash]))?.values().next().value;
    if (index === undefined) continue;
    assign(row, index, "match");
    if (identity) exactMatches.set(identity, uploaded[index]);
  }
  // Reserve exact matches across the whole register before pairing weaker candidates.
  const assignRemaining = (requireSameSize: boolean) => {
    for (const row of rows) {
      if (row.uploaded) continue;
      const name = fileNameKey(row.registered.name);
      const available = requireSameSize ? bySize.get(JSON.stringify([name, row.registered.size])) : byName.get(name);
      const index = available?.values().next().value;
      if (index === undefined) continue;
      const sameSize = uploaded[index].size === row.registered.size;
      const status = !sameSize || (digest(row.registered) && candidates[index].hash) ? "mismatch" : "unverified";
      assign(row, index, status);
    }
  };
  assignRemaining(true);
  assignRemaining(false);
  const matchedCount = rows.filter((row) => row.status === "match").length;
  const mismatchCount = rows.filter((row) => row.status === "mismatch").length;
  const missingCount = rows.filter((row) => row.status === "missing").length;
  const unverifiedCount = rows.filter((row) => row.status === "unverified").length;
  return {
    rows,
    unregisteredCount,
    matchedCount,
    mismatchCount,
    missingCount,
    unverifiedCount
  };
}
