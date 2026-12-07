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
import { fileDisplayPath } from "../../utils/filePaths";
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

function fileLocation(value: string) {
  const normalized = value.replace(/\\/g, "/");
  const path = normalized.includes("/") ? normalized : undefined;
  const lastSegment = normalized.split("/").pop() ?? "";
  const name = (path ? lastSegment : lastSegment.trim().replace(/^\*+/, "")).toLowerCase();
  return { path, name };
}

function digest(file: CaseEvidenceFile) {
  return file.sha256 && /^[a-f0-9]{64}$/i.test(file.sha256) ? file.sha256.toLowerCase() : undefined;
}

/** Only hash uploads that could be paired by the same rules used below. */
export function selectEvidenceVerificationFiles(registered: readonly CaseEvidenceFile[], selected: readonly File[]) {
  const paths = new Set<string>();
  const namesWithUnknownPath = new Set<string>();
  const names = new Set<string>();
  for (const evidence of registered) {
    const { path, name } = fileLocation(evidence.name);
    names.add(name);
    if (path) paths.add(path);
    else namesWithUnknownPath.add(name);
  }
  const distinct = Array.from(new Set(selected));
  const files = distinct.filter((file) => {
    const { path, name } = fileLocation(fileDisplayPath(file));
    return path ? paths.has(path) || namesWithUnknownPath.has(name) : names.has(name);
  });
  return { files, unregisteredCount: distinct.length - files.length };
}

const pathScope = (path: string) => `path:${path}`;
const nameScope = (name: string) => `name:${name}`;
const nameOnlyScope = (name: string) => `name-only:${name}`;

function matchKeys(scope: string, size: number, hash: string | undefined) {
  const keys = [JSON.stringify([scope]), JSON.stringify([scope, size])];
  if (hash) keys.push(JSON.stringify([scope, size, hash]));
  return keys;
}

export function verifyEvidenceRegister(registered: CaseEvidenceFile[], uploaded: CaseEvidenceFile[]): EvidenceVerificationResult {
  const buckets = new Map<string, Set<number>>();
  const candidates = uploaded.map((file, index) => {
    const { path, name } = fileLocation(file.name);
    const hash = digest(file);
    const scopes = [nameScope(name), path ? pathScope(path) : nameOnlyScope(name)];
    const keys = scopes.flatMap((scope) => matchKeys(scope, file.size, hash));
    for (const key of keys) {
      const bucket = buckets.get(key);
      if (bucket) bucket.add(index);
      else buckets.set(key, new Set([index]));
    }
    return { keys, hash };
  });
  const rows: EvidenceVerificationRow[] = registered.map((file) => ({ registered: file, status: "missing" }));
  const locations = registered.map((file) => {
    const { path, name } = fileLocation(file.name);
    const hash = digest(file);
    const identity = isResolvedEvidenceId(file.id) ? JSON.stringify([file.id, path ?? name, file.size, hash]) : undefined;
    return { path, name, size: file.size, hash, identity };
  });
  const matchedReferences = new Map<string, { uploaded: CaseEvidenceFile; status: EvidenceVerificationStatus }>();
  let unregisteredCount = uploaded.length;
  const assign = (row: EvidenceVerificationRow, index: number, status: EvidenceVerificationStatus) => {
    for (const key of candidates[index].keys) buckets.get(key)?.delete(index);
    unregisteredCount -= 1;
    row.uploaded = uploaded[index];
    row.status = status;
  };
  const match = (scopeFor: (location: (typeof locations)[number]) => string | undefined) => {
    const keys = locations.map((location) => {
      const scope = scopeFor(location);
      return scope ? matchKeys(scope, location.size, location.hash) : [];
    });
    for (const precision of [2, 1, 0]) {
      for (const [rowIndex, row] of rows.entries()) {
        const key = keys[rowIndex][precision];
        if (row.uploaded || key === undefined) continue;
        const { identity, hash, size } = locations[rowIndex];
        const alreadyMatched = identity ? matchedReferences.get(identity) : undefined;
        if (alreadyMatched) {
          row.uploaded = alreadyMatched.uploaded;
          row.status = alreadyMatched.status;
          continue;
        }
        const index = buckets.get(key)?.values().next().value;
        if (index === undefined) continue;
        const comparable = hash && candidates[index].hash;
        const status = precision === 2 ? "match"
          : (uploaded[index].size !== size || comparable) ? "mismatch" : "unverified";
        assign(row, index, status);
        if (identity) matchedReferences.set(identity, { uploaded: uploaded[index], status });
      }
    }
  };
  // Bind known paths first, even when the bytes at those paths have changed.
  match(({ path }) => path ? pathScope(path) : undefined);
  // Preserve basename matching when the picker or older records omit a path.
  match(({ path, name }) => path ? nameOnlyScope(name) : nameScope(name));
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
