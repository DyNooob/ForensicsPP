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

import type { BatchHashRow } from "../../models";

export type HashWorkspace = {
  mode: "file" | "text";
  batchRows: BatchHashRow[];
  textHashes: Record<string, string> | null;
  resultAlgorithms: string[];
  sha3Standard?: "fips202";
};

export function isHashWorkspace(value: unknown): value is HashWorkspace {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<HashWorkspace>;
  return (candidate.mode === "file" || candidate.mode === "text") &&
    Array.isArray(candidate.batchRows) && candidate.batchRows.every((row) => row && typeof row.name === "string" && typeof row.size === "number") &&
    (candidate.textHashes === null || (Boolean(candidate.textHashes) && typeof candidate.textHashes === "object")) &&
    Array.isArray(candidate.resultAlgorithms) &&
    candidate.resultAlgorithms.every((algorithm) => typeof algorithm === "string");
}

function relabelLegacySha3<T extends { sha3?: string; keccak512?: string }>(value: T): T {
  if (typeof value.sha3 !== "string") return value;
  const { sha3, ...others } = value;
  return { ...others, keccak512: others.keccak512 ?? sha3 } as T;
}

export function restoreHashWorkspace(value: HashWorkspace): HashWorkspace {
  if (value.sha3Standard === "fips202") return value;
  return {
    ...value,
    batchRows: value.batchRows.map(relabelLegacySha3),
    textHashes: value.textHashes ? relabelLegacySha3(value.textHashes) : null,
    resultAlgorithms: Array.from(new Set(value.resultAlgorithms.map((algorithm) => algorithm === "sha3" ? "keccak512" : algorithm))),
    sha3Standard: "fips202",
  };
}
