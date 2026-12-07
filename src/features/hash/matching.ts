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
import { HASH_ALGORITHMS, identifyHashAlgorithm, type HashAlgorithm } from "./algorithms";

export type ExpectedHashTarget = {
  hash: string;
  label: string;
  fileName?: string;
  algorithm?: HashAlgorithm;
  escapedFileName?: boolean;
};

export type HashCheckStatus = "match" | "mismatch" | "ambiguous" | "missing" | "not-calculated";
export type HashFileVerification = Exclude<HashCheckStatus, "missing"> | "not-listed";
export type NamedHashCheck = {
  target: ExpectedHashTarget & { fileName: string };
  status: HashCheckStatus;
  /** Positions in the batch resolved by the manifest path, in import order. */
  rowPositions: readonly number[];
};
export type VerifiedHashRow = BatchHashRow & { verification?: HashFileVerification };

const digestLengths = new Set([96, ...HASH_ALGORITHMS.map((item) => item.hexLength)]);

function comparablePath(path: string) {
  return path.replace(/^(?:\.\/)+/, "").replace(/\/{2,}/g, "/");
}

function basename(path: string) {
  return path.slice(path.lastIndexOf("/") + 1);
}

function looksLikeFileName(value: string) {
  return /[\\/]|\.[^\s.]+$/.test(value);
}

const gnuLine = /^(\\?)([a-f0-9]{32,128}) [ *](.+)$/i;
const taggedLine = /^([a-z0-9_-]+)\s*\((.+)\)\s*=\s*([a-f0-9]{32,128})\s*$/i;

export function parseExpectedHashSet(input: string) {
  const seen = new Set<string>();
  const targets: ExpectedHashTarget[] = [];
  const add = (hash: string, label: string, options: Omit<ExpectedHashTarget, "hash" | "label"> = {}) => {
    if (!digestLengths.has(hash.length)) return;
    const digest = hash.toLowerCase();
    const key = `${options.algorithm ?? ""}\0${digest}\0${options.fileName ?? label}\0${Boolean(options.escapedFileName)}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({ hash: digest, label, ...options });
  };

  input.replace(/^\uFEFF/, "").split(/\r?\n/).forEach((line, index) => {
    const gnu = gnuLine.exec(line);
    if (gnu) {
      const escapedFileName = Boolean(gnu[1]);
      const fileName = escapedFileName
        ? gnu[3].replace(/\\([\\nr])/g, (_, char: string) => char === "n" ? "\n" : char === "r" ? "\r" : "\\")
        : gnu[3];
      add(gnu[2], fileName, { fileName, ...(escapedFileName && { escapedFileName }) });
      return;
    }
    const tagged = taggedLine.exec(line);
    if (tagged) {
      const algorithm = identifyHashAlgorithm(tagged[1]);
      if (algorithm && tagged[3].length === algorithm.hexLength) {
        add(tagged[3], tagged[2], { fileName: tagged[2], algorithm: algorithm.id });
      }
      return;
    }
    for (const part of line.split(/[,;]/)) {
      const prefix = /^\s*([a-z0-9_-]+)(?:\s*[:=]\s*|\s+)/i.exec(part);
      const algorithm = prefix && identifyHashAlgorithm(prefix[1]);
      const content = algorithm && prefix ? part.slice(prefix[0].length) : part;
      for (const match of content.matchAll(/\b[a-f0-9]{32,128}\b/gi)) {
        if (algorithm && match[0].length !== algorithm.hexLength) continue;
        const extra = (content.slice(0, match.index) + content.slice(match.index + match[0].length))
          .replace(/^[\s:=,"-]+|[\s:=,"-]+$/g, "");
        add(match[0], extra || `target-${index + 1}`, {
          ...(algorithm && { algorithm: algorithm.id }),
          ...(looksLikeFileName(extra) && { fileName: extra }),
        });
      }
    }
  });
  return targets;
}

type RowIndexes = Map<string, number[]>;

function addRow<Key>(index: Map<Key, number[]>, path: Key, row: number) {
  const existing = index.get(path);
  if (existing) existing.push(row);
  else index.set(path, [row]);
}

function resolvePathTarget(target: ExpectedHashTarget & { fileName: string }, paths: RowIndexes, relative: RowIndexes, names: RowIndexes) {
  const original = comparablePath(target.fileName);
  const normalized = target.escapedFileName ? original : comparablePath(original.replace(/\\/g, "/"));
  // First look for a fully identified source path. Folder selection also supplies a verified root-relative path.
  for (const index of [paths, relative]) {
    const matching = index.get(original) ?? index.get(normalized);
    if (matching) return matching;
  }
  // A bare name may match an imported path when it identifies one row in the selection.
  return normalized.includes("/") ? undefined : names.get(normalized);
}

function matchingAlgorithms(digests: Partial<Record<HashAlgorithm, string>>, target: ExpectedHashTarget) {
  return HASH_ALGORITHMS.filter(({ id }) => (!target.algorithm || target.algorithm === id) &&
    digests[id]?.toLowerCase() === target.hash).map(({ id }) => id);
}

export function comparableHashAlgorithms(target: ExpectedHashTarget) {
  return HASH_ALGORITHMS.filter(({ id, hexLength }) => target.algorithm ? target.algorithm === id : target.hash.length === hexLength);
}

export function matchesTextHash(digests: Partial<Record<HashAlgorithm, string>>, targets: readonly ExpectedHashTarget[]) {
  return targets.some((target) => !target.fileName && matchingAlgorithms(digests, target).length > 0);
}

export function verifyBatchHashTargets(rows: readonly BatchHashRow[], expectedHash: string | readonly ExpectedHashTarget[]) {
  const targets = typeof expectedHash === "string" ? parseExpectedHashSet(expectedHash) : expectedHash;
  const paths: RowIndexes = new Map();
  const relative: RowIndexes = new Map();
  const names: RowIndexes = new Map();
  rows.forEach((row, index) => {
    const path = comparablePath(row.name);
    addRow(paths, path, index);
    addRow(names, basename(path), index);
    if (row.relativePath) addRow(relative, comparablePath(row.relativePath), index);
  });

  const namedTargets = new Map<number, number[]>();
  const unscopedTargets = new Map<string, number[]>();
  const unscopedAlgorithms = new Set<HashAlgorithm>();
  const unscopedLengths = new Set<number>();
  const namedChecks: (NamedHashCheck | undefined)[] = [];
  const ambiguousRows = new Set<number>();
  targets.forEach((target, targetIndex) => {
    if (!target.fileName) {
      addRow(unscopedTargets, target.hash, targetIndex);
      if (target.algorithm) unscopedAlgorithms.add(target.algorithm);
      else unscopedLengths.add(target.hash.length);
      return;
    }
    const named = { ...target, fileName: target.fileName };
    const matched = resolvePathTarget(named, paths, relative, names);
    if (!matched) {
      namedChecks[targetIndex] = { target: named, status: "missing", rowPositions: [] };
    } else if (matched.length > 1) {
      namedChecks[targetIndex] = { target: named, status: "ambiguous", rowPositions: matched };
      matched.forEach((row) => ambiguousRows.add(row));
    } else {
      const row = rows[matched[0]];
      const comparable = comparableHashAlgorithms(target).some(({ id }) => Boolean(row[id]));
      const status = matchingAlgorithms(row, target).length > 0 ? "match" : comparable ? "mismatch" : "not-calculated";
      namedChecks[targetIndex] = { target: named, status, rowPositions: matched };
      addRow(namedTargets, matched[0], targetIndex);
    }
  });

  const verifiedRows = rows.map((row, index): VerifiedHashRow => {
    const named = namedTargets.get(index) ?? [];
    const namedStatuses = named.map((targetIndex) => namedChecks[targetIndex]?.status);
    const matchingIndexes = new Set<number>();
    const matchedAlgorithms = HASH_ALGORITHMS.filter(({ id }) => {
      const digest = row[id]?.toLowerCase();
      if (!digest) return false;
      let matched = false;
      for (const targetIndex of named) {
        const target = targets[targetIndex];
        if (target.hash !== digest || (target.algorithm && target.algorithm !== id)) continue;
        matchingIndexes.add(targetIndex);
        matched = true;
      }
      for (const targetIndex of unscopedTargets.get(digest) ?? []) {
        const target = targets[targetIndex];
        if (target.algorithm && target.algorithm !== id) continue;
        matchingIndexes.add(targetIndex);
        matched = true;
      }
      return matched;
    }).map(({ id }) => id);
    const matching = Array.from(matchingIndexes).sort((a, b) => a - b).map((targetIndex) => targets[targetIndex]);
    let verification: HashFileVerification | undefined;
    if (namedStatuses.includes("mismatch")) verification = "mismatch";
    else if (ambiguousRows.has(index)) verification = "ambiguous";
    else if (namedStatuses.includes("not-calculated")) verification = "not-calculated";
    else if (matching.length) verification = "match";
    else if (unscopedTargets.size) {
      verification = HASH_ALGORITHMS.some(({ id, hexLength }) =>
        Boolean(row[id]) && (unscopedAlgorithms.has(id) || unscopedLengths.has(hexLength))) ? "mismatch" : "not-calculated";
    } else if (targets.length) verification = "not-listed";
    return {
      ...row,
      index: row.index ?? index + 1,
      verification,
      matched: targets.length ? verification === "match" : undefined,
      ambiguousExpectedPath: ambiguousRows.has(index),
      matchedAlgorithms,
      matchedExpectedHashes: matching.map((target) => target.hash),
      matchedExpectedLabels: matching.map((target) => target.label),
    };
  });
  return { rows: verifiedRows, checks: namedChecks.filter((check): check is NamedHashCheck => Boolean(check)) };
}

export function annotateBatchHashMatches(rows: BatchHashRow[], expectedHash: string | readonly ExpectedHashTarget[]) {
  return verifyBatchHashTargets(rows, expectedHash).rows;
}

export function duplicateSha256ManifestName(rows: readonly BatchHashRow[]) {
  const names = new Set<string>();
  for (const row of rows) {
    if (!row.sha256) continue;
    const path = comparablePath(row.name);
    if (names.has(path)) return row.name;
    names.add(path);
  }
}

export function formatSha256Manifest(rows: BatchHashRow[], hashCase: "lower" | "upper") {
  return rows.flatMap((row) => {
    if (!row.sha256) return [];
    const digest = hashCase === "upper" ? row.sha256.toUpperCase() : row.sha256.toLowerCase();
    const escaped = /[\\\n\r]/.test(row.name);
    const name = row.name.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/\r/g, "\\r");
    return [`${escaped ? "\\" : ""}${digest}  ${name}\n`];
  }).join("");
}
