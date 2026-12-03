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

import CryptoJS from "crypto-js";
import { md5, sha1 } from "@noble/hashes/legacy.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { sha3_512, keccak_512 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { HASH_ALGORITHMS } from "../features/hash/algorithms";
import { sha256Bytes, sha256BytesAsync } from "./sha256";
// Import the digest directly: the package root eagerly initializes SM2's
// Node-only random generator, which throws in production Web Workers.
import sm3 from "sm-crypto/src/sm3/index.js";
import type { HashBundle } from "../models";

export function bytesToWordArray(bytes: Uint8Array) {
  const words: number[] = [];
  for (let index = 0; index < bytes.length; index += 1) {
    words[index >>> 2] |= bytes[index] << (24 - (index % 4) * 8);
  }
  return CryptoJS.lib.WordArray.create(words, bytes.length);
}

export async function fileHashes(file: File) {
  return hashSelectedFile(file, ["md5", "sha1", "sha256", "sha512"]);
}

const streamDigests = { md5, sha1, sha256, sha512, sha3: sha3_512, keccak512: keccak_512 };
type StreamAlgorithm = keyof typeof streamDigests;
const streamAlgorithms = Object.keys(streamDigests) as StreamAlgorithm[];

export function digestSha3_512(bytes: Uint8Array) {
  return bytesToHex(sha3_512(bytes));
}

export function md5Bytes(bytes: Uint8Array) {
  return bytesToHex(md5(bytes));
}

function digestSm3(bytes: Uint8Array) {
  return sm3(bytes as unknown as number[]);
}

export function hashBytes(bytes: Uint8Array): HashBundle {
  return {
    md5: md5Bytes(bytes),
    sha1: bytesToHex(sha1(bytes)),
    sha256: sha256Bytes(bytes),
    sha512: bytesToHex(sha512(bytes)),
    sha3: digestSha3_512(bytes),
    sm3: digestSm3(bytes),
  };
}

export { sha256Bytes, sha256BytesAsync } from "./sha256";

export async function hashSelectedBytes(bytes: Uint8Array, algorithms: string[]) {
  const selected = new Set(algorithms.map((algorithm) => algorithm.toLowerCase()));
  const result: Partial<HashBundle> = {};
  for (const id of streamAlgorithms) {
    if (!selected.has(id)) continue;
    result[id] = id === "sha256" ? await sha256BytesAsync(bytes) : bytesToHex(streamDigests[id](bytes));
  }
  if (selected.has("sm3")) result.sm3 = digestSm3(bytes);
  return result;
}

export const SM3_FILE_SIZE_LIMIT = 8 * 1024 * 1024;

export type FileHashProgress = {
  loaded: number;
  total: number;
};

export type FileHashOptions = {
  chunkSize?: number;
  signal?: AbortSignal;
  onProgress?: (progress: FileHashProgress) => void;
};

function abortError() {
  return new DOMException("Hash calculation cancelled", "AbortError");
}

export async function hashSelectedFile(file: Blob, algorithms: string[], options: FileHashOptions = {}) {
  const selected = new Set(algorithms.map((algorithm) => algorithm.toLowerCase()));
  if (selected.has("sm3") && file.size > SM3_FILE_SIZE_LIMIT) {
    throw new RangeError(`SM3_FILE_TOO_LARGE:${SM3_FILE_SIZE_LIMIT}`);
  }

  const hashers = streamAlgorithms.filter((id) => selected.has(id)).map((id) => ({
    id, value: streamDigests[id].create(),
  }));
  const requestedChunkSize = options.chunkSize;
  const chunkSize = requestedChunkSize !== undefined && Number.isSafeInteger(requestedChunkSize) && requestedChunkSize > 0
    ? Math.min(16 * 1024 * 1024, Math.max(64 * 1024, requestedChunkSize))
    : 4 * 1024 * 1024;
  const sm3Bytes = selected.has("sm3") ? new Uint8Array(file.size) : null;
  let offset = 0;
  options.onProgress?.({ loaded: 0, total: file.size });

  while (offset < file.size) {
    if (options.signal?.aborted) throw abortError();
    const end = Math.min(file.size, offset + chunkSize);
    const chunk = new Uint8Array(await file.slice(offset, end).arrayBuffer());
    if (options.signal?.aborted) throw abortError();
    for (const { value } of hashers) value.update(chunk);
    sm3Bytes?.set(chunk, offset);
    offset = end;
    options.onProgress?.({ loaded: offset, total: file.size });
  }

  if (options.signal?.aborted) throw abortError();
  const result: Partial<HashBundle> = {};
  for (const { id, value } of hashers) result[id] = bytesToHex(value.digest());
  if (sm3Bytes) result.sm3 = digestSm3(sm3Bytes);
  return result;
}

export function formatHashCase(value: string, mode: "lower" | "upper") {
  return mode === "upper" ? value.toUpperCase() : value.toLowerCase();
}

export function normalizeHashAlgorithms(value: unknown) {
  const supported = new Set<string>(HASH_ALGORITHMS.map(({ id }) => id));
  const selected = Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string").map((item) => item.toLowerCase()).filter((item) => supported.has(item))
    : [];
  return selected.length ? Array.from(new Set(selected)) : ["sha256"];
}

export function detectHashType(value: string) {
  const trimmed = value.trim();
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(trimmed)) return "bcrypt";
  if (/^pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+$/.test(trimmed)) return "Django PBKDF2-SHA256";
  if (/^\$P\$[./A-Za-z0-9]{31}$|^\$H\$[./A-Za-z0-9]{31}$/.test(trimmed)) return "WordPress phpass";
  if (/^\*[A-F0-9]{40}$/.test(trimmed)) return "MySQL native password";
  if (/^\{SHA\}[A-Za-z0-9+/=]+$/i.test(trimmed)) return "LDAP {SHA}";
  if (/^[a-f0-9]{32}$/i.test(trimmed)) return "MD5-like";
  if (/^[a-f0-9]{40}$/i.test(trimmed)) return "SHA1 / RIPEMD-160-like";
  if (/^[a-f0-9]{64}$/i.test(trimmed)) return "SHA256-like";
  if (/^[a-f0-9]{128}$/i.test(trimmed)) return "SHA512 / SHA3-512 / Keccak-512-like";
  return "";
}
