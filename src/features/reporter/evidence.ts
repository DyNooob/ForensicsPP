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
import { hashFileInWorker } from "../hash/task";
import { hashSelectedFile } from "../../utils/hash";
import { sha256BytesAsync } from "../../utils/sha256";
import { describeEvidenceFile } from "../../core/evidence/identity";

const toolFileSources = new WeakMap<HTMLElement, Map<EventTarget, File[]>>();
const activeToolFiles = new WeakMap<HTMLElement, File[]>();
const fileHashes = new WeakMap<File, string>();
type FingerprintJob = {
  controller: AbortController;
  waiters: number;
  result: Promise<string | undefined>;
};
const fingerprintJobs = new WeakMap<File, FingerprintJob>();
const MAX_NATIVE_FINGERPRINT_BYTES = 256 * 1024;

function toolRoot(target: EventTarget | null) {
  return target instanceof Element ? target.closest<HTMLElement>(".tool-retained-view") : null;
}

export function rememberEvidenceFiles(target: EventTarget | null, files: FileList | File[]) {
  const root = toolRoot(target);
  if (!root) return;
  const source = target ?? root;
  const sources = toolFileSources.get(root) ?? new Map<EventTarget, File[]>();
  sources.set(source, Array.from(files));
  toolFileSources.set(root, sources);
}

export function setCurrentEvidenceFiles(target: EventTarget | null, files: File[]) {
  const root = toolRoot(target);
  if (root) activeToolFiles.set(root, files);
}

export function rememberedEvidenceFiles(root: HTMLElement) {
  const active = activeToolFiles.get(root);
  if (active) return active;
  const sources = toolFileSources.get(root);
  if (!sources) return [];
  return [...new Set(Array.from(sources.values()).flat())];
}

export type EvidenceFingerprintOptions = {
  signal?: AbortSignal;
};

async function readEvidenceDigest(file: File, signal: AbortSignal) {
  if (typeof Worker === "undefined") return (await hashSelectedFile(file, ["sha256"], { signal })).sha256;
  if (!globalThis.crypto?.subtle || file.size > MAX_NATIVE_FINGERPRINT_BYTES) {
    return (await hashFileInWorker(file, ["sha256"], { signal })).sha256;
  }
  signal.throwIfAborted();
  const bytes = new Uint8Array(await file.arrayBuffer());
  signal.throwIfAborted();
  return sha256BytesAsync(bytes);
}

function startFingerprint(file: File): FingerprintJob {
  const controller = new AbortController();
  const { signal } = controller;
  const result = readEvidenceDigest(file, signal)
    .then(sha256 => {
      signal.throwIfAborted();
      if (sha256) fileHashes.set(file, sha256);
      return sha256;
    })
    .finally(() => {
      if (fingerprintJobs.get(file)?.controller === controller) fingerprintJobs.delete(file);
    });
  const job = { controller, waiters: 0, result };
  fingerprintJobs.set(file, job);
  return job;
}

function waitForFingerprint(result: FingerprintJob["result"], signal: AbortSignal | undefined) {
  if (!signal) return result;
  return new Promise<string | undefined>((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
    void result.then(
      (sha256) => { signal.removeEventListener("abort", abort); resolve(sha256); },
      (error) => { signal.removeEventListener("abort", abort); reject(error); },
    );
  });
}

async function sha256ForEvidence(file: File, signal?: AbortSignal) {
  const known = fileHashes.get(file);
  if (known) return known;
  const job = fingerprintJobs.get(file) ?? startFingerprint(file);
  job.waiters += 1;
  try {
    return await waitForFingerprint(job.result, signal);
  } finally {
    job.waiters -= 1;
    if (job.waiters === 0 && fingerprintJobs.get(file) === job) {
      fingerprintJobs.delete(file);
      job.controller.abort();
    }
  }
}

export async function fingerprintEvidenceFile(
  file: File,
  options: EvidenceFingerprintOptions = {}
): Promise<CaseEvidenceFile> {
  const { signal } = options;
  signal?.throwIfAborted();
  let sha256: string | undefined;
  try {
    sha256 = await sha256ForEvidence(file, signal);
    signal?.throwIfAborted();
  } catch (error) {
    signal?.throwIfAborted();
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    // Keep the metadata record when the browser refuses a later read.
  }
  return {
    ...describeEvidenceFile(file),
    ...(sha256 ? { sha256 } : {})
  };
}

export async function fingerprintEvidenceFiles(
  files: File[],
  options: EvidenceFingerprintOptions = {}
): Promise<CaseEvidenceFile[]> {
  const records: CaseEvidenceFile[] = [];
  for (const file of new Set(files)) {
    records.push(await fingerprintEvidenceFile(file, options));
  }
  return records;
}
