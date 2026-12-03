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
import { describeEvidenceFile } from "../../core/evidence/identity";

const toolFileSources = new WeakMap<HTMLElement, Map<EventTarget, File[]>>();
const activeToolFiles = new WeakMap<HTMLElement, File[]>();
const fileHashes = new WeakMap<File, string>();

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

export async function fingerprintEvidenceFile(
  file: File,
  options: EvidenceFingerprintOptions = {}
): Promise<CaseEvidenceFile> {
  const { signal } = options;
  signal?.throwIfAborted();
  let sha256 = fileHashes.get(file);
  if (!sha256) {
    try {
      const result = typeof Worker === "undefined"
        ? await hashSelectedFile(file, ["sha256"], { signal })
        : await hashFileInWorker(file, ["sha256"], { signal });
      signal?.throwIfAborted();
      sha256 = result.sha256;
      if (sha256) fileHashes.set(file, sha256);
    } catch (error) {
      signal?.throwIfAborted();
      if (error instanceof DOMException && error.name === "AbortError") throw error;
      // Keep the metadata record when the browser refuses a later read.
    }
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
