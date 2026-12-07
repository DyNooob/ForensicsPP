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

import { hashSelectedBytes, hashSelectedFile, SM3_FILE_SIZE_LIMIT, type FileHashProgress } from "../../utils/hash";
import type { HashBundle } from "../../models";

export type HashWorkerRequest =
  | { mode: "file"; file: Blob; algorithms: string[] }
  | { mode: "bytes"; bytes: ArrayBuffer; algorithms: string[] };

export type HashWorkerResult = Partial<HashBundle>;

export type HashBatchRequest = { mode: "file-batch"; files: Blob[]; algorithms: string[] };
export type HashBatchProgress = FileHashProgress & { fileIndex: number };
export type HashBatchResult = { digests: HashWorkerResult; sm3Skipped?: boolean; error?: string };

async function hashBatch({ files, algorithms }: HashBatchRequest) {
  const total = files.reduce((sum, file) => sum + file.size, 0);
  const withoutSm3 = algorithms.filter((algorithm) => algorithm.toLowerCase() !== "sm3");
  const results: HashBatchResult[] = [];
  let completedBytes = 0;
  let lastUpdate = -Infinity;
  for (const [fileIndex, file] of files.entries()) {
    const sm3Skipped = file.size > SM3_FILE_SIZE_LIMIT && withoutSm3.length < algorithms.length;
    const selected = sm3Skipped ? withoutSm3 : algorithms;
    const progress = ({ loaded }: FileHashProgress) => {
      const now = performance.now();
      if (now - lastUpdate < 50) return;
      lastUpdate = now;
      self.postMessage({ type: "progress", progress: { fileIndex, loaded: completedBytes + loaded, total } });
    };
    try {
      const digests = selected.length ? await hashSelectedFile(file, selected, { onProgress: progress }) : {};
      results.push({ digests, ...(sm3Skipped && { sm3Skipped }) });
    } catch (caught) {
      results.push({ digests: {}, error: caught instanceof Error ? caught.message : String(caught) });
    }
    completedBytes += file.size;
  }
  return results;
}

self.onmessage = async (event: MessageEvent<HashWorkerRequest | HashBatchRequest>) => {
  try {
    const request = event.data;
    let result: HashWorkerResult | HashBatchResult[];
    if (request.mode === "file-batch") {
      result = await hashBatch(request);
    } else if (request.mode === "file") {
      result = await hashSelectedFile(request.file, request.algorithms, {
        onProgress: (progress: FileHashProgress) => self.postMessage({ type: "progress", progress })
      });
    } else {
      result = await hashSelectedBytes(new Uint8Array(request.bytes), request.algorithms);
    }
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
