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

import { MAX_BULK_FILES, scanBulkArtifacts, type BulkBatchEntry } from "./analyzer";
import type { WorkerTaskMessage } from "../../utils/workerTask";

export type BulkWorkerRequest = { sources: { file: File; path: string }[] };
export type BulkWorkerProgress = { index: number; bytes: number; total: number };

self.onmessage = async ({ data }: MessageEvent<BulkWorkerRequest>) => {
  const post = (message: WorkerTaskMessage<BulkBatchEntry[], BulkWorkerProgress>) => self.postMessage(message);
  try {
    if (!data.sources.length || data.sources.length > MAX_BULK_FILES) throw new Error("Invalid bulk scan file count.");
    const entries: BulkBatchEntry[] = [];
    for (const [index, { file, path }] of data.sources.entries()) {
      const source = { path, size: file.size };
      try {
        const result = await scanBulkArtifacts(file, path, {
          onProgress: (bytes, total) => post({ type: "progress", progress: { index, bytes, total } }),
        });
        entries.push({ ...source, result });
      } catch (caught) {
        entries.push({ ...source, error: caught instanceof Error ? caught.message : String(caught) });
      }
    }
    post({ type: "result", result: entries });
  } catch (error) {
    post({ type: "error", error: error instanceof Error ? error.message : String(error) });
  }
};
