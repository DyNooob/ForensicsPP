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

import { scanBulkArtifacts } from "./analyzer";
import type { BulkScanResult } from "./analyzer";
import type { WorkerTaskMessage } from "../../utils/workerTask";

export type BulkWorkerRequest = { file: File };
export type BulkWorkerProgress = { bytes: number; total: number };

self.onmessage = async ({ data }: MessageEvent<BulkWorkerRequest>) => {
  const post = (message: WorkerTaskMessage<BulkScanResult, BulkWorkerProgress>) => self.postMessage(message);
  try {
    const { file } = data;
    const result = await scanBulkArtifacts(file, file.name, {
      onProgress: (bytes, total) => post({ type: "progress", progress: { bytes, total } }),
    });
    post({ type: "result", result });
  } catch (error) {
    post({ type: "error", error: error instanceof Error ? error.message : String(error) });
  }
};
