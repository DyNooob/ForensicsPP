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

import { evidenceReaderFromBlob } from "../../core/evidence/reader";
import { analyzeMemoryTriage, type MemoryTriage } from "./analyzer";
import type { WorkerTaskMessage } from "../../utils/workerTask";

export type MemoryWorkerRequest = { file: File; name: string };
export type MemoryWorkerProgress = { phase: "scan"; loaded: number; total: number };

self.onmessage = async ({ data }: MessageEvent<MemoryWorkerRequest>) => {
  const post = (message: WorkerTaskMessage<MemoryTriage, MemoryWorkerProgress>) => self.postMessage(message);
  try {
    const result = await analyzeMemoryTriage(evidenceReaderFromBlob(data.file), data.name, undefined, (loaded, total) => {
      post({ type: "progress", progress: { phase: "scan", loaded, total } });
    });
    post({ type: "result", result });
  } catch (caught) {
    post({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
