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

import { analyzeWindowsArtifact } from "./analyzer";
import type { WindowsArtifactAnalysis } from "../../models";
import { sha256BytesAsync } from "../../utils/sha256";

export type WindowsWorkerRequest = {
  file: File;
};
export type WindowsWorkerResult = { analysis: WindowsArtifactAnalysis; sourceSha256?: string };

self.onmessage = async (event: MessageEvent<WindowsWorkerRequest>) => {
  try {
    const { file } = event.data;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const analysis = analyzeWindowsArtifact(bytes, file.name);
    const result: WindowsWorkerResult = { analysis };
    if (analysis.records?.some(record => record.sourceRange)) result.sourceSha256 = await sha256BytesAsync(bytes);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
