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

import { analyzeFileBytes } from "./analyzer";
import type { FileAnalysis } from "../../models";

export type BinaryWorkerRequest = {
  bytes: ArrayBuffer;
  name: string;
  size: number;
  options?: { includeHash?: boolean; includeSideEvidence?: boolean; includeEmbeddedHashes?: boolean };
};

export type BinaryWorkerResult = { analysis: FileAnalysis; bytes: ArrayBuffer };

self.onmessage = (event: MessageEvent<BinaryWorkerRequest>) => {
  try {
    const { bytes, name, size, options } = event.data;
    const result = analyzeFileBytes(new Uint8Array(bytes), name, size, options);
    const transfers = new Set<ArrayBuffer>([bytes]);
    for (const payload of [result.trailerBytes, ...result.embeddedSignatures.map(item => item.bytes)]) {
      const { buffer, byteLength } = payload;
      if (buffer instanceof ArrayBuffer && byteLength > 0 && buffer.byteLength === byteLength) transfers.add(buffer);
    }
    self.postMessage({ type: "result", result: { analysis: result, bytes } satisfies BinaryWorkerResult }, { transfer: [...transfers] });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
