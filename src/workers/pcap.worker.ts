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

/**
 * Forensics++ - MIT License
 * Copyright (c) 2026 DyNooob. All rights reserved.
 */

import { evidenceReaderFromBlob, readEvidenceFully } from "../core/evidence/reader";
import { MAX_PCAP_PACKETS, parsePcap } from "../features/pcap/analyzer";
import { buildCaptureFrameIndex, type CaptureFrameIndex } from "../features/pcap/frameIndex";
import type { PcapInfo } from "../models";

export type CaptureWorkerRequest = { file: File; mode: "auto" | "index" | "protocol"; protocolByteLimit: number };
export type CaptureWorkerResult = { kind: "index"; index: CaptureFrameIndex } | { kind: "protocol"; analysis: PcapInfo };

self.onmessage = async (event: MessageEvent<CaptureWorkerRequest>) => {
  const { file, mode, protocolByteLimit } = event.data;
  const reader = evidenceReaderFromBlob(file);
  try {
    if (mode !== "protocol" || file.size > protocolByteLimit) {
      const index = await buildCaptureFrameIndex(reader, {
        onProgress: (progress) => self.postMessage({ type: "progress", progress }),
      });
      if (mode === "index" || file.size > protocolByteLimit || index.frameCount > MAX_PCAP_PACKETS) {
        self.postMessage({ type: "result", result: { kind: "index", index } satisfies CaptureWorkerResult });
        return;
      }
    }
    const bytes = await readEvidenceFully(reader);
    const analysis = parsePcap(bytes, file.name, file.size, "", false);
    self.postMessage({ type: "result", result: { kind: "protocol", analysis } satisfies CaptureWorkerResult });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
