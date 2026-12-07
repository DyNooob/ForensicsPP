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

import { runWorkerTask } from "../../utils/workerTask";
import type { HexMatch, HexSearchDirection } from "./hexSearch";
import type { HexSearchRead, HexSearchRequest } from "./hexSearch.worker";

export const INSTANT_HEX_SEARCH_BYTES = 256 * 1024;

export async function searchLoadedBytes(bytes: Uint8Array, pattern: Uint8Array, start: number, direction: HexSearchDirection, signal: AbortSignal) {
  const { port1, port2 } = new MessageChannel();
  // The view and search share the loaded snapshot. Only the requested block is copied.
  port1.onmessage = ({ data }: MessageEvent<HexSearchRead>) => {
    if (signal.aborted) return;
    try {
      const chunk = bytes.slice(data.offset, data.offset + data.length);
      port1.postMessage(chunk, [chunk.buffer]);
    } catch {
      port1.postMessage(null);
    }
  };
  try {
    return await runWorkerTask<HexSearchRequest, HexMatch | null>({
      createWorker: () => new Worker(new URL("./hexSearch.worker.ts", import.meta.url), { type: "module" }),
      request: { port: port2, size: bytes.length, pattern, start, direction },
      transfer: [port2], signal, timeoutMs: 30_000,
    });
  } finally {
    port1.close();
    port2.close();
  }
}
