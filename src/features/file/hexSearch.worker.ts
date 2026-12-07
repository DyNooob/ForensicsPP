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

import { findHexMatchInEvidence, type HexSearchDirection } from "./hexSearch";

export type HexSearchRequest = { port: MessagePort; size: number; pattern: Uint8Array; start: number; direction: HexSearchDirection };
export type HexSearchRead = { offset: number; length: number };

self.onmessage = async (event: MessageEvent<HexSearchRequest>) => {
  const { port, size, pattern, start, direction } = event.data;
  try {
    const result = await findHexMatchInEvidence({
      size,
      read: (offset, length) => new Promise<Uint8Array>((resolve, reject) => {
        port.onmessage = (message: MessageEvent<Uint8Array | null>) => {
          if (message.data) resolve(message.data);
          else reject(new Error("Unable to read bytes for Hex search."));
        };
        port.postMessage({ offset, length } satisfies HexSearchRead);
      })
    }, pattern, start, direction);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  } finally {
    port.close();
  }
};
