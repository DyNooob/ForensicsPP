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

import { parseTimestampBatch } from "./analyzer";
import { decodeTextWithBom } from "../../utils/textEncoding";

export type TimestampWorkerRequest = {
  source: string | File;
  name: string;
  limit?: number;
  sourceId?: string;
};

export type TimestampWorkerResult = ReturnType<typeof parseTimestampBatch>;

self.onmessage = async (event: MessageEvent<TimestampWorkerRequest>) => {
  try {
    const { source, name, limit, sourceId } = event.data;
    const text = typeof source === "string" ? source : decodeTextWithBom(new Uint8Array(await source.arrayBuffer()));
    const result = parseTimestampBatch(text, name, limit, sourceId);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
