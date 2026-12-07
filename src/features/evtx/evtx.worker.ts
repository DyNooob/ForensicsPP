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

import { sha256Bytes } from "../../utils/sha256";
import type { EvtxRecordLocation } from "./analyzer";

export type EvtxWorkerRequest =
  | { action: "parse"; source: string; file: File; maxRecords: number }
  | { action: "read-record"; file: File; location: EvtxRecordLocation };

self.onmessage = async (event: MessageEvent<EvtxWorkerRequest>) => {
  try {
    const workerGlobal = globalThis as unknown as { process?: { env?: Record<string, string | undefined> } };
    workerGlobal.process ??= { env: {} };
    const { parseEvtxBytes, renderEvtxChunkRecord, EVTX_CHUNK_BYTES } = await import("./parser");
    const request = event.data;
    if (request.action === "parse") {
      const bytes = new Uint8Array(await request.file.arrayBuffer());
      const result = parseEvtxBytes(bytes, request.source, request.maxRecords);
      self.postMessage({ type: "result", result: { ...result, sha256: sha256Bytes(bytes) } });
    } else {
      const { file, location } = request;
      const { chunkOffset } = location;
      if (!Number.isSafeInteger(chunkOffset) || chunkOffset < 4096 || (chunkOffset - 4096) % EVTX_CHUNK_BYTES !== 0
        || chunkOffset + EVTX_CHUNK_BYTES > file.size) throw new Error("Invalid EVTX source chunk range.");
      const bytes = new Uint8Array(await file.slice(chunkOffset, chunkOffset + EVTX_CHUNK_BYTES).arrayBuffer());
      self.postMessage({ type: "result", result: renderEvtxChunkRecord(bytes, location) });
    }
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
