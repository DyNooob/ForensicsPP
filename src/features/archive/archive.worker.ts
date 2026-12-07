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

import { parseArchive, type ArchiveParseResult } from "./archiveParse";
import { inflateZipEntry } from "./zipEntry";
import { MAX_CLASSIC_ZIP_ENTRIES, readZipDirectory } from "./zipDirectory";

type ZipEntryRequest = {
  action: "zip-entry";
  bytes: ArrayBuffer;
  method: number;
  size: number;
  checksum: number;
};

export type ArchiveWorkerRequest = ZipEntryRequest | {
  action: "list";
  bytes: ArrayBuffer;
  maxEntries: number;
} | {
  action: "zip-directory";
  file: Blob;
};

export type ArchiveWorkerListing = Omit<ArchiveParseResult, "contentBytes"> & { contentBytes?: Uint8Array };

if (typeof self !== "undefined") {
  self.onmessage = async (event: MessageEvent<ArchiveWorkerRequest>) => {
    try {
      const request = event.data;
      if (request.action === "zip-directory") {
        const result = await readZipDirectory(request.file, { maxEntries: MAX_CLASSIC_ZIP_ENTRIES });
        self.postMessage({ type: "result", result });
        return;
      }
      if (request.action === "list") {
        const parsed = parseArchive(new Uint8Array(request.bytes), request.maxEntries);
        if (!parsed) {
          self.postMessage({ type: "result", result: null });
          return;
        }
        const { contentBytes, ...listing } = parsed;
        if (parsed.gzipped) {
          self.postMessage({ type: "result", result: { ...listing, contentBytes } }, { transfer: [contentBytes.buffer as ArrayBuffer] });
        } else {
          self.postMessage({ type: "result", result: listing });
        }
        return;
      }
      const slice = inflateZipEntry(new Uint8Array(request.bytes), request.method, request.size, request.checksum);
      const result = slice.byteLength === slice.buffer.byteLength ? slice.buffer : slice.slice().buffer;
      self.postMessage({ type: "result", result }, { transfer: [result as ArrayBuffer] });
    } catch (caught) {
      self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
    }
  };
}
