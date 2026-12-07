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

import { evidenceReaderFromBlob } from "../core/evidence/reader";
import {
  exportCaptureFramesCsv, readCaptureFrameRange, selectCaptureFrames,
  type CaptureFrameBounds, type CaptureFrameFilter, type CaptureFrameIndex, type CaptureFrameScanProgress,
  type CaptureFrameSelection, type IndexedFrame,
} from "../features/pcap/frameIndex";

export type CaptureIndexOperation =
  | { kind: "filter"; filter: CaptureFrameFilter }
  | { kind: "page"; filter: CaptureFrameFilter; bounds: CaptureFrameBounds }
  | { kind: "csv"; filter: CaptureFrameFilter };

export type CaptureIndexRequest = CaptureIndexOperation & { file: File; index: CaptureFrameIndex };

export type CaptureIndexResult =
  | { kind: "filter"; selection: CaptureFrameSelection }
  | { kind: "page"; frames: IndexedFrame[] }
  | { kind: "csv"; blob: Blob; count: number };

self.onmessage = async ({ data: request }: MessageEvent<CaptureIndexRequest>) => {
  const reader = evidenceReaderFromBlob(request.file);
  const { index, filter, kind } = request;
  const onProgress = (progress: CaptureFrameScanProgress) => self.postMessage({ type: "progress", progress });
  try {
    let result: CaptureIndexResult;
    switch (kind) {
      case "page":
        result = { kind, frames: await readCaptureFrameRange(reader, index, request.bounds, filter) };
        break;
      case "filter":
        result = { kind, selection: await selectCaptureFrames(reader, index, filter, { onProgress }) };
        break;
      case "csv":
        result = { kind, ...await exportCaptureFramesCsv(reader, index, filter, { onProgress }) };
        break;
    }
    self.postMessage({ type: "result", result });
  } catch (error) {
    self.postMessage({ type: "error", error: error instanceof Error ? error.message : String(error) });
  }
};
