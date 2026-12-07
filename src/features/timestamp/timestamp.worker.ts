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

import { parseTimestampBatch, type TimestampBatchOptions, type TimestampBatchRange } from "./analyzer";
import { decodeTextWithBom } from "../../utils/textEncoding";
import { analyzeTimelineSources, type TimelineFilters, type TimelineSource } from "../timeline/analysis";
import { readTimelineSourceContext, type TimelineSourceLocation } from "../timeline/sourceContext";

export type TimestampWorkerRequest = {
  source: string | File;
  name: string;
  limit?: number;
  sourceId?: string;
  options?: TimestampBatchOptions;
};

export type TimestampWorkerResult = ReturnType<typeof parseTimestampBatch>;

export type TimelineWorkerRequest = { action: "timeline"; sources: TimelineSource[]; range?: TimestampBatchRange;
  filters?: TimelineFilters; order?: TimestampBatchOptions["order"] };
export type TimelineSourceRequest = { action: "timeline-source"; source: TimelineSource["content"]; location: TimelineSourceLocation; query?: string };

async function readTimestampSource(source: TimestampWorkerRequest["source"]) {
  return typeof source === "string" ? source : decodeTextWithBom(new Uint8Array(await source.arrayBuffer()));
}

async function parseBatch({ source, name, limit, sourceId, options }: TimestampWorkerRequest) {
  return parseTimestampBatch(await readTimestampSource(source), name, limit, sourceId, options);
}

self.onmessage = async (event: MessageEvent<TimestampWorkerRequest | TimelineWorkerRequest | TimelineSourceRequest>) => {
  try {
    const request = event.data;
    if ("action" in request && request.action === "timeline") {
      const result = await analyzeTimelineSources(request.sources, parseBatch, new AbortController().signal, request.range, request.filters, request.order);
      self.postMessage({ type: "result", result });
      return;
    }
    if ("action" in request) {
      const text = await readTimestampSource(request.source);
      self.postMessage({ type: "result", result: readTimelineSourceContext(text, request.location, request.query) });
      return;
    }
    const result = await parseBatch(request);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
