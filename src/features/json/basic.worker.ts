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

import { analyzeBasicJson, MAX_JSON_BYTES, type JsonBasicResult } from "./basic";
import { searchJsonPaths, type JsonPathMatchMode, type JsonValueType } from "./lossless";
import { exportJsonPaths, type JsonPathExport, type JsonPathExportFormat } from "./pathExports";
import { sha256Text } from "../../utils/sha256";

type JsonPathQuery = { kind: "JSON" | "JSONL"; query: string; type: JsonValueType | ""; matchMode?: JsonPathMatchMode; offset?: number; limit?: number };
export type JsonBasicWorkerRequest = { input: string } & (
  | { mode: "escape" | "document" }
  | ({ mode: "search" } & JsonPathQuery)
  | ({ mode: "export"; format: JsonPathExportFormat } & JsonPathQuery)
);

export type JsonBasicWorkerResult =
  | { kind: "too-large" }
  | { kind: "escape"; output: string }
  | { kind: "paths"; paths: ReturnType<typeof searchJsonPaths> }
  | JsonPathExport
  | { kind: "document"; document: JsonBasicResult; reviewSignature: string | null };

async function readDocument(input: string): Promise<JsonBasicWorkerResult> {
  const document = analyzeBasicJson(input);
  const reviewSignature = document.parsed.ok ? await sha256Text(JSON.stringify(input)).catch(() => null) : null;
  return { kind: "document", document, reviewSignature };
}

self.onmessage = async (event: MessageEvent<JsonBasicWorkerRequest>) => {
  try {
    const request = event.data;
    const { input } = request;
    const result: JsonBasicWorkerResult = input.length > MAX_JSON_BYTES || new TextEncoder().encode(input).byteLength > MAX_JSON_BYTES
      ? { kind: "too-large" }
      : request.mode === "escape" ? { kind: "escape", output: JSON.stringify(input) }
        : request.mode === "search" ? { kind: "paths",
          paths: searchJsonPaths(input, request.kind, request.query, request.type, request.offset, request.limit, request.matchMode) }
          : request.mode === "export" ? exportJsonPaths(input, request.kind, request.query, request.type, request.format, request)
            : await readDocument(input);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
