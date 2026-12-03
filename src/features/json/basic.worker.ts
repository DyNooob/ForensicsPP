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

export type JsonBasicWorkerRequest = {
  input: string;
  escape: boolean;
};

export type JsonBasicWorkerResult =
  | { kind: "too-large" }
  | { kind: "escape"; output: string }
  | { kind: "document"; document: JsonBasicResult };

self.onmessage = (event: MessageEvent<JsonBasicWorkerRequest>) => {
  try {
    const { input, escape } = event.data;
    const result: JsonBasicWorkerResult = input.length > MAX_JSON_BYTES || new TextEncoder().encode(input).byteLength > MAX_JSON_BYTES
      ? { kind: "too-large" }
      : escape ? { kind: "escape", output: JSON.stringify(input) }
        : { kind: "document", document: analyzeBasicJson(input) };
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
