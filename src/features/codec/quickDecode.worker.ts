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

import { CodecInputError } from "./constants";
import { transformText } from "./analyzer";
import type { CodecCharset } from "./byteFormats";
import { quickDecode, type QuickDecodeKey, type QuickDecodeResult } from "./quickDecode";
import { inspectCodecText, type CodecTextInspection } from "./textInspection";

export type QuickDecodeRequest = { input: string; key: string; transposition?: QuickDecodeKey };
export type QuickDecodeResponse = { result: QuickDecodeResult } | { messageKey: CodecInputError["messageKey"] };
export type InspectTextRequest = { input: string; inspect: true };
export type InspectTextResponse = { inspection: CodecTextInspection };
export type TransformTextRequest = { input: string; operation: string; key?: string; charset?: CodecCharset };
export type TransformTextResponse = { output: string } | { messageKey: CodecInputError["messageKey"] };

self.onmessage = (event: MessageEvent<QuickDecodeRequest | InspectTextRequest | TransformTextRequest>) => {
  try {
    const request = event.data;
    const result = "inspect" in request
      ? { inspection: inspectCodecText(request.input) } satisfies InspectTextResponse
      : "operation" in request
        ? { output: transformText(request.operation, request.input, request.key, request.charset) } satisfies TransformTextResponse
        : { result: quickDecode(request.input, request.key, request.transposition) } satisfies QuickDecodeResponse;
    self.postMessage({ type: "result", result });
  } catch (caught) {
    if (caught instanceof CodecInputError) {
      self.postMessage({ type: "result", result: { messageKey: caught.messageKey } satisfies QuickDecodeResponse });
    } else {
      self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
    }
  }
};
