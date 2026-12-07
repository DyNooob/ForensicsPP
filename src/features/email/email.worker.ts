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

import type { EmailAnalysis } from "../../models";
import { zipSync } from "fflate";
import { parseMsg } from "./msg";
import { parseEmail } from "./workbench";

export type EmailWorkerRequest =
  | { format: "eml"; source: string }
  | { format: "eml" | "msg"; bytes: ArrayBuffer }
  | { format: "zip"; files: Record<string, Uint8Array> };

const EMAIL_SOURCE_PREVIEW_BYTES = 64 * 1024;

function attachmentTransfers(analysis: EmailAnalysis) {
  return Array.from(new Set(analysis.attachments.map((attachment) => attachment.content.buffer)))
    .filter((buffer): buffer is ArrayBuffer => buffer instanceof ArrayBuffer);
}

async function parseSource(request: Exclude<EmailWorkerRequest, { format: "zip" }>) {
  if ("source" in request) return { analysis: await parseEmail(request.source), source: request.source };
  const bytes = new Uint8Array(request.bytes);
  if (request.format === "msg") return parseMsg(bytes);
  return { analysis: await parseEmail(bytes), source: new TextDecoder().decode(bytes.subarray(0, EMAIL_SOURCE_PREVIEW_BYTES)) };
}

self.onmessage = async (event: MessageEvent<EmailWorkerRequest>) => {
  try {
    const request = event.data;
    if (request.format === "zip") {
      const bytes = zipSync(request.files, { level: 3 });
      self.postMessage({ type: "result", result: bytes }, { transfer: [bytes.buffer] });
      return;
    }
    const result = await parseSource(request);
    self.postMessage({ type: "result", result }, { transfer: attachmentTransfers(result.analysis) });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
