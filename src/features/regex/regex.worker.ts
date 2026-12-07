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

import { analyzeRegex, browseRegexMatches, exportRegexMatches, filterRegexMatches, locateRegexMatch, replaceRegex, type RegexExportFormat } from "./analyzer";
import { sha256Text } from "../../utils/sha256";

export type RegexSource = {
  pattern: string;
  flags: string;
  source: string;
};

export type RegexWorkerRequest = RegexSource & (
  | { mode: "analyze" | "replace"; replacement: string }
  | { mode: "filter"; query: string }
  | { mode: "window"; query: string; offset: number }
  | { mode: "locate"; query: string; order: number }
  | { mode: "export"; query: string; format: RegexExportFormat; offset?: number; limit?: number }
);

async function analyzeForReview(pattern: string, flags: string, source: string, replacement: string) {
  const result = analyzeRegex(pattern, flags, source, replacement);
  if (!result.error) result.reviewSignature = await sha256Text(JSON.stringify([pattern, flags, source])).catch(() => undefined);
  return result;
}

self.onmessage = async (event: MessageEvent<RegexWorkerRequest>) => {
  try {
    const request = event.data;
    const { pattern, flags, source } = request;
    const result = request.mode === "export" ? exportRegexMatches(pattern, flags, source, request.query, request.format, request)
      : request.mode === "window" ? browseRegexMatches(pattern, flags, source, request.query, request.offset)
      : request.mode === "locate" ? locateRegexMatch(pattern, flags, source, request.query, request.order)
      : request.mode === "filter" ? filterRegexMatches(pattern, flags, source, request.query)
      : request.mode === "replace" ? replaceRegex(pattern, flags, source, request.replacement)
        : await analyzeForReview(pattern, flags, source, request.replacement);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
