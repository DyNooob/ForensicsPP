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

/**
 * Forensics++ - MIT License
 * Copyright (c) 2026 DyNooob. All rights reserved.
 */

import { analyzeIocs, locateIocOccurrences } from "../features/ioc/analyzer";
import type { IocAnalysis } from "../models";

export type IocAnalysisRequest = { text: string; source: string };
export type IocAnalysisResult = IocAnalysis & { sourceRanges: Uint32Array };
export type IocOccurrenceRequest = { action: "occurrences"; line: string; indicatorType: string; normalized: string };

self.onmessage = (event: MessageEvent<IocAnalysisRequest | IocOccurrenceRequest>) => {
  const request = event.data;
  try {
    if ("action" in request) {
      const result = locateIocOccurrences(request.line, request.indicatorType, request.normalized);
      self.postMessage({ type: "result", result }, { transfer: [result.buffer] });
      return;
    }
    const ranges: number[] = [];
    const result = analyzeIocs(request.text, request.source, (line, start, end) => ranges.push(line, start, end));
    const sourceRanges = Uint32Array.from(ranges);
    self.postMessage({ type: "result", result: { ...result, sourceRanges } }, { transfer: [sourceRanges.buffer] });
  }
  catch (caught) { self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) }); }
};
