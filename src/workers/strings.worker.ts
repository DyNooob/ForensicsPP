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

import { extractPrintableStrings } from "../features/strings/analyzer";
import { analyzeBinaryStrings } from "../features/strings/binaryStrings";

export type StringsWorkerRequest = { bytes: Uint8Array; minLength: number; binarySource?: string };

self.onmessage = (event: MessageEvent<StringsWorkerRequest>) => {
  const { bytes, minLength } = event.data;
  try {
    const result = event.data.binarySource === undefined
      ? extractPrintableStrings(bytes, minLength)
      : analyzeBinaryStrings(bytes, minLength, event.data.binarySource);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
