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

import type { EmailAnalysis, EmailHeaderSpan } from "../../models";

export const RAW_EMAIL_HEADER_LIMIT = 2 * 1024 * 1024;
const MAX_HEADER_FIELDS = 20_000;

/** Index physical EML fields only when their order agrees with the parsed header list. */
export function indexEmailRawHeaders(bytes: Uint8Array, headers: EmailAnalysis["headers"], sourceSize = bytes.byteLength): EmailHeaderSpan[] | null {
  if (!headers.length || headers.length > MAX_HEADER_FIELDS) return null;
  const prefix = bytes.subarray(0, RAW_EMAIL_HEADER_LIMIT);
  const spans: EmailHeaderSpan[] = [];
  const decoder = new TextDecoder();
  const hasBom = prefix[0] === 0xef && prefix[1] === 0xbb && prefix[2] === 0xbf;
  let terminated = false;
  for (let start = hasBom ? 3 : 0; start < prefix.length; ) {
    const lf = prefix.indexOf(0x0a, start);
    if (lf < 0 && prefix.length < sourceSize) return null;
    const end = lf < 0 ? prefix.length : lf + 1;
    let contentEnd = lf < 0 ? end : lf;
    if (prefix[contentEnd - 1] === 0x0d) contentEnd--;
    if (contentEnd === start) {
      terminated = true;
      break;
    }
    if (prefix[start] === 0x20 || prefix[start] === 0x09) {
      const previous = spans.at(-1);
      if (!previous) return null;
      previous.end = end;
    } else {
      let separator = start;
      while (separator < contentEnd && prefix[separator] !== 0x3a) {
        if (prefix[separator] < 33 || prefix[separator] > 126) return null;
        separator++;
      }
      if (separator === start || separator === contentEnd) return null;
      const name = decoder.decode(prefix.subarray(start, separator)).toLowerCase();
      if (name !== headers[spans.length]?.[0].toLowerCase()) return null;
      spans.push({ start, end });
    }
    start = end;
  }
  if (!terminated && prefix.length < sourceSize) return null;
  return spans.length === headers.length ? spans : null;
}
