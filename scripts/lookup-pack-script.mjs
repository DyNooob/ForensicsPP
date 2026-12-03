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

import { gzipSync, gunzipSync } from "node:zlib";

// Classic local scripts can be loaded from file://. The payload is data on
// the owning script element, so it needs no shared global or module loader.
const prefix = 'document.currentScript.dataset.lookupPack = "';
const suffix = '";\n';

export function makeLookupPackScript(bytes) {
  return prefix + compressLookupPack(bytes).toString("base64") + suffix;
}

export function compressLookupPack(bytes) {
  return gzipSync(bytes, { level: 9 });
}

export function unpackLookupPackScript(script, maxBytes) {
  const text = typeof script === "string" ? script : new TextDecoder().decode(script);
  if (!text.startsWith(prefix) || !text.endsWith(suffix)) throw new Error("Invalid portable lookup payload");
  const base64 = text.slice(prefix.length, -suffix.length);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw new Error("Invalid portable lookup encoding");
  return gunzipSync(Buffer.from(base64, "base64"), { maxOutputLength: maxBytes });
}
