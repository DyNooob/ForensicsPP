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

/** Canonical Base64 is only a text-routing clue when its bytes are printable UTF-8. */
export function canonicalBase64Text(input: string): string | undefined {
  if (input.length < 4 || input.length > 8192 || !/^[\w/+\-]+={0,2}$/.test(input)) return;
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(normalized);
    const encoded = btoa(binary);
    if (encoded !== normalized && encoded.replace(/=+$/, "") !== normalized) return;
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
      .decode(Uint8Array.from(binary, (value) => value.charCodeAt(0)));
    if (text.trim() && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text)) return text;
  } catch { /* Noncanonical or binary data has no text-routing signal. */ }
}
