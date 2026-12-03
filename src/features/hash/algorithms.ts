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

export const HASH_ALGORITHMS = [
  { id: "md5", label: "MD5", hexLength: 32 },
  { id: "sha1", label: "SHA-1", hexLength: 40 },
  { id: "sha256", label: "SHA-256", hexLength: 64 },
  { id: "sha512", label: "SHA-512", hexLength: 128 },
  { id: "sha3", label: "SHA3-512", hexLength: 128 },
  { id: "keccak512", label: "Keccak-512", hexLength: 128 },
  { id: "sm3", label: "SM3", hexLength: 64 },
] as const;

export type HashAlgorithm = (typeof HASH_ALGORITHMS)[number]["id"];

export function identifyHashAlgorithm(label: string) {
  const normalized = label.toLowerCase().replace(/[-_]/g, "");
  return HASH_ALGORITHMS.find((item) => normalized === item.id || normalized === item.label.toLowerCase().replace(/-/g, ""));
}
