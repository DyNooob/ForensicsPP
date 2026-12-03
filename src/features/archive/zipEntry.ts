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

import { inflateSync } from "fflate";
import { crc32 } from "../../utils/binary";

export function inflateZipEntry(bytes: Uint8Array, method: number, size: number, checksum: number): Uint8Array {
  if (method !== 0 && method !== 8) throw new Error(`ZIP compression method ${method} is unsupported.`);
  const data = method === 0 ? bytes : inflateSync(bytes, { out: new Uint8Array(size + 1) });
  if (data.length !== size || crc32(data) !== checksum) throw new Error("ZIP entry size or CRC-32 does not match its directory.");
  return data;
}
