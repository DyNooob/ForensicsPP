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

import { sha256Bytes } from "../../utils/sha256";
import { parseRegistryHive, type RegistryHive } from "./analyzer";

export type RegistryWorkerRequest = { bytes: ArrayBuffer; fingerprint: boolean };
export type RegistryWorkerResult = { hive: RegistryHive; sha256?: string };

self.onmessage = (event: MessageEvent<RegistryWorkerRequest>) => {
  try {
    const bytes = new Uint8Array(event.data.bytes);
    const result: RegistryWorkerResult = { hive: parseRegistryHive(bytes) };
    if (event.data.fingerprint) result.sha256 = sha256Bytes(bytes);
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
