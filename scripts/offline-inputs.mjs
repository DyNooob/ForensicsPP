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

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repository = fileURLToPath(new URL("../", import.meta.url));
export const lookupSources = JSON.parse(await readFile(new URL("../src/features/lookup/dataSources.json", import.meta.url), "utf8"));
export const heicSources = JSON.parse(await readFile(new URL("../packaging/portable/heic-sources.json", import.meta.url), "utf8"));
export const heicInputFile = "offline-inputs/heic-sources.tar.gz";

export function offlineInputRoot(projectRoot = repository) {
  return process.env.OFFLINE_INPUT_ROOT ? resolve(process.env.OFFLINE_INPUT_ROOT) : resolve(projectRoot, "release");
}

export function matchesSource(bytes, source) {
  return bytes?.length === source.bytes && createHash("sha256").update(bytes).digest("hex") === source.sha256;
}
