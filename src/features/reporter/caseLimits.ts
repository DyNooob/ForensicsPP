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

export const MAX_CASE_NOTES = 250;
export const MAX_CASE_RUNS = 1000;
export const MAX_CASE_BUNDLE_BYTES = 32 * 1024 * 1024;

export function assertCaseBundleCounts(notes: number, runs: number) {
  if (notes > MAX_CASE_NOTES) throw new Error(`A report can contain at most ${MAX_CASE_NOTES} items.`);
  if (runs > MAX_CASE_RUNS) throw new Error(`A report can contain at most ${MAX_CASE_RUNS} analysis runs.`);
}
