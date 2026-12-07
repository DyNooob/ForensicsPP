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

import initSqlJs from "sql.js";
import { analyzeBrowserArtifact, summarizeBrowserArtifacts } from "./analyzer";

type WorkerInput = { file: File; path: string };

export type BrowserArtifactRequest = {
  inputs: WorkerInput[];
  engine: { wasmBinary: ArrayBuffer } | { wasmUrl: string };
};
export type BrowserArtifactProgress = { index: number };

async function readInput({ file, path }: WorkerInput) {
  const source = { name: file.name, path, size: file.size };
  try {
    return { ...source, bytes: new Uint8Array(await file.arrayBuffer()) };
  } catch (caught) {
    return { ...source, readError: caught instanceof Error ? caught.message : String(caught) };
  }
}

self.onmessage = async (event: MessageEvent<BrowserArtifactRequest>) => {
  try {
    const { engine, inputs: sources } = event.data;
    const SQL = await initSqlJs("wasmBinary" in engine ? engine : { locateFile: () => engine.wasmUrl });
    const results = [];
    for (const [index, source] of sources.entries()) {
      const progress: BrowserArtifactProgress = { index };
      self.postMessage({ type: "progress", progress });
      results.push(analyzeBrowserArtifact(await readInput(source), SQL, index));
    }
    self.postMessage({ type: "result", result: summarizeBrowserArtifacts(results) });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
