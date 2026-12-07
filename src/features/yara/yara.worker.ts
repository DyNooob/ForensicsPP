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

import init, { Compiler, type Rules } from "@virustotal/yara-x";
import {
  MAX_YARA_BATCH_FILES, MAX_YARA_SAMPLE_BYTES, normalizeYaraXScan, YARA_ENGINE_MATCH_LIMIT,
  type YaraBatchFileResult, type YaraSample, type YaraXScanOutput,
} from "./analyzer";
import { readYaraRuleDefinitions } from "./ruleSource";

export type YaraWorkerRequest = {
  ruleText: string;
  data: ArrayBuffer;
  name: string;
  sample?: YaraSample;
};

export type YaraBatchWorkerRequest = {
  ruleText: string;
  files: File[];
};

export type YaraBatchProgress = { completed: number; total: number; row: YaraBatchFileResult; warnings: string[] };
export type YaraBatchResult = { rows: YaraBatchFileResult[]; warnings: string[] };

const BATCH_FILE_TIMEOUT_MS = 20_000;

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function scan(rules: Rules, bytes: Uint8Array, timeoutMs?: number) {
  const scanner = rules.scanner();
  try {
    scanner.setMaxMatchesPerPattern(YARA_ENGINE_MATCH_LIMIT);
    if (timeoutMs !== undefined) scanner.setTimeoutMs(timeoutMs);
    return scanner.scan(bytes) as YaraXScanOutput;
  } finally {
    scanner.free();
  }
}

async function scanBatch(request: YaraBatchWorkerRequest, rules: Rules, warnings: string[]): Promise<YaraBatchResult> {
  const files = request.files.slice(0, MAX_YARA_BATCH_FILES);
  const definitions = readYaraRuleDefinitions(request.ruleText);
  const rows: YaraBatchFileResult[] = [];
  for (const file of files) {
    try {
      const bytes = new Uint8Array(await file.slice(0, MAX_YARA_SAMPLE_BYTES).arrayBuffer());
      const result = normalizeYaraXScan(request.ruleText, bytes, file.name, scan(rules, bytes, BATCH_FILE_TIMEOUT_MS),
        [], { sourceBytes: file.size, sampleOffset: 0 }, definitions);
      const matches = result.results.filter((rule) => rule.matched);
      const hits = matches.flatMap((rule) => rule.hits);
      rows.push({
        name: file.name,
        size: file.size,
        scannedBytes: result.coverage.scannedBytes,
        matchedRules: matches.map((rule) => rule.rule.name),
        matchCount: matches.length,
        stringHits: hits.reduce((total, hit) => total + hit.count, 0),
        countIsLowerBound: hits.some((hit) => hit.countIsLowerBound),
        warnings: result.warnings,
      });
    } catch (error) {
      rows.push({
        name: file.name, size: file.size, scannedBytes: 0, matchedRules: [], matchCount: 0, stringHits: 0,
        countIsLowerBound: false, warnings: [], error: errorMessage(error),
      });
    }
    const progress: YaraBatchProgress = { completed: rows.length, total: files.length, row: rows[rows.length - 1], warnings };
    self.postMessage({ type: "progress", progress });
  }
  return { rows, warnings };
}

self.onmessage = async ({ data: request }: MessageEvent<YaraWorkerRequest | YaraBatchWorkerRequest>) => {
  let compiler: Compiler | null = null;
  let rules: Rules | null = null;
  try {
    // The dev dependency optimizer relocates the JS wrapper without its WASM.
    // Production resolves the package URL during bundling and needs one copy.
    if (import.meta.env.DEV) {
      const wasm = new URL("../../../node_modules/@virustotal/yara-x/pkg/yara_x_js_bg.wasm", import.meta.url);
      await init({ module_or_path: wasm });
    } else {
      await init();
    }
    compiler = new Compiler();
    compiler.addSource(request.ruleText);
    const warnings = compiler.warnings;
    rules = compiler.build();

    if ("files" in request) {
      const result = await scanBatch(request, rules, warnings);
      self.postMessage({ type: "result", result });
    } else {
      const bytes = new Uint8Array(request.data);
      const result = normalizeYaraXScan(request.ruleText, bytes, request.name, scan(rules, bytes), warnings, request.sample);
      self.postMessage({ type: "result", result });
    }
  } catch (error) {
    const details = compiler?.errors ?? [];
    self.postMessage({ type: "error", error: [...details, errorMessage(error)].filter(Boolean).join("\n") });
  } finally {
    rules?.free();
    compiler?.free();
  }
};
