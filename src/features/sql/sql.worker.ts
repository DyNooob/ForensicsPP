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

import { minifySqlText, parseSqlDump } from "./analyzer";
import type { SqlParseResult } from "../../models";
import { decodeTextWithBom } from "../../utils/textEncoding";

export type SqlWorkerRequest =
  | { mode: "parse"; text: string; name: string; size: number }
  | { mode: "parse-file"; file: File; encoding: string }
  | { mode: "minify"; text: string }
  | { mode: "format"; text: string; dialect: string };

export type SqlImportResult = { result: SqlParseResult; editorPreview: string; truncatedPreview: boolean };
export type SqlWorkerResult = SqlImportResult | { text: string };

const EDITOR_PREVIEW_LIMIT = 20_000;

self.onmessage = async (event: MessageEvent<SqlWorkerRequest>) => {
  try {
    const request = event.data;
    let result: SqlWorkerResult;
    if (request.mode === "parse" || request.mode === "parse-file") {
      let text: string;
      let name: string;
      let size: number;
      if (request.mode === "parse") {
        ({ text, name, size } = request);
      } else {
        ({ name, size } = request.file);
        const bytes = new Uint8Array(await request.file.arrayBuffer());
        try {
          text = request.encoding === "auto" ? decodeTextWithBom(bytes, false, true) : new TextDecoder(request.encoding, { fatal: true }).decode(bytes);
        } catch {
          throw new Error("SQL_ENCODING");
        }
      }
      result = {
        result: parseSqlDump(text, name, size),
        editorPreview: request.mode === "parse-file" ? text.slice(0, EDITOR_PREVIEW_LIMIT) : "",
        truncatedPreview: request.mode === "parse-file" && text.length > EDITOR_PREVIEW_LIMIT,
      };
    } else if (request.mode === "minify") {
      result = { text: minifySqlText(request.text) };
    } else {
      const formatter = await import("sql-formatter");
      result = { text: formatter.format(request.text, { language: request.dialect as never }) };
    }
    self.postMessage({ type: "result", result });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
