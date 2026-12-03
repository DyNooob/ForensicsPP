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

import { copy } from "../i18n";
import { getToolTitle, tools, type ToolDefinition } from "../config/app";

const hashKeywords = "MD5 SHA-1 SHA1 SHA-256 SHA256 SHA-512 SHA512 SHA3 SM3 checksum 校验 摘要";

type SearchFields = {
  names: readonly string[];
  keywords: readonly string[];
  descriptions: readonly string[];
};

function normalize(value: string) {
  return value.normalize("NFKC").toLowerCase().trim().replace(/\s+/g, " ");
}

export function searchScore(query: string, fields: SearchFields) {
  const phrase = normalize(query);
  if (!phrase) return 0;
  const names = fields.names.map(normalize);
  const keywords = fields.keywords.map(normalize);
  const descriptions = fields.descriptions.map(normalize);
  if (names.includes(phrase)) return 100;
  if (keywords.includes(phrase)) return 90;
  if (names.some((name) => name.startsWith(phrase))) return 80;

  const scores = phrase.split(" ").map((term) => {
    if (names.some((name) => name.includes(term))) return 60;
    if (keywords.some((keyword) => keyword.includes(term))) return 40;
    if (descriptions.some((description) => description.includes(term))) return 20;
    return 0;
  });
  return scores.includes(0) ? -1 : scores.reduce<number>((sum, score) => sum + score, 0) / scores.length;
}

const toolFields = new Map(tools.map((tool) => {
  const aliases = tools.filter((item) => item.mergedInto === tool.id);
  return [tool.id, {
    names: [tool.id, getToolTitle(tool, "zh", copy.zh), getToolTitle(tool, "en", copy.en), copy.zh[tool.name], copy.en[tool.name]],
    keywords: [
      ...(tool.accepts ?? []), ...(tool.capabilities ?? []),
      ...aliases.flatMap((alias) => [alias.id, copy.zh[alias.name], copy.en[alias.name]]),
      ...(tool.id === "hash" ? hashKeywords.split(" ") : []),
    ],
    descriptions: [copy.zh[tool.desc], copy.en[tool.desc], copy.zh[tool.category], copy.en[tool.category]],
  }] as const;
}));

export function toolSearchScore(tool: ToolDefinition, query: string) {
  return searchScore(query, toolFields.get(tool.id)!);
}

export function searchTools(candidates: readonly ToolDefinition[], query: string) {
  if (!query.trim()) return candidates;
  return candidates
    .map((tool) => ({ tool, score: toolSearchScore(tool, query) }))
    .filter(({ score }) => score >= 0)
    .sort((a, b) => b.score - a.score)
    .map(({ tool }) => tool);
}
