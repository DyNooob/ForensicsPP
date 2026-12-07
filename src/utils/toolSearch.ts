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
import { getToolTitle, tools, type ToolDefinition, type ToolId } from "../config/app";
import { analyzerForFilename } from "../core/artifactFileHint";
import { resolveRoute } from "../core/routeAdapter";
import { LEGACY_TO_TOOL, SLUG_TO_TOOL, TOOLS_PREFIX } from "../seo/toolRoutes.mjs";

const hashKeywords = "MD5 SHA-1 SHA1 SHA-256 SHA256 SHA-512 SHA512 SHA3 SM3 checksum 校验 摘要";
const workbenchHosts = new Set(["forensicspp.com", "www.forensicspp.com", "pre.forensicspp.com", "46pp.com", "www.46pp.com"]);
// Import formats that aren't listed in the capability catalog's file routing metadata.
const additionalFileTypes: Partial<Record<ToolId, readonly string[]>> = {
  json: [".json", ".jsonl", ".ndjson"],
  sql: [".sql"],
  http: [".http"],
  sqlite: [".csv", ".tsv"],
  timeline: [".log", ".csv"],
};

type SearchFields = {
  names: readonly string[];
  keywords: readonly string[];
  descriptions: readonly string[];
};

function normalize(value: string) {
  return value.normalize("NFKC").toLowerCase().trim().replace(/\s+/g, " ");
}

function normalizeFields(fields: SearchFields): SearchFields {
  return {
    names: fields.names.map(normalize),
    keywords: fields.keywords.map(normalize),
    descriptions: fields.descriptions.map(normalize),
  };
}

function splitTerms(phrase: string) {
  return phrase.split(/[\s,、;|]+/).filter(Boolean);
}

function scorePhrase(phrase: string, terms: readonly string[], { names, keywords, descriptions }: SearchFields) {
  if (!phrase) return 0;
  if (names.includes(phrase)) return 100;
  if (keywords.includes(phrase)) return 90;
  if (names.some((name) => name.startsWith(phrase))) return 80;

  if (!terms.length) return -1;
  let sum = 0;
  for (const term of terms) {
    if (names.some((name) => name.includes(term))) sum += 60;
    else if (keywords.some((keyword) => keyword.includes(term))) sum += 40;
    else if (descriptions.some((description) => description.includes(term))) sum += 20;
    else return -1;
  }
  return sum / terms.length;
}

export function searchScore(query: string, fields: SearchFields) {
  const phrase = normalize(query);
  return phrase ? scorePhrase(phrase, splitTerms(phrase), normalizeFields(fields)) : 0;
}

function resolveToolLink(query: string): ToolId | null {
  if (!/^(?:#|https?:\/\/|file:\/\/|\/?tools\/|(?:\.\/)?index\.html#)/.test(query)) return null;
  try {
    const url = new URL(query, "https://www.forensicspp.com/");
    if (url.username || url.password || (url.protocol !== "file:" && !workbenchHosts.has(url.hostname)
      && (typeof window === "undefined" || url.origin !== window.location.origin))) return null;
    return resolveRoute(url).toolId;
  } catch {
    return null;
  }
}

function artifactName(query: string) {
  const path = /^(?:"([^"]+)"|'([^']+)')$/.exec(query);
  let value = path?.[1] ?? path?.[2] ?? query;
  if (value.startsWith("file://")) {
    try {
      value = decodeURIComponent(new URL(value).pathname);
    } catch {
      return null;
    }
  }
  if (/^(?:[a-z][a-z\d+.-]*:\/\/|\/\/|\/?tools\/|#)/.test(value) || /[<>?*|]/.test(value)) return null;
  const filename = value.split(/[/\\]/).at(-1) ?? "";
  const extension = /\.[a-z][a-z\d]*(?:[-.](?:wal|shm))?$/.exec(filename)?.[0];
  const looksLikeFilename = extension || /(?:[-.](?:wal|shm)$|^\$(?:mft|usnjrnl)|:zone\.identifier$)/.test(filename);
  if (!filename || (!looksLikeFilename && filename === value)) return null;
  return { extension, preferredTool: analyzerForFilename(filename) };
}

const routeAliases = Object.entries({ ...LEGACY_TO_TOOL, ...SLUG_TO_TOOL });
const toolFields = new Map(tools.map((tool) => {
  const aliases = tools.filter((item) => item.mergedInto === tool.id);
  const slugs = routeAliases.filter(([, id]) => id === tool.id).map(([slug]) => slug);
  const fileTypes = [...(tool.accepts ?? []), ...(additionalFileTypes[tool.id] ?? [])];
  return [tool.id, { fileTypes, fields: normalizeFields({
    names: [tool.id, getToolTitle(tool, "zh", copy.zh), getToolTitle(tool, "en", copy.en), copy.zh[tool.name], copy.en[tool.name]],
    keywords: [
      ...fileTypes, ...fileTypes.filter(value => value.startsWith(".")).map(value => value.slice(1)), ...(tool.capabilities ?? []),
      ...aliases.flatMap((alias) => [alias.id, copy.zh[alias.name], copy.en[alias.name]]),
      ...slugs.flatMap((slug) => [slug, `${TOOLS_PREFIX}${slug}/`]),
      ...(tool.id === "hash" ? hashKeywords.split(" ") : []),
    ],
    descriptions: [copy.zh[tool.desc], copy.en[tool.desc], copy.zh[tool.category], copy.en[tool.category]],
  }) }] as const;
}));

export function scoreTools(candidates: readonly ToolDefinition[], query: string) {
  const input = query.normalize("NFKC").toLowerCase().trim();
  const phrase = input.replace(/\s+/g, " ");
  const terms = splitTerms(phrase);
  const linkedTool = resolveToolLink(input);
  const filename = linkedTool ? null : artifactName(input);
  return candidates.map((tool) => {
    const { fields, fileTypes } = toolFields.get(tool.id)!;
    const score = tool.id === linkedTool || tool.id === filename?.preferredTool ? 120
      : filename?.extension && fileTypes.includes(filename.extension) ? 110
      : scorePhrase(phrase, terms, fields);
    return { tool, score };
  });
}

export function searchTools(candidates: readonly ToolDefinition[], query: string) {
  if (!query.trim()) return candidates;
  return scoreTools(candidates, query)
    .filter(({ score }) => score >= 0)
    .sort((a, b) => b.score - a.score)
    .map(({ tool }) => tool);
}
