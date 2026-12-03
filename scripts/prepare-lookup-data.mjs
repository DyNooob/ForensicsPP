#!/usr/bin/env node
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

import { readFile, writeFile, mkdir, mkdtemp, rename, rm } from "node:fs/promises";
import { resolve, join } from "node:path";
import { createHash } from "node:crypto";
import { compressLookupPack, makeLookupPackScript } from "./lookup-pack-script.mjs";

const sources = JSON.parse(await readFile(new URL("../src/features/lookup/dataSources.json", import.meta.url), "utf8"));
const digest = data => createHash("sha256").update(data).digest("hex");

export async function readPinnedLookupData(id, { allowDownload = true } = {}) {
  const source = sources[id];
  if (!source) throw new Error(`Unknown lookup data pack: ${id}`);
  const cache = resolve("release/lookup-data");
  const filename = join(cache, source.sha256);
  const cached = await readFile(filename).catch(() => null);
  if (cached && cached.length === source.bytes && digest(cached) === source.sha256) return cached;
  if (!allowDownload) throw new Error(`Pinned ${id} lookup data is missing or corrupt in ${cache}. Prepare data before the offline build; offline builds never download dependencies.`);

  const raw = source.upstream.replace("https://cdn.jsdelivr.net/gh/", "https://raw.githubusercontent.com/").replace("@", "/");
  for (const url of new Set([raw, source.upstream])) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(90000) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const bytes = Buffer.from(await response.arrayBuffer());
      if (bytes.length !== source.bytes || digest(bytes) !== source.sha256) throw new Error("Checksum mismatch");
      await mkdir(cache, { recursive: true });
      const staging = await mkdtemp(join(cache, ".download-"));
      try {
        const temporary = join(staging, source.sha256);
        await writeFile(temporary, bytes);
        await rename(temporary, filename);
      } finally { await rm(staging, { recursive: true, force: true }); }
      return bytes;
    } catch (error) { console.warn(`Lookup source ${id}: ${error.message}`); }
  }
  throw new Error(`Could not obtain the pinned ${id} lookup data.`);
}

export async function prepareLookupData(root, { allowDownload = true, format = "raw" } = {}) {
  await mkdir(join(root, "lookup"), { recursive: true });
  for (const [id, source] of Object.entries(sources)) {
    const bytes = await readPinnedLookupData(id, { allowDownload });
    const suffix = format === "script" ? ".js" : format === "gzip" ? ".pack" : "";
    const payload = format === "script" ? makeLookupPackScript(bytes) : format === "gzip" ? compressLookupPack(bytes) : bytes;
    await writeFile(join(root, source.path + suffix), payload);
    console.log(`Lookup data verified: ${id}, ${bytes.length} bytes, SHA-256 ${source.sha256}`);
  }
  const manifest = Object.fromEntries(Object.entries(sources).map(([id, source]) => [id,
    format === "script" ? { ...source, portablePath: `${source.path}.js` }
      : format === "gzip" ? { ...source, compressedPath: `${source.path}.pack` } : source
  ]));
  await writeFile(join(root, "lookup", "SOURCES.json"), JSON.stringify(manifest, null, 2));
}
