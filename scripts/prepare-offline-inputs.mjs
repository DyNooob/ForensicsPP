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

import { link, lstat, mkdir, mkdtemp, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { unpackLookupPackScript } from "./lookup-pack-script.mjs";
import { unzipSync } from "fflate";
import { heicInputFile, heicSources, lookupSources, matchesSource, offlineInputRoot } from "./offline-inputs.mjs";

const manifestFile = "OFFLINE_MANIFEST.json";
const heicMember = "sources/heic-sources.tar.gz";
const manifestPattern = /(?:^|\/)OFFLINE_MANIFEST\.json$/;

async function readArchive(path) {
  const file = await open(path, "r");
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size < 22) throw new Error("Expected a ZIP archive file");
    if (info.size > 128 * 1024 * 1024) throw new Error("Offline input archive exceeds 128 MiB");
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) throw new Error("Offline input archive changed while being read");
      offset += bytesRead;
    }
    if ((await file.stat()).size !== bytes.length) throw new Error("Offline input archive changed while being read");
    return bytes;
  } finally {
    await file.close();
  }
}

function readInputs(archive) {
  const members = new Map();
  const duplicates = new Set();
  unzipSync(archive, { filter(entry) {
    if (members.has(entry.name)) duplicates.add(entry.name);
    members.set(entry.name, entry);
    return false;
  } });
  const manifests = [...members.keys()].filter(name => manifestPattern.test(name));
  if (manifests.length !== 1) throw new Error("Expected one offline distribution manifest");
  const [manifestPath] = manifests;
  const prefix = manifestPath.slice(0, -manifestFile.length);
  const readMembers = (names, maxBytes) => {
    let size = 0;
    for (const name of names) {
      if (duplicates.has(name)) throw new Error(`Duplicate ZIP entry: ${name}`);
      const entry = members.get(name);
      if (!entry) throw new Error(`Missing ZIP entry: ${name}`);
      if (entry.compression === 0 && entry.size !== entry.originalSize) throw new Error(`Invalid stored ZIP size: ${name}`);
      size += entry.originalSize;
    }
    if (size > maxBytes) throw new Error(`Offline inputs exceed the ${maxBytes} byte extraction limit`);
    return unzipSync(archive, { filter: entry => names.has(entry.name) });
  };

  const header = readMembers(new Set([manifestPath]), 1024 * 1024);
  const manifest = JSON.parse(Buffer.from(header[manifestPath]).toString("utf8"));
  if (manifest?.distribution !== "offline") throw new Error("Not an offline distribution");
  if (manifest.heicSourcesSha256 !== heicSources.sha256 || members.get(prefix + heicMember)?.originalSize !== heicSources.bytes) {
    throw new Error("Offline ZIP does not contain the pinned HEIC source archive");
  }
  const lookups = Object.values(lookupSources).map(source => {
    const raw = prefix + source.path;
    const script = `${raw}.js`;
    const portable = members.has(script);
    return { source, name: portable ? script : raw, portable };
  });
  const selected = new Set([prefix + heicMember, ...lookups.map(lookup => lookup.name)]);
  const files = readMembers(selected, 64 * 1024 * 1024);
  const codec = files[prefix + heicMember];
  if (!matchesSource(codec, heicSources)) throw new Error("Pinned HEIC source archive checksum mismatch");
  const inputs = new Map([[heicInputFile, codec]]);
  for (const { source, name, portable } of lookups) {
    const payload = files[name];
    const bytes = portable ? unpackLookupPackScript(payload, source.bytes) : payload;
    if (!matchesSource(bytes, source)) throw new Error(`Pinned lookup input mismatch: ${source.path}`);
    inputs.set(`lookup-data/${source.sha256}`, bytes);
  }
  return inputs;
}

async function optionalStat(path) {
  return lstat(path).catch(error => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
}

async function installInputs(destination, inputs) {
  await mkdir(destination, { recursive: true });
  const lock = join(destination, ".prepare-offline-lock");
  await mkdir(lock).catch(error => {
    if (error.code === "EEXIST") throw new Error(`Offline inputs are already being prepared in ${destination}`, { cause: error });
    throw error;
  });
  let temporary;
  let preserveBackups = false;
  const installed = [];
  try {
    for (const directory of ["lookup-data", "offline-inputs"]) {
      const path = join(destination, directory);
      const info = await optionalStat(path);
      if (info && !info.isDirectory()) throw new Error(`Expected a regular input directory: ${path}`);
    }
    const updates = [];
    for (const [name, bytes] of inputs) {
      const target = join(destination, name);
      const info = await optionalStat(target);
      if (info && !info.isFile()) throw new Error(`Expected a regular input file: ${target}`);
      if (info?.size === bytes.length && (await readFile(target)).equals(bytes)) continue;
      updates.push({ target, existing: Boolean(info), bytes });
    }
    if (!updates.length) return 0;
    temporary = await mkdtemp(join(destination, ".offline-inputs-"));
    for (const [index, update] of updates.entries()) {
      update.staged = join(temporary, String(index));
      await writeFile(update.staged, update.bytes);
    }
    await mkdir(join(destination, "lookup-data"), { recursive: true });
    await mkdir(join(destination, "offline-inputs"), { recursive: true });
    for (const update of updates) {
      if (update.existing) {
        update.backup = `${update.staged}.backup`;
        await link(update.target, update.backup);
      }
      await rename(update.staged, update.target);
      installed.push(update);
    }
    return installed.length;
  } catch (error) {
    const results = await Promise.allSettled(installed.map(({ target, backup }) => backup ? rename(backup, target) : rm(target, { force: true })));
    const failures = results.filter(result => result.status === "rejected");
    if (failures.length) {
      preserveBackups = true;
      throw new AggregateError([error, ...failures.map(result => result.reason)], `Could not restore previous inputs. Backups remain in ${temporary}`);
    }
    throw error;
  } finally {
    if (temporary && !preserveBackups) await rm(temporary, { recursive: true, force: true });
    await rm(lock, { recursive: true, force: true });
  }
}

export async function prepareOfflineInputs(path, destination = offlineInputRoot()) {
  const inputs = readInputs(await readArchive(path));
  return { files: inputs.size, updated: await installInputs(destination, inputs) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { values } = parseArgs({ options: { package: { type: "string" } } });
  if (!values.package) throw new Error("Usage: npm run prepare:offline -- --package /path/to/ForensicsPP-offline-static.zip");
  const { files, updated } = await prepareOfflineInputs(resolve(values.package));
  console.log(`Verified ${files} pinned offline inputs. Updated ${updated} local files. No downloads performed.`);
}
