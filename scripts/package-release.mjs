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

import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { pipeline } from "node:stream/promises";
import { Zip, ZipDeflate } from "fflate";
import { verifyOfflineDistribution } from "./verify-offline.mjs";

const projectRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const packageJson = JSON.parse(await readFile(join(projectRoot, "package.json"), "utf8"));
const version = packageJson.version;
const { values: options } = parseArgs({ options: {
  variant: { type: "string" }, dist: { type: "string" }, output: { type: "string" }
} });
const variant = options.variant ?? "";
if (options.variant != null && !["web", "standalone", "offline"].includes(variant)) throw new Error("--variant must be web, standalone or offline");
const distRoot = await realpath(resolve(options.dist ?? join(projectRoot, "dist")));
const releaseRoot = await resolveOutput(resolve(options.output ?? join(projectRoot, "release")));
const folderName = `ForensicsPP-v${version}${variant ? `-${variant}` : ""}-static`;
const stagingRoot = join(releaseRoot, folderName);
const zipPath = join(releaseRoot, `${folderName}.zip`);
const zipName = basename(zipPath);

async function resolveOutput(path) {
  try {
    return await realpath(path);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    return join(await resolveOutput(dirname(path)), basename(path));
  }
}

function isInside(parent, path) {
  const segment = relative(parent, path);
  return segment !== ".." && !segment.startsWith(`..${sep}`) && !isAbsolute(segment);
}

if (isInside(distRoot, releaseRoot) || isInside(stagingRoot, distRoot)) throw new Error("Release output and input distribution must not overlap");

const reservedWindowsName = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])$/i;
const portableKey = name => name.normalize("NFC").toUpperCase();

async function walk(root, directory, generatedFiles = []) {
  const entries = await readdir(directory, { withFileTypes: true });
  const names = new Map(generatedFiles.map(name => [portableKey(name), name]));
  const files = [];
  for (const entry of entries) {
    const path = join(directory, entry.name);
    const label = relative(root, path);
    const name = entry.name;
    if (/[<>:"/\\|?*\u0000-\u001f]/.test(name) || /[. ]$/.test(name) || reservedWindowsName.test(name.split(".")[0].trimEnd())) {
      throw new Error(`Non-portable release path: ${JSON.stringify(label)}`);
    }
    const key = portableKey(name);
    const existing = names.get(key);
    if (existing && (existing !== name || !entry.isFile())) {
      throw new Error(`Conflicting release paths: ${JSON.stringify(relative(root, join(directory, existing)))} and ${JSON.stringify(label)}`);
    }
    names.set(key, name);
    if (entry.isDirectory()) files.push(...await walk(root, path));
    else if (entry.isFile()) files.push(path);
    else throw new Error(`Unexpected non-regular release path: ${JSON.stringify(label)}`);
  }
  return files;
}

const releaseNotes = await readFile(join(projectRoot, `docs/releases/v${version}.md`), "utf8");
const audit = await readFile(join(projectRoot, `docs/releases/v${version}-audit.md`)).catch((error) => {
  if (error.code === "ENOENT" && variant !== "offline") return null;
  throw error;
});
const generatedFiles = audit ? ["RELEASE_NOTES.md", "TOOL_AUDIT.md"] : ["RELEASE_NOTES.md"];

async function inspectOutputs(names) {
  const states = [];
  for (const name of names) {
    const target = join(releaseRoot, name);
    const previous = await lstat(target).catch((error) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (previous && !(name === folderName ? previous.isDirectory() : previous.isFile())) {
      throw new Error(`Unexpected release output type: ${target}`);
    }
    states.push({ target, name, previous, installed: false, backup: null });
  }
  return states;
}

await walk(distRoot, distRoot, generatedFiles);
await mkdir(releaseRoot, { recursive: true });
const temporaryRoot = await mkdtemp(join(releaseRoot, ".package-"));
const assembly = join(temporaryRoot, folderName);
let preserveBackups = false;
try {
  await cp(distRoot, assembly, { recursive: true });
  const packagedFiles = new Set(await walk(assembly, assembly, generatedFiles));
  const html = await readFile(join(assembly, "index.html"), "utf8");
  if (!html.includes(`<meta name="version" content="${version}"`)) throw new Error("Build version does not match the release; rebuild dist first");
  const markup = html.replace(/(<script\b[^>]*>)[\s\S]*?<\/script\s*>/gi, "$1</script>");
  const isWeb = /<script\b[^>]+\bsrc="(?:\/assets\/|https?:\/\/)/i.test(markup);
  const hasOfflineManifest = packagedFiles.has(join(assembly, "OFFLINE_MANIFEST.json"));
  if (variant === "web" && !isWeb) throw new Error("Web package requires npm run build");
  if (isWeb && (hasOfflineManifest || variant === "standalone" || variant === "offline")) throw new Error("Offline and standalone packages require an inline application entry");

  await writeFile(join(assembly, "RELEASE_NOTES.md"), audit ? releaseNotes.replaceAll(`(v${version}-audit.md)`, "(TOOL_AUDIT.md)") : releaseNotes);
  packagedFiles.add(join(assembly, "RELEASE_NOTES.md"));
  if (audit) {
    await writeFile(join(assembly, "TOOL_AUDIT.md"), audit);
    packagedFiles.add(join(assembly, "TOOL_AUDIT.md"));
  }
  if (!isWeb) await verifyOfflineDistribution(assembly, { expectedVersion: version });

  const checksumHash = createHash("sha256");
  let unpackedBytes = 0;
  let zipBytes = 0;
  async function* archiveChunks() {
    const pending = [];
    const zip = new Zip((error, bytes) => {
      if (error) throw error;
      pending.push(bytes);
    });
    function* drain() {
      for (const bytes of pending.splice(0)) {
        checksumHash.update(bytes);
        zipBytes += bytes.length;
        yield bytes;
      }
    }
    try {
      for (const path of [...packagedFiles].sort()) {
        const outputPath = `${folderName}/${relative(assembly, path).split(sep).join("/")}`;
        const entry = new ZipDeflate(outputPath, { level: 9 });
        entry.os = 3;
        entry.attrs = 0o100644 << 16;
        // ZIP stores local date fields, so use the same local date in every time zone.
        entry.mtime = new Date(1980, 0, 1);
        zip.add(entry);
        for await (const bytes of createReadStream(path, { highWaterMark: 1024 * 1024 })) {
          unpackedBytes += bytes.length;
          entry.push(bytes);
          yield* drain();
        }
        entry.push(new Uint8Array(), true);
        yield* drain();
      }
      zip.end();
      yield* drain();
    } finally {
      zip.terminate();
    }
  }
  const temporaryZip = join(temporaryRoot, zipName);
  await pipeline(archiveChunks(), createWriteStream(temporaryZip, { flags: "wx" }));
  const sha256 = checksumHash.digest("hex");

  const publishing = join(releaseRoot, ".package-publishing");
  await mkdir(publishing).catch((error) => {
    if (error.code === "EEXIST") throw new Error(`Another package is writing to ${releaseRoot}; retry after it finishes`, { cause: error });
    throw error;
  });
  try {
    const checksum = "SHA256SUMS.txt";
    const versionChecksum = `SHA256SUMS-v${version}.txt`;
    const outputs = await inspectOutputs([folderName, zipName, checksum, versionChecksum]);
    const checksumOutput = outputs[2];
    const previous = checksumOutput.previous ? await readFile(checksumOutput.target, "utf8") : "";
    const earlier = previous.split(/\r?\n/).filter((line) => line && !line.endsWith(`  ${zipName}`));
    const checksumLines = [...earlier, `${sha256}  ${zipName}`].sort();
    const versionPackages = new Set(["", "-web", "-standalone", "-offline"].map((suffix) => `ForensicsPP-v${version}${suffix}-static.zip`));
    const versionLines = checksumLines.filter((line) => versionPackages.has(line.slice(line.indexOf("  ") + 2)));
    await writeFile(join(temporaryRoot, checksum), checksumLines.join("\n") + "\n");
    await writeFile(join(temporaryRoot, versionChecksum), versionLines.join("\n") + "\n");
    const backupRoot = join(temporaryRoot, "previous");
    await mkdir(backupRoot);
    try {
      for (const output of outputs) {
        if (output.previous) {
          const backup = join(backupRoot, output.name);
          await rename(output.target, backup);
          output.backup = backup;
        }
        await rename(join(temporaryRoot, output.name), output.target);
        output.installed = true;
      }
    } catch (error) {
      const failures = [];
      for (const output of outputs.reverse()) {
        try {
          if (output.installed) await rm(output.target, { recursive: output.name === folderName });
          if (output.backup) await rename(output.backup, output.target);
        } catch (failure) {
          failures.push(failure);
        }
      }
      if (failures.length) {
        preserveBackups = true;
        throw new AggregateError([error, ...failures], `Could not restore release outputs. Backups remain in ${backupRoot}`);
      }
      throw error;
    }
  } finally {
    await rm(publishing, { recursive: true, force: true });
  }

  console.log(`Static release package: ${relative(projectRoot, zipPath)}`);
  console.log(`Files: ${packagedFiles.size}; unpacked: ${(unpackedBytes / 1024 / 1024).toFixed(1)} MiB; zip: ${(zipBytes / 1024 / 1024).toFixed(1)} MiB`);
  console.log(`SHA-256: ${sha256}`);
} finally {
  if (!preserveBackups) await rm(temporaryRoot, { recursive: true, force: true });
}
