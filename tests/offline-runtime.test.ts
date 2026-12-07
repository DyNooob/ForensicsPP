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

import { describe, expect, it } from "vitest";
import { offlineRuntimePlugin } from "../scripts/standalone-plugin";
import { describeOfflineWorkers, offlineCsp } from "../scripts/offline-distribution.mjs";
import deferredWorkerNames from "../scripts/portable-workers.json";
import { verifyOfflineDistribution } from "../scripts/verify-offline.mjs";
import { readdirSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, truncate, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import cyberChef from "../src/config/cyberchef.json";
import lookupSources from "../src/features/lookup/dataSources.json";
import { prepareOfflineInputs } from "../scripts/prepare-offline-inputs.mjs";
import { strToU8, zipSync } from "fflate";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

function transform(source: string, id: string) {
  const plugin = offlineRuntimePlugin();
  const hook = plugin.transform as (code: string, id: string) => { code: string } | undefined;
  return hook(source, id)?.code ?? source;
}

function sources(folder: string): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = `${folder}/${entry.name}`;
    return entry.isDirectory() ? sources(path) : /\.tsx?$/.test(entry.name) ? [resolve(path)] : [];
  });
}

describe("preparing offline build inputs", () => {
  it("rejects an unrelated HEIC source archive even when the supplied manifest agrees with it", async () => {
    const root = await mkdtemp(join(tmpdir(), "fpp-offline-source-pin-"));
    const path = join(root, "inputs.zip");
    const source = strToU8("Unrelated source archive contents.");
    const manifest = strToU8(JSON.stringify({ distribution: "offline", heicSourcesSha256: createHash("sha256").update(source).digest("hex") }));
    try {
      await writeFile(path, zipSync({ "OFFLINE_MANIFEST.json": manifest, "sources/heic-sources.tar.gz": source }));
      await expect(prepareOfflineInputs(path, join(root, "release"))).rejects.toThrow("pinned HEIC source archive");
      expect(readdirSync(root)).toEqual(["inputs.zip"]);
      await writeFile(path, zipSync({ "OFFLINE_MANIFEST.json": manifest, "wrapped/OFFLINE_MANIFEST.json": manifest }));
      await expect(prepareOfflineInputs(path, join(root, "release"))).rejects.toThrow("Expected one offline distribution manifest");
      expect(readdirSync(root)).toEqual(["inputs.zip"]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects an oversized ZIP before processing members", async () => {
    const root = await mkdtemp(join(tmpdir(), "fpp-offline-source-size-"));
    const path = join(root, "too-large.zip");
    try {
      await writeFile(path, "");
      await truncate(path, 128 * 1024 * 1024 + 1);
      await expect(prepareOfflineInputs(path, join(root, "release"))).rejects.toThrow("archive exceeds 128 MiB");
      expect(readdirSync(root)).toEqual(["too-large.zip"]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("offline release directory validation", () => {
  it("rejects missing entry points, assets, or pinned data even when a manifest describes an offline build", async () => {
    const root = await mkdtemp(join(tmpdir(), "fpp-offline-verification-"));
    const write = async (name: string, content: string) => {
      const path = join(root, name);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, content);
    };
    const manifest = {
      version: "1.2.3", distribution: "offline", launch: "file", requiresLocalServer: false,
      externalRuntimeResources: false, contentSecurityPolicy: offlineCsp,
    };
    const head = `<meta http-equiv="Content-Security-Policy" content="${offlineCsp}"><meta name=distribution content=offline><meta name=version content=1.2.3>`;
    const document = (body: string) => `<html><head>${head}</head><body>${body}</body></html>`;
    try {
      await write("OFFLINE_MANIFEST.json", JSON.stringify({ ...manifest, lookup: [] }));
      await expect(verifyOfflineDistribution(root, { expectedVersion: "2.0.0" })).rejects.toThrow("manifest version");
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("Missing required offline file: index.html");
      await write("index.html", document('<script type="module"></script>'));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("Missing required offline file: legal.html");

      await write("legal.html", document("Offline terms"));
      await write(cyberChef.entry, document("<script defer src=assets/not-shipped.js></script>"));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow(`Missing required offline file: ${cyberChef.frameBridge}`);
      for (const path of [
        cyberChef.frameBridge, "cyberchef/assets/main.js", "cyberchef/assets/main.css", "cyberchef/LICENSE.txt", "cyberchef/UPSTREAM.txt",
        "cyberchef/assets/main.js.LICENSE.txt", "OFFLINE-README.txt", "LICENSE.txt", "THIRD_PARTY_NOTICES.txt",
        "licenses/DEPENDENCIES.json", "sources/heic-sources.tar.gz", "sources/PORTABLE-BUILD.txt"
      ]) await write(path, "synthetic local file");
      await write("lookup/SOURCES.json", "{}");
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("Missing local resource");
      await write(cyberChef.entry, document("<script defer src=//invalid.example/script.js></script>"));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("Non-portable resource");
      await write(cyberChef.entry, document("<script defer src=assets/main.js></script>"));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("missing its inline application module");
      await write("index.html", document('<script type="module">document.title = "offline";</script>'));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("all 4 pinned lookup packs");

      const declared = Object.fromEntries(Object.entries(lookupSources).map(([id, source]) => [id, { ...source, portablePath: `${source.path}.js` }]));
      await write("lookup/SOURCES.json", JSON.stringify(declared));
      const packs = Object.values(declared).map(pack => ({ ...pack, bytes: pack.bytes - 1 }));
      await write("OFFLINE_MANIFEST.json", JSON.stringify({ ...manifest, lookup: packs }));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("lookup metadata does not match pinned ip input");

      const payload = 'document.currentScript.dataset.fppWorkerPayload = "simulated engine";\n';
      const workers = ["heic", "yara"].map((engine) => ({
        path: `${engine}.worker-aBcD1234.js`,
        bytes: Buffer.byteLength(payload),
        sha256: createHash("sha256").update(payload).digest("hex"),
      }));
      const index = document('<script type="module">document.title = "offline";</script>')
        .replace("</head>", `<meta name="offline-workers" content="${workers.map((worker) => worker.path).join(",")}"></head>`);
      await write("index.html", index);
      for (const worker of workers) await write(worker.path, payload);
      await write("OFFLINE_MANIFEST.json", JSON.stringify({ ...manifest, lookup: packs, workers }));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("lookup metadata does not match pinned ip input");
      await write(workers[0].path, payload.replace("simulated", "different"));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow("worker manifest or checksum mismatch");
      await rm(join(root, workers[0].path));
      await expect(verifyOfflineDistribution(root)).rejects.toThrow(workers[0].path);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("direct-file offline runtime", () => {
  it("converts application worker constructors to portable factories", () => {
    const files = sources("src").filter((file) => /new Worker\(new URL/.test(readFileSync(file, "utf8")));
    expect(files.length).toBeGreaterThan(20);
    for (const file of files) {
      const source = readFileSync(file, "utf8");
      const code = transform(source, file);
      expect(code, file).not.toMatch(/new Worker\(new URL/);
      const deferred = deferredWorkerNames.find((name) => source.includes(`/${name}.worker.ts", import.meta.url`));
      if (deferred) {
        expect(code, file).toContain(`${deferred}.worker.ts?worker&url`);
        expect(code, file).toContain("createDeferredOfflineWorker");
      } else {
        expect(code, file).toContain("?worker&inline");
      }
    }
  });

  it("loads the packaged PDF engine into a worker port in portable builds", () => {
    const file = resolve("src/features/document/pdf.ts");
    const code = transform(readFileSync(file, "utf8"), file);
    expect(code).toContain("createDeferredOfflineWorker(pdfWorkerUrl, signal)");
    expect(code).toContain("PDFWorker.create({ port })");
    expect(code).toContain("port?.terminate()");
    expect(code).toContain('import pdfWorkerUrl from "./pdfjs.worker.ts?worker&url"');
    const worker = resolve("src/features/document/pdfjs.worker.ts");
    expect(transform(readFileSync(worker, "utf8"), worker)).not.toContain('await import("pdfjs-dist/build/pdf.worker.mjs")');
  });

  it("verifies the complete set of compressed local engines and rejects corrupt payloads", async () => {
    const folder = await mkdtemp(join(tmpdir(), "fpp-offline-engines-"));
    const names = deferredWorkerNames.map((name) => `${name}.worker-fixture.js`);
    const html = `<meta name="offline-workers" content="${names.join(",")}">`;
    const pack = gzipSync("self.onmessage = () => {}").toString("base64");
    const script = (payload: string) => `document.currentScript.dataset.fppWorkerGzip = "${payload}";\n`;
    try {
      await Promise.all(names.map((name) => writeFile(join(folder, name), script(pack))));
      expect((await describeOfflineWorkers(folder, html))?.map((item: { path: string }) => item.path)).toEqual(names);
      const previous = names.filter(name => !name.startsWith("qr."));
      expect((await describeOfflineWorkers(folder, html.replace(names.join(","), previous.join(","))))?.map((item: { path: string }) => item.path))
        .toEqual(previous);
      await expect(describeOfflineWorkers(folder, html.replace(",pdfjs.worker-fixture.js", ""))).rejects.toThrow("declarations");
      await writeFile(join(folder, names[0]), script(pack.slice(0, 16)));
      await expect(describeOfflineWorkers(folder, html)).rejects.toThrow("Corrupt deferred offline worker");
    } finally {
      await rm(folder, { recursive: true, force: true });
    }
  });

  it("leaves unrelated source untouched", () => {
    expect(transform('export const text = "file://";', resolve("src/utils/example.ts"))).toBe('export const text = "file://";');
  });
});
