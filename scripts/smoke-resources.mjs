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

import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { resolve, extname } from "node:path";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import { launchSmokeBrowser, prepareSmokePage } from "./browser-smoke.mjs";

const root = resolve(process.env.RESOURCE_ROOT || "dist");
const archive = process.env.CDN_ASSET_ROOT ? resolve(process.env.CDN_ASSET_ROOT) : null;
const config = JSON.parse(await readFile(resolve(root, "resource-cdn.json"), "utf8"));
const cdnUrl = new URL(config.base);
const prefix = cdnUrl.pathname.replace(/\/$/, "");
const lookupPrefix = `${prefix.replace(/\/releases\/[^/]+$/, "")}/lookup/`;
const requests = [];
let localCdn;
async function serve(cdn) {
  const server = createServer(async (req, res) => {
    try {
      const fetchedPath = new URL(req.url, "http://localhost").pathname;
      let path = fetchedPath;
      if (cdn) {
        if (path.startsWith(prefix + "/")) path = path.slice(prefix.length);
        else if (path.startsWith(lookupPrefix)) path = `/lookup/${path.slice(lookupPrefix.length)}`;
        else throw new Error("Wrong version");
      }
      const packaged = cdn && archive;
      const directory = packaged || root;
      let file = resolve(directory, "." + decodeURIComponent(packaged ? fetchedPath : path));
      if (!file.startsWith(directory + "/") && file !== directory) throw new Error("Invalid path");
      try { if ((await stat(file)).isDirectory()) file = resolve(file, "index.html"); }
      catch { if (!cdn && !extname(path)) file = resolve(root, "index.html"); }
      let data = await readFile(file);
      const ext = extname(file);
      // Only replace the test origin. Chunks, worker bridges and WASM bytes
      // otherwise execute exactly as built, over two real HTTP origins.
      if ([".js", ".css", ".html", ".json"].includes(ext)) data = Buffer.from(data.toString().replaceAll(cdnUrl.origin, localCdn));
      requests.push({ cdn, path, bytes: data.length });
      const mime = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".wasm": "application/wasm", ".json": "application/json" };
      res.writeHead(200, { "Content-Type": mime[ext] || "application/octet-stream", "Access-Control-Allow-Origin": "*" });
      res.end(data);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}
function child(script, env) {
  const entry = pathToFileURL(resolve(script)).href;
  return new Promise((resolve, reject) => {
    const runner = 'await import(process.argv[1]); await new Promise(resolve => process.stdout.write("", resolve)); process.exit(0);';
    const proc = spawn(process.execPath, ["--input-type=module", "-e", runner, entry], { stdio: "inherit", env: { ...process.env, ...env } });
    proc.on("error", reject); proc.on("exit", code => code === 0 ? resolve() : reject(new Error(`${script}: exit ${code}`)));
  });
}
const cdn = await serve(true); localCdn = cdn.base;
const app = await serve(false);
let browser;
try {
  browser = await launchSmokeBrowser();
  const page = await prepareSmokePage(browser);
  const errors = []; page.on("pageerror", e => errors.push(e.message));
  await page.goto(app.base, { waitUntil: "networkidle2" });
  console.log("Resource CDN: app shell loaded");
  const worker = config.bridges.find(path => path.includes("/yara.worker-"));
  assert(worker, "YARA bridge required");
  const result = await page.evaluate(async (url) => new Promise((resolve, reject) => {
    const worker = new Worker(url, { type: "module" });
    const timer = setTimeout(() => { worker.terminate(); reject(new Error("YARA timed out")); }, 30000);
    worker.onerror = e => { clearTimeout(timer); worker.terminate(); reject(new Error(e.message)); };
    worker.onmessage = e => { clearTimeout(timer); worker.terminate(); resolve(e.data); };
    worker.postMessage({ ruleText: 'rule resource_cdn { strings: $a = "resource-cdn" condition: $a }', data: new TextEncoder().encode("resource-cdn test").buffer, name: "fixture.bin" });
  }), app.base + "/" + worker);
  assert.equal(result.type, "result", JSON.stringify(result));
  assert(result.result.results.some(r => r.matched), "YARA must match using the CDN WASM");
  console.log("Resource CDN: real YARA worker and WASM passed");
  const lookupBridge = config.bridges.find(path => path.includes("/lookup.worker-"));
  assert(lookupBridge, "Lookup bridge required");
  const lookup = await page.evaluate(async (url) => new Promise((resolve, reject) => {
    const worker = new Worker(url, { type: "module" });
    const timer = setTimeout(() => { worker.terminate(); reject(new Error("Lookup timed out")); }, 60000);
    worker.onerror = e => { clearTimeout(timer); worker.terminate(); reject(new Error(e.message)); };
    worker.onmessage = e => {
      if (!["result", "error"].includes(e.data.type)) return;
      clearTimeout(timer); worker.terminate(); resolve(e.data);
    };
    worker.postMessage({ requestId: 1, kind: "auto", values: ["8.8.8.8", "13800138000", "11010519491231002X", "2001:4860:4860::8888"], lang: "en" });
  }), app.base + "/" + lookupBridge);
  assert.equal(lookup.type, "result", JSON.stringify(lookup));
  assert.deepEqual(lookup.results.map(r => [r.kind, r.valid, r.matched]), [["ip", true, true], ["phone", true, true], ["id", true, true], ["ip", true, true]]);
  assert.match(String(lookup.results[0].fields.country), /United States|美国/i);
  assert.match(lookup.results[1].summary, /北京|Beijing/i);
  assert.match(lookup.results[2].summary, /朝阳/);
  assert.equal(lookup.results[3].fields.ipVersion, "IPv6");
  assert.match(lookup.results[3].fields.country, /United States/i);
  assert.equal(requests.filter(r => r.cdn && /^\/lookup\/[^/]+\.pack$/.test(r.path)).length, 4, "All lookup packs must load compressed from the CDN");
  console.log("Resource CDN: IPv4, IPv6, phone and administrative-code compressed lookups passed");
  await page.goto(app.base + "/tools/cyberchef/", { waitUntil: "networkidle2" });
  await page.waitForSelector(".cyberchef-stage iframe.is-loaded", { timeout: 60000 });
  const chef = page.frames().find(f => f.url().startsWith(cdn.base + prefix + "/cyberchef/"));
  assert(chef, "CyberChef must run on the CDN origin");
  await chef.waitForSelector("#input-text");
  console.log("Resource CDN: CyberChef ready handshake passed");
  assert.deepEqual(errors, []);
  await browser.close(); browser = null;
  await child("scripts/smoke-usability.mjs", { USABILITY_URL: app.base, USABILITY_FLOWS_ONLY: "1" });
  if (process.env.RESOURCE_FULL_AUDIT === "1") await child("scripts/layout-audit.mjs", { AUDIT_URL: app.base, AUDIT_VERBOSE: "1" });
  const wrong = requests.filter(r => !r.cdn && r.path.startsWith("/assets/") && !/\.worker-[\w-]+\.js$/.test(r.path));
  assert.deepEqual(wrong, [], "Only small Worker bridges may load from the app origin");
  assert(requests.some(r => r.cdn && r.path.endsWith(".wasm")), "WASM must load from the CDN");
  console.log(`Full resource CDN smoke passed: ${requests.filter(r=>r.cdn).length} CDN requests; Worker/WASM, CyberChef, image and clipboard; no large app-origin assets.`);
} finally {
  await browser?.close();
  await Promise.all([app.server, cdn.server].map(s => new Promise(r => { s.close(r); s.closeAllConnections(); })));
}
