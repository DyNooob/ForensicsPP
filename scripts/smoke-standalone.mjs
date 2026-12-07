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

//
// Standalone (file://) hash-route smoke test for Forensics++.
// Verifies that the single-file build still opens tools via legacy hash
// routes (#evtx, #sqlite, ...) with no dependency on a server rewrite.
import { clickLabel, finishSmokeCli, launchSmokeBrowser, prepareSmokePage, waitForSmokeTool } from "./browser-smoke.mjs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { SLUG_TO_TOOL } from "../src/seo/toolRoutes.mjs";
const distHtml = resolve(process.env.OFFLINE_ROOT || "dist", "index.html");
const FILE_URL = pathToFileURL(distHtml).href;
const cyberChef = JSON.parse(await readFile(new URL("../src/config/cyberchef.json", import.meta.url), "utf8"));

let browser, page;
let pass = 0, fail = 0;
const fails = [];
const check = (passed, message) => {
  if (passed) {
    pass++;
  } else {
    fail++;
    fails.push(message);
    console.error("  ✗ " + message);
  }
};

try {
  browser = await launchSmokeBrowser({ blockExternal: true });
  page = await prepareSmokePage(browser);
  const openTool = async (id) => {
    await page.goto(FILE_URL + "#" + id, { waitUntil: "networkidle0", timeout: 30_000 });
    await waitForSmokeTool(page, id);
  };

  // Use the canonical ids from the registry rather than guessing offline hashes.
  for (const slug of [
    "evtx-viewer",
    "sqlite-forensics",
    "pcap-analyzer",
    "firmware-analyzer",
    "apk-signature-analyzer",
    "image-forensics",
  ]) {
    const id = SLUG_TO_TOOL[slug];
    await openTool(id);
    const active = await page.$(`[data-tool-id="${id}"]:not([hidden])`);
    check(!!active, `file:// #${id} opens its active tool`);
    check(!!active && !(await active.$(".tool-error-state")), `file:// #${id} renders without an initialization error`);
    const hash = await page.evaluate(() => location.hash);
    check(hash === "#" + id, `file:// #${id} hash stable (got ${hash})`);
  }

  check(await page.evaluate(() => location.protocol === "file:"), "standalone runs as file:// protocol");

  await openTool("cyberchef");
  const chef = await page.waitForSelector(".cyberchef-stage iframe.is-loaded");
  const chefFrame = await chef.contentFrame();
  check(await chefFrame?.title() === "CyberChef", "file:// embeds the bundled CyberChef document");
  check(chefFrame?.url() === new URL(cyberChef.entry, FILE_URL).href, "file:// CyberChef resolves beside the app entry");

  // Exercise real Blob workers and embedded WASM directly under file://.
  await openTool("hash");
  await page.waitForSelector('[data-tool-id="hash"] .hash-simple-input-panel');
  await clickLabel(page, '[data-tool-id="hash"]', "Load sample");
  await clickLabel(page, '[data-tool-id="hash"]', "Calculate");
  await page.waitForFunction(() => document.querySelector('[data-tool-id="hash"]')?.textContent.includes("d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"));
  check(true, "inlined build runs a hash Worker under file://");
  await openTool("sqlite");
  const fileInput = await page.waitForSelector('[data-tool-id="sqlite"] input[type="file"]');
  await fileInput.uploadFile(resolve("tests/fixtures/sqlite-deleted-record.sqlite"));
  await page.waitForSelector(".sqlite-browser-grid.has-sqlite");
  check(true, "inlined build loads SQLite and its WASM under file://");
} catch (error) {
  console.error("Standalone runtime URL:", page?.url() ?? FILE_URL);
  const text = await page?.$eval("#root", el => el.innerText.slice(-2500)).catch(() => undefined);
  if (text) console.error(text);
  check(false, error instanceof Error ? error.message : String(error));
} finally {
  try {
    await browser?.close();
  } catch (error) {
    check(false, `Could not close the standalone browser: ${error}`);
  }
}

console.log(`\n=== STANDALONE RESULT: ${pass} passed, ${fail} failed ===`);
if (fail) console.error("FAILURES:\n" + fails.map(message => " - " + message).join("\n"));
await finishSmokeCli(fail ? 1 : 0);
