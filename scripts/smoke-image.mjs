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

import { chooseSelectOption, clickLabel, finishSmokeCli, launchSmokeBrowser, prepareSmokePage, serveSmokeDist } from "./browser-smoke.mjs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import { zipSync, strToU8 } from "fflate";

const tool = '[data-tool-id="image"]:not([hidden])';
const hiddenPanel = `${tool} .image-simple-hidden-panel`;
const channelPanel = `${tool} .image-simple-channels-panel`;

async function verifyBlobLifecycle(page) {
  // A small PNG padded above 4 MiB exercises the original blob preview path.
  await page.waitForSelector('[data-tool-id="image"] input[type=file]');
  await page.evaluate(async () => {
    const canvas = document.createElement("canvas");
    canvas.width = 16;
    canvas.height = 16;
    canvas.getContext("2d").fillRect(0, 0, 16, 16);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve));
    const bytes = new Uint8Array(4 * 1024 * 1024 + 1024);
    bytes.set(new Uint8Array(await blob.arrayBuffer()));
    const transfer = new DataTransfer();
    transfer.items.add(new File([bytes], "blob-regression.png", { type: "image/png" }));
    const input = document.querySelector('[data-tool-id="image"] input[type=file]');
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await page.waitForFunction(() => [...document.images].some((image) => image.src.startsWith("blob:")), { timeout: 60000 });
  const url = await page.evaluate(() => [...document.images].find((image) => image.src.startsWith("blob:")).src);
  const readable = () => page.evaluate(async (url) => {
    try { return (await fetch(url)).ok; } catch { return false; }
  }, url);
  assert.equal(await readable(), true, "original blob preview must be readable");
  await page.evaluate(() => [...document.querySelectorAll(".language-switch button")].find((button) => button.textContent.trim() === "中文").click());
  await page.waitForFunction(() => document.documentElement.lang.startsWith("zh"));
  assert.equal(await readable(), true, "language changes must preserve the active blob preview");
  await page.evaluate(() => [...document.querySelectorAll('[data-tool-id="image"] button')].find((button) => button.textContent.trim() === "清空").click());
  assert.equal(await readable(), false, "clearing must release the blob preview");
  console.log("Image blob lifecycle passed: upload, language change, clear.");
}

async function uploadNativeFixture(page, { width, height, payload, streamOffset, marker }) {
  return page.evaluate(async ({ width, height, payload, streamOffset, marker, tool }) => {
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d");
    const pixels = context.createImageData(width, height);
    pixels.data.fill(192);
    for (let index = 3; index < pixels.data.length; index += 4) pixels.data[index] = 255;
    const writeBits = (bytes, channel, start) => bytes.forEach((byte, index) => {
      for (let bit = 0; bit < 8; bit += 1) {
        pixels.data[((start + index) * 8 + bit) * 4 + channel] |= (byte >> (7 - bit)) & 1;
      }
    });
    writeBits(payload, 0, streamOffset);
    writeBits(new TextEncoder().encode(marker), 1, 0);
    context.putImageData(pixels, 0, 0);
    const png = await new Promise((resolve) => canvas.toBlob(resolve));
    const transfer = new DataTransfer();
    transfer.items.add(new File([png, Uint8Array.from(payload)], "native-bits.png", { type: "image/png" }));
    const input = document.querySelector(`${tool} input[type=file]`);
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return png.size;
  }, { width, height, payload, streamOffset, marker, tool });
}

async function verifyNativeScan(page) {
  const payload = Array.from(zipSync({ "sample.txt": strToU8("Forensics++ image smoke test") }));
  const marker = "CTF local image scope fixture marker";
  await page.setViewport({ width: 320, height: 860 });
  await page.waitForSelector(`${tool} input[type=file]`);
  const trailerOffset = await uploadNativeFixture(page, { width: 1400, height: 1000, payload, marker, streamOffset: 16 });
  await page.waitForSelector(`${tool} .image-viewer-img`);
  await clickLabel(page, tool, "Hidden data");
  const scope = await page.waitForSelector(`${hiddenPanel} .image-pixel-scope`);
  assert.equal(await scope.evaluate((node) => node.textContent), "Top-left 1400 × 714 pixels at native size. Full image 1400 × 1000.");
  await page.locator(`${hiddenPanel} .image-hidden-directory input[type=search]`).fill(marker);
  await page.waitForFunction((panel) => Boolean(document.querySelector(`${panel} .image-hidden-result[data-kind=lsb]`)), {}, hiddenPanel);
  await page.locator(`${hiddenPanel} .image-hidden-result[data-kind=lsb] .image-hidden-result-title`).click();
  await page.waitForSelector('.image-hidden-modal textarea', { visible: true });
  assert.match(await page.$eval('.image-hidden-modal textarea', node => node.value), new RegExp(marker));
  await page.locator('.image-hidden-modal .ant-modal-close').click();
  await page.waitForSelector('.image-hidden-modal', { hidden: true });
  await page.$eval(`${hiddenPanel} .image-hidden-directory input[type=search]`, input => { input.focus(); input.select(); });
  await page.keyboard.press('Backspace');
  await chooseSelectOption(page, `${hiddenPanel} .image-hidden-directory .app-select`, 'Extracted Payloads');
  await page.waitForFunction((panel) => document.querySelector(`${panel} .image-hidden-result[data-kind=file]`), {}, hiddenPanel);
  console.log("Native hidden-data scope and readable text verified.");

  await page.evaluate(() => {
    const createObjectURL = URL.createObjectURL.bind(URL);
    const blobs = new Map();
    URL.createObjectURL = (blob) => {
      const url = createObjectURL(blob);
      if (blob.type === "application/zip" || blob.type.startsWith("application/json")) blobs.set(url, blob);
      return url;
    };
    document.addEventListener("click", (event) => {
      const link = event.target.closest?.("a[download]");
      if (!link || !blobs.has(link.href)) return;
      window.imageSmokeDownload = { name: link.download, blob: blobs.get(link.href) };
      blobs.delete(link.href);
      event.preventDefault();
    }, true);
  });

  for (const [source, offset, filenameOffset] of [
    ["Container trailer", `Original file +0x${trailerOffset.toString(16).toUpperCase()}`, `file-${trailerOffset}`],
    ["LSB byte stream (R bit 0 MSB)", "LSB stream +0x10", "lsb-16"]
  ]) {
    const row = await page.evaluateHandle((panel, source) => [...document.querySelectorAll(`${panel} .image-hidden-result[data-kind=file]`)]
      .find((item) => item.querySelector('.image-hidden-origin span')?.textContent === source), hiddenPanel, source);
    assert(row.asElement(), `Missing payload from ${source}`);
    assert.equal(await row.evaluate((node) => node.querySelector('.image-hidden-origin code').textContent), offset);
    await (await row.asElement().$(".image-hidden-result-action")).click();
    const download = await page.evaluate(async () => ({ name: window.imageSmokeDownload.name, bytes: Array.from(new Uint8Array(await window.imageSmokeDownload.blob.arrayBuffer())) }));
    assert(download.name.endsWith(`-${filenameOffset}.zip`), download.name);
    assert.equal(download.bytes.length, payload.length, download.name);
    assert(Buffer.from(download.bytes).equals(Buffer.from(payload)), download.name);
    await row.dispose();
  }
  console.log("Original-file and LSB ZIP downloads verified.");

  const summaryPanel = `${tool} .analysis-scope-panel`;
  const summary = async () => {
    if (!await page.$eval(summaryPanel, (node) => node.open)) await page.click(`${summaryPanel} summary`);
    await clickLabel(page, summaryPanel, "Export analysis summary JSON");
    return page.evaluate(async () => JSON.parse(await window.imageSmokeDownload.blob.text()));
  };
  const result = await summary();
  assert(result.limitations.some(({ code }) => code === "IMAGE_PIXEL_SCOPE"));
  const trailer = result.artifacts.find(({ label }) => label === "Trailer ZIP");
  const derived = result.artifacts.find(({ label }) => label === "LSB R bit 0 MSB ZIP");
  assert.equal(trailer.offset, trailerOffset);
  assert.equal(derived.streamOffset, 16);
  assert.equal(derived.offset, undefined);
  console.log("Analysis summary offsets verified.");

  await clickLabel(page, tool, "Channels");
  assert.match(await page.$eval(channelPanel, (node) => node.textContent), /Generate channels to inspect/);
  await clickLabel(page, channelPanel, "Generate channels");
  await page.waitForFunction((panel) => document.querySelector(`${panel} .image-channel-grid img`)?.naturalWidth > 0, {}, channelPanel);
  assert.deepEqual(await page.$eval(`${channelPanel} .image-channel-grid img`, (node) => [node.naturalWidth, node.naturalHeight]), [1400, 157]);
  await clickLabel(page, tool, "Hidden data");
  assert.equal((await summary()).run.runId, result.run.runId);
  assert(await page.$eval(`${hiddenPanel} .image-hidden-results`, (node) => node.scrollWidth <= node.clientWidth + 1));
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));

  await uploadNativeFixture(page, { width: 9000, height: 20, payload, marker, streamOffset: 1000 });
  await page.waitForFunction((tool) => document.querySelector(`${tool} .image-viewer-img`)?.naturalWidth === 9000, {}, tool);
  await clickLabel(page, tool, "Hidden data");
  await page.waitForFunction((panel) => document.querySelector(`${panel} .image-pixel-scope`)?.textContent.includes("9000 × 20"), {}, hiddenPanel);
  const wide = await summary();
  assert.notEqual(wide.run.runId, result.run.runId);
  assert(wide.artifacts.some(({ label, streamOffset }) => label === "LSB R bit 0 MSB ZIP" && streamOffset === 1000));
  assert(!wide.artifacts.some(({ streamOffset }) => streamOffset === 16));
  console.log("Native image scan passed: text and ZIP extraction, independent offsets, exact download bytes, 320 px layout, original-sized channels, same-name replacement and a ZIP crossing a native tile boundary.");
}

const offlineRoot = process.env.OFFLINE_ROOT;
const server = offlineRoot ? null : await serveSmokeDist(resolve("dist"));
let browser;
try {
  browser = await launchSmokeBrowser({ blockExternal: true });
  const entry = offlineRoot ? `${pathToFileURL(resolve(offlineRoot, "index.html")).href}#image` : `${server.base}/tools/image-forensics/`;
  const nativePage = await prepareSmokePage(browser);
  nativePage.setDefaultTimeout(15_000);
  const errors = [];
  nativePage.on("pageerror", (error) => errors.push(error.message));
  await nativePage.goto(entry);
  await verifyNativeScan(nativePage);
  await nativePage.close();
  if (!offlineRoot) {
    const lifecyclePage = await prepareSmokePage(browser);
    lifecyclePage.on("pageerror", (error) => errors.push(error.message));
    await lifecyclePage.goto(entry);
    await verifyBlobLifecycle(lifecyclePage);
    await lifecyclePage.close();
  }
  assert.deepEqual(errors, [], "image analysis must not raise uncaught errors");
} finally {
  await browser?.close();
  await server?.close();
}
await finishSmokeCli(0);
