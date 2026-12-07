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

import { finishSmokeCli, launchSmokeBrowser, prepareSmokePage, serveSmokeDist } from "./browser-smoke.mjs";
import { canvasWebpFrameData } from "./webp-directory-smoke.mjs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
const root = resolve(process.env.SMOKE_ROOT || "dist");
const offline = existsSync(resolve(root, "OFFLINE_MANIFEST.json"));
const server = offline ? null : await serveSmokeDist(root);
const entry = offline ? pathToFileURL(resolve(root, "index.html")).href : server.base + "/";

function webpChunk(fourcc, payload) {
  const chunk = Buffer.alloc(8 + payload.length + (payload.length & 1));
  chunk.write(fourcc, 0, 4);
  chunk.writeUInt32LE(payload.length, 4);
  chunk.set(payload, 8);
  return chunk;
}

function webpExif(make) {
  const value = Buffer.from(`${make}\0`);
  const tiff = Buffer.alloc(26 + value.length);
  tiff.set([0x49, 0x49, 0x2a, 0, 8, 0, 0, 0]);
  tiff.writeUInt16LE(1, 8);
  tiff.writeUInt16LE(0x010f, 10);
  tiff.writeUInt16LE(2, 12);
  tiff.writeUInt32LE(value.length, 14);
  tiff.writeUInt32LE(26, 18);
  tiff.set(value, 26);
  return webpChunk("EXIF", tiff);
}

let browser;
try {
  await mkdir("tmp/image-recovery-qa", { recursive: true });
  browser = await launchSmokeBrowser({ blockExternal: true });
  const page = await prepareSmokePage(browser);
  const tool = '[data-tool-id="image"]:not([hidden])';
  const scope = `${tool} .analysis-scope-panel`;
  const repairPanel = `${tool} .image-simple-repair-panel`;
  // Force repair to overlap the automatic scan timer. A background scan must
  // never abort an explicit repair when its worker takes longer than 120 ms.
  await page.evaluateOnNewDocument(() => {
    const BaseWorker = window.Worker;
    window.Worker = class extends BaseWorker {
      postMessage(message, ...options) {
        if (message.action === "repair") setTimeout(() => super.postMessage(message, ...options), 350);
        else super.postMessage(message, ...options);
      }
    };
    const create = URL.createObjectURL.bind(URL);
    const pendingDownloads = new Map();
    URL.createObjectURL = (blob) => {
      const url = create(blob);
      if (/^(?:application\/(?:json|octet-stream|ogg|vnd\.tcpdump\.pcap|x-pcapng)|image\/(?:jpeg|gif|webp|bmp|avif)|video\/mp4|audio\/flac)(?:;|$)/.test(blob.type)) pendingDownloads.set(url, blob);
      return url;
    };
    document.addEventListener("click", (event) => {
      const link = event.target.closest?.("a[download]");
      if (!link || !pendingDownloads.has(link.href)) return;
      window.__recoveryDownload = { filename: link.download, blob: pendingDownloads.get(link.href) };
      pendingDownloads.delete(link.href);
      event.preventDefault();
    }, true);
  });
  const errors=[], failed=[];
  page.on("pageerror",e=>errors.push(e.message));
  page.on("response",r=>{ if(r.status()>=400)failed.push(`${r.status()} ${r.url()}`); });
  await page.setViewport({ width: 1440, height: 1000 });
  await page.goto(`${entry}${offline ? "#image" : "tools/image-forensics/"}`,{waitUntil:"networkidle2"});
  await page.waitForSelector('[data-tool-id="image"] input[type=file]');
  await page.evaluate(()=>[...document.querySelectorAll('.language-switch button')].find(b=>b.textContent.trim()==="中文").click());
  const upload=async (huge=false)=>{
    await page.evaluate(async huge=>{
      const canvas=document.createElement("canvas");canvas.width=73;canvas.height=41;
      const ctx=canvas.getContext("2d");const image=ctx.createImageData(73,41);
      for(let y=0;y<41;y++)for(let x=0;x<73;x++){
        const i=(y*73+x)*4; image.data.set([x*3,y*5,(x+y)*2,255],i);
      }
      ctx.putImageData(image,0,0);
      const blob=await new Promise(r=>canvas.toBlob(r,"image/png"));
      const original=new Uint8Array(await blob.arrayBuffer());
      const bytes=original.slice();const view=new DataView(bytes.buffer);
      view.setUint32(16,huge?0xffffffff:73);view.setUint32(20,huge?0xffffffff:2);
      window.__recoveryExpected={bytes:Array.from(original),original:Array.from(bytes),pixels:Array.from(image.data)};
      const transfer=new DataTransfer();transfer.items.add(new File([bytes],huge?"both-dimensions-tampered.png":"height-hidden.png",{type:"image/png"}));
      const input=document.querySelector('[data-tool-id="image"] input[type=file]');input.files=transfer.files;input.dispatchEvent(new Event("change",{bubbles:true}));
    },huge);
    await page.waitForSelector('.image-review-section [data-severity="danger"]',{timeout:60000});
    await page.waitForFunction(()=>[...document.querySelectorAll('[data-tool-id="image"] button')].some(b=>b.textContent.trim()==="修复"&&!b.disabled));
  };
  const click=async text=>{
    await page.waitForFunction(text=>[...document.querySelectorAll('[data-tool-id="image"] button')].some(b=>b.textContent.trim()===text&&!b.disabled),{timeout:60000},text);
    await page.evaluate(text=>[...document.querySelectorAll('[data-tool-id="image"] button')].find(b=>b.textContent.trim()===text&&!b.disabled).click(),text);
  };
  const uploadImage = (name, bytes, type) => page.evaluate(({ selector, name, bytes, type }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(bytes)], name, { type }));
    const input = document.querySelector(`${selector} input[type=file]`);
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, { selector: tool, name, bytes, type });
  const checkBmpPreview = async (name, expectedHeight) => {
    await page.waitForFunction((name) => document.querySelector(".image-source-file strong")?.textContent === name, {}, name);
    await click("概览");
    await page.waitForFunction(() => document.querySelector(".image-simple-preview img")?.complete);
    const preview = await page.$eval(".image-simple-preview img", (img) => {
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const context = canvas.getContext("2d");
      context.drawImage(img, 0, 0);
      return { width: img.naturalWidth, height: img.naturalHeight, firstPixel: Array.from(context.getImageData(0, 0, 1, 1).data) };
    });
    assert.deepEqual(preview, { width: 2, height: expectedHeight, firstPixel: [255, 0, 0, 255] });
  };
  const readSummary = async () => {
    await page.waitForFunction((panel) => {
      const element = document.querySelector(panel);
      return element && !element.textContent.includes("IMAGE_HIDDEN_SCAN_PENDING");
    }, {}, scope);
    if (!await page.$eval(scope, (element) => element.open)) await page.click(`${scope} summary`);
    await click("导出分析摘要 JSON");
    return page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
  };
  const recordInCase = async () => {
    await page.click(".report-add-toggle");
    await page.waitForSelector(".reporter-note-content", { visible: true });
  };
  const closeCase = async () => {
    await page.click(".reporter-panel .ant-modal-close");
    await page.waitForSelector(".reporter-panel", { hidden: true });
  };
  const readDownload = () => page.evaluate(async () => {
    const { filename, blob } = window.__recoveryDownload;
    return { filename, type: blob.type, bytes: Array.from(new Uint8Array(await blob.arrayBuffer())) };
  });
  const verifyBoundary = async (format, filename, pixels, trailer) => {
    await page.waitForFunction((name) => document.querySelector(".image-source-file strong")?.textContent === name, {}, filename);
    const summary = await readSummary();
    const boundary = summary.findings.find(({ code }) => code === "IMAGE_CONTAINER_END");
    const end = `0x${pixels.length.toString(16).toUpperCase()}`;
    assert(boundary?.detail.includes(end));
    assert(summary.artifacts.some((artifact) => artifact.offset === pixels.length && artifact.size === trailer.length));

    await click("结构");
    await click(format);
    const table = `${tool} .image-simple-structure-panel ${format === "BMP" ? ".info-table" : ".responsive-data-table"}`;
    assert(await page.$$eval(table, (tables) => tables.length > 0 && tables.every((node) => node.scrollWidth <= node.clientWidth + 1)));
    await click("导出 JSON");
    const exported = await page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
    assert.equal(exported.source, filename);
    assert.equal(exported.data[format === "HEIF/AVIF" ? "heif" : format.toLowerCase()].logicalEnd, pixels.length);

    await click("隐藏数据");
    await click("下载尾部数据");
    const saved = await readDownload();
    assert.equal(saved.filename, `${filename}-trailer.bin`);
    assert.deepEqual(saved.bytes, trailer);
    return { data: exported.data, summary };
  };
  const verifyRecovered=async()=>{
    await click("修复");await click("恢复宽高 / 检查修复");
    try { await page.waitForFunction(()=>document.querySelector('.image-simple-repair-panel')?.innerText.includes("恢复尺寸 73 × 41"),{timeout:60000}); }
    catch (error) { await page.screenshot({path:resolve("tmp/image-recovery-qa/failure.png"),fullPage:true}); await writeFile("tmp/image-recovery-qa/failure.txt",await page.$eval("body",el=>el.innerText)); throw error; }
    await page.waitForFunction(()=>document.querySelector('.image-repair-preview-grid img')?.complete,{timeout:60000});
    const verification=await page.evaluate(async()=>{
      const img=document.querySelector('.image-repair-preview-grid img');
      const bytes=new Uint8Array(await (await fetch(img.src)).arrayBuffer());
      const canvas=document.createElement("canvas");canvas.width=img.naturalWidth;canvas.height=img.naturalHeight;
      canvas.getContext("2d").drawImage(img,0,0);
      const pixels=canvas.getContext("2d").getImageData(0,0,canvas.width,canvas.height).data;
      return {width:img.naturalWidth,height:img.naturalHeight,bytesMatch:bytes.length===window.__recoveryExpected.bytes.length&&bytes.every((b,i)=>b===window.__recoveryExpected.bytes[i]),pixelsMatch:pixels.length===window.__recoveryExpected.pixels.length&&pixels.every((p,i)=>p===window.__recoveryExpected.pixels[i])};
    });
    assert.deepEqual(verification,{width:73,height:41,bytesMatch:true,pixelsMatch:true});
  };
  console.log("Checking ordinary dimensions");
  await upload();
  const overview=await page.$eval('.image-review-section',el=>el.innerText);
  assert(overview.includes("PNG 校验失败"));assert(!overview.includes("CRC mismatch"));
  assert.equal(await page.$$eval('.image-review-summary button',els=>els.length),4);
  await page.screenshot({path:resolve("tmp/image-recovery-qa/overview-desktop.png"),fullPage:true});
  const originalSummary = await readSummary();
  assert(!originalSummary.findings.some(({ code }) => code === "IMAGE_PNG_DIMENSIONS_RECOVERED"));
  await verifyRecovered();
  const repairSummary = await readSummary();
  assert.deepEqual(repairSummary.source, originalSummary.source);
  assert.notEqual(repairSummary.run.runId, originalSummary.run.runId);
  assert(repairSummary.findings.some(({ code, detail }) => code === "IMAGE_PNG_DIMENSIONS_RECOVERED" && detail.includes("73 × 41")));
  assert(repairSummary.artifacts.some(({ kind, label }) => kind === "image-repair-copy" && label.startsWith("height-hidden-recovered-1.png")));
  const expected = await page.evaluate(() => window.__recoveryExpected);
  await recordInCase();
  assert.match(await page.$eval(".reporter-note-content", (element) => element.value), /Recovered 73 × 41/);
  await closeCase();
  await page.screenshot({path:resolve("tmp/image-recovery-qa/recovered-desktop.png"),fullPage:true});
  await page.setViewport({width:390,height:844});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),"recovery fits mobile viewport");
  await page.screenshot({path:resolve("tmp/image-recovery-qa/recovered-mobile.png"),fullPage:true});
  await page.setViewport({width:1440,height:1000});
  await click("分析此副本");
  await page.waitForFunction(()=>document.querySelector('.image-source-file')?.innerText.includes("recovered-1") && document.querySelector('.image-simple-preview img')?.naturalHeight === 41,{timeout:60000});
  const copySummary = await readSummary();
  assert.equal(copySummary.source[0].name, "height-hidden-recovered-1.png");
  assert.notEqual(copySummary.source[0].id, repairSummary.source[0].id);
  assert(!copySummary.findings.some(({ code }) => code === "IMAGE_PNG_DIMENSIONS_RECOVERED"));
  await recordInCase();
  await page.waitForFunction(() => document.querySelectorAll(".reporter-note-card").length === 2);
  await page.click('.reporter-toolbar button[aria-label="导出"]');
  await page.waitForSelector('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"]');
  await page.$$eval('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"]', (items) =>
    items.find((item) => item.textContent.trim() === "导出 Bundle JSON").click());
  await page.waitForFunction(() => window.__recoveryDownload?.filename.endsWith("-bundle.json"));
  const bundle = await page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
  const hash = (bytes) => createHash("sha256").update(Buffer.from(bytes)).digest("hex");
  assert.deepEqual(Object.fromEntries(bundle.evidenceFiles.map(({ name, sha256 }) => [name, sha256])), {
    "height-hidden.png": hash(expected.original),
    "height-hidden-recovered-1.png": hash(expected.bytes)
  });
  const recorded = bundle.analysisResults.find(({ result }) => result.run.runId === repairSummary.run.runId)?.result;
  assert(recorded, "Case bundle includes the PNG repair run");
  assert.equal(recorded.source[0].id, originalSummary.source[0].id);
  assert.equal(recorded.data.repair.dimensions.status, "recovered");
  assert(!JSON.stringify(recorded.data.repair).includes("data:image/"));
  await closeCase();
  console.log("Recovered copy can be analyzed as a complete image");
  console.log("Summary, case report and bundle preserve the original PNG and derived copy as separate evidence with verified SHA-256.");
  console.log("Checking oversized dimensions");
  await upload(true);await verifyRecovered();
  const jpegTrailer = [0x58, 0xff, 0xd9, 0x59];
  const jpeg = await page.evaluate(async (selector, trailer) => {
    const canvas = document.createElement("canvas");
    canvas.width = 30;
    canvas.height = 25;
    canvas.getContext("2d").fillRect(0, 0, 30, 25);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.85));
    const encoded = new Uint8Array(await blob.arrayBuffer());
    const content = Uint8Array.from([
      ...encoded.subarray(0, 2), 0xff, 0xe2, 0, 6, 0x42, 0xff, 0xd9, 0x44, ...encoded.subarray(2)
    ]);
    const inputs = new DataTransfer();
    inputs.items.add(new File([content, Uint8Array.from(trailer)], "with-trailer.jpg", { type: "image/jpeg" }));
    const input = document.querySelector(`${selector} input[type=file]`);
    input.files = inputs.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return Array.from(content);
  }, tool, jpegTrailer);
  await page.setViewport({ width: 320, height: 844 });
  await verifyBoundary("JPEG", "with-trailer.jpg", jpeg, jpegTrailer);
  await click("修复");
  await click("恢复宽高 / 检查修复");
  await page.waitForSelector(`${repairPanel} .image-repair-preview-grid img`);
  await click("下载修复图");
  const download = await readDownload();
  assert.equal(download.filename, "with-trailer-recovered-1.jpg");
  assert.equal(download.type, "image/jpeg");
  assert.deepEqual(download.bytes, jpeg);
  assert(await page.$eval(`${repairPanel} .table-scroll:has(.responsive-data-table)`, (element) => element.scrollWidth <= element.clientWidth + 1));
  const previewFigure = `${repairPanel} .image-repair-preview-grid figure`;
  await page.$eval(previewFigure, (figure) => figure.scrollIntoView({ block: "center" }));
  await page.click(previewFigure);
  await page.waitForSelector(".image-lightbox-download a", { visible: true });
  assert.equal(await page.$eval(".image-lightbox-download a", (link) => link.download), download.filename);
  await page.locator(".image-lightbox-modal .ant-modal-close").click();
  await page.waitForSelector(".image-lightbox-download a", { hidden: true });
  await page.focus(previewFigure);
  await page.keyboard.press("Enter");
  await page.waitForSelector(".image-lightbox-download a", { visible: true });
  await page.focus(".image-lightbox-download a");
  await page.keyboard.press("Escape");
  await page.waitForSelector(".image-lightbox-download a", { hidden: true });
  console.log("JPEG preview and download retain the same filename, MIME and bytes, with the repair table usable at 320 px.");
  const originalGif = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==", "base64");
  const gif = [...originalGif.subarray(0, 19), 0x21, 0xfe, 3, 0x41, 0x3b, 0x42, 0, ...originalGif.subarray(19)];
  const gifTrailer = [0x58, 0x3b, 0x59];
  await page.evaluate((selector, bytes, trailer) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(bytes), Uint8Array.from(trailer)], "with-trailer.gif", { type: "image/gif" }));
    const input = document.querySelector(`${selector} input[type=file]`);
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, tool, gif, gifTrailer);
  await verifyBoundary("GIF", "with-trailer.gif", gif, gifTrailer);
  await click("修复");
  await click("恢复宽高 / 检查修复");
  await page.waitForSelector(`${repairPanel} .image-repair-preview-grid img`);
  await click("下载修复图");
  assert.deepEqual(await readDownload(), { filename: "with-trailer-recovered-1.gif", type: "image/gif", bytes: gif });
  console.log("JPEG and GIF structure export, report, trailing bytes and repair downloads agree on the same boundary at 320 px.");

  const uploadWebp = (name, image, trailer = []) => page.evaluate(({ selector, name, image, trailer }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(image), Uint8Array.from(trailer)], name, { type: "image/webp" }));
    const input = document.querySelector(`${selector} input[type=file]`);
    input.files = transfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, { selector: tool, name, image: Array.from(image), trailer: Array.from(trailer) });
  const [blueWebp, redWebp] = await page.evaluate(async () => {
    const canvas = document.createElement("canvas");
    canvas.width = 30;
    canvas.height = 25;
    const context = canvas.getContext("2d");
    const frames = [];
    for (const color of ["steelblue", "salmon"]) {
      context.fillStyle = color;
      context.fillRect(0, 0, 30, 25);
      const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/webp", 0.85));
      frames.push(Array.from(new Uint8Array(await blob.arrayBuffer())));
    }
    return frames;
  });
  const outsideExif = Array.from(webpExif("Outside RIFF"));
  await uploadWebp("with-trailer.webp", blueWebp, outsideExif);
  const still = await verifyBoundary("WEBP", "with-trailer.webp", blueWebp, outsideExif);
  assert.deepEqual([still.data.webp.canvasWidth, still.data.webp.canvasHeight], [30, 25]);
  assert.equal(still.data.webp.hasExif, false);
  assert(!still.summary.findings.some(({ code }) => code === "image-exif"));
  await click("修复");
  await click("恢复宽高 / 检查修复");
  await page.waitForSelector(`${repairPanel} .image-repair-preview-grid img`);
  await click("下载修复图");
  assert.deepEqual(await readDownload(), { filename: "with-trailer-recovered-1.webp", type: "image/webp", bytes: blueWebp });

  const vp8x = webpChunk("VP8X", Buffer.from([0x0a, 0, 0, 0, 29, 0, 0, 24, 0, 0]));
  const anim = webpChunk("ANIM", Buffer.from([0, 0, 0, 0, 2, 0]));
  const makeFrame = (webp, duration, flag) => webpChunk("ANMF", Buffer.concat([
    Buffer.from([0, 0, 0, 0, 0, 0, 29, 0, 0, 24, 0, 0, duration, 0, 0, flag]),
    canvasWebpFrameData(Buffer.from(webp))
  ]));
  const animationBody = Buffer.concat([Buffer.from("WEBP"), vp8x, anim, makeFrame(blueWebp, 40, 0), makeFrame(redWebp, 90, 3), webpExif("Inside RIFF")]);
  const animationHeader = Buffer.alloc(8);
  animationHeader.write("RIFF");
  animationHeader.writeUInt32LE(animationBody.length, 4);
  const animation = Buffer.concat([animationHeader, animationBody]);
  await uploadWebp("animation.webp", animation, outsideExif);
  const animated = await verifyBoundary("WEBP", "animation.webp", animation, outsideExif);
  const { webp } = animated.data;
  assert.equal(webp.frameCount, 2);
  assert.equal(webp.durationMs, 130);
  assert.equal(webp.loopCount, 2);
  assert.deepEqual(webp.frames.map(({ durationMs, blend, disposeToBackground }) => [durationMs, blend, disposeToBackground]), [[40, true, false], [90, false, true]]);
  assert(animated.summary.summary.metrics.some(({ label, value }) => label === "WEBP animation frames" && value === "2"));
  await click("结构");
  await click("容器");
  await click("导出 JSON");
  const containerExport = await page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
  assert.equal(containerExport.data.metadata.Make, "Inside RIFF");
  console.log("WebP RIFF boundary, dimensions, exact repair, animation timing and bounded EXIF passed at 320 px.");

  const redRow = Buffer.from([0, 0, 255, 0, 0, 255, 0, 0]);
  const blueRow = Buffer.from([255, 0, 0, 255, 0, 0, 0, 0]);
  const coreBmp = Array.from(Buffer.concat([
    Buffer.from("424d32000000000000001a0000000c0000000200030001001800", "hex"),
    blueRow, blueRow, redRow
  ]));
  const bmpPrefix = Array.from(Buffer.from("prefix"));
  const bmpTrailer = [...bmpPrefix, ...coreBmp, ...Buffer.from("additional evidence")];
  await uploadImage("core-header.bmp", [...coreBmp, ...bmpTrailer], "image/bmp");
  await checkBmpPreview("core-header.bmp", 3);
  const core = await verifyBoundary("BMP", "core-header.bmp", coreBmp, bmpTrailer);
  assert.equal(core.data.bmp.dibHeaderType, "BITMAPCOREHEADER");
  assert.equal(core.data.bmp.rowStride, 8);
  assert.equal(core.data.bmp.topDown, false);
  const trailerRecord = core.summary.artifacts.find(({ label }) => label === "Trailer Binary");
  const embedded = core.summary.artifacts.find(({ label }) => label === "BMP");
  assert.deepEqual([trailerRecord.offset, trailerRecord.size], [coreBmp.length, bmpTrailer.length]);
  assert.deepEqual([embedded.offset, embedded.size, embedded.parentId], [coreBmp.length + bmpPrefix.length, coreBmp.length, trailerRecord.id]);
  const carvedOffset = `+0x${embedded.offset.toString(16).toUpperCase()}`;
  await page.locator(`${tool} .image-hidden-result[data-kind="file"] .image-hidden-result-action[aria-label$="${carvedOffset}"]`).click();
  const carvedBmp = await readDownload();
  assert.equal(carvedBmp.filename, "core-header-payload-2-file-56.bmp");
  assert.deepEqual(carvedBmp.bytes, coreBmp);
  await click("修复");
  await click("恢复宽高 / 检查修复");
  await page.waitForSelector(`${repairPanel} .image-repair-preview-grid img`);
  await click("下载修复图");
  assert.deepEqual(await readDownload(), { filename: "core-header-recovered-1.bmp", type: "image/bmp", bytes: coreBmp });

  const topDown = Buffer.alloc(54);
  topDown.write("BM");
  topDown.writeUInt32LE(70, 2);
  topDown.writeUInt32LE(54, 10);
  topDown.writeUInt32LE(40, 14);
  topDown.writeInt32LE(2, 18);
  topDown.writeInt32LE(-2, 22);
  topDown.writeUInt16LE(1, 26);
  topDown.writeUInt16LE(24, 28);
  const topDownBmp = Array.from(Buffer.concat([topDown, redRow, blueRow]));
  await uploadImage("top-down.bmp", topDownBmp, "image/bmp");
  await checkBmpPreview("top-down.bmp", 2);
  await click("结构");
  await click("BMP");
  assert.match(await page.$eval(`${tool} .image-simple-structure-panel`, (panel) => panel.innerText), /从上到下/);
  const invalidBmp = [...topDownBmp];
  invalidBmp[2] = 66; // Four of the bytes required for the last padded scanline fall outside the declared range.
  await uploadImage("undersized-bmp.bmp", [...invalidBmp, ...bmpTrailer], "image/bmp");
  await page.waitForFunction(() => document.querySelector(".image-source-file strong")?.textContent === "undersized-bmp.bmp");
  const invalid = await readSummary();
  assert(invalid.findings.some(({ code }) => code === "IMAGE_CONTAINER_END_UNRESOLVED"));
  assert(!invalid.artifacts.some(({ offset }) => offset === 66));
  console.log("BMP core and top-down pixel previews, padded rows, exact repair and unresolved declared size passed at 320 px.");

  const tiff = Buffer.alloc(10 + 30 * 12 + 4);
  tiff.write("MM");
  tiff.writeUInt16BE(42, 2);
  tiff.writeUInt32BE(8, 4);
  tiff.writeUInt16BE(30, 8);
  const directoryFields = [
    [256, 1, 240], [257, 1, 192], [270, 2, 0xffffffff],
    ...Array.from({ length: 27 }, (_, index) => [50000 + index, 1, index])
  ];
  for (const [index, [tag, count, value]] of directoryFields.entries()) {
    const offset = 10 + index * 12;
    tiff.writeUInt16BE(tag, offset);
    tiff.writeUInt16BE(4, offset + 2);
    tiff.writeUInt32BE(count, offset + 4);
    tiff.writeUInt32BE(value, offset + 8);
  }
  await uploadImage("bounded-directory.tiff", Array.from(tiff), "image/tiff");
  await page.waitForFunction(() => document.querySelector(".image-source-file strong")?.textContent === "bounded-directory.tiff");
  const tiffSummary = await readSummary();
  assert(tiffSummary.findings.some(({ title }) => title === "TIFF value offset out of range"));
  assert(tiffSummary.summary.metrics.some(({ label, value }) => label === "Declared dimensions (unverified)" && value === "240 × 192"));
  await click("结构");
  await click("TIFF");
  const tiffPanel = `${tool} .image-simple-structure-panel`;
  const tiffTable = `${tiffPanel} .responsive-data-table`;
  assert.match(await page.$eval(tiffPanel, (panel) => panel.innerText), /240 × 192/);
  assert.match(await page.$eval(tiffPanel, (panel) => panel.innerText), /数值范围越界/);
  assert.equal(await page.$$eval(`${tiffTable} tbody tr`, (rows) => rows.length), 24);
  assert(await page.$eval(tiffTable, (table) => table.scrollWidth <= table.clientWidth + 1));
  await page.click(`${tiffPanel} .tiff-directory-pagination .image-result-pages > button:last-child`);
  await page.waitForFunction((selector) => document.querySelectorAll(selector).length === 6, {}, `${tiffTable} tbody tr`);
  await click("导出 JSON");
  const exportedTiff = await page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
  assert.equal(exportedTiff.data.tiff.entries.length, 30);
  assert.deepEqual(exportedTiff.data.tiff.entries[2], { tag: 270, tagName: "ImageDescription", type: "LONG", count: 2, value: null, issue: "out-of-range" });
  console.log("Full trailer and embedded BMP have independent downloads and related report records. TIFF retains valid fields, paginates and exports at 320 px.");

  // A 16 × 12 solid-color image produced with libavif.
  const avif = Array.from(Buffer.from(
    "AAAAIGZ0eXBhdmlmAAAAAGF2aWZtaWYxbWlhZk1BMUEAAADrbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAcGljdAAAAAAAAAAAAAAAAAAAAAAOcGl0bQAAAAAAAQAAAB5pbG9jAAAAAEQAAAEAAQAAAAEAAAETAAAAJwAAAChpaW5mAAAAAAABAAAAGmluZmUCAAAAAAEAAGF2MDFDb2xvcgAAAABqaXBycAAAAEtpcGNvAAAAFGlzcGUAAAAAAAAAEAAAAAwAAAAQcGl4aQAAAAADCAgIAAAADGF2MUOBIAAAAAAAE2NvbHJuY2x4AAEADQAGgAAAABdpcG1hAAAAAAAAAAEAAQQBAoMEAAAAL21kYXQSAAoIOAz+2kBDQaQyGRXCYyShRRRfKAAAADrZbmZiS1SrZVwGjoY=",
    "base64"
  ));
  const avifSuffix = Array.from(Buffer.from("appended text"));
  await uploadImage("image-with-tail.bin", [...avif, ...avifSuffix], "application/octet-stream");
  await page.waitForFunction(() => document.querySelector(".image-source-file strong")?.textContent === "image-with-tail.bin");
  await click("概览");
  await page.waitForFunction(() => document.querySelector(".image-simple-preview img")?.naturalWidth === 16);
  const avifResult = await verifyBoundary("HEIF/AVIF", "image-with-tail.bin", avif, avifSuffix);
  assert.deepEqual(avifResult.data.heif.boxes.map(({ type }) => type), ["ftyp", "meta", "mdat"]);
  const properties = avifResult.data.heif.nestedBoxes.find(({ type }) => type === "ipco");
  const dimensions = avifResult.data.heif.nestedBoxes.find(({ type }) => type === "ispe");
  assert.equal(dimensions.parentOffset, properties.offset);
  await click("修复");
  await click("恢复宽高 / 检查修复");
  await page.waitForSelector(`${repairPanel} .image-repair-preview-grid img`);
  await click("下载修复图");
  assert.deepEqual(await readDownload(), { filename: "image-with-tail-recovered-1.avif", type: "image/avif", bytes: avif });

  const verifyTruncatedMedia = async (name) => {
    await page.waitForFunction((name) => document.querySelector(".image-source-file strong")?.textContent === name, { timeout: 60000 }, name);
    const summary = await readSummary();
    assert(summary.findings.some(({ code }) => code === "IMAGE_CONTAINER_END_UNRESOLVED"));
    assert(summary.findings.some(({ title }) => title === "HEIF box truncated"));
    assert(!summary.artifacts.some(({ label }) => label.startsWith("Trailer")));
    await click("结构");
    await click("HEIF/AVIF");
    assert.match(await page.$eval(`${tiffPanel} .heif-box-directory .analysis-text-warn`, (notice) => notice.textContent),
      /块超出可读取范围.*mdat/);
    await click("修复");
    await click("恢复宽高 / 检查修复");
    await page.waitForFunction(() => document.querySelector('[data-tool-id="image"]')?.innerText.includes("未生成修复副本。"));
    assert(!await page.$(`${repairPanel} .image-repair-preview-grid img`));
  };
  await uploadImage("truncated.avif", avif.slice(0, -12), "image/avif");
  await verifyTruncatedMedia("truncated.avif");
  if (process.env.SMOKE_TRUNCATED_HEIC) {
    const sample = resolve(process.env.SMOKE_TRUNCATED_HEIC);
    await (await page.$(`${tool} input[type=file]`)).uploadFile(sample);
    await verifyTruncatedMedia(basename(sample));
  }
  console.log("AVIF MIME and exact recovery, and suppressed trailer and repair for truncated media passed at 320 px.");

  const mediaSamples = [
    { path: process.env.SMOKE_MP4_FIXTURE, ext: "mp4", label: "MP4 / ISO BMFF", truncate: 50, issue: /无法核对.*mdat 盒/, finding: "ISO BMFF boundary unresolved" },
    { path: process.env.SMOKE_OGG_FIXTURE, ext: "ogg", label: "Ogg", truncate: 7, issue: /Ogg 页体被截断/, finding: "Ogg boundary unresolved" },
    { path: process.env.SMOKE_FLAC_FIXTURE, ext: "flac", label: "FLAC", truncate: 5, issue: /FLAC 帧被截断/, finding: "FLAC boundary unresolved" }
  ].filter(({ path }) => path);
  const captureSamples = [
    { path: process.env.SMOKE_PCAP_FIXTURE, label: "PCAP", ext: "pcap", issue: "有包记录的包体被截断。" },
    { path: process.env.SMOKE_PCAPNG_FIXTURE, label: "PCAPNG", ext: "pcapng", issue: "有 PCAPNG 块被截断。" }
  ].filter(({ path }) => path);
  if (mediaSamples.length || captureSamples.length) {
    const prefix = Buffer.alloc(31);
    const suffix = Buffer.from("appended media evidence");
    const binary = '[data-tool-id="binary"]:not([hidden])';
    const binaryScope = `${binary} .analysis-scope-panel`;
    const objectRow = `${binary} .binary-embedded-panel tbody tr`;
    await page.goto(`${entry}#binary`, { waitUntil: "networkidle2" });
    await page.waitForSelector(`${binary} input[type=file]`);
    await page.evaluate(() => [...document.querySelectorAll(".language-switch button")].find((button) => button.textContent.trim() === "中文").click());
    const binaryClick = async (region, title) => {
      await page.waitForFunction(({ region, title }) => [...document.querySelectorAll(`${region} button`)]
        .some((button) => !button.disabled && button.textContent.trim() === title), {}, { region, title });
      await page.evaluate(({ region, title }) => [...document.querySelectorAll(`${region} button`)]
        .find((button) => !button.disabled && button.textContent.trim() === title).click(), { region, title });
    };
    const inspectBinary = async (name, data) => {
      await page.evaluate(({ binary, name, data }) => {
        const transfer = new DataTransfer();
        transfer.items.add(new File([Uint8Array.from(data)], name));
        const input = document.querySelector(`${binary} input[type=file]`);
        input.files = transfer.files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }, { binary, name, data: Array.from(data) });
      await page.waitForFunction(({ binary, name }) => document.querySelector(`${binary} .binary-source-panel strong`)?.textContent === name &&
        document.querySelector(`${binary} .binary-page-tabs`), {}, { binary, name });
      await page.waitForFunction(({ binaryScope, name }) => document.querySelector(binaryScope)?.textContent.includes(name), {}, { binaryScope, name });
      if (!await page.$eval(binaryScope, (element) => element.open)) await page.click(`${binaryScope} summary`);
      await binaryClick(binaryScope, "导出分析摘要 JSON");
      return page.evaluate(async () => JSON.parse(await window.__recoveryDownload.blob.text()));
    };
    const downloadMedia = async (label) => {
      await page.evaluate(({ selector, label }) => [...document.querySelectorAll(selector)]
        .find((row) => row.textContent.includes(label)).querySelector("button").click(), { selector: objectRow, label });
      return readDownload();
    };

    for (const { path, ext, label, truncate, issue, finding } of mediaSamples) {
      const original = await readFile(resolve(path));
      const partial = original.subarray(0, original.length - truncate);
      const wrapped = await inspectBinary(`${ext}-in-wrapper.bin`, Buffer.concat([prefix, original, suffix]));
      const media = wrapped.artifacts.find((artifact) => artifact.label === label);
      assert.deepEqual([media.offset, media.size, media.confidence], [prefix.length, original.length, "medium"]);
      await binaryClick(`${binary} .binary-page-tabs`, "嵌入对象");
      assert.deepEqual((await downloadMedia(label)).bytes, Array.from(original));

      const truncated = await inspectBinary(`partial-${ext}-in-wrapper.bin`, Buffer.concat([prefix, partial]));
      const candidate = truncated.artifacts.find((artifact) => artifact.label === label);
      assert.deepEqual([candidate.offset, candidate.size, candidate.confidence], [prefix.length, partial.length, "low"]);
      await binaryClick(`${binary} .binary-page-tabs`, "嵌入对象");
      assert.match(await page.$eval(`${binary} .binary-embedded-panel`, (panel) => panel.innerText), issue);
      assert.deepEqual((await downloadMedia(label)).bytes, Array.from(partial));

      const direct = await inspectBinary(`with-tail.${ext}`, Buffer.concat([original, suffix]));
      const trailer = direct.artifacts.find(({ kind }) => kind === "file-trailer");
      assert.deepEqual([trailer.offset, trailer.size], [original.length, suffix.length]);
      await binaryClick(`${binary} .binary-page-tabs`, "嵌入对象");
      await binaryClick(`${binary} .binary-trailer-panel`, "下载");
      assert.deepEqual((await readDownload()).bytes, Array.from(suffix));
      const directTruncated = await inspectBinary(`truncated.${ext}`, partial);
      assert(directTruncated.findings.some(({ title }) => title === finding));
      assert(!directTruncated.artifacts.some(({ kind }) => kind === "file-trailer"));
      if (ext === "ogg") {
        const corrupt = Buffer.from(original);
        corrupt[corrupt.length - 1] ^= 1;
        const damaged = await inspectBinary("damaged.ogg", corrupt);
        assert(damaged.findings.some(({ title, detail }) => title === finding && detail.includes("checksum")));
        await binaryClick(`${binary} .binary-page-tabs`, "结构");
        assert.match(await page.$eval(`${binary} .binary-structure-panel`, (panel) => panel.innerText), /Ogg CRC 错误\s+1/);
      }
      if (ext === "flac") {
        const adjacent = await inspectBinary("adjacent-flac.bin", Buffer.concat([prefix, original, original, suffix]));
        const audio = adjacent.artifacts.filter((artifact) => artifact.label === "FLAC");
        assert.deepEqual(audio.map(({ offset, size, parentId }) => [offset, size, parentId]), [
          [prefix.length, original.length, undefined], [prefix.length + original.length, original.length, undefined]
        ]);
        const corrupt = Buffer.from(original);
        corrupt[corrupt.length - 1] ^= 1;
        const damaged = await inspectBinary("damaged.flac", corrupt);
        assert(damaged.findings.some(({ title, detail }) => title === finding && detail.includes("footer checksum")));
        await binaryClick(`${binary} .binary-page-tabs`, "结构");
        assert.match(await page.$eval(`${binary} .binary-structure-panel`, (panel) => panel.innerText), /已验证的 FLAC 帧/);
      }
      console.log(`Binary ${label} extraction retains partial media bytes, reports lower confidence and exports complete trailers at 320 px.`);
    }

    for (const { path, label, ext, issue } of captureSamples) {
      const original = await readFile(resolve(path));
      const partial = original.subarray(0, -3);
      for (const [sample, confidence] of [[original, "medium"], [partial, "low"]]) {
        const wrapped = await inspectBinary(`${ext}-${confidence}-in-wrapper.bin`, Buffer.concat([prefix, sample]));
        const candidate = wrapped.artifacts.find((artifact) => artifact.label === label);
        assert.deepEqual([candidate.offset, candidate.size, candidate.confidence], [prefix.length, sample.length, confidence]);
        await binaryClick(`${binary} .binary-page-tabs`, "嵌入对象");
        if (confidence === "low") {
          assert((await page.$eval(`${binary} .binary-embedded-panel`, (panel) => panel.innerText)).includes(issue));
        }
        assert.deepEqual((await downloadMedia(label)).bytes, Array.from(sample));
      }
      const direct = await inspectBinary(`truncated.${ext}`, partial);
      assert(direct.findings.some(({ title }) => title === "Capture boundary unresolved"));
      assert(!direct.artifacts.some(({ kind }) => kind === "file-trailer"));
      await binaryClick(`${binary} .binary-page-tabs`, "结构");
      const structure = await page.$$eval(`${binary} .binary-structure-panel .info-table tr`, (rows) =>
        Object.fromEntries(rows.map((row) => Array.from(row.cells, (cell) => cell.textContent))));
      assert(Number(structure["完整包记录数"]) > 0);
      assert(Number(structure["已核对的抓包字节数"]) < partial.length);
      assert.equal(structure["可保留的抓包字节数"], String(partial.length));
      console.log(`Binary ${label} reports and downloads match available bytes at 320 px.`);
    }
  }

  await page.setViewport({ width: 1440, height: 1000 });
  console.log("Checking Chinese navigation");
  await page.goto(`${entry}#chinese`,{waitUntil:"networkidle2"});
  await page.waitForSelector('[data-tool-id="chinese"] textarea:not([readonly])');
  assert.equal(await page.$eval('[data-tool-id="chinese"]',el=>el.hidden),false);
  await page.$eval('.chinese-converter textarea:not([readonly])',(el)=>{
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(el,'头发与发展，后台与皇后。');el.dispatchEvent(new Event('input',{bubbles:true}));
  });
  await page.focus('.chinese-converter textarea');
  await page.keyboard.down('Control');await page.keyboard.down('Shift');await page.keyboard.press('Enter');await page.keyboard.up('Shift');await page.keyboard.up('Control');
  await page.waitForFunction(()=>document.querySelector('.chinese-converter textarea[readonly]')?.value==='頭髮與發展，後臺與皇后。',{timeout:60000});
  await page.evaluate(()=>[...document.querySelectorAll('.language-switch button')].find(b=>b.textContent.trim()==="中文").click());
  await page.evaluate(()=>{if(document.querySelector('.sidebar-collapsed'))document.querySelector('.top-menu-toggle').click();});
  await page.waitForSelector('.tool-nav [aria-current="page"]');
  await page.$eval('.tool-nav [aria-current="page"]',el=>el.scrollIntoView({block:"center"}));
  await page.screenshot({path:resolve("tmp/image-recovery-qa/chinese-sidebar.png"),fullPage:true});
  await page.goto(`${entry}#codec`,{waitUntil:"networkidle2"});
  await page.waitForSelector('[data-tool-id="codec"] .codec-simple-panel');
  assert.equal(await page.$$eval('[data-tool-id="codec"] .chinese-converter',els=>els.length),0);
  assert.deepEqual(errors,[]);assert.deepEqual(failed,[]);
  console.log("Image recovery browser regression passed: Chinese severity, cropped and oversized IHDR, exact original PNG bytes and pixels, mobile layout, dedicated Chinese sidebar tool and offline keyboard conversion.");
} finally { await browser?.close(); if (server) await server.close(); }
await finishSmokeCli(0);
