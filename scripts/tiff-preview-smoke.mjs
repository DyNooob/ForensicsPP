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

import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { chooseSelectOption, clickLabel, waitForSmokeTool } from './browser-smoke.mjs';

function previewTiff(grayscale = [10, 20, 80, 254]) {
  const canvas = deflateSync(Buffer.alloc(640 * 512, 31));
  const bytes = Buffer.alloc(1640 + canvas.length);
  bytes.write('II');
  bytes.writeUInt16LE(42, 2);
  bytes.writeUInt32LE(8, 4);
  const rgb = Buffer.of(33, 115, 163, 130, 77, 23, 150, 25, 200);
  const gray = deflateSync(Buffer.from(grayscale));
  const writePage = ({ offset, width, height, data, position, next, compression, orientation, color }) => {
    const tags = [
      [256, 4, width], [257, 4, height], [258, 3, color ? 780 : 8, color ? 3 : 1], [259, 3, compression],
      [262, 3, color ? 2 : 1], [273, 4, position], [274, 3, orientation], [277, 3, color ? 3 : 1],
      [278, 4, height], [279, 4, data.length],
    ];
    bytes.writeUInt16LE(tags.length, offset);
    tags.forEach(([tag, type, value, count = 1], index) => {
      const entry = offset + 2 + index * 12;
      bytes.writeUInt16LE(tag, entry);
      bytes.writeUInt16LE(type, entry + 2);
      bytes.writeUInt32LE(count, entry + 4);
      bytes.writeUInt32LE(value, entry + 8);
    });
    bytes.writeUInt32LE(next, offset + 2 + tags.length * 12);
    bytes.set(data, position);
  };
  writePage({ offset: 8, width: 3, height: 1, data: rgb, position: 620, next: 160, compression: 1, orientation: 1, color: true });
  writePage({ offset: 160, width: 4, height: 1, data: gray, position: 658, next: 312, compression: 8, orientation: 6 });
  writePage({ offset: 312, width: 2, height: 2, data: Buffer.of(1), position: 700, next: 1024, compression: 4, orientation: 1 });
  writePage({ offset: 1024, width: 640, height: 512, data: canvas, position: 1632, next: 1184, compression: 8, orientation: 1 });
  writePage({ offset: 1184, width: 2, height: 1, data: Buffer.of(70, 71), position: 1632 + canvas.length, next: 1344, compression: 1, orientation: 1 });
  writePage({ offset: 1344, width: 1, height: 2, data: Buffer.of(91, 92), position: 1634 + canvas.length, next: 0, compression: 1, orientation: 1 });
  [780, 782, 784].forEach(offset => bytes.writeUInt16LE(8, offset));
  return bytes;
}

export async function verifyTiffPreview(page, { english = true, screenshotPrefix } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const selector = `${root} .tiff-preview-pager .app-select`;
  const selection = `${selector} .ant-select-selection-item`;
  const overview = `${root} .tiff-preview-pane`;
  const activeImage = `${overview} .image-viewer-img`;
  const next = `${overview} .tiff-preview-next`;
  const previous = `${overview} .tiff-preview-previous`;
  const save = `${overview} .tiff-preview-download`;
  const inspect = `${overview} .tiff-preview-actions button`;
  const structure = `${root} .tiff-directory`;
  const lightbox = '.image-lightbox-modal';
  const rotatedGray = [10, 20, 80, 254].flatMap(value => [value, value, value, 255]);
  const first = [33, 115, 163, 255, 130, 77, 23, 255, 150, 25, 200, 255];
  const capturePixels = async (width, height, expected) => {
    await page.waitForFunction((img, width, height) => {
      const node = document.querySelector(img);
      return node?.complete && node.naturalWidth === width && node.naturalHeight === height;
    }, {}, activeImage, width, height);
    const pixels = await page.$eval(activeImage, (node, width, height) => {
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const context = canvas.getContext('2d');
      context.drawImage(node, 0, 0);
      return Array.from(context.getImageData(0, 0, width, height).data);
    }, width, height);
    assert.deepEqual(pixels, expected);
  };
  const address = offset => '0x' + offset.toString(16).toUpperCase();
  const waitSelection = offset => page.waitForFunction((node, offset) =>
    document.querySelector(node)?.textContent.split(' · ').includes(offset), {}, selection, address(offset));
  const select = async offset => {
    await chooseSelectOption(page, selector, address(offset), address(offset));
    await waitSelection(offset);
  };
  const upload = bytes => page.$eval(`${root} input[type=file]`, (input, payload) => {
    const clipboard = new DataTransfer();
    clipboard.items.add(new File([Uint8Array.from(atob(payload), ch => ch.charCodeAt(0))], 'page-evidence.tiff', { type: 'image/tiff' }));
    input.files = clipboard.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, bytes.toString('base64'));
  const canRead = url => page.evaluate(async url => {
    try {
      return (await fetch(url)).ok;
    } catch {
      return false;
    }
  }, url);
  const pageTwoRequests = () => page.evaluate(() => window.tiffPreviewRequests.filter(offset => offset === 160).length);

  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-tiff-preview-'));
  const client = await page.browser().target().createCDPSession();
  const context = page.browserContext().id;
  let downloadId;
  let downloadState;
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => {
    if (suggestedFilename === 'page-evidence-page-2.png') downloadId = guid;
  });
  client.on('Browser.downloadProgress', ({ guid, state }) => { if (guid === downloadId) downloadState = state; });

  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allowAndName', browserContextId: context, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 960, height: 780 });
    await waitForSmokeTool(page, 'image');
    await upload(previewTiff());
    await capturePixels(3, 1, first);
    await waitSelection(8);
    assert.match(await page.$eval(selection, node => node.textContent), /^1 \/ 6 ·/);

    await page.evaluate(() => {
      const postMessage = Worker.prototype.postMessage;
      const terminate = Worker.prototype.terminate;
      window.tiffPreviewBlocked = null;
      window.tiffPreviewTerminated = false;
      window.tiffPreviewRequests = [];
      Worker.prototype.postMessage = function (...args) {
        if (args[0]?.action === 'tiff-preview') window.tiffPreviewRequests.push(args[0].offset);
        if (args[0]?.action === 'tiff-preview' && args[0]?.offset === 160 && !window.tiffPreviewBlocked) {
          window.tiffPreviewBlocked = this;
          return;
        }
        return postMessage.apply(this, args);
      };
      Worker.prototype.terminate = function (...args) {
        if (this === window.tiffPreviewBlocked) window.tiffPreviewTerminated = true;
        return terminate.apply(this, args);
      };
      window.restoreTiffPreviewWorker = () => { Worker.prototype.postMessage = postMessage; Worker.prototype.terminate = terminate; };
    });
    await page.focus(next);
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => Boolean(window.tiffPreviewBlocked));
    await page.keyboard.press('Enter');
    await waitSelection(312);
    await page.waitForFunction(() => window.tiffPreviewTerminated);
    await page.waitForFunction(node => document.querySelector(node)?.innerText.includes('4'), {}, `${overview} .empty-state`);
    assert.equal(await page.$(save), null, 'A failed page cannot download the previous PNG');
    assert.equal(await page.evaluate(el => document.activeElement === document.querySelector(el), next), true);
    await page.setViewport({ width: 320, height: 740 });
    await page.locator(previous).click();
    await waitSelection(160);
    await capturePixels(1, 4, rotatedGray);
    assert.match(await page.$eval(selection, node => node.textContent), /1 × 4/);
    assert(await page.$eval(overview, node => node.scrollWidth <= node.clientWidth + 1));
    const pageTwoUrl = await page.$eval(save, anchor => anchor.href);
    const png = await page.$eval(save, async anchor => Array.from(new Uint8Array(await (await fetch(anchor.href)).arrayBuffer())));
    assert.deepEqual(png.slice(0, 8), [137, 80, 78, 71, 13, 10, 26, 10]);
    await page.locator(save).click();
    for (let attempts = 0; attempts < 100 && downloadState !== 'completed'; attempts++) {
      await new Promise(next => setTimeout(next, 100));
    }
    assert.equal(downloadState, 'completed');
    assert.deepEqual(await readFile(resolve(folder, downloadId)), Buffer.from(png));

    await page.locator(inspect).click();
    await page.waitForSelector(`${structure} .tiff-directory-preview`, { visible: true });
    assert(await page.$eval(`${structure} .ant-select-selection-item`, node => node.textContent.split(' · ').includes('0xA0')));
    await page.locator(`${structure} .tiff-directory-preview`).click();
    await waitSelection(160);
    await capturePixels(1, 4, rotatedGray);
    if (screenshotPrefix) {
      await page.$eval(overview, node => node.scrollIntoView({ block: 'center' }));
      await page.screenshot({ path: screenshotPrefix + '-page.png' });
    }

    await page.setViewport({ width: 320, height: 180 });
    await clickLabel(page, overview, english ? 'Expand' : '大图查看');
    await page.waitForSelector(`${lightbox} img`, { visible: true });
    assert.equal(await page.$eval(`${lightbox} [download]`, node => node.download), 'page-evidence-page-2.png');
    await page.waitForFunction(node => document.activeElement === document.querySelector(`${node} .image-viewer-viewport`), {}, lightbox);
    await page.keyboard.press('Escape');
    await page.waitForSelector(lightbox, { hidden: true });
    await page.setViewport({ width: 320, height: 740 });
    const zoom = `${overview} .image-zoom-label`;
    await clickLabel(page, overview, '100%');
    await page.waitForFunction(node => document.querySelector(node)?.textContent === '100%', {}, zoom);
    await select(8);
    await capturePixels(3, 1, first);
    await select(160);
    await capturePixels(1, 4, rotatedGray);
    assert.equal(await page.$eval(save, anchor => anchor.href), pageTwoUrl);
    assert.equal(await page.$eval(zoom, node => node.textContent), '100%');
    assert.equal(await pageTwoRequests(), 2);

    const viewport = `${overview} .image-viewer-viewport`;
    const position = () => page.$eval(viewport, node => [node.scrollLeft, node.scrollTop]);
    await select(1024);
    await page.waitForFunction(img => document.querySelector(img)?.naturalWidth === 640, {}, activeImage);
    await clickLabel(page, overview, '100%');
    await page.waitForSelector(`${viewport}[data-pannable]`);
    const center = await position();
    await page.focus(viewport);
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowDown');
    const panned = await position();
    assert(panned[0] < center[0] && panned[1] > center[1]);
    await select(1184);
    await capturePixels(2, 1, [70, 71].flatMap(value => [value, value, value, 255]));
    await select(1024);
    await page.waitForFunction(img => document.querySelector(img)?.naturalWidth === 640, {}, activeImage);
    await page.waitForFunction((node, expected) => {
      const box = document.querySelector(node);
      return Math.abs(box.scrollLeft - expected[0]) <= 1 && Math.abs(box.scrollTop - expected[1]) <= 1;
    }, {}, viewport, panned);
    assert.equal(await page.evaluate(() => window.tiffPreviewRequests.filter(offset => offset === 1024).length), 1);

    await select(1344);
    await capturePixels(1, 2, [91, 92].flatMap(value => [value, value, value, 255]));
    assert.equal(await canRead(pageTwoUrl), false, 'The least recent cached PNG URL is revoked on eviction');
    await select(160);
    await capturePixels(1, 4, rotatedGray);
    assert.equal(await pageTwoRequests(), 3);
    assert.equal(await page.$eval(zoom, node => node.textContent), '100%', 'The view survives preview eviction');
    const recreatedUrl = await page.$eval(save, anchor => anchor.href);

    const replacement = [30, 45, 99, 200];
    await upload(previewTiff(replacement));
    await waitSelection(8);
    await capturePixels(3, 1, first);
    assert.equal(await canRead(recreatedUrl), false, 'Replacing the file revokes cached URLs even when its name and IFD offsets match');
    await select(160);
    await capturePixels(1, 4, replacement.flatMap(value => [value, value, value, 255]));
    assert.notEqual(await page.$eval(zoom, node => node.textContent), '100%');

    console.log('TIFF preview passed: exact pixels and PNG, cancellation, 320px controls, directory round trip, cached zoom and pan, LRU eviction and same-name replacement.');
  } finally {
    await page.evaluate(() => window.restoreTiffPreviewWorker?.()).catch(() => {});
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId: context }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { recursive: true, force: true });
  }
}
