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
import { crc32, deflateSync } from 'node:zlib';
import { Ecc, QrCode } from '@rc-component/qrcode/es/libs/qrcodegen.js';
import { chooseSelectOption, clickLabel, waitForSmokeTool } from './browser-smoke.mjs';

const pages = [
  { offset: 8, width: 196, height: 196, red: 36, text: 'TIFF-PAGE-ONE', hidden: 'flag{tiff_first_page}' },
  { offset: 160, width: 244, height: 212, red: 152, text: 'TIFF-PAGE-TWO', hidden: 'flag{tiff_second_page}' },
  { offset: 312, width: 2, height: 2, red: 0 },
];
const pngChunk = (type, bytes) => {
  const chunk = Buffer.alloc(12 + bytes.length);
  chunk.writeUInt32BE(bytes.length);
  chunk.write(type, 4);
  bytes.copy(chunk, 8);
  chunk.writeUInt32BE(crc32(chunk.subarray(4, -4)), chunk.length - 4);
  return chunk;
};
const embeddedPng = Buffer.concat([
  Buffer.from('89504e470d0a1a0a', 'hex'), pngChunk('IHDR', Buffer.from('00000001000000010802000000', 'hex')),
  pngChunk('IDAT', deflateSync(Buffer.of(0, 10, 50, 90))), pngChunk('IEND', Buffer.alloc(0))
]);

export function buildTiffAnalysisFixture({ firstCompression = 1, append = embeddedPng } = {}) {
  const rasters = pages.map(({ width, height, red, text, hidden }) => {
    if (!text) return Buffer.of(0xff);
    const rgb = Buffer.alloc(width * height * 3, 255);
    const reservedPixels = width * 3;
    for (let index = 0; index < reservedPixels; index++) {
      rgb[index * 3] = red;
      rgb[index * 3 + 1] = 250;
      rgb[index * 3 + 2] = 250;
    }
    const message = Buffer.from(hidden);
    for (let bit = 0; bit < message.length * 8; bit++) {
      rgb[bit * 3] |= (message[bit >> 3] >> (7 - (bit & 7))) & 1;
    }
    const qr = QrCode.encodeText(text, Ecc.MEDIUM);
    for (let y = 0; y < qr.size; y++) {
      for (let x = 0; x < qr.size; x++) {
        if (!qr.getModule(x, y)) continue;
        for (let yy = 0; yy < 5; yy++) {
          const from = ((y * 5 + yy + 30) * width + x * 5 + 30) * 3;
          rgb.fill(0, from, from + 15);
        }
      }
    }
    return rgb;
  });
  const header = Buffer.alloc(512);
  header.write('II');
  header.writeUInt16LE(42, 2);
  header.writeUInt32LE(pages[0].offset, 4);
  header.set([8, 0, 8, 0, 8, 0], 500);
  let start = header.length;
  pages.forEach(({ offset, width, height, text }, index) => {
    const raster = rasters[index];
    const fields = [
      [256, 4, width], [257, 4, height], [258, 3, 500, 3], [259, 3, index === 0 ? firstCompression : text ? 1 : 4],
      [262, 3, 2], [273, 4, start], [277, 3, 3], [278, 4, height], [279, 4, raster.length],
    ];
    header.writeUInt16LE(fields.length, offset);
    fields.forEach(([tag, type, value, count = 1], i) => {
      const at = offset + 2 + i * 12;
      header.writeUInt16LE(tag, at);
      header.writeUInt16LE(type, at + 2);
      header.writeUInt32LE(count, at + 4);
      header.writeUInt32LE(value, at + 8);
    });
    header.writeUInt32LE(pages[index + 1]?.offset ?? 0, offset + 2 + fields.length * 12);
    start += raster.length;
  });
  return Buffer.concat([header, ...rasters, append]);
}

export async function verifyTiffAnalysis(page, { english = true, screenshotPrefix } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const overview = root + ' .tiff-preview-pane';
  const qr = root + ' .image-simple-qr-panel';
  const channels = root + ' .image-simple-channels-panel';
  const hidden = root + ' .image-simple-hidden-panel';
  const tab = label => clickLabel(page, root + ' .image-page-tabs', label);
  const scan = () => clickLabel(page, qr, english ? 'Scan QR' : '识别二维码');
  const scope = (panel, offset) => page.waitForSelector(panel + ' [data-tiff-page-offset="' + offset + '"]', { visible: true });
  const select = async (panel, offset) => {
    const address = '0x' + offset.toString(16).toUpperCase();
    await chooseSelectOption(page, panel + ' .tiff-preview-pager .app-select', address, address);
    await scope(panel, offset);
  };
  const readPayload = expected => page.waitForFunction((selector, text) => document.querySelector(selector)?.value === text, {}, qr + ' textarea', expected);
  const findHidden = (kind, text) => page.waitForFunction((selector, expected) =>
    [...document.querySelectorAll(selector)].some(row => row.textContent.includes(expected)), {}, hidden + ' [data-kind="' + kind + '"]', text);
  const waitPixels = (panel, width, height) => page.waitForFunction((selector, label) => document.querySelector(selector)?.textContent.includes(label),
    {}, panel + ' .tiff-analysis-page [role=status]', width + ' × ' + height);
  const fixture = buildTiffAnalysisFixture();
  const fileOffset = '0x' + (fixture.length - embeddedPng.length).toString(16).toUpperCase();
  const upload = (name, bytes) => page.$eval(root + ' input[type=file]', (input, { name, base64 }) => {
    const transfer = new DataTransfer();
    const contents = Uint8Array.from(atob(base64), value => value.charCodeAt(0));
    transfer.items.add(new File([contents], name, { type: 'image/tiff' }));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, base64: bytes.toString('base64') });
  const captureDownload = async (suffix, trigger) => {
    await page.evaluate(suffix => {
      const click = HTMLAnchorElement.prototype.click;
      window.tiffAnalysisDownload = null;
      HTMLAnchorElement.prototype.click = function () {
        if (!this.download.endsWith(suffix)) return click.call(this);
        window.tiffAnalysisDownload = { name: this.download, content: fetch(this.href).then(response => response.arrayBuffer()) };
      };
      window.restoreTiffAnchor = () => { HTMLAnchorElement.prototype.click = click; };
    }, suffix);
    try {
      await trigger();
      await page.waitForFunction(() => window.tiffAnalysisDownload !== null, { timeout: 5_000 });
      return await page.evaluate(async () => {
        const { name, content } = window.tiffAnalysisDownload;
        return { name, bytes: Array.from(new Uint8Array(await content)) };
      });
    } finally {
      await page.evaluate(() => window.restoreTiffAnchor());
    }
  };
  const downloadWithKeyboard = async (panel, label) => {
    const focused = await page.$eval(panel, (node, label) => {
      const button = [...node.querySelectorAll('button')].find(button => !button.disabled && button.textContent.trim() === label);
      button?.focus();
      return Boolean(button && document.activeElement === button);
    }, label);
    assert(focused, `Download action could not receive focus: ${label}`);
    await page.keyboard.press('Enter');
  };
  const watchHiddenWork = () => page.evaluate(() => {
    const postMessage = Worker.prototype.postMessage;
    const terminate = Worker.prototype.terminate;
    window.tiffHiddenWork = { requests: [], holdWidth: null, held: null, canceled: 0 };
    Worker.prototype.postMessage = function (request, ...args) {
      const work = window.tiffHiddenWork;
      if (['basics', 'hidden-pixels', 'hidden-undecoded', 'tiff-hidden-pixels'].includes(request?.action)) {
        work.requests.push({
          action: request.action, width: request.width ?? null, originalBytes: request.bytes?.byteLength ?? 0,
          copiedFilePayloads: request.file?.hiddenPayloads.some(payload => 'bytes' in payload) ?? false
        });
        if (request.action === 'tiff-hidden-pixels' && request.width === work.holdWidth) {
          work.held = this;
          work.holdWidth = null;
          return;
        }
      }
      return postMessage.call(this, request, ...args);
    };
    Worker.prototype.terminate = function (...args) {
      if (this === window.tiffHiddenWork.held) {
        window.tiffHiddenWork.held = null;
        window.tiffHiddenWork.canceled += 1;
      }
      return terminate.apply(this, args);
    };
    window.restoreTiffHiddenWork = () => {
      Worker.prototype.postMessage = postMessage;
      Worker.prototype.terminate = terminate;
    };
  });

  await page.setViewport({ width: 960, height: 780 });
  await waitForSmokeTool(page, 'image');
  await watchHiddenWork();
  await upload('pixel-scope.tiff', fixture);
  await page.waitForSelector(overview + ' .tiff-preview-next', { visible: true });
  await page.locator(overview + ' .tiff-preview-next').click();
  await page.waitForFunction(selector => document.querySelector(selector)?.naturalWidth === 244, {}, overview + ' img');

  await tab(english ? 'QR' : '二维码');
  await scope(qr, 160);
  await waitPixels(qr, 244, 212);
  await scan();
  await readPayload('TIFF-PAGE-TWO');

  const qrDownload = await captureDownload('-qr.json', () => downloadWithKeyboard(qr, english ? 'Export JSON' : '导出 JSON'));
  const qrJson = JSON.parse(Buffer.from(qrDownload.bytes));
  assert.deepEqual({ name: qrDownload.name, payload: qrJson.payload, tiffPage: qrJson.tiffPage },
    { name: 'pixel-scope-page-2-qr.json', payload: 'TIFF-PAGE-TWO', tiffPage: { page: 2, offset: 160, width: 244, height: 212, rendering: 'rgba8' } });

  await tab(english ? 'Channels' : '通道');
  await scope(channels, 160);
  const generateLabel = english ? 'Generate channels' : '生成通道图';
  await page.waitForFunction((selector, label) => [...document.querySelectorAll(selector)].some(button =>
    !button.disabled && button.textContent.trim() === label), {}, channels + ' button', generateLabel);
  await clickLabel(page, channels, generateLabel);
  const redChannel = english ? 'Red Channel' : '红色通道';
  const actualChannel = channels + ' .image-channel-grid figure:first-child img[alt="' + redChannel + '"]';
  const ready = selector => page.waitForFunction(selector => {
    const image = document.querySelector(selector);
    return image?.complete && image.naturalWidth === 244 && image.naturalHeight === 212;
  }, {}, selector);
  await ready(actualChannel);
  assert.deepEqual(await page.$eval(actualChannel, image => {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 1;
    const context = canvas.getContext('2d');
    context.drawImage(image, 0, 0);
    return Array.from(context.getImageData(0, 0, 1, 1).data);
  }), [152, 152, 152, 255]);

  await tab(english ? 'Hidden data' : '隐藏数据');
  await scope(hidden, 160);
  await findHidden('lsb', 'flag{tiff_second_page}');
  await findHidden('file', fileOffset);
  assert(!((await page.$eval(hidden, node => node.innerText)).includes('flag{tiff_first_page}')));

  await page.setViewport({ width: 320, height: 740 });
  await tab(english ? 'QR' : '二维码');
  await scope(qr, 160);
  await readPayload('TIFF-PAGE-TWO');
  assert(await page.$eval(qr, node => node.scrollWidth <= node.clientWidth + 1));
  assert.match(await page.$eval(qr + ' .tiff-preview-pager .ant-select-selection-item', node => node.textContent), /^2 \/ 3 · 0xA0(?: ·|$)/);
  if (screenshotPrefix) {
    await page.$eval(qr + ' .tiff-analysis-page', node => node.scrollIntoView({ block: 'center' }));
    await page.screenshot({ path: screenshotPrefix + '-qr.png' });
  }
  await select(qr, 8);
  assert.equal(await page.$(qr + ' textarea'), null);
  await waitPixels(qr, 196, 196);

  await page.evaluate(() => {
    const postMessage = Worker.prototype.postMessage;
    const terminate = Worker.prototype.terminate;
    window.heldTiffQr = null;
    window.killedTiffQr = false;
    Worker.prototype.postMessage = function (request, ...args) {
      if (request?.port instanceof MessagePort && request.size?.width === 196 && !window.heldTiffQr) {
        window.heldTiffQr = this;
        return;
      }
      return postMessage.call(this, request, ...args);
    };
    Worker.prototype.terminate = function (...args) {
      if (this === window.heldTiffQr) window.killedTiffQr = true;
      return terminate.apply(this, args);
    };
    window.restoreTiffQrWorker = () => { Worker.prototype.postMessage = postMessage; Worker.prototype.terminate = terminate; };
  });
  try {
    await scan();
    await page.waitForFunction(() => Boolean(window.heldTiffQr));
    await select(qr, 312);
    await page.waitForFunction(() => window.killedTiffQr);
    assert.equal(await page.$(qr + ' textarea'), null);
    await page.waitForFunction((selector, label) => [...document.querySelectorAll(selector)].some(button =>
      button.disabled && button.textContent.trim() === label), {}, qr + ' button', english ? 'Scan QR' : '识别二维码');
  } finally {
    await page.evaluate(() => window.restoreTiffQrWorker());
  }
  await tab(english ? 'Hidden data' : '隐藏数据');
  await scope(hidden, 312);
  await findHidden('file', fileOffset);
  const original = await captureDownload('.png', () => page.locator(hidden + ' [data-kind="file"] .image-hidden-result-action').click());
  assert.deepEqual(Buffer.from(original.bytes), embeddedPng);
  assert.match(original.name, /-file-\d+\.png$/);
  assert.equal(await page.$(hidden + ' [data-kind=lsb]'), null);
  await select(hidden, 8);
  await findHidden('lsb', 'flag{tiff_first_page}');
  assert(!((await page.$eval(hidden, node => node.innerText)).includes('flag{tiff_second_page}')));
  const requests = () => page.evaluate(() => window.tiffHiddenWork.requests);
  const completedRequests = await requests();
  const originalTransfers = completedRequests.filter(({ originalBytes }) => originalBytes > 0);
  assert(originalTransfers.every(({ action }) => action === 'basics'), 'file bytes are transferred only during TIFF intake');
  assert.equal(originalTransfers.filter(({ originalBytes }) => originalBytes === fixture.length).length, 1);
  const pixelRequests = completedRequests.filter(({ action }) => action === 'tiff-hidden-pixels');
  assert(pixelRequests.some(({ width }) => width === 196));
  assert(pixelRequests.some(({ width }) => width === 244));
  assert(pixelRequests.every(({ width, copiedFilePayloads }) => [196, 244].includes(width) && !copiedFilePayloads),
    'page requests carry pixels and file offsets, and unsupported pages require no worker');

  await select(hidden, 160);
  await findHidden('lsb', 'flag{tiff_second_page}');
  assert.deepEqual(await requests(), completedRequests, 'a completed page returns its previous result without another pixel scan');

  const reveal = english ? 'Reveal common steganography' : '一键还原常见隐写';
  const cancel = english ? 'Cancel scan' : '取消扫描';
  const scanAction = hidden + ' .image-hidden-scan-action';
  const holdScan = async () => {
    await page.waitForFunction((selector, label) => {
      const button = document.querySelector(selector);
      return button && !button.disabled && button.textContent.trim() === label;
    }, {}, scanAction, reveal);
    await page.evaluate(() => { window.tiffHiddenWork.holdWidth = 244; });
    await page.locator(scanAction).click();
    await page.waitForFunction(() => Boolean(window.tiffHiddenWork.held));
  };
  await holdScan();
  await page.waitForFunction((selector, label) => document.querySelector(selector)?.textContent.trim() === label, {}, scanAction, cancel);
  await page.focus(scanAction);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => window.tiffHiddenWork.canceled === 1);
  await page.waitForFunction((selector, label) => document.activeElement === document.querySelector(selector)
    && document.activeElement.textContent.trim() === label, {}, scanAction, reveal);
  await findHidden('lsb', 'flag{tiff_second_page}');
  await holdScan();
  await select(hidden, 8);
  await page.waitForFunction(() => window.tiffHiddenWork.canceled === 2);
  await findHidden('lsb', 'flag{tiff_first_page}');
  assert(!(await page.$eval(hidden, node => node.innerText)).includes('flag{tiff_second_page}'));
  await page.evaluate(() => window.restoreTiffHiddenWork());
  console.log('TIFF scan reuse passed: single original-file transfer, page-only pixels, immediate recent results, keyboard cancellation and interrupted page isolation.');

  await tab(english ? 'QR' : '二维码');
  await scope(qr, 8);
  await scan();
  await readPayload('TIFF-PAGE-ONE');

  await upload('unsupported-first-page.tiff', buildTiffAnalysisFixture({ firstCompression: 4 }));
  await page.waitForFunction(selector => document.querySelector(selector)?.textContent === 'unsupported-first-page.tiff', {}, root + ' .image-source-file strong');
  await scope(qr, 8);
  assert.equal(await page.$(qr + ' textarea'), null);
  await select(qr, 160);
  await waitPixels(qr, 244, 212);
  await scan();
  await readPayload('TIFF-PAGE-TWO');

  const text = 'TIFF appended notes\n末端原始文本\n' + 'row of ordinary UTF-8 text\n'.repeat(180);
  const appended = Buffer.from(text);
  const rawTail = buildTiffAnalysisFixture({ append: appended });
  const tailStart = rawTail.length - appended.length;
  const summary = root + ' .tiff-tail-summary';
  const dialog = '.tiff-tail-modal';
  const openTiffStructure = async () => {
    await tab(english ? 'Structure' : '结构');
    await clickLabel(page, root + ' .image-format-layer-tabs', 'TIFF');
  };
  const uploadTail = async (name, content) => {
    await upload(name, content);
    await page.waitForFunction((selector, name) => document.querySelector(selector)?.textContent === name, {},
      root + ' .image-source-file strong', name);
  };
  await uploadTail('plain-tail.tiff', rawTail);
  await openTiffStructure();
  const extentStartHex = '0x' + tailStart.toString(16).toUpperCase();
  assert.match(await page.$eval(summary, node => node.textContent), new RegExp(extentStartHex));
  await page.locator(summary + ' .tiff-tail-inspect').click();
  await page.waitForSelector(dialog + ' textarea', { visible: true });
  const shownText = appended.subarray(0, 4096).toString();
  assert.equal(await page.$eval(dialog + ' textarea', node => node.value), shownText);
  await page.evaluate(() => {
    const previous = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async text => { window.copiedTiffTail = text; } } });
    window.restoreTiffClipboard = () => previous ? Object.defineProperty(navigator, 'clipboard', previous) : delete navigator.clipboard;
  });
  try {
    await clickLabel(page, dialog, english ? 'Copy text preview' : '复制文本预览');
    assert.equal(await page.evaluate(() => window.copiedTiffTail), shownText);
  } finally {
    await page.evaluate(() => window.restoreTiffClipboard());
  }
  const exportedTail = await captureDownload('.bin', () => downloadWithKeyboard(dialog, english ? 'Save original bytes' : '保存原始字节'));
  assert.equal(exportedTail.name, 'plain-tail-tail-' + tailStart.toString(16) + '.bin');
  assert.deepEqual(Buffer.from(exportedTail.bytes), appended);
  await page.locator(dialog + ' .tiff-tail-hex summary').click();
  const jump = dialog + ' .image-result-pages input';
  await page.locator(jump).fill('3');
  await page.focus(jump);
  await page.keyboard.press('Enter');
  await page.waitForFunction((selector, offset) => document.querySelector(selector)?.textContent === offset, {},
    dialog + ' .image-byte-hex .image-byte-line:first-child span', (tailStart + 256).toString(16).toUpperCase().padStart(8, '0'));
  await page.setViewport({ width: 320, height: 180 });
  await page.waitForFunction(selector => {
    const button = document.querySelector(selector);
    const box = button.getBoundingClientRect();
    return box.top >= 0 && box.bottom <= innerHeight && button.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
  }, {}, dialog + ' .ant-modal-close');
  assert(await page.$eval(dialog + ' .ant-modal-body', node => node.scrollWidth <= node.clientWidth + 1));
  await page.keyboard.press('Escape');
  await page.waitForSelector(dialog, { hidden: true });
  await page.waitForFunction(selector => document.activeElement === document.querySelector(selector), {}, summary + ' .tiff-tail-inspect');

  await page.setViewport({ width: 320, height: 740 });
  await tab(english ? 'Hidden data' : '隐藏数据');
  await select(hidden, 312);
  await page.locator(summary + ' .tiff-tail-inspect').click();
  await page.waitForSelector(dialog + ' textarea', { visible: true });
  assert.equal(await page.$eval(dialog + ' textarea', node => node.value), shownText, 'tail data comes from the original file regardless of the active page');
  await page.locator(dialog + ' .ant-modal-close').click();
  await page.waitForSelector(dialog, { hidden: true });

  const cyclic = Buffer.from(rawTail);
  cyclic.writeUInt32LE(pages[0].offset, pages[0].offset + 2 + 9 * 12);
  await uploadTail('cyclic-tail.tiff', cyclic);
  await openTiffStructure();
  assert.match(await page.$eval(root + ' .tiff-extent-status', node => node.textContent), /cycle|循环引用/);
  assert.equal(await page.$(summary), null);
  console.log('TIFF tail review passed: bounded text preview, clipboard, exact original-byte export, direct hex page jump, 320px layout and unresolved range handling.');
  console.log('TIFF page analysis passed: page-specific QR, exact channel pixels and extracted file bytes, LSB and IFD provenance, stale-worker cancellation and unsupported-first-page recovery at 320px.');
}
