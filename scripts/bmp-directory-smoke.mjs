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
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { clickLabel, waitForSmokeTool } from './browser-smoke.mjs';

const hex = offset => `0x${offset.toString(16).toUpperCase()}`;
const bmpHeader = ({ width, height, offset, size, colors, compression = 0 }) => {
  const header = Buffer.alloc(54);
  header.write('BM');
  header.writeUInt32LE(offset + size, 2);
  header.writeUInt32LE(offset, 10);
  header.writeUInt32LE(40, 14);
  header.writeInt32LE(width, 18);
  header.writeInt32LE(height, 22);
  header.writeUInt16LE(1, 26);
  header.writeUInt16LE(8, 28);
  header.writeUInt32LE(compression, 30);
  header.writeUInt32LE(size, 34);
  header.writeUInt32LE(colors, 46);
  return header;
};

export async function verifyBmpDirectory(page, { english = true, screenshotPrefix } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const panel = `${root} .image-simple-structure-panel`;
  const directory = `${panel} .bmp-directory`;
  const tabs = `${directory} .bmp-directory-tabs`;
  const table = `${directory} table`;
  const find = `${directory} input[type=search]`;
  const modal = '.bmp-directory-modal';
  const mark = `${modal} .image-byte-hex mark`;
  const colorIndex = 201;
  const colorBytes = Buffer.of(0xef, 0xab, 0x12, 0xa9);
  const padding = Buffer.of(0xa1, 0xb2, 0xc3);
  const palette = Buffer.alloc(256 * 4);
  for (let index = 0; index < 256; index++) palette.fill(index, index * 4, index * 4 + 3);
  palette.set(colorBytes, colorIndex * 4);
  const height = 700;
  const pixelOffset = 54 + palette.length;
  const colorOffset = 54 + colorIndex * 4;
  const scanlines = Buffer.alloc(height * 8);
  for (let stored = 0; stored < height; stored++) {
    scanlines.set([stored % 256, colorIndex, 2, 33, 7, ...padding], stored * 8);
  }
  const header = bmpHeader({ width: 5, height, offset: pixelOffset, size: scanlines.length, colors: 256 });
  const file = Buffer.concat([header, palette, scanlines]);

  const upload = (name, bytes) => page.$eval(`${root} input[type=file]`, (input, { name, base64 }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(atob(base64), value => value.charCodeAt(0))], name, { type: 'image/bmp' }));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, base64: bytes.toString('base64') });
  const openLayer = async () => {
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'BMP');
    await page.waitForSelector(table, { visible: true });
  };
  const openFile = async (name, bytes) => {
    await upload(name, bytes);
    await page.waitForFunction((selector, name) => document.querySelector(`${selector} .image-source-file`)?.textContent.includes(name), {}, root, name);
    await openLayer();
  };
  const inspect = number => `${table} button[aria-label^="${english ? `Inspect #${number} at` : `查看 #${number}，`}"]`;
  const close = async () => {
    await page.waitForFunction(selector => document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  const rows = () => page.$$eval(`${table} tbody tr`, list => list.length);
  const directoryMode = (label, localized, count) => clickLabel(page, tabs, (english ? label : localized) + (count ? ' (' + count + ')' : ''));
  const jump = async number => {
    const field = `${directory} .result-page-jump input`;
    await page.locator(field).fill(number);
    await page.focus(field);
    await page.keyboard.press('Enter');
  };

  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-bmp-directory-'));
  const client = await page.browser().target().createCDPSession();
  const browserContextId = page.browserContext().id;
  const names = new Map();
  const completed = new Set();
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
  client.on('Browser.downloadProgress', ({ guid, state }) => {
    if (state === 'completed') completed.add(names.get(guid));
  });
  const download = async (name, label, section = modal) => {
    await clickLabel(page, section, label);
    for (let attempt = 0; attempt < 100 && !completed.has(name); attempt++) await new Promise(resolve => setTimeout(resolve, 100));
    assert(completed.has(name), `BMP download did not complete: ${name}`);
    return readFile(resolve(folder, name));
  };
  const raw = english ? 'Save original bytes' : '保存原始字节';
  const column = `${modal} .bmp-pixel-inspector input`;
  const modalTitle = `${modal} .ant-modal-title`;

  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 320, height: 740 });
    await waitForSmokeTool(page, 'image');
    await openFile('row-evidence.bmp', file);

    assert.equal(await rows(), 4);
    await page.locator(inspect(2)).click();
    await page.waitForSelector(modalTitle, { visible: true });
    assert.equal(await page.$eval(modalTitle, node => node.textContent), 'BITMAPINFOHEADER · 0xE');
    assert.deepEqual(await download('row-evidence-dib-header-0xE.bin', raw), header.subarray(14));
    await close();
    await directoryMode('Palette', '调色板', 256);
    assert.equal(await rows(), 32);
    await jump('７');
    await page.waitForSelector(inspect(colorIndex));
    await page.locator(find).fill('#12abef');
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 1, {}, table);
    await page.locator(inspect(colorIndex)).click();
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('0xA9'), {}, modal);
    if (screenshotPrefix) {
      await page.waitForFunction(selector => getComputedStyle(document.querySelector(selector)).opacity === '1', {}, modal);
      await page.screenshot({ path: screenshotPrefix + '-palette.png' });
    }
    assert.deepEqual(await download(`row-evidence-palette-${colorIndex}-${hex(colorOffset)}.bin`, raw), colorBytes);
    await close();
    await directoryMode('Scanlines', '扫描行', 700);
    assert.equal(await rows(), 32);
    const clippedLabels = await page.$eval(tabs, node => {
      const container = node.getBoundingClientRect();
      return [...node.querySelectorAll('button')].flatMap(button => {
        const text = document.createRange();
        text.selectNodeContents(button);
        const rect = text.getBoundingClientRect();
        const control = button.getBoundingClientRect();
        const left = Math.max(container.left, control.left);
        const right = Math.min(container.right, control.right);
        return rect.left >= left - 1 && rect.right <= right + 1 ? [] : [{ label: button.textContent, left, right, textLeft: rect.left, textRight: rect.right }];
      });
    });
    assert.deepEqual(clippedLabels, [], 'All three BMP view names and counts fit at 320 px');
    assert.equal(await page.$eval(table, node => node.getAttribute('aria-rowcount')), '701');
    assert(await page.$eval(panel, node => node.getBoundingClientRect().height < 3000));
    assert(await page.$eval(directory, node => node.scrollWidth <= node.clientWidth + 1));
    await page.setViewport({ width: 1280, height: 800 });
    assert(await page.$eval(table, node => node.tHead.getBoundingClientRect().width > 100));
    await page.setViewport({ width: 320, height: 740 });
    await jump('２２');
    const bottomRow = inspect(height - 1);
    await page.waitForSelector(bottomRow);
    if (screenshotPrefix) {
      await page.$eval(directory, node => node.scrollIntoView({ block: 'start' }));
      await page.$eval(directory, node => Promise.allSettled(node.getAnimations({ subtree: true }).map(animation => animation.finished)));
      await page.screenshot({ path: screenshotPrefix + '-catalog.png' });
    }
    await page.locator(find).fill(hex(pixelOffset + 6));
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 1, {}, table);
    await page.focus(bottomRow);
    await page.keyboard.press('Enter');
    await page.waitForSelector(mark, { visible: true });
    assert.equal(await page.$eval(mark, node => node.textContent), 'B2');
    assert.match(await page.$eval(modal, node => node.textContent), /(?:Stored row index|文件中的行索引)0/);
    await page.locator(column).fill('１');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent === 'C9', {}, mark);
    assert.match(await page.$eval(`${modal} .bmp-pixel-details`, node => node.textContent), /#12ABEF/);
    await clickLabel(page, `${modal} .bmp-pixel-details`, english ? 'Open palette entry' : '查看对应颜色');
    await page.waitForFunction((selector, address) => document.querySelector(selector)?.textContent.includes(address), {}, modalTitle, hex(colorOffset));
    await clickLabel(page, modal, english ? 'Back to scanline' : '返回扫描行');
    await page.waitForSelector(column, { visible: true });
    assert.equal(await page.$eval(column, field => field.value), '１');
    if (screenshotPrefix) {
      await page.waitForFunction(selector => getComputedStyle(document.querySelector(selector)).opacity === '1', {}, modal);
      await page.screenshot({ path: screenshotPrefix + '-pixel.png' });
    }
    await page.setViewport({ width: 320, height: 180 });
    await page.waitForFunction(selector => {
      const close = document.querySelector(`${selector} .ant-modal-close`).getBoundingClientRect();
      const body = document.querySelector(`${selector} .ant-modal-body`);
      return close.top >= 0 && close.bottom <= innerHeight && body.scrollWidth <= body.clientWidth + 1;
    }, { timeout: 5000 }, modal);
    await page.setViewport({ width: 320, height: 740 });
    assert.deepEqual(await download(`row-evidence-row-699-${hex(pixelOffset)}.bin`, raw), scanlines.subarray(0, 8));
    assert.deepEqual(await download(`row-evidence-row-699-padding-${hex(pixelOffset + 5)}.bin`,
      english ? 'Save row padding' : '保存行填充'), padding);
    await close();
    assert(await page.$eval(bottomRow, button => document.activeElement === button));
    const result = JSON.parse(await download('image-structure.json', english ? 'Export JSON' : '导出 JSON', panel));
    assert.deepEqual(result.data.bmp.palette, { offset: 54, end: pixelOffset, entryBytes: 4, entries: 256, declaredEntries: 256 });
    assert.deepEqual(result.data.bmp.scanlines, { colorBytes: 5, storedRows: 700 });

    await openFile('partial.bmp', file.subarray(0, -4));
    await directoryMode('Scanlines', '扫描行', 699);
    assert.match(await page.$eval(directory, node => node.textContent), /699.*700/);
    assert.equal(await page.$(inspect(0)), null);
    await page.waitForSelector(inspect(1));
    await page.locator(find).fill('#0');
    await page.waitForSelector(`${directory} .empty-state`, { visible: true });

    const rleData = Buffer.of(2, 1, 0, 1);
    const rlePalette = palette.subarray(0, 8);
    const rleHeader = bmpHeader({ width: 2, height: 1, offset: 62, size: rleData.length, colors: 2, compression: 1 });
    await openFile('rle.bmp', Buffer.concat([rleHeader, rlePalette, rleData]));
    assert.equal(await page.$$eval(`${tabs} button`, buttons => buttons.length), 2);
    await page.locator(inspect(4)).click();
    await page.waitForSelector(modalTitle, { visible: true });
    assert.deepEqual(await download('rle-pixels-0x3E.bin', raw), rleData);
    await close();
  } finally {
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { recursive: true, force: true });
  }
  console.log('BMP directory passed: 256 colors, 700 bottom-up rows, pixel-to-palette navigation, exact reserved and padding bytes, partial and RLE bounds, 320 px keyboard controls.');
}
