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
import { chooseSelectOption, clickLabel, waitForSmokeTool } from './browser-smoke.mjs';

const hex = offset => `0x${offset.toString(16).toUpperCase()}`;
const segment = (marker, payload) => {
  const header = Buffer.of(0xff, marker, 0, 0);
  header.writeUInt16BE(payload.length + 2, 2);
  return Buffer.concat([header, payload]);
};

export async function verifyJpegMarkerDirectory(page, { english = true } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const structure = `${root} .image-simple-structure-panel`;
  const directory = `${structure} .jpeg-marker-directory`;
  const table = `${directory} table`;
  const search = `${directory} input[type=search]`;
  const modal = '.jpeg-marker-modal';
  const modalNav = `${modal} .jpeg-marker-inspector-navigation`;
  const openJpeg = async () => {
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'JPEG');
    await page.waitForSelector(table, { visible: true });
  };
  const drawJpeg = (width, height) => page.evaluate(async (width, height) => {
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d');
    context.fillStyle = '#ff0000';
    context.fillRect(0, 0, width, height);
    const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg'));
    return Array.from(new Uint8Array(await blob.arrayBuffer()));
  }, width, height);

  const file = Buffer.from(await drawJpeg(8, 8));
  const miniature = Buffer.from(await drawJpeg(3, 2));
  const rgb = Buffer.of(255, 0, 0);
  const jfif = segment(0xe0, Buffer.concat([Buffer.from('JFIF\0'), Buffer.of(1, 2, 0, 0, 1, 0, 1, 1, 1), rgb]));
  const palette = Buffer.alloc(768);
  palette.set([0, 255, 0], 9);
  palette.set([0, 0, 255], 21);
  const indices = Buffer.concat([palette, Buffer.of(3, 7)]);
  const jfxx = segment(0xe0, Buffer.concat([Buffer.from('JFXX\0'), Buffer.of(0x11, 2, 1), indices]));

  const tiff = Buffer.alloc(56);
  tiff.write('II');
  tiff.writeUInt16LE(42, 2);
  tiff.writeUInt32LE(8, 4);
  tiff.writeUInt32LE(14, 10);
  tiff.writeUInt16LE(3, 14);
  for (const [offset, tag, type, value] of [[16, 259, 3, 6], [28, 513, 4, 56], [40, 514, 4, miniature.length]]) {
    tiff.writeUInt16LE(tag, offset);
    tiff.writeUInt16LE(type, offset + 2);
    tiff.writeUInt32LE(1, offset + 4);
    if (type === 3) tiff.writeUInt16LE(value, offset + 8);
    else tiff.writeUInt32LE(value, offset + 8);
  }
  const exifTag = Buffer.from('Exif\0\0');
  const exif = segment(0xe1, Buffer.concat([exifTag, tiff, miniature]));
  const wrongTiff = Buffer.from(tiff);
  wrongTiff.writeUInt32LE(miniature.length + 2, 48);
  const malformedExif = segment(0xe1, Buffer.concat([exifTag, wrongTiff, miniature]));
  const comments = Array.from({ length: 700 }, (_, index) => segment(0xfe, Buffer.from(
    index === 699 ? 'Last comment '.repeat(30) : `Evidence comment ${index + 1}`)));

  const app0Offset = 2;
  const jfxxOffset = app0Offset + jfif.length;
  const exifOffset = jfxxOffset + jfxx.length;
  const lastCommentOffset = exifOffset + exif.length + malformedExif.length
    + comments.slice(0, -1).reduce((sum, part) => sum + part.length, 0);
  const data = Buffer.concat([file.subarray(0, 2), jfif, jfxx, exif, malformedExif, ...comments, file.subarray(2)]);
  const selectedByte = lastCommentOffset + 160;
  const lastComment = 705;
  const markerButton = (label, number) => `${table} button[aria-label^="${english ? `Inspect ${label} #${number} at` : `查看 ${label} #${number}，`}"]`;
  const upload = (name, bytes) => page.$eval(`${root} input[type=file]`, (input, { name, encoded }) => {
    const dt = new DataTransfer();
    dt.items.add(new File([Uint8Array.from(atob(encoded), char => char.charCodeAt(0))], name, { type: 'image/jpeg' }));
    input.files = dt.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, encoded: bytes.toString('base64') });

  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-jpeg-markers-'));
  const client = await page.browser().target().createCDPSession();
  const contextId = page.browserContext().id;
  const names = new Map();
  const completed = new Set();
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
  client.on('Browser.downloadProgress', ({ guid, state }) => {
    if (state === 'completed') completed.add(names.get(guid));
  });
  const download = async (filename, button, panel = modal) => {
    await clickLabel(page, panel, button);
    for (let attempt = 0; attempt < 100 && !completed.has(filename); attempt++) await new Promise(resolve => setTimeout(resolve, 100));
    assert(completed.has(filename), `JPEG download did not complete: ${filename}`);
    return readFile(resolve(folder, filename));
  };
  const close = async () => {
    await page.waitForFunction(selector => document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  const readPixels = async () => {
    const selector = `${modal} .jpeg-thumbnail-image img`;
    await page.waitForFunction(selector => document.querySelector(selector)?.naturalWidth > 0, {}, selector);
    return page.$eval(selector, img => {
      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const context = canvas.getContext('2d');
      context.drawImage(img, 0, 0);
      return { width: canvas.width, height: canvas.height, rgba: [...context.getImageData(0, 0, canvas.width, canvas.height).data] };
    });
  };
  const rawButton = english ? 'Save original thumbnail bytes' : '保存原始缩略图数据';
  const rowCount = () => page.$$eval(`${table} tbody tr`, rows => rows.length);

  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId: contextId, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 320, height: 740 });
    await waitForSmokeTool(page, 'image');
    await upload('marker-catalog.jpg', data);
    await page.waitForFunction(selector => document.querySelector(`${selector} .image-source-file`)?.textContent.includes('marker-catalog.jpg'), {}, root);
    await openJpeg();
    assert.equal(await rowCount(), 32);
    assert(Number(await page.$eval(table, node => node.getAttribute('aria-rowcount'))) > 705);
    assert(await page.$eval(directory, node => node.scrollWidth <= node.clientWidth + 1));
    assert(await page.$eval(`${table} tbody tr`, row => row.getBoundingClientRect().height <= 95),
      'Each marker keeps its number, type, offset and supporting data together at 320 px');
    await page.setViewport({ width: 1280, height: 800 });
    assert(await page.$eval(table, node => node.tHead.getBoundingClientRect().width > 100
      && node.parentElement.scrollWidth <= node.parentElement.clientWidth + 1));
    await page.setViewport({ width: 320, height: 740 });

    const jump = `${directory} .result-page-jump input`;
    await page.locator(jump).fill('２２');
    await page.focus(jump);
    await page.keyboard.press('Enter');
    await page.waitForSelector(markerButton('COM', 704));
    await page.locator(search).fill(`#${lastComment}`);
    await page.waitForSelector(markerButton('COM', lastComment));
    assert.equal(await rowCount(), 1);
    await page.locator(search).fill(hex(selectedByte));
    const commentButton = markerButton('COM', lastComment);
    await page.focus(commentButton);
    await page.keyboard.press('Enter');
    await page.waitForSelector(`${modal} .image-byte-hex mark`, { visible: true });
    assert.equal(await page.$eval(`${modal} .image-byte-hex mark`, node => node.textContent), data[selectedByte].toString(16).padStart(2, '0').toUpperCase());
    assert.deepEqual(await download(`marker-catalog-COM-${hex(lastCommentOffset)}.bin`, english ? 'Save full marker' : '保存完整标记'), comments.at(-1));
    await clickLabel(page, modalNav, english ? 'Previous marker' : '上一标记');
    await page.waitForFunction(selector => document.querySelector(`${selector} .ant-modal-title`)?.textContent.includes('#704'), {}, modal);
    await close();
    assert(await page.$eval(commentButton, button => document.activeElement === button));

    const exported = JSON.parse(await download('image-structure.json', english ? 'Export JSON' : '导出 JSON', structure));
    assert.equal(exported.data.jpeg.markers[704].offset, lastCommentOffset);
    assert.equal(exported.data.jpeg.markers[704].endOffset, lastCommentOffset + comments.at(-1).length);
    assert.equal(exported.data.jpeg.thumbnailCount, 3);
    assert.equal(exported.data.jpeg.markerCount, exported.data.jpeg.markers.length);

    await page.$eval(search, input => { input.focus(); input.select(); });
    await page.keyboard.press('Backspace');
    await chooseSelectOption(page, `${directory} .app-select`, english ? 'Thumbnail declarations' : '缩略图声明');
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 4, {}, table);
    await page.locator(markerButton('APP0', 2)).click();
    assert.deepEqual(await readPixels(), { width: 1, height: 1, rgba: [255, 0, 0, 255] });
    await page.setViewport({ width: 320, height: 180 });
    await page.waitForFunction(selector => {
      const close = document.querySelector(`${selector} .ant-modal-close`).getBoundingClientRect();
      const body = document.querySelector(`${selector} .ant-modal-body`);
      return close.top >= 0 && close.bottom <= innerHeight && body.scrollWidth <= body.clientWidth + 1;
    }, { timeout: 5000 }, modal);
    await page.setViewport({ width: 320, height: 740 });
    assert.deepEqual(await download('marker-catalog-thumbnail-0x14.rgb', rawButton), rgb);
    const png = await download('marker-catalog-thumbnail-0x14-preview.png', english ? 'Save PNG preview' : '保存 PNG 预览');
    assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
    assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1, 1]);

    await clickLabel(page, modalNav, english ? 'Next marker' : '下一标记');
    assert.deepEqual(await readPixels(), { width: 2, height: 1, rgba: [0, 255, 0, 255, 0, 0, 255, 255] });
    assert.deepEqual(await download(`marker-catalog-thumbnail-${hex(jfxxOffset + 12)}.bin`, rawButton), indices);
    await clickLabel(page, modalNav, english ? 'Next marker' : '下一标记');
    const preview = await readPixels();
    assert.deepEqual([preview.width, preview.height], [3, 2]);
    assert(preview.rgba[0] >= 250 && preview.rgba[1] <= 5);
    assert.deepEqual(await download(`marker-catalog-thumbnail-${hex(exifOffset + 4 + exifTag.length + tiff.length)}.jpg`, rawButton), miniature);
    await clickLabel(page, modalNav, english ? 'Next marker' : '下一标记');
    await page.waitForSelector(`${modal} .analysis-text-warn`);
    assert.equal(await page.$(`${modal} .jpeg-thumbnail-image`), null);
    assert(await page.$eval(modalNav, nav => document.activeElement?.parentElement === nav
      && document.activeElement.getAttribute('aria-disabled') === 'true'), 'Keyboard focus remains on Next at the last marker');

    await close();
    await page.locator(search).fill('missing marker');
    await page.waitForSelector(`${directory} .empty-state`);
    await upload('single-image.jpg', file);
    await page.waitForSelector(`${root} .image-simple-overview`, { visible: true });
    await openJpeg();
    assert.equal(await page.$eval(search, input => input.value), '');
    assert.match(await page.$eval(`${directory} .ant-select-selection-item`, item => item.textContent), /^(All|全部)$/);
    await page.locator(search).fill('FFDA');
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 1
      && document.querySelector(`${selector} tbody tr`).textContent.includes('SOS'), {}, table);
  } finally {
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId: contextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { recursive: true, force: true });
  }
  console.log('JPEG markers passed: 700 comments, bounded directory and byte ranges, RGB/indexed/Exif previews, byte-exact downloads and narrow keyboard navigation.');
}
