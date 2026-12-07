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

const hex = value => `0x${value.toString(16).toUpperCase()}`;
const chunk = (type, payload) => {
  const header = Buffer.alloc(8);
  header.write(type, 0, 'ascii');
  header.writeUInt32LE(payload.length, 4);
  return Buffer.concat([header, payload, Buffer.alloc(payload.length % 2)]);
};
const webp = (...chunks) => {
  const data = Buffer.concat([Buffer.from('WEBP'), ...chunks]);
  const header = Buffer.alloc(8);
  header.write('RIFF');
  header.writeUInt32LE(data.length, 4);
  return Buffer.concat([header, data]);
};

// Canvas may emit a still-image ICC profile and VP8X header, which belong outside ANMF.
export function canvasWebpFrameData(encoded) {
  const imageChunks = [];
  for (let offset = 12; offset + 8 <= encoded.length;) {
    const length = encoded.readUInt32LE(offset + 4);
    const end = offset + 8 + length + (length & 1);
    assert(end <= encoded.length);
    const type = encoded.toString('ascii', offset, offset + 4);
    if (type === 'ALPH') imageChunks.push(encoded.subarray(offset, end));
    if (type === 'VP8 ' || type === 'VP8L') {
      imageChunks.push(encoded.subarray(offset, end));
      return Buffer.concat(imageChunks);
    }
    offset = end;
  }
  throw new Error('Canvas WebP is missing its encoded image');
}

export async function verifyWebpDirectory(page, { english = true, screenshotPrefix } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const panel = `${root} .image-simple-structure-panel`;
  const directory = `${panel} .webp-directory`;
  const table = `${directory} table`;
  const search = `${directory} input[type=search]`;
  const nav = `${directory} .webp-directory-tabs`;
  const modal = '.webp-directory-modal';
  const inspectorNav = `${modal} .webp-inspector-navigation`;
  const newest = `${table} button[aria-label^="${english ? 'Inspect frame #700 at' : '查看帧 #700，'}"]`;
  const insertFile = (name, bytes) => page.$eval(`${root} input[type=file]`, (input, { name, encoded }) => {
    const data = new DataTransfer();
    data.items.add(new File([Uint8Array.from(atob(encoded), value => value.charCodeAt(0))], name, { type: 'image/webp' }));
    input.files = data.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, encoded: bytes.toString('base64') });
  const openLayer = async () => {
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'WEBP');
    await page.waitForSelector(table, { visible: true });
  };
  const count = () => page.$$eval(`${table} tbody tr`, rows => rows.length);
  const close = async () => {
    await page.waitForFunction(selector => document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  const createPatch = async color => Buffer.from(await page.evaluate(async fill => {
    const canvas = document.createElement('canvas');
    canvas.width = 2;
    canvas.height = 2;
    const context = canvas.getContext('2d');
    context.fillStyle = fill;
    context.fillRect(0, 0, 2, 2);
    const image = await new Promise(resolve => canvas.toBlob(resolve, 'image/webp', 1));
    return [...new Uint8Array(await image.arrayBuffer())];
  }, color));
  const [red, green] = (await Promise.all([createPatch('#ff0000'), createPatch('#00ff00')])).map(canvasWebpFrameData);
  const frame = (x, duration, image) => {
    const header = Buffer.of(x / 2, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, duration, 0, 0, 2);
    return chunk('ANMF', Buffer.concat([header, image]));
  };
  const canvas = chunk('VP8X', Buffer.of(2, 0, 0, 0, 3, 0, 0, 1, 0, 0));
  const animation = chunk('ANIM', Buffer.of(0, 0, 0, 0, 0, 0));
  const firstFrame = frame(0, 13, red);
  const ordinary = frame(2, 11, green);
  const last = frame(2, 0, green);
  const privatePayload = Buffer.of(0x12, 0x34, 0x56);
  const privateChunk = chunk('tESt', privatePayload);
  const file = webp(canvas, animation, firstFrame, ...Array(698).fill(ordinary), last, privateChunk);
  const lastOffset = file.length - last.length - privateChunk.length;
  const privateOffset = file.length - privateChunk.length;

  const disposition = await mkdtemp(resolve(tmpdir(), 'fpp-webp-directory-'));
  const client = await page.browser().target().createCDPSession();
  const browserContextId = page.browserContext().id;
  const names = new Map();
  const completed = new Set();
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
  client.on('Browser.downloadProgress', ({ guid, state }) => {
    if (state === 'completed') completed.add(names.get(guid));
  });
  const download = async (name, section, label) => {
    await clickLabel(page, section, label);
    for (let attempt = 0; attempt < 100 && !completed.has(name); attempt++) await new Promise(resolve => setTimeout(resolve, 100));
    assert(completed.has(name), `WebP download did not complete: ${name}`);
    return readFile(resolve(disposition, name));
  };
  const pixels = async kind => {
    const selector = `${modal} .webp-frame-preview[data-preview="${kind}"] img`;
    await page.waitForFunction(selector => document.querySelector(selector)?.naturalWidth > 0, { timeout: 10000 }, selector);
    return page.$eval(selector, img => {
      const surface = document.createElement('canvas');
      surface.width = img.naturalWidth;
      surface.height = img.naturalHeight;
      const context = surface.getContext('2d');
      context.drawImage(img, 0, 0);
      return [surface.width, surface.height, [...context.getImageData(0, 0, surface.width, 1).data]];
    });
  };
  let overrideDecoder = false;
  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: disposition, eventsEnabled: true });
    await page.setViewport({ width: 320, height: 740 });
    await waitForSmokeTool(page, 'image');
    const native = await page.evaluate(async () => typeof ImageDecoder === 'function' && ImageDecoder.isTypeSupported('image/webp'));
    await insertFile('animated-evidence.webp', file);
    await page.waitForFunction(selector => document.querySelector(`${selector} .image-source-file`)?.textContent.includes('animated-evidence.webp'), {}, root);
    await openLayer();
    assert.equal(await count(), 32);
    assert.equal(await page.$eval(table, node => node.getAttribute('aria-rowcount')), '701');
    assert(await page.$eval(directory, node => node.scrollWidth <= node.clientWidth + 1));
    assert(await page.$eval(`${table} tbody tr`, row => row.getBoundingClientRect().height <= 105));
    assert(await page.$eval(panel, node => node.getBoundingClientRect().height < 3_000),
      'A 700-frame directory keeps the structure panel bounded');
    assert(await page.$eval(`${directory} .image-result-pages`, buttons =>
      Math.abs(buttons.firstElementChild.getBoundingClientRect().top - buttons.lastElementChild.getBoundingClientRect().top) <= 1));
    const pager = `${directory} .result-page-jump input`;
    await page.locator(pager).fill('２２');
    await page.focus(pager);
    await page.keyboard.press('Enter');
    await page.waitForSelector(newest);
    assert.deepEqual(await page.$eval(`${directory} .image-result-pages`, pager =>
      [pager.firstElementChild.disabled, pager.lastElementChild.disabled]), [false, true]);
    if (screenshotPrefix) {
      await page.$eval(directory, node => node.scrollIntoView({ block: 'start' }));
      await page.$eval(directory, node => Promise.allSettled(node.getAnimations({ subtree: true }).map(animation => animation.finished)));
      await page.screenshot({ path: screenshotPrefix + '-catalog.png' });
    }
    await page.locator(search).fill('#700');
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 1, {}, table);
    await page.focus(newest);
    await page.keyboard.press('Enter');
    const preview = await pixels(native ? 'composited' : 'patch');
    assert.deepEqual(preview.slice(0, 2), [native ? 4 : 2, 2]);
    const [r, g, b, alpha] = preview[2].slice(-4);
    assert(r < 12 && g > 240 && b < 12 && alpha === 255);
    if (native) assert(preview[2][0] > 240 && preview[2][1] < 12, 'Composited frame contains earlier red pixels outside the patch');
    const facts = await page.$eval(modal, node => node.textContent);
    assert(facts.includes('7,691 ms') && facts.includes('0 ms') && facts.includes(hex(lastOffset)));
    if (screenshotPrefix) {
      await page.waitForFunction(selector => getComputedStyle(document.querySelector(selector)).opacity === '1', {}, modal);
      await page.screenshot({ path: screenshotPrefix + '-frame.png' });
    }
    await page.setViewport({ width: 320, height: 180 });
    await page.waitForFunction(selector => {
      const close = document.querySelector(`${selector} .ant-modal-close`).getBoundingClientRect();
      const body = document.querySelector(`${selector} .ant-modal-body`);
      return close.top >= 0 && close.bottom <= innerHeight && body.scrollWidth <= body.clientWidth + 1;
    }, { timeout: 5000 }, modal);
    await page.setViewport({ width: 320, height: 740 });
    assert.deepEqual(await download(`animated-evidence-ANMF-${hex(lastOffset)}.bin`, modal, english ? 'Save original chunk' : '保存原始数据块'), last);
    if (native) {
      const png = await download('animated-evidence-frame-700.png', modal, english ? 'Save PNG' : '保存 PNG');
      assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
      assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [4, 2]);
    }
    await close();
    assert(await page.$eval(newest, button => document.activeElement === button));

    await page.locator(search).fill('#699');
    const penultimate = `${table} button[aria-label^="${english ? 'Inspect frame #699 at' : '查看帧 #699，'}"]`;
    await page.locator(penultimate).click();
    await page.waitForSelector(inspectorNav, { visible: true });
    await clickLabel(page, inspectorNav, english ? 'Next frame' : '下一帧');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('#700'), {}, `${modal} .ant-modal-title`);
    await close();
    assert(await page.$eval(penultimate, button => document.activeElement === button));
    await page.locator(search).fill('#700');
    await chooseSelectOption(page, `${directory} .app-select`, english ? 'Zero duration' : '零时长');
    await page.waitForSelector(newest);
    await clickLabel(page, nav, english ? 'RIFF chunks (703)' : 'RIFF 数据块 (703)');
    const target = `${table} button[aria-label^="${english ? 'Inspect chunk #703 at' : '查看数据块 #703，'}"]`;
    await page.locator(search).fill('test');
    await page.waitForSelector(target);
    assert.equal(await count(), 1);
    await page.locator(search).fill(hex(privateOffset + privateChunk.length - 1));
    await page.locator(target).click();
    await page.waitForSelector(`${modal} .image-byte-hex mark`);
    assert.equal(await page.$eval(`${modal} .image-byte-hex mark`, node => node.textContent), '00');
    assert.deepEqual(await download(`animated-evidence-tESt-${hex(privateOffset)}.bin`, modal, english ? 'Save original chunk' : '保存原始数据块'), privateChunk);
    assert.deepEqual(await download(`animated-evidence-tESt-payload-${hex(privateOffset + 8)}.bin`, modal, english ? 'Save payload' : '保存载荷'), privatePayload);
    await close();

    const full = JSON.parse(await download('image-structure.json', panel, english ? 'Export JSON' : '导出 JSON'));
    assert.equal(full.data.webp.frames.length, 700);
    assert.equal(full.data.webp.chunks.length, 703);
    assert.equal(full.data.webp.frames[699].offset, lastOffset);
    await clickLabel(page, nav, english ? 'Frames (700)' : '帧 (700)');
    assert.equal(await page.$eval(search, input => input.value), '#700');
    assert.match(await page.$eval(`${directory} .ant-select-selection-item`, item => item.textContent), /^(Zero duration|零时长)$/);

    if (native) {
      await page.evaluate(() => {
        const original = Object.getOwnPropertyDescriptor(window, 'ImageDecoder');
        Object.defineProperty(window, 'ImageDecoder', { configurable: true, value: undefined });
        window.restoreWebpDecoder = () => {
          if (original) Object.defineProperty(window, 'ImageDecoder', original);
          else delete window.ImageDecoder;
          delete window.restoreWebpDecoder;
        };
      });
      overrideDecoder = true;
    }
    await page.locator(newest).click();
    const patch = await pixels('patch');
    assert.deepEqual(patch.slice(0, 2), [2, 2]);
    assert.deepEqual(await download('animated-evidence-frame-700-patch.webp', modal, english ? 'Save frame patch' : '保存帧更新区域'), webp(green));
    const nextButton = `${inspectorNav} button:last-child`;
    await page.focus(nextButton);
    assert.equal(await page.$eval(nextButton, button => button.getAttribute('aria-disabled')), 'true');
    await close();

    await insertFile('still.webp', webp(green));
    await page.waitForSelector(`${root} .image-simple-overview`, { visible: true });
    await openLayer();
    assert.equal(await page.$eval(search, input => input.value), '');
    assert.equal(await count(), 1);
    const badFrame = Buffer.from(firstFrame);
    badFrame.write('JUNK', 24, 'ascii');
    await insertFile('broken-frame.webp', webp(canvas, animation, badFrame));
    await page.waitForFunction(selector => document.querySelector(`${selector} .image-source-file`)?.textContent.includes('broken-frame.webp'), {}, root);
    await openLayer();
    await page.locator(search).fill('ANMF');
    const brokenChunk = `${table} button[aria-label^="${english ? 'Inspect chunk #3 at' : '查看数据块 #3，'}"]`;
    await page.locator(brokenChunk).click();
    await page.waitForSelector(`${modal} .analysis-text-warn`, { visible: true });
    assert.equal(await page.$(`${modal} .webp-frame-preview`), null);
    assert.deepEqual(await download(`broken-frame-ANMF-${hex(12 + canvas.length + animation.length)}.bin`,
      modal, english ? 'Save original chunk' : '保存原始数据块'), badFrame);
    await close();
  } finally {
    if (overrideDecoder) await page.evaluate(() => window.restoreWebpDecoder());
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(disposition, { recursive: true, force: true });
  }
  console.log('WebP directory passed: 700 frames, independent views, exact RIFF and payload bytes, composited and fallback imagery, keyboard focus and 320 px controls.');
}
