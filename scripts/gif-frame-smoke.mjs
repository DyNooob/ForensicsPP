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

export async function verifyGifFrameDirectory(page, { english = true } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const directory = `${root} .gif-frame-directory`;
  const table = `${directory} table`;
  const search = `${directory} input[type=search]`;
  const modal = '.gif-frame-modal';
  const preview = `${modal} .gif-frame-preview`;
  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-gif-frames-'));
  const client = await page.browser().target().createCDPSession();
  const contextId = page.browserContext().id;
  const downloadNames = new Map();
  const completed = new Set();
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => downloadNames.set(guid, suggestedFilename));
  client.on('Browser.downloadProgress', ({ guid, state }) => {
    if (state === 'completed') completed.add(downloadNames.get(guid));
  });
  const readDownload = async (filename, action) => {
    await action();
    for (let attempt = 0; attempt < 100 && !completed.has(filename); attempt++) await new Promise(resolve => setTimeout(resolve, 100));
    assert(completed.has(filename), `GIF download did not complete: ${filename}`);
    return readFile(resolve(folder, filename));
  };

  const header = Buffer.concat([Buffer.from('GIF89a'), Buffer.of(2, 0, 1, 0, 0x81, 0, 0, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255)]);
  const control = (delay, packed = 4) => Buffer.of(0x21, 0xf9, 4, packed, delay, 0, 0, 0);
  const image = (left, pixel, palette = []) => Buffer.of(0x2c, left, 0, 0, 0, 1, 0, 1, 0, palette.length ? 0x80 : 0,
    ...palette, 2, 2, 0x44 | (pixel << 3), 1, 0);
  const ordinary = Array.from({ length: 699 }, (_, index) => Buffer.concat([control(index === 698 ? 0 : 10), image(index === 0 ? 0 : 1, index === 0 ? 1 : 2)]));
  const comment = Buffer.of(0x21, 0xfe, 1, 0x41, 0);
  const lastControl = control(13, 5);
  const lastImage = image(1, 1, [0, 0, 0, 255, 255, 0]);
  const controlOffset = header.length + ordinary.reduce((sum, value) => sum + value.length, 0);
  const imageOffset = controlOffset + lastControl.length + comment.length;
  const bytes = Buffer.concat([header, ...ordinary, lastControl, comment, lastImage, Buffer.of(0x3b)]);
  const hex = offset => `0x${offset.toString(16).toUpperCase()}`;
  const locate = id => `${table} button[aria-label^="${english ? `Inspect frame ${id} at` : `查看第 ${id} 帧，`}"]`;
  const upload = (name, data) => page.$eval(`${root} input[type=file]`, (input, { name, encoded }) => {
    const dt = new DataTransfer();
    dt.items.add(new File([Uint8Array.from(atob(encoded), char => char.charCodeAt(0))], name, { type: 'image/gif' }));
    input.files = dt.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, encoded: data.toString('base64') });
  const openGif = async () => {
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'GIF');
    await page.waitForSelector(table, { visible: true });
  };
  const readPixels = async kind => {
    const selector = `${preview}[data-preview=${kind}] img`;
    await page.waitForFunction(selector => document.querySelector(selector)?.naturalWidth > 0, { timeout: 10000 }, selector);
    return page.$eval(selector, img => {
      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0);
      return [...ctx.getImageData(0, 0, canvas.width, canvas.height).data];
    });
  };
  const close = async () => {
    await page.waitForFunction(selector => document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  let disabledDecoder = false;
  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId: contextId, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 320, height: 740 });
    await waitForSmokeTool(page, 'image');
    const native = await page.evaluate(() => typeof ImageDecoder === 'function');
    await upload('long-animation.gif', bytes);
    await page.waitForFunction(selector => document.querySelector(`${selector} .image-source-file`)?.textContent.includes('long-animation.gif'), {}, root);
    await openGif();
    assert.equal((await page.$$(`${table} tbody tr`)).length, 32);
    assert.equal(await page.$eval(table, node => node.getAttribute('aria-rowcount')), '701');
    assert.equal(await page.$eval(directory, node => node.scrollWidth - node.clientWidth), 0);
    assert.match(await page.$eval(`${root} .image-simple-structure-panel`, node => node.textContent), /69,930 ms/);

    const jump = `${directory} .result-page-jump input`;
    await page.locator(jump).fill('２２');
    await page.focus(jump);
    await page.keyboard.press('Enter');
    await page.waitForFunction(selector => document.querySelector(`${selector} tbody tr`)?.getAttribute('aria-rowindex') === '674', {}, table);
    const previous = locate(699);
    await page.focus(previous);
    await page.keyboard.press('Enter');
    assert.deepEqual(await readPixels(native ? 'composited' : 'patch'), native ? [255, 0, 0, 255, 0, 255, 0, 255] : [0, 255, 0, 255]);
    await clickLabel(page, `${modal} .gif-frame-inspector-navigation`, english ? 'Next frame' : '下一帧');
    await page.waitForFunction(selector => document.querySelector(`${selector} .ant-modal-title`)?.textContent.includes('#700'), {}, modal);
    assert.deepEqual(await readPixels(native ? 'composited' : 'patch'), native ? [255, 0, 0, 255, 255, 255, 0, 255] : [255, 255, 0, 255]);
    const facts = await page.$eval(modal, node => node.textContent);
    for (const value of ['69,800 ms', '130 ms', hex(controlOffset), hex(imageOffset)]) assert(facts.includes(value));
    await page.setViewport({ width: 320, height: 180 });
    await page.waitForFunction(selector => {
      const close = document.querySelector(`${selector} .ant-modal-close`).getBoundingClientRect();
      const body = document.querySelector(`${selector} .ant-modal-body`);
      return close.top >= 0 && close.bottom <= innerHeight && body.scrollWidth <= body.clientWidth + 1;
    }, { timeout: 5000 }, modal);
    await page.setViewport({ width: 320, height: 740 });
    assert.deepEqual(await readDownload(`long-animation-frame-700-image-block-${hex(imageOffset)}.bin`,
      () => clickLabel(page, modal, english ? 'Save original image block' : '保存原始图像块')), lastImage);
    assert.deepEqual(await readDownload(`long-animation-frame-700-control-block-${hex(controlOffset)}.bin`,
      () => clickLabel(page, modal, english ? 'Save graphic control block' : '保存图形控制块')), lastControl);
    if (native) {
      const png = await readDownload('long-animation-frame-700.png', () => clickLabel(page, modal, english ? 'Save PNG' : '保存 PNG'));
      assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
      assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [2, 1]);
    }
    await close();
    assert(await page.$eval(previous, node => document.activeElement === node));

    await page.locator(search).fill('#700');
    await page.locator(locate(700)).click();
    await readPixels(native ? 'composited' : 'patch');
    await clickLabel(page, `${modal} .gif-frame-inspector-navigation`, english ? 'Previous frame' : '上一帧');
    await page.waitForFunction(selector => document.querySelector(`${selector} .ant-modal-title`)?.textContent.includes('#699'), {}, modal);
    await close();
    assert(await page.$eval(locate(700), node => document.activeElement === node));
    await page.$eval(search, input => { input.focus(); input.select(); });
    await page.keyboard.press('Backspace');

    await chooseSelectOption(page, `${directory} .app-select`, english ? 'Declares zero delay' : '声明零延迟');
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 1, {}, table);
    assert(await page.$(previous));
    await chooseSelectOption(page, `${directory} .app-select`, english ? 'Has local color table' : '有局部色表');
    await page.locator(search).fill(hex(controlOffset + 1));
    await page.waitForSelector(locate(700));
    assert.equal((await page.$$(`${table} tbody tr`)).length, 1);
    const exported = JSON.parse(await readDownload('image-structure.json',
      () => clickLabel(page, `${root} .image-simple-structure-panel`, english ? 'Export JSON' : '导出 JSON')));
    assert.equal(exported.data.gif.frames.length, 700);
    assert.equal(exported.data.gif.frames[699].offset, imageOffset);

    if (native) {
      await page.evaluate(() => {
        const descriptor = Object.getOwnPropertyDescriptor(window, 'ImageDecoder');
        Object.defineProperty(window, 'ImageDecoder', { configurable: true, value: undefined });
        window.restoreGifDecoder = () => {
          if (descriptor) Object.defineProperty(window, 'ImageDecoder', descriptor);
          else delete window.ImageDecoder;
          delete window.restoreGifDecoder;
        };
      });
      disabledDecoder = true;
    }
    await page.locator(locate(700)).click();
    assert.deepEqual(await readPixels('patch'), [255, 255, 0, 255]);
    const patch = await readDownload('long-animation-frame-700-patch.gif',
      () => clickLabel(page, modal, english ? 'Save frame patch' : '保存帧更新区域'));
    assert.equal(patch.subarray(0, 6).toString(), 'GIF89a');
    assert.deepEqual([patch.readUInt16LE(6), patch.readUInt16LE(8)], [1, 1]);
    await close();
    await page.locator(search).fill(hex(controlOffset + lastControl.length + 1));
    await page.waitForSelector(`${directory} .empty-state`);
    await upload('single-frame.gif', Buffer.concat([header, ordinary[0], Buffer.of(0x3b)]));
    await page.waitForSelector(`${root} .image-simple-overview`, { visible: true });
    await openGif();
    assert.equal(await page.$eval(search, input => input.value), '');
    assert.equal((await page.$$(`${table} tbody tr`)).length, 1);
  } finally {
    if (disabledDecoder) await page.evaluate(() => window.restoreGifDecoder());
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId: contextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { recursive: true, force: true });
  }
  console.log('GIF frames passed: 700-frame index, exact declared offsets, composition and patch pixels, byte downloads and PNG, narrow controls and keyboard focus.');
}
