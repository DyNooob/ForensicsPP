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
const u32 = (...values) => {
  const buffer = Buffer.alloc(values.length * 4);
  values.forEach((value, index) => buffer.writeUInt32BE(value, index * 4));
  return buffer;
};
const box = (type, ...payload) => {
  const data = Buffer.concat(payload);
  return Buffer.concat([u32(data.length + 8), Buffer.from(type, 'latin1'), data]);
};

export async function verifyHeifDirectory(page, { english = true, screenshotPrefix } = {}) {
  const root = '[data-tool-id="image"]:not([hidden])';
  const panel = `${root} .image-simple-structure-panel`;
  const directory = `${panel} .heif-box-directory`;
  const modes = `${directory} .heif-directory-tabs`;
  const table = `${directory} table`;
  const search = `${directory} input[type=search]`;
  const modal = '.heif-box-modal';
  const children = `${modal} .heif-box-children`;
  const breadcrumb = `${modal} .heif-box-path`;
  const inspect = (type, number) => `${table} button[aria-label^="${english ? `Inspect ${type} #${number} at` : `查看 ${type} #${number}，`}"]`;
  const childButtons = `${children} li button:has(code)`;
  const enterChild = async (type, offset) => {
    await page.waitForFunction((selector, type, offset) =>
      [...document.querySelectorAll(selector)].some(button => button.textContent === type + offset), {}, childButtons, type, hex(offset));
    await clickLabel(page, children, type + hex(offset));
    await page.waitForFunction((selector, type) => document.querySelector(`${selector} .ant-modal-title`)?.textContent.startsWith(type),
      {}, modal, type + ' ·');
  };

  const ftyp = box('ftyp', Buffer.from('avif'), u32(0), Buffer.from('avifmif1'));
  const free = box('free');
  const ispe = box('ispe', u32(0, 24, 18));
  const property = box('pasp', u32(1, 1));
  const ipco = box('ipco', ...Array(10).fill(property), ispe);
  const iprp = box('iprp', ipco);
  const pitm = box('pitm', u32(0x01000000, 80_000));
  const infe = box('infe', u32(0x03000000, 80_000), Buffer.of(0, 0), Buffer.from('av01Primary evidence\0'));
  const iinf = box('iinf', u32(0), Buffer.of(0, 1), infe);
  const dimg = box('dimg', u32(80_000), Buffer.of(0, 2), u32(80_001, 80_002));
  const iref = box('iref', u32(0x01000000), dimg);
  const validSibling = box('free', Buffer.from('retained child'));
  const dinf = box('dinf', validSibling, u32(40), Buffer.from('dref'), u32(0));
  const meta = box('meta', u32(0), iprp, pitm, iinf, iref, dinf);
  const uuidHeader = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const uuidPayload = Buffer.from('UUID evidence');
  const uuid = Buffer.concat([u32(1), Buffer.from('uuid'), u32(0, 32 + uuidPayload.length), uuidHeader, uuidPayload]);
  const mdat = Buffer.concat([u32(0), Buffer.from('mdat'), box('free', Buffer.from('media bytes'))]);
  const file = Buffer.concat([ftyp, ...Array(700).fill(free), meta, uuid, mdat]);
  const metaOffset = ftyp.length + 700 * free.length;
  const iprpOffset = metaOffset + 12;
  const ipcoOffset = iprpOffset + 8;
  const ispeOffset = ipcoOffset + 8 + 10 * property.length;
  const pitmOffset = iprpOffset + iprp.length;
  const iinfOffset = pitmOffset + pitm.length;
  const irefOffset = iinfOffset + iinf.length;
  const dinfOffset = irefOffset + iref.length;
  const uuidOffset = metaOffset + meta.length;
  const mdatOffset = uuidOffset + uuid.length;

  const openLayer = async () => {
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'HEIF/AVIF');
    await page.waitForSelector(table, { visible: true });
  };
  const upload = (name, bytes) => page.$eval(`${root} input[type=file]`, (input, { name, base64 }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(atob(base64), value => value.charCodeAt(0))], name, { type: 'image/avif' }));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, base64: bytes.toString('base64') });
  const close = async () => {
    await page.waitForFunction(selector => document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  const rows = () => page.$$eval(`${table} tbody tr`, list => list.length);
  const readTitle = () => page.$eval(`${modal} .ant-modal-title`, title => title.textContent);
  const findOffset = offset => page.locator(search).fill(hex(offset));

  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-heif-directory-'));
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
    assert(completed.has(name), `HEIF download did not complete: ${name}`);
    return readFile(resolve(folder, name));
  };
  const full = english ? 'Save full box' : '保存完整数据块';
  const payload = english ? 'Save payload' : '保存载荷';

  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 320, height: 740 });
    await waitForSmokeTool(page, 'image');
    await upload('box-evidence.avif', file);
    await page.waitForFunction(selector => document.querySelector(`${selector} .image-source-file`)?.textContent.includes('box-evidence.avif'), {}, root);
    await openLayer();
    assert.equal(await rows(), 32);
    assert.equal(await page.$eval(table, node => node.getAttribute('aria-rowcount')), '705');
    assert(await page.$eval(panel, node => node.getBoundingClientRect().height < 3000));
    assert(await page.$eval(directory, node => node.scrollWidth <= node.clientWidth + 1));
    await page.setViewport({ width: 1280, height: 800 });
    assert(await page.$eval(table, node => node.tHead.getBoundingClientRect().width > 100));
    await page.setViewport({ width: 320, height: 740 });

    const pageInput = `${directory} .result-page-jump input`;
    await page.locator(pageInput).fill('２２');
    await page.focus(pageInput);
    await page.keyboard.press('Enter');
    const metaButton = inspect('meta', 702);
    await page.waitForSelector(metaButton);
    if (screenshotPrefix) {
      await page.$eval(directory, node => node.scrollIntoView({ block: 'start' }));
      await page.$eval(directory, node => Promise.allSettled(node.getAnimations({ subtree: true }).map(animation => animation.finished)));
      await page.screenshot({ path: screenshotPrefix + '-catalog.png' });
    }
    await page.focus(metaButton);
    await page.keyboard.press('Enter');
    await enterChild('iprp', iprpOffset);
    await enterChild('ipco', ipcoOffset);
    assert.equal((await page.$$eval(`${children} li`, list => list.length)), 8);
    const childPage = `${children} .result-page-jump input`;
    await page.locator(childPage).fill('2');
    await page.focus(childPage);
    await page.keyboard.press('Enter');
    await enterChild('ispe', ispeOffset);
    assert.match(await page.$eval(modal, node => node.textContent), /24 × 18/);
    assert.equal(await page.$eval(`${breadcrumb} [aria-current]`, node => node.textContent), 'ispe');
    assert.deepEqual(await page.$$eval(`${breadcrumb} button`, buttons => buttons.map(button => button.textContent)), ['meta', 'iprp', 'ipco']);
    await page.setViewport({ width: 320, height: 180 });
    await page.waitForFunction(selector => {
      const close = document.querySelector(`${selector} .ant-modal-close`).getBoundingClientRect();
      const body = document.querySelector(`${selector} .ant-modal-body`);
      return close.top >= 0 && close.bottom <= innerHeight && body.scrollWidth <= body.clientWidth + 1;
    }, { timeout: 5000 }, modal);
    await page.setViewport({ width: 320, height: 740 });
    if (screenshotPrefix) await page.screenshot({ path: screenshotPrefix + '-box.png' });
    assert.deepEqual(await download(`box-evidence-ispe-${hex(ispeOffset)}.bin`, full), ispe);
    await clickLabel(page, breadcrumb, 'ipco');
    await page.waitForFunction(selector => document.querySelector(selector)?.value === '2', {}, childPage);
    await close();
    assert(await page.$eval(metaButton, button => document.activeElement === button));

    await page.locator(search).fill('#703');
    await page.locator(inspect('uuid', 703)).click();
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('00112233445566778899aabbccddeeff'), {}, modal);
    assert.match(await page.$eval(modal, node => node.textContent), /64 bit/);
    assert.deepEqual(await download(`box-evidence-uuid-${hex(uuidOffset)}-payload.bin`, payload), uuidPayload);
    await close();

    await findOffset(mdatOffset + 8);
    await page.locator(inspect('mdat', 704)).click();
    await page.waitForSelector(`${modal} .image-byte-hex mark`, { visible: true });
    assert.match(await page.$eval(modal, node => node.textContent), /Through EOF|延伸至文件末尾/);
    assert.deepEqual(await download(`box-evidence-mdat-${hex(mdatOffset)}.bin`, full), mdat);
    const next = `${modal} .heif-box-inspector-navigation button:last-child`;
    await page.focus(next);
    assert.equal(await page.$eval(next, button => button.getAttribute('aria-disabled')), 'true');
    await close();

    await page.locator(search).fill('meta/iprp/ipco/ispe');
    await page.waitForSelector(`${directory} .empty-state`, { visible: true });
    const allLabel = await page.$eval(`${modes} button:last-child`, button => button.textContent.trim());
    assert.match(allLabel, /All levels|所有层级/);
    await clickLabel(page, modes, allLabel);
    await page.waitForSelector(`${table} tbody tr`);
    assert.equal(await rows(), 1);
    await findOffset(ispeOffset + 12);
    await page.waitForFunction(selector => document.querySelectorAll(`${selector} tbody tr`).length === 4, {}, table);
    assert.match(await page.$eval(`${table} tbody tr:first-child`, row => row.textContent), /ispe/);
    await page.locator(`${table} tbody tr:first-child button`).click();
    await page.waitForSelector(`${modal} .image-byte-hex mark`, { visible: true });
    assert.match(await readTitle(), /^ispe/);
    await close();

    await findOffset(irefOffset + 12 + 10);
    await page.locator(`${table} tbody tr:first-child button[aria-label*="dimg"]`).click();
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('80001, 80002'), {}, modal);
    assert.match(await readTitle(), /^dimg/);
    await clickLabel(page, `${modal} .heif-item-links`, english ? 'Item #80000' : '项目 #80000');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('Primary evidence'), {}, modal);
    assert.match(await readTitle(), /^infe/);
    await page.locator(`${modal} .heif-item-back`).click();
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.startsWith('dimg ·'), {}, `${modal} .ant-modal-title`);
    await close();

    await findOffset(dinfOffset + 8 + validSibling.length);
    await page.locator(`${table} tbody tr:first-child button[aria-label*="dinf"]`).click();
    await page.waitForSelector(`${modal} .analysis-text-warn`, { visible: true });
    assert.match(await readTitle(), /^dinf/);
    assert.match(await page.$eval(`${modal} .analysis-text-warn`, node => node.textContent), /dref/);
    await close();

    const result = JSON.parse(await download('image-structure.json', english ? 'Export JSON' : '导出 JSON', panel));
    assert.equal(result.data.heif.boxes.length, 704);
    assert.deepEqual(result.data.heif.nestedBoxes.find(box => box.type === 'ispe'),
      { type: 'ispe', offset: ispeOffset, dataOffset: ispeOffset + 8, end: ispeOffset + ispe.length, toEof: false, parentOffset: ipcoOffset });
    await upload('different.avif', Buffer.concat([ftyp, box('meta', u32(0)), box('mdat', Buffer.of(0))]));
    await page.waitForSelector(`${root} .image-simple-overview`, { visible: true });
    await openLayer();
    assert.equal(await page.$eval(search, input => input.value), '');
    assert.equal(await rows(), 3);
  } finally {
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { recursive: true, force: true });
  }
  console.log('HEIF / AVIF directory passed: 704 top-level boxes, nested paging and ancestry, exact extended/EOF bytes, item references, malformed child ranges and 320 px keyboard navigation.');
}
