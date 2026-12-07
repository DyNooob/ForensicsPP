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

const root = '[data-tool-id="image"]:not([hidden])';
const explorer = `${root} .tiff-directory`;
const directory = `${explorer} .tiff-directory-controls .app-select`;
const search = `${explorer} .tiff-directory-controls label > input[type=search]`;
const modal = '.tiff-directory-modal';
const pageJump = `${explorer} .result-page-jump input`;
const field = index => `${explorer} [data-tiff-entry="${index}"]`;
const follow = index => `${explorer} [data-tiff-field="${index}"]`;
const firstCount = 650;
const next = 7900;
const exif = 8000;
const gps = 8050;
const sub = 8120;
const refs = 8200;
const valueOffset = 8300;

function makeTiff() {
  const bytes = Buffer.alloc(8600);
  bytes.write('II');
  bytes.writeUInt16LE(42, 2);
  bytes.writeUInt32LE(8, 4);
  const writeIfd = (offset, entries, sibling = 0) => {
    bytes.writeUInt16LE(entries.length, offset);
    for (const [index, [tag, type, count, value]] of entries.entries()) {
      const position = offset + 2 + index * 12;
      bytes.writeUInt16LE(tag, position);
      bytes.writeUInt16LE(type, position + 2);
      bytes.writeUInt32LE(count, position + 4);
      bytes.writeUInt32LE(value, position + 8);
    }
    bytes.writeUInt32LE(sibling, offset + 2 + entries.length * 12);
  };
  const rootEntries = [[256, 4, 1, 640], [257, 4, 1, 480], [330, 13, 2, refs], [34665, 4, 1, exif], [34853, 4, 1, gps]];
  while (rootEntries.length < firstCount - 1) rootEntries.push([53000 + rootEntries.length, 4, 1, rootEntries.length]);
  rootEntries.push([271, 2, 3, 0x004151]);
  writeIfd(8, rootEntries, next);
  writeIfd(next, [[256, 4, 1, 80]], 8);
  writeIfd(exif, [[36867, 2, 20, valueOffset], [37500, 7, 200, valueOffset + 32]]);
  writeIfd(gps, [[1, 2, 2, 0x4e]]);
  writeIfd(sub, [[257, 4, 1, 60]]);
  bytes.writeUInt32LE(sub, refs);
  bytes.writeUInt32LE(0xffffffff, refs + 4);
  bytes.write('2026:12:05 15:22:34\0', valueOffset);
  for (let i = 0; i < 200; i++) bytes[valueOffset + 32 + i] = i;
  return bytes;
}

export async function verifyTiffDirectory(page, { english = true, screenshotPrefix } = {}) {
  const bytes = makeTiff();
  const upload = (name, data) => page.$eval(`${root} input[type=file]`, (input, { name, encoded }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(atob(encoded), value => value.charCodeAt(0))], name, { type: 'image/tiff' }));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, encoded: data.toString('base64') });
  const openLayer = async (name, data) => {
    await upload(name, data);
    await page.waitForFunction((selector, name) => document.querySelector(`${selector} .image-source-file`)?.textContent.includes(name), {}, root, name);
    await clickLabel(page, `${root} .image-page-tabs`, english ? 'Structure' : '结构');
    await clickLabel(page, `${root} .image-format-layer-tabs`, 'TIFF');
    await page.waitForSelector(field(0), { visible: true });
  };
  const address = offset => '0x' + offset.toString(16).toUpperCase();
  const at = offset => page.waitForFunction((selector, offset) =>
    document.querySelector(selector)?.textContent.split(' · ').includes(offset), {}, `${directory} .ant-select-selection-item`, address(offset));
  const close = async () => {
    await page.waitForFunction(selector => !!document.activeElement?.closest('.ant-modal-wrap')?.querySelector(selector), {}, modal);
    await page.keyboard.press('Escape');
    await page.waitForSelector(modal, { hidden: true });
  };
  const checkFits = selector => page.$eval(selector, element => element.scrollWidth <= element.clientWidth + 1);
  const waitForFocus = selector => page.waitForFunction(selector => document.activeElement === document.querySelector(selector), {}, selector);
  const rowText = () => page.$$eval(`${explorer} .responsive-data-table tbody tr`, rows => rows.map(row => row.textContent));
  const lookup = async (query, index) => {
    await page.locator(search).fill(query);
    await page.waitForFunction((selector, button) => {
      const table = document.querySelector(selector);
      return table.querySelectorAll('.responsive-data-table tbody tr').length === 1 && !!table.querySelector(button);
    }, {}, explorer, field(index).slice(explorer.length + 1));
  };

  const folder = await mkdtemp(resolve(tmpdir(), 'fpp-tiff-directory-'));
  const client = await page.browser().target().createCDPSession();
  const browserContextId = page.browserContext().id;
  const names = new Map();
  const states = new Map();
  client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(suggestedFilename, guid));
  client.on('Browser.downloadProgress', ({ guid, state }) => states.set(guid, state));
  const download = async (name, expected) => {
    await page.locator(`${modal} .tiff-save-bytes`).click();
    for (let step = 0; step < 100 && states.get(names.get(name)) !== 'completed'; step++) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(states.get(names.get(name)), 'completed', name);
    assert.deepEqual(await readFile(resolve(folder, names.get(name))), expected);
  };
  const expectDirectoryOptions = async count => {
    await page.locator(`${directory} .ant-select-selector`).click();
    const options = '.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option';
    await page.waitForFunction((selector, count) => document.querySelectorAll(selector).length === count, {}, options, count);
    await page.keyboard.press('Escape');
    await page.waitForSelector(options, { hidden: true });
  };

  try {
    await client.send('Browser.setDownloadBehavior', { behavior: 'allowAndName', browserContextId, downloadPath: folder, eventsEnabled: true });
    await page.setViewport({ width: 1100, height: 820 });
    await waitForSmokeTool(page, 'image');
    await openLayer('linked-evidence.tiff', bytes);
    await at(8);
    await expectDirectoryOptions(5);
    assert.equal(await page.$eval(`${explorer} .responsive-data-table`, node => node.getAttribute('aria-rowcount')), '651');
    await page.locator(pageJump).fill('２８');
    await page.focus(pageJump);
    await page.keyboard.press('Enter');
    await page.waitForSelector(field(649));
    assert((await rowText()).at(-1).includes('QA'));
    await page.locator(`${explorer} .tiff-directory-next`).click();
    await at(next);
    assert.match((await rowText())[0], /ImageWidth.*80/);
    await page.locator(`${explorer} .tiff-directory-back`).click();
    await at(8);
    await page.waitForSelector(field(649));
    await lookup('exififd', 3);
    await page.focus(follow(3));
    await page.keyboard.press('Enter');
    await at(exif);
    await waitForFocus(`${explorer} .tiff-directory-heading`);
    await page.locator(`${explorer} .tiff-directory-back`).click();
    await at(8);
    await waitForFocus(follow(3));
    assert.equal(await page.$eval(search, node => node.value), 'exififd');

    await page.setViewport({ width: 320, height: 740 });
    await lookup('0x14a', 2);
    await page.locator(field(2)).click();
    await page.waitForSelector(`${modal} [data-tiff-link="${sub}"]`, { visible: true });
    assert.match(await page.$eval(modal, node => node.textContent), /0xFFFFFFFF/);
    await page.locator(`${modal} [data-tiff-link="${sub}"]`).click();
    await page.waitForSelector(modal, { hidden: true });
    await at(sub);
    await waitForFocus(`${explorer} .tiff-directory-heading`);
    assert.match((await rowText())[0], /ImageLength.*60/);
    await page.locator(`${explorer} .tiff-directory-back`).click();
    await waitForFocus(field(2));
    assert.equal(await page.$eval(search, node => node.value), '0x14a');
    assert(await checkFits(`${explorer} .tiff-directory-scroll`));

    await chooseSelectOption(page, directory, address(gps), address(gps));
    await at(gps);
    assert.match((await rowText())[0], /GPSLatitudeRef.*N/);
    await chooseSelectOption(page, directory, address(exif), address(exif));
    await at(exif);
    await lookup('@' + (valueOffset + 11), 0);
    await page.locator(field(0)).click();
    await page.waitForSelector(`${modal} .image-byte-hex mark`, { visible: true });
    assert.equal(await page.$eval(`${modal} .image-byte-hex mark`, node => node.textContent),
      bytes[valueOffset + 11].toString(16).toUpperCase());
    assert(await checkFits(`${modal} .ant-modal-body`));
    if (screenshotPrefix) {
      await page.waitForFunction(selector => getComputedStyle(document.querySelector(selector)).opacity === '1', {}, modal);
      await page.screenshot({ path: screenshotPrefix + '-value.png' });
    }
    await download('linked-evidence-tiff-value-0x206C.bin', bytes.subarray(valueOffset, valueOffset + 20));
    await clickLabel(page, modal, english ? 'Entry bytes' : '条目字节');
    await download('linked-evidence-tiff-record-0x1F42.bin', bytes.subarray(exif + 2, exif + 14));
    await close();

    await lookup('@0x' + (valueOffset + 32 + 169).toString(16), 1);
    await page.locator(field(1)).click();
    await page.waitForSelector(`${modal} .image-byte-hex mark`, { visible: true });
    assert.equal(await page.$eval(`${modal} .image-byte-hex mark`, node => node.textContent), 'A9');
    await download('linked-evidence-tiff-value-0x208C.bin', bytes.subarray(valueOffset + 32, valueOffset + 232));
    await close();

    await page.setViewport({ width: 320, height: 180 });
    await page.locator(`${explorer} .tiff-directory-bytes`).click();
    const closeButton = `${modal} .ant-modal-close`;
    await page.waitForFunction(selector => {
      const node = document.querySelector(selector);
      if (!node) return false;
      const { x, y, width, height } = node.getBoundingClientRect();
      return node.contains(document.elementFromPoint(x + width / 2, y + height / 2));
    }, {}, closeButton);
    await download('linked-evidence-tiff-ifd-0x1F40.bin', bytes.subarray(exif, exif + 30));
    await close();

    await page.setViewport({ width: 320, height: 740 });
    await openLayer('truncated-evidence.tiff', bytes.subarray(0, next + 1));
    await at(8);
    await expectDirectoryOptions(1);
    assert.equal(await page.$eval(search, node => node.value), '');
    assert.equal(await page.$(`${explorer} .tiff-directory-next`), null);
    assert.equal(await page.$(follow(3)), null);
    assert(await page.$eval(`${explorer} .tiff-directory-pagination .image-result-pages`, node => {
      const buttons = [...node.children].filter(child => child.tagName === 'BUTTON');
      return buttons.length === 2 && Math.abs(buttons[0].getBoundingClientRect().top - buttons[1].getBoundingClientRect().top) < 1;
    }), 'TIFF previous and next page actions stay on the same line at 320px');
    const findings = `${root} .tiff-format-findings`;
    await page.locator(`${findings} summary`).click();
    assert.match(await page.$eval(findings, node => node.textContent), /TIFF linked directory out of range|TIFF 关联目录偏移越界/);
    if (screenshotPrefix) {
      await page.$eval(field(0), button => button.scrollIntoView({ block: 'center' }));
      await page.screenshot({ path: screenshotPrefix + '-directory.png' });
    }
    assert(await checkFits(`${explorer} .tiff-directory-scroll`));
    console.log('TIFF directory passed: 650 entries, linked IFD and Exif/GPS/SubIFD navigation, exact return focus, byte-for-byte exports, damaged links, and 320px layout.');
  } finally {
    await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId }).catch(() => {});
    await client.detach().catch(() => {});
    await rm(folder, { force: true, recursive: true });
  }
}
