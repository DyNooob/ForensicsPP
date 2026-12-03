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

import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import puppeteer from "puppeteer-core";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { resolve, extname } from "node:path";
import { tmpdir } from "node:os";
import { strToU8, zipSync } from "fflate";

export async function launchSmokeBrowser(options = {}) {
  const executablePath = process.env.CHROME_PATH || [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"
  ].find(existsSync);
  if (!executablePath) throw new Error("Chrome not found. Set CHROME_PATH to a Chrome/Chromium executable.");
  return puppeteer.launch({ executablePath, headless: true, args: ["--no-sandbox", "--disable-setuid-sandbox", ...(options.blockExternal ? ["--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=127.0.0.1;localhost"] : [])] });
}

export async function prepareSmokePage(browser) {
  const source = await readFile(new URL("../src/config/app.ts", import.meta.url), "utf8");
  const legalVersion = /export const legalVersion = "([^"]+)"/.exec(source)?.[1];
  if (!legalVersion) throw new Error("Missing legal version");
  const page = await browser.newPage();
  await page.evaluateOnNewDocument((version) => {
    // Test preferences belong to the app document, not embedded tools or their
    // opaque data:/blob: frames, where touching localStorage throws.
    if (window.top !== window || !["http:", "https:", "file:"].includes(location.protocol)) return;
    localStorage.setItem("forensicspp:legal.acceptedVersion", JSON.stringify(version));
    localStorage.setItem("forensicspp:app.lang", JSON.stringify("en"));
  }, legalVersion);
  return page;
}

export async function serveSmokeDist(root) {
  const server = createServer(async (req, res) => {
    try {
      const pathname = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
      let file = resolve(root, `.${pathname}`);
      if (file !== root && !file.startsWith(root + "/")) { res.writeHead(403); res.end(); return; }
      try { if ((await stat(file)).isDirectory()) file = resolve(file, "index.html"); }
      catch { if (!extname(pathname)) file = resolve(root, "index.html"); }
      const data = await readFile(file);
      const mime = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm", ".css": "text/css", ".json": "application/json" };
      res.writeHead(200, { "content-type": mime[extname(file)] || "application/octet-stream" });
      res.end(data);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((resolve) => server.close(resolve)) };
}

export async function clickLabel(page, selector, label) {
  const handle = await page.evaluateHandle((selector, label) => [...document.querySelectorAll(selector + ' button')].find((button) => button.textContent.trim() === label), selector, label);
  const button = handle.asElement();
  assert(button, `Missing button: ${label}`);
  await button.click();
  await handle.dispose();
}

export async function downloadLookupResults(page, lang = "en") {
  const dir = await mkdtemp(resolve(tmpdir(), "forensicspp-lookup-"));
  const client = await page.browser().target().createCDPSession();
  const browserContextId = page.browserContext().id;
  const root = '[data-tool-id="lookup"] .lookup-results-panel';
  const menu = ".ant-dropdown:not(.ant-dropdown-hidden) .ant-dropdown-menu";
  const names = new Map();
  const completed = new Map();
  client.on("Browser.downloadWillBegin", ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
  client.on("Browser.downloadProgress", ({ guid, state }) => {
    const name = names.get(guid);
    if (state === "completed" && name) completed.set(extname(name), name);
  });
  try {
    await client.send("Browser.setDownloadBehavior", { behavior: "allow", browserContextId, downloadPath: dir, eventsEnabled: true });
    const files = {};
    for (const format of ["xlsx", "csv"]) {
      await clickLabel(page, root, lang === "zh" ? "导出结果" : "Export results");
      await page.locator(`${menu} [role="menuitem"][data-menu-id$="-${format}"]`).click();
      await page.waitForSelector(menu, { hidden: true });
      const extension = `.${format}`;
      const deadline = Date.now() + 5000;
      while (!completed.has(extension) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
      assert(completed.has(extension), `Missing lookup ${format} download`);
      files[format] = await readFile(resolve(dir, completed.get(extension)));
    }
    return files;
  } finally {
    await client.send("Browser.setDownloadBehavior", { behavior: "default", browserContextId });
    await client.detach();
    await rm(dir, { recursive: true, force: true });
  }
}

function classicPcap(frames) {
  const header = Buffer.from("D4C3B2A1020004000000000000000000FFFF000001000000", "hex");
  const records = frames.flatMap((frame, index) => {
    const record = Buffer.alloc(16);
    record.writeUInt32LE(1700000000 + index);
    record.writeUInt32LE(frame.length, 8);
    record.writeUInt32LE(frame.length, 12);
    return [record, frame];
  });
  return [...Buffer.concat([header, ...records])];
}

export async function verifyAndroidSigningLayout(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const tabs = `${root} .android-simple-tabs`;
  const signers = `${root} .android-signer-review`;
  const certificate = `${signers} .certificate-details-card`;
  const fixtureV2 = await readFile(new URL('../tests/fixtures/apk-signing-v2.apk', import.meta.url));
  const fixtureV1 = await readFile(new URL('../tests/fixtures/apk-signing-v1.apk', import.meta.url));
  const updated = Buffer.concat([fixtureV2, Buffer.from('fixture comment')]);
  assert.equal(fixtureV2.readUInt16LE(fixtureV2.length - 2), 0, 'The V2 fixture has no existing ZIP comment');
  updated.writeUInt16LE(updated.length - fixtureV2.length, fixtureV2.length - 2);
  const statuses = () => page.$$eval(`${signers} .android-signing-checks dd`, (nodes) => nodes.map((node) => node.dataset.status));
  const values = () => page.$$eval(`${signers} .copyable-value code`, (nodes) => nodes.map((node) => node.textContent));
  const load = async (name, bytes) => {
    const input = await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`);
    await input.evaluate((element, name, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], name));
      element.files = transfer.files;
      element.dispatchEvent(new Event('change', { bubbles: true }));
    }, name, [...bytes]);
    await page.waitForFunction((tool, selector, name) =>
      document.querySelector(`${tool} .manifest-drop-zone strong`)?.textContent === name &&
      [...document.querySelectorAll(`${selector} button`)]
        .some(node => !node.disabled && node.textContent.trim() === 'Signing (1)'), {}, root, tabs, name);
    await clickLabel(page, tabs, 'Signing (1)');
    await page.waitForSelector(signers);
  };

  try {
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    await load('apk-signing-v2.apk', fixtureV2);
    assert.deepEqual(await statuses(), ['passed', 'passed', 'passed', 'passed']);
    const [signedDigest, calculatedDigest, publicKey, certDigest] = await values();
    assert.equal(signedDigest, calculatedDigest);
    for (const digest of [signedDigest, publicKey, certDigest]) assert.match(digest, /^[\da-f]{64}$/i);
    assert.match(await page.$eval(certificate, (node) => node.textContent), /Subject.*Fixture APK signer.*Issuer.*Fixture APK signer.*Serial.*Valid from.*Valid until/s);

    await page.evaluate(() => {
      window.__androidClipboardBefore = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (value) => { window.__androidSigningCopied = value; } } });
    });
    for (const [label, expected] of [['Copy · Signed APK digest', signedDigest], ['Copy · Public key SHA-256', publicKey], ['Copy SHA-256 #1', certDigest]]) {
      await page.focus(`${signers} button[aria-label="${label}"]`);
      await page.keyboard.press('Enter');
      assert.equal(await page.evaluate(() => window.__androidSigningCopied), expected);
    }
    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(`${root} .android-signing-view`, (node) => {
        const bounds = node.getBoundingClientRect();
        return node.scrollWidth <= node.clientWidth + 1 && [...node.querySelectorAll('.certificate-metadata dd, .copyable-value code, .copyable-value button')]
          .every((field) => field.getBoundingClientRect().right <= bounds.right + 1 && field.scrollWidth <= field.clientWidth + 1) &&
          document.documentElement.scrollWidth <= innerWidth + 1;
      }), `Certificate, hash values and actions fit at ${width}px`);
    }

    await load('apk-changed-zip-comment.apk', updated);
    assert.deepEqual(await statuses(), ['passed', 'failed', 'passed', 'failed']);
    const [stored, recomputed] = await values();
    assert.equal(stored, signedDigest);
    assert.notEqual(recomputed, signedDigest);

    await load('apk-signing-v1.apk', fixtureV1);
    assert.match(await page.$eval(signers, (node) => node.textContent), /V1 \/ JAR/);
    assert.match(await page.$eval(signers, (node) => node.textContent), /Manifest section digests\s*1 \/ 1/);
    assert.deepEqual(await statuses(), ['passed', 'passed', 'passed']);
    const [v1Fingerprint] = await values();
    await page.locator(`${signers} button[aria-label="Copy SHA-256"]`).click();
    assert.equal(await page.evaluate(() => window.__androidSigningCopied), v1Fingerprint);
    assert.match(v1Fingerprint, /^[\da-f]{64}$/i);
    const report = '.reporter-panel';
    const note = `${report} textarea.reporter-note-content`;
    await page.locator('button[aria-label="Add to Report"]').click();
    await page.waitForFunction(selector => document.querySelector(selector)?.value.includes('signing v1 · Verified'), {}, note);
    const reportText = await page.$eval(note, node => node.value);
    assert(reportText.includes('| Signing | v1 |'));
    assert(reportText.includes('| Signing verification | Verified |'));
    assert(!/unsigned|No signature block/i.test(reportText));
    await clickLabel(page, `${report} .reporter-detail-panel`, 'Delete Item');
    await page.locator(`${report} .modal-close-button`).click();
    await page.waitForSelector(report, { hidden: true });
    console.log('APK signing passed: V1-only signing and case report, V2 checks and certificate fields, exact copies, digest mismatch, and three widths.');
  } finally {
    await page.evaluate(() => {
      if (!Object.hasOwn(window, '__androidClipboardBefore')) return;
      if (window.__androidClipboardBefore) Object.defineProperty(navigator, 'clipboard', window.__androidClipboardBefore);
      else delete navigator.clipboard;
      delete window.__androidClipboardBefore;
      delete window.__androidSigningCopied;
    });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidApkEntries(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const panel = `${root} .android-entry-directory`;
  const rows = `${panel} .android-directory-list li`;
  const pageNumber = `${panel} input[aria-label="APK entry page"]`;
  const search = `${panel} input[type=search]`;
  const longPath = `assets/nested/${'case-folder-'.repeat(9)}checkpoint-1199.txt`;
  const entries = {
    'AndroidManifest.xml': strToU8('<manifest package="test.forensics.entries"><application/></manifest>'),
    ...Object.fromEntries(Array.from({ length: 1199 }, (_, index) => [
      `assets/document-${String(index).padStart(4, '0')}.txt`, strToU8('Generated sample entry'),
    ])),
    [longPath]: strToU8('target'),
  };
  const fixture = await mkdtemp(resolve(tmpdir(), "fpp-apk-entries-"));
  try {
    const filename = resolve(fixture, 'directory-layout.apk');
    await writeFile(filename, zipSync(entries));
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    const input = await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`);
    await input.uploadFile(filename);
    const entriesTab = await page.waitForFunction(selector => [...document.querySelectorAll(`${selector} .android-simple-tabs button`)]
      .find(node => !node.disabled && /1,?201/.test(node.textContent)), {}, root);
    await entriesTab.asElement().click();
    await page.waitForSelector(rows);
    assert.equal(await page.$$eval(rows, items => items.length), 50);
    assert.equal(await page.$eval(`${panel} [role="status"]`, node => node.textContent), '1–50 / 1,201');

    await page.$eval(`${panel} .android-directory-scroll`, node => { node.scrollTop = node.scrollHeight; });
    await page.locator(pageNumber).fill('25');
    await page.keyboard.press('Enter');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent === '1,201–1,201 / 1,201', {}, `${panel} [role="status"]`);
    assert.equal(await page.$eval(`${panel} .android-directory-scroll`, node => node.scrollTop), 0);
    assert.equal(await page.$eval(`${rows} code`, node => node.textContent), 'AndroidManifest.xml');
    const tabLabel = await entriesTab.asElement().evaluate(node => node.textContent.trim());
    await clickLabel(page, `${root} .android-simple-tabs`, 'Overview');
    await clickLabel(page, `${root} .android-simple-tabs`, tabLabel);
    assert.equal(await page.$eval(pageNumber, node => node.value), '25');

    await page.locator(search).fill('Checkpoint-1199 ASSET');
    await page.waitForFunction((selector, path) => document.querySelector(selector)?.textContent === path, {}, `${rows} code`, longPath);
    assert.equal(await page.$eval(`${panel} [role="status"]`, node => node.textContent), '1–1 / 1');
    assert.equal(await page.$(pageNumber), null);
    await page.focus(`${rows} summary`);
    await page.keyboard.press('Enter');
    await page.waitForSelector(`${rows} details[open] .android-entry-preview`, { visible: true });
    assert.equal(await page.$eval(`${rows} .android-entry-preview`, node => node.textContent), 'target');
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(panel, node => {
        const scroll = node.querySelector('.android-directory-scroll');
        const path = node.querySelector('.android-directory-name');
        return node.scrollWidth <= node.clientWidth + 1 && scroll.scrollWidth <= scroll.clientWidth + 1 &&
          path.scrollWidth <= path.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth + 1;
      }), `The complete path and preview fit at ${width}px`);
    }
    const copied = await page.$eval(`${rows} details[open] button`, async button => {
      const descriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
      let result = '';
      try {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async value => { result = value; } } });
        button.click();
        return result;
      } finally {
        if (descriptor) Object.defineProperty(navigator, 'clipboard', descriptor);
        else delete navigator.clipboard;
      }
    });
    assert.equal(copied, longPath);
    await page.focus(`${rows} summary`);
    await page.keyboard.press('Space');
    await page.waitForSelector(`${rows} details[open]`, { hidden: true });

    await page.locator(search).fill('no matching entry anywhere');
    await page.waitForSelector(`${panel} .android-directory-empty`);
    assert(await page.$eval(`${panel} .android-directory-toolbar button`, button => button.disabled));
    await clickLabel(page, `${panel} .android-directory-empty`, 'Clear search');
    assert(await page.$eval(search, node => document.activeElement === node && !node.value));
    await page.locator(search).fill('asset txt');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent === '1–50 / 1,200', {}, `${panel} [role="status"]`);

    const downloads = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    try {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: fixture, eventsEnabled: true });
      const finished = new Promise((resolveDownload, rejectDownload) => {
        const timeout = setTimeout(() => rejectDownload(new Error('APK entries CSV did not finish')), 5000);
        let name;
        downloads.on('Browser.downloadWillBegin', event => { name = event.suggestedFilename; });
        downloads.on('Browser.downloadProgress', event => {
          if (event.state !== 'completed') return;
          clearTimeout(timeout);
          resolveDownload(name);
        });
      });
      const [downloadName] = await Promise.all([finished, page.locator(`${panel} .android-directory-toolbar button`).click()]);
      const csv = await readFile(resolve(fixture, downloadName), 'utf8');
      assert.equal(csv.trimEnd().split('\n').length, 1201);
      assert(csv.includes(longPath));
      assert(!csv.includes('AndroidManifest.xml'));
    } finally {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await downloads.detach();
    }
    await input.uploadFile(filename);
    await page.waitForSelector(panel, { hidden: true });
    await page.waitForFunction((selector, label) => [...document.querySelectorAll(selector)]
      .some(button => !button.disabled && button.textContent.trim() === label), {}, `${root} .android-simple-tabs button`, tabLabel);
    await clickLabel(page, `${root} .android-simple-tabs`, tabLabel);
    assert.equal(await page.$eval(search, node => node.value), '');
    assert.equal(await page.$eval(pageNumber, node => node.value), '1');
    console.log('APK entries passed: 1,201 entries, bounded pages, direct jump, long paths, keyboard preview, complete copy and filtered download, and four widths.');
  } finally {
    await rm(fixture, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidComponentsDirectory(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const tabs = `${root} .android-simple-tabs`;
  const panel = `${root} .android-component-directory`;
  const rows = `${panel} .android-directory-list li`;
  const count = `${panel} [role="status"]`;
  const search = `${panel} input[type=search]`;
  const paging = `${panel} input[aria-label="Component page"]`;
  const select = `${panel} input[role=combobox]`;
  const longName = `test.forensics.fixture.${'ReviewService'.repeat(10)}Service001`;
  const permission = 'test.forensics.permission.READ_FIXTURE';
  const intentAction = 'test.forensics.action.DIRECTORY_REVIEW';
  const fixture = await mkdtemp(resolve(tmpdir(), 'fpp-android-components-'));
  const expectCount = (text) => page.waitForFunction((selector, value) => document.querySelector(selector)?.textContent === value, {}, count, text);
  const chooseExportStatus = async (label) => {
    await page.mouse.move(4, 4);
    await page.focus(select);
    await page.keyboard.press('ArrowDown');
    await page.waitForFunction(selector => document.querySelector(selector)?.getAttribute('aria-expanded') === 'true', {}, select);
    for (let step = 0; step < 5; step++) {
      const activeLabel = await page.$eval(select, input => {
        const option = document.getElementById(input.getAttribute('aria-activedescendant'));
        return option?.getAttribute('aria-label') ?? option?.textContent?.trim();
      });
      if (activeLabel === label) {
        await page.keyboard.press('Enter');
        return;
      }
      await page.keyboard.press('ArrowDown');
    }
    assert.fail(`Cannot activate the exported-state option "${label}"`);
  };

  try {
    const firstName = 'AndroidManifest.xml';
    const nextName = 'AndroidManifest-reopened.xml';
    const services = Array.from({ length: 240 }, (_, index) => {
      const name = index === 1 ? longName : `.Service${index}`;
      const extra = index === 1 ? ` android:permission="${permission}" android:enabled="false"` : '';
      return `<service android:name="${name}" android:exported="${index % 2 === 0}"${extra}/>`;
    });
    const xml = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.forensics.fixture">
      <uses-sdk android:targetSdkVersion="34"/>
      <uses-permission android:name="android.permission.INTERNET"/>
      <uses-permission android:name="android.permission.CAMERA"/>
      <application><activity android:name=".IntentFixture"><intent-filter>
        <action android:name="${intentAction}"/><category android:name="android.intent.category.DEFAULT"/>
        <data android:scheme="https" android:host="fixture.example.test" android:pathPrefix="/test"/>
      </intent-filter></activity>${services.join('')}</application>
    </manifest>`;
    await Promise.all([firstName, nextName].map(name => writeFile(resolve(fixture, name), xml)));
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    const input = await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`);
    const openEntries = async (name) => {
      await input.uploadFile(resolve(fixture, name));
      await page.waitForFunction((selector, filename) => document.querySelector(selector)?.textContent === filename,
        {}, `${root} .manifest-drop-zone strong`, name);
      const tab = await page.waitForFunction(selector => [...document.querySelectorAll(`${selector} button`)]
        .find(button => button.textContent.trim() === 'Components (241)'), {}, tabs);
      await tab.asElement().click();
      await page.waitForSelector(panel);
    };
    await openEntries(firstName);
    await expectCount('1–50 / 241');
    assert.equal(await page.$$eval(rows, nodes => nodes.length), 50);
    await page.locator(paging).fill('5');
    await page.keyboard.press('Enter');
    await expectCount('201–241 / 241');
    assert.equal(await page.$$eval(rows, nodes => nodes.length), 41);
    await clickLabel(page, tabs, 'Overview');
    await clickLabel(page, tabs, 'Components (241)');
    assert.equal(await page.$eval(paging, input => input.value), '5');

    await chooseExportStatus('Private');
    await expectCount('1–50 / 120');
    assert.deepEqual(await page.$$eval(`${rows} [data-state]`, nodes => [...new Set(nodes.map(node => node.dataset.state))]), ['false']);

    const downloads = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    const names = new Map();
    const completed = new Map();
    downloads.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
    downloads.on('Browser.downloadProgress', ({ guid, state }) => {
      const name = names.get(guid);
      if (name && state === 'completed') completed.set(extname(name), name);
    });
    try {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: fixture, eventsEnabled: true });
      for (const [extension, action] of [['.csv', 'Export CSV'], ['.json', 'Export JSON']]) {
        await clickLabel(page, `${panel} .android-component-exports`, action);
        const deadline = Date.now() + 5000;
        while (!completed.has(extension) && Date.now() < deadline) await new Promise(resolveDelay => setTimeout(resolveDelay, 50));
        assert(completed.has(extension), `Missing components download ${extension}`);
      }
      const csv = await readFile(resolve(fixture, completed.get('.csv')), 'utf8');
      assert.equal(csv.trimEnd().split('\n').length, 121);
      assert(csv.includes(longName));
      assert(!csv.includes('IntentFixture'));
      const json = JSON.parse(await readFile(resolve(fixture, completed.get('.json')), 'utf8'));
      assert.equal(json.packageName, 'test.forensics.fixture');
      assert.equal(json.components.length, 120);
      assert(json.components.every(component => component.exported === 'false'));
    } finally {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await downloads.detach();
    }

    await page.locator(search).fill('service001 READ_FIXTURE');
    await expectCount('1–1 / 1');
    assert.equal(await page.$eval(`${rows} code`, node => node.textContent), longName);
    assert.match(await page.$eval(`${rows} summary`, node => node.textContent), /service.*Private.*Disabled/s);
    await page.focus(`${rows} summary`);
    await page.keyboard.press('Enter');
    const details = `${rows} details[open] .android-component-details`;
    await page.waitForSelector(details, { visible: true });
    assert.match(await page.$eval(details, node => node.textContent), /Declared exportedfalse.*Enabledfalse.*READ_FIXTURE/s);
    const copied = await page.$eval(`${details} button`, button => {
      const descriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
      let result = '';
      try {
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async value => { result = value; } } });
        button.click();
        return result;
      } finally {
        if (descriptor) Object.defineProperty(navigator, 'clipboard', descriptor);
        else delete navigator.clipboard;
      }
    });
    assert.equal(copied, longName);
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(panel, node => {
        const scroll = node.querySelector('.android-directory-scroll');
        const name = node.querySelector('.android-directory-name');
        return document.documentElement.scrollWidth <= innerWidth + 1 && node.scrollWidth <= node.clientWidth + 1 &&
          scroll.scrollWidth <= scroll.clientWidth + 1 && name.scrollWidth <= name.clientWidth + 1;
      }), `Component names and details fit at ${width}px`);
    }
    await page.focus(`${rows} summary`);
    await page.keyboard.press('Space');
    await page.waitForSelector(details, { hidden: true });
    await page.locator(search).fill('directory_review');
    await expectCount('0 / 0');
    assert(await page.$$eval(`${panel} .android-component-exports button`, buttons => buttons.every(button => button.disabled)));
    await clickLabel(page, `${panel} .android-directory-empty`, 'Clear filters');
    await expectCount('1–50 / 241');
    assert(await page.$eval(search, input => !input.value && document.activeElement === input));
    await page.locator(search).fill('DIRECTORY_REVIEW fixture.example.test');
    await expectCount('1–1 / 1');
    assert.match(await page.$eval(`${rows} summary`, node => node.textContent), /Explicit export required/);
    await page.locator(`${rows} summary`).click();
    assert.match(await page.$eval(details, node => node.textContent), /Undeclared.*Intent actions.*DIRECTORY_REVIEW.*Intent categories.*DEFAULT.*Intent data.*host=fixture\.example\.test/s);
    await chooseExportStatus('Explicit export required');
    await page.focus(search);
    await page.$eval(search, input => input.select());
    await page.keyboard.press('Backspace');
    await expectCount('1–1 / 1');
    assert.equal(await page.$eval(`${rows} [data-state]`, node => node.dataset.state), 'other');

    await clickLabel(page, tabs, 'Permissions (2)');
    const permissionSearch = `${root} .android-perm-view input.text-input`;
    await page.locator(permissionSearch).fill('camera');
    await page.locator(`${root} .android-perm-chip.sev-dangerous`).click();
    await openEntries(nextName);
    await expectCount('1–50 / 241');
    assert.equal(await page.$eval(search, input => input.value), '');
    await clickLabel(page, tabs, 'Permissions (2)');
    assert.equal(await page.$eval(permissionSearch, input => input.value), '');
    assert(await page.$eval(`${root} .android-perm-chip.sev-all`, node => node.classList.contains('is-active')));
    console.log('Android components passed: 241 rows, status filters, pagination, long names, keyboard details, complete CSV/JSON exports, and import reset.');
  } finally {
    await rm(fixture, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidComponentExposure(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const tabs = `${root} .android-simple-tabs`;
  const overview = `${root} .android-simple-overview`;
  const components = `${root} .android-component-directory`;
  const fixture = await mkdtemp(resolve(tmpdir(), 'fpp-component-exposure-'));
  const appPermission = 'test.forensics.permission.APPLICATION';
  const readPermission = 'test.forensics.permission.READ';
  const manifest = (sdk, entries, attributes = '', queries = '') => `<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="test.forensics.exposure">${sdk}${queries}<application android:allowBackup="false" ${attributes}>${entries}</application></manifest>`;
  const provider = '<provider android:name=".FixtureProvider" android:authorities="test.forensics.exposure.fixture"/>';
  try {
    await page.setViewport({ width: 390, height: 900 });
    await openAndroidTool();
    const input = await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`);
    const load = async (name, xml) => {
      const file = resolve(fixture, name);
      await writeFile(file, xml);
      await input.uploadFile(file);
      await page.waitForFunction((selector, name) => document.querySelector(selector)?.textContent.includes(name), {}, overview, name);
    };
    const overviewValues = () => page.$$eval(`${overview} tr`, nodes => Object.fromEntries(nodes.map(node => [
      node.querySelector('th')?.textContent, node.querySelector('td')?.textContent,
    ])));
    const states = () => page.$$eval(`${components} .android-component-status`, nodes => nodes.map(node => node.textContent));
    for (const [attribute, sdk, expected] of [
      ['targetSdkVersion', 16, 'Exported by default'],
      ['targetSdkVersion', 17, 'Private'],
      ['minSdkVersion', 16, 'Exported by default'],
      ['minSdkVersion', 17, 'Private'],
    ]) {
      await load(`sdk-${attribute}-${sdk}.xml`, manifest(`<uses-sdk android:${attribute}="${sdk}"/>`, provider));
      const values = await overviewValues();
      assert.equal(values['Effective target SDK'], String(sdk));
      assert.equal(values['Exported components'], sdk < 17 ? '1' : '0');
      await clickLabel(page, tabs, 'Components (1)');
      assert.deepEqual(await states(), [expected]);
    }

    const descriptions = `<activity android:name=".Activity"><intent-filter><action android:name="test.forensics.intent.FIXTURE"/></intent-filter></activity>
      <activity-alias android:name=".Alias" android:targetActivity=".Activity" android:exported="true"/>
      <service android:name=".Service" android:exported="true"/>
      <receiver android:name=".Receiver" android:exported="@bool/deferred"/>
      <provider android:name=".FixtureProvider" android:authorities="test.forensics.exposure.fixture" android:exported="true" android:readPermission="${readPermission}"/>`;
    await load('sdk-modern.xml', manifest('<uses-sdk android:targetSdkVersion="34"/>', descriptions,
      `android:permission="${appPermission}"`, '<queries><provider android:authorities="test.forensics.query"/></queries>'));
    const modern = await overviewValues();
    assert.equal(modern['Exported components'], '3');
    assert.equal(modern['Exported without a base permission'], '1');
    assert.equal(modern['Explicit export required'], '1');
    assert.equal(modern['Unresolved export state'], '1');
    await clickLabel(page, tabs, 'Components (5)');
    assert.deepEqual(await states(), ['Explicit export required', 'Exported', 'Exported', 'Unresolved export state', 'Exported']);
    const details = `${components} details[open] .android-component-fields`;
    await page.locator(`${components} input[type=search]`).fill('FixtureProvider APPLICATION');
    await page.locator(`${components} .android-directory-list summary`).click();
    assert.deepEqual(await page.$$eval(`${details} > div`, nodes => Object.fromEntries(nodes.map(node => [
      node.querySelector('dt').textContent, node.querySelector('dd').textContent,
    ]))), {
      'Declared exported': 'true', 'Declared permission': readPermission,
      'Provider base read permission': readPermission, 'Provider base write permission': appPermission,
    });

    const client = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    const names = new Map();
    const complete = new Map();
    client.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => names.set(guid, suggestedFilename));
    client.on('Browser.downloadProgress', ({ guid, state }) => {
      if (state === 'completed' && names.has(guid)) complete.set(extname(names.get(guid)), names.get(guid));
    });
    try {
      await client.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: fixture, eventsEnabled: true });
      await clickLabel(page, `${components} .android-component-exports`, 'Export CSV');
      await clickLabel(page, tabs, 'Overview');
      await clickLabel(page, `${root} .manifest-overview-panel .tool-panel-header`, 'Export JSON');
      const deadline = Date.now() + 5000;
      while (complete.size < 2 && Date.now() < deadline) await new Promise(resolveDelay => setTimeout(resolveDelay, 50));
      assert.equal(complete.size, 2, 'CSV and manifest JSON are downloaded');
      const csv = await readFile(resolve(fixture, complete.get('.csv')), 'utf8');
      assert(csv.includes('effective_exported,effective_permission,provider_read_permission,provider_write_permission,permission_evidence'));
      assert(csv.includes(`true,,${readPermission},${appPermission},resolved`));
      const json = JSON.parse(await readFile(resolve(fixture, complete.get('.json')), 'utf8'));
      assert.equal(json.components.length, 5);
      assert.deepEqual(json.components.find(component => component.type === 'provider').effectivePermissions, { read: readPermission, write: appPermission });
      assert.deepEqual(json.components.find(component => component.type === 'service').effectivePermissions, { permission: appPermission });
      assert.deepEqual(json.components.find(component => component.type === 'activity-alias').effectivePermissions, { permission: null });
      assert.equal(Object.fromEntries(json.componentRows)['Exported / implicit exported'], '3');
    } finally {
      await client.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await client.detach();
    }

    await load('sdk-legacy-workspace.xml', manifest('<uses-sdk android:targetSdkVersion="16"/>', provider));
    await page.waitForFunction(() => new Promise(resolveState => {
      const db = indexedDB.open('forensicspp-workspaces', 1);
      db.onsuccess = () => {
        const database = db.result;
        const transaction = database.transaction('tool-sessions');
        const request = transaction.objectStore('tool-sessions').get('android-manifest');
        transaction.oncomplete = () => {
          database.close();
          resolveState(request.result?.value?.value?.info?.name === 'sdk-legacy-workspace.xml');
        };
      };
    }), { polling: 100 });
    await page.evaluate(() => new Promise((resolveWrite, rejectWrite) => {
      const db = indexedDB.open('forensicspp-workspaces', 1);
      db.onsuccess = () => {
        const database = db.result;
        const transaction = database.transaction('tool-sessions', 'readwrite');
        const store = transaction.objectStore('tool-sessions');
        const request = store.get('android-manifest');
        request.onsuccess = () => {
          const record = request.result;
          const info = record.value.value.info;
          for (const component of info.components) {
            delete component.hasIntentFilters;
            delete component.effectiveExported;
            delete component.effectivePermissions;
            component.risk = [];
          }
          info.componentRows = [['Exported / implicit exported', '0'], ['Exported without permission', '0']];
          store.put(record);
        };
        transaction.oncomplete = () => { database.close(); resolveWrite(); };
        transaction.onerror = () => { database.close(); rejectWrite(transaction.error); };
      };
    }));
    await page.reload({ waitUntil: 'networkidle2' });
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('sdk-legacy-workspace.xml'), {}, overview);
    const restored = await overviewValues();
    assert.equal(restored['Exported components'], '1');
    assert.equal(restored['Exported without a base permission'], '0');
    assert.equal(restored['Exported with unresolved permissions'], '1');
    await clickLabel(page, tabs, 'Components (1)');
    assert.deepEqual(await states(), ['Exported by default']);
    console.log('Android manifest exposure passed: SDK defaults, inherited permissions, modern declarations, CSV and JSON agreement, and legacy workspace recovery.');
  } finally {
    await rm(fixture, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidPermissionReview(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const tabs = `${root} .android-simple-tabs`;
  const panel = `${root} .android-perm-view`;
  const search = `${panel} input[type=search]`;
  const cards = `${panel} .android-perm-card`;
  const reporter = '.reporter-panel';
  const names = [
    'android.permission.CAMERA', 'android.permission.READ_CONTACTS', 'android.permission.INTERNET',
    'android.permission.ACCESS_LOCATION_EXTRA_COMMANDS', 'android.permission.SCHEDULE_EXACT_ALARM',
    'android.permission.BIND_VPN_SERVICE', 'test.forensics.permission.CAMERA', 'android.permission.vendor.CAMERA',
  ];
  const expectedCounts = { dangerous: 2, special: 1, signature: 1, normal: 2, unknown: 2 };
  const filename = 'Android-permission-review-fixture.xml';
  const directory = await mkdtemp(resolve(tmpdir(), 'fpp-android-permission-'));
  try {
    const source = resolve(directory, filename);
    await writeFile(source, `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.forensics.review">
      <uses-sdk android:targetSdkVersion="34"/>
      <uses-permission android:name="${names[0]}" android:maxSdkVersion="22"/>
      <uses-permission-sdk-23 android:name="${names[1]}" android:maxSdkVersion="32"/>
      ${names.slice(2).map(name => `<uses-permission android:name="${name}"/>`).join('')}
      <uses-permission-sdk-m android:name="${names[0]}"/>
      <application android:allowBackup="false"><uses-permission android:name="android.permission.READ_SMS"/></application>
    </manifest>`);
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    await (await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`)).uploadFile(source);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('Permissions (8)'), {}, tabs);
    await clickLabel(page, tabs, 'Permissions (8)');
    const chipCounts = () => page.$$eval(`${panel} .android-perm-chip:not(.sev-all)`, nodes => Object.fromEntries(nodes.map(node => [
      Array.from(node.classList).find(name => name.startsWith('sev-')).slice(4), Number(node.querySelector('.android-perm-chip-count').textContent),
    ])));
    assert.deepEqual(await chipCounts(), expectedCounts);
    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(panel, node => {
        const groups = node.querySelector('.android-perm-groups');
        const bounds = groups.getBoundingClientRect();
        return document.documentElement.scrollWidth <= innerWidth + 1 &&
          node.scrollWidth <= node.clientWidth + 1 && groups.scrollWidth <= groups.clientWidth + 1 &&
          [...groups.querySelectorAll('.android-perm-badge, .android-perm-const, .android-perm-api-range')].every(field =>
            field.getBoundingClientRect().right <= bounds.right + 1 && field.scrollWidth <= field.clientWidth + 1);
      }), `Permission cards and badges fit at ${width}px`);
    }
    await page.setViewport({ width: 320, height: 900 });
    await page.locator(`${panel} .android-perm-chip.sev-dangerous`).click();
    assert.equal(await page.$eval(`${panel} .android-perm-chip.sev-dangerous`, node => node.getAttribute('aria-pressed')), 'true');
    await page.locator(search).fill('nonexistent permission');
    await page.waitForSelector(`${panel} .android-directory-empty`);
    await clickLabel(page, `${panel} .android-directory-empty`, 'Clear filters');
    assert(await page.$eval(search, input => !input.value && document.activeElement === input));
    assert.equal(await page.$$eval(cards, nodes => nodes.length), 8);
    await page.locator(search).fill('API 23–32');
    assert.deepEqual(await page.$$eval(`${cards} .android-perm-const`, nodes => nodes.map(node => node.textContent)), [names[1]]);
    await page.focus(search);
    await page.$eval(search, input => input.select());
    await page.keyboard.press('Backspace');
    await page.locator(`${panel} .android-perm-chip.sev-dangerous`).click();
    assert.deepEqual(await page.$$eval(`${cards} .android-perm-const`, nodes => nodes.map(node => node.textContent).sort()), names.slice(0, 2));
    const apiRanges = () => page.$$eval(cards, nodes => Object.fromEntries(nodes.map(node => [
      node.querySelector('.android-perm-const').textContent, node.querySelector('.android-perm-api-range')?.textContent,
    ])));
    assert.deepEqual(await apiRanges(), { [names[0]]: 'API 1–22 / API 23+', [names[1]]: 'API 23–32' });

    const downloads = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    const downloadNames = new Map();
    const completed = new Map();
    downloads.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => downloadNames.set(guid, suggestedFilename));
    downloads.on('Browser.downloadProgress', ({ guid, state }) => {
      const name = downloadNames.get(guid);
      if (name && state === 'completed') completed.set(extname(name), name);
    });
    async function readDownload(extension) {
      const deadline = Date.now() + 5000;
      while (!completed.has(extension) && Date.now() < deadline) await new Promise(resolveDelay => setTimeout(resolveDelay, 50));
      assert(completed.has(extension), `Missing permission-review download ${extension}`);
      return readFile(resolve(directory, completed.get(extension)), 'utf8');
    }

    try {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: directory, eventsEnabled: true });
      await clickLabel(page, panel, 'Export CSV');
      const csv = (await readDownload('.csv')).trimEnd().split('\n');
      assert.equal(csv.length, 3);
      assert(csv[0].endsWith(',classification_source,api_ranges,manifest_declarations'));
      assert.deepEqual(csv.slice(1).map(line => line.split(',')[0]).sort(), names.slice(0, 2));
      assert(csv.slice(1).every(line => line.includes(',dangerous,') && line.includes(',platform_catalog,API ')));
      const camera = csv.find(row => row.startsWith(`${names[0]},`));
      assert(camera.includes('API 1–22 / API 23+'));
      assert(camera.includes('uses-permission-sdk-m'));
      assert(csv.find(row => row.startsWith(`${names[1]},`)).includes('API 23–32'));

      await page.setViewport({ width: 1440, height: 900 });
      await page.locator('button[aria-label="Add to Report"]').click();
      await page.waitForSelector(reporter, { visible: true });
      await page.waitForFunction(selector => document.querySelector(selector)?.value.includes('2 dangerous permission(s) declared'), {}, `${reporter} textarea.reporter-note-content`);
      const note = await page.$eval(`${reporter} textarea.reporter-note-content`, node => node.value);
      assert(note.includes('android.permission.CAMERA, android.permission.READ_CONTACTS'));
      assert(note.includes(`${names[1]}: API 23–32`));
      await page.locator(`${reporter} button[aria-label="Export"]`).click();
      await page.locator('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"][data-menu-id$="-json"]').click();
      const report = JSON.parse(await readDownload('.json'));
      const stored = report.analysisResults.find(({ toolId, result }) => toolId === 'android' && result.source[0]?.name === filename)?.result;
      assert.deepEqual(stored?.data.permissionCounts, expectedCounts);
      assert.deepEqual(stored.data.dangerousPermissionNames, names.slice(0, 2));
      assert.deepEqual(stored.data.permissionApiRanges.find(row => row.permission === names[0])?.declarations, [
        { tag: 'uses-permission', minSdk: 1, maxSdkVersion: '22' }, { tag: 'uses-permission-sdk-m', minSdk: 23 },
      ]);
      assert.equal(stored.findings.filter(finding => finding.code === 'android.permission.dangerous').length, 1);
      assert(report.notes.some(caseNote => caseNote.evidenceFiles?.some(file => file.name === filename) &&
        caseNote.findings.some(finding => finding.code === 'android.permission.dangerous')));
      await clickLabel(page, `${reporter} .reporter-detail-panel`, 'Delete Item');
      await page.locator(`${reporter} .modal-close-button`).click();
      await page.waitForSelector(reporter, { hidden: true });
    } finally {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await downloads.detach();
    }

    await page.waitForFunction(name => new Promise(resolveWrite => {
      const db = indexedDB.open('forensicspp-workspaces', 1);
      db.onerror = () => resolveWrite(false);
      db.onsuccess = () => {
        const database = db.result;
        const transaction = database.transaction('tool-sessions', 'readwrite');
        const store = transaction.objectStore('tool-sessions');
        const request = store.get('android-manifest');
        let changed = false;
        request.onsuccess = () => {
          const record = request.result;
          const info = record?.value?.value?.info;
          if (info?.name !== name) return;
          info.permissionRows.forEach(row => { row.severity = 'dangerous'; row.known = true; });
          const legacy = info.permissionRows.find(row => row.permission === 'android.permission.CAMERA');
          if (legacy) delete legacy.declarations;
          store.put(record);
          changed = true;
        };
        transaction.oncomplete = () => { database.close(); resolveWrite(changed); };
        transaction.onerror = () => { database.close(); resolveWrite(false); };
      };
    }), { polling: 100 }, filename);
    await page.reload({ waitUntil: 'networkidle2' });
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('Permissions (8)'), {}, tabs);
    await clickLabel(page, tabs, 'Permissions (8)');
    assert.deepEqual(await chipCounts(), expectedCounts);
    const restored = await apiRanges();
    assert.equal(restored[names[0]], 'API range unavailable');
    assert.equal(restored[names[1]], 'API 23–32');
    const binaryManifest = await readFile(new URL('../tests/fixtures/android-permission-api.axml', import.meta.url));
    const binaryApk = resolve(directory, 'Android-binary-permissions-fixture.apk');
    await writeFile(binaryApk, zipSync({ 'AndroidManifest.xml': binaryManifest }));
    await (await page.waitForSelector(`${root} .android-simple-source-panel input[type=file]`)).uploadFile(binaryApk);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('Permissions (2)'), {}, tabs);
    await clickLabel(page, tabs, 'Permissions (2)');
    assert.deepEqual(await apiRanges(), { [names[0]]: 'API 1–22', [names[1]]: 'API 23–32' });
    console.log('Android permissions passed: exact catalog names, XML and binary AXML ranges, filters, CSV, report JSON and saved workspace reclassification.');
  } finally {
    await rm(directory, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidInputSource(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const source = `${root} .android-simple-source-panel`;
  const overview = `${root} .android-simple-overview`;
  const tabs = `${root} .android-simple-tabs`;
  const signing = `${root} .android-signing-view`;
  const reporter = '.reporter-panel';
  const [axml, apk] = await Promise.all([
    readFile(new URL('../tests/fixtures/android-permission-api.axml', import.meta.url)),
    readFile(new URL('../tests/fixtures/apk-signing-v1.apk', import.meta.url)),
  ]);
  const xml = '<?xml version="1.0" encoding="UTF-16"?><manifest package="test.forensics.xml" xmlns:android="http://schemas.android.com/apk/res/android"><application android:label="中文"/></manifest>';
  const invalidBase = zipSync({ 'AndroidManifest.xml': strToU8('<manifest><application/></manifest><broken>') });
  const rejectedPath = `split/${'long-directory-name-'.repeat(7)}/base.apk`;
  const skippedApks = { count: 1, entries: [{ name: rejectedPath, reason: 'invalid-manifest' }] };
  const recovered = {
    filename: 'recoverable-set.apks', bytes: zipSync({ [rejectedPath]: invalidBase, 'universal.apk': apk }),
    label: 'APK container · XML manifest', kind: 'apk-container', encoding: 'xml', mime: 'application/zip',
    nestedApkPath: 'universal.apk', skippedApks,
  };
  const manyEntries = Object.fromEntries(Array.from({ length: 325 }, (_, i) => [
    `assets/note-${i}.txt`, strToU8('Forensic fixtures'),
  ]));
  const cases = [
    { filename: 'manifest-as-apk.apk', bytes: Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, 'utf16le')]),
      label: 'XML manifest', kind: 'manifest', encoding: 'xml', mime: 'application/xml' },
    { filename: 'axml-as-xml.xml', bytes: axml, label: 'Binary AXML manifest', kind: 'manifest', encoding: 'axml', mime: 'application/octet-stream' },
    { filename: 'apk-as-binary.bin', bytes: apk, label: 'APK · XML manifest', kind: 'apk', encoding: 'xml', mime: 'application/vnd.android.package-archive' },
    { filename: 'nested-as-apk.apk', bytes: zipSync({ 'split/base.apk': apk }), label: 'APK container · XML manifest',
      kind: 'apk-container', encoding: 'xml', mime: 'application/zip', nestedApkPath: 'split/base.apk' },
    { filename: 'entry-report-count.apk', bytes: zipSync({ 'AndroidManifest.xml': strToU8('<manifest/>'), ...manyEntries }),
      label: 'APK · XML manifest', kind: 'apk', encoding: 'xml', mime: 'application/vnd.android.package-archive', entryCount: 326 },
    recovered,
  ];
  const directory = await mkdtemp(resolve(tmpdir(), 'fpp-android-source-'));
  try {
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    const restored = await page.$(`${root} .android-simple-results-panel`);
    if (restored) await clickLabel(page, source, 'Clear');
    await page.waitForSelector(`${source} textarea`, { visible: true });
    await page.locator(`${source} textarea`).fill('<manifest package="test.forensics.pasted"/>');
    await clickLabel(page, source, 'Parse Manifest');
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes('XML manifest'), {}, overview);
    const downloads = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    const downloadNames = new Map();
    const completed = [];
    downloads.on('Browser.downloadWillBegin', ({ guid, suggestedFilename }) => downloadNames.set(guid, suggestedFilename));
    downloads.on('Browser.downloadProgress', ({ guid, state }) => {
      if (state === 'completed' && downloadNames.has(guid)) completed.push(downloadNames.get(guid));
    });
    async function readDownload() {
      const deadline = Date.now() + 5000;
      while (!completed.length && Date.now() < deadline) await new Promise(delay => setTimeout(delay, 50));
      assert(completed.length, 'Missing Android source JSON download');
      return readFile(resolve(directory, completed.shift()), 'utf8');
    }
    const descriptor = ({ kind, encoding, nestedApkPath, skippedApks }) => ({
      kind, manifestEncoding: encoding, ...(nestedApkPath ? { nestedApkPath } : {}), ...(skippedApks ? { skippedApks } : {}),
    });
    try {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: directory, eventsEnabled: true });
      for (const item of cases) {
        const file = resolve(directory, item.filename);
        await writeFile(file, item.bytes);
        await (await page.waitForSelector(`${source} input[type=file]`)).uploadFile(file);
        await page.waitForFunction((selector, name, label) => {
          const rows = [...document.querySelectorAll(`${selector} tr`)];
          const read = heading => rows.find(row => row.querySelector('th')?.textContent.trim() === heading)
            ?.querySelector('td')?.textContent.trim();
          return read('Source') === name && read('Format') === label;
        }, {}, overview, item.filename, item.label);
        assert.equal(await page.$eval(overview, (node) => node.textContent.includes('AXML declared size')), item.encoding === 'axml');
        assert(await page.$eval(overview, node => node.scrollWidth <= node.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth + 1));
        if (item.nestedApkPath) assert((await page.$eval(overview, node => node.textContent)).includes(item.nestedApkPath));
        if (item.skippedApks) {
          const selected = `${overview} .android-skipped-apks`;
          await page.locator(`${selected} summary`).click();
          const skippedList = await page.$eval(selected, (node) => ({
            text: node.textContent, open: node.open, fits: node.scrollWidth <= node.clientWidth + 1 &&
              [...node.querySelectorAll('code,span')].every(value => value.scrollWidth <= value.clientWidth + 1),
          }));
          assert(skippedList.open && skippedList.fits);
          assert(skippedList.text.includes(rejectedPath));
          assert.match(skippedList.text, /Skipped nested APKs \(1\).*Invalid Android manifest/s);
        }
        if (item.filename === cases[0].filename) {
          assert((await page.$eval(overview, node => node.textContent)).includes('中文'));
          await clickLabel(page, source, 'Download XML');
          assert.equal(await readDownload(), xml.replace('UTF-16', 'UTF-8'));
        }
        assert(!await page.$$eval(`${source} button`, buttons => buttons.some(button => button.textContent.trim() === 'Parse Manifest')));
        await clickLabel(page, `${root} .android-simple-results-panel`, 'Export JSON');
        const exported = JSON.parse(await readDownload());
        assert.equal(exported.name, item.filename);
        assert.equal(exported.sourceFormat, item.label);
        assert.deepEqual(exported.manifestSource, descriptor(item));
        if (item.skippedApks) {
          assert.equal(exported.signing.verification.jarV1.verified, true);
          assert(exported.findings.some(finding => finding.title === 'Skipped nested APK candidates' && finding.detail.includes('universal.apk')));
        }
        if (item.entryCount) {
          await clickLabel(page, tabs, `APK entries (${item.entryCount})`);
          assert.equal(await page.$eval(`${root} .android-directory-list li`, node => Number(node.getAttribute('aria-setsize'))), item.entryCount);
        } else if (item.kind !== 'manifest') {
          await clickLabel(page, tabs, 'Signing (1)');
          await page.waitForSelector(signing);
          const repairDisabled = await page.$$eval(`${signing} button`, buttons =>
            buttons.find(button => button.textContent.trim() === 'Generate local signer + repair')?.disabled);
          assert.equal(repairDisabled, item.kind !== 'apk');
        }
      }
      await page.setViewport({ width: 1440, height: 900 });
      await page.locator('button[aria-label="Add to Report"]').click();
      await page.waitForSelector(reporter, { visible: true });
      await page.waitForFunction(selector => document.querySelector(selector)?.value.includes('APK container · XML manifest'), {}, `${reporter} textarea.reporter-note-content`);
      await page.locator(`${reporter} button[aria-label="Export"]`).click();
      await page.locator('.ant-dropdown:not(.ant-dropdown-hidden) [role="menuitem"][data-menu-id$="-json"]').click();
      const report = JSON.parse(await readDownload());
      for (const item of cases) {
        const result = report.analysisResults.find(({ toolId, result }) =>
          toolId === 'android' && result.source[0]?.name === item.filename)?.result;
        assert.equal(result?.source[0]?.type, item.mime);
        assert.equal(result.run.parameters.sourceFormat, item.label);
        assert.deepEqual(result.data.manifestSource, descriptor(item));
        if (item.entryCount) {
          assert.equal(result.data.apkEntryCount, item.entryCount);
          assert.equal(result.data.apkEntriesForReview, 325);
          assert.equal(result.data.apkEntryArtifactsIncluded, 300);
          assert.equal(result.artifacts.length, 300);
          assert(result.artifacts.every(artifact => artifact.path.startsWith('assets/')));
          assert(!result.indicators.some(indicator => indicator.type === 'package'));
          assert(result.summary.text.startsWith(item.filename));
          assert(result.summary.metrics.some(metric => metric.label === 'Entries to review' && metric.value === '325'));
          assert(result.limitations.some(limit => limit.code === 'ANDROID_APK_ENTRIES_ARTIFACT_LIMIT' && limit.detail.includes('300 of 325')));
        }
        if (item.skippedApks) {
          assert.equal(result.data.signingStatus, 'verified');
          assert.deepEqual(result.data.checkedSigningSchemes, ['v1']);
          assert(result.summary.metrics.some(metric => metric.label === 'Skipped nested APKs' && metric.value === '1'));
        }
      }
      await clickLabel(page, `${reporter} .reporter-detail-panel`, 'Delete Item');
      await page.locator(`${reporter} .modal-close-button`).click();
      await page.waitForSelector(reporter, { hidden: true });

      await page.reload({ waitUntil: 'networkidle0' });
      await page.waitForFunction(selector =>
        document.querySelector(selector)?.textContent.includes('Skipped nested APKs (1)'), {}, overview);
      assert((await page.$eval(overview, node => node.textContent)).includes('universal.apk'));

      const allInvalid = resolve(directory, 'invalid-set.apks');
      await writeFile(allInvalid, zipSync({
        'split/base.apk': invalidBase,
        'universal.apk': zipSync({ 'assets/example.txt': strToU8('No manifest') }),
      }));
      await (await page.waitForSelector(`${source} input[type=file]`)).uploadFile(allInvalid);
      const error = await page.waitForSelector(`${source} .android-simple-error`);
      assert.match(await error.evaluate(node => node.textContent), /2 nested APK candidate.*base\.apk \(Invalid Android manifest\).*universal\.apk \(AndroidManifest\.xml is missing\)/s);
      assert((await error.evaluate(node => node.textContent)).startsWith('Could not import invalid-set.apks'));
      assert((await page.$eval(overview, node => node.textContent)).includes('universal.apk'));
    } finally {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await downloads.detach();
    }
    console.log('Android input sources passed: renamed XML, AXML, APK and ZIP; UTF-16; nested APK recovery and rejection, narrow layout, workspace restore, and case evidence.');
  } finally {
    await rm(directory, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyAndroidInputTransactions(page, openAndroidTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="android"]:not([hidden])';
  const source = `${root} .android-simple-source-panel`;
  const editor = `${source} textarea:not([readonly])`;
  const progress = `${source} .android-import-progress`;
  const error = `${source} .android-simple-error`;
  const summary = `${root} .android-simple-results-panel`;
  const tabs = `${root} .android-simple-tabs`;
  const signing = `${root} .android-signing-view`;
  const idsig = `${signing} input[accept*=".idsig"]`;
  const directory = await mkdtemp(resolve(tmpdir(), 'fpp-android-input-'));
  const initialDraft = '<manifest package="test.forensics.initial"/>';
  const nextDraft = '<manifest package="test.forensics.latest"/>';
  const first = 'android-import-first.apk';
  const second = 'android-import-second.apk';
  const companion = 'android-test-invalid.idsig';
  const broken = 'android-test-incomplete.xml';
  const saved = 'android-test-saved.xml';
  const unsaved = 'android-test-unsaved.xml';
  const [v1, v2] = await Promise.all([
    readFile(new URL('../tests/fixtures/apk-signing-v1.apk', import.meta.url)),
    readFile(new URL('../tests/fixtures/apk-signing-v2.apk', import.meta.url)),
  ]);

  const upload = async (name, selector = `${source} input[type=file]`) =>
    (await page.waitForSelector(selector)).uploadFile(resolve(directory, name));
  const waitForSource = (name) => page.waitForFunction((selector, filename) =>
    document.querySelector(selector)?.textContent === filename, {}, `${source} .manifest-drop-zone strong`, name);
  const hold = async (name) => page.evaluate(name => window.__androidInputTest.hold(name), name);
  const waitForRead = (name) => page.waitForFunction(name => window.__androidInputTest.reading(name), {}, name);
  const release = (name, fail = false) => page.evaluate(async (filename, fail) => {
    await window.__androidInputTest.release(filename, fail);
    await new Promise(requestAnimationFrame);
  }, name, fail);

  try {
    await Promise.all([
      writeFile(resolve(directory, first), v1),
      writeFile(resolve(directory, second), v2),
      writeFile(resolve(directory, companion), 'invalid companion file'),
      writeFile(resolve(directory, broken), '<manifest'),
      writeFile(resolve(directory, saved), initialDraft),
      writeFile(resolve(directory, unsaved), nextDraft),
    ]);
    await page.setViewport({ width: 320, height: 900 });
    await openAndroidTool();
    await page.waitForSelector(source, { visible: true });
    if (await page.$(summary)) await clickLabel(page, source, 'Clear');
    await page.evaluate(() => {
      const readFile = File.prototype.arrayBuffer;
      const generateKey = SubtleCrypto.prototype.generateKey;
      const waits = new Map();
      const generateCalls = [];
      window.__androidInputTest = {
        hold(name) {
          let resume;
          let finish;
          const begin = new Promise(resolve => { resume = resolve; });
          const end = new Promise(resolve => { finish = resolve; });
          waits.set(name, { begin, end, resume, finish, started: false });
        },
        reading: name => waits.get(name)?.started === true,
        async release(name, fail) {
          const wait = waits.get(name);
          wait.resume(fail);
          await wait.end;
          waits.delete(name);
        },
        generateCalls,
        restore() {
          File.prototype.arrayBuffer = readFile;
          SubtleCrypto.prototype.generateKey = generateKey;
          for (const wait of waits.values()) wait.resume(false);
          delete window.__androidInputTest;
        },
      };
      File.prototype.arrayBuffer = async function () {
        const wait = waits.get(this.name);
        if (!wait) return readFile.call(this);
        wait.started = true;
        try {
          if (await wait.begin) throw new Error('Delayed Android file read failed');
          return await readFile.call(this);
        } finally {
          wait.finish();
        }
      };
      SubtleCrypto.prototype.generateKey = function (...args) {
        generateCalls.push(args[0]);
        return generateKey.apply(this, args);
      };
    });

    await page.locator(editor).fill(initialDraft);
    await hold(first);
    await upload(first);
    await waitForRead(first);
    await page.waitForSelector(progress, { visible: true });
    assert.equal(await page.$eval(editor, input => input.value), initialDraft);
    assert(await page.$eval(progress, node => node.querySelector('[role="status"]').textContent.includes('android-import-first.apk') &&
      node.scrollWidth <= node.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth + 1));
    await page.locator(editor).fill(nextDraft);
    await page.waitForSelector(progress, { hidden: true });
    await release(first);
    assert.equal(await page.$eval(editor, input => input.value), nextDraft);
    assert.equal(await page.$(summary), null);

    await upload(broken);
    const importError = await page.waitForSelector(error, { visible: true });
    assert((await importError.evaluate(node => node.textContent)).startsWith(`Could not import ${broken}`));
    assert.equal(await page.$eval(editor, input => input.value), nextDraft);
    await clickLabel(page, source, 'Parse Manifest');
    await waitForSource('pasted AndroidManifest.xml');
    assert((await page.$eval(summary, node => node.textContent)).includes('test.forensics.latest'));

    await hold(first);
    await upload(first);
    await waitForRead(first);
    assert((await page.$eval(summary, node => node.textContent)).includes('test.forensics.latest'));
    await upload(second);
    await waitForSource(second);
    await page.waitForSelector(progress, { hidden: true });
    await release(first, true);
    await waitForSource(second);
    assert.equal(await page.$(error), null);

    await hold(first);
    await upload(first);
    await waitForRead(first);
    await clickLabel(page, progress, 'Cancel import');
    await release(first);
    await waitForSource(second);
    assert.equal(await page.$(progress), null);

    await hold(companion);
    await clickLabel(page, tabs, 'Signing (1)');
    await upload(companion, idsig);
    await waitForRead(companion);
    await upload(first);
    await waitForSource(first);
    await release(companion);
    await clickLabel(page, tabs, 'Signing (1)');
    assert(!((await page.$eval(signing, node => node.textContent)).includes(companion)));
    await upload(companion, idsig);
    await page.waitForFunction(selector => [...document.querySelectorAll(`${selector} th`)]
      .some(field => field.textContent.trim() === 'V4 result'), {}, signing);
    assert((await page.$eval(signing, node => node.textContent)).includes(companion));

    await hold(first);
    await clickLabel(page, signing, 'Generate local signer + repair');
    await waitForRead(first);
    await upload(second);
    await waitForSource(second);
    await release(first);
    assert.deepEqual(await page.evaluate(() => window.__androidInputTest.generateCalls), []);

    await hold(first);
    await upload(first);
    await waitForRead(first);
    await clickLabel(page, source, 'Clear');
    await release(first);
    assert.equal(await page.$eval(editor, input => input.value), '');
    assert.equal(await page.$(summary), null);
    assert.equal(await page.$(error), null);

    await page.evaluate(() => window.__androidInputTest.restore());
    await page.reload({ waitUntil: 'networkidle0' });
    await page.waitForSelector(editor, { visible: true });
    assert.equal(await page.$eval(editor, input => input.value), '');
    assert.equal(await page.$(summary), null);
    await upload(saved);
    await waitForSource(saved);
    await page.waitForFunction((name, xml) => new Promise(done => {
      const request = indexedDB.open('forensicspp-workspaces', 1);
      request.onerror = () => done(false);
      request.onsuccess = () => {
        const db = request.result;
        const lookup = db.transaction('tool-sessions').objectStore('tool-sessions').get('android-manifest');
        lookup.onsuccess = () => {
          const value = lookup.result?.value?.value;
          db.close();
          done(value?.info.name === name && value.xml === xml);
        };
        lookup.onerror = () => { db.close(); done(false); };
      };
    }), { polling: 100 }, saved, initialDraft);

    await page.evaluate(name => {
      const write = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (record, ...args) {
        if (record.id === 'android-manifest' && record.value?.value?.info?.name === name) {
          throw new DOMException('Simulated workspace storage quota', 'QuotaExceededError');
        }
        return write.call(this, record, ...args);
      };
    }, unsaved);
    await upload(unsaved);
    await waitForSource(unsaved);
    await page.waitForFunction(selector =>
      document.querySelector(selector)?.textContent.includes('could not be saved or restored'), {}, `${source} .forensic-inline-note[role="status"]`);
    const decoded = `${source} textarea[readonly]`;
    assert.equal(await page.$eval(decoded, node => node.value), nextDraft);
    await page.reload({ waitUntil: 'networkidle0' });
    await waitForSource(saved);
    assert.equal(await page.$eval(decoded, node => node.value), initialDraft);

    await page.evaluate(() => new Promise((done, reject) => {
      const request = indexedDB.open('forensicspp-workspaces', 1);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const db = request.result;
        const transaction = db.transaction('tool-sessions', 'readwrite');
        const store = transaction.objectStore('tool-sessions');
        const lookup = store.get('android-manifest');
        lookup.onsuccess = () => {
          const record = lookup.result;
          delete record.value.value.xml;
          store.put(record);
        };
        transaction.oncomplete = () => { db.close(); done(); };
        transaction.onerror = () => { db.close(); reject(transaction.error); };
      };
    }));
    const legacySeed = await page.evaluateOnNewDocument(xml => {
      if (window.top === window && ['http:', 'file:'].includes(location.protocol)) {
        localStorage.setItem('forensicspp:android.manifestText.v2', JSON.stringify(xml));
      }
    }, nextDraft);
    try {
      await page.reload({ waitUntil: 'networkidle0' });
    } finally {
      await page.removeScriptToEvaluateOnNewDocument(legacySeed.identifier);
    }
    await waitForSource(saved);
    assert.equal(await page.$(decoded), null);
    assert(await page.$$eval(`${source} button`, buttons =>
      buttons.find(button => button.textContent.trim() === 'Download XML')?.disabled));
    await clickLabel(page, source, 'Open saved text draft');
    assert.equal(await page.$eval(editor, node => node.value), nextDraft);
    assert.equal(await page.$(summary), null);
    await clickLabel(page, source, 'Clear');
    console.log('Android input transactions passed: edited draft, invalid and superseded reads, explicit cancel, V4 and repair invalidation, clear across reload, and paired workspace restoration after a failed save.');
  } finally {
    await page.evaluate(() => window.__androidInputTest?.restore()).catch(() => undefined);
    await rm(directory, { recursive: true, force: true });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyPcapTlsDetails(page, openCaptureTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const tls = `${root} .pcap-tls-scroll`;
  const dialog = '.pcap-tls-modal';
  const certificateEntry = `${dialog} .certificate-details-card`;
  const chainText = await readFile(new URL('../tests/fixtures/pcap-cert-chain.pem', import.meta.url), 'utf8');
  const certificates = chainText.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g).map((pem) => new X509Certificate(pem));
  const fingerprints = certificates.map(({ raw }) => createHash('sha256').update(raw).digest('hex'));
  const uint16 = (size) => Buffer.from([size >>> 8, size & 0xff]);
  const uint24 = (size) => Buffer.from([size >>> 16, (size >>> 8) & 0xff, size & 0xff]);
  const record = (type, body, minor = 3) => Buffer.concat([Buffer.from([22, 3, minor]), uint16(body.length + 4), Buffer.from([type]), uint24(body.length), body]);
  const helloHost = Buffer.from('fixture.example.test');
  const host = Buffer.concat([Buffer.from([0]), uint16(helloHost.length), helloHost]);
  const serverNameList = Buffer.concat([uint16(host.length), host]);
  const extensions = Buffer.concat([uint16(0), uint16(serverNameList.length), serverNameList]);
  const clientHello = record(1, Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 1), Buffer.from('000002c02f0100', 'hex'), uint16(extensions.length), extensions]), 1);
  const serverHello = record(2, Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 2), Buffer.from('00c02f00', 'hex')]));
  const certificateVector = Buffer.concat(certificates.map(({ raw }) => Buffer.concat([uint24(raw.length), raw])));
  const certificateRecord = record(11, Buffer.concat([uint24(certificateVector.length), certificateVector]));
  const tcp = (payload, sequence, server) => {
    const header = Buffer.from('0200000000020200000000010800450000000000000040060000C0000201C00002350000000000000000000000005018000000000000', 'hex');
    const packet = Buffer.concat([header, payload]);
    packet.writeUInt16BE(packet.length - 14, 16);
    packet.writeUInt16BE(server ? 443 : 54000, 34);
    packet.writeUInt16BE(server ? 54000 : 443, 36);
    packet.writeUInt32BE(sequence, 38);
    if (server) { packet[29] = 53; packet[33] = 1; }
    return packet;
  };
  const capture = classicPcap([
    tcp(clientHello, 2000, false),
    tcp(serverHello, 1000, true),
    tcp(certificateRecord.subarray(0, 128), 1000 + serverHello.length, true),
    tcp(certificateRecord.subarray(128), 1128 + serverHello.length, true),
  ]);
  const trigger = (type) => `${tls} .pcap-tls-details-button[aria-label*="${type}"]`;
  const open = async (type) => {
    await page.focus(trigger(type));
    await page.keyboard.press('Enter');
    await page.waitForSelector(`${dialog}[role="dialog"]`, { visible: true });
  };
  const close = async (type) => {
    await page.keyboard.press('Escape');
    await page.waitForSelector(dialog, { hidden: true });
    await page.waitForFunction((selector) => document.activeElement === document.querySelector(selector), {}, trigger(type));
  };
  const expectCopy = async (label, value) => {
    await page.locator(`${dialog} button[aria-label="${label}"]`).click();
    assert.equal(await page.evaluate(() => window.__tlsCopied), value);
  };

  try {
    await page.setViewport({ width: 320, height: 900 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], 'pcap-tls-chain-smoke.pcap'));
      element.files = transfer.files;
      element.dispatchEvent(new Event('change', { bubbles: true }));
    }, capture);
    const networkTab = 'HTTP / DNS / TLS (3)';
    await page.waitForFunction((selector, label) => document.querySelector(selector)?.textContent.includes(label), {}, tabs, networkTab);
    await clickLabel(page, tabs, networkTab);
    await page.evaluate(() => {
      window.__tlsClipboardBefore = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (value) => { window.__tlsCopied = value; } } });
    });
    for (const [name, type, fingerprintInput] of [['JA3', 'ClientHello', '771,49199,0,,'], ['JA3S', 'ServerHello', '771,49199,']]) {
      await open(type);
      await expectCopy(`Copy ${name}`, createHash('md5').update(fingerprintInput).digest('hex'));
      await expectCopy('Copy · Fingerprint input', fingerprintInput);
      assert.match(await page.$eval(`${dialog} .certificate-metadata`, (node) => node.textContent), /TLS 1\.2/);
      await close(type);
    }
    await open('Certificate');
    assert.deepEqual(await page.$$eval(`${certificateEntry} code`, (nodes) => nodes.map((node) => node.textContent)), fingerprints);
    assert.match(await page.$eval(certificateEntry, (node) => node.textContent), /CN=fixture\.example\.test.*CN=Fixture Root.*1001/s);
    assert.equal(await page.$eval(`${certificateEntry} dd:last-child`, (node) => node.textContent), 'CN=fixture.example.test, O=Forensics++ QA');
    await expectCopy('Copy SHA-256 #2', fingerprints[1]);
    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(`${dialog} .ant-modal-body`, (node) => {
        const bounds = node.getBoundingClientRect();
        return node.scrollWidth <= node.clientWidth + 1 && bounds.right <= innerWidth + 1 && bounds.left >= 0;
      }), `TLS detail and copy controls fit at ${width}px`);
    }
    await close('Certificate');
    const filter = `${root} .pcap-simple-network input[type=search]`;
    await page.type(filter, fingerprints[1]);
    await page.waitForFunction((selector) => document.querySelectorAll(selector).length === 1, {}, `${tls} tbody tr`);
    await open('Certificate');
    await page.click(`${dialog} button[aria-label="Packet #4"]`);
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #4"][aria-expanded="true"]`);
    await page.waitForSelector(dialog, { hidden: true });
    await clickLabel(page, tabs, networkTab);
    assert.equal(await page.$eval(filter, (node) => node.value), fingerprints[1]);
    console.log('TLS details passed: real certificate chain metadata, both SHA-256 fingerprints, JA3 and JA3S raw values, keyboard focus, exact search, frame navigation, and three widths.');
  } finally {
    await page.evaluate(() => {
      if (!Object.hasOwn(window, '__tlsClipboardBefore')) return;
      if (window.__tlsClipboardBefore) Object.defineProperty(navigator, 'clipboard', window.__tlsClipboardBefore);
      else delete navigator.clipboard;
      delete window.__tlsClipboardBefore;
      delete window.__tlsCopied;
    });
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

export async function verifyPcapProtocolPagination(page, openCaptureTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const network = `${root} .pcap-simple-network`;
  const section = (kind) => `${network} [data-protocol="${kind}"]`;
  const pager = (kind) => `${section(kind)} .pcap-protocol-pagination`;
  const filter = `${network} .pcap-list-filter input`;
  const readPage = (kind) => page.$eval(`${pager(kind)} input`, (node) => node.value);
  const step = (kind, label) => page.locator(`${pager(kind)} button[aria-label="${label}"]`).click();
  const jump = async (kind, value) => {
    await page.$eval(`${pager(kind)} input`, (input) => input.select());
    await page.keyboard.sendCharacter(value);
    await page.keyboard.press('Enter');
  };
  const search = async (value) => {
    await page.$eval(filter, (input) => input.select());
    await page.keyboard.sendCharacter(value);
  };
  const dnsCount = 2051;
  const httpCount = 55;
  const tlsCount = 53;
  const uint16 = (value) => Buffer.from([value >>> 8, value & 0xff]);
  const dnsPacket = (index) => {
    const host = Buffer.from(`e${String(index).padStart(4, '0')}`);
    const domain = Buffer.from(index === dnsCount ? 'archive' : 'example');
    const question = Buffer.concat([uint16(index), Buffer.from('01000001000000000000', 'hex'),
      Buffer.from([host.length]), host, Buffer.from([domain.length]), domain, Buffer.from('04746573740000010001', 'hex')]);
    const packet = Buffer.concat([Buffer.from('0200000000020200000000010800450000000000000040110000C0000201C0000235D2F0003500000000', 'hex'), question]);
    packet.writeUInt16BE(packet.length - 14, 16);
    packet.writeUInt16BE(packet.length - 34, 38);
    return packet;
  };
  const tcp = (port, service, payload) => {
    const packet = Buffer.concat([Buffer.from('0200000000020200000000010800450000000000000040060000C0000201C00002350000000000000000000000005018000000000000', 'hex'), payload]);
    packet.writeUInt16BE(packet.length - 14, 16);
    packet.writeUInt16BE(port, 34);
    packet.writeUInt16BE(service, 36);
    packet.writeUInt32BE(1000, 38);
    return packet;
  };
  const tlsHello = (hostname) => {
    const host = Buffer.from(hostname);
    const name = Buffer.concat([Buffer.from([0]), uint16(host.length), host]);
    const sni = Buffer.concat([uint16(name.length), name]);
    const extensions = Buffer.concat([uint16(0), uint16(sni.length), sni]);
    const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 0x11), Buffer.from('00000213010100', 'hex'), uint16(extensions.length), extensions]);
    const handshakeHeader = Buffer.alloc(4);
    handshakeHeader[0] = 1;
    handshakeHeader.writeUIntBE(body.length, 1, 3);
    return Buffer.concat([Buffer.from([22, 3, 1]), uint16(body.length + handshakeHeader.length), handshakeHeader, body]);
  };
  const capture = classicPcap([
    ...Array.from({ length: dnsCount }, (_, index) => dnsPacket(index + 1)),
    ...Array.from({ length: httpCount }, (_, index) => tcp(52000 + index, 80, Buffer.from(`GET /report-${index + 1} HTTP/1.1\r\nHost: http.example.test\r\n\r\n`))),
    ...Array.from({ length: tlsCount }, (_, index) => tcp(54000 + index, 443, tlsHello(`tls-${index + 1}.example.test`))),
  ]);
  const downloadDir = await mkdtemp(resolve(tmpdir(), 'forensicspp-protocol-pages-'));
  const downloads = await page.browser().target().createCDPSession();
  const browserContextId = page.browserContext().id;

  try {
    await page.setViewport({ width: 320, height: 900 });
    await openCaptureTool();
    const captureInput = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await captureInput.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], 'pcap-protocol-pagination.pcap'));
      element.files = transfer.files;
      element.dispatchEvent(new Event('change', { bubbles: true }));
    }, capture);
    const label = `HTTP / DNS / TLS (${dnsCount + httpCount + tlsCount})`;
    await page.waitForFunction((selector, text) => [...document.querySelectorAll(`${selector} button`)]
      .some((button) => button.textContent.trim() === text), {}, tabs, label);
    await clickLabel(page, tabs, label);
    const httpRows = `${section('http')} button.pcap-http-message`;
    const dnsRows = `${section('dns')} tbody tr`;
    const tlsRows = `${section('tls')} tbody tr`;
    await page.waitForSelector(dnsRows);
    assert.deepEqual(await Promise.all([httpRows, dnsRows, tlsRows].map((selector) => page.$$eval(selector, (nodes) => nodes.length))), [50, 50, 50]);
    assert.equal(await page.$eval(`${section('dns')} table`, (node) => node.getAttribute('aria-rowcount')), String(dnsCount + 1));
    await page.$eval(`${section('dns')} .table-scroll`, (node) => { node.scrollTop = node.scrollHeight; });
    await step('dns', 'Next');
    await page.waitForSelector(`${dnsRows}[aria-rowindex="52"]`);
    assert.equal(await page.$eval(`${section('dns')} .table-scroll`, (node) => node.scrollTop), 0);
    await step('http', 'Next');
    await step('tls', 'Next');
    assert.equal((await page.$$(httpRows)).length, httpCount - 50);
    assert.equal((await page.$$(tlsRows)).length, tlsCount - 50);
    assert.match(await page.$eval(section('http'), (node) => node.textContent), /report-55/);
    assert.match(await page.$eval(section('tls'), (node) => node.textContent), /tls-53\.example\.test/);
    const message = await page.waitForFunction((selector) => [...document.querySelectorAll(selector)]
      .find((node) => node.textContent.includes('/report-55')), {}, httpRows);
    await message.asElement().click();
    await page.waitForSelector(`${root} .pcap-http-modal`);
    assert.match(await page.$eval(`${root} .pcap-http-modal`, (node) => node.textContent), /GET \/report-55/);
    await clickLabel(page, `${root} .pcap-http-modal`, 'Close preview');

    await jump('dns', '43');
    await page.waitForSelector(`${section('dns')} [role="alert"]`);
    assert.match(await page.$eval(`${section('dns')} [role="alert"]`, (node) => node.textContent), /1 to 42/);
    await jump('dns', '42');
    await page.waitForSelector(`${dnsRows}[aria-rowindex="2052"]`);
    assert.deepEqual(await Promise.all(['http', 'dns', 'tls'].map(readPage)), ['2', '42', '2']);
    assert.match(await page.$eval(dnsRows, (node) => node.textContent), /e2051\.archive\.test/);
    assert.equal((await page.$$(dnsRows)).length, 1);
    assert(await page.$eval(`${pager('dns')} input`, (node) => node === document.activeElement && !node.matches('[aria-invalid="true"]')));

    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$$eval(`${network} .pcap-protocol-pagination`, (nodes) => nodes.every((node) => {
        const bounds = node.getBoundingClientRect();
        return node.scrollWidth <= node.clientWidth + 1 && bounds.right <= innerWidth + 1 && bounds.left >= 0;
      })), `Protocol navigation fits at ${width}px`);
    }
    await page.click(`${section('dns')} button[aria-label="Packet #${dnsCount}"]`);
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #${dnsCount}"][aria-expanded="true"]`);
    await clickLabel(page, tabs, label);
    assert.deepEqual(await Promise.all(['http', 'dns', 'tls'].map(readPage)), ['2', '42', '2']);
    await page.click(`${section('dns')} button[aria-label="Show packets for endpoint 192.0.2.53:53"]`);
    await page.waitForSelector(`${root} .pcap-endpoint-scope`);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, 'Back to source view');
    assert.deepEqual(await Promise.all(['http', 'dns', 'tls'].map(readPage)), ['2', '42', '2']);
    const lastTlsFrame = dnsCount + httpCount + tlsCount;
    await page.click(`${section('tls')} button[aria-label="Packet #${lastTlsFrame}"]`);
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #${lastTlsFrame}"][aria-expanded="true"]`);
    await clickLabel(page, tabs, label);
    assert.equal(await readPage('tls'), '2');

    await search('example.test');
    await page.waitForSelector(`${dnsRows}[aria-rowindex="2"]`);
    assert.deepEqual(await Promise.all(['http', 'dns', 'tls'].map(readPage)), ['1', '1', '1']);
    await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: downloadDir, eventsEnabled: true });
    let completed = false;
    downloads.on('Browser.downloadProgress', (event) => { if (event.state === 'completed') completed = true; });
    await clickLabel(page, `${root} .pcap-workspace-panel`, 'Export JSON');
    const deadline = Date.now() + 5000;
    while (!completed && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
    assert(completed, 'Export all matched protocol records');
    const exported = JSON.parse(await readFile(resolve(downloadDir, 'pcap-network.json'), 'utf8'));
    assert.deepEqual([exported.http.length, exported.dns.length, exported.tls.length], [httpCount, dnsCount - 1, tlsCount]);
    assert.equal(exported.dns.at(-1).name, 'e2050.example.test');
    await search(`#${dnsCount}`);
    await page.waitForFunction((selector) => document.querySelectorAll(selector).length === 1, {}, dnsRows);
    assert.match(await page.$eval(dnsRows, (node) => node.textContent), /e2051\.archive\.test/);
    assert.equal(await page.$(`${section('http')}, ${section('tls')}`), null);
    console.log('PCAP protocol paging passed: 2,051 DNS, 55 HTTP, 53 TLS, independent pages, frame and endpoint return, full filtered JSON, and three widths.');
  } finally {
    await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
    await downloads.detach();
    if (originalViewport) await page.setViewport(originalViewport);
    await rm(downloadDir, { recursive: true, force: true });
  }
}

export async function verifyPcapExtractedFiles(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const workspace = `${root} .pcap-extracted`;
  const filter = `${workspace} input[type=search]`;
  const list = `${workspace} .pcap-extracted-list`;
  const count = 55;
  const target = 53;
  const duplicateName = 'quarterly-report.bin';
  const detailPath = '/archives/' + 'segment'.repeat(36);
  const targetBytes = Buffer.from([0x00, 0xfb, 0xff, 0x80, 0x41, 0x00]);
  const targetDigest = createHash('sha256').update(targetBytes).digest('hex');
  const frames = Array.from({ length: count }, (_, index) => {
    const frameNumber = index + 1;
    const request = Buffer.from(`GET ${frameNumber === target ? detailPath : '/report'} HTTP/1.1\r\nHost: files.example.test\r\n\r\n`);
    const body = frameNumber === target ? targetBytes : Buffer.from(`report ${frameNumber}`);
    const name = frameNumber === 1 || frameNumber === target ? duplicateName : `file-${frameNumber}.bin`;
    const response = Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: ${body.length}\r\nContent-Disposition: attachment; filename="${name}"\r\n\r\n`), body]);
    const tcp = (payload, server) => {
      const header = Buffer.from("0200000000020200000000010800450000000000000040060000C0000201C00002350000000000000000000000005018000000000000", "hex");
      const frame = Buffer.concat([header, payload]);
      frame.writeUInt16BE(frame.length - 14, 16);
      frame.writeUInt16BE(server ? 80 : 52000 + index, 34);
      frame.writeUInt16BE(server ? 52000 + index : 80, 36);
      frame.writeUInt32BE(server ? 1000 : 2000, 38);
      if (server) { frame[29] = 53; frame[33] = 1; }
      return frame;
    };
    return [tcp(request, false), tcp(response, true)];
  }).flat();
  const packetNo = target * 2;
  const downloads = await page.browser().target().createCDPSession();
  const downloadDir = await mkdtemp(resolve(tmpdir(), 'forensicspp-pcap-files-'));
  const browserContextId = page.browserContext().id;
  const fillFilter = async (value) => {
    await page.$eval(filter, (input) => input.select());
    await page.keyboard.sendCharacter(value);
  };

  try {
    await page.setViewport({ width: 320, height: 900 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], 'extracted-files-smoke.pcap'));
      element.files = transfer.files;
      element.dispatchEvent(new Event('change', { bubbles: true }));
    }, classicPcap(frames));
    const filesTab = await page.waitForFunction((selector, total) => [...document.querySelectorAll(`${selector} button`)]
      .find((button) => !button.disabled && new RegExp(`Files.*\\(${total}\\)`, 'i').test(button.textContent)), {}, tabs, count);
    const tabLabel = await filesTab.asElement().evaluate((button) => button.textContent.trim());
    await filesTab.asElement().click();
    await page.waitForSelector(`${list} li[aria-posinset="25"]`);
    assert.equal((await page.$$(`${list} li`)).length, 25);
    await clickLabel(page, `${workspace} .pcap-extracted-pagination`, 'Next');
    await page.waitForSelector(`${list} li[aria-posinset="50"]`);
    await clickLabel(page, `${workspace} .pcap-extracted-pagination`, 'Next');
    await page.waitForSelector(`${list} li[aria-posinset="55"]`);
    assert.equal((await page.$$(`${list} li`)).length, 5);

    await fillFilter('no matching filename');
    await clickLabel(page, workspace, 'Clear search');
    await page.waitForSelector(`${list} li[aria-posinset="1"]`);
    assert(await page.$eval(filter, (input) => document.activeElement === input && input.value === ''));
    await fillFilter('quarterly files.example.test');
    await page.waitForFunction((selector) => document.querySelectorAll(selector).length === 2, {}, `${list} li`);
    await fillFilter(`#${packetNo}`);
    await page.waitForFunction((selector) => document.querySelectorAll(selector).length === 1, {}, `${list} li`);
    assert.equal(await page.$eval(`${list} strong`, (node) => node.textContent), duplicateName);
    await page.focus(`${list} summary`);
    await page.keyboard.press('Enter');
    assert(await page.$eval(`${list} details`, (node) => node.open && node.textContent.includes('/archives/segment')));

    await clickLabel(page, list, 'Calculate SHA-256');
    await page.waitForFunction((selector, digest) => document.querySelector(selector)?.textContent === digest, {}, `${list} code`, targetDigest);
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (value) => { window.__extractedHashCopied = value; } } });
    });
    await clickLabel(page, list, 'Copy SHA-256');
    assert.equal(await page.evaluate(() => window.__extractedHashCopied), targetDigest);

    await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: downloadDir, eventsEnabled: true });
    let completed = false;
    downloads.on('Browser.downloadProgress', (event) => { if (event.state === 'completed') completed = true; });
    await clickLabel(page, list, 'Save');
    const deadline = Date.now() + 5000;
    while (!completed && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
    assert(completed, 'The chosen extracted file is downloaded');
    assert.deepEqual(await readFile(resolve(downloadDir, duplicateName)), targetBytes);

    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(`${workspace} .pcap-extracted-scroll`, (node) => {
        const bounds = node.getBoundingClientRect();
        return node.scrollWidth <= node.clientWidth + 1 && [...node.querySelectorAll('.pcap-extracted-actions button')]
          .every((button) => button.getBoundingClientRect().right <= bounds.right) && document.documentElement.scrollWidth <= innerWidth + 1;
      }), `Filename, hash actions and Save fit at ${width}px`);
    }

    await page.click(`${list} button[aria-label="Packet #${packetNo}"]`);
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #${packetNo}"][aria-expanded="true"]`);
    await clickLabel(page, tabs, tabLabel);
    assert.equal(await page.$eval(filter, (input) => input.value), `#${packetNo}`);
    assert.equal(await page.$eval(`${list} code`, (node) => node.textContent), targetDigest);
    await page.click(`${list} summary`);
    const source = await page.$(`${list} details button.pcap-endpoint-link`);
    assert(source, 'File source is an endpoint link');
    await source.click();
    const scope = `${root} .pcap-endpoint-scope`;
    await page.waitForSelector(scope);
    assert.match(await page.$eval(scope, (node) => node.textContent), /192\.0\.2\.53:80/);
    await clickLabel(page, scope, 'Back to source view');
    assert.equal(await page.$eval(filter, (input) => input.value), `#${packetNo}`);
    console.log('PCAP extracted files passed: 55 rows, three pages, name and frame search, digest copy, byte-for-byte save, frame and endpoint navigation, and three widths.');
  } finally {
    await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
    await downloads.detach();
    if (previousViewport) await page.setViewport(previousViewport);
    await rm(downloadDir, { recursive: true, force: true });
  }
}

export async function verifyTcpDns(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const dns = `${root} .pcap-dns-scroll`;
  const question = Buffer.from("5A2101000001000000000000076578616D706C6504746573740000010001", "hex");
  const answer = Buffer.concat([question, Buffer.from("C00C000100010000003C0004C6336407", "hex")]);
  answer.writeUInt16BE(0x8180, 2);
  answer.writeUInt16BE(1, 6);
  const framed = bytes => Buffer.concat([Buffer.from([bytes.length >>> 8, bytes.length & 0xff]), bytes]);
  const tcp = (sequence, payload, reverse = false) => {
    const header = Buffer.from("0200000000020200000000010800450000000000000040060000C0000201C00002350000000000000000000000005018000000000000", "hex");
    const frame = Buffer.concat([header, payload]);
    frame.writeUInt16BE(frame.length - 14, 16);
    frame.writeUInt16BE(reverse ? 53 : 54000, 34);
    frame.writeUInt16BE(reverse ? 54000 : 53, 36);
    frame.writeUInt32BE(sequence, 38);
    if (reverse) {
      frame[29] = 53;
      frame[33] = 1;
    }
    return frame;
  };
  const query = framed(question);
  const capture = classicPcap([tcp(1000, query.subarray(0, 7)), tcp(1007, query.subarray(7)), tcp(9000, framed(answer), true)]);

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "tcp-dns-smoke.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, capture);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("HTTP / DNS / TLS (2)"), {}, tabs);
    const services = `${root} .pcap-service-overview`;
    const capturedBytes = capture.length - 24 - 3 * 16;
    assert.deepEqual(await page.$$eval(`${services} > .table-scroll td`, cells => cells.map(cell => cell.textContent)), ["TCP/53", `${capturedBytes} B`]);
    await page.click(`${services} summary`);
    assert.deepEqual(await page.$$eval(`${services} details tbody tr td:first-child`, cells => cells.map(cell => cell.textContent).sort()), ["TCP/53", "TCP/54000"]);
    await clickLabel(page, tabs, "HTTP / DNS / TLS (2)");
    assert.match(await page.$eval(`${dns} tbody`, body => body.textContent), /198\.51\.100\.7/);
    assert.equal(await page.$(`${dns} button[aria-label="Show packets for endpoint 198.51.100.7"]`), null);
    await page.click(`${dns} button[aria-label="Packet #2"]`);
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #2"][aria-expanded="true"]`);
    await clickLabel(page, `${root} [aria-label="Transport"]`, "TCP");
    await clickLabel(page, `${root} [aria-label="Packet type"]`, "DNS");
    assert.deepEqual(await page.$$eval(`${root} .pcap-packet-scroll tbody .pcap-packet-toggle`, buttons => buttons.map(button => Number(button.textContent))), [1, 2, 3]);
    console.log("TCP DNS passed: split query, A answer, source frame navigation and service attribution.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyPcapPublicEndpoints(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const overview = `${root} .pcap-top-endpoints`;
  const tabs = `${root} .pcap-simple-tabs`;
  const capture = classicPcap([
    [192, 0, 2, 1], [224, 0, 0, 1], [192, 0, 0, 9], [8, 8, 8, 8],
  ].map((address) => {
    const frame = Buffer.from("02000000000202000000000108004500001C00000000401100000A00000100000000C35014E900080000", "hex");
    frame.set(address, 30);
    return frame;
  }));
  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "public-endpoints.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, capture);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("Packet List (4)"), {}, tabs);
    await clickLabel(page, tabs, "Overview");
    for (const width of [320, 768, 1470]) {
      await page.setViewport({ width, height: 850 });
      assert(await page.$eval(`${overview} .table-scroll`, node => node.scrollWidth <= node.clientWidth + 1));
      const labelled = await page.$$eval(`${overview} tr:has(small)`, rows => rows.map((row) => [
        row.querySelector("button").textContent, row.querySelector("small").textContent,
      ]));
      assert.deepEqual(labelled, [["192.0.0.9", "Public endpoint"], ["8.8.8.8", "Public endpoint"]]);
    }
    await page.click(`${overview} button[aria-label="Show packets for endpoint 224.0.0.1"]`);
    assert.deepEqual(await page.$$eval(`${root} .pcap-packet-scroll tbody .pcap-packet-toggle`, buttons => buttons.map(button => Number(button.textContent))), [2]);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Back to source view");
    assert(await page.$(overview));
    console.log("PCAP public endpoint labels passed: special-use IPv4, public anycast, scope navigation and three widths.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyPcapFrameNavigation(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const protocol = "0200000000020200000000010800450000000000000040110000C0000201C0000202C000";
  const frame = Buffer.from(protocol + "005500080000", "hex");
  frame.writeUInt16BE(frame.length - 14, 16);
  const question = Buffer.from("123401000001000000000000076578616D706C6504746573740000010001", "hex");
  const dns = Buffer.concat([Buffer.from(protocol + "003500000000", "hex"), question]);
  dns.writeUInt16BE(dns.length - 14, 16);
  dns.writeUInt16BE(dns.length - 34, 38);
  const capture = classicPcap([...Array(300).fill(frame), dns]);

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "pcap-source-navigation.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, capture);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("HTTP / DNS / TLS (1)"), {}, tabs);
    await clickLabel(page, tabs, "Packet List (301)");
    const scroll = `${root} .pcap-packet-scroll`;
    const pager = `${root} .pcap-packet-pagination`;
    const scrollToEnd = () => page.$eval(scroll, element => {
      element.scrollTop = element.scrollHeight;
      return element.scrollTop;
    });
    const assertPageStart = async (packetNo) => {
      const visible = await page.$eval(scroll, element => {
        const row = element.querySelector("tbody tr");
        const button = row.querySelector("button.pcap-packet-toggle");
        const header = element.querySelector("thead").getBoundingClientRect();
        const topbarBottom = document.querySelector(".tool-topbar").getBoundingClientRect().bottom;
        return {
          no: Number(button.textContent),
          atTop: element.scrollTop === 0 && row.getBoundingClientRect().top >= header.bottom - 1,
          belowTopbar: button.getBoundingClientRect().top >= topbarBottom - 1,
          focused: button === document.activeElement,
        };
      });
      assert.deepEqual(visible, { no: packetNo, atTop: true, belowTopbar: true, focused: true });
    };
    assert(await scrollToEnd() > 0);
    await clickLabel(page, pager, "Next");
    await assertPageStart(251);
    assert(await scrollToEnd() > 0);
    await clickLabel(page, pager, "Previous");
    await assertPageStart(1);
    assert(await scrollToEnd() > 0);
    const packetSearch = `${root} .pcap-packet-toolbar input`;
    await page.type(packetSearch, "C000");
    assert.equal(await page.$eval(scroll, element => element.scrollTop), 0);
    assert(await page.$eval(packetSearch, input => input === document.activeElement));
    for (let char = 0; char < 4; char++) await page.keyboard.press("Backspace");
    await clickLabel(page, tabs, "HTTP / DNS / TLS (1)");
    await page.focus(`${root} .pcap-dns-scroll button[aria-label="Packet #301"]`);
    await page.keyboard.press("Enter");
    const selected = `${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #301"]`;
    await page.waitForSelector(`${selected}[aria-expanded="true"]`);
    assert(await page.$eval(selected, button => button === document.activeElement));
    assert.match(await page.$eval(`${root} .pcap-simple-pagination`, el => el.textContent), /2 \/ 2/);
    assert(await page.$eval(selected, button => {
      const row = button.closest("tr");
      const shown = cells => [...cells].filter(cell => cell.getClientRects().length);
      const headings = shown(row.closest("table").tHead.rows[0].cells);
      const cells = shown(row.cells);
      return headings.length === 4 && cells.length === 4
        && headings.every((heading, index) => Math.abs(heading.getBoundingClientRect().right - cells[index].getBoundingClientRect().right) < 1)
        && cells.slice(0, 2).every(cell => cell.scrollWidth <= cell.clientWidth)
        && cells[2].querySelector(".pcap-proto-badge").getBoundingClientRect().right <= cells[2].getBoundingClientRect().right;
    }), "The expanded packet leaves four aligned columns with a visible protocol badge");
    const byte = `${root} .pcap-packet-detail [data-byte-offset="42"]`;
    await page.waitForSelector(byte);
    assert.equal(await page.$eval(byte, el => el.textContent.trim()), "12");
    const jump = `${root} .pcap-simple-packets .pcap-frame-jump`;
    await page.type(`${jump} input`, "#1");
    await page.keyboard.press("Enter");
    await page.waitForSelector(`${root} .pcap-packet-scroll .selected-row button[aria-label="Packet #1"][aria-expanded="true"]`);
    await clickLabel(page, tabs, "HTTP / DNS / TLS (1)");
    assert.deepEqual(await page.$$eval(`${root} .pcap-protocol-heading > strong`, headings =>
      headings.map(heading => heading.firstChild.textContent.trim())), ["DNS"]);
    assert(await page.$eval(`${root} .pcap-protocol-results > .table-scroll`, panel => panel.scrollWidth <= panel.clientWidth + 1));
    const networkSearch = `${root} .pcap-simple-network input`;
    await page.type(networkSearch, "192.0.2.2:53");
    const dnsEndpoint = `${root} .pcap-dns-scroll button[aria-label="Show packets for endpoint 192.0.2.2:53"]`;
    await page.focus(dnsEndpoint);
    await page.keyboard.press("Enter");
    await page.waitForSelector(`${root} .pcap-endpoint-scope`);
    assert.match(await page.$eval(`${root} .pcap-endpoint-scope`, el => el.textContent), /192\.0\.2\.2:53/);
    assert(await page.$eval(`${root} .pcap-endpoint-scope`, scope => scope === document.activeElement));
    assert.equal(await page.$$eval(`${root} .pcap-packet-scroll .pcap-packet-toggle`, rows => rows.length), 1);
    assert.match(await page.$eval(`${tabs} button[aria-pressed="true"]`, button => button.textContent), /Packet List/);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Back to source view");
    assert.equal(await page.$eval(networkSearch, input => input.value), "192.0.2.2:53");
    assert(await page.$eval(`${tabs} button[aria-pressed="true"]`, button => button === document.activeElement));
    const tabsOutside = await page.$eval(tabs, group => {
      const bounds = group.getBoundingClientRect();
      return [...group.querySelectorAll('button')].filter(button => {
        const buttonRect = button.getBoundingClientRect();
        const labelRect = button.querySelector('span').getBoundingClientRect();
        return buttonRect.left < bounds.left - 1 || buttonRect.right > bounds.right + 1 || labelRect.right > buttonRect.right + 1;
      }).map(button => button.textContent);
    });
    assert.deepEqual(tabsOutside, [], 'All packet view buttons and their labels fit the viewport');
    await page.click(dnsEndpoint);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Clear endpoint filter");
    assert.equal(await page.$$eval(`${root} .pcap-packet-scroll .pcap-packet-toggle`, rows => rows.length), 250);

    await clickLabel(page, `${root} .pcap-loaded-source`, "Index the entire capture");
    const index = `${root} .pcap-frame-index`;
    const indexScroll = `${index} .pcap-frame-index-table`;
    const indexJump = `${index} .pcap-frame-jump input`;
    const indexedFrame = (no) => `${indexScroll} button[aria-label="Packet #${no}"][aria-current="true"]`;
    await page.waitForSelector(indexedFrame(1));
    await page.type(indexJump, "95");
    await page.keyboard.press("Enter");
    assert(await page.$eval(indexedFrame(95), button => {
      const table = button.closest(".table-scroll");
      const bounds = table.getBoundingClientRect();
      const frame = button.getBoundingClientRect();
      return button === document.activeElement && table.scrollTop > 0 && table.scrollWidth <= table.clientWidth + 1
        && frame.top >= bounds.top - 1 && frame.bottom <= bounds.bottom + 1;
    }));
    await page.focus(indexJump);
    await page.$eval(indexJump, input => input.select());
    await page.keyboard.type("301");
    await page.keyboard.press("Enter");
    await page.waitForFunction(selector => document.querySelector(selector) === document.activeElement, {}, indexedFrame(301));
    await clickLabel(page, `${index} .pcap-index-pagination`, "Previous");
    await page.waitForSelector(indexedFrame(201));
    assert.equal(await page.$eval(indexScroll, element => element.scrollTop), 0);
    console.log("PCAP source navigation passed: first-row paging, filter focus, expanded frame bytes, and visible index jumps within and across pages.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyPcapIpv6Endpoints(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const client = Buffer.from("20010db8000000000001000000000000", "hex");
  const server = Buffer.from("fd000000000000000000000000000080", "hex");
  const frame = (source, destination, protocol, payload) => {
    const header = Buffer.alloc(54);
    header.writeUInt16BE(0x86dd, 12);
    header[14] = 0x60;
    header.writeUInt16BE(payload.length, 18);
    header[20] = protocol;
    header[21] = 64;
    source.copy(header, 22);
    destination.copy(header, 38);
    return Buffer.concat([header, payload]);
  };
  const tcp = (sourcePort, destinationPort, message) => {
    const header = Buffer.alloc(20);
    header.writeUInt16BE(sourcePort, 0);
    header.writeUInt16BE(destinationPort, 2);
    header[12] = 0x50;
    header[13] = 0x18;
    return Buffer.concat([header, Buffer.from(message)]);
  };
  const dns = Buffer.concat([Buffer.from("123481800001000100000000076578616d706c65047465737400001c0001c00c001c00010000003c0010", "hex"), client]);
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(53, 0);
  udp.writeUInt16BE(54000, 2);
  udp.writeUInt16BE(udp.length + dns.length, 4);
  const dnsClient = Buffer.from("fe800000000000000000000000001234", "hex");
  const capture = classicPcap([
    frame(client, server, 58, Buffer.from("8000000000000001", "hex")),
    frame(client, server, 6, tcp(53000, 80, "GET /first HTTP/1.1\r\nHost: example.test\r\n\r\n")),
    frame(server, client, 6, tcp(80, 53000, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
    frame(client, server, 6, tcp(53001, 8080, "GET /other HTTP/1.1\r\nHost: example.test\r\n\r\n")),
    frame(server, dnsClient, 17, Buffer.concat([udp, dns])),
  ]);
  const expanded = "FD00:0000:0000:0000:0000:0000:0000:0080";
  const packetNumbers = () => page.$$eval(`${root} .pcap-packet-scroll tbody .pcap-packet-toggle`, buttons => buttons.map(button => Number(button.textContent)));

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "ipv6-endpoint-search.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, capture);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("TCP streams (2)"), {}, tabs);
    await clickLabel(page, tabs, "TCP streams (2)");
    await page.type(`${root} .pcap-stream-workspace input[aria-label="Filter TCP streams"]`, `[${expanded}]:80`);
    assert.equal(await page.$$eval(`${root} .pcap-stream-table tbody tr`, rows => rows.length), 1);
    assert.match(await page.$eval(`${root} .pcap-stream-table tbody`, rows => rows.textContent), /\[2001:db8:0:0:1::\]:53000/);

    await page.setViewport({ width: 768, height: 850 });
    await clickLabel(page, tabs, "Conversations (4)");
    await page.type(`${root} input[aria-label="Filter conversations"]`, expanded);
    assert.equal(await page.$$eval(`${root} .pcap-conversation-scroll tbody tr`, rows => rows.length), 4);
    await page.click(`${root} .pcap-conversation-scroll button[aria-label="Show packets for endpoint fd00::80"]`);
    assert.deepEqual(await packetNumbers(), [1, 2, 3, 4, 5]);

    await page.setViewport({ width: 1470, height: 850 });
    await clickLabel(page, tabs, "HTTP / DNS / TLS (4)");
    const search = `${root} .pcap-simple-network input`;
    await page.type(search, `[${expanded}]:80`);
    assert.equal(await page.$$eval(`${root} .pcap-http-message`, rows => rows.length), 2);
    await page.click(`${root} .pcap-http-group-head button[aria-label="Show packets for endpoint [fd00::80]:80"]`);
    assert.deepEqual(await packetNumbers(), [2, 3]);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Back to source view");
    assert.equal(await page.$eval(search, element => element.value), `[${expanded}]:80`);
    await page.focus(search);
    await page.$eval(search, element => element.select());
    await page.keyboard.type("2001:0DB8:0:0:1:0:0:0");
    assert.match(await page.$eval(`${root} .pcap-dns-scroll tbody`, row => row.textContent), /AAAA · 2001:db8:0:0:1::/);
    await page.click(`${root} .pcap-dns-scroll button[aria-label="Show packets for endpoint 2001:db8:0:0:1::"]`);
    assert.deepEqual(await packetNumbers(), [1, 2, 3, 4]);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Back to source view");

    await clickLabel(page, tabs, "Packet List (5)");
    await page.type(`${root} .pcap-packet-toolbar input.pcap-filter`, `[${expanded}]:8080`);
    assert.deepEqual(await packetNumbers(), [4]);
    console.log("IPv6 endpoints passed: expanded address search, exact socket matches, ICMP host pivot, HTTP endpoint return and packet filtering at three widths.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyPcapUdpConversations(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const rows = `${root} .pcap-conversation-scroll tbody tr`;
  const pager = `${root} .pcap-conversation-navigation`;
  const filter = `${root} input[aria-label="Filter conversations"]`;
  const packets = `${root} .pcap-packet-scroll tbody .pcap-packet-toggle`;
  const frame = (sourcePort, destinationPort, payload, reverse = false) => {
    const header = Buffer.from("0200000000020200000000010800450000000000000040110000c0000201c00002020000000000000000", "hex");
    if (reverse) { header[29] = 2; header[33] = 1; }
    header.writeUInt16BE(28 + payload.length, 16);
    header.writeUInt16BE(sourcePort, 34);
    header.writeUInt16BE(destinationPort, 36);
    header.writeUInt16BE(8 + payload.length, 38);
    return Buffer.concat([header, payload]);
  };
  const dns = Buffer.from("123401000001000000000000076578616d706c6504746573740000010001", "hex");
  const response = Buffer.from(dns);
  response.writeUInt16BE(0x8180, 2);
  const undecoded = Buffer.of(0, 1);
  const capture = classicPcap([
    frame(53000, 53, dns),
    frame(53000, 53, undecoded),
    frame(53, 53000, response, true),
    ...Array.from({ length: 55 }, (_, index) => frame(53001 + index, 5353, undecoded)),
  ]);

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "udp-conversation-smoke.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, capture);
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("Conversations (56)"), {}, tabs);
    await clickLabel(page, tabs, "Conversations (56)");
    assert.equal(await page.$$eval(rows, elements => elements.length), 50);
    assert(await page.$eval(`${root} .pcap-conversation-scroll`, element => element.scrollWidth <= element.clientWidth + 1));
    await clickLabel(page, pager, "Next");
    assert.equal(await page.$$eval(rows, elements => elements.length), 6);
    assert.match(await page.$eval(`${rows}:last-child`, element => element.textContent), /53055/);
    await page.type(filter, "dns 53000");
    assert.equal(await page.$$eval(rows, elements => elements.length), 1);
    assert.equal(await page.$(pager), null);
    assert.match(await page.$eval(rows, row => row.textContent), /UDPDNS/);
    await page.focus(`${rows} button[aria-label^="Open conversation UDP "]`);
    await page.keyboard.press("Enter");
    const scope = `${root} .pcap-conversation-scope`;
    assert(await page.$eval(scope, element => element === document.activeElement));
    const packetNumbers = () => page.$$eval(packets, buttons => buttons.map(button => Number(button.textContent)));
    assert.deepEqual(await packetNumbers(), [1, 2, 3]);
    const transport = `${root} [aria-label="Transport"]`;
    const packetType = `${root} [aria-label="Packet type"]`;
    await clickLabel(page, transport, "UDP");
    assert.deepEqual(await packetNumbers(), [1, 2, 3]);
    await clickLabel(page, packetType, "DNS");
    assert.deepEqual(await packetNumbers(), [1, 3]);
    assert.match(await page.$eval(`${root} .pcap-packet-protocol`, cell => cell.textContent), /DNSUDP/);
    await page.type(`${root} .pcap-frame-jump input`, "2");
    await page.keyboard.press("Enter");
    await page.waitForSelector(`${packets}[aria-label="Packet #2"][aria-expanded="true"]`);
    assert.equal(await page.$eval(`${transport} button`, control => control.getAttribute("aria-pressed")), "true");
    assert.equal(await page.$eval(`${packetType} button`, control => control.getAttribute("aria-pressed")), "false");
    await page.click(`${packets}[aria-label="Packet #2"]`);
    await clickLabel(page, scope, "Clear conversation filter");
    assert.equal(await page.$$eval(packets, elements => elements.length), 58);
    await clickLabel(page, tabs, "Conversations (56)");
    assert.equal(await page.$eval(filter, element => element.value), "dns 53000");
    console.log("UDP conversations passed: bounded pagination, DNS search, exact packet filters and frame navigation bypassing only the conflicting type.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyTcpStreamSelection(page, openCaptureTool) {
  const previousViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const tabs = `${root} .pcap-simple-tabs`;
  const list = `${root} .pcap-stream-workspace`;
  const scroll = `${list} .pcap-stream-scroll`;
  const filter = `${list} input[aria-label="Filter TCP streams"]`;
  const detail = `${list} .pcap-stream-detail`;
  const frames = ["first session", "second"].map((payload, index) => {
    const tcp = Buffer.from("0200000000020200000000010800450000000000000040060000C0000201C000020200500000000003E8000000005018000000000000", "hex");
    const frame = Buffer.concat([tcp, Buffer.from(payload)]);
    frame.writeUInt16BE(frame.length - 14, 16);
    frame.writeUInt16BE(61000 + index * 1000, 36);
    return frame;
  });

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    const input = await page.waitForSelector(`${root} .pcap-source-panel input[type=file]`);
    await input.evaluate((element, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "tcp-stream-selection.pcap"));
      element.files = transfer.files;
      element.dispatchEvent(new Event("change", { bubbles: true }));
    }, classicPcap(frames));
    await page.waitForFunction(selector => document.querySelector(selector)?.textContent.includes("TCP streams (2)"), {}, tabs);
    await clickLabel(page, tabs, "TCP streams (2)");
    for (const width of [320, 768]) {
      await page.setViewport({ width, height: 850 });
      assert(await page.$eval(scroll, area => area.scrollWidth <= area.clientWidth + 1), `TCP stream table exceeds ${width}px viewport`);
    }
    await page.type(filter, "62000");
    await page.waitForFunction(selector => document.querySelector(selector)?.value.endsWith("second"), {}, `${detail} textarea`);
    assert.equal(await page.$$eval(`${scroll} tbody tr`, rows => rows.length), 1);
    assert.match(await page.$eval(`${scroll} button[aria-current="true"]`, button => button.getAttribute("aria-label")), /:62000/);
    await page.type(filter, "0");
    await page.waitForSelector(`${list} .pcap-stream-empty`);
    assert.equal(await page.$(detail), null);
    await clickLabel(page, `${list} .pcap-stream-empty`, "Clear search");
    assert(await page.$eval(filter, element => element === document.activeElement));
    await page.waitForFunction(selector => document.querySelector(selector)?.value.endsWith("first session"), {}, `${detail} textarea`);
    await page.click(`${detail} button[aria-label="Show packets for endpoint 192.0.2.2:61000"]`);
    assert.match(await page.$eval(`${root} .pcap-endpoint-scope`, scope => scope.textContent), /192\.0\.2\.2:61000/);
    await clickLabel(page, `${root} .pcap-endpoint-scope`, "Back to source view");
    await page.waitForFunction(selector => document.querySelector(selector)?.value.endsWith("first session"), {}, `${detail} textarea`);
    console.log("TCP stream selection passed: responsive endpoints, filtered preview, empty state and reset.");
  } finally {
    if (previousViewport) await page.setViewport(previousViewport);
  }
}

export async function verifyFrameInspectorKeyboard(page, openCaptureTool) {
  const originalViewport = page.viewport();
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const rows = `${root} .pcap-packet-toggle`;
  const detail = `${root} .pcap-packet-detail-row .pcap-inspector`;
  const hex = `${detail} .pcap-frame-hex`;
  const cells = `${hex} [role="gridcell"]`;
  const controls = `${detail} .pcap-hex-controls`;
  const setFrame = (number) => page.click(`${rows}[aria-label="Packet #${number}"]`);
  const activeOffset = () => page.evaluate(() => document.activeElement.dataset.byteOffset);
  const count = () => page.$$eval(cells, (nodes) => [nodes.length, nodes.filter((node) => node.tabIndex === 0).length]);
  const key = async (value, offset) => {
    await page.keyboard.press(value);
    assert.equal(await activeOffset(), String(offset), `${value} must focus byte ${offset}`);
  };
  const controlEnd = async (offset) => {
    await page.keyboard.down('Control');
    try { await key('End', offset); } finally { await page.keyboard.up('Control'); }
  };

  const frame = Buffer.alloc(2200, 0x41);
  Buffer.from('02000000000202000000000108004500088A0000000040110000C0000201C0000202C000303908760000', 'hex').copy(frame);
  const capture = classicPcap([frame, Buffer.alloc(0), frame.subarray(0, 17)]);

  try {
    await page.setViewport({ width: 320, height: 850 });
    await openCaptureTool();
    await page.waitForSelector(`${root} input[type=file]`);
    await page.$eval(`${root} input[type=file]`, (input, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], 'frame-keyboard.pcap'));
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, capture);
    await page.waitForFunction((selector) => document.querySelector(selector)?.textContent.includes('Packet List (3)'), {}, `${root} .pcap-simple-tabs`);
    await clickLabel(page, `${root} .pcap-simple-tabs`, 'Packet List (3)');
    await setFrame(1);
    await page.waitForSelector(`${cells}[data-byte-offset="511"]`);
    assert.deepEqual(await count(), [512, 1]);
    const sourceField = `${detail} .pcap-field-row[data-range="26:4"]`;
    await page.focus(sourceField);
    await page.keyboard.press('Enter');
    assert(await page.$eval(sourceField, (button) => button === document.activeElement && button.getAttribute('aria-pressed') === 'true'));
    assert.deepEqual(await page.$$eval(`${cells}[aria-selected="true"]`, (nodes) => nodes.map((node) => Number(node.dataset.byteOffset))), [26, 27, 28, 29]);
    await page.$eval(`${detail} .pcap-field-tree`, (group) => [...group.querySelectorAll('button')].at(-1).focus());
    await key('Tab', 26);
    const pageScroll = await page.evaluate(() => window.scrollY);
    await key('ArrowRight', 27);
    await key('ArrowDown', 43);
    await key('ArrowLeft', 42);
    await key('ArrowUp', 26);
    await key('End', 31);
    await key('Home', 16);
    await controlEnd(511);
    assert.equal(await page.evaluate(() => window.scrollY), pageScroll);
    assert.equal(await page.$eval(sourceField, (button) => button.getAttribute('aria-pressed')), 'true');
    await page.keyboard.press('Space');
    assert.equal(await page.$eval(`${detail} .pcap-layer-button[data-range="42:2006"]`, (button) => button.getAttribute('aria-pressed')), 'true');
    assert.deepEqual(await count(), [2048, 1]);
    await controlEnd(2047);
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Show first 512 bytes');
    await page.keyboard.press('Enter');
    assert.deepEqual(await count(), [512, 1]);
    await page.keyboard.down('Shift');
    try { await key('Tab', 511); } finally { await page.keyboard.up('Shift'); }
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);

    await setFrame(2);
    assert.match(await page.$eval(`${detail} [role="status"]`, (element) => element.textContent), /no captured bytes/);
    await setFrame(3);
    await page.waitForSelector(`${cells}[data-byte-offset="16"]`);
    assert.deepEqual(await count(), [17, 1]);
    const aligned = await page.$eval(hex, (pane) => {
      const headers = pane.querySelectorAll('.pcap-hex-head .pcap-hex-values span');
      const buttons = pane.querySelectorAll('.pcap-hex-row:first-child button');
      return [...buttons].every((button, index) => Math.abs(button.getBoundingClientRect().x - headers[index].getBoundingClientRect().x) <= 1);
    });
    assert(aligned);
    for (const width of [390, 1280]) {
      await page.setViewport({ width, height: 850 });
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    }
    assert(await page.$(`${controls} [role="status"]`));
    console.log('PCAP frame inspector passed: one grid tab stop, arrow and range selection, preview expansion and collapse, aligned byte columns, zero-length frames, and three widths.');
  } finally {
    if (originalViewport) await page.setViewport(originalViewport);
  }
}

const evidenceDrawer = '.ant-drawer-open';

export async function verifyHttpFraming(page) {
  const root = '[data-tool-id="http"]:not([hidden])';
  const editor = `${root} .http-source-textarea`;
  const context = `${root} .http-response-context select`;
  const waitForLengthCheck = (expected) => page.waitForFunction((selector, message) => {
    return [...document.querySelectorAll(`${selector} .http-summary-panel td`)].some((cell) => cell.textContent === message);
  }, { timeout: 5000 }, root, expected);
  const paste = (text) => page.$eval(editor, (input, value) => {
    input.select();
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', value);
    input.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData }));
  }, text);
  const originalViewport = page.viewport();
  const dir = await mkdtemp(resolve(tmpdir(), 'forensicspp-http-'));
  const response = 'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n';
  const body = '中\r\nZ';
  const dataPanel = `${root} .http-body-panel`;
  const importMessage = async (message) => {
    const filename = resolve(dir, 'message.http');
    await writeFile(filename, message);
    await (await page.$(`${root} input[type=file]`)).uploadFile(filename);
  };
  const expectDownload = async (panel, filename, expected) => {
    const downloads = await page.browser().target().createCDPSession();
    const browserContextId = page.browserContext().id;
    try {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId, downloadPath: dir, eventsEnabled: true });
      let completed = false;
      downloads.on('Browser.downloadProgress', ({ state }) => { if (state === 'completed') completed = true; });
      await clickLabel(page, panel, 'Download');
      const deadline = Date.now() + 5000;
      while (!completed && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
      assert(completed, `Download ${filename}`);
      assert.deepEqual(await readFile(resolve(dir, filename)), Buffer.from(expected));
    } finally {
      await downloads.send('Browser.setDownloadBehavior', { behavior: 'default', browserContextId });
      await downloads.detach();
    }
  };
  try {
    await page.waitForSelector(editor, { visible: true });
    await paste(response.replace('200 OK', '304 Not Modified'));
    await waitForLengthCheck('No body expected for this response');
    assert.equal(await page.$(`${root} .http-body-panel`), null);

    await paste(response);
    await waitForLengthCheck('Fewer body bytes than declared. The message may be truncated.');
    await page.focus(context);
    await page.keyboard.press('h');
    await waitForLengthCheck('No body expected for this response');
    assert.equal(await page.$eval(context, (node) => node.value), 'HEAD');
    assert.equal(await page.$eval(context, (node) => getComputedStyle(node).outlineStyle), 'solid');

    await importMessage(response + body);
    await waitForLengthCheck('Matches captured body');
    assert.equal(await page.$eval(context, (node) => node.value), 'unknown', 'a new file clears the prior method context');

    await page.select(context, 'CONNECT');
    await waitForLengthCheck('CONNECT tunnel established. Body length headers do not apply.');
    assert.equal(await page.$eval(`${dataPanel} h2`, (node) => node.textContent), 'Tunnel data');
    await expectDownload(dataPanel, 'http-trailing-data.txt', body);

    await paste(response + body);
    await waitForLengthCheck('Matches captured body');
    await paste(response.replace('Length: 6', 'Length: 5') + body);
    await waitForLengthCheck('More body bytes than declared. Check the end of the input.');

    await clickLabel(page, `${root} .http-source-panel`, 'Chunked example');
    await waitForLengthCheck('Chunked body reassembled');
    assert.equal(await page.$eval(`${dataPanel} textarea`, (node) => node.value), 'Wikipedia');
    assert.deepEqual(await page.$$eval(`${root} .http-trailers-panel tbody td`, (cells) => cells.map((cell) => cell.textContent)), ['X-Report-Status', 'complete']);
    assert.match(await page.$eval(editor, (node) => node.value), /4\nWiki\n5\npedia/);
    await expectDownload(dataPanel, 'http-decoded-body.txt', 'Wikipedia');

    const chunked = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n';
    await paste(chunked + '4\r\nWi');
    await waitForLengthCheck('Incomplete chunked data. Check the remaining chunks and final blank line.');
    assert.equal(await page.$eval(`${dataPanel} h2`, (node) => node.textContent), 'Raw transfer body');
    assert.equal(await page.$eval(`${dataPanel} textarea`, (node) => node.value), '4\nWi');
    await paste(chunked + '0\r\n\r\n');
    await waitForLengthCheck('Chunked body reassembled');
    assert.match(await page.$eval(dataPanel, (node) => node.textContent), /The body is 0 bytes/);

    const binary = Buffer.from([0x00, 0xff, 0x80, 0x41]);
    await importMessage(Buffer.concat([Buffer.from(chunked + '4\r\n'), binary, Buffer.from('\r\n0\r\n\r\n')]));
    await page.waitForSelector(`${dataPanel} .http-hex-preview`);
    await waitForLengthCheck('Chunked body reassembled');
    assert.equal(await page.$eval(`${dataPanel} .http-hex-preview`, (node) => node.textContent), '00 FF 80 41');
    assert.equal(await page.$(`${dataPanel} textarea`), null);
    await expectDownload(dataPanel, 'http-decoded-body.bin', binary);

    const longTrailer = 'a'.repeat(500);
    await paste(chunked + `3\r\n中\r\n0\r\nX-Result: ${longTrailer}\r\n\r\nend`);
    await waitForLengthCheck('Chunked body reassembled');
    assert.deepEqual(await page.$$eval(`${dataPanel} textarea`, (nodes) => nodes.map((node) => node.value)), ['中', 'end']);
    assert.match(await page.$eval(`${root} .http-body-panel + .http-trailers-panel + .http-body-panel h2`, (node) => node.textContent), /Data after the final chunk/);
    for (const width of [320, 390, 1440]) {
      await page.setViewport({ width, height: 900 });
      assert(await page.$eval(context, (node) => {
        const { left, right, height } = node.getBoundingClientRect();
        return left >= 0 && right <= innerWidth + 1 && height >= 32 && getComputedStyle(node).appearance === 'auto'
          && document.documentElement.scrollWidth <= innerWidth + 1;
      }), `HTTP response controls fit at ${width}px`);
      assert(await page.$eval(`${root} .http-trailers-panel .table-scroll`, (node) => node.scrollWidth <= node.clientWidth + 1),
        `Long trailer fields wrap within ${width}px`);
    }
    await clickLabel(page, `${root} .http-source-panel`, 'Clear');
    assert.equal(await page.$(context), null);
    console.log('HTTP framing passed: 304, HEAD, CONNECT, chunked text and binary downloads, incomplete and empty bodies, trailers, and three widths.');
  } finally {
    if (originalViewport) await page.setViewport(originalViewport);
    await rm(dir, { recursive: true, force: true });
  }
}

export async function verifyHomeTextActions(page, goHome) {
  const originalViewport = page.viewport();
  for (const [encoded, plaintext] of [['SGVsbG8=', 'Hello'], ['SGVsbG8gd29ybGQ=', 'Hello world'], ['YWJjZGVm', 'abcdef']]) {
    await goHome();
    const home = '.home-command-box';
    await page.waitForSelector(home + ' textarea');
    await page.$eval(home + ' textarea', input => input.select());
    await page.keyboard.sendCharacter(encoded);
    await clickLabel(page, home, 'Run');
    const codec = '[data-tool-id="codec"]:not([hidden])';
    await page.waitForFunction((selector, expected) => document.querySelector(selector + ' textarea[readonly]')?.value === expected, {}, codec, plaintext);
    assert.equal(await page.$eval(codec + ' textarea:not([readonly])', el => el.value), encoded);
    await page.reload();
    await page.waitForSelector(codec + ' textarea');
    assert.equal(await page.$(codec + ' .codec-candidates'), null, 'a completed Home command must not run on reload');
  }
  await goHome();
  await page.setViewport({ width: 320, height: 740 });
  const hiddenSample = 'x\u200b'.repeat(105) + '\n🙂\u202e';
  await page.waitForSelector('.home-command-box textarea');
  await page.$eval('.home-command-box textarea', input => input.select());
  await page.keyboard.sendCharacter(hiddenSample);
  await clickLabel(page, '.home-command-box', 'Inspect text');
  const inspection = '.codec-inspection';
  const jump = inspection + ' form input';
  await page.waitForSelector(jump, { visible: true });
  await page.type(jump, '999');
  assert(await page.$eval(inspection + ' button[type=submit]', button => button.disabled));
  await page.$eval(jump, input => input.select());
  await page.keyboard.sendCharacter('103');
  await page.keyboard.press('Enter');
  const inputSelector = '[data-tool-id=codec] textarea:not([readonly])';
  await page.waitForFunction(selector => document.querySelector(selector)?.selectionStart === 205, {}, inputSelector);
  assert.match(await page.$eval(inspection + ' [role=status]', el => el.textContent), /97–104 of 106/);
  await page.locator(inspection + ' .codec-inspection-filters button:last-child').click();
  assert.deepEqual(await page.$$eval(inspection + ' li button code', els => els.map(el => el.textContent)), ['U+202E']);
  await page.locator(inspection + ' .codec-inspection-filters button:first-child').click();
  await page.locator('.codec-inspection-last').click();
  assert.equal(await page.$eval('[data-tool-id=codec] textarea:not([readonly])', el => el.value.slice(el.selectionStart, el.selectionEnd)), '\u202e');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await clickLabel(page, '.language-switch', '中文');
  try {
    const text = '日志\u200b\r\n🙂号\u202e\r\n'.repeat(750);
    await page.$eval(inputSelector, (field, value) => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, value);
      field.dispatchEvent(new Event('input', { bubbles: true }));
    }, text);
    await clickLabel(page, '[data-tool-id=codec]', '文本检测');
    await page.waitForSelector(inspection + ' .codec-inspection-filters');
    await clickLabel(page, inspection + ' .codec-inspection-filters', '双向文本控制符 750');
    await page.type(jump, '567');
    await clickLabel(page, inspection + ' form', '定位');
    const selected = inspection + ' [aria-current=location]';
    await page.waitForSelector(selected);
    assert.match(await page.$eval(selected, el => el.innerText), /第 1134 行，第 3 列/);
    assert.equal(await page.$eval(inputSelector, field => field.value.slice(field.selectionStart, field.selectionEnd)), '\u202e');
    assert(await page.$eval(inspection, el => el.scrollWidth <= el.clientWidth + 1));
  } finally {
    await clickLabel(page, '.language-switch', 'EN');
  }
  await page.setViewport(originalViewport);
}

export async function verifyCodecWorkflow(page) {
  const root = '[data-tool-id="codec"]:not([hidden])';
  const input = `${root} textarea:not([readonly])`;
  const output = `${root} textarea[readonly]`;
  const closedExtra = `${root} .codec-extra-controls:not([open])`;
  const popup = '.ant-select-dropdown:not(.ant-select-dropdown-hidden)';
  await page.waitForSelector(closedExtra);
  const originalViewport = page.viewport();
  await page.setViewport({ width: 390, height: 844 });

  const setInput = (value) => page.$eval(input, (field, value) => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true }));
  }, value);
  const waitForOutput = (value) => page.waitForFunction((selector, value) => document.querySelector(selector)?.value === value, {}, output, value);
  const choose = async (selector, label, search = true) => {
    await page.locator(`${root} ${selector} .ant-select-selector`).click();
    if (search) await page.type(`${root} ${selector} input[role="combobox"]`, label);
    await page.locator(`${popup} .ant-select-item-option[title="${label}"]`).click();
    await page.waitForSelector(popup, { hidden: true });
  };

  await clickLabel(page, root, 'Load sample');
  await waitForOutput('');
  assert.equal(await page.$eval(`${root} .codec-simple-controls > section .ant-select-selection-item`, (item) => item.textContent), 'Base64');
  await page.focus(input);
  await page.keyboard.down('Control');
  try { await page.keyboard.press('Enter'); } finally { await page.keyboard.up('Control'); }
  await waitForOutput('Hello, Forensics++');
  await clickLabel(page, root, 'Apply to Input');
  assert.equal(await page.$eval(input, (field) => field.value), 'Hello, Forensics++');
  await clickLabel(page, root, 'Encode');
  await waitForOutput('SGVsbG8sIEZvcmVuc2ljcysr');
  await clickLabel(page, root, 'Load sample');
  await waitForOutput('');

  await choose('.codec-simple-controls > section', 'URL');
  await setInput('%ZZ');
  await clickLabel(page, root, 'Decode');
  await page.waitForFunction((root) => document.querySelector(`${root} [role="alert"]`)?.textContent.includes('Invalid URL encoding'), {}, root);
  await waitForOutput('');

  await choose('.codec-simple-controls > section', 'Unicode');
  await setInput('汉🙂');
  await clickLabel(page, root, 'Encode');
  await waitForOutput('\\u6c49\\ud83d\\ude42');
  await clickLabel(page, root, 'Apply to Input');
  await clickLabel(page, root, 'Decode');
  await waitForOutput('汉🙂');

  await page.locator(`${root} .codec-extra-controls summary`).click();
  await choose('.codec-extra-controls', 'ROT13');
  await setInput('Forensics');
  await clickLabel(page, root, 'Run');
  await waitForOutput('Sberafvpf');
  await choose('.codec-extra-controls', 'Windows-1252 → bytes');

  const quickButton = () => clickLabel(page, root, 'Quick Decode');
  const candidateList = `${root} .codec-candidates > ol`;
  const setKey = (value) => page.$eval(`${root} .codec-key-field input`, (field, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true }));
  }, value);
  await setInput('SGVsbG8gd29ybGQ=');
  await quickButton();
  await waitForOutput('Hello world');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Base64.*Top candidate.*Hello world/);

  await choose('.codec-simple-controls > section', 'Base64');
  await setInput('1tDOxMTjusM=');
  await clickLabel(page, root, 'Decode');
  await page.waitForFunction((root) => document.querySelector(`${root} [role="alert"]`)?.textContent.includes('invalid in the selected charset'), {}, root);
  await choose('.codec-charset-field', 'GB18030', false);
  await clickLabel(page, root, 'Decode');
  await waitForOutput('中文你好');
  await quickButton();
  await waitForOutput('中文你好');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Base64 → GB18030.*Charset guess/);
  await setInput('/v9OLWWH');
  await quickButton();
  await waitForOutput('中文');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Base64 → UTF-16BE.*Byte order mark/);

  await setInput('Xli wigvix qiwweki');
  await quickButton();
  await waitForOutput('The secret message');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Caesar · −4/);
  assert.equal((await page.$$(`${candidateList} > li`)).length, 4);
  const candidateSearch = `${root} .codec-candidate-search input`;
  await page.type(candidateSearch, 'secret message');
  await page.waitForFunction((selector) => {
    const previews = [...document.querySelectorAll(selector + ' li code')];
    return previews.length > 0 && previews.every((item) => item.textContent.toLowerCase().includes('secret message'));
  }, {}, candidateList);
  await page.$eval(candidateSearch, (field) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, '');
    field.dispatchEvent(new Event('input', { bubbles: true }));
  });
  const otherCandidate = `${candidateList} li:nth-child(2) button`;
  const otherValue = await page.$eval(`${otherCandidate} code`, (code) => code.textContent);
  await page.click(otherCandidate);
  await waitForOutput(otherValue);
  const pagination = `${root} .codec-candidates-pagination`;
  await clickLabel(page, pagination, 'Next');
  assert.equal(await page.$eval(candidateList, (list) => list.start), 5);
  await waitForOutput(otherValue);
  await clickLabel(page, pagination, 'Previous');
  assert.equal(await page.$eval(otherCandidate, (button) => button.getAttribute('aria-pressed')), 'true');
  await clickLabel(page, pagination, 'Next');
  const laterCandidate = `${candidateList} li:first-child`;
  const laterValue = await page.$eval(`${laterCandidate} code`, (code) => code.textContent);
  await clickLabel(page, laterCandidate, 'Apply to Input');
  await page.waitForSelector(`${root} .codec-candidates`, { hidden: true });
  assert.equal(await page.$eval(input, (field) => field.value), laterValue);
  assert(await page.$eval(input, (field) => field === document.activeElement), 'Applying a candidate returns focus to the input');
  await waitForOutput('');
  await setInput('Xli wigvix qiwweki');

  await choose('.codec-simple-controls > section', 'Caesar');
  await setKey('4');
  await clickLabel(page, root, 'Decode');
  await waitForOutput('The secret message');
  await choose('.codec-simple-controls > section', 'Vigenère');
  await setKey('LEMON');
  await setInput('LXFOPVEFRNHR');
  await clickLabel(page, root, 'Decode');
  await waitForOutput('ATTACKATDAWN');
  await quickButton();
  await waitForOutput('ATTACKATDAWN');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Vigenère/);

  const longPlaintext = 'The secret message has been received. '.repeat(8) + '\nKeep the original line break.';
  await setInput(Buffer.from(longPlaintext).toString('base64'));
  await quickButton();
  await waitForOutput(longPlaintext);
  assert.equal(await page.$eval(candidateList, (list) => list.start), 1);
  const firstCandidate = `${candidateList} li:first-child`;
  assert.match(await page.$eval(`${firstCandidate} code`, (code) => code.textContent), /…$/);
  const secondCandidate = `${candidateList} li:nth-child(2)`;
  await page.click(`${secondCandidate} .codec-candidate`);
  const displayedOutput = await page.$eval(output, (field) => field.value);
  assert.notEqual(displayedOutput, longPlaintext);
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (value) => { window.codecCopiedText = value; } },
  }));
  try {
    await clickLabel(page, firstCandidate, 'Copy');
    await page.waitForFunction((value) => window.codecCopiedText === value, {}, longPlaintext);
    await waitForOutput(displayedOutput);
  } finally {
    await page.evaluate(() => { delete navigator.clipboard; delete window.codecCopiedText; });
  }

  const inspectLayout = (width, language, sidebar = false) => page.$eval(`${root} .codec-simple-panel`, (panel, { width, language, sidebar }) => {
    const bounds = panel.getBoundingClientRect();
    const controls = [...panel.querySelectorAll('button, .app-select, summary, textarea, .codec-key-field input')]
      .filter((element) => element.getClientRects().length)
      .filter((element) => !element.matches('input') || !element.closest('.app-select'))
      .map((element) => ({ rect: element.getBoundingClientRect(), label: element.getAttribute('aria-label') || element.textContent.trim() || element.tagName }));
    const outside = controls.filter(({ rect }) => rect.left < bounds.left - 1 || rect.right > bounds.right + 1).map(({ label }) => label);
    const overlapping = controls.flatMap(({ rect: a, label }, index) => controls.slice(index + 1).filter(({ rect: b }) =>
      Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1
    ).map(({ label: other }) => [label, other]));
    return { width, language, sidebar, outside, overlapping, overflow: document.documentElement.scrollWidth > innerWidth + 1 };
  }, { width, language, sidebar });

  const checkLayout = async (width, language, sidebar) => {
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const layout = await inspectLayout(width, language, sidebar);
    assert.deepEqual({ outside: layout.outside, overlapping: layout.overlapping, overflow: layout.overflow },
      { outside: [], overlapping: [], overflow: false }, JSON.stringify(layout));
    const candidatesFit = await page.$eval(`${root} .codec-candidates`, (section) => {
      const editors = section.previousElementSibling.getBoundingClientRect();
      const candidates = section.getBoundingClientRect();
      return Math.abs(editors.left - candidates.left) < 1 && Math.abs(editors.right - candidates.right) < 1
        && candidates.top >= editors.bottom && section.scrollWidth <= section.clientWidth + 1;
    });
    assert(candidatesFit, `Candidate results should span both editors without overflow at ${width}px (${language})`);
  };
  for (const language of ['EN', '中文']) {
    await clickLabel(page, '.language-switch', language);
    for (const width of [320, 390, 720, 768, 820, 1024, 1280, 1440]) {
      await page.setViewport({ width, height: 850 });
      await checkLayout(width, language, false);
    }
    await page.setViewport({ width: 1280, height: 850 });
    if (await page.$('.workbench-shell.sidebar-collapsed')) await page.click('.top-menu-toggle');
    await checkLayout(1280, language, true);
  }
  await clickLabel(page, '.language-switch', 'EN');
  await page.setViewport({ width: 390, height: 844 });
  await clickLabel(page, firstCandidate, 'Apply to Input');
  assert.equal(await page.$eval(input, (field) => field.value), longPlaintext);
  assert(await page.$eval(input, (field) => {
    const { top, bottom } = field.getBoundingClientRect();
    return document.activeElement === field && top < innerHeight && bottom > 0;
  }), 'The input should be visible and focused after applying a long candidate on mobile');

  await setInput('Hello&#32;world');
  await quickButton();
  await waitForOutput('Hello world');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /HTML Entity/);

  await choose('.codec-simple-controls > section', 'Base45');
  await setInput('%69 VD92EX0');
  await clickLabel(page, root, 'Decode');
  await waitForOutput('Hello!!');

  await choose('.codec-simple-controls > section', 'Rail Fence (zigzag)');
  await setInput('The secret message');
  await clickLabel(page, root, 'Encode');
  await page.waitForFunction((selector) => Boolean(document.querySelector(selector)?.value), {}, output);
  await clickLabel(page, `${root} .codec-editors`, 'Apply to Input');
  await quickButton();
  await waitForOutput('The secret message');
  assert.match(await page.$eval(`${candidateList} li:first-child`, (row) => row.textContent), /Rail Fence.*3/);

  await setInput('A🙂\u200bB\nC\u202e\u00a0');
  await clickLabel(page, root, 'Inspect text');
  const inspection = `${root} .codec-inspection`;
  const locations = `${inspection} .codec-inspection-locations`;
  await page.waitForSelector(`${locations} button`, { visible: true });
  assert.deepEqual(await page.$$eval(`${locations} code`, (points) => points.map((point) => point.textContent)), ['U+200B', 'U+202E', 'U+00A0']);
  await page.locator(`${locations} li:first-child button`).click();
  assert(await page.$eval(input, (field) =>
    document.activeElement === field && field.selectionStart === 3 && field.selectionEnd === 4));
  await clickLabel(page, inspection, 'Mark invisible characters');
  await waitForOutput('A🙂[U+200B]B\nC[U+202E][U+00A0]');
  for (const width of [320, 390, 1280]) {
    await page.setViewport({ width, height: 850 });
    assert(await page.$eval(inspection, (section) => section.scrollWidth <= section.clientWidth + 1));
    const layout = await inspectLayout(width, 'EN');
    assert.deepEqual({ outside: layout.outside, overlapping: layout.overlapping, overflow: layout.overflow },
      { outside: [], overlapping: [], overflow: false }, JSON.stringify(layout));
  }
  await setInput('sample line\n'.repeat(180) + 'final\u200b');
  await clickLabel(page, root, 'Inspect text');
  await page.waitForSelector(`${locations} button`, { visible: true });
  await page.$eval(input, (field) => { field.setSelectionRange(0, 0); field.scrollTop = 0; });
  await page.locator(`${locations} button`).click();
  assert(await page.$eval(input, (field) =>
    field.scrollTop > 0 && field.value.slice(field.selectionStart, field.selectionEnd) === '\u200b'),
    'selecting a hidden character far down the input reveals its line');
  await setInput('plain text');
  await page.waitForSelector(inspection, { hidden: true });
  for (const [source, message] of [['hello world', 'already reads as plaintext'], ['Rj7pQv9z', 'No reliable plaintext']]) {
    await setInput(source);
    await quickButton();
    await page.waitForFunction((selector, text) => document.querySelector(selector)?.innerText.includes(text), {}, root + ' .codec-candidates', message);
    await waitForOutput('');
    assert.equal(await page.$eval(input, field => field.value), source);
    assert.equal(await page.$(root + ' .codec-candidate-method > span'), null);
    await page.locator(candidateList + ' li:first-child .codec-candidate').click();
    await page.waitForFunction(selector => Boolean(document.querySelector(selector)?.value), {}, output);
  }
  await choose('.codec-simple-controls > section', 'Base64');
  const largePlaintext = 'local report line\n'.repeat(600);
  await setInput(Buffer.from(largePlaintext).toString('base64'));
  await quickButton();
  await page.waitForFunction(selector => document.querySelector(selector + ' [role="alert"]')?.textContent.includes('8 KiB'), {}, root);
  await clickLabel(page, root, 'Decode');
  await waitForOutput(largePlaintext);
  await page.setViewport(originalViewport);
  console.log('Codec passed: ranked and searchable candidates, full-text copy and apply, Worker HTML entities, format and key workflows, Unicode inspection and selection, and 21 responsive layout checks.');
}

async function openEvidenceInbox(page) {
  await page.waitForSelector('.ant-drawer-mask', { hidden: true });
  await page.click('.evidence-toggle');
  await page.locator(`${evidenceDrawer} .evidence-inbox-card`).wait();
}

function evidenceInboxCardIndex(page, name) {
  return page.$$eval(`${evidenceDrawer} .evidence-inbox-card__name`, (names, name) =>
    names.findIndex((element) => element.textContent.trim() === name) + 1, name);
}

async function chooseEvidenceInboxTool(page, name, label, search = false) {
  const index = await evidenceInboxCardIndex(page, name);
  assert(index > 0, `Missing inbox entry: ${name}`);
  const select = `${evidenceDrawer} .evidence-inbox-card:nth-child(${index}) .ant-select-selector`;
  await page.locator(select).click();
  if (search) await page.type(`${select} input[role="combobox"]`, label);
  await page.locator(`.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option[title="${label}"]`).click();
  await page.waitForSelector(evidenceDrawer, { hidden: true });
  await page.waitForSelector('.ant-drawer-mask', { hidden: true });
}

export async function verifyFileIntakeWorkflow(page) {
  const homeInput = '[data-tool-id="home"]:not([hidden]) input[type="file"]';
  const png = await page.evaluate(async () => {
    const canvas = document.createElement('canvas');
    canvas.width = 16;
    canvas.height = 12;
    canvas.getContext('2d').fillRect(0, 0, 16, 12);
    return [...new Uint8Array(await (await new Promise((resolve) => canvas.toBlob(resolve))).arrayBuffer())];
  });
  const photo = 'intake-photo.pdf';
  const trace = 'intake-trace';
  await page.waitForSelector(homeInput);
  await page.$eval(homeInput, (input, { png, photo, trace }) => {
    if (!input.multiple) throw new Error('Home file picker must allow multiple files');
    const pcap = new Uint8Array(24);
    const header = new DataView(pcap.buffer);
    header.setUint32(0, 0xa1b2c3d4, true);
    header.setUint16(4, 2, true);
    header.setUint16(6, 4, true);
    header.setUint32(16, 65535, true);
    header.setUint32(20, 1, true);
    const transfer = new DataTransfer();
    transfer.items.add(new File([new Uint8Array(png)], photo, { type: 'application/pdf' }));
    transfer.items.add(new File([pcap], trace));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { png, photo, trace });

  const waitForImage = (name) => page.waitForFunction((name) => {
    const image = document.querySelector('[data-tool-id="image"]:not([hidden])');
    return image?.textContent.includes(name) && image.querySelector('.image-viewer-img')?.naturalWidth === 16;
  }, {}, name);
  await waitForImage(photo);

  await openEvidenceInbox(page);
  assert((await evidenceInboxCardIndex(page, photo)) > 0 && (await evidenceInboxCardIndex(page, trace)) > 0, 'both selected files must remain in the inbox');
  const inboxSearch = `${evidenceDrawer} input[aria-label="Search filenames or SHA-256"]`;
  await page.type(inboxSearch, trace.toUpperCase());
  assert.equal(await evidenceInboxCardIndex(page, trace), 1);
  assert.equal(await evidenceInboxCardIndex(page, photo), 0);
  await page.$eval(inboxSearch, (input) => input.select());
  await page.keyboard.press('Backspace');
  assert((await evidenceInboxCardIndex(page, photo)) > 0, 'clearing the search restores other files');
  await chooseEvidenceInboxTool(page, trace, 'Detect and open automatically');
  await page.waitForFunction((trace) => document.querySelector('[data-tool-id="pcap"]:not([hidden]) .pcap-loaded-source strong')?.textContent === trace, {}, trace);
  const pasted = 'intake-photo.pcap';
  await page.evaluate(({ png, pasted }) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([new Uint8Array(png)], pasted, { type: 'application/vnd.tcpdump.pcap' }));
    document.body.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: transfer }));
  }, { png, pasted });
  await waitForImage(pasted);

  await openEvidenceInbox(page);
  await chooseEvidenceInboxTool(page, photo, 'Binary Workbench', true);
  await page.waitForFunction((name) => document.querySelector('[data-tool-id="binary"]:not([hidden]) .has-binary .desktop-drop-zone strong')?.textContent === name, {}, photo);
  console.log('File intake passed: multi-file Home import, content-first routing, inbox search and reopen, clipboard rerouting, and manual analyzer choice.');
}

export async function verifySqliteInputWorkflow(page, goHome) {
  const { DatabaseSync } = await import('node:sqlite');
  const directory = await mkdtemp(resolve(tmpdir(), 'fpp-wal-smoke-'));
  const name = 'intake-case.db';
  const path = resolve(directory, name);
  const fixture = new DatabaseSync(path);
  let inputs;
  try {
    fixture.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA wal_autocheckpoint = 0;
      CREATE TABLE intake_marker (value TEXT NOT NULL);
      INSERT INTO intake_marker VALUES ('baseline_row');
      PRAGMA wal_checkpoint(TRUNCATE);
      INSERT INTO intake_marker VALUES ('row_only_in_wal');
    `);
    inputs = await Promise.all([name, `${name}-wal`, `${name}-shm`].map(async (name) => ({
      name, bytes: [...await readFile(resolve(directory, name))]
    })));
  } finally {
    fixture.close();
    await rm(directory, { force: true, recursive: true });
  }

  const home = '[data-tool-id="home"]:not([hidden])';
  const sqlite = '[data-tool-id="sqlite"]:not([hidden])';
  const deliver = (selector, files) => page.$eval(selector, (input, files) => {
    const transfer = new DataTransfer();
    for (const { name, bytes } of files) transfer.items.add(new File([new Uint8Array(bytes)], name));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, files);
  const waitForRows = (withWal, skipped = false) => page.waitForFunction((withWal, skipped) => {
    const tool = document.querySelector('[data-tool-id="sqlite"]:not([hidden])');
    const rows = tool?.querySelector('.sqlite-admin-main')?.textContent ?? '';
    const warning = tool?.querySelector('.sqlite-skipped-inputs')?.textContent ?? '';
    return rows.includes('baseline_row') && rows.includes('row_only_in_wal') === withWal
      && (!skipped || warning.includes('Skipped 1'));
  }, {}, withWal, skipped);

  await goHome();
  await page.waitForSelector(`${home} input[type="file"]`);
  // Lead with the WAL to check that its matching database is still opened.
  await deliver(`${home} input[type="file"]`, [inputs[1], inputs[0], inputs[2]]);
  await waitForRows(true);
  assert(await page.$eval(`${sqlite} .sqlite-source-panel`, (panel) => panel.textContent.includes('SHM detected')));

  await deliver(`${sqlite} input[type="file"]`, [inputs[0], { ...inputs[1], name: 'unrelated.db-wal' }]);
  await waitForRows(false, true);

  await openEvidenceInbox(page);
  await chooseEvidenceInboxTool(page, inputs[1].name, 'Detect and open automatically');
  await waitForRows(true);

  await goHome();
  await page.waitForSelector(`${home} input[type="file"]`);
  await page.evaluate((files) => {
    const transfer = new DataTransfer();
    for (const { name, bytes } of files) transfer.items.add(new File([new Uint8Array(bytes)], name));
    document.body.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: transfer }));
  }, inputs);
  await waitForRows(true);
  console.log('SQLite intake passed: main database and WAL/SHM travel together from Home, clipboard and the inbox, while a valid unrelated WAL is skipped.');
}

export async function verifySqliteWideRows(page) {
  const { DatabaseSync } = await import('node:sqlite');
  const directory = await mkdtemp(resolve(tmpdir(), 'fpp-wide-sqlite-'));
  const path = resolve(directory, 'wide.db');
  const fixture = new DatabaseSync(path);
  const longValue = 'long-value-'.repeat(800) + '\nlast-line';
  const fields = Array.from({ length: 24 }, (_, i) => `field_${i + 1}`);
  try {
    fixture.exec(`CREATE TABLE activity (id INTEGER PRIMARY KEY, ${fields.map((name) => name + ' TEXT').join(', ')}, last_field TEXT)`);
    fixture.prepare('INSERT INTO activity (id, last_field) VALUES (?, ?)').run(1, 'initial record');
    fixture.prepare('INSERT INTO activity (id, last_field) VALUES (?, ?)').run(2, longValue);
  } finally {
    fixture.close();
  }
  const root = '[data-tool-id="sqlite"]:not([hidden])';
  const inspector = '.sqlite-row-inspector';
  const originalViewport = page.viewport();
  await page.setViewport({ width: 320, height: 740 });
  try {
    const input = await page.waitForSelector(`${root} input[type="file"]`);
    await input.uploadFile(path);
    const scroller = `${root} .sqlite-data-scroll`;
    const inspectRow = `${scroller} button[aria-label="Inspect row 2"]`;
    await page.waitForFunction((selector) => document.querySelector(selector + ' thead th:last-child')?.textContent.trim() === 'last_field', {}, scroller);
    await page.waitForSelector(inspectRow, { visible: true });
    assert(await page.$eval(scroller, (el) => el.scrollWidth > el.clientWidth * 5), 'fixture must require substantial horizontal scrolling in table view');
    await page.locator(inspectRow).click();
    await page.waitForSelector(`${inspector} .sqlite-inspected-fields`, { visible: true });
    await page.type(`${inspector} input[type="search"]`, 'last_field');
    assert.deepEqual(await page.$$eval(`${inspector} dt`, (items) => items.map((item) => item.textContent)), ['last_field']);
    assert(await page.$eval(`${inspector} .ant-modal-content`, (el) => el.scrollWidth <= el.clientWidth + 1));
    assert(await page.$eval(scroller, (el) => el.scrollLeft === 0), 'inspecting the last field must not move the table horizontally');
    await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
      configurable: true, value: { writeText: async (value) => { window.sqliteCopiedField = value; } },
    }));
    try {
      await clickLabel(page, inspector, 'Copy full field');
      await page.waitForFunction((expected) => window.sqliteCopiedField === expected, {}, longValue);
    } finally {
      await page.evaluate(() => { delete navigator.clipboard; delete window.sqliteCopiedField; });
    }
    await page.keyboard.press('Escape');
    await page.waitForSelector(inspector, { hidden: true });

    await page.locator(`${root} .sqlite-jump-column .ant-select-selector`).click();
    await page.type(`${root} .sqlite-jump-column input`, 'last_field');
    await page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option[title="last_field"]').click();
    assert(await page.$eval(scroller, (el) => {
      const heading = el.querySelector('thead th:last-child').getBoundingClientRect();
      return el.scrollLeft > 0 && heading.left < el.getBoundingClientRect().right;
    }), 'jumping by name reveals the final column');
    await page.locator(inspectRow).click();
    await page.waitForSelector(inspector, { visible: true });
    await page.locator(`${inspector} .ant-modal-close`).click();
    await page.waitForSelector(inspector, { hidden: true });

    await page.type(`${root} input[aria-label="Filter current table rows"]`, 'last-line');
    await clickLabel(page, root, 'Filter');
    await page.waitForFunction((selector) => {
      const rows = document.querySelectorAll(selector + ' tbody tr');
      return rows.length === 1 && rows[0].textContent.includes('last-line');
    }, {}, scroller);

    await clickLabel(page, root, 'SQL');
    await clickLabel(page, root, 'Run SQL');
    const inspectQueryRow = `${root} .sqlite-query-scroll button[aria-label="Inspect row 1"]`;
    await page.waitForSelector(inspectQueryRow, { visible: true });
    await page.$eval(inspectQueryRow, (button) => button.scrollIntoView({ block: 'center', inline: 'nearest' }));
    const pointerTarget = await page.$eval(inspectQueryRow, (button) => {
      const rect = button.getBoundingClientRect();
      const target = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
      return { reachable: button.contains(target), actual: target?.outerHTML.slice(0, 180), x: rect.x, y: rect.y };
    });
    assert(pointerTarget.reachable, `Query row action must be reachable by pointer at 320px: ${JSON.stringify(pointerTarget)}`);
    await page.locator(inspectQueryRow).click();
    await page.waitForSelector(`${inspector} .sqlite-inspected-fields`, { visible: true });
    assert((await page.$$eval(`${inspector} dd`, (items) => items.map((item) => item.textContent))).includes('activity'));
    await page.locator(`${inspector} .ant-modal-close`).click();
    await page.waitForSelector(inspector, { hidden: true });
    await page.$eval(`${root} .sqlite-query-input`, (input) => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, 'SELECT FROM');
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await clickLabel(page, root, 'Run SQL');
    await page.waitForSelector(`${root} .sqlite-simple-sql-panel [role="alert"]`, { visible: true });
    assert.equal(await page.$(`${root} .sqlite-query-table`), null, 'failed queries must not leave the previous rows available to copy or export');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'wide results stay inside the workspace on mobile');
  } finally {
    await page.setViewport(originalViewport);
    await rm(directory, { force: true, recursive: true });
  }
  console.log('SQLite wide rows passed: 26-column mobile import, row and SQL-result inspection, exact long-field copy and final-column navigation.');
}

export async function verifyEvidenceWorkflow(page) {
  const name = 'same-metadata.bin';
  const first = 'synthetic A';
  const second = 'synthetic B';
  const digest = (text) => createHash('sha256').update(text).digest('hex');
  const binary = '[data-tool-id="binary"]:not([hidden])';
  const fileInput = `${binary} input[type="file"]`;
  const verificationInput = '.reporter-evidence-box input[type="file"]';
  const tableRows = '.reporter-evidence-table tbody tr';
  const selectFiles = (selector, texts) => page.$eval(selector, (input, { name, texts }) => {
    const transfer = new DataTransfer();
    texts.forEach((text) => transfer.items.add(new File([text], name, { lastModified: 1000 })));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, { name, texts });

  await page.waitForSelector(fileInput);
  for (const text of [first, second]) {
    await selectFiles(fileInput, [text]);
    await page.waitForFunction((binary, name) => document.querySelector(`${binary} .has-binary .desktop-drop-zone strong`)?.textContent === name, {}, binary, name);
    await page.click('.report-add-toggle');
    await page.waitForSelector('.reporter-panel', { visible: true });
    await clickLabel(page, '.reporter-tabs', 'Integrity / Timeline');
    await page.waitForFunction((tableRows, hash) => document.querySelector(`${tableRows} code`)?.textContent === hash, {}, tableRows, digest(text));
    if (text === first) {
      await page.click('.reporter-panel .modal-close-button');
      await page.waitForSelector('.reporter-panel', { hidden: true });
    }
  }
  assert.deepEqual(await page.$$eval(`${tableRows} code`, (cells) => cells.map((cell) => cell.textContent)), [digest(second), digest(first)]);
  await selectFiles(verificationInput, [first, second]);
  await page.waitForFunction((tableRows) => {
    const rows = [...document.querySelectorAll(tableRows)];
    return rows.length === 2 && rows.every((row) => row.lastElementChild.textContent === 'MATCH');
  }, {}, tableRows);

  await page.click('.reporter-panel .modal-close-button');
  await page.click('.evidence-toggle');
  await page.waitForSelector('.evidence-inbox-card', { visible: true });
  const cards = await page.$$eval('.evidence-inbox-card', (elements) => elements.map((card) => ({
    name: card.querySelector('.evidence-inbox-card__name').textContent.trim(),
    hash: card.querySelector('.evidence-inbox-card__hash-value').textContent.trim()
  })));
  assert.deepEqual(cards.filter((card) => card.name === name).map((card) => card.hash), [digest(second), digest(first)]);
  await page.locator('.ant-drawer-open .ant-drawer-close').click();
  await page.waitForSelector('.evidence-inbox-card', { hidden: true });
  console.log('Evidence workflow passed: two same-metadata acquisitions, independent report digests, reverse-order verification, and no verification files added to the inbox.');
}
