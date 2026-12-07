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
import { readFile, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { finishSmokeCli, launchSmokeBrowser, prepareSmokePage, serveSmokeDist } from "./browser-smoke.mjs";
import { readPinnedLookupData } from "./prepare-lookup-data.mjs";
import sources from "../src/features/lookup/dataSources.json" with { type: "json" };

const urls = new Map(Object.entries(sources).map(([id, pack]) => [pack.upstream, id]));
const packCount = urls.size;
const packs = Object.fromEntries(await Promise.all(Object.keys(sources).map(async (id) => [id,
  process.env.SMOKE_PACK_DIR ? await readFile(resolve(process.env.SMOKE_PACK_DIR, id)) : await readPinnedLookupData(id)
])));
const browser = await launchSmokeBrowser();
const server = await serveSmokeDist(resolve("dist"));
const packageVersion = JSON.parse(await readFile(resolve("package.json"), "utf8")).version;
const cyberChef = JSON.parse(await readFile(new URL("../src/config/cyberchef.json", import.meta.url), "utf8"));
const configSource = await readFile(resolve("src/config/app.ts"), "utf8");
const legalVersion = /export const legalVersion = "([^"]+)"/.exec(configSource)?.[1];
assert(legalVersion, "resolve the current terms version");
const page = await prepareSmokePage(browser);
let checks = 0;
const check = (value, message) => { assert.ok(value, message); checks++; console.log("✓ " + message); };
let packRequests = 0;
let failNextPack = true;
let failCyberChefEngine = true;
await page.setRequestInterception(true);
page.on("request", (request) => {
  if (failCyberChefEngine && request.url() === server.base + "/cyberchef/assets/main.js") {
    failCyberChefEngine = false;
    return void request.abort("failed");
  }
  const name = urls.get(request.url());
  if (!name) return void request.continue();
  packRequests++;
  const failed = failNextPack; failNextPack = false;
  const bytes = failed ? Buffer.from(packs[name]) : packs[name];
  if (failed) {
    const division = bytes.indexOf("110105");
    assert(division >= 0, "the pinned division fixture must contain a numeric division code");
    bytes[division] ^= 1;
  }
  const respond = () => request.respond({ status: 200, headers: { "Access-Control-Allow-Origin": "*", "Content-Length": String(bytes.length) }, body: bytes });
  if (name === "ip") setTimeout(() => { void respond(); }, 1500);
  else void respond();
});
const screenshots = resolve("tmp/settings-review");
await mkdir(screenshots, { recursive: true });
const capture = async (name) => {
  await page.mouse.move(5, 5);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await page.waitForFunction(() => document.getAnimations().every((animation) => animation.effect?.getComputedTiming().iterations === Infinity || animation.playState !== 'running'));
  await page.screenshot({ path: resolve(screenshots, name) });
};
const clickText = async (selector, text) => {
  const target = await page.waitForFunction((selector, text) => [...document.querySelectorAll(selector)].find((el) => el.textContent.trim() === text && el.checkVisibility()), {}, selector, text);
  await target.asElement().click();
  await target.dispose();
};
const closeSettings = async () => {
  await page.locator('.settings-modal .ant-modal-close').click();
  await page.waitForSelector('.settings-modal', { hidden: true });
};
const clickSettings = async (label = "Settings") => {
  const headerVisible = await page.$eval('.settings-toggle', (el) => getComputedStyle(el).display !== 'none');
  await page.locator(headerVisible ? '.settings-toggle' : `.tool-sidebar button[aria-label="${label}"]`).click();
};
async function verifySettingsChunkLoading(fail) {
  const context = await browser.createBrowserContext();
  try {
    const tab = await prepareSmokePage(context);
    const work = '.home-command-box textarea';
    const trigger = '.settings-toggle';
    const dialog = '.settings-modal';
    const isSettingsChunk = (request) => /\/SettingsContent-[^/]+\.js$/.test(new URL(request.url()).pathname);
    await tab.setViewport({ width: 320, height: 480 });
    await tab.setBypassServiceWorker(true);
    await tab.setRequestInterception(true);
    tab.on("request", (request) => {
      if (!isSettingsChunk(request)) void request.continue();
    });
    await tab.goto(server.base, { waitUntil: "domcontentloaded" });
    await tab.locator(work).fill("Pending work");
    const requestPromise = tab.waitForRequest(isSettingsChunk);
    await tab.locator(trigger).click();
    const request = await requestPromise;
    await tab.waitForSelector(`${dialog} .workbench-dialog-state[role="status"]`, { visible: true });
    await tab.waitForFunction(() => document.querySelector('.settings-modal .workbench-dialog-state').getBoundingClientRect().bottom <= innerHeight);
    assert.equal(await tab.$eval('.tool-main', (node) => node.inert), true);

    if (fail) {
      await request.abort("failed");
      await tab.waitForSelector(`${dialog} [role="alert"]`, { visible: true });
      check(await tab.$('.workbench-shell'), "a failed Settings download keeps the workbench mounted");
    } else {
      await tab.keyboard.press("Escape");
      await tab.waitForFunction((selector) => document.activeElement === document.querySelector(selector), {}, trigger);
      await tab.locator(trigger).click();
      const height = await tab.$eval(`${dialog} .ant-modal-content`, (node) => node.offsetHeight);
      await request.continue();
      await tab.waitForSelector(`${dialog} .settings-form`, { visible: true });
      check(await tab.$eval(`${dialog} .ant-modal-content`, (node) => node.offsetHeight) === height,
        "Settings opens a closable dialog during loading and keeps its height when preferences arrive");
    }

    await tab.locator(`${dialog} .ant-modal-close`).click();
    await tab.waitForFunction((selector) => document.activeElement === document.querySelector(selector), {}, trigger);
    assert.equal(await tab.$eval(work, (node) => node.value), "Pending work");
    const command = '.command-toggle';
    await tab.locator(command).click();
    await tab.waitForSelector('.command-search', { visible: true });
    check(true, "Settings returns focus to the launcher and preserves the current work");

    if (!fail) {
      await tab.locator('.command-search').fill('open settings');
      await tab.waitForSelector('[id$="action:settings"]', { visible: true });
      await tab.keyboard.press("Enter");
      await tab.waitForSelector(`${dialog} .settings-form`, { visible: true });
      await tab.waitForFunction(() => Boolean(document.activeElement.closest('.settings-modal')));
      const shellClass = await tab.$eval('.workbench-shell', (node) => node.className);
      await tab.keyboard.down("Control");
      await tab.keyboard.press("b");
      await tab.keyboard.up("Control");
      assert.equal(await tab.$eval('.workbench-shell', (node) => node.className), shellClass);
      await tab.keyboard.press("Escape");
      await tab.waitForFunction((selector) => document.activeElement === document.querySelector(selector), {}, command);
      check(true, "Opening Settings from Find Tools keeps keyboard focus within the dialog until it closes");
    }
  } finally {
    await context.close();
  }
}
try {
  await verifySettingsChunkLoading(false);
  await verifySettingsChunkLoading(true);
  await page.setViewport({ width: 1440, height: 1000 });
  await page.goto(server.base, { waitUntil: "networkidle0" });
  check(await page.$eval('.home-meta-bar strong', (el, version) => el.textContent.trim() === `v${version}`, packageVersion), "Home shows the current release version");
  await page.setBypassServiceWorker(true);
  await page.goto(server.base + "/tools/cyberchef/", { waitUntil: "networkidle0" });
  await page.waitForSelector('.cyberchef-stage[data-load-state="failed"]');
  check(!(await page.$('.cyberchef-stage iframe.is-loaded')), "an engine request failure leaves the CyberChef frame unavailable");
  await page.locator('.cyberchef-stage .chef-retry').click();
  await page.waitForSelector('.cyberchef-stage iframe.is-loaded', { timeout: 30000 });
  const frame = await (await page.$('.cyberchef-stage iframe')).contentFrame();
  check(await frame.evaluate(() => document.body.classList.contains("loaded")), "retry waits for the actual engine to initialize");
  check(await frame.title() === "CyberChef", "deep link embeds CyberChef rather than the app shell");
  const chefUrl = frame.url();
  check(new URL(chefUrl).pathname === `/${cyberChef.entry}`, "embedded document resolves from the application root");
  await page.locator('.chef-recipe-picker .ant-select-selector').click();
  await page.locator('.ant-select-item-option[title="Base64 decode"]').click();
  check(await page.$eval('.chef-recipe-picker .ant-select-selection-item', (label) => label.textContent === 'Base64 decode'), "the starter recipe picker shows the selected recipe");
  await frame.goto(chefUrl + "#recipe=To_Base64('A-Za-z0-9%2B/%3D')&input=Rm9yZW5zaWNzKys", { waitUntil: "networkidle0" });
  await frame.waitForFunction(() => document.querySelector("#output-text")?.textContent.includes("Rm9yZW5zaWNzKys="), { timeout: 30000 });
  check(true, "CyberChef recipe executes through the bundled engine");
  for (const [width, height] of [[1440, 900], [390, 844]]) {
    await page.setViewport({ width, height });
    check(await page.$eval('.cyberchef-panel', (panel) => {
      const toolbar = panel.querySelector('.chef-toolbar');
      const iframe = panel.querySelector('iframe');
      return iframe.getBoundingClientRect().height > innerHeight * 0.6
        && panel.getBoundingClientRect().bottom <= innerHeight
        && toolbar.scrollWidth <= toolbar.clientWidth + 1;
    }), `CyberChef fills the available space at ${width}px without clipping its toolbar`);
  }
  await page.$eval('.cyberchef-panel', (panel) => {
    Object.defineProperty(panel, 'requestFullscreen', {
      configurable: true,
      value: () => Promise.reject(new Error('Fullscreen denied by test host')),
    });
  });
  await clickText('.chef-window-actions button', 'Full screen');
  await page.waitForSelector('.cyberchef-panel.is-expanded');
  check(await page.$eval('.cyberchef-panel', (panel) => panel.getBoundingClientRect().width >= innerWidth - 1),
    "CyberChef expands within the page when the host denies fullscreen");
  await clickText('.chef-window-actions button', 'Exit expanded view');
  await page.waitForSelector('.cyberchef-panel.is-expanded', { hidden: true });
  check(await frame.$eval("#output-text", (output) => output.textContent.includes("Rm9yZW5zaWNzKys=")),
    "Exiting the expanded view preserves the current recipe output");
  await page.setViewport({ width: 1440, height: 1000 });
  const standaloneChef = await browser.newPage();
  await standaloneChef.goto(chefUrl, { waitUntil: "networkidle0" });
  check(await standaloneChef.title() === "CyberChef", "CyberChef also opens independently");
  await standaloneChef.close();
  await page.setBypassServiceWorker(false);
  await page.goto(server.base + "/tools/lookup/", { waitUntil: "networkidle0" });
  await page.evaluate(async () => { await navigator.serviceWorker.ready; });
  await page.evaluate(async ({ upstream, bytes }) => {
    const cache = await caches.open("forensicspp-lookup-data-v1");
    await cache.put(upstream, new Response(new Uint8Array(bytes)));
  }, sources.id);
  await clickSettings();
  check(await page.waitForSelector('.settings-modal .settings-page-appearance .settings-form', { visible: true }), "settings opens on actual preferences");
  const dialogHeight = () => page.$eval('.settings-modal .ant-modal-content', (el) => el.offsetHeight);
  const desktopHeight = await dialogHeight();
  await clickText('.settings-sidebar .ant-menu-item', 'Local Data');
  await page.waitForSelector('[data-pack="id"] button[aria-label]');
  check(!(await page.$('[data-pack="id"] .settings-pack-cached')), "an old damaged cache entry is shown as needing a download");
  await page.locator('[data-pack="id"] button[aria-label]').click();
  await page.waitForSelector('[data-pack="id"] [role="alert"]');
  check(!(await page.$('[data-pack="id"] .settings-pack-cached')), "a same-length damaged download stays unlocalized with a retry action");
  for (const name of ["id", "phone", "ip", "ip6"]) {
    await page.locator(`[data-pack="${name}"] button[aria-label]`).click();
    if (name === "ip") {
      await page.waitForSelector('[data-pack="ip"] [role="status"]');
      await closeSettings();
      await clickSettings();
      await clickText('.settings-sidebar .ant-menu-item', 'Local Data');
    }
    await page.waitForSelector(`[data-pack="${name}"] .settings-pack-cached`, { timeout: 30000 });
  }
  check(packRequests === packCount + 1, "localization downloads each pack once, plus the explicit retry");
  check(true, "downloads continue when settings closes and progress survives reopening");
  await capture("storage.png");
  await clickText('.settings-sidebar .ant-menu-item', 'Appearance');
  await capture("appearance.png");
  await clickText('.settings-main .ant-segmented-item', 'Dark');
  await capture("appearance-dark.png");
  await clickText('.settings-main .ant-segmented-item', 'Light');
  await clickText('.settings-sidebar .ant-menu-item', 'About');
  check(await page.$eval('.settings-release-badge', (el, version) => el.textContent.trim() === `v${version}`, packageVersion), "About shows the current release version");
  await capture("about.png");
  await clickText('.settings-sidebar .ant-menu-item', 'Open Source');
  check(await page.$$eval('.settings-dependency-group', (items) => items.length === 3), "open-source projects have readable categories");
  for (const name of ['Appearance', 'Local Data', 'About', 'Open Source']) {
    await clickText('.settings-sidebar .ant-menu-item', name);
    assert.equal(await dialogHeight(), desktopHeight, `desktop Settings height changed on ${name}`);
  }
  check(true, "the desktop Settings dialog keeps its height on every tab");
  await capture("opensource.png");
  await page.setViewport({ width: 390, height: 844 });
  const mobileHeight = await dialogHeight();
  check(await page.$$eval(".settings-sidebar .ant-menu-item", (items) => new Set(items.map(el => Math.round(el.getBoundingClientRect().top))).size === 1), "mobile navigation stays in one row");
  for (const name of ['Appearance', 'Local Data', 'About', 'Open Source']) {
    await clickText('.settings-sidebar .ant-menu-item', name);
    assert.equal(await dialogHeight(), mobileHeight, `mobile Settings height changed on ${name}`);
    check(await page.$eval('.settings-main', (el) => el.scrollWidth <= el.clientWidth + 1), `mobile ${name} has no horizontal overflow`);
    await capture(`${name.toLowerCase().replaceAll(' ', '-')}-mobile.png`);
  }
  check(await page.$eval('.settings-main', (el) => el.scrollHeight > el.clientHeight), "long Settings pages scroll inside the mobile dialog");
  await clickText('.settings-sidebar .ant-menu-item', 'Local Data');
  await capture("storage-mobile.png");
  await page.setViewport({ width: 1440, height: 1000 });
  await closeSettings();
  async function query(value) {
    await page.waitForSelector('.lookup-input');
    await clickText('[data-tool-id="lookup"] button', 'Clear');
    await page.type('.lookup-input', value);
    await clickText('[data-tool-id="lookup"] button', 'Run lookup');
    await page.waitForSelector('.lookup-result-table tbody tr', { timeout: 30000 });
    return page.$eval('.lookup-result-table tbody', (el) => el.innerText);
  }
  // Warm lazy chunks, then reload offline to replace the Worker and its memory.
  await query('13800138000');
  await page.setOfflineMode(true);
  await page.reload({ waitUntil: 'networkidle0' });
  for (const value of ['13800138000', '11010519491231002X', '8.8.8.8', '2001:4860:4860::8888']) {
    const output = await query(value);
    check(await page.$eval('.lookup-status', el => el.textContent.trim() === 'Pass'), `fresh offline Worker queries localized ${value}: ${output}`);
  }
  check(packRequests === packCount + 1, "reload and subsequent lookups issue no new pack download requests");
  await page.setOfflineMode(false);
  await clickSettings();
  await clickText('.settings-sidebar .ant-menu-item', 'Local Data');
  await page.waitForFunction((count) => document.querySelectorAll('.settings-pack-cached').length === count, {}, packCount);
  check(true, "all four verified cache statuses survive reload");
  const legal = await (await fetch(server.base + '/legal.html')).text();
  check(legal.includes(legalVersion) && legal.includes('本地化') && legal.includes('CyberChef') && legal.includes('一键解码'), 'updated terms match the consent revision and describe the shipped behavior');
  await clickText('.settings-action-line .ant-segmented-item', 'JSON');
  await page.waitForFunction(() => JSON.parse(localStorage.getItem('forensicspp:app.defaultExportFormat') || 'null') === 'json');
  check(true, 'default export format updates immediately');
  await page.locator('.settings-action-line .ant-switch').click();
  await page.waitForFunction(() => JSON.parse(localStorage.getItem('forensicspp:app.autoSaveEvidence') || 'null') === true);
  check(true, 'automatic evidence saving updates immediately');
  const defaultFormatOption = await page.$('.settings-action-line .ant-segmented-item');
  assert.ok(defaultFormatOption);
  await defaultFormatOption.click();
  await page.locator('.settings-action-line .ant-switch').click();
  await page.locator('.settings-danger-line .ant-btn').click();
  check(Boolean(await page.$('.settings-clear-confirm[role="alert"]')), 'clear action names the data that would be removed');
  await page.waitForSelector('.settings-clear-confirm', { hidden: true, timeout: 6000 });
  check(true, 'clear confirmation expires without deleting data');
  await clickText('.settings-sidebar .ant-menu-item', 'Appearance');
  await clickText('.settings-main .ant-segmented-item', 'Dark');
  const colorOptions = await page.$$('.settings-color-swatch');
  assert.ok(colorOptions.length > 1);
  await colorOptions[1].click();
  await page.waitForFunction(() => JSON.parse(localStorage.getItem('forensicspp:app.themeColor') || 'null') === '#245F73');
  await clickText('.settings-main button', 'Reset');
  await page.waitForFunction(() => JSON.parse(localStorage.getItem('forensicspp:app.themeColor') || 'null') === '#4457A6' && JSON.parse(localStorage.getItem('forensicspp:app.themeMode') || 'null') === 'light');
  check(true, 'Reset restores both theme mode and accent color');
  await closeSettings();
  await clickText('.language-switch button', '中文');
  await clickSettings("设置");
  await clickText('.settings-sidebar .ant-menu-item', '本地数据');
  await page.waitForFunction((count) => document.querySelectorAll('.settings-pack-cached').length === count, {}, packCount);
  await capture('storage-localized-zh.png');
  await page.evaluate(async () => { const cache = await caches.open('forensicspp-lookup-data-v1'); for (const request of await cache.keys()) if (request.url.endsWith('/areas.json')) await cache.delete(request); });
  await clickText('.settings-main button', '检查状态');
  await page.waitForSelector('[data-pack="id"] button[aria-label]');
  await capture('storage-zh.png');
  await clickText('.settings-sidebar .ant-menu-item', '外观');
  await capture('appearance-zh.png');

  const otherTab = await prepareSmokePage(browser);
  try {
    await otherTab.goto(server.base, { waitUntil: 'networkidle0' });
    await otherTab.waitForFunction(() => document.documentElement.lang === 'en' && localStorage.getItem('forensicspp:app.lang') === '"en"');
    const sessionId = 'settings-clear-fixture';
    await otherTab.evaluate(id => new Promise((done, reject) => {
      const open = indexedDB.open('forensicspp-workspaces', 1);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const tx = db.transaction('tool-sessions', 'readwrite');
        tx.objectStore('tool-sessions').put({ id, value: 'old workspace' });
        tx.oncomplete = () => { db.close(); done(); };
        tx.onabort = () => { db.close(); reject(tx.error); };
      };
    }), sessionId);

    await page.bringToFront();
    await clickText('.settings-sidebar .ant-menu-item', '本地数据');
    await page.evaluate((url) => {
      const fetch = window.fetch;
      window.fetch = (input, options) => {
        if (!(input instanceof Request) || input.url !== url) return fetch(input, options);
        return new Promise((_, reject) => {
          document.body.dataset.settingsDownloadPending = 'true';
          options.signal.addEventListener('abort', () => {
            document.body.dataset.settingsDownloadAborted = 'true';
            reject(options.signal.reason);
          }, { once: true });
        });
      };
      const clear = IDBObjectStore.prototype.clear;
      IDBObjectStore.prototype.clear = function () {
        if (this.name === 'tool-sessions') throw new DOMException('Test interrupted workspace clear', 'AbortError');
        return clear.call(this);
      };
    }, sources.id.upstream);
    await page.locator('[data-pack="id"] button[aria-label]').click();
    await page.waitForSelector('body[data-settings-download-pending="true"]');
    const clearButton = page.locator('.settings-danger-line .ant-btn');
    await clearButton.click();
    await page.waitForSelector('.settings-clear-confirm');
    await clearButton.click();
    await page.waitForSelector('.settings-cache-error[role="alert"]');
    check(Boolean(await page.$('body[data-settings-download-aborted="true"]')), 'clearing data cancels an in-flight reference-pack download');

    await otherTab.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
    check(await otherTab.evaluate(() => localStorage.getItem('forensicspp:app.lang') === null),
      'a page from before the clear cannot flush its old language preference');
    await otherTab.reload({ waitUntil: 'networkidle0' });
    await otherTab.waitForFunction(id => new Promise(done => {
      const open = indexedDB.open('forensicspp-workspaces', 1);
      open.onerror = () => done(false);
      open.onsuccess = () => {
        const db = open.result;
        const read = db.transaction('tool-sessions').objectStore('tool-sessions').get(id);
        read.onsuccess = () => { const gone = read.result === undefined; db.close(); done(gone); };
        read.onerror = () => { db.close(); done(false); };
      };
    }), { polling: 100 }, sessionId);
    check(true, 'reopening the workbench completes an interrupted clear');
  } finally {
    await otherTab.close();
  }
  console.log(`Settings/CyberChef smoke: ${checks} checks passed.`);
} catch (error) {
  if (page.url().startsWith(server.base)) {
    await capture("failure.png");
    console.log(await page.evaluate(() => ({ url: location.href, consent: document.querySelector(".legal-consent-modal")?.textContent, accepted: localStorage.getItem("forensicspp:legal.acceptedVersion"), settings: [...document.querySelectorAll(".settings-toggle")].map(el => ({rect: el.getBoundingClientRect().toJSON(), display: getComputedStyle(el).display})) })));
  }
  throw error;
} finally { await browser.close(); await server.close(); }
await finishSmokeCli(0);
