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
import { readFile, mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { strFromU8, unzipSync } from 'fflate';
import { downloadLookupResults, finishSmokeCli, launchSmokeBrowser, prepareSmokePage, pdfFixture, serveSmokeDist, verifyAndroidApkEntries, verifyAndroidComponentExposure, verifyAndroidComponentsDirectory, verifyAndroidInputSource, verifyAndroidInputTransactions, verifyAndroidPermissionReview, verifyAndroidSigningLayout, verifyHomeTextActions, verifyFirstVisitToolDialogs, verifyWorkspaceScroll, verifyWorkspaceSessionRestore, verifyResponsiveSidebar, verifyCompactToolbar, verifyClockReferences, verifyWorkspaceTabs, verifyEvidenceInboxReopen, verifyEvidenceInboxInventory, verifyCodecWorkflow, verifySharedResultsWorkflow, verifyArchiveEntryWorkflow, verifyPlistReview, verifyRegistryReview, verifyDocumentReview, verifyPdfPages, verifyPdfFindingBytes, verifyEmailReview, verifyEvtxSigmaWorkflow, verifyEvidenceWorkflow, verifyFileIntakeWorkflow,verifyFileReplacementWorkflow, verifyStagedFileBatches, verifyLargeFileWorkbench, verifyHashManifestWorkflow, verifySqlDumpWorkflow, verifyJwtInspectionWorkflow, verifyFrameInspectorKeyboard, verifyHttpFraming, verifyPcapExtractedFiles, verifyPcapFrameNavigation, verifyPcapIpv6Endpoints, verifyPcapProtocolPagination, verifyPcapPublicEndpoints, verifyPcapTlsDetails, verifyPcapUdpConversations, verifyTcpDns, verifyTcpStreamSelection, verifySqliteInputWorkflow, verifySqliteDraftWorkflow, verifyJsonPathSearch, verifyRegexLongMatches, verifyTimelineTimeOptions, verifyTimestampWorkflow, verifyBaseConversion, verifyUuidIntake, verifyLookupResultNavigation, verifyUrlQueryInspection, verifySqliteSchemaAndWal, verifyYaraBatch, waitForSmokeTool } from './browser-smoke.mjs';
import { verifyArchiveFolderNavigation, verifyBinaryHexReview, verifyCaseReportNavigation, verifyEvidenceRecommendations, verifyImageHiddenDirectory, verifyImageViewerWorkflow, verifyIocWorkflow, verifyPcapTrafficIntervals, verifyPngChunkDirectory, verifyQrWorkflow } from './browser-smoke.mjs';
import { verifySqliteBrowseIdentity, verifySqliteBrowseReview, verifySqliteTableCsvWorkflow, verifySqliteWideRows } from './browser-smoke.mjs';
import { verifyBrowserArtifactFilters, verifyBulkArtifactBatch, verifyDiskByteReview, verifyFirmwareDirectory, verifyMemoryRangeReview } from './browser-smoke.mjs';
import { verifySettingsWorkspaceClose } from './browser-smoke.mjs';
import { verifyChineseBackgroundWorkflow, verifyCodecBackgroundWorkflow, verifyWorkspaceHandoffReturn, verifyWorkspaceResultFocus } from './browser-smoke.mjs';
import { verifyOfflineDistribution } from './verify-offline.mjs';
import { verifyGifFrameDirectory } from './gif-frame-smoke.mjs';
import { verifyJpegMarkerDirectory } from './jpeg-marker-smoke.mjs';
import { verifyWebpDirectory } from './webp-directory-smoke.mjs';
import { verifyHeifDirectory } from './heif-directory-smoke.mjs';
import { verifyBmpDirectory } from './bmp-directory-smoke.mjs';
import { verifyTiffDirectory } from './tiff-directory-smoke.mjs';
import { verifyTiffPreview } from './tiff-preview-smoke.mjs';
import { verifyTiffAnalysis } from './tiff-analysis-smoke.mjs';

const root = resolve(process.env.OFFLINE_ROOT || 'dist');
const output = resolve('tmp');
const report = resolve(output, 'offline-smoke-report.json');
const failure = resolve(output, 'offline-smoke-failure.txt');
const errors = [], external = [], policy = [], checks = [], clockRequests = [], lookupAssets = [], workerRequests = [];
let server, browser, page, result;
let exitCode = 0;
const click = async (selector, label) => {
  const handle = await page.evaluateHandle((selector, label) => [...document.querySelectorAll(selector + ' button')].find(el => el.textContent.trim() === label), selector, label);
  try {
    const button = handle.asElement();
    assert(button, 'Missing action: ' + label);
    await button.click();
  } finally {
    await handle.dispose();
  }
};
const setText = async (selector, text) => page.$eval(selector, (el, text) => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, text); el.dispatchEvent(new Event('input', { bubbles: true })); }, text);

try {
  await mkdir(output, { recursive: true });
  await Promise.all([rm(report, { force: true }), rm(failure, { force: true })]);
  await verifyOfflineDistribution(root);
  const source = await readFile(new URL('../src/config/app.ts', import.meta.url), 'utf8');
  const defs = source.slice(source.indexOf('const toolDefinitions = ['), source.indexOf('] as const;'));
  const ids = defs.split('\n').filter(line => line.includes('{ id: "') && !line.includes('hidden: true')).map(line => /id: "([^"]+)"/.exec(line)?.[1]).filter(Boolean);
  assert(ids.length, 'The offline tool catalog must contain visible tools');
  server = process.env.OFFLINE_PROTOCOL === 'http' ? await serveSmokeDist(root) : null;
  const entry = server ? server.base + '/' : pathToFileURL(resolve(root, 'index.html')).href;
  const manifest = JSON.parse(await readFile(resolve(root, 'OFFLINE_MANIFEST.json'), 'utf8'));
  const workers = (manifest.workers ?? []).map(worker => new URL(worker.path, entry).href);
  const expectWorkerRequests = (...names) => assert.deepEqual(workerRequests, names.flatMap((name) =>
    workers.filter(url => url.includes(`/${name}.worker-`))));
  // All HTTP(S) traffic except loopback is forced into a closed proxy, including Worker traffic.
  browser = await launchSmokeBrowser({ blockExternal: true });
  page = await prepareSmokePage(browser);
  const observePage = async (observed) => {
    observed.on('pageerror', error => {
      const details = `${observed.url()}\n${error.stack || error.message}`;
      errors.push(details);
      console.error('Uncaught offline browser error', details);
    });
    observed.on('request', request => {
      const url = new URL(request.url());
      if (/^https?:$/.test(url.protocol) && (!server || url.origin !== server.base)) external.push(url.href);
      if (url.pathname.endsWith('/clock-probe.json')) clockRequests.push(url.href);
      if (/\/lookup\/[^/]+\.js$/.test(url.pathname)) lookupAssets.push(url.href);
      if (workers.includes(url.href)) workerRequests.push(url.href);
    });
    await observed.evaluateOnNewDocument(() => document.addEventListener('securitypolicyviolation', event => {
      if (/^https?:/.test(event.blockedURI)) console.error('OFFLINE_POLICY_VIOLATION:' + event.blockedURI);
    }));
    observed.on('console', msg => { if (msg.text().startsWith('OFFLINE_POLICY_VIOLATION:')) policy.push(msg.text()); });
  };
  await observePage(page);
  const goto = async id => {
    await page.goto(entry + '#' + id, { waitUntil: 'networkidle2', timeout: 60_000 });
    await waitForSmokeTool(page, id);
  };

  await page.setViewport({ width: 1440, height: 1000 });
  await goto('lookup');
  await page.locator('.top-clock').click();
  await page.waitForFunction(() => document.querySelector('.clock-details-modal .clock-details'), { polling: 100 });
  assert.match(await page.$eval('.clock-details-modal', node => node.textContent), /offline edition uses the computer clock/i);
  assert.equal(await page.$eval('.top-clock__source', node => node.textContent), 'LOCAL');
  await page.locator('.clock-details-modal .ant-modal-close').click();
  await page.waitForSelector('.clock-details-modal', { hidden: true });
  const desktopSettings = await page.$eval('.settings-toggle', node => getComputedStyle(node).display !== 'none');
  await page.locator(desktopSettings ? '.settings-toggle' : '.tool-sidebar button[aria-label="Settings"]').click();
  const localData = await page.waitForFunction(() => [...document.querySelectorAll('.settings-sidebar .ant-menu-item')].find(node => node.textContent.trim() === 'Local Data'));
  await localData.asElement().click();
  await page.waitForFunction(() => document.querySelectorAll('.settings-data-pack-row .settings-pack-cached').length === 4);
  assert.deepEqual(await page.$$eval('.settings-data-pack-row .settings-pack-cached', nodes => nodes.map(node => node.textContent.trim())), Array(4).fill('Included offline'));
  assert.equal(await page.$('.settings-data-pack-row button'), null);
  await page.locator('.settings-modal .ant-modal-close').click();
  await page.waitForSelector('.settings-modal', { hidden: true });
  console.log('Offline clock stays local and all four reference packs appear as included in Settings.');
  for (const id of ids) {
    await goto(id);
    assert.equal(await page.$('.tool-error-state'), null, id + ' must initialize');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), id + ' must fit the viewport');
    checks.push({ tool: id, initialized: true });
    console.log('Offline tool initialized:', id);
  }
  assert.equal(lookupAssets.length, 0, 'tool initialization must leave bundled lookup data unloaded');
  assert.equal(workerRequests.length, 0, 'tool initialization must leave the deferred engines unloaded');
  await goto('lookup');
  for (const [input, expected, normalized = input] of [
    ['192.0.2.1', /Documentation \(TEST-NET-1\)/],
    ['192.0.0.9', /globally reachable anycast address/i],
    ['13800138000'], ['11010519491231002X'], ['8.8.8.8'],
    ['::1', /Loopback/], ['2001:db8::1', /Documentation/],
    ['[2001:4860:4860::8888]', /United States/, '2001:4860:4860::8888'],
    ['::ffff:8.8.8.8', /maps to IPv4/, '::ffff:808:808'],
  ]) {
    await page.$eval('.lookup-input', (el, text) => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, text); el.dispatchEvent(new Event('input', { bubbles: true })); }, input);
    await click('[data-tool-id="lookup"]', 'Run lookup');
    await page.waitForFunction(() => Boolean(document.querySelector('.lookup-result-table tbody tr') || document.querySelector('.lookup-results-panel tbody tr')), { timeout: 60000 });
    const body = await page.$eval('[data-tool-id="lookup"]', el => el.innerText);
    assert(!/download failed|invalid data|lookup data pack:|查询失败/i.test(body), input + ' must use bundled data');
    assert.equal(await page.$eval('.lookup-result-table tbody tr code', node => node.textContent.trim()), normalized);
    assert.equal(await page.$eval('.lookup-result-table .lookup-status', el => el.textContent.trim()), 'Pass');
    if (expected) assert.match(body, expected);
    await click('[data-tool-id="lookup"]', 'Clear');
    console.log('Cold offline lookup passed:', input);
  }
  assert.equal(lookupAssets.length, 4, 'editing and clearing completed queries must reuse the four loaded packs');
  await page.setViewport({ width: 390, height: 900 });
  await setText('.lookup-input', '378282246310005\n130503670401001\n379999670401013\n110105194912310021');
  await click('[data-tool-id="lookup"]', 'Run lookup');
  await page.waitForFunction(() => document.querySelectorAll('.lookup-result-table tbody tr').length === 4);
  const mixedLookup = await page.$$eval('.lookup-result-table tbody tr', rows => rows.map(row => ({
    kind: row.querySelector('.lookup-kind-chip').textContent,
    summary: row.querySelector('.lookup-result-summary').textContent
  })));
  assert.deepEqual(mixedLookup.map(row => row.kind), ['Bank card', 'Chinese ID', 'Chinese ID', 'Chinese ID']);
  assert.match(mixedLookup[0].summary, /Luhn check passed/);
  assert.match(mixedLookup[1].summary, /Legacy 15-digit ID converted/);
  assert.match(mixedLookup[2].summary, /Matches both ID structure and bank card rules/);
  assert.match(mixedLookup[3].summary, /ID check digit does not match/);
  assert(await page.$eval('.lookup-result-scroll', node => node.scrollWidth <= node.clientWidth + 1));
  console.log('Offline mixed lookup passed: Amex, legacy and ambiguous IDs, and invalid checksum.');
  await setText('.lookup-input', '110103198001010013\n110105198001010016\n000000000000123');
  await click('[data-tool-id="lookup"]', 'Run lookup');
  await page.waitForFunction(() => document.querySelectorAll('.lookup-result-table tbody tr').length === 3);
  await page.locator('.lookup-row-details summary').click();
  assert.match(await page.$eval('.lookup-row-details[open]', node => node.innerText), /Division record years\s+1981–2010/);
  const exports = await downloadLookupResults(page);
  const sheet = strFromU8(unzipSync(exports.xlsx)['xl/worksheets/sheet1.xml']);
  assert.match(sheet, /r="A2" s="1" t="inlineStr"><is><t xml:space="preserve">110103198001010013<\/t>/);
  assert.match(sheet, /r="A4" s="1" t="inlineStr"><is><t xml:space="preserve">000000000000123<\/t>/);
  assert.match(exports.csv.toString('utf8'), /000000000000123/);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
  console.log('Offline export passed: division years, 18-digit ID, leading zeros, and raw CSV.');
  await setText('.lookup-input', '622202000007\n6222020000000000001\n6221620000000000006\n6224980400000000006\n622305000000000004');
  await click('[data-tool-id="lookup"]', 'Run lookup');
  await page.waitForFunction(() => document.querySelectorAll('.lookup-result-table tbody tr').length === 5);
  const bankRows = await page.$$eval('.lookup-result-table tbody tr', rows => rows.map(row => ({
    kind: row.querySelector('.lookup-kind-chip').textContent,
    status: row.querySelector('.lookup-status').textContent,
    summary: row.querySelector('.lookup-result-summary').textContent,
  })));
  assert.deepEqual(bankRows.map(row => row.status), ['Failed', 'Unconfirmed', 'Pass', 'Pass', 'Unconfirmed']);
  assert.match(bankRows[0].summary, /Number length conflicts with the BIN record/);
  assert.match(bankRows[2].summary, /九江银行/);
  assert.match(bankRows[3].summary, /沧州银行/);
  assert.equal(bankRows[4].kind, 'Bank card');
  assert.match(bankRows[4].summary, /Local BIN and length match/);
  await page.locator('[data-tool-id="lookup"] .analysis-scope-panel summary').click();
  assert.match(await page.$eval('[data-tool-id="lookup"] .analysis-scope-body', node => node.innerText), /Unconfirmed/);
  await page.locator('.lookup-result-controls .ant-select').click();
  await page.locator('.ant-select-item-option[title="Unconfirmed"]').click();
  await page.waitForFunction(() => document.querySelectorAll('.lookup-result-table tbody tr').length === 2);
  const bankExport = await downloadLookupResults(page);
  const bankCsv = bankExport.csv.toString('utf8');
  assert.match(bankCsv, /6222020000000000001.*unconfirmed/);
  assert.match(bankCsv, /622305000000000004.*unconfirmed/);
  assert(!bankCsv.includes('622202000007'));
  console.log('Offline bank lookup passed: BIN length mismatch, unconfirmed checks, issuer selection, auto mode, and export filter.');
  await page.setViewport({ width: 1440, height: 1000 });
  await goto('chinese');
  await setText('.chinese-converter textarea:not([readonly])', '头发与发展，后台与皇后。');
  await page.focus('.chinese-converter textarea');
  await page.keyboard.down('Control'); await page.keyboard.down('Shift'); await page.keyboard.press('Enter'); await page.keyboard.up('Shift'); await page.keyboard.up('Control');
  await page.waitForFunction(() => document.querySelector('.chinese-converter textarea[readonly]')?.value === '頭髮與發展，後臺與皇后。', { timeout: 60000 });
  expectWorkerRequests('chinese');
  await page.screenshot({ path: resolve(output, 'offline-chinese-desktop.png'), fullPage: true });
  await page.setViewport({ width: 390, height: 844 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
  await page.screenshot({ path: resolve(output, 'offline-chinese-mobile.png'), fullPage: true });
  await page.setViewport({ width: 1440, height: 1000 });
  await goto('hash'); await click('[data-tool-id="hash"]', 'Load sample'); await click('[data-tool-id="hash"]', 'Calculate');
  await page.waitForFunction(() => document.querySelector('[data-tool-id="hash"]')?.textContent.includes('d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592'), { timeout: 60000 });
  await goto('sqlite');
  await (await page.$('[data-tool-id="sqlite"] input[type=file]')).uploadFile(resolve('tests/fixtures/sqlite-deleted-record.sqlite'));
  await page.waitForSelector('.sqlite-browser-grid.has-sqlite', { timeout: 60000 });
  await goto('browserartifacts');
  const SQL = await (await import('sql.js')).default();
  const history = new SQL.Database();
  try {
    history.run(`
      CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER);
      CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER, visit_duration INTEGER);
      INSERT INTO urls VALUES (1, 'https://example.org/portable-history', 'Portable visit', 1, 0);
      INSERT INTO visits VALUES (7, 1, 13348638245000000, 0, 1000);
    `);
    await page.evaluate((bytes) => {
      const input = document.querySelector('[data-tool-id="browserartifacts"] input[type=file]');
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], 'History'));
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, [...history.export()]);
    await click('[data-tool-id="browserartifacts"]', 'Parse data');
    await page.waitForSelector('.browser-artifact-results-panel', { timeout: 60_000 });
    await click('[data-tool-id="browserartifacts"]', 'Visits (1)');
    assert.match(await page.$eval('.browser-artifact-table', table => table.innerText), /Portable visit/);
  } finally {
    history.close();
  }
  expectWorkerRequests('chinese', 'browser-artifacts');
  console.log('Direct offline browser history read passed using the shared SQLite WASM.');
  await goto('binary');
  await page.evaluate(() => {
    const transfer = new DataTransfer(); transfer.items.add(new File(['portable-file runtime fixture'], 'portable.bin'));
    const input = document.querySelector('[data-tool-id="binary"] input[type=file]'); input.files = transfer.files; input.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await page.waitForSelector('.binary-workbench.has-binary', { timeout: 60000 });
  await click('[data-tool-id="binary"]', 'YARA');
  await setText('.yara-simple-editor', 'rule portable_file { strings: $a = "portable-file" condition: $a }');
  await click('[data-tool-id="binary"]', 'Scan current file');
  await page.waitForFunction(() => document.querySelector('.binary-yara-panel .finding-item strong')?.textContent === 'portable_file', { timeout: 60000 });
  expectWorkerRequests('chinese', 'browser-artifacts', 'yara');
  console.log('Direct offline YARA WASM match passed');
  await verifyYaraBatch(page, () => waitForSmokeTool(page, 'binary'));
  await verifyEvidenceWorkflow(page);
  await verifyCaseReportNavigation(browser, target => target.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
  await goto('documentforensics');
  await page.evaluate(pdf => {
    const transfer = new DataTransfer(); transfer.items.add(new File([pdf], 'portable.pdf', { type: 'application/pdf' }));
    const input = document.querySelector('[data-tool-id="documentforensics"] input[type=file]'); input.files = transfer.files; input.dispatchEvent(new Event('change', { bubbles: true }));
  }, pdfFixture('Portable PDF'));
  await click('[data-tool-id="documentforensics"]', 'Inspect document');
  await page.waitForSelector('.document-forensics-results', { timeout: 60000 });
  assert((await page.$eval('.document-forensics-results', el => el.innerText)).includes('PDF'));
  await page.evaluate(() => [...document.querySelectorAll('[data-tool-id="documentforensics"] button')].find(button => button.textContent.trim().startsWith('Metadata (')).click());
  assert((await page.$eval('.document-forensics-results', el => el.innerText)).includes('Portable PDF'));
  expectWorkerRequests('chinese', 'browser-artifacts', 'yara', 'pdfjs');
  console.log('Direct offline PDF worker passed');
  await goto('cyberchef'); await page.waitForSelector('.cyberchef-stage iframe.is-loaded', { timeout: 30000 });
  const frame = await (await page.$('.cyberchef-stage iframe')).contentFrame();
  await frame.goto(frame.url() + "#recipe=To_Base64('A-Za-z0-9%2B/%3D')&input=Rm9yZW5zaWNzKys", { waitUntil: 'networkidle2' });
  await frame.waitForFunction(() => document.querySelector('#output-text')?.textContent.includes('Rm9yZW5zaWNzKys='), { timeout: 30000 });
  await goto('home');
  await verifyFileIntakeWorkflow(page);
  await verifyFileReplacementWorkflow(page, goto);
  const fileReview = await browser.createBrowserContext();
  try {
    const reviewPage = await prepareSmokePage(fileReview);
    await observePage(reviewPage);
    await reviewPage.goto(entry + '#binary', { waitUntil: 'domcontentloaded' });
    await verifyBinaryHexReview(reviewPage);
    await reviewPage.goto(entry + '#ioc', { waitUntil: 'domcontentloaded' });
    await verifyIocWorkflow(reviewPage);
  } finally {
    await fileReview.close();
  }
  await verifyStagedFileBatches(page, goto);
  await verifyLargeFileWorkbench(page, goto);
  await verifyHashManifestWorkflow(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#hash', { waitUntil: 'domcontentloaded' });
  });
  await verifySqlDumpWorkflow(browser, target => target.goto(entry + '#sql', { waitUntil: 'domcontentloaded' }));
  await verifyJwtInspectionWorkflow(browser, target => target.goto(entry + '#jwt', { waitUntil: 'domcontentloaded' }));
  await verifyEvidenceInboxInventory(browser, target => target.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
  const workerLoadsAfterBatchReloads = ['chinese', 'browser-artifacts', 'yara', 'pdfjs', 'pdfjs', 'browser-artifacts', 'browser-artifacts'];
  expectWorkerRequests(...workerLoadsAfterBatchReloads);
  await verifyJsonPathSearch(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#json', { waitUntil: 'domcontentloaded' });
  });
  await verifyRegexLongMatches(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#regex', { waitUntil: 'domcontentloaded' });
  });
  await verifyTimelineTimeOptions(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#timeline', { waitUntil: 'domcontentloaded' });
  });
  await verifyTimestampWorkflow(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#timestamp', { waitUntil: 'domcontentloaded' });
  });
  await verifyBaseConversion(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#baseconvert', { waitUntil: 'domcontentloaded' });
  });
  await verifyUuidIntake(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#uuid', { waitUntil: 'domcontentloaded' });
  });
  await verifyLookupResultNavigation(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#lookup', { waitUntil: 'domcontentloaded' });
  });
  await verifyUrlQueryInspection(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#urltool', { waitUntil: 'domcontentloaded' });
  });
  const sqliteCheckContext = await browser.createBrowserContext();
  try {
    const sqliteCheckPage = await prepareSmokePage(sqliteCheckContext);
    await observePage(sqliteCheckPage);
    await verifySqliteSchemaAndWal(sqliteCheckPage, () => sqliteCheckPage.goto(entry + '#sqlite', { waitUntil: 'domcontentloaded' }));
    assert(!(await sqliteCheckPage.$$eval('.sqlite-source-panel button', buttons => buttons.some(button => button.textContent.includes('Online database')))),
      'The offline edition has no remote database entry point');
  } finally {
    await sqliteCheckContext.close();
  }
  const sqliteBrowseContext = await browser.createBrowserContext();
  try {
    const sqliteBrowsePage = await prepareSmokePage(sqliteBrowseContext);
    await observePage(sqliteBrowsePage);
    await sqliteBrowsePage.goto(entry + '#sqlite', { waitUntil: 'domcontentloaded' });
    await verifySqliteWideRows(sqliteBrowsePage);
    await verifySqliteBrowseIdentity(sqliteBrowsePage);
  } finally {
    await sqliteBrowseContext.close();
  }
  await verifySqliteDraftWorkflow(browser, async target => {
    await observePage(target);
    await target.goto(entry + '#sqlite', { waitUntil: 'domcontentloaded' });
  });
  const firstVisit = await browser.createBrowserContext();
  try {
    const firstVisitPage = await firstVisit.newPage();
    await observePage(firstVisitPage);
    await verifyFirstVisitToolDialogs(firstVisitPage, () => firstVisitPage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    const workspacePage = await prepareSmokePage(firstVisit);
    await observePage(workspacePage);
    await verifyWorkspaceScroll(workspacePage, () => workspacePage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    await verifyResponsiveSidebar(workspacePage, () => workspacePage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    await verifyClockReferences(workspacePage, { siteEstimate: false });
    const toolbarPage = await prepareSmokePage(firstVisit);
    await observePage(toolbarPage);
    await verifyCompactToolbar(toolbarPage, () => toolbarPage.goto(entry + '#http', { waitUntil: 'domcontentloaded' }));
    await toolbarPage.close();
    const tabPage = await prepareSmokePage(firstVisit);
    await observePage(tabPage);
    await verifyWorkspaceTabs(tabPage, () => tabPage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    const settingsWorkspacePage = await prepareSmokePage(firstVisit);
    await observePage(settingsWorkspacePage);
    await verifySettingsWorkspaceClose(settingsWorkspacePage, () => settingsWorkspacePage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    await settingsWorkspacePage.close();
    const handoffPage = await prepareSmokePage(firstVisit);
    await observePage(handoffPage);
    await verifyWorkspaceHandoffReturn(handoffPage, id => handoffPage.goto(`${entry}#${id}`, { waitUntil: 'domcontentloaded' }));
    await handoffPage.close();
    const sessionPage = await prepareSmokePage(firstVisit);
    await observePage(sessionPage);
    await verifyWorkspaceSessionRestore(sessionPage, page => page.goto(entry + '#home', { waitUntil: 'domcontentloaded' }), observePage);
    const focusPage = await prepareSmokePage(firstVisit);
    await observePage(focusPage);
    await verifyWorkspaceResultFocus(focusPage, () => focusPage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    await focusPage.close();
    const inboxPage = await prepareSmokePage(firstVisit);
    await observePage(inboxPage);
    await verifyEvidenceInboxReopen(inboxPage, () => inboxPage.goto(entry + '#binary', { waitUntil: 'domcontentloaded' }));
    const intakePage = await prepareSmokePage(firstVisit);
    await observePage(intakePage);
    await verifyEvidenceRecommendations(intakePage, () => intakePage.goto(entry + '#home', { waitUntil: 'domcontentloaded' }));
    await intakePage.close();
  } finally {
    await firstVisit.close();
  }
  await verifySqliteInputWorkflow(page, () => goto('home'));
  await verifySqliteTableCsvWorkflow(browser, target => target.goto(entry + '#sqlite', { waitUntil: 'domcontentloaded' }));
  await verifySqliteBrowseReview(browser, target => target.goto(entry + '#sqlite', { waitUntil: 'domcontentloaded' }));
  // The multi-file paste notice persists until dismissed and can cover later controls.
  const dismissClipboardNotice = await page.$('.clipboard-notice button[aria-label]');
  if (dismissClipboardNotice) {
    await dismissClipboardNotice.click();
    await page.waitForSelector('.clipboard-notice', { hidden: true });
  }
  await verifyFrameInspectorKeyboard(page, () => goto('pcap'));
  await verifyTcpStreamSelection(page, () => goto('pcap'));
  await verifyPcapFrameNavigation(page, () => goto('pcap'));
  await verifyPcapIpv6Endpoints(page, () => goto('pcap'));
  await verifyPcapPublicEndpoints(page, () => goto('pcap'));
  await verifyPcapTrafficIntervals(page, () => goto('pcap'));
  await verifyPcapUdpConversations(page, () => goto('pcap'));
  await verifyTcpDns(page, () => goto('pcap'));
  await verifyPcapExtractedFiles(page, () => goto('pcap'));
  await verifyPcapProtocolPagination(page, () => goto('pcap'));
  await verifyPcapTlsDetails(page, () => goto('pcap'));
  await verifyAndroidSigningLayout(page, () => goto('android'));
  await verifyAndroidApkEntries(page, () => goto('android'));
  await verifyAndroidComponentsDirectory(page, () => goto('android'));
  await verifyAndroidComponentExposure(page, () => goto('android'));
  await verifyAndroidPermissionReview(page, () => goto('android'));
  await verifyAndroidInputSource(page, () => goto('android'));
  await verifyAndroidInputTransactions(page, () => goto('android'));
  await goto('http');
  await verifyHttpFraming(page);
  await goto('codec');
  await verifyCodecWorkflow(page);
  const codecBackgroundPage = await prepareSmokePage(browser);
  await observePage(codecBackgroundPage);
  await verifyCodecBackgroundWorkflow(codecBackgroundPage, () => codecBackgroundPage.goto(entry + '#codec', { waitUntil: 'domcontentloaded' }));
  await verifyChineseBackgroundWorkflow(codecBackgroundPage, () => codecBackgroundPage.goto(entry + '#chinese', { waitUntil: 'domcontentloaded' }));
  await codecBackgroundPage.close();
  await verifySharedResultsWorkflow(page);
  await verifyEvtxSigmaWorkflow(page, () => goto('evtx'));
  await verifyArchiveEntryWorkflow(page, () => goto('archive'));
  await verifyArchiveFolderNavigation(page, () => goto('archive'));
  await verifyPlistReview(page, () => goto('plist'));
  await verifyRegistryReview(page, () => goto('registry'));
  await verifyDocumentReview(page, () => goto('documentforensics'));
  await verifyEmailReview(page, () => goto('email'));
  await page.setViewport({ width: 1440, height: 1000 });
  await verifyHomeTextActions(page, () => goto("home"));
  if (process.env.HEIC_FIXTURE) {
    await goto('image');
    await (await page.$('[data-tool-id="image"] input[type=file]')).uploadFile(resolve(process.env.HEIC_FIXTURE));
    await page.waitForSelector('.image-metadata-highlights', { timeout: 120000 });
    assert(await page.$eval('.image-viewer-img', el => el.naturalWidth > 1000));
    assert(await page.$eval('.image-metadata', el => el.innerText.includes('iPhone XS Max')));
    expectWorkerRequests(...workerLoadsAfterBatchReloads, 'heic');
    await page.evaluate(() => [...document.querySelectorAll('.language-switch button')].find(button => button.textContent.trim() === '中文').click());
    await page.waitForFunction(() => document.documentElement.lang.startsWith('zh'));
    await page.screenshot({ path: resolve(output, 'offline-heic-desktop.png'), fullPage: true });
  }
  const qrContext = await browser.createBrowserContext();
  try {
    const qrPage = await prepareSmokePage(qrContext);
    await observePage(qrPage);
    await qrPage.goto(entry + '#qr', { waitUntil: 'domcontentloaded' });
    await verifyQrWorkflow(qrPage);
    await verifyImageViewerWorkflow(qrPage);
    await verifyPngChunkDirectory(qrPage);
    await verifyImageHiddenDirectory(qrPage);
    await verifyGifFrameDirectory(qrPage);
    await verifyJpegMarkerDirectory(qrPage);
    await verifyWebpDirectory(qrPage);
    await verifyBmpDirectory(qrPage);
    await verifyTiffDirectory(qrPage);
    await verifyTiffPreview(qrPage);
    await verifyTiffAnalysis(qrPage);
    const imageWorkerLoads = [...workerLoadsAfterBatchReloads, ...(process.env.HEIC_FIXTURE ? ['heic'] : []), 'qr'];
    expectWorkerRequests(...imageWorkerLoads);
    await verifyHeifDirectory(qrPage);
    // The structure fixture has no decodable image and exercises the local HEIF fallback.
    expectWorkerRequests(...imageWorkerLoads, 'heic');
  } finally {
    await qrContext.close();
  }
  await verifyBrowserArtifactFilters(page, () => goto('browserartifacts'));
  await verifyPdfPages(page, () => goto('documentforensics'));
  await verifyPdfFindingBytes(page, () => goto('documentforensics'));
  await verifyBulkArtifactBatch(page, () => goto('bulk'));
  await verifyDiskByteReview(page, () => goto('disk'));
  await verifyMemoryRangeReview(page, () => goto('memory'));
  await verifyFirmwareDirectory(page, () => goto('firmware'));
  assert.deepEqual(errors, [], 'No uncaught browser errors');
  assert.deepEqual(clockRequests, [], 'Portable clock never probes the host');
  assert.deepEqual(external, [], 'No remote runtime requests');
  assert.deepEqual(policy, [], 'No blocked remote resource attempts');
  // Prove the policy rejects an explicit external connection, without allowing any egress.
  assert.equal(await page.evaluate(async () => { try { await fetch('https://offline-must-block.invalid/'); return false; } catch { return true; } }), true);
  result = { protocol: new URL(entry).protocol, tools: checks, external, errors, fileIntake: true, coldLookupPacks: lookupAssets.length, chineseShortcut: true, hashWorker: true, sqliteWasm: true, yaraWasm: true, evidenceVerification: true, pdfWorker: true, cyberchefRecipe: true, httpFraming: true, pcapExtractedFiles: true, pcapProtocolPagination: true, pcapTlsDetails: true, androidSigningLayout: true, androidApkEntries: true, androidComponentsDirectory: true, androidComponentExposure: true, androidPermissionReview: true, androidInputSource: true, androidInputTransactions: true, heic: Boolean(process.env.HEIC_FIXTURE), externalPolicyBlocked: true };
} catch (error) {
  exitCode = 1;
  console.error(error);
  try {
    const text = await page?.$eval('body', el => el.innerText).catch(() => undefined);
    await writeFile(failure, JSON.stringify({ url: page?.url(), error: String(error), errors, external, policy, text }, null, 2));
  } catch (reportError) {
    console.error('Could not write the offline failure report:', reportError);
  }
} finally {
  for (const resource of [browser, server]) {
    try {
      await resource?.close();
    } catch (closeError) {
      exitCode = 1;
      console.error('Could not close an offline smoke resource:', closeError);
    }
  }
}
if (exitCode === 0) {
  await writeFile(report, JSON.stringify(result, null, 2));
  console.log(`Offline smoke passed: ${checks.length} tools, cold lookup data, Chinese, hash, SQLite WASM, CyberChef${result.heic ? ', HEIC' : ''}; zero remote requests.`);
}
await finishSmokeCli(exitCode);
