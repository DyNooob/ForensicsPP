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

import { copyFile, readFile, writeFile, mkdir, mkdtemp, rm, readdir } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { basename, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { strFromU8, unzipSync } from 'fflate';
await mkdir('tmp', { recursive: true });
import {clickLabel,finishSmokeCli,launchSmokeBrowser,prepareSmokePage,serveSmokeDist,verifyHomeTextActions,verifyFirstVisitToolDialogs,verifyWorkspaceScroll, verifyWorkspaceSessionRestore, verifyResponsiveSidebar, verifyCompactToolbar, verifyClockReferences, verifyWorkspaceTabs, verifyEvidenceInboxReopen, verifyEvidenceInboxInventory,verifyCodecWorkflow, verifySharedResultsWorkflow, verifyArchiveEntryWorkflow, verifyPlistReview, verifyRegistryReview, verifyDocumentReview, verifyPdfPages, verifyPdfFindingBytes, verifyEmailReview, verifyEvtxSigmaWorkflow,verifyEvidenceWorkflow,verifyFileIntakeWorkflow,verifyFileReplacementWorkflow, verifyStagedFileBatches, verifyLargeFileWorkbench, verifyHashManifestWorkflow, verifySqlDumpWorkflow, verifyJwtInspectionWorkflow,verifyFrameInspectorKeyboard,verifyPcapFrameNavigation,verifyPcapIpv6Endpoints,verifyPcapPublicEndpoints,verifyPcapUdpConversations,verifyTcpDns,verifyTcpStreamSelection,verifySqliteBrowseIdentity,verifySqliteInputWorkflow, verifySqliteDraftWorkflow, verifyJsonPathSearch, verifyRegexLongMatches, verifyTimelineTimeOptions, verifyTimestampWorkflow, verifyBaseConversion, verifyUuidIntake, verifyLookupResultNavigation, verifyUrlQueryInspection, verifyHttpFraming, verifySqliteRemoteWorkflow, verifySqliteSchemaAndWal,verifySqliteWideRows,verifyYaraBatch} from './browser-smoke.mjs';
import { verifyArchiveFolderNavigation, verifyBinaryHexReview, verifyCaseReportNavigation, verifyEvidenceRecommendations, verifyImageHiddenDirectory, verifyImageViewerWorkflow, verifyIocWorkflow, verifyPcapTrafficIntervals, verifyPngChunkDirectory, verifyQrWorkflow, verifySqliteBrowseReview, verifySqliteTableCsvWorkflow, verifyWorkspaceResultFocus } from './browser-smoke.mjs';
import { verifyBrowserArtifactFilters, verifyBulkArtifactBatch, verifyDiskByteReview, verifyFirmwareDirectory, verifyMemoryRangeReview } from './browser-smoke.mjs';
import { verifySettingsWorkspaceClose } from './browser-smoke.mjs';
import {TOOL_SLUG} from '../src/seo/toolRoutes.mjs';
import {verifyGifFrameDirectory} from './gif-frame-smoke.mjs';
import {verifyJpegMarkerDirectory} from './jpeg-marker-smoke.mjs';
import {verifyWebpDirectory} from './webp-directory-smoke.mjs';
import {verifyHeifDirectory} from './heif-directory-smoke.mjs';
import {verifyBmpDirectory} from './bmp-directory-smoke.mjs';
import {verifyTiffDirectory} from './tiff-directory-smoke.mjs';
import {verifyTiffPreview} from './tiff-preview-smoke.mjs';
import {verifyTiffAnalysis} from './tiff-analysis-smoke.mjs';
import {verifyChineseBackgroundWorkflow, verifyCodecBackgroundWorkflow, verifyWorkspaceHandoffReturn} from './browser-smoke.mjs';
const source=await readFile('src/config/app.ts','utf8');const defs=source.slice(source.indexOf('const toolDefinitions = ['),source.indexOf('] as const;'));
const configuredIds=defs.split('\n').filter(l=>l.includes('{ id: "')&&!l.includes('hidden: true')).map(l=>/id: "([^"]+)"/.exec(l)?.[1]).filter(Boolean);
const server = process.env.USABILITY_URL ? null : await serveSmokeDist(resolve('dist'));
const base=process.env.USABILITY_URL || server.base;const prefix='usability';
const browser=await launchSmokeBrowser();const page=await prepareSmokePage(browser);const results=[];
try {
await page.setViewport({ width: 1280, height: 900 });
await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
await page.waitForSelector('.tool-nav [data-tool-nav-id]');
const ids = await page.$$eval('.tool-nav [data-tool-nav-id]', (items) => items.map((item) => item.dataset.toolNavId));
assert.deepEqual([...ids].sort(), [...configuredIds].sort(), 'The ordered audit must visit every visible tool once');
const leaveLayoutFixture = dialog => {
  if (dialog.type() === 'beforeunload') return void dialog.accept();
  void dialog.dismiss();
  results.push({error: `Unexpected dialog during layout audit: ${dialog.type()}`});
};
page.on('dialog', leaveLayoutFixture);
for(const viewport of (process.env.USABILITY_FLOWS_ONLY ? [] : [
 {width:1280,height:640}, {width:768,height:900}, {width:390,height:844}, {width:320,height:740},
])){
 await page.setViewport(viewport);
 for(const id of ids){
 try{
 await page.goto(`${base}/${id==='home'?'':`tools/${TOOL_SLUG[id]||id}/`}`,{waitUntil:'domcontentloaded',timeout:30000});
 await page.waitForSelector(`[data-tool-id="${id}"]:not([hidden])`);
 await page.waitForFunction(()=>!document.querySelector('.tool-loading-state'));
 await page.evaluate(()=>{
 const setter=Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set;
 for(const el of document.querySelectorAll('[data-tool-id]:not([hidden]) textarea:not([readonly])')){
 if(!el.getBoundingClientRect().width)continue;
 setter.call(el,Array.from({length:60},(_,i)=>`Line ${i+1}: Long input 0123456789 abcdefghijklmnopqrstuvwxyz`).join('\n'));
 el.dispatchEvent(new Event('input',{bubbles:true}));
 }
 });
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 const state=await page.evaluate(()=>({overflow:document.documentElement.scrollWidth-document.documentElement.clientWidth,editors:[...document.querySelectorAll('[data-tool-id]:not([hidden]) textarea')].filter(e=>e.getBoundingClientRect().width).map(e=>({class:e.className,readonly:e.readOnly,valueLength:e.value.length,height:Math.round(e.getBoundingClientRect().height),lineHeight:parseFloat(getComputedStyle(e).lineHeight),scrollHeight:e.scrollHeight,auto:e.dataset.autoSize})),error:document.querySelector('.tool-error-state')?.textContent}));
 const toolbarIssues = await page.evaluate(() => {
   const issues = [];
   for (const selector of ['.tool-topbar', '.home-category-tabs']) {
     const container = document.querySelector(selector);
     if (!container) continue;
     const bounds = container.getBoundingClientRect();
     const controls = [...container.querySelectorAll('button, a[href]')].map((element) => ({
       rect: element.getBoundingClientRect(),
       label: element.getAttribute('aria-label') || element.textContent.trim(),
     })).filter(({ rect }) => rect.width && rect.height);
     for (const [index, { rect, label }] of controls.entries()) {
       if (rect.left < Math.max(bounds.left, 0) - 1 || rect.right > Math.min(bounds.right, innerWidth) + 1) {
         issues.push(`${selector}: ${label} extends outside its container`);
       }
       for (const other of controls.slice(index + 1)) {
         if (Math.min(rect.right, other.rect.right) - Math.max(rect.left, other.rect.left) > 1 &&
             Math.min(rect.bottom, other.rect.bottom) - Math.max(rect.top, other.rect.top) > 1) {
           issues.push(`${selector}: ${label} overlaps ${other.label}`);
         }
       }
     }
   }
   return issues;
 });
 results.push({id,viewport,...state,toolbarIssues});
 if(['http','json'].includes(id)&&viewport.width===1280)await page.screenshot({path:`tmp/ui-${prefix}-${id}.png`,fullPage:true});
 }catch(e){results.push({id,viewport,error:e.message})}
 }
 console.log(prefix,viewport.width,'complete');await writeFile(`tmp/ui-editors-${prefix}.json`,JSON.stringify(results,null,2));
}
page.off('dialog', leaveLayoutFixture);
console.log(JSON.stringify({tools:ids.length,cases:results.length,errors:results.filter(r=>r.error),small:results.flatMap(r=>r.editors?.filter(e=>e.height<e.lineHeight*5&&!e.readonly).map(e=>({id:r.id,viewport:r.viewport,...e}))||[])}));

assert.deepEqual(results.filter(r => r.error || r.overflow > 1 || r.toolbarIssues?.length || r.editors?.some(e => e.valueLength > 1000 && !e.readonly && e.height < 150)), [], 'tool controls and editors must fit at every tested viewport size');
const firstVisit = await browser.createBrowserContext();
try {
  const firstVisitPage = await firstVisit.newPage();
  await verifyFirstVisitToolDialogs(firstVisitPage, () => firstVisitPage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  const workspacePage = await prepareSmokePage(firstVisit);
  await verifyWorkspaceScroll(workspacePage, () => workspacePage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  await verifyResponsiveSidebar(workspacePage, () => workspacePage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  await verifyClockReferences(workspacePage, { siteEstimate: true });
  const toolbarPage = await prepareSmokePage(firstVisit);
  await verifyCompactToolbar(toolbarPage, () => toolbarPage.goto(base + '/#http', { waitUntil: 'domcontentloaded' }));
  await toolbarPage.close();
  const tabPage = await prepareSmokePage(firstVisit);
  await verifyWorkspaceTabs(tabPage, () => tabPage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  const settingsWorkspacePage = await prepareSmokePage(firstVisit);
  await verifySettingsWorkspaceClose(settingsWorkspacePage, () => settingsWorkspacePage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  await settingsWorkspacePage.close();
  const handoffPage = await prepareSmokePage(firstVisit);
  await verifyWorkspaceHandoffReturn(handoffPage, id => handoffPage.goto(`${base}/tools/${TOOL_SLUG[id]}/`, { waitUntil: 'domcontentloaded' }));
  await handoffPage.close();
  const sessionPage = await prepareSmokePage(firstVisit);
  await verifyWorkspaceSessionRestore(sessionPage, page => page.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  const focusPage = await prepareSmokePage(firstVisit);
  await verifyWorkspaceResultFocus(focusPage, () => focusPage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  await focusPage.close();
  const inboxPage = await prepareSmokePage(firstVisit);
  await verifyEvidenceInboxReopen(inboxPage, () => inboxPage.goto(base + '/tools/' + TOOL_SLUG.binary + '/', { waitUntil: 'domcontentloaded' }));
  const intakePage = await prepareSmokePage(firstVisit);
  await verifyEvidenceRecommendations(intakePage, () => intakePage.goto(base + '/', { waitUntil: 'domcontentloaded' }));
  await intakePage.close();
} finally {
  await firstVisit.close();
}
await verifyToolNavigation(page, base);
await verifyReportDialog(browser, base);
await verifyToolResultDetails(page, base);
await verifyAnalysisVisuals(page, base);
await verifyFrameInspectorKeyboard(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyTcpStreamSelection(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyPcapFrameNavigation(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyPcapIpv6Endpoints(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyPcapPublicEndpoints(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyPcapTrafficIntervals(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyPcapUdpConversations(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyTcpDns(page, () => page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`));
await verifyCoverageAndCaseCapacity(browser, base);
await page.goto(`${base}/tools/${TOOL_SLUG.codec || 'codec'}/`, { waitUntil: 'networkidle2' });
await verifyCodecWorkflow(page);
const codecBackgroundPage = await prepareSmokePage(browser);
await verifyCodecBackgroundWorkflow(codecBackgroundPage, () => codecBackgroundPage.goto(`${base}/tools/${TOOL_SLUG.codec ?? 'codec'}/`, { waitUntil: 'domcontentloaded' }));
await verifyChineseBackgroundWorkflow(codecBackgroundPage, () => codecBackgroundPage.goto(`${base}/tools/${TOOL_SLUG.chinese ?? 'chinese'}/`, { waitUntil: 'domcontentloaded' }));
await codecBackgroundPage.close();
await verifySharedResultsWorkflow(page);
await verifyEvtxSigmaWorkflow(page, () => page.goto(`${base}/tools/${TOOL_SLUG.evtx}/`));
await verifyArchiveEntryWorkflow(page, () => page.goto(`${base}/#archive`));
await verifyArchiveFolderNavigation(page, () => page.goto(`${base}/#archive`));
await verifyPlistReview(page, () => page.goto(`${base}/#plist`, { waitUntil: 'domcontentloaded' }));
await verifyRegistryReview(page, () => page.goto(`${base}/#registry`, { waitUntil: 'domcontentloaded' }));
await verifyDocumentReview(page, () => page.goto(`${base}/#documentforensics`, { waitUntil: 'domcontentloaded' }));
await verifyPdfPages(page, () => page.goto(`${base}/#documentforensics`, { waitUntil: 'domcontentloaded' }));
await verifyPdfFindingBytes(page, () => page.goto(`${base}/#documentforensics`, { waitUntil: 'domcontentloaded' }));
await verifyEmailReview(page, () => page.goto(`${base}/#email`, { waitUntil: 'domcontentloaded' }));
await verifyClipboardAndImage(page, base);
await page.goto(base + '/', { waitUntil: 'networkidle2' });
await verifyFileIntakeWorkflow(page);
await verifyFileReplacementWorkflow(page, id => page.goto(base + (TOOL_SLUG[id] ? `/tools/${TOOL_SLUG[id]}/` : `/#${id}`), { waitUntil: 'domcontentloaded' }));
const fileReview = await browser.createBrowserContext();
try {
  const reviewPage = await prepareSmokePage(fileReview);
  await verifyBrowserArtifactFilters(reviewPage, () => reviewPage.goto(base + '/#browserartifacts', { waitUntil: 'domcontentloaded' }));
  await reviewPage.goto(base + '/#binary', { waitUntil: 'domcontentloaded' });
  await verifyBinaryHexReview(reviewPage);
  await reviewPage.goto(base + '/#ioc', { waitUntil: 'domcontentloaded' });
  await verifyIocWorkflow(reviewPage);
  await reviewPage.goto(base + '/#qr', { waitUntil: 'domcontentloaded' });
  await verifyQrWorkflow(reviewPage);
  await verifyImageViewerWorkflow(reviewPage);
  await verifyPngChunkDirectory(reviewPage);
  await verifyImageHiddenDirectory(reviewPage);
  await verifyGifFrameDirectory(reviewPage);
  await verifyJpegMarkerDirectory(reviewPage);
  await verifyWebpDirectory(reviewPage);
  await verifyBmpDirectory(reviewPage);
  await verifyTiffDirectory(reviewPage);
  await verifyTiffPreview(reviewPage);
  await verifyTiffAnalysis(reviewPage);
  await verifyHeifDirectory(reviewPage);
  await verifyBulkArtifactBatch(reviewPage, () => reviewPage.goto(base + '/#bulk', { waitUntil: 'domcontentloaded' }));
  await verifyDiskByteReview(reviewPage, () => reviewPage.goto(base + '/#disk', { waitUntil: 'domcontentloaded' }));
  await verifyMemoryRangeReview(reviewPage, () => reviewPage.goto(base + '/#memory', { waitUntil: 'domcontentloaded' }));
  await verifyFirmwareDirectory(reviewPage, () => reviewPage.goto(base + '/#firmware', { waitUntil: 'domcontentloaded' }));
} finally {
  await fileReview.close();
}
await verifyStagedFileBatches(page, id => page.goto(base + (TOOL_SLUG[id] ? `/tools/${TOOL_SLUG[id]}/` : `/#${id}`), { waitUntil: 'domcontentloaded' }));
await verifyLargeFileWorkbench(page, id => page.goto(base + (TOOL_SLUG[id] ? `/tools/${TOOL_SLUG[id]}/` : `/#${id}`), { waitUntil: 'domcontentloaded' }));
await verifyHashManifestWorkflow(browser, target => target.goto(`${base}/#hash`, { waitUntil: 'domcontentloaded' }));
await verifySqlDumpWorkflow(browser, target => target.goto(base + '/#sql', { waitUntil: 'domcontentloaded' }));
await verifyJwtInspectionWorkflow(browser, target => target.goto(base + '/#jwt', { waitUntil: 'domcontentloaded' }));
await verifyEvidenceInboxInventory(browser, target => target.goto(base + '/', { waitUntil: 'domcontentloaded' }));
await verifyJsonPathSearch(browser, target => target.goto(`${base}/#json`));
await verifyRegexLongMatches(browser, target => target.goto(`${base}/#regex`));
await verifyTimelineTimeOptions(browser, target => target.goto(`${base}/#timeline`));
await verifyTimestampWorkflow(browser, target => target.goto(`${base}/#timestamp`, { waitUntil: 'domcontentloaded' }));
await verifyBaseConversion(browser, target => target.goto(`${base}/#baseconvert`));
await verifyUuidIntake(browser, target => target.goto(`${base}/#uuid`));
await verifyLookupResultNavigation(browser, target => target.goto(base + '/#lookup'));
await verifyUrlQueryInspection(browser, target => target.goto(`${base}/#urltool`));
await page.goto(`${base}/#http`, { waitUntil: 'domcontentloaded' });
await verifyHttpFraming(page);
const sqliteCheckContext = await browser.createBrowserContext();
try {
  const sqliteCheckPage = await prepareSmokePage(sqliteCheckContext);
  await verifySqliteSchemaAndWal(sqliteCheckPage, () => sqliteCheckPage.goto(`${base}/tools/${TOOL_SLUG.sqlite}/`));
  await verifySqliteRemoteWorkflow(sqliteCheckPage, () => sqliteCheckPage.goto(`${base}/tools/${TOOL_SLUG.sqlite}/`));
} finally {
  await sqliteCheckContext.close();
}
await verifySqliteDraftWorkflow(browser, target => target.goto(`${base}/tools/${TOOL_SLUG.sqlite}/`));
await verifySqliteInputWorkflow(page, () => page.goto(base + '/', { waitUntil: 'networkidle2' }));
await verifySqliteWideRows(page);
await verifySqliteBrowseIdentity(page);
await verifySqliteTableCsvWorkflow(browser, target => target.goto(`${base}/tools/${TOOL_SLUG.sqlite}/`));
await verifySqliteBrowseReview(browser, target => target.goto(`${base}/tools/${TOOL_SLUG.sqlite}/`));
await page.goto(`${base}/tools/${TOOL_SLUG.binary}/`, { waitUntil: 'networkidle2' });
await verifyEvidenceWorkflow(page);
await verifyCaseReportNavigation(browser, target => target.goto(base + '/', { waitUntil: 'domcontentloaded' }));
await verifyYaraBatch(page, () => page.goto(`${base}/tools/${TOOL_SLUG.binary}/`));
}finally{await page.close(); await browser.close(); await server?.close()}
await finishSmokeCli(0);

async function verifyReportDialog(browser, base) {
  const dialog = '.reporter-panel';
  const command = '.command-toggle';
  const openFromPalette = async (page) => {
    await page.locator(command).click();
    await page.locator('.command-search').fill('open report');
    await page.waitForSelector('[id$="action:report"]', { visible: true });
    await page.keyboard.press('Enter');
  };
  const assertReturnFocus = async (page) => {
    await page.keyboard.press('Escape');
    await page.waitForSelector(dialog, { hidden: true });
    await page.waitForFunction(selector => document.activeElement === document.querySelector(selector), {}, command);
  };

  const failureContext = await browser.createBrowserContext();
  try {
    const page = await prepareSmokePage(failureContext);
    const homeInput = '.home-command-box textarea';
    const isReportModule = request => /\/CaseReporter(?:-[^/]+\.js|\.tsx)$/.test(new URL(request.url()).pathname);
    await page.setViewport({ width: 320, height: 480 });
    await page.setBypassServiceWorker(true);
    await page.setRequestInterception(true);
    page.on('request', request => {
      if (!isReportModule(request)) void request.continue();
    });
    await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
    await page.locator(homeInput).fill('Pending work');
    const requestPromise = page.waitForRequest(isReportModule);
    await openFromPalette(page);
    const request = await requestPromise;
    await page.waitForSelector(`${dialog} .workbench-dialog-state[role="status"]`, { visible: true });
    assert(await page.$eval(`${dialog} .workbench-dialog-state`, node => node.getBoundingClientRect().bottom <= innerHeight));
    assert.equal(await page.$eval('#main-content', node => node.inert), true);
    await request.abort('failed');
    await page.waitForSelector(`${dialog} .workbench-dialog-state[role="alert"]`, { visible: true });
    await assertReturnFocus(page);
    assert.equal(await page.$eval(homeInput, node => node.value), 'Pending work');
  } finally {
    await failureContext.close();
  }

  const context = await browser.createBrowserContext();
  try {
    const page = await prepareSmokePage(context);
    await page.evaluateOnNewDocument(() => {
      const notes = Array.from({ length: 26 }, (_, index) => ({
        id: `note-${index}`,
        title: `Sample note ${index}`,
        tool: 'Fixture',
        content: `Evidence summary ${index}`,
        createdAt: '2026-12-02T00:00:00.000Z'
      }));
      localStorage.setItem('forensicspp:report.notes', JSON.stringify(notes));
    });
    await page.setViewport({ width: 667, height: 320 });
    await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
    await openFromPalette(page);
    const card = '.reporter-note-card';
    const detail = '.reporter-detail-panel';
    await page.waitForSelector(card, { visible: true });
    assert(await page.$eval('.reporter-notes', node => node.clientHeight >= 120));
    await page.waitForFunction(selector => document.querySelector(selector).contains(document.activeElement), {}, dialog);
    for (let step = 0; step < 7; step++) {
      await page.keyboard.press('Tab');
      assert(await page.$eval(dialog, node => node.closest('.ant-modal-wrap').contains(document.activeElement)));
    }
    await clickLabel(page, '.reporter-note-pages', 'Next');
    await page.waitForFunction(() => document.querySelector('.reporter-note-card')?.textContent.includes('Sample note 25'));
    await page.locator(card).click();
    assert(await page.$eval(detail, node => node === document.activeElement && node.getBoundingClientRect().top >= 0
      && node.getBoundingClientRect().top < innerHeight));
    assert.equal(await page.$eval(`${detail} .reporter-title-edit input`, node => node.value), 'Sample note 25');
    await clickLabel(page, '.reporter-detail-return', 'Back to report items');
    assert(await page.$eval(card, node => node === document.activeElement));
    assert.match(await page.$eval('.reporter-note-pages [role="status"]', node => node.textContent), /^26–26/);
    await page.$eval('.reporter-toolbar input[type=file]', field => {
      const transfer = new DataTransfer();
      transfer.items.add(new File(['{broken JSON'], 'damaged-report.json', { type: 'application/json' }));
      field.files = transfer.files;
      field.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await page.waitForSelector('.reporter-import-error[role="alert"]', { visible: true });
    assert.match(await page.$eval('.reporter-header-stats', node => node.textContent), /^26 /);
    assert.equal(await page.$eval(`${detail} .reporter-title-edit input`, node => node.value), 'Sample note 25');
    await clickLabel(page, '.reporter-toolbar', 'Clear Report');
    await page.waitForFunction(() => Boolean(document.activeElement.closest('.ant-modal-confirm')));
    await page.keyboard.press('Escape');
    await page.waitForSelector('.ant-modal-confirm', { hidden: true });
    assert.match(await page.$eval('.reporter-header-stats', node => node.textContent), /^26 /);
    await clickLabel(page, '.reporter-tabs', 'Report Preview');
    await page.waitForSelector('.reporter-preview-frame', { visible: true });
    assert(await page.$eval('.reporter-preview-frame', node => node.clientHeight >= 190));
    await assertReturnFocus(page);
  } finally {
    await context.close();
  }

  const hashingContext = await browser.createBrowserContext();
  try {
    const page = await prepareSmokePage(hashingContext);
    const fileInput = '.binary-workbench input[type=file]';
    const hashModule = request => /\/hash\.worker(?:-[^/]+\.js|\.ts)$/.test(new URL(request.url()).pathname);
    const size = 24 * 1024 * 1024;
    const bytes = Buffer.alloc(size);
    bytes[0] = 28;
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    await page.setViewport({ width: 390, height: 760 });
    await page.setBypassServiceWorker(true);
    await page.setRequestInterception(true);
    page.on('request', request => {
      if (!hashModule(request)) void request.continue();
    });
    await page.goto(`${base}/tools/${TOOL_SLUG.binary}/`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector(fileInput);
    const requestPromise = page.waitForRequest(hashModule);
    await page.$eval(fileInput, (input, size) => {
      const transfer = new DataTransfer();
      const bytes = new Uint8Array(size);
      bytes[0] = 28;
      transfer.items.add(new File([bytes], 'large-evidence.bin'));
      input.files = transfer.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, size);
    const request = await requestPromise;
    await page.waitForFunction(() => document.querySelector('.binary-source-file strong')?.textContent === 'large-evidence.bin');
    await page.locator('.report-add-toggle').click();
    await page.waitForSelector('.report-add-toggle[aria-busy=true]');
    await page.locator('.settings-toggle').click();
    await page.waitForSelector('.settings-modal .settings-form', { visible: true });
    await request.continue();
    await page.waitForSelector('.report-add-toggle[aria-busy=false][title$=" · 1"]');
    assert.equal(await page.$(dialog), null, 'Fingerprint completion must not cover an open Settings dialog');
    assert(await page.$eval('.settings-modal', node => node.contains(document.activeElement)));
    await page.keyboard.press('Escape');
    await page.waitForSelector('.settings-modal', { hidden: true });
    await page.locator('.report-add-toggle').click();
    await page.waitForSelector('.reporter-tabs', { visible: true });
    await clickLabel(page, '.reporter-tabs', 'Integrity / Timeline');
    assert.equal(await page.$eval('.reporter-evidence-table tbody code', node => node.textContent), sha256);
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => document.activeElement?.matches('.report-add-toggle'));
  } finally {
    await hashingContext.close();
  }
  console.log('Report dialog passed: visible loading and contained failure, keyboard focus, landscape preview, paged selection and return, and safe rejection of a damaged import.');
  console.log('Report capture passed: a 24 MiB file keeps the active dialog in focus and is saved with the full SHA-256.');
}

async function verifyToolNavigation(page, base) {
  const palette = '.command-panel';
  const search = '.command-search';
  const activeOptionId = () => page.$eval(search, (input) => document.getElementById(input.getAttribute('aria-activedescendant'))?.id);
  const expectOption = async (id) => assert.match(await activeOptionId(), new RegExp(`-${id}$`));
  const query = async (value) => {
    await page.$eval(search, (input) => input.select());
    await page.keyboard.sendCharacter(value);
  };
  const openWithShortcut = async () => {
    await page.keyboard.down('Control');
    await page.keyboard.press('k');
    await page.keyboard.up('Control');
    await page.waitForSelector(palette, { visible: true });
  };

  await page.setViewport({ width: 320, height: 740 });
  await page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`, { waitUntil: 'networkidle2' });
  const trigger = '.tool-topbar .command-toggle';
  await page.waitForSelector(trigger, { visible: true });
  await page.click(trigger);
  assert.equal(await page.$eval(search, (input) => document.activeElement === input), true);
  assert.equal(await page.$eval('#main-content', (main) => main.inert), true);
  await query('SHA-256');
  await expectOption('tool:hash');
  await query('.pcapng');
  await expectOption('tool:pcap');
  await query('凯撒');
  await expectOption('tool:codec');
  await page.$eval(search, (input) => input.dispatchEvent(new KeyboardEvent('keydown', {
    key: 'Enter', isComposing: true, bubbles: true, cancelable: true,
  })));
  await expectOption('tool:codec');
  await page.keyboard.press('Tab');
  assert.equal(await page.$eval('.command-panel .modal-close-button', (button) => document.activeElement === button), true);
  await page.keyboard.press('Tab');
  assert.equal(await page.$eval(search, (input) => document.activeElement === input), true);
  await page.keyboard.press('Escape');
  await page.waitForSelector(palette, { hidden: true });
  assert.equal(await page.$eval(trigger, (button) => document.activeElement === button), true);

  await openWithShortcut();
  assert.equal(await page.$eval(search, (input) => input.value), '');
  await query('zzzz-no-such-tool');
  await page.waitForSelector('.command-empty[role="status"]', { visible: true });
  await query('strings');
  await expectOption('tool:binary');
  await query('JSON minify');
  await expectOption('tool:json');
  await query('theme');
  const options = await page.$$eval(`${palette} [role=option]`, (items) => items.map((item) => item.id));
  assert(options.length > 1);
  await page.keyboard.press('ArrowDown');
  assert.equal(await activeOptionId(), options[1]);
  await page.keyboard.press('ArrowUp');
  assert.equal(await activeOptionId(), options[0]);
  await query('SHA-256');
  await page.keyboard.press('Enter');
  await page.waitForSelector('[data-tool-id="hash"]:not([hidden])');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'main-content');

  await openWithShortcut();
  await query('pin');
  await expectOption('action:favorite');
  await page.keyboard.press('Enter');
  await page.click('.top-menu-toggle');
  await page.waitForSelector('.favorite-tool-item', { visible: true });
  await page.type('.tool-search input', 'SHA-256');
  assert.equal(await page.$eval('.favorite-tool-item', (item) => item.getAttribute('aria-current')), 'page');
  assert.equal(await page.$('.nav-empty'), null);
  await page.locator('.workbench-shell:not(.sidebar-collapsed) .sidebar-toggle').click();
  await page.waitForSelector('.workbench-shell.sidebar-collapsed');

  await page.setViewport({ width: 1280, height: 640 });
  const star = '.favorite-toggle';
  await page.waitForSelector(star, { visible: true });
  assert.equal(await page.$eval(star, (button) => button.getAttribute('aria-pressed')), 'true');
  await page.click(star);
  assert.equal(await page.$eval(star, (button) => button.getAttribute('aria-pressed')), 'false');

  const savedDirectory = await page.evaluateOnNewDocument(() => {
    localStorage.setItem('forensicspp:app.favoriteTools', JSON.stringify(['strings', 'hash', 'binary', 'hash', 'pcap']));
    localStorage.setItem('forensicspp:app.sidebarCollapsed', JSON.stringify(false));
  });
  await page.goto(base + '/?lang=en', { waitUntil: 'networkidle2' });
  await page.removeScriptToEvaluateOnNewDocument(savedDirectory.identifier);
  await page.waitForSelector('.favorite-tool-section a');
  assert.deepEqual(await page.$$eval('.favorite-tool-section a', (links) =>
    links.map((link) => link.dataset.toolNavId)), ['binary', 'hash', 'pcap']);
  const directorySearch = '.tool-search input';
  await page.type(directorySearch, 'HTTP');
  assert.deepEqual(await page.$$eval('.tool-nav a', (links) =>
    links.map((link) => [link.dataset.toolNavId, link.getAttribute('href')])),
    [['http', '/tools/http/?lang=en'], ['pcap', '/tools/pcap-analyzer/?lang=en']]);
  await page.$eval(directorySearch, (input) => input.dispatchEvent(new KeyboardEvent('keydown', {
    key: 'Enter', isComposing: true, bubbles: true, cancelable: true,
  })));
  assert.equal(new URL(page.url()).pathname, '/');
  await page.keyboard.press('ArrowDown');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.toolNavId), 'http');
  await page.focus(directorySearch);
  await page.keyboard.press('Enter');
  await page.waitForSelector('[data-tool-id="http"]:not([hidden])');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'main-content');
  const historyLength = await page.evaluate(() => history.length);
  await page.click('.tool-nav a[data-tool-nav-id="http"]');
  assert.equal(await page.evaluate(() => history.length), historyLength);
  await page.goBack();
  await page.waitForSelector('[data-tool-id="home"]:not([hidden])');
  await page.goForward();
  await page.waitForSelector('[data-tool-id="http"]:not([hidden])');
  await page.focus(directorySearch);
  await page.keyboard.press('Escape');
  assert.equal(await page.$eval(directorySearch, (input) => input.value), '');

  const storageKey = 'forensicspp:smoke-navigation';
  await page.evaluate((key) => localStorage.setItem(key, 'keep'), storageKey);
  await openWithShortcut();
  await query('Clear Workspace');
  await expectOption('action:clear');
  await page.keyboard.press('Enter');
  await page.waitForSelector('.settings-danger-line button', { visible: true });
  assert.equal(await page.$eval('.settings-danger-line button', (button) => button.textContent.trim()), 'Clear Local Cache');
  assert.equal(await page.evaluate((key) => localStorage.getItem(key), storageKey), 'keep');
  await page.click('.settings-danger-line button');
  await page.waitForSelector('.settings-clear-confirm');
  assert.equal(await page.evaluate((key) => localStorage.getItem(key), storageKey), 'keep');
  await page.keyboard.press('Escape');
  await page.waitForSelector('.settings-danger-line button', { hidden: true });
  await page.evaluate((key) => localStorage.removeItem(key), storageKey);

  await page.goto(base + '/', { waitUntil: 'networkidle2' });
  await page.type('.home-tool-search input', 'Base32');
  assert.match(await page.$eval('.home-launcher-list.expanded .directory-item strong', (item) => item.textContent.trim()), /Codec/);
  await verifyHomeTextActions(page, () => page.goto(base + '/'));
  console.log('Verified tool discovery, keyboard navigation, favorites, and clear-workspace confirmation');
}

async function verifyToolResultDetails(page, base) {
  const open = async (id) => {
    await page.goto(`${base}/tools/${TOOL_SLUG[id] || id}/`, { waitUntil: 'networkidle2' });
    return `[data-tool-id="${id}"]:not([hidden])`;
  };
  const setText = async (selector, value) => page.$eval(selector, (field, next) => {
    const prototype = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(prototype, 'value').set.call(field, next);
    field.dispatchEvent(new Event('input', { bubbles: true }));
  }, value);
  await page.setViewport({ width: 390, height: 844 });

  const baseConvert = await open('baseconvert');
  await setText(`${baseConvert} textarea`, '00 01');
  await page.waitForFunction((root) => {
    const values = [...document.querySelectorAll(root + ' .info-table td')].map((cell) => cell.textContent);
    return values.includes('00 01') && values.includes('01 00');
  }, {}, baseConvert);

  const uuid = await open('uuid');
  await setText(`${uuid} textarea`, '550e8400-e29b-41d4-a716-446655440000\n550e8400e29b41d4a716446655440000ff\ninvalid input');
  const uuidRows = await page.$$eval(`${uuid} .uuid-batch-list > li`, (rows) => rows.map((row) => ({
    value: row.querySelector('.uuid-batch-value').textContent.trim(),
    valid: row.dataset.uuidValid === 'true',
  })));
  assert.equal(uuidRows.length, 3);
  assert.equal(uuidRows[0].valid, true);
  assert(uuidRows.slice(1).every((row) => !row.valid));
  assert.equal(uuidRows[2].value, 'invalid input');

  const regex = await open('regex');
  const source = `${regex} textarea:not([readonly])`;
  const pattern = `${regex} .regex-pattern-field input`;
  await setText(source, 'a b');
  await setText(pattern, ' ');
  await page.waitForFunction((root) => document.querySelector(root + ' textarea[readonly]')?.value === 'a[REDACTED]b', {}, regex);
  await setText(pattern, '[');
  assert.equal(await page.$eval(`${regex} textarea[readonly]`, (field) => field.value), '');
  await page.waitForSelector(`${regex} [role=alert]`);

  const dir = await mkdtemp(resolve(tmpdir(), 'fpp-tool-result-'));
  try {
    const ioc = await open('ioc');
    const observation = '=2+2, "note" https://example.org/report.exe';
    await setText(`${ioc} textarea`, `${observation}\nhttps://example.net/other`);
    await clickLabel(page, ioc, 'Extract indicators');
    await page.waitForSelector(`${ioc} .ioc-simple-toolbar`);
    await setText(`${ioc} .ioc-simple-filters input.text-input`, 'report.exe');
    const downloads = await page.createCDPSession();
    try {
      await downloads.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: dir });
      await clickLabel(page, ioc, 'Export CSV');
      let csv;
      for (let attempt = 0; attempt < 40 && !csv; attempt++) {
        const filename = (await readdir(dir)).find((name) => name.endsWith('.csv'));
        if (filename) csv = await readFile(resolve(dir, filename), 'utf8');
        else await new Promise((resolve) => setTimeout(resolve, 100));
      }
      assert(csv, 'the filtered IOC CSV must download');
      assert.match(csv, /count,severity,risk,context/);
      assert.match(csv, /high,risky download extension/);
      assert(csv.includes(`"'=2+2, ""note"" https://example.org/report.exe"`), 'IOC context must be an escaped literal cell');
      assert(!csv.includes('example.net'), 'the download must exclude indicators hidden by the filter');
    } finally {
      await downloads.send('Page.setDownloadBehavior', { behavior: 'default' });
      await downloads.detach();
    }

    const chinese = await open('chinese');
    const chinesePath = resolve(dir, 'traditional.txt');
    await writeFile(chinesePath, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('頭髮與發展', 'utf16le')]));
    await (await page.waitForSelector(`${chinese} input[type=file]`)).uploadFile(chinesePath);
    await page.waitForFunction((root) => document.querySelector(root + ' textarea:not([readonly])')?.value === '頭髮與發展', {}, chinese);
    await clickLabel(page, chinese, 'Traditional → Simplified');
    await page.waitForFunction((root) => document.querySelector(root + ' textarea[readonly]')?.value === '头发与发展', {}, chinese);

    const plist = await open('plist');
    const plistPath = resolve(dir, 'settings.plist');
    await writeFile(plistPath, '<?xml version="1.0" encoding="UTF-16"?><plist version="1.0"><dict><key>Nested</key><dict><key>Name</key><string>Example device</string></dict></dict></plist>', { encoding: 'utf16le' });
    const plistBytes = await readFile(plistPath);
    await writeFile(plistPath, Buffer.concat([Buffer.from([0xff, 0xfe]), plistBytes]));
    await (await page.waitForSelector(`${plist} input[type=file]`)).uploadFile(plistPath);
    await page.waitForSelector(`${plist} .plist-entry-action`, { visible: true });
    assert(await page.$eval(`${plist} .browser-data-panel .table-scroll`, (table) => table.scrollWidth <= table.clientWidth + 1),
      'the key, type, and value columns must fit together on mobile');
    await setText(`${plist} .browser-toolbar input`, 'Nested');
    await page.click(`${plist} .plist-entry-action`);
    assert.match(await page.$eval(`${plist} .browser-data-panel`, (panel) => panel.innerText), /Example device/);

    const bulk = await open('bulk');
    const textPath = resolve(dir, 'observations.log');
    await writeFile(textPath, Array.from({ length: 133 }, (_, index) => `https://example.org/case/${index}\n`).join(''));
    await (await page.waitForSelector(`${bulk} input[type=file]`)).uploadFile(textPath);
    await page.waitForSelector(`${bulk} table.data-table tbody tr`);
    assert.equal(await page.$$eval(`${bulk} table.data-table tbody tr`, (rows) => rows.length), 100);
    assert.match(await page.$eval(`${bulk} .bulk-results-table td:first-child`, (cell) => cell.textContent), /example\.org/);
    await clickLabel(page, bulk, 'Next');
    assert.match(await page.$eval(`${bulk} .button-row [role=status]`, (label) => label.textContent), /^101–/);
    await setText(`${bulk} .bulk-result-filters input.text-input`, 'unmatched fixture');
    await page.waitForFunction((root) => [...document.querySelectorAll(root + ' .empty-state')].some((item) => item.textContent === 'No matching entries'), {}, bulk);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  console.log('Verified byte order, invalid UUID rows, regex output invalidation, filtered IOC CSV, UTF-16 Chinese text and Plist imports, and bulk result pagination.');
}

async function verifyAnalysisVisuals(page, base) {
  const dir = await mkdtemp(resolve(tmpdir(), 'fpp-visual-results-'));
  let fixtureIndex = 0;
  const sourceLabels = {
    pcap: '.pcap-loaded-source strong',
    firmware: '.firmware-source-panel .desktop-drop-zone strong',
    binary: '.binary-source-file strong',
  };
  const loadCapture = async (id, path, expectFailure = false) => {
    const root = `[data-tool-id="${id}"]:not([hidden])`;
    const name = `${++fixtureIndex}-${basename(path)}`;
    const source = resolve(dir, name);
    await copyFile(path, source);
    await page.goto(`${base}/tools/${TOOL_SLUG[id] || id}/`, { waitUntil: 'networkidle2' });
    const input = await page.waitForSelector(`${root} input[type=file]`);
    await input.uploadFile(source);
    if (!expectFailure) await page.waitForFunction((selector, name) =>
      document.querySelector(selector)?.textContent === name, {}, `${root} ${sourceLabels[id]}`, name);
    return root;
  };

  // Compare the actual rendered color properties, including CSS color-mix output.
  const contrast = (foreground, background) => {
    const context = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    const luminance = (color) => {
      context.clearRect(0, 0, 1, 1);
      context.fillStyle = color;
      context.fillRect(0, 0, 1, 1);
      const [red, green, blue] = Array.from(context.getImageData(0, 0, 1, 1).data).map((value) => {
        const channel = value / 255;
        return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
      });
      return red * 0.2126 + green * 0.7152 + blue * 0.0722;
    };
    const a = luminance(foreground);
    const b = luminance(background);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  };
  const colorContrast = async (front, property, back = front) => {
    const colors = await page.evaluate((front, property, back) => [
      getComputedStyle(document.querySelector(front))[property],
      getComputedStyle(document.querySelector(back)).backgroundColor,
    ], front, property, back);
    return page.evaluate(contrast, ...colors);
  };

  const records = [[4, 400], [0, 100], [3, 300], [1, 200]].flatMap(([millis, bytes]) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(1719795600, 0);
    header.writeUInt32LE(millis * 1000, 4);
    header.writeUInt32LE(bytes, 8);
    header.writeUInt32LE(bytes, 12);
    const frame = Buffer.alloc(bytes);
    frame.writeUInt16BE(0x0806, 12);
    return [header, frame];
  });
  const capture = resolve(dir, 'out-of-order.pcap');
  const invalidCapture = resolve(dir, 'invalid.pcap');
  const entropyData = resolve(dir, 'entropy-blocks.bin');
  const block = 1024 * 1024;
  const entropyBytes = Buffer.alloc(block * 3);
  for (let offset = 0; offset < block; offset += 1) entropyBytes[block + offset] = offset % 256;

  const preferences = await page.evaluate(() => {
    const keys = ['forensicspp:app.themeMode', 'forensicspp:app.themeColor'];
    return keys.map((key) => [key, localStorage.getItem(key)]);
  });
  let themeScript;
  try {
    await writeFile(capture, Buffer.concat([Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex'), ...records]));
    await writeFile(invalidCapture, 'Invalid capture fixture');
    await writeFile(entropyData, entropyBytes);
    for (const theme of ['light', 'dark']) {
      if (themeScript) await page.removeScriptToEvaluateOnNewDocument(themeScript.identifier);
      themeScript = await page.evaluateOnNewDocument((mode) => {
        if (window.top !== window) return;
        localStorage.setItem('forensicspp:app.themeMode', JSON.stringify(mode));
        localStorage.setItem('forensicspp:app.themeColor', JSON.stringify('#FFFFFF'));
      }, theme);
      for (const width of [390, 1280]) {
        await page.setViewport({ width, height: 844 });
        const pcap = await loadCapture('pcap', capture);
        const plot = `${pcap} .pcap-traffic-chart`;
        const bar = `${plot} .pcap-chart-bar`;
        await page.waitForSelector(bar, { visible: true });
        assert.equal(await page.$eval('html', (element) => element.dataset.themeMode), theme);
        const heights = await page.$$eval(bar, (bars) => bars.map((bar) => Math.round(bar.getBoundingClientRect().height)));
        assert.equal(heights.length, 4);
        assert(heights[0] > 0 && heights.every((height, index) => index === 0 || height > heights[index - 1]));
        assert(await colorContrast(bar, 'fill', plot) >= 3, 'traffic bars must contrast with the panel');
        assert.deepEqual(await page.$$eval(`${plot} time`, (labels) => labels.map((label) => label.dateTime)), [
          '2024-07-01T01:00:00.000Z', '2024-07-01T01:00:00.004Z',
        ]);
        assert.equal(await page.$eval(`${pcap} .pcap-simple-summary > span:nth-child(3) strong`, (cell) => cell.textContent), '0.004 s');
        assert(await page.$$eval(`${pcap} .pcap-simple-stat-grid > section > .table-scroll`, (tables) =>
          tables.length === 2 && tables.every((table) => table.scrollWidth <= table.clientWidth + 1)));
        assert.match(await page.$eval(`${pcap} .pcap-service-overview`, section => section.textContent), /does not establish any service ports/);
        await clickLabel(page, `${pcap} .pcap-simple-tabs`, 'Packet List (4)');
        const protocolBadge = `${pcap} .pcap-proto-badge`;
        const filter = `${pcap} .pcap-protocol-chip`;
        await page.waitForSelector(protocolBadge);
        assert(await colorContrast(protocolBadge, 'color') >= 4.5, 'protocol text must be readable');
        const inactive = await page.$eval(filter, (chip) => getComputedStyle(chip).backgroundColor);
        await page.click(filter);
        assert.equal(await page.$eval(filter, (chip) => chip.getAttribute('aria-pressed')), 'true');
        assert.notEqual(await page.$eval(filter, (chip) => getComputedStyle(chip).backgroundColor), inactive);
        assert.notEqual(await page.$eval(`${pcap} .pcap-packet-table .selected-row > td`, (cell) => getComputedStyle(cell).boxShadow), 'none');

        for (const id of ['firmware', 'binary']) {
          const tool = await loadCapture(id, entropyData);
          if (id === 'binary') {
            await page.waitForSelector(`${tool} .binary-page-tabs`);
            await clickLabel(page, `${tool} .binary-page-tabs`, 'Entropy');
            await clickLabel(page, `${tool} .binary-entropy-panel`, 'Analyze entropy');
          }
          const chart = `${tool} .firmware-entropy-chart`;
          const high = `${chart} button[data-entropy-kind="very-high"]`;
          await page.waitForSelector(high, { visible: true });
          const entropyState = await page.$eval(chart, (chart) => {
            const bars = [...chart.querySelectorAll('button')];
            const edge = chart.getBoundingClientRect().right;
            return {
              count: bars.length,
              colors: new Set(bars.map((bar) => getComputedStyle(bar).backgroundColor)).size,
              clipped: bars.some((bar) => bar.getBoundingClientRect().right > edge),
              firstHeight: bars[0].getBoundingClientRect().height,
              maximumHeight: Math.max(...bars.map((bar) => bar.getBoundingClientRect().height)),
            };
          });
          assert(entropyState.count <= 80 && entropyState.colors > 1 && !entropyState.clipped);
          assert(entropyState.firstHeight > 0 && entropyState.maximumHeight > entropyState.firstHeight * 5);
          assert(await colorContrast(high, 'backgroundColor', chart) >= 3);
          const fill = await page.$eval(high, (bar) => getComputedStyle(bar).backgroundColor);
          await page.hover(high);
          assert.equal(await page.$eval(high, (bar) => getComputedStyle(bar).backgroundColor), fill);
          if (id === 'binary') {
            await page.click(high);
            const jumpTo = `${tool} .binary-hex-panel input[placeholder="0 or 0x100"]`;
            await page.waitForSelector(jumpTo);
            assert.equal(await page.$eval(jumpTo, (input) => Number(input.value)), block);
          }
        }
        if (width === 390) {
          await loadCapture('pcap', invalidCapture, true);
          const badge = `${pcap} .analysis-notice[data-severity="danger"] .analysis-severity`;
          await page.waitForSelector(badge, { visible: true });
          assert(await colorContrast(badge, 'color') >= 4.5, 'analysis error text must be readable');
        }
      }
    }
  } finally {
    if (themeScript) await page.removeScriptToEvaluateOnNewDocument(themeScript.identifier);
    await page.evaluate((preferences) => {
      for (const [key, value] of preferences) {
        if (value === null) localStorage.removeItem(key);
        else localStorage.setItem(key, value);
      }
    }, preferences);
    await rm(dir, { recursive: true, force: true });
  }
  console.log('Analysis visuals passed: traffic timing and height, protocol contrast and filter selection, firmware and binary entropy colors and geometry in both themes at desktop and phone widths.');
}

async function verifyCoverageAndCaseCapacity(browser, base) {
  const context = await browser.createBrowserContext();
  const page = await prepareSmokePage(context);
  const dir = await mkdtemp(resolve(tmpdir(), 'fpp-analysis-scope-'));
  const path = resolve(dir, 'partial.pcap');
  const fileHeader = Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex');
  const goodHeader = Buffer.alloc(16);
  goodHeader.writeUInt32LE(1719795600, 0);
  goodHeader.writeUInt32LE(64, 8);
  goodHeader.writeUInt32LE(64, 12);
  const frame = Buffer.alloc(64);
  frame.writeUInt16BE(0x0806, 12);
  const badHeader = Buffer.alloc(16);
  badHeader.writeUInt32LE(128, 8);
  await writeFile(path, Buffer.concat([fileHeader, goodHeader, frame, badHeader, Buffer.alloc(4)]));

  const reporter = '.reporter-panel';
  const scope = '.analysis-scope-panel';
  const root = '[data-tool-id="pcap"]:not([hidden])';
  const assertReportLimit = () => page.waitForFunction(
    () => document.querySelector('.reporter-header-stats')?.textContent.trim().startsWith('250 '),
  );
  const download = async () => page.evaluate(() => window.analysisScopeTestDownload.then((blob) => blob.arrayBuffer())
    .then((buffer) => Array.from(new Uint8Array(buffer))));
  const findOldest = async () => {
    await page.type(`${reporter} input[aria-label="Search report items"]`, 'retained original note');
    await page.waitForFunction(() => document.querySelector('.reporter-note-card')?.textContent.includes('retained original note'));
    assert.equal(await page.$$eval(`${reporter} .reporter-note-card`, (notes) => notes.length), 1);
  };

  try {
    const seed = await page.evaluateOnNewDocument(() => {
      const notes = Array.from({ length: 249 }, (_, index) => ({
        id: `seed-${index}`,
        title: index === 248 ? 'retained original note' : `sample note ${index}`,
        tool: 'Seed',
        content: 'Standalone test note with original context. '.repeat(16),
        createdAt: '2026-12-02T00:00:00.000Z',
      }));
      localStorage.setItem('forensicspp:report.notes', JSON.stringify(notes));
    });
    await page.setViewport({ width: 320, height: 844 });
    await page.goto(`${base}/tools/${TOOL_SLUG.pcap}/`, { waitUntil: 'networkidle2' });
    await page.removeScriptToEvaluateOnNewDocument(seed.identifier);
    await page.evaluate(() => {
      const createObjectURL = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => {
        window.analysisScopeTestDownload = Promise.resolve(blob);
        return createObjectURL(blob);
      };
    });
    const chooseFile = async () => (await page.waitForSelector(`${root} input[type=file]`)).uploadFile(path);
    await chooseFile();
    await page.waitForSelector(scope, { visible: true });
    await page.click(`${scope} summary`);
    assert.match(await page.$eval(scope, (panel) => panel.innerText), /Partial analysis[\s\S]*104 B \/ 124 B[\s\S]*partial\.pcap/);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
    await clickLabel(page, scope, 'Export analysis summary JSON');
    const summary = JSON.parse(strFromU8(Uint8Array.from(await download())));
    assert.deepEqual(summary.coverage, { status: 'partial', bytesProcessed: 104, totalBytes: 124 });
    assert(summary.limitations.some((item) => item.code === 'PCAP_INVALID_RECORD'));

    await page.click('.report-add-toggle');
    await assertReportLimit();
    assert.match(await page.$eval('.reporter-detail-panel', (panel) => panel.innerText), /Partial analysis/);
    await clickLabel(page, '.reporter-note-pages', 'Next');
    assert.match(await page.$eval('.reporter-note-pages [role="status"]', (label) => label.textContent), /^26–50/);
    await findOldest();
    const widths = process.env.CASE_REPEAT ? [...Array(10).fill(320), 390, 1280] : [320];
    const session = await page.createCDPSession();
    const sha256 = createHash('sha256').update(await readFile(path)).digest('hex');
    for (const [index, width] of widths.entries()) {
      await page.setViewport({ width, height: 844 });
      const folder = await mkdtemp(resolve(dir, 'download-'));
      await session.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: folder });
      await page.locator(`${reporter} button[aria-label="Export"]`).click();
      const selector = '.ant-dropdown:not(.ant-dropdown-hidden) .reporter-case-package-action';
      // Resolve the item again after popup placement/animation instead of retaining a DOM handle.
      await page.waitForFunction((selector) => {
        const element = document.querySelector(selector);
        if (!element) return false;
        const rect = element.getBoundingClientRect();
        return element.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
      }, {}, selector);
      await page.locator(selector).click();
      let filename;
      for (let attempt = 0; attempt < 100 && !filename; attempt++) {
        filename = (await readdir(folder)).find((name) => name.endsWith('.fppcase'));
        if (!filename) await new Promise((resolve) => setTimeout(resolve, 50));
      }
      assert(filename, 'Expected a completed case download');
      const downloaded = resolve(folder, filename);
      const entries = unzipSync(await readFile(downloaded));
      const notes = JSON.parse(strFromU8(entries['notes.json']));
      assert.equal(notes.length, 250);
      assert.equal(JSON.parse(strFromU8(entries['timeline.json'])).length, 250);
      assert.equal(notes.at(-1).id, 'seed-248');
      assert.deepEqual(notes[0].coverage, summary.coverage);
      assert.equal(notes[0].evidenceFiles[0].sha256, sha256);
      assert.match(strFromU8(entries['reports/report.md']), /PCAP_INVALID_RECORD/);
      if (index === widths.length - 1) {
        const fresh = await browser.createBrowserContext();
        try {
          const target = await prepareSmokePage(fresh);
          await target.goto(base + '/');
          await target.waitForSelector('.home-command-box');
          await target.keyboard.down('Control');
          await target.keyboard.press('k');
          await target.keyboard.up('Control');
          await target.type('.command-search', 'case report');
          await target.keyboard.press('Enter');
          await target.waitForSelector(`${reporter} .reporter-header-stats`, { visible: true });
          assert.match(await target.$eval('.reporter-header-stats', el => el.textContent), /^0 /);
          await (await target.waitForSelector('.reporter-toolbar input[type=file]')).uploadFile(downloaded);
          await target.locator('.ant-modal-confirm .ant-btn-primary').click();
          await target.waitForSelector('.ant-modal-confirm', { hidden: true });
          await target.waitForFunction(() => document.querySelector('.reporter-header-stats')?.textContent.startsWith('250 '));
          assert.match(await target.$eval('.reporter-detail-panel', el => el.innerText), /Partial analysis/);
          await target.type(reporter + ' input[aria-label="Search report items"]', 'retained original note');
          await target.waitForFunction(() => document.querySelector('.reporter-note-card')?.textContent.includes('retained original note'));
          await clickLabel(target, '.reporter-tabs', 'Integrity / Timeline');
          await target.waitForFunction((hash) => document.querySelector('.reporter-evidence-table')?.textContent.includes(hash), {}, sha256);
          const timeline = '.reporter-timeline-box';
          assert.equal(await target.$$eval(timeline + ' .reporter-timeline-row', rows => rows.length), 100);
          await clickLabel(target, timeline, 'Next');
          await clickLabel(target, timeline, 'Next');
          await target.waitForFunction(selector => document.querySelector(selector + ' [role="status"]')?.textContent === '201–250 / 250', {}, timeline);
          assert.equal(await target.$$eval(timeline + ' .reporter-timeline-row', rows => rows.length), 50);
        } finally { await fresh.close(); }
      }
      console.log('Verified downloaded case', index + 1, width, notes.length, sha256);
    }

    await page.click(`${reporter} .ant-modal-close`);
    await chooseFile();
    await page.waitForSelector(scope, { visible: true });
    await page.click('.report-add-toggle');
    await assertReportLimit();
    assert.match(await page.$eval(reporter, (panel) => panel.innerText), /250-item limit/);
    await findOldest();
    await page.waitForFunction(() => {
      if (localStorage.getItem('forensicspp:report.notes:indexed') !== '1') return false;
      return new Promise((resolve) => {
        const open = indexedDB.open('forensicspp-workspaces', 1);
        open.onerror = () => resolve(false);
        open.onsuccess = () => {
          const database = open.result;
          const transaction = database.transaction('tool-sessions', 'readonly');
          const request = transaction.objectStore('tool-sessions').get('app-state:forensicspp:report.notes');
          request.onsuccess = () => resolve(request.result?.value?.value?.length === 250);
          request.onerror = () => resolve(false);
          transaction.oncomplete = () => database.close();
          transaction.onabort = () => database.close();
        };
      });
    }, { polling: 100 });
    await page.reload({ waitUntil: 'networkidle2' });
    await page.click('.report-add-toggle');
    await assertReportLimit();
    await findOldest();
  } finally {
    await context.close();
    await rm(dir, { recursive: true, force: true });
  }
  console.log('Verified partial capture coverage, analysis summary export, and preserving all 250 case notes at capacity.');
}

async function verifyClipboardAndImage(page, base) {
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.setViewport({ width: 1440, height: 900 });
  await page.goto(base + '/', { waitUntil: 'networkidle2' });
  const png = await page.evaluate(async () => {
    const canvas = document.createElement('canvas'); canvas.width = 1024; canvas.height = 640;
    const context = canvas.getContext('2d'); context.fillStyle = '#4968aa'; context.fillRect(0, 0, 1024, 640);
    context.clearRect(150, 100, 500, 300);
    return Array.from(new Uint8Array(await (await new Promise((resolve) => canvas.toBlob(resolve))).arrayBuffer()));
  });
  const pasteFiles = (files) => page.evaluate((files) => {
    const transfer = new DataTransfer();
    files.forEach(({ name, bytes, type }) => transfer.items.add(new File([new Uint8Array(bytes)], name, { type })));
    document.body.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: transfer }));
  }, files);
  const imageRoot = '[data-tool-id="image"]:not([hidden])';
  const waitForImageSource = (name) => page.waitForFunction((root, name) => {
    const tool = document.querySelector(root);
    const source = tool?.querySelector('.image-source-file strong');
    return source?.textContent === name && tool.querySelector('.image-viewer-img')?.naturalWidth === 1024;
  }, {}, imageRoot, name);
  await pasteFiles([{ name: 'screenshot-native.png', bytes: png, type: 'image/png' }]);
  await waitForImageSource('screenshot-native.png');
  await clickLabel(page, imageRoot, '100%');
  assert.equal(await page.$eval('.image-viewer-img', (image) => Math.round(image.getBoundingClientRect().width) === image.naturalWidth), true, '100% must show native image pixels');
  await page.focus('.image-viewer-viewport');
  await page.keyboard.press('0');
  assert.equal(await page.$eval('.image-viewer-viewport', (view) => view.querySelector('img').getBoundingClientRect().width <= view.clientWidth + 1), true, 'fit must contain the full image');
  await clickLabel(page, imageRoot, 'Expand');
  await page.waitForSelector('.image-lightbox-modal');
  await page.waitForFunction(() => document.querySelector('.image-lightbox-modal')?.contains(document.activeElement));
  await page.keyboard.press('Escape');
  await page.waitForSelector('.image-lightbox-modal', { hidden: true });
  assert.equal(await page.evaluate(() => document.activeElement?.textContent.trim()), 'Expand', 'closing preview restores keyboard focus');
  await page.screenshot({ path: 'tmp/ui-image-overview-desktop.png', fullPage: true });
  await page.setViewport({ width: 390, height: 844 });
  await page.screenshot({ path: 'tmp/ui-image-overview-mobile.png', fullPage: true });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), true);
  await page.setViewport({ width: 1440, height: 900 });
  await clickLabel(page, imageRoot, 'Structure');
  await page.waitForSelector('.image-metadata-controls input');
  await page.type('.image-metadata-controls input', 'not-a-real-field');
  await page.waitForFunction(() => document.querySelector('.image-metadata')?.textContent.includes('No matching metadata'));
  await page.screenshot({ path: 'tmp/ui-image-metadata-search.png', fullPage: true });
  await mkdir('tmp/ui-downloads', { recursive: true });
  const metadataPath = resolve('tmp/ui-downloads/screenshot-native-metadata.json');
  await rm(metadataPath, { force: true });
  const downloads = await page.createCDPSession();
  await downloads.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: resolve('tmp/ui-downloads') });
  await clickLabel(page, imageRoot, 'Export all metadata');
  let exported;
  for (let attempt = 0; attempt < 30; attempt++) {
    try { exported = JSON.parse(await readFile(metadataPath, 'utf8')); break; } catch { await new Promise(resolve => setTimeout(resolve,100)); }
  }
  assert.equal(Boolean(exported && Object.keys(exported).length >= 5), true, 'metadata export must include every field even when the search has no matches');
  await downloads.detach();
  await clickLabel(page, imageRoot, 'Overview');
  await page.evaluate((bytes) => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { read: async () => [{ types: ['image/png', 'text/html'], getType: async () => new Blob([new Uint8Array(bytes)], { type: 'image/png' }) }] } }), png);
  await page.evaluate(() => document.querySelector('.image-source-panel').dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 500, clientY: 150 })));
  await page.waitForSelector('.clipboard-context-menu button');
  await page.click('.clipboard-context-menu button');
  await page.waitForFunction(root => document.querySelector(`${root} .image-source-file strong`)?.textContent.startsWith('clipboard-'), {}, imageRoot);
  await page.goto(base + '/tools/hash/', { waitUntil: 'networkidle2' });
  await pasteFiles([{ name: 'clipboard-first.txt', bytes: [65,66,67], type: 'text/plain' }, { name: 'clipboard-second.bin', bytes: [1,2,3], type: 'application/octet-stream' }]);
  await page.waitForFunction(() => document.querySelector('[data-tool-id="hash"]')?.textContent.includes('clipboard-first.txt') && document.querySelector('[data-tool-id="hash"]')?.textContent.includes('clipboard-second.bin'));
  await page.goto(base + '/', { waitUntil: 'networkidle2' });
  await pasteFiles([{ name: 'automatic-binary.bin', bytes: [0,1,2,3,65,66,67], type: 'application/octet-stream' }]);
  await page.waitForFunction(() => document.querySelector('[data-tool-id="binary"]:not([hidden]) .binary-source-file strong')?.textContent === 'automatic-binary.bin');
  await page.goto(base + '/tools/json/', { waitUntil: 'networkidle2' });
  await page.$eval('textarea:not([readonly])', (field) => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(field,JSON.stringify(Array.from({length:120},(_,i)=>({id:i,value:'long output row'})))); field.dispatchEvent(new Event('input',{bubbles:true})); });
  await clickLabel(page, '[data-tool-id="json"]', 'Process JSON');
  await page.waitForFunction(() => document.querySelector('[data-tool-id="json"] textarea[readonly]')?.value.length > 1000);
  assert.equal(await page.$$eval('[data-tool-id="json"] textarea', (fields) => fields.every(field => field.getBoundingClientRect().height >= 300)), true, 'both input and generated output must remain readable after processing');
  await clickLabel(page, '[data-tool-id="json"]', 'Clear');
  await page.waitForFunction(() => document.querySelector('[data-tool-id="json"] textarea')?.value === '' && document.querySelector('[data-tool-id="json"] textarea').getBoundingClientRect().height < 300);
  await page.goto(base + '/', { waitUntil: 'networkidle2' });
  const source = '.home-command-box textarea';
  await page.focus(source);
  await page.$eval(source, (field) => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, 'abc def'); field.dispatchEvent(new Event('input', { bubbles: true })); });
  await page.$eval(source, (field) => field.setSelectionRange(4,7));
  const intercepted = await page.$eval(source, (field) => { const data = new DataTransfer(); data.setData('text/plain','regular text'); const event = new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data }); field.dispatchEvent(event); return event.defaultPrevented; });
  assert.equal(intercepted, false, 'native text paste must not be intercepted');
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { read: async () => [{ types: ['text/plain'], getType: async () => new Blob(['pasted'], { type: 'text/plain' }) }] } }));
  await page.click('.tool-topbar .clipboard-paste-button');
  await page.waitForFunction(() => document.querySelector('.home-command-box textarea').value === 'abc pasted');
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { read: () => new Promise(resolve => { window.resolvePendingClipboard = resolve; }) },
  }));
  await page.click('.tool-topbar .clipboard-paste-button');
  await page.waitForFunction(() => Boolean(window.resolvePendingClipboard));
  const hasTopbarSettings = await page.$eval('.settings-toggle', button => button.checkVisibility());
  await page.locator(hasTopbarSettings ? '.settings-toggle' : '.sidebar-footer button[aria-label]').click();
  await page.waitForSelector('.settings-modal', { visible: true });
  await page.evaluate(async () => {
    window.resolvePendingClipboard([{ types: ['text/plain'], getType: async () => new Blob(['late clipboard text']) }]);
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  });
  assert.equal(await page.$eval(source, field => field.value), 'abc pasted');
  await page.locator('.settings-modal .ant-modal-close').click();
  await page.waitForSelector('.settings-modal', { hidden: true });
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { read: async () => { throw new DOMException('Denied', 'NotAllowedError'); } } }));
  await page.click('.tool-topbar .clipboard-paste-button');
  await page.waitForFunction(() => document.querySelector('.clipboard-notice')?.textContent.includes('Ctrl/Cmd+V'));
  await pasteFiles([{ name: 'clipboard-after-denial.png', bytes: png, type: 'image/png' }]);
  await waitForImageSource('clipboard-after-denial.png');
  assert.deepEqual(errors, [], 'clipboard and image workflows must not raise uncaught errors');
  console.log('Usability passed: native file paste, context-menu paste, multi-file import, text selection, permission fallback, image zoom and accessible preview.');
}
