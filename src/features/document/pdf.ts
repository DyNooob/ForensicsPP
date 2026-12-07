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

import pdfWorkerUrl from "./pdfjs.worker.ts?worker&url";
import { createDeferredOfflineWorker } from "../../core/runtime/offlineWorker";
import type { DocumentAnalysis, DocumentFinding, DocumentExtract } from "./analyzer";

function ensurePdfCompatibility() {
  const promiseConstructor = Promise as unknown as {
    try?: (callback: (...args: unknown[]) => unknown, ...args: unknown[]) => Promise<unknown>;
  };
  promiseConstructor.try ??= (callback, ...args) => new Promise((resolve, reject) => {
    try {
      resolve(callback(...args));
    } catch (error) {
      reject(error);
    }
  });
  const prototype = Uint8Array.prototype as Uint8Array & { toHex?: (this: Uint8Array) => string; toBase64?: (this: Uint8Array) => string };
  prototype.toHex ??= function toHex(this: Uint8Array) {
    return Array.from(this, (value) => value.toString(16).padStart(2, "0")).join("");
  };
  prototype.toBase64 ??= function toBase64(this: Uint8Array) {
    let binary = "";
    for (let offset = 0; offset < this.length; offset += 0x8000) binary += String.fromCharCode(...this.subarray(offset, offset + 0x8000));
    return btoa(binary);
  };
  const mapPrototype = Map.prototype as unknown as { getOrInsertComputed?: (this: Map<unknown, unknown>, key: unknown, callback: (key: unknown) => unknown) => unknown };
  mapPrototype.getOrInsertComputed ??= function getOrInsertComputed(this: Map<unknown, unknown>, key: unknown, callback: (key: unknown) => unknown) {
    if (this.has(key)) return this.get(key);
    const value = callback(key);
    this.set(key, value);
    return value;
  };
}

let pdfJsPromise: Promise<typeof import("pdfjs-dist")> | null = null;

function loadPdfJs() {
  ensurePdfCompatibility();
  pdfJsPromise ??= import("pdfjs-dist").then((pdfjs) => {
    if (typeof window === "undefined") {
      pdfjs.GlobalWorkerOptions.workerSrc = new URL(["..", "..", "..", "node_modules", "pdfjs-dist", "build", "pdf.worker.mjs"].join("/"), import.meta.url).href;
    } else if (!import.meta.env.VITE_PORTABLE_WORKERS) {
      pdfjs.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;
    }
    return pdfjs;
  }).catch((error: unknown) => {
    pdfJsPromise = null;
    throw error;
  });
  return pdfJsPromise;
}

async function rawSignals(bytes: Uint8Array, signal?: AbortSignal) {
  const tokens = new Map<string, [DocumentFinding["category"], string]>([
    ["OpenAction", ["action", "OpenAction"]], ["AA", ["action", "Additional actions"]], ["JavaScript", ["action", "JavaScript"]],
    ["Launch", ["action", "Launch action"]], ["EmbeddedFile", ["embedded", "Embedded file"]], ["AcroForm", ["structure", "AcroForm"]],
    ["XFA", ["structure", "XFA form"]], ["Encrypt", ["structure", "Encryption dictionary"]], ["ObjStm", ["structure", "Object stream"]],
  ]);
  const namePattern = new RegExp(String.raw`/(${[...tokens.keys()].join("|")})(?=[\x00\x09\x0A\x0C\x0D ()<>\[\]{}%/]|$)`, "g");
  const findings: DocumentFinding[] = [];
  const countByToken = new Map<string, number>();
  let revisions = 0;
  let encrypted = false;
  const chunkSize = 4 * 1024 * 1024;
  const decoder = new TextDecoder("latin1");
  for (let start = 0; start < bytes.byteLength; start += chunkSize) {
    signal?.throwIfAborted();
    // Read ahead for tokens and terminators spanning the buffer boundary.
    const raw = decoder.decode(bytes.subarray(start, start + chunkSize + 64));
    for (const match of raw.matchAll(namePattern)) {
      if (match.index >= chunkSize) break;
      const token = match[1];
      const count = countByToken.get(token) ?? 0;
      if (count >= 100) continue;
      countByToken.set(token, count + 1);
      const [category, label] = tokens.get(token)!;
      const offset = start + match.index;
      findings.push({ category, label, detail: `Token at byte offset ${offset}`, location: `offset ${offset}`,
        byteRange: { offset, length: match[0].length } });
      if (token === "Encrypt") encrypted = true;
    }
    for (const match of raw.matchAll(/%%EOF/g)) {
      if (match.index >= chunkSize) break;
      revisions += 1;
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
  return { findings, revisions: Math.max(1, revisions), encrypted };
}

export async function openPdfDocument(bytes: Uint8Array, signal?: AbortSignal) {
  signal?.throwIfAborted();
  const { getDocument, PDFWorker } = await loadPdfJs();
  signal?.throwIfAborted();
  const port = typeof window !== "undefined" && import.meta.env.VITE_PORTABLE_WORKERS
    ? await createDeferredOfflineWorker(pdfWorkerUrl, signal)
    : undefined;
  let worker: InstanceType<typeof PDFWorker> | undefined;
  let loading: ReturnType<typeof getDocument> | undefined;
  let closing: Promise<void> | undefined;
  let rejectAbort: (reason: unknown) => void;
  const aborted = new Promise<never>((_, reject) => { rejectAbort = reject; });
  const read = <T,>(pending: Promise<T>) => signal ? Promise.race([pending, aborted]) : pending;
  const close = () => {
    signal?.removeEventListener("abort", abort);
    return closing ??= (async () => {
      try {
        await loading?.destroy().catch(() => {});
      } finally {
        worker?.destroy();
        port?.terminate();
      }
    })();
  };
  const abort = () => {
    rejectAbort(signal?.reason);
    void close();
  };
  try {
    signal?.throwIfAborted();
    worker = port ? PDFWorker.create({ port }) : undefined;
    loading = getDocument({
      data: bytes, worker, useWorkerFetch: false, useWasm: false, enableXfa: false, verbosity: 0,
    });
    signal?.addEventListener("abort", abort, { once: true });
    const pdf = await read(loading.promise);
    signal?.throwIfAborted();
    return { pdf, read, close };
  } catch (error) {
    await close();
    throw error;
  }
}

export async function analyzePdf(bytes: Uint8Array, name: string, signal?: AbortSignal): Promise<DocumentAnalysis> {
  const structural = await rawSignals(bytes, signal);
  const { pdf, read, close } = await openPdfDocument(bytes.slice(), signal);
  try {
    const metadataResult = await read(pdf.getMetadata().catch(() => null));
    const info = (metadataResult?.info ?? {}) as Record<string, unknown>;
    const metadata = Object.entries(info).filter(([, value]) => value != null && String(value)).map(([key, value]) => [key, String(value)] as [string, string]);
    const attachments = await read(pdf.getAttachments().catch(() => null));
    const extracts: DocumentExtract[] = [];
    const findings = [...structural.findings];
    if (attachments) for (const [attachmentName, attachment] of attachments) {
      signal?.throwIfAborted();
      const resolved = attachment.content ?? await read(pdf.getAttachmentContent(attachmentName));
      if (!resolved) continue;
      const content = resolved instanceof Uint8Array ? resolved : new Uint8Array(resolved);
      extracts.push({ id: `pdf:${attachmentName}`, name: attachmentName, size: content.byteLength, kind: "PDF attachment", bytes: content, location: attachmentName });
      findings.push({ category: "embedded", label: "PDF attachment", detail: `${content.byteLength} bytes`, location: attachmentName });
    }
    const actions = await read(pdf.getJSActions().catch(() => null));
    if (actions && Object.keys(actions).length) findings.push({ category: "action", label: "Document JavaScript actions", detail: Object.keys(actions).join(", "), location: "PDF catalog" });
    const outline = await read(pdf.getOutline().catch(() => null));
    signal?.throwIfAborted();
    return {
      name, size: bytes.byteLength, kind: "PDF", subtype: `PDF ${info.PDFFormatVersion ?? ""}`.trim(), metadata, findings,
      entries: extracts.map((extract) => ({ name: extract.name, size: extract.size, kind: extract.kind })), extracts,
      pages: pdf.numPages, revisions: structural.revisions, encrypted: structural.encrypted, notes: outline?.length ? [`Outline entries: ${outline.length}`] : []
    };
  } finally {
    await close();
  }
}
