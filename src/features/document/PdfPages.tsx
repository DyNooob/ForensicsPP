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

import React from "react";
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { AutoTextarea } from "../../components/AutoTextarea";
import { PageJump } from "../../components/PageJump";
import { AButton, ASelect } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import type { openPdfDocument } from "./pdf";

export const pdfZoomLevels = [0, 75, 100, 125, 150, 200] as const;
type PdfZoom = typeof pdfZoomLevels[number];
type PdfViewportAnchor = { x: number; y: number };
export type PdfPagePosition = { page: number; zoom: PdfZoom; anchor?: PdfViewportAnchor };
type LocalPdf = Awaited<ReturnType<typeof openPdfDocument>>;
const maxRasterPixels = 12 * 1024 * 1024;
const maxRasterSide = 8192;

const unit = (value: number) => Math.min(1, Math.max(0, value));

function pageAnchor(viewport: HTMLDivElement, canvas: HTMLCanvasElement): PdfViewportAnchor {
  const view = viewport.getBoundingClientRect();
  const image = canvas.getBoundingClientRect();
  const x = view.left + viewport.clientLeft;
  const y = view.top + viewport.clientTop;
  // Center the intersection when the entire page fits in one of the axes.
  const centerX = (Math.max(image.left, x) + Math.min(image.right, x + viewport.clientWidth)) / 2;
  const centerY = (Math.max(image.top, y) + Math.min(image.bottom, y + viewport.clientHeight)) / 2;
  return { x: unit((centerX - image.left) / image.width), y: unit((centerY - image.top) / image.height) };
}

function scrollToPageAnchor(viewport: HTMLDivElement, canvas: HTMLCanvasElement, anchor?: PdfViewportAnchor) {
  if (!anchor) {
    viewport.scrollTo({ left: 0, top: 0, behavior: "instant" });
    return;
  }
  const view = viewport.getBoundingClientRect();
  const image = canvas.getBoundingClientRect();
  viewport.scrollTo({
    left: viewport.scrollLeft + image.left - view.left - viewport.clientLeft + image.width * anchor.x - viewport.clientWidth / 2,
    top: viewport.scrollTop + image.top - view.top - viewport.clientTop + image.height * anchor.y - viewport.clientHeight / 2,
    behavior: "instant",
  });
}

export function PdfPages({ file, position, visible, onChange, t }: {
  file: File; position: PdfPagePosition; visible: boolean; onChange: (position: PdfPagePosition) => void; t: Translation;
}) {
  const [opened, setOpened] = React.useState<{ file: File; document: LocalPdf | null } | null>(null);
  const [width, setWidth] = React.useState(0);
  const [raster, setRaster] = React.useState<"loading" | "ready" | "failed">("loading");
  const [showText, setShowText] = React.useState(false);
  const [pageText, setPageText] = React.useState<{ page: number; text: string | null } | null>(null);
  const viewportRef = React.useRef<HTMLDivElement>(null);
  const canvasHost = React.useRef<HTMLDivElement>(null);
  const rasterCanvas = React.useRef<HTMLCanvasElement | null>(null);
  const observedScroll = React.useRef<{ left: number; top: number } | null>(null);
  const savedAnchor = React.useRef(position.anchor);
  savedAnchor.current = position.anchor;
  const textRegion = React.useRef<HTMLElement>(null);
  const textTrigger = React.useRef<HTMLElement>(null);
  const result = opened?.file === file ? opened : null;
  const document = result?.document ?? null;
  const pageCount = document?.pdf.numPages ?? 0;
  const page = Math.min(position.page, Math.max(0, pageCount - 1));
  const text = pageText?.page === page ? pageText : null;

  React.useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    void (async () => {
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        signal.throwIfAborted();
        const { openPdfDocument } = await import("./pdf");
        const document = await openPdfDocument(bytes, signal);
        if (signal.aborted) await document.close();
        else setOpened({ file, document });
      } catch {
        if (!signal.aborted) setOpened({ file, document: null });
      }
    })();
    return () => controller.abort();
  }, [file]);

  React.useLayoutEffect(() => {
    const viewport = viewportRef.current;
    if (!viewport) return;
    const measure = () => {
      // The viewer stays mounted while inspecting another result tab.
      if (viewport.clientWidth) setWidth(viewport.clientWidth);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(viewport);
    return () => observer.disconnect();
  }, [document]);

  React.useLayoutEffect(() => {
    const host = canvasHost.current;
    if (!document || !host || !width) return;
    const controller = new AbortController();
    const canvas = window.document.createElement("canvas");
    setRaster("loading");
    void (async () => {
      try {
        const pdfPage = await document.read(document.pdf.getPage(page + 1));
        controller.signal.throwIfAborted();
        const base = pdfPage.getViewport({ scale: 1 });
        if (!Number.isFinite(base.width * base.height) || base.width <= 0 || base.height <= 0) throw new Error("Invalid PDF page dimensions");
        const cssScale = Math.min(
          position.zoom ? position.zoom / 75 : Math.min(width, 1400) / base.width,
          16_384 / Math.max(base.width, base.height),
        );
        const rasterScale = Math.min(cssScale * Math.min(window.devicePixelRatio || 1, 2),
          maxRasterSide / Math.max(base.width, base.height), Math.sqrt(maxRasterPixels / (base.width * base.height)));
        const viewport = pdfPage.getViewport({ scale: rasterScale });
        canvas.width = Math.max(1, Math.floor(viewport.width));
        canvas.height = Math.max(1, Math.floor(viewport.height));
        canvas.style.width = `${Math.max(1, Math.round(base.width * cssScale))}px`;
        canvas.style.height = `${Math.max(1, Math.round(base.height * cssScale))}px`;
        const task = pdfPage.render({ canvas, viewport, background: "#fff" });
        const cancel = () => task.cancel();
        controller.signal.addEventListener("abort", cancel, { once: true });
        try {
          await document.read(task.promise);
        } finally {
          controller.signal.removeEventListener("abort", cancel);
        }
        controller.signal.throwIfAborted();
        host.replaceChildren(canvas);
        rasterCanvas.current = canvas;
        setRaster("ready");
      } catch {
        if (!controller.signal.aborted) setRaster("failed");
      }
    })();
    return () => {
      controller.abort();
      if (rasterCanvas.current === canvas) rasterCanvas.current = null;
      canvas.remove();
      canvas.width = canvas.height = 0;
    };
  }, [document, page, position.zoom, width]);

  React.useLayoutEffect(() => {
    const viewport = viewportRef.current;
    const canvas = rasterCanvas.current;
    if (!visible || raster !== "ready" || !viewport?.clientWidth || !canvas) return;
    scrollToPageAnchor(viewport, canvas, savedAnchor.current);
    observedScroll.current = { left: viewport.scrollLeft, top: viewport.scrollTop };
  }, [visible, raster, document, page]);
  React.useLayoutEffect(() => {
    if (showText) textRegion.current?.focus();
  }, [showText]);

  React.useEffect(() => {
    if (!document || !showText) return;
    let current = true;
    setPageText(null);
    void (async () => {
      try {
        const pdfPage = await document.read(document.pdf.getPage(page + 1));
        if (!current) return;
        const content = await document.read(pdfPage.getTextContent());
        const text = content.items.map(item => "str" in item ? item.str + (item.hasEOL ? "\n" : "") : "").join("").trim();
        if (current) setPageText({ page, text });
      } catch {
        if (current) setPageText({ page, text: null });
      }
    })();
    return () => { current = false; };
  }, [document, page, showText]);

  if (!result) return <p className="tool-storage-note" role="status">{t.documentPdfOpening}</p>;
  if (!document) return <p className="analysis-text-warn" role="alert">{t.documentPdfPreviewError}</p>;

  const changePage = (page: number) => onChange({ zoom: position.zoom, page });
  const changeZoom = (zoom: PdfZoom) => {
    const viewport = viewportRef.current;
    const canvas = rasterCanvas.current;
    if (position.zoom === zoom) return;
    const anchor = visible && viewport?.clientWidth && canvas ? pageAnchor(viewport, canvas) : position.anchor;
    onChange({ page, zoom, anchor });
  };
  const rememberScroll = (event: React.UIEvent<HTMLDivElement>) => {
    const viewport = event.currentTarget;
    const canvas = rasterCanvas.current;
    if (!visible || !canvas || !viewport.clientWidth || viewport.clientWidth !== width) return;
    const left = viewport.scrollLeft;
    const top = viewport.scrollTop;
    if (observedScroll.current?.left === left && observedScroll.current.top === top) return;
    observedScroll.current = { left, top };
    onChange({ page, zoom: position.zoom, anchor: pageAnchor(viewport, canvas) });
  };
  const pageLabel = t.documentPdfPage.replace("{page}", String(page + 1)).replace("{total}", String(pageCount));
  return <section className="document-pdf-pages" aria-label={t.documentPdfPages}>
    <div className="button-row compact-buttons document-pdf-controls">
      <AButton variant="outlined" className="document-pdf-step" disabled={page === 0} aria-label={t.previous} title={t.previous}
        icon={<LeftOutlined aria-hidden="true" />} onClick={() => changePage(page - 1)} />
      <PageJump t={t} page={page} pageCount={pageCount} scope={file} onPageChange={changePage} />
      <AButton variant="outlined" className="document-pdf-step" disabled={page + 1 >= pageCount} aria-label={t.next} title={t.next}
        icon={<RightOutlined aria-hidden="true" />} onClick={() => changePage(page + 1)} />
      <ASelect className="document-pdf-zoom" aria-label={t.documentPdfZoom} value={position.zoom}
        options={pdfZoomLevels.map(zoom => ({ value: zoom, label: zoom ? `${zoom}%` : t.documentPdfFitWidth }))}
        onChange={changeZoom} />
      <AButton variant="text" aria-pressed={showText} onClick={event => {
        textTrigger.current = event.currentTarget;
        setShowText(current => !current);
      }}>{t.documentPdfPageText}</AButton>
    </div>
    <p className="tool-storage-note document-pdf-position" role="status">{pageLabel}</p>
    <div className="document-pdf-viewport" ref={viewportRef} tabIndex={0} role="region" aria-label={pageLabel} onScroll={rememberScroll}>
      <div className="document-pdf-canvas" ref={canvasHost} aria-hidden="true" />
      {raster === "loading" && <p className="tool-storage-note" role="status">{t.documentPdfRendering}</p>}
      {raster === "failed" && <p className="analysis-text-warn" role="alert">{t.documentPdfPreviewError}</p>}
    </div>
    {showText && <section className="document-pdf-text" ref={textRegion} tabIndex={-1} aria-label={t.documentPdfPageText}
      onKeyDown={event => {
        if (event.key !== "Escape") return;
        event.stopPropagation();
        setShowText(false);
        textTrigger.current?.focus();
      }}>
      {!text ? <p className="tool-storage-note" role="status">{t.documentPdfReadingText}</p>
        : text.text === null ? <p className="analysis-text-warn" role="alert">{t.documentPdfTextError}</p>
        : !text.text ? <p className="tool-storage-note" role="status">{t.documentPdfNoText}</p>
        : <>
          <div className="button-row compact-buttons"><AButton variant="text" onClick={() => void copyText(text.text ?? "")}>{t.copy}</AButton></div>
          <AutoTextarea className="single-textarea document-pdf-page-text" readOnly value={text.text} aria-label={t.documentPdfPageText} />
        </>}
    </section>}
  </section>;
}
