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
import { AButton } from "../ui";

type Point = { x: number; y: number };
type Anchor = { point: Point; offset?: Point };
export type ImageViewState = Point & { zoom: number; background: number };

const center = { x: 0.5, y: 0.5 };
const clamp = (value: number, min: number, max: number) => Math.max(min, Math.min(max, value));

function imagePoint(viewport: HTMLDivElement, image: HTMLImageElement, offset?: Point) {
  if (!image.offsetWidth || !image.offsetHeight) return center;
  return {
    x: clamp((viewport.scrollLeft + (offset?.x ?? viewport.clientWidth / 2) - image.offsetLeft) / image.offsetWidth, 0, 1),
    y: clamp((viewport.scrollTop + (offset?.y ?? viewport.clientHeight / 2) - image.offsetTop) / image.offsetHeight, 0, 1),
  };
}

function holdImagePoint(viewport: HTMLDivElement, image: HTMLImageElement, { point, offset }: Anchor) {
  viewport.scrollTo({
    left: image.offsetLeft + image.offsetWidth * point.x - (offset?.x ?? viewport.clientWidth / 2),
    top: image.offsetTop + image.offsetHeight * point.y - (offset?.y ?? viewport.clientHeight / 2),
  });
}

export function ImageViewer({ src, label, english, onExpand, large = false, initialView, onViewChange, action }: {
  src: string;
  label: string;
  english: boolean;
  onExpand?: (view: ImageViewState) => void;
  large?: boolean;
  initialView?: ImageViewState;
  onViewChange?: (view: ImageViewState) => void;
  action?: React.ReactNode;
}) {
  const [zoom, setZoom] = React.useState(initialView?.zoom ?? 0);
  const [background, setBackground] = React.useState(initialView?.background ?? 0);
  const [dimensions, setDimensions] = React.useState({ width: 0, height: 0 });
  const [pannable, setPannable] = React.useState(false);
  const [dragging, setDragging] = React.useState(false);
  const viewportRef = React.useRef<HTMLDivElement>(null);
  const imageRef = React.useRef<HTMLImageElement>(null);
  const pendingAnchor = React.useRef<Anchor | null>(initialView?.zoom ? { point: initialView } : null);
  const currentCenter = React.useRef<Point>(initialView ?? center);
  const lastSize = React.useRef({ width: 0, height: 0 });
  const drag = React.useRef<{ id: number; start: Point; scroll: Point } | null>(null);

  const captureView = React.useCallback((): ImageViewState => {
    const viewport = viewportRef.current;
    const image = imageRef.current;
    const point = viewport && image ? imagePoint(viewport, image) : center;
    return { ...point, zoom, background };
  }, [zoom, background]);

  const rememberView = React.useCallback(() => {
    if (!dimensions.width || !viewportRef.current?.clientWidth) return;
    const view = captureView();
    currentCenter.current = view;
    onViewChange?.(view);
  }, [captureView, dimensions.width, onViewChange]);

  React.useLayoutEffect(() => {
    const viewport = viewportRef.current;
    const image = imageRef.current;
    if (!viewport || !image || !dimensions.width) return;
    if (pendingAnchor.current && viewport.clientWidth) {
      holdImagePoint(viewport, image, pendingAnchor.current);
      pendingAnchor.current = null;
    }
    setPannable(viewport.scrollWidth > viewport.clientWidth || viewport.scrollHeight > viewport.clientHeight);
    rememberView();
  }, [zoom, dimensions.width, rememberView]);

  React.useLayoutEffect(() => {
    const viewport = viewportRef.current;
    const image = imageRef.current;
    if (!viewport || !image) return;
    const resize = new ResizeObserver(() => {
      const { clientWidth: width, clientHeight: height } = viewport;
      if (!width || !height) return;
      if (zoom && dimensions.width && (lastSize.current.width !== width || lastSize.current.height !== height)) {
        holdImagePoint(viewport, image, { point: currentCenter.current });
      }
      lastSize.current = { width, height };
      setPannable(viewport.scrollWidth > width || viewport.scrollHeight > height);
      rememberView();
    });
    resize.observe(viewport);
    return () => resize.disconnect();
  }, [zoom, dimensions.width, rememberView]);

  const changeZoom = React.useCallback((next: number, offset?: Point) => {
    const viewport = viewportRef.current;
    const image = imageRef.current;
    if (!viewport || !image || !dimensions.width || next === zoom) return;
    pendingAnchor.current = { point: imagePoint(viewport, image, offset), offset };
    setZoom(next);
  }, [dimensions.width, zoom]);

  const scaleBy = React.useCallback((factor: number, offset?: Point) => {
    const viewport = viewportRef.current;
    const image = imageRef.current;
    if (!viewport?.clientWidth || !viewport.clientHeight || !image || !dimensions.width || !dimensions.height) return;
    const fit = Math.min(1, viewport.clientWidth / dimensions.width, viewport.clientHeight / dimensions.height);
    const current = zoom || image.offsetWidth / dimensions.width;
    changeZoom(clamp(current * factor, Math.min(0.125, fit / 2), 8), offset);
  }, [changeZoom, dimensions, zoom]);

  React.useEffect(() => {
    const viewport = viewportRef.current;
    if (!viewport) return;
    const zoomAtPointer = (event: WheelEvent) => {
      if ((!event.ctrlKey && !event.metaKey) || !event.deltaY) return;
      event.preventDefault();
      const box = viewport.getBoundingClientRect();
      const units = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? viewport.clientHeight : 1;
      scaleBy(Math.exp(-clamp(event.deltaY * units, -160, 160) * 0.006), { x: event.clientX - box.left, y: event.clientY - box.top });
    };
    viewport.addEventListener("wheel", zoomAtPointer, { passive: false });
    return () => viewport.removeEventListener("wheel", zoomAtPointer);
  }, [scaleBy]);

  const endDrag = (event: React.PointerEvent<HTMLDivElement>) => {
    if (drag.current?.id !== event.pointerId) return;
    drag.current = null;
    setDragging(false);
    rememberView();
  };

  return <div className={`image-viewer ${large ? "image-viewer-large" : ""}`}>
    <div className="image-viewer-toolbar">
      <div className="button-row">
        <AButton size="small" variant={zoom === 0 ? "filled" : "text"} onClick={() => changeZoom(0)}>{english ? "Fit" : "适应窗口"}</AButton>
        <AButton size="small" variant={zoom === 1 ? "filled" : "text"} onClick={() => changeZoom(1)}>100%</AButton>
        <AButton size="small" aria-label={english ? "Zoom out" : "缩小"} onClick={() => scaleBy(1 / 1.5)}>−</AButton>
        <span className="image-zoom-label" role="status">{zoom ? `${Math.round(zoom * 100)}%` : (english ? "Fit" : "适应")}</span>
        <AButton size="small" aria-label={english ? "Zoom in" : "放大"} onClick={() => scaleBy(1.5)}>+</AButton>
      </div>
      <div className="button-row">
        <AButton size="small" onClick={() => setBackground((value) => (value + 1) % 3)} title={english ? "Change preview background" : "切换预览背景"}>
          {english ? ["Checkerboard", "Dark", "Light"][background] : ["透明棋盘", "深色背景", "浅色背景"][background]}
        </AButton>
        {onExpand && <AButton size="small" onClick={() => onExpand(captureView())}>{english ? "Expand" : "大图查看"}</AButton>}
        {action}
      </div>
    </div>
    <div className={`image-viewer-viewport image-background-${background}`} ref={viewportRef} tabIndex={0} role="region"
      data-pannable={pannable || undefined} data-dragging={dragging || undefined}
      aria-label={english ? "Image preview. Use arrows to pan, plus or minus to zoom, and zero to fit." : "图片预览。方向键移动，加减号缩放，0 恢复适应窗口。"}
      onBlur={rememberView}
      onScroll={event => {
        const { clientWidth, clientHeight } = event.currentTarget;
        if (lastSize.current.width === clientWidth && lastSize.current.height === clientHeight) rememberView();
      }}
      onKeyDown={event => {
        if (event.ctrlKey || event.metaKey || event.altKey) return;
        if (["+", "=", "-", "0"].includes(event.key)) {
          event.preventDefault();
          if (event.key === "0") changeZoom(0);
          else scaleBy(event.key === "-" ? 1 / 1.5 : 1.5);
        } else if (pannable && event.key.startsWith("Arrow")) {
          const distance = event.shiftKey ? 128 : 40;
          event.preventDefault();
          event.currentTarget.scrollBy({
            left: event.key === "ArrowLeft" ? -distance : event.key === "ArrowRight" ? distance : 0,
            top: event.key === "ArrowUp" ? -distance : event.key === "ArrowDown" ? distance : 0,
          });
          rememberView();
        }
      }}
      onPointerDown={event => {
        if (event.button !== 0 || event.pointerType !== "mouse" || !pannable || event.target === event.currentTarget) return;
        const viewport = event.currentTarget;
        event.preventDefault();
        viewport.focus({ preventScroll: true });
        viewport.setPointerCapture(event.pointerId);
        drag.current = { id: event.pointerId, start: { x: event.clientX, y: event.clientY },
          scroll: { x: viewport.scrollLeft, y: viewport.scrollTop } };
        setDragging(true);
      }}
      onPointerMove={event => {
        const current = drag.current;
        if (current?.id !== event.pointerId) return;
        event.currentTarget.scrollTo(current.scroll.x + current.start.x - event.clientX, current.scroll.y + current.start.y - event.clientY);
      }}
      onPointerUp={endDrag} onPointerCancel={endDrag} onLostPointerCapture={endDrag}>
      <div className={`image-viewer-canvas ${zoom ? "is-zoomed" : ""}`}>
        <img src={src} alt={label} className="image-viewer-img" ref={imageRef} draggable={false}
          onLoad={event => setDimensions({ width: event.currentTarget.naturalWidth, height: event.currentTarget.naturalHeight })}
          style={zoom && dimensions.width ? { width: dimensions.width * zoom, height: dimensions.height * zoom, maxWidth: "none", maxHeight: "none" } : undefined} />
      </div>
    </div>
    <div className="image-viewer-caption"><span>{dimensions.width} × {dimensions.height} px</span>
      <span>{english ? (pannable ? "Drag to pan · Ctrl/⌘ + wheel to zoom" : "Ctrl/⌘ + wheel to zoom")
        : (pannable ? "拖动查看 · Ctrl/⌘ + 滚轮缩放" : "Ctrl/⌘ + 滚轮缩放")}</span></div>
  </div>;
}
