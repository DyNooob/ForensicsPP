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
import { decodeAnimationFramePng, openAnimationDecoder } from "../../features/image/animationPreview";
import { downloadBlob } from "../../utils/files";
import { AButton } from "../ui";

type Preview = { blob: Blob; url: string; kind: "composited" | "patch" };

export function AnimationFramePreview({ file, endOffset, type, index, canCompose, buildPatch, filename, english }: {
  file: File;
  endOffset: number;
  type: "image/gif" | "image/webp";
  index: number;
  canCompose: boolean;
  buildPatch: () => Blob | null;
  filename: string;
  english: boolean;
}) {
  const decoder = React.useRef<ReturnType<typeof openAnimationDecoder>>(null);
  const [result, setResult] = React.useState<{ index: number; preview: Preview | null } | null>(null);
  React.useEffect(() => {
    if (!canCompose) return;
    const current = openAnimationDecoder(file.slice(0, endOffset), type);
    decoder.current = current;
    return () => {
      decoder.current = null;
      try { current?.close(); } catch { /* The decoder may already have closed after a decode error. */ }
    };
  }, [file, endOffset, type, canCompose]);

  React.useEffect(() => {
    let active = true;
    let url = "";
    const current = decoder.current;
    setResult(null);
    const run = async () => {
      let blob = current ? await decodeAnimationFramePng(current, index, () => active).catch(() => null) : null;
      if (!active) return;
      const kind = blob ? "composited" : "patch";
      blob ??= buildPatch();
      if (blob) url = URL.createObjectURL(blob);
      setResult({ index, preview: blob ? { blob, url, kind } : null });
    };
    void run();
    return () => {
      active = false;
      if (url) URL.revokeObjectURL(url);
      if (current && decoder.current === current) {
        try { current.reset(); } catch { decoder.current = null; }
      }
    };
  }, [index, buildPatch, file, endOffset, type, canCompose]);

  const current = result?.index === index ? result : null;
  const preview = current?.preview;
  if (!preview) return <div className="empty-state" role="status">{current
    ? (english ? "Frame preview unavailable." : "无法预览该帧。")
    : (english ? "Decoding the frame…" : "正在解码当前帧…")}</div>;
  const label = preview.kind === "composited"
    ? (english ? "Composited frame" : "合成后的整帧") : (english ? "Frame patch" : "帧更新区域");
  const extension = type === "image/gif" ? "gif" : "webp";
  return <div className={extension + "-frame-preview animation-frame-preview"} data-preview={preview.kind}>
    <div className={extension + "-frame-preview-image animation-frame-preview-image"}>
      <img src={preview.url} alt={label} onError={() => setResult(value => value?.preview?.url === preview.url ? { ...value, preview: null } : value)} />
    </div>
    <div className="button-row compact-buttons animation-frame-preview-actions">
      <span className="tool-storage-note">{label}</span>
      <AButton variant="outlined" onClick={() => downloadBlob(filename + (preview.kind === "patch" ? "-patch." + extension : ".png"), preview.blob)}>
        {preview.kind === "composited" ? (english ? "Save PNG" : "保存 PNG") : (english ? "Save frame patch" : "保存帧更新区域")}
      </AButton>
    </div>
  </div>;
}
