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
import { Modal } from "antd";
import type { Translation } from "../../i18n";
import type { TiffReferencedExtent } from "../../models";
import { copyText } from "../../utils/clipboard";
import { downloadBlob, formatBytes } from "../../utils/files";
import { AButton } from "../ui";
import { ImageByteRange } from "./ImageByteRange";

type ResolvedExtent = Extract<TiffReferencedExtent, { status: "resolved" }>;
type UnresolvedReason = Extract<TiffReferencedExtent, { status: "unresolved" }>["reason"];
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const previewLimit = 4_096;
const reasons: Record<UnresolvedReason, [string, string]> = {
  header: ["Unsupported TIFF header", "不支持的 TIFF 文件头"],
  directory: ["Missing or incomplete directory", "目录缺失或不完整"],
  cycle: ["Directory references form a cycle", "目录存在循环引用"],
  limit: ["Reference scan limit reached", "已达引用扫描上限"],
  field: ["Invalid or unsupported TIFF field", "字段无效或暂不受支持"],
  range: ["Incomplete or out-of-bounds byte range", "字节范围不完整或越界"],
  "unsupported-offsets": ["Legacy JPEG table offsets", "旧式 JPEG 表偏移暂不受支持"],
};

function utf8Prefix(bytes: Uint8Array, truncated: boolean) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes, { stream: truncated });
    return text.trim() && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text) ? text : null;
  } catch {
    return null;
  }
}

export function TiffExtentSummary({ extent, english, onInspect }: {
  extent: TiffReferencedExtent; english: boolean; onInspect: () => void;
}) {
  if (extent.status === "unresolved") return <p className="inline-note tiff-extent-status">
    {english ? "TIFF referenced end could not be verified." : "无法核实 TIFF 已知引用的末端。"} {reasons[extent.reason][english ? 0 : 1]}
  </p>;
  if (!extent.trailingBytes) return <p className="inline-note tiff-extent-status">
    {english ? "Known TIFF references reach the end of this file." : "TIFF 已知引用延伸至文件末端。"} <code>{hex(extent.end)}</code>
  </p>;
  return <div className="tiff-tail-summary">
    <div>
      <strong>{english ? "TIFF tail candidate" : "TIFF 末端候选"}</strong>
      <div className="image-hidden-origin">
        <span>{english ? "File offset" : "文件偏移"} <code>{hex(extent.end)}</code></span>
        <span>{formatBytes(extent.trailingBytes)}</span>
      </div>
    </div>
    <AButton variant="outlined" className="tiff-tail-inspect" onClick={onInspect}>
      {english ? "Inspect tail bytes" : "查看末端字节"}
    </AButton>
  </div>;
}

export function TiffTailDialog({ extent, source, filename, english, open, t, onClose }: {
  extent: ResolvedExtent; source: { file: File; bytes: Uint8Array }; filename: string;
  english: boolean; open: boolean; t: Translation; onClose: () => void;
}) {
  const end = extent.end + extent.trailingBytes;
  const truncated = extent.trailingBytes > previewLimit;
  const preview = React.useMemo(() => utf8Prefix(source.bytes.subarray(extent.end, Math.min(end, extent.end + previewLimit)), truncated),
    [end, extent.end, source.bytes, truncated]);
  const label = english ? "TIFF tail hex" : "TIFF 末端十六进制";
  const previewLabel = english ? "UTF-8 text preview" : "UTF-8 文本预览";

  return <Modal open={open} centered destroyOnHidden footer={null} width={680} className="tiff-directory-modal tiff-tail-modal"
    title={english ? "TIFF tail candidate" : "TIFF 末端候选"} onCancel={onClose}>
    <p className="image-hidden-origin">
      <span>{english ? "File range" : "文件范围"} <code>{hex(extent.end)}–{hex(end - 1)}</code></span>
      <span>{extent.trailingBytes.toLocaleString()} B</span>
    </p>
    <p className="tool-storage-note">{english
      ? "These bytes follow the known TIFF references. They may contain padding or data referenced by private tags."
      : "这些字节位于 TIFF 已知引用之后，可能包含填充字节或私有标签所引用的数据。"}</p>
    <div className="button-row compact-buttons image-hidden-detail-actions">
      <AButton variant="filled" onClick={() => downloadBlob(filename, source.file.slice(extent.end, end, "application/octet-stream"))}>
        {english ? "Save original bytes" : "保存原始字节"}
      </AButton>
      {preview && <AButton variant="outlined" onClick={() => void copyText(preview)}>
        {english ? "Copy text preview" : "复制文本预览"}
      </AButton>}
    </div>
    {preview && <div className="image-hidden-detail-text">
      <label className="stack-label">{previewLabel}
        <textarea className="text-input" readOnly rows={4} value={preview} />
      </label>
      {truncated && <p className="tool-storage-note">{english ? "Preview covers the first 4,096 bytes." : "预览范围为前 4,096 字节。"}</p>}
    </div>}
    <details className="tiff-tail-hex" open={preview ? undefined : true}>
      <summary>{label}</summary>
      <ImageByteRange bytes={source.bytes} offset={extent.end} endOffset={end} targetOffset={null}
        label={label} actions={null} english={english} t={t} />
    </details>
  </Modal>;
}
