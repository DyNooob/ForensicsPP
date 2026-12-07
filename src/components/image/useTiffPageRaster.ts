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
import type { TiffPreviewResult } from "../../features/image/image.worker";

export type TiffPageIssue = Exclude<TiffPreviewResult, { png: Blob }>;
export type TiffPageRaster = { src: string; image: HTMLImageElement } | TiffPageIssue;
type PreviewEntry = { raster: TiffPageRaster; bytes: number };

const maxCachedPages = 3;
const maxCachedBytes = 32 * 1024 * 1024;

function releaseRaster(raster: TiffPageRaster) {
  if ("src" in raster) URL.revokeObjectURL(raster.src);
}

function addRaster(cache: Map<number, PreviewEntry>, offset: number, entry: PreviewEntry) {
  cache.set(offset, entry);
  let bytes = 0;
  for (const page of cache.values()) bytes += page.bytes;
  for (const [oldest, page] of cache) {
    if (cache.size <= maxCachedPages && bytes <= maxCachedBytes) break;
    releaseRaster(page.raster);
    cache.delete(oldest);
    bytes -= page.bytes;
  }
}

export function useTiffPageRaster(
  file: File | undefined,
  offset: number | null,
  readPage: (file: File, offset: number, signal: AbortSignal) => Promise<TiffPreviewResult>,
  loadImage: (src: string) => Promise<HTMLImageElement>
) {
  const cache = React.useMemo(() => new Map<number, PreviewEntry>(), [file]);
  const [state, setState] = React.useState<{ file: File; offset: number; raster: TiffPageRaster } | null>(null);
  React.useEffect(() => {
    setState(current => current?.file === file ? current : null);
    return () => {
      cache.forEach(({ raster }) => releaseRaster(raster));
      cache.clear();
    };
  }, [cache, file]);

  React.useEffect(() => {
    if (!file || offset === null) return;
    const cached = cache.get(offset);
    if (cached) {
      cache.delete(offset);
      cache.set(offset, cached);
      setState(null);
      return;
    }
    const controller = new AbortController();
    let url = "";
    const releasePending = () => {
      if (url) URL.revokeObjectURL(url);
      url = "";
    };
    void (async () => {
      try {
        const result = await readPage(file, offset, controller.signal);
        controller.signal.throwIfAborted();
        if ("issue" in result) {
          if (result.issue !== "corrupt") addRaster(cache, offset, { raster: result, bytes: 0 });
          setState({ file, offset, raster: result });
          return;
        }
        url = URL.createObjectURL(result.png);
        const image = await loadImage(url);
        controller.signal.throwIfAborted();
        const raster = { src: url, image };
        const bytes = image.naturalWidth * image.naturalHeight * 4 + result.png.size;
        if (bytes <= maxCachedBytes) {
          addRaster(cache, offset, { raster, bytes });
          url = "";
        }
        setState({ file, offset, raster });
      } catch {
        releasePending();
        if (!controller.signal.aborted) setState({ file, offset, raster: { issue: "corrupt" } });
      }
    })();
    return () => {
      controller.abort();
      releasePending();
      setState(current => current?.offset === offset && current.file === file ? null : current);
    };
  }, [cache, file, loadImage, offset, readPage]);

  if (offset === null) return undefined;
  return cache.get(offset)?.raster ?? (state && state.file === file && state.offset === offset ? state.raster : undefined);
}
