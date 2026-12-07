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

import type { GifFrame } from "../../models";
import { gifColorTableBytes } from "./boundaries";

import { ANIMATION_PREVIEW_PIXELS } from "./animationPreview";

// A single-frame GIF shows the selected descriptor's patch without earlier frames.
export function buildGifFramePatch(file: Blob, bytes: Uint8Array, frame: GifFrame) {
  const paletteEnd = 13 + gifColorTableBytes(bytes[10]);
  if (!frame.width || !frame.height || frame.width * frame.height > ANIMATION_PREVIEW_PIXELS ||
      (!frame.localColorTable && paletteEnd === 13)) return null;
  const header = bytes.slice(0, 13);
  const screen = new DataView(header.buffer);
  screen.setUint16(6, frame.width, true);
  screen.setUint16(8, frame.height, true);
  header[12] = 0;
  const descriptor = bytes.slice(frame.offset, frame.offset + 10);
  descriptor.fill(0, 1, 5);
  return new Blob([
    header, file.slice(13, paletteEnd),
    ...(frame.controlOffset === null ? [] : [file.slice(frame.controlOffset, frame.controlOffset + 8)]),
    descriptor, file.slice(frame.offset + 10, frame.endOffset), Uint8Array.of(0x3b),
  ], { type: "image/gif" });
}
