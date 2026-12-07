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

interface AnimationDecoder {
  decode(options: { frameIndex: number }): Promise<{ image: VideoFrame }>;
  reset(): void;
  close(): void;
}

export const ANIMATION_PREVIEW_PIXELS = 16_777_216;

export function openAnimationDecoder(input: Blob, type: "image/gif" | "image/webp"): AnimationDecoder | null {
  const { ImageDecoder } = globalThis as typeof globalThis & {
    ImageDecoder?: new (init: { data: ReadableStream<Uint8Array>; type: string; preferAnimation: boolean }) => AnimationDecoder;
  };
  if (!ImageDecoder) return null;
  try {
    return new ImageDecoder({ data: input.stream(), type, preferAnimation: true });
  } catch {
    return null;
  }
}

export async function decodeAnimationFramePng(decoder: AnimationDecoder, index: number, active: () => boolean) {
  const { image } = await decoder.decode({ frameIndex: index });
  try {
    if (!active() || image.displayWidth * image.displayHeight > ANIMATION_PREVIEW_PIXELS) return null;
    const canvas = document.createElement("canvas");
    canvas.width = image.displayWidth;
    canvas.height = image.displayHeight;
    try {
      const context = canvas.getContext("2d");
      if (!context) return null;
      context.drawImage(image, 0, 0);
      return await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, "image/png"));
    } finally {
      canvas.width = 1;
      canvas.height = 1;
    }
  } finally {
    image.close();
  }
}
