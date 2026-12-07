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

import { runWorkerTask } from "../../utils/workerTask";
import type { QrScanRequest, QrScanSize, QrScanSuccess } from "./qr.worker";

export async function scanQrRobust(image: HTMLImageElement, signal?: AbortSignal): Promise<QrScanSuccess | null> {
  const size = { width: image.naturalWidth, height: image.naturalHeight };
  if (!size.width || !size.height) return null;
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) throw new Error("Could not create the image canvas for QR recognition");
  const { port1, port2 } = new MessageChannel();
  port1.onmessage = ({ data: { width, height } }: MessageEvent<QrScanSize>) => {
    if (signal?.aborted) return;
    try {
      canvas.width = width;
      canvas.height = height;
      context.imageSmoothingEnabled = false;
      context.drawImage(image, 0, 0, width, height);
      const pixels = context.getImageData(0, 0, width, height).data;
      port1.postMessage(pixels, [pixels.buffer]);
    } catch {
      port1.postMessage(null);
    }
  };
  try {
    return await runWorkerTask<QrScanRequest, QrScanSuccess | null>({
      createWorker: () => new Worker(new URL("./qr.worker.ts", import.meta.url), { type: "module" }),
      request: { port: port2, size },
      transfer: [port2],
      signal,
      timeoutMs: 60_000,
    });
  } finally {
    port1.close();
    port2.close();
    canvas.width = 0;
    canvas.height = 0;
  }
}
