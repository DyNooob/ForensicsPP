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

import { gunzipSync } from "fflate";

const workerSources = new Map<string, Blob>();
const workerType = "text/javascript;charset=utf-8";

/** Load a packaged classic script under file://, then launch its code in a Blob worker. */
export async function createDeferredOfflineWorker(reference: string, signal?: AbortSignal) {
  signal?.throwIfAborted();
  const url = new URL(reference, document.baseURI).href;
  const source = workerSources.get(url) ?? await loadSource(url, signal);
  signal?.throwIfAborted();
  const workerUrl = URL.createObjectURL(source);
  try {
    return new Worker(workerUrl);
  } finally {
    URL.revokeObjectURL(workerUrl);
  }
}

async function decodeWorker(payload: string) {
  const binary = atob(payload);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < bytes.length; index++) bytes[index] = binary.charCodeAt(index);
  if (typeof DecompressionStream === "undefined") {
    return new Blob([gunzipSync(bytes)], { type: workerType });
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream, { headers: { "Content-Type": workerType } }).blob();
}

function loadSource(url: string, signal?: AbortSignal) {
  return new Promise<Blob>((resolve, reject) => {
    const script = document.createElement("script");
    const cleanup = () => {
      signal?.removeEventListener("abort", cancel);
      script.onload = null;
      script.onerror = null;
      script.remove();
    };
    const cancel = () => {
      cleanup();
      reject(signal?.reason);
    };
    const fail = () => {
      cleanup();
      reject(new Error("Could not load the local analysis engine. Extract the complete offline package and try again."));
    };
    script.onload = async () => {
      const payload = script.dataset.fppWorkerGzip;
      cleanup();
      if (!payload) return fail();
      try {
        const blob = await decodeWorker(payload);
        signal?.throwIfAborted();
        workerSources.set(url, blob);
        resolve(blob);
      } catch {
        if (signal?.aborted) cancel();
        else fail();
      }
    };
    script.onerror = fail;
    script.src = url;
    signal?.addEventListener("abort", cancel, { once: true });
    document.head.append(script);
  });
}
