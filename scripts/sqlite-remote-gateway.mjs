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

import { createServer } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

const MAX_REQUEST_BYTES = 256 * 1024;
const path = "/v2/pipeline";
const loopback = ["localhost", "127.0.0.1", "[::1]"];

function endpoint(input) {
  const url = new URL(input);
  if (url.username || url.password || url.hash || url.search
    || !(url.protocol === "https:" || (url.protocol === "http:" && loopback.includes(url.hostname)))) {
    throw new Error("SQLITE_GATEWAY_UPSTREAM must be an HTTPS URL or a loopback HTTP URL without credentials.");
  }
  const prefix = url.pathname.replace(/\/+$/, "");
  url.pathname = /\/v[23]\/pipeline$/.test(prefix) ? prefix : prefix + path;
  return url;
}

const upstream = endpoint(process.env.SQLITE_GATEWAY_UPSTREAM);
const appOrigin = new URL(process.env.SQLITE_GATEWAY_ORIGIN);
const port = Number(process.env.SQLITE_GATEWAY_PORT || 18724);
if (!["http:", "https:"].includes(appOrigin.protocol) || appOrigin.origin !== process.env.SQLITE_GATEWAY_ORIGIN
  || !Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("Set SQLITE_GATEWAY_ORIGIN to the app origin and SQLITE_GATEWAY_PORT to a valid port.");
}

function reject(response, status) {
  if (response.headersSent) response.destroy();
  else response.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify({ status }));
}

const gateway = createServer(async (request, response) => {
  if (request.url !== path) return reject(response, 404);
  if (request.headers.origin !== appOrigin.origin) return reject(response, 403);
  response.setHeader("Access-Control-Allow-Origin", appOrigin.origin);
  response.setHeader("Vary", "Origin");
  response.setHeader("Cache-Control", "no-store");
  if (request.method === "OPTIONS") {
    response.writeHead(204, {
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Max-Age": "600",
    }).end();
    return;
  }
  if (request.method !== "POST" || !/^application\/json(?:\s*;|$)/i.test(request.headers["content-type"] ?? "")) return reject(response, 415);
  if (Number(request.headers["content-length"]) > MAX_REQUEST_BYTES) return reject(response, 413);

  const abandoned = new AbortController();
  response.on("close", () => { if (!response.writableFinished) abandoned.abort(); });
  const timeout = AbortSignal.timeout(22_000);
  const signal = AbortSignal.any([abandoned.signal, timeout]);
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > MAX_REQUEST_BYTES) {
        request.resume();
        return reject(response, 413);
      }
      chunks.push(chunk);
    }
    const transferred = await fetch(upstream, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        ...(request.headers.authorization ? { Authorization: request.headers.authorization } : {}),
      },
      body: Buffer.concat(chunks),
      signal,
    });
    response.writeHead(transferred.status, { "Content-Type": transferred.headers.get("content-type") || "application/json" });
    if (transferred.body) await pipeline(Readable.fromWeb(transferred.body), response, { signal });
    else response.end();
  } catch {
    if (!abandoned.signal.aborted) reject(response, timeout.aborted ? 504 : 502);
  }
});
gateway.requestTimeout = 25_000;
gateway.listen(port, "127.0.0.1", () => console.log(`SQLite HTTP gateway listening on http://127.0.0.1:${port}`));
