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

import { readFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { packageCdn, parseCdnBase, readCdnFiles, isVendorCdnPath } from "./cdn-package.mjs";

const root = resolve(process.env.CDN_DIST_DIR || "dist");
const output = resolve(process.env.CDN_RELEASE_DIR || "release");
const html = await readFile(join(root, "index.html"), "utf8");
const markup = html.replace(/(<script\b[^>]*>)[\s\S]*?<\/script>/gi, "$1</script>");
const referenced = [...markup.matchAll(/(?:src|href)="(https:\/\/[^"\s]+)"/g)]
  .map(match => new URL(match[1])).filter(url => isVendorCdnPath(url.pathname.slice(1)));
const cdn = referenced[0]?.href;
if (!cdn) throw new Error("Build with VENDOR_CDN_URL before packaging vendor assets");
const vendorBase = cdn.slice(0, cdn.lastIndexOf("/assets/") + 1);
const { base, prefix } = parseCdnBase(vendorBase);
const assets = `${prefix ? `${prefix}/` : ""}assets/`;
const entries = await readCdnFiles(join(root, "assets"), { include: name => /^vendor-[\w-]+\.(?:js|css)$/.test(name) });
const files = new Map([...entries].map(([name, content]) => [`${assets}${name}`, content]));
for (const url of referenced) {
  if (url.origin !== base.origin || !files.has(url.pathname.slice(1))) throw new Error(`Build is missing vendor resource: ${url.href}`);
}
const result = await packageCdn({
  root, output, archiveName: "vendor-cdn-assets", variant: "vendor", baseUrl: vendorBase, current: files,
  legal: await readFile(join(root, "legal.html")), license: await readFile("LICENSE"),
});
console.log(`Vendor CDN package ${result.path} (${result.files} resources, including ${result.retained} retained, target ${vendorBase})`);
