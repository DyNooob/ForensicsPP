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

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const project = process.cwd();
const output = resolve(process.argv[2] ?? "dist");
const { TOOL_SLUG, TOOLS_PREFIX } = await import(pathToFileURL(join(project, "src/seo/toolRoutes.mjs")).href);
const source = await readFile(join(project, "src/config/app.ts"), "utf8");
const catalog = source.match(/const toolDefinitions = \[([\s\S]*?)\n\] as const;/)?.[1];
if (!catalog) throw new Error("Could not read the tool catalog");
const ids = catalog.split("\n")
  .filter(line => !/\bhidden:\s*true\b/.test(line))
  .map(line => /^\s*\{ id: "([a-z0-9-]+)",/.exec(line)?.[1])
  .filter(id => id && id !== "home");
if (!ids.length) throw new Error("No public workbench routes found");

// Pages has no SPA rewrite for routes without a physical index.html.
const shell = await readFile(join(output, "index.html"), "utf8");
const routeShell = shell
  .replace(/<meta name="robots"[^>]*>/g, "")
  .replace(/<link rel="canonical"[^>]*>/g, "")
  .replace("</head>", '<meta name="robots" content="noindex,follow" />\n</head>');

let written = 0;
for (const id of ids) {
  const slug = TOOL_SLUG[id] ?? id;
  const directory = join(output, TOOLS_PREFIX, slug);
  await mkdir(directory, { recursive: true });
  try {
    await writeFile(join(directory, "index.html"), routeShell, { flag: "wx" });
    written++;
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
}
console.log(`Prepared ${ids.length} tool routes, including ${written} additional non-indexed Pages entries.`);
