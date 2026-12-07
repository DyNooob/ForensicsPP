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

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { unzipSync } from "fflate";
import { expect, it } from "vitest";
import { version } from "../package.json";

const script = fileURLToPath(new URL("../scripts/package-release.mjs", import.meta.url));
const folderName = `ForensicsPP-v${version}-web-static`;
const zipName = `${folderName}.zip`;
const versionChecksum = `SHA256SUMS-v${version}.txt`;

async function withReleaseFixture(run: (root: string, dist: string, output: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), "fpp-release-package-"));
  const dist = join(root, "dist");
  const output = join(root, "release");
  try {
    await mkdir(join(dist, "assets"), { recursive: true });
    await writeFile(join(dist, "index.html"), `<meta name="version" content="${version}"><script type="module" src="/assets/main.js"></script>`);
    await writeFile(join(dist, "assets", "main.js"), "export {};");
    await run(root, dist, output);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

function packageRelease(dist: string, output: string, preload?: string) {
  const args = preload ? ["--import", pathToFileURL(preload).href] : [];
  return spawnSync(process.execPath, [...args, script, "--variant", "web", "--dist", dist, "--output", output], { encoding: "utf8" });
}

it("validates every output type before replacing a previous package", async () => {
  await withReleaseFixture(async (_, dist, output) => {
    await mkdir(join(output, folderName), { recursive: true });
    await mkdir(join(output, versionChecksum));
    await writeFile(join(output, folderName, "original.txt"), "previous staging");
    await writeFile(join(output, zipName), "previous zip");
    await writeFile(join(output, "SHA256SUMS.txt"), "previous checksum");

    const result = packageRelease(dist, output);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("Unexpected release output type");
    expect(await readFile(join(output, folderName, "original.txt"), "utf8")).toBe("previous staging");
    expect(await readFile(join(output, zipName), "utf8")).toBe("previous zip");
    expect(await readFile(join(output, "SHA256SUMS.txt"), "utf8")).toBe("previous checksum");
    expect((await readdir(output)).sort()).toEqual([folderName, zipName, "SHA256SUMS.txt", versionChecksum].sort());
  });
});

it("restores the staging tree, ZIP and both checksums when the last installation fails", async () => {
  await withReleaseFixture(async (root, dist, output) => {
    const first = packageRelease(dist, output);
    expect(first.status, first.stderr).toBe(0);
    const files = [join(folderName, "assets", "main.js"), zipName, "SHA256SUMS.txt", versionChecksum];
    const readOutputs = () => Promise.all(files.map(name => readFile(join(output, name))));
    const original = await readOutputs();
    await writeFile(join(dist, "assets", "main.js"), 'export const changed = true;');
    const preload = join(root, "fail-final-rename.mjs");
    await writeFile(preload, `
      import fs from "node:fs";
      import { syncBuiltinESMExports } from "node:module";
      import { basename, dirname } from "node:path";
      const rename = fs.promises.rename;
      fs.promises.rename = async (from, to) => {
        if (basename(dirname(from)).startsWith(".package-") && basename(to) === ${JSON.stringify(versionChecksum)}) {
          throw new Error("simulated installation failure");
        }
        return rename(from, to);
      };
      syncBuiltinESMExports();
    `);

    const second = packageRelease(dist, output, preload);
    expect(second.status).not.toBe(0);
    expect(second.stderr).toContain("simulated installation failure");
    expect(await readOutputs()).toEqual(original);
    expect((await readdir(output)).sort()).toEqual([folderName, zipName, "SHA256SUMS.txt", versionChecksum].sort());

    const third = packageRelease(dist, output);
    expect(third.status, third.stderr).toBe(0);
    const [javascript, zip] = await readOutputs();
    expect(javascript.toString()).toContain("export const changed");
    expect(Buffer.from(unzipSync(zip)[`${folderName}/assets/main.js`])).toEqual(javascript);
  });
});

it.skipIf(process.platform === "win32").each(["CON.txt", "trailing.", "control\nname.txt", "nested\\name.txt"])(
  "rejects non-portable archive member %j during assembly",
  async (name) => {
    await withReleaseFixture(async (_, dist, output) => {
      await writeFile(join(dist, "assets", name), "fixture");
      const result = packageRelease(dist, output);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("Non-portable release path");
    });
  },
);

it("allows Unicode filenames and rejects case aliases of generated files", async () => {
  await withReleaseFixture(async (_, dist, output) => {
    await writeFile(join(dist, "assets", "中文说明.txt"), "portable");
    const first = packageRelease(dist, output);
    expect(first.status, first.stderr).toBe(0);
    const entries = unzipSync(await readFile(join(output, zipName)));
    expect(Buffer.from(entries[`${folderName}/assets/中文说明.txt`]).toString()).toBe("portable");

    await writeFile(join(dist, "release_notes.md"), "colliding notes");
    const second = packageRelease(dist, output);
    expect(second.status).not.toBe(0);
    expect(second.stderr).toContain("Conflicting release paths");
  });
});

it("keeps multi-chunk ZIP entries, an empty entry and reproducible checksums", async () => {
  await withReleaseFixture(async (_, dist, output) => {
    const payload = Buffer.alloc(2 * 1024 * 1024 + 13);
    for (let index = 0; index < payload.length; index++) payload[index] = (index * 17 + (index >>> 11)) & 255;
    await writeFile(join(dist, "assets", "large.bin"), payload);
    await writeFile(join(dist, "assets", "empty.txt"), "");
    const pack = () => {
      const result = packageRelease(dist, output);
      expect(result.status, result.stderr).toBe(0);
      return readFile(join(output, zipName));
    };
    const first = await pack();
    const expected = createHash("sha256").update(first).digest("hex");
    const entries = unzipSync(first);
    expect(Buffer.from(entries[`${folderName}/assets/large.bin`]).equals(payload)).toBe(true);
    expect(entries[`${folderName}/assets/empty.txt`]).toHaveLength(0);
    expect(await readFile(join(output, versionChecksum), "utf8")).toBe(`${expected}  ${zipName}\n`);
    expect((await pack()).equals(first)).toBe(true);
  });
});
