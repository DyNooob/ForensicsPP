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

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { verifyApkSignatures } from "../src/features/android/signingVerify";
import { buildAndroidV4VerityTree, verifyAndroidV4Idsig } from "../src/features/android/v4Verify";

describe("APK Signature Scheme v4 verity tree", () => {
  it("is deterministic and changes when APK content changes", async () => {
    const apk = new Uint8Array(9000);
    apk.set(new TextEncoder().encode("Forensics++ APK v4 fixture"), 128);
    const first = await buildAndroidV4VerityTree(apk);
    const second = await buildAndroidV4VerityTree(apk.slice());
    expect(Array.from(first.rootHash)).toEqual(Array.from(second.rootHash));
    expect(Array.from(first.tree)).toEqual(Array.from(second.tree));
    expect(first.rootHash).toHaveLength(32);
    expect(first.tree.length % 4096).toBe(0);

    const tampered = apk.slice();
    tampered[4097] ^= 0x01;
    const changed = await buildAndroidV4VerityTree(tampered);
    expect(Array.from(changed.rootHash)).not.toEqual(Array.from(first.rootHash));
  });

  it("supports a non-empty fs-verity salt", async () => {
    const apk = new TextEncoder().encode("small-apk-fixture");
    const plain = await buildAndroidV4VerityTree(apk);
    const salted = await buildAndroidV4VerityTree(apk, Uint8Array.from([1, 2, 3, 4]));
    expect(Array.from(salted.rootHash)).not.toEqual(Array.from(plain.rootHash));
  });
});

describe("APK v4 companion check results", () => {
  it("verifies the Android SDK signing pair with and without the embedded tree", async () => {
    const apk = readFileSync(new URL("./fixtures/apk-signing-sdk-v4.apk", import.meta.url));
    const originalBytes = Buffer.from(apk);
    const companion = readFileSync(new URL("./fixtures/apk-signing-sdk-v4.apk.idsig", import.meta.url));
    const signing = await verifyApkSignatures(apk);
    expect(signing).toMatchObject({ schemes: ["v2"], verified: true });
    expect(signing.signers).toHaveLength(1);
    expect(apk.equals(originalBytes)).toBe(true);

    const signingInfoOffset = 8 + companion.readInt32LE(4);
    const treeOffset = signingInfoOffset + 4 + companion.readInt32LE(signingInfoOffset);
    for (const complete of [true, false]) {
      const idsig = complete ? companion : companion.subarray(0, treeOffset);
      const result = await verifyAndroidV4Idsig(apk, idsig);
      expect(result).toMatchObject({
        verified: true,
        complete,
        signatureVerified: true,
        publicKeyMatchesCertificate: true,
        rootHashVerified: true,
        treeVerified: complete ? true : null,
        apkDigestMatchesV2V3: true,
        certificateMatchesV2V3: true,
        errors: [],
      });
      expect(result.actualRootHash).toBe(result.expectedRootHash);
    }
  });

  it.each([
    { name: "empty", bytes: [], version: null, error: /empty/ },
    { name: "truncated", bytes: [2, 0, 0, 0], version: 2, error: /truncated/ },
    { name: "unsupported version", bytes: [3, 0, 0, 0], version: 3, error: /Unsupported.*version 3/ },
  ])("leaves checks unperformed when the companion is $name", async ({ bytes, version, error }) => {
    const result = await verifyAndroidV4Idsig(Uint8Array.of(1), Uint8Array.from(bytes));
    expect(result).toMatchObject({
      verified: false,
      version,
      complete: null,
      signatureVerified: null,
      publicKeyMatchesCertificate: null,
      rootHashVerified: null,
      treeVerified: null,
      apkDigestMatchesV2V3: null,
      certificateMatchesV2V3: null,
      actualRootHash: "",
    });
    expect(result.errors.join(" ")).toMatch(error);
  });
});
