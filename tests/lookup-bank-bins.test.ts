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

import { cards } from "bankcard";
import { describe, expect, it } from "vitest";
import { createBankBinLookup } from "../src/features/lookup/bankBins";

const lookup = createBankBinLookup(cards);

describe("local bank BIN lookup", () => {
  it("selects the most specific prefix and the matching length from the actual resource", () => {
    expect(lookup("6224980400000000006")).toMatchObject({
      bin: "62249804", candidates: [{ bankCode: "BOCZ", len: 19 }],
    });
    expect(lookup("6221620000000000006")).toMatchObject({
      bin: "622162", expectedLengths: [16, 19], candidates: [{ bankCode: "JJBANK", len: 19 }],
    });
    expect(lookup("6212600000000008")).toMatchObject({ candidates: [{ bankCode: "SPABANK", len: 16 }] });
  });

  it("keeps prefix evidence separate from a length-compatible card record", () => {
    expect(lookup("622202000007")).toEqual({ bin: "622202", expectedLengths: [19], candidates: [] });
    expect(lookup("4111111111111111")).toBeNull();
  });
});
