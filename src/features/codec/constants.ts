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

type CodecErrorKey =
  | "codecInvalidUrl" | "codecInvalidHex" | "codecInvalidBinary" | "codecInvalidShift" | "codecInvalidKey"
  | "codecQuickLimit" | "codecInvalidByteCharset" | "codecInvalidBase64" | "codecInvalidBase32"
  | "codecInvalidOctal" | "codecInvalidDecimal" | "codecInvalidBase45" | "codecInvalidAscii85"
  | "codecInvalidZ85" | "codecInvalidZ85Bytes" | "codecInvalidLetterCode" | "codecLettersOnly"
  | "codecInvalidTranspositionKey" | "codecInvalidCodePoint" | "codecBase58Limit"
  | "codecInvalidBase91" | "codecInvalidLineArmor" | "codecInvalidEmojiBytes";

export class CodecInputError extends Error {
  constructor(readonly messageKey: CodecErrorKey) {
    super(messageKey);
  }
}

export function isCodecLetterKey(key: string) {
  return /^[a-z]{1,128}$/i.test(key.trim());
}

export const coreValues = ["富强", "民主", "文明", "和谐", "自由", "平等", "公正", "法治", "爱国", "敬业", "诚信", "友善"];

export const chineseTelegraphMap: Record<string, string> = {
  你: "0061", 好: "1032", 中: "0022", 国: "0948", 人: "0086", 民: "3046",
  共: "0366", 和: "0735", 密: "2074", 码: "3819", 旗: "0796", 加: "0502",
  解: "6229", 文: "2429", 件: "0467", 图: "0951", 片: "3654"
};

export const morseMap: Record<string, string> = {
  A: ".-", B: "-...", C: "-.-.", D: "-..", E: ".", F: "..-.", G: "--.", H: "....",
  I: "..", J: ".---", K: "-.-", L: ".-..", M: "--", N: "-.", O: "---", P: ".--.",
  Q: "--.-", R: ".-.", S: "...", T: "-", U: "..-", V: "...-", W: ".--", X: "-..-",
  Y: "-.--", Z: "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--",
  "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----."
};
