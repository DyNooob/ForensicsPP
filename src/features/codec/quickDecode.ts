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

import { canonicalBase64Text } from "../../utils/base64Text";
import { transformText } from "./analyzer";
import { readTranspositionKey } from "./classicFormats";
import { interpretCodecBytes, isCodecByteFormat, readCodecBytes, type CharsetEvidence, type CodecCharset } from "./byteFormats";
import { CodecInputError, isCodecLetterKey } from "./constants";

const MAX_INPUT_BYTES = 8 * 1024;
const MAX_PATH_LENGTH = 3;
const MAX_EXPANSIONS = 32;
const MAX_RESULTS = 30;
const explicitSyntax = new Set(["unhtml", "unhex", "unbin", "urld", "ununicode", "codepointsd"]);
const directFormats = new Set(["Base64", "Base64URL", "HTML Entity", "Hex", "URL"]);

type ReadabilitySignal = "words" | "letterPatterns" | "chinese" | "structured" | CharsetEvidence;
export type QuickDecodeStep = { method: string; shift?: number; parameter?: number; charset?: CodecCharset };
export type QuickDecodeKey = { format: "railfence" | "scytale"; value: string };
export type QuickDecodeCandidate = {
  value: string;
  steps: QuickDecodeStep[];
  score: number;
  signals: ReadabilitySignal[];
};
export type QuickDecodeResult = { candidates: QuickDecodeCandidate[]; attempts: number; decision: "decoded" | "readable" | "uncertain" };

const commonWords = new Set(`
  about above account across after again against all along also always among and another answer any
  are around ask at attack away back bad base because been before behind below best between both
  brown but by call can cannot case change check clear code come common correct data dawn day decode did
  do down each early encode end enough even every example evidence fast file find first flag for
  forensics fox from full get give go good great had has have he hello help her here high him his
  hi how i if in info input into is it its jump jumps just keep key know last late lazy learn left
  let life like little live local long look made make many may me meet message might more most much
  must my name near need never new next night no noon not now of off old on one only open or other
  our out over own page part password people plain please point possible program quick read real
  red right row run said same save say search second see secret send set she shift show simple since
  small so some still take test text than that the their them then there these they thing think this
  those through time to today token too tool top try two under up use user very want was water way
  we well were what when where which while who will with word work world would write year yes you your dog
`.trim().split(/\s+/));
const commonPairs = new Set("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur".split(" "));
const commonTriples = new Set("the and ing ion tio ent ere her for tha nth int ere ter est ers ati hat ate his all eth hes ver was wit you thi ell wor not men eme ess som use lin our rea sec key".split(" "));

function englishWordCoverage(word: string) {
  if (commonWords.has(word)) return word.length > 1 ? word.length : 0;
  if (word.length < 8 || word.length > 128) return 0;
  // Require full coverage by common words to reward plaintext with no spaces.
  const splits = new Uint8Array(word.length + 1);
  for (let start = 0; start < word.length; start++) {
    if (start > 0 && !splits[start]) continue;
    for (let end = start + 2; end <= Math.min(start + 9, word.length); end++) {
      if (commonWords.has(word.slice(start, end))) splits[end] = 1;
    }
  }
  return splits[word.length] ? word.length : 0;
}

function readableText(value: string) {
  if (!value.trim()) return undefined;
  const damaged = value.match(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\ufffd]/g)?.length ?? 0;
  if (damaged / value.length > 0.04) return undefined;
  const signals: ReadabilitySignal[] = [];
  let score = 12 - (damaged / value.length) * 80;
  const tokens = value.toLowerCase().match(/[a-z]+/g) ?? [];
  const letterCount = tokens.reduce((total, word) => total + word.length, 0);
  const knownCount = tokens.reduce((total, word) => total + englishWordCoverage(word), 0);
  if (knownCount >= 2) {
    signals.push("words");
    score += 42 * knownCount / Math.max(1, letterCount) + Math.min(8, knownCount * 0.45);
  }

  let pairs = 0;
  let triples = 0;
  let pairSlots = 0;
  let tripleSlots = 0;
  for (const word of tokens) {
    pairSlots += Math.max(0, word.length - 1);
    tripleSlots += Math.max(0, word.length - 2);
    for (let index = 1; index < word.length; index++) {
      if (commonPairs.has(word.slice(index - 1, index + 1))) pairs++;
      if (index >= 2 && commonTriples.has(word.slice(index - 2, index + 1))) triples++;
    }
  }
  const pairRatio = pairs / Math.max(1, pairSlots);
  score += pairRatio * 12 + triples / Math.max(1, tripleSlots) * 9;
  if (pairSlots >= 4 && (pairRatio >= 0.4 || triples >= 2)) signals.push("letterPatterns");

  const chinese = value.match(/\p{Script=Han}/gu)?.length ?? 0;
  if (chinese >= 2 && chinese >= value.trim().length * 0.25) {
    signals.push("chinese");
    score += 19 + Math.min(8, chinese);
  }
  if (/^(?:https?:\/\/[^\s]+|[\[{])/.test(value.trim())) {
    let structured = /^https?:\/\/[^\s]+$/i.test(value.trim());
    if (!structured) {
      try { JSON.parse(value); structured = true; } catch { /* Not JSON. */ }
    }
    if (structured) {
      signals.push("structured");
      score += 29;
    }
  }
  if (letterCount / value.length >= 0.4 && /[a-z]{2}/i.test(value)) score += 4;
  if (/%(?:u[0-9a-f]{4}|[0-9a-f]{2})|\\[ux][0-9a-f]{2}|&(?:#x?[0-9a-f]+|[a-z][a-z0-9]+);/i.test(value)) score -= 8;
  return { score, signals };
}

type Transform = { operation: string; method: string; weight: number; key?: string; shift?: number; parameter?: number; terminal?: boolean };

function transformsFor(value: string, providedKey: string, depth: number, transposition?: QuickDecodeKey): Transform[] {
  const transforms: Transform[] = [];
  const compact = value.replace(/\s+/g, "");
  const add = (operation: string, method: string, weight: number) => transforms.push({ operation, method, weight });
  if (/%[0-9a-f]{2}/i.test(value)) {
    add("urld", "URL", 13);
    if (value.includes("+")) add("urlformd", "URL Form", 10);
  }
  if (/%u[0-9a-f]{4}/i.test(value)) add("escaped", "Escape", 13);
  if (/\\u(?:[0-9a-f]{4}|\{[0-9a-f]{1,6}\})/i.test(value)) add("ununicode", "Unicode", 14);
  if (/^\s*U\+[0-9a-f]{4}/i.test(value)) add("codepointsd", "Unicode Code Points", 14);
  if (/&(?:#x?[0-9a-f]+|[a-z][a-z0-9]+);/i.test(value)) add("unhtml", "HTML Entity", 13);
  if (/=[0-9a-f]{2}|=\r?\n/i.test(value)) add("qpd", "Quoted-Printable", 10);
  const hex = compact.replace(/0x|\\x|[,:;-]/gi, "");
  if (hex.length >= 2 && hex.length % 2 === 0 && /^[a-f0-9]+$/i.test(hex)) add("unhex", "Hex", 12);
  const bits = compact.replace(/0b|[,:;-]/gi, "");
  if (bits.length >= 8 && bits.length % 8 === 0 && /^[01]+$/.test(bits)) add("unbin", "Binary", 13);
  const numbers = value.trim().split(/[\s,;:]+/);
  if (numbers.length >= 2 && numbers.every((token) => /^\d{1,3}$/.test(token))) add("undec", "Decimal Bytes", 11);
  if (numbers.length >= 2 && numbers.every((token) => /^(?:0o)?[0-7]{3}$/i.test(token))) add("unoct", "Octal Bytes", 11);
  if (compact.length >= 4 && compact.length % 4 !== 1 && /^[a-z0-9+/_-]+={0,2}$/i.test(compact)) {
    const urlSafe = /[_-]/.test(compact);
    add(urlSafe ? "b64ud" : "b64d", urlSafe ? "Base64URL" : "Base64", /[=+/_-]/.test(compact) ? 13 : 9);
  }
  if (compact.length >= 4 && /^[a-z2-7]+={0,6}$/i.test(compact)) add("base32d", "Base32", /=/.test(compact) ? 12 : 7);
  if (compact.length >= 4 && /^[0-9a-v]+={0,6}$/i.test(compact)) add("base32hexd", "Base32Hex", /[0189=]/.test(compact) ? 11 : 5);
  if (value.length >= 2 && (value.length >= 9 || /[$%*+./: ]|[A-Z]\d/.test(value)) && /^[0-9A-Z $%*+./:\r\n-]+$/.test(value)) add("base45d", "Base45", 8);
  if (/^\s*<~[\s\S]*~>\s*$/.test(value)) add("ascii85d", "Ascii85", 15);
  if (compact.length >= 5 && compact.length % 5 === 0 && /[.:=^!%]+/.test(compact)) add("z85d", "Z85", 8);
  if (compact.length >= 4 && /[!#$%&()*+,./:;<=>?@[\]^_{`|}~"]/.test(compact)) add("base91d", "Base91", 7);
  if (/^begin [0-7]{3,4} .+\n/i.test(value)) {
    add("uud", "UUencode", 15);
    add("xxd", "XXencode", 15);
  }
  // Base58 uses an arbitrary precision integer internally, so keep that probe short.
  if (compact.length >= 4 && compact.length <= 512 && /^[1-9A-HJ-NP-Za-km-z]+$/.test(compact)) add("base58d", "Base58", 7);
  if (/^[\u{1f3f7}-\u{1f4f6}]+$/u.test(compact)) add("emoji100d", "Base100", 14);
  if (/^[\u{1f300}-\u{1f3ff}]+$/u.test(compact)) add("base100d", "Base100 (legacy)", 12);
  if (/^[.\-/\s]+$/.test(value) && /[.\-]/.test(value)) add("morsed", "Morse", 12);
  if (/[\u200b\u200c]/.test(value)) {
    add("zwd", "Zero-width", 14);
    add("zwdinv", "Zero-width (inverted)", 9);
  }
  const wordSeparated = value.trim().split(/\s*\/\s*/);
  if (compact.length >= 5 && wordSeparated.every((word) => /^(?:[ab]{5})+$/i.test(word.replace(/\s+/g, "")))) add("bacond", "Bacon", 11);
  if (wordSeparated.every((word) => /^[1-5]{2}(?:\s+[1-5]{2})+$/.test(word))) add("polybiusd", "Polybius", 10);
  if (wordSeparated.every((word) => /^\.{1,5}(?:\s+\.{1,5})+$/.test(word))) add("tapd", "Tap code", 10);
  if (/^[a-z-]+(?:[\s/]+[a-z-]+)+$/i.test(value.trim())) {
    add("natod", "NATO", 12);
  }
  if (wordSeparated.every((word) => /^\d{1,2}(?:[\s,;-]+\d{1,2})+$/.test(word))) add("a1z26d", "A1Z26", 9);
  if (/[!-/:-@\[-`{-~]{2}/.test(value)) transforms.push({ operation: "rot47", method: "ROT47", weight: 1, terminal: true });
  if (transposition && value.length >= 4) {
    const method = transposition.format === "railfence" ? "Rail Fence" : "Scytale";
    transforms.push({ operation: transposition.format + "d", method, parameter: Number(transposition.value), key: transposition.value, weight: 6, terminal: true });
  }
  if (depth === 0 && value.length > 2) add("reverse", "Reverse", 0);

  if ((value.match(/[a-z]/gi)?.length ?? 0) >= Math.max(depth === 0 ? 2 : 3, compact.length * 0.55)) {
    for (let shift = 1; shift <= 25; shift++) {
      transforms.push({ operation: "caesard", method: shift === 13 ? "ROT13" : "Caesar", shift, key: String(shift), weight: 0, terminal: true });
    }
    transforms.push({ operation: "atbash", method: "Atbash", weight: 0, terminal: true });
    if (providedKey) transforms.push({ operation: "vigenered", method: "Vigenère", key: providedKey, weight: 6, terminal: true });
  }
  return transforms;
}

export function quickDecode(input: string, providedKey = "", transposition?: QuickDecodeKey): QuickDecodeResult {
  const text = input;
  if (!text.trim()) return { candidates: [], attempts: 0, decision: "uncertain" };
  if (new TextEncoder().encode(input).length > MAX_INPUT_BYTES) throw new CodecInputError("codecQuickLimit");
  if (providedKey && !isCodecLetterKey(providedKey)) throw new CodecInputError("codecInvalidKey");
  if (transposition) readTranspositionKey(transposition.value);
  const candidates = new Map<string, QuickDecodeCandidate>();
  const queue: { value: string; steps: QuickDecodeStep[] }[] = [{ value: text, steps: [] }];
  const queued = new Set([text]);
  let attempts = 0;
  for (let cursor = 0; cursor < queue.length && cursor < MAX_EXPANSIONS; cursor++) {
    const { value, steps } = queue[cursor];
    const canonicalText = canonicalBase64Text(value);
    for (const { operation, method, weight, key, shift, parameter, terminal } of transformsFor(value, providedKey, steps.length, transposition)) {
      attempts++;
      let interpretations: ReturnType<typeof interpretCodecBytes>;
      try {
        interpretations = isCodecByteFormat(operation)
          ? interpretCodecBytes(readCodecBytes(operation, value))
          : [{ value: transformText(operation, value, key) }];
      } catch { continue; }
      for (const { value: decoded, charset, evidence, bonus = 0 } of interpretations) {
        if (!decoded || decoded.trim() === value.trim() || decoded.trim() === text.trim() || decoded.length > MAX_INPUT_BYTES) continue;
        const readability = readableText(decoded);
        if (!readability) continue;
        const nextSteps = [...steps, { method, ...(shift === undefined ? {} : { shift }), ...(parameter === undefined ? {} : { parameter }), ...(charset ? { charset } : {}) }];
        // Explicit escape syntax and canonical text bytes are stronger evidence than an inferred charset.
        const canonical = (operation === "b64d" || operation === "b64ud") && canonicalText === decoded;
        const explicit = explicitSyntax.has(operation);
        const syntaxBonus = canonical || (explicit && !evidence) ? 22 : 0;
        const speculativePath = steps.some((step) => step.method === "Reverse");
        const score = readability.score + weight + bonus + syntaxBonus - 7 * steps.length
          - (speculativePath ? 14 : 0) - (evidence === "charsetGuess" && weight < 9 ? 15 : 0);
        const signals = evidence ? [evidence, ...readability.signals] : readability.signals;
        const previous = candidates.get(decoded);
        if (!previous || score > previous.score) candidates.set(decoded, { value: decoded, steps: nextSteps, score, signals });
        if (!terminal && evidence !== "charsetGuess" && nextSteps.length < MAX_PATH_LENGTH && queue.length < MAX_EXPANSIONS && !queued.has(decoded)) {
          queued.add(decoded);
          queue.push({ value: decoded, steps: nextSteps });
        }
      }
    }
  }
  const ranked = Array.from(candidates.values()).sort((a, b) => b.score - a.score || a.steps.length - b.steps.length).slice(0, MAX_RESULTS);
  const first = ranked[0];
  const original = readableText(text);
  const readable = original && (original.signals.includes("structured") ||
    (original.score >= 55 && original.signals.includes("words")));
  if (readable && (!first || first.score < original.score + 8)) {
    return { candidates: ranked, attempts, decision: "readable" };
  }
  if (!first) return { candidates: ranked, attempts, decision: "uncertain" };
  const method = first.steps[0].method;
  const directMatch = first.steps.length === 1 && directFormats.has(method) && first.score >= 42;
  const distinctive = directMatch || first.score >= 50 || method === "Morse";
  const margin = first.score - (ranked[1]?.score ?? 0);
  const decision = distinctive && (margin >= 3 || first.signals.includes("bom")) ? "decoded" : "uncertain";
  return { candidates: ranked, attempts, decision };
}
