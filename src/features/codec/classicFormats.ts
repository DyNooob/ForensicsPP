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

import { CodecInputError } from "./constants";

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const polybiusAlphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ";
const tapAlphabet = "ABCDEFGHIJLMNOPQRSTUVWXYZ";
const natoWords = "Alfa Bravo Charlie Delta Echo Foxtrot Golf Hotel India Juliett Kilo Lima Mike November Oscar Papa Quebec Romeo Sierra Tango Uniform Victor Whiskey X-ray Yankee Zulu".split(" ");

type LetterCode = "bacon" | "a1z26" | "polybius" | "tap" | "nato";
const letterCodes: Record<LetterCode, string[]> = {
  bacon: Array.from(alphabet, (_, index) => index.toString(2).padStart(5, "0").replace(/0/g, "A").replace(/1/g, "B")),
  a1z26: Array.from(alphabet, (_, index) => String(index + 1)),
  polybius: Array.from(polybiusAlphabet, (_, index) => String(Math.floor(index / 5) + 1) + String(index % 5 + 1)),
  tap: Array.from(tapAlphabet, (_, index) => ".".repeat(Math.floor(index / 5) + 1) + " " + ".".repeat(index % 5 + 1)),
  nato: natoWords,
};

function codeAlphabet(format: LetterCode) {
  return format === "polybius" ? polybiusAlphabet : format === "tap" ? tapAlphabet : alphabet;
}

export function encodeLetterCode(input: string, format: LetterCode) {
  if (!/^[A-Za-z\s]*$/.test(input)) throw new CodecInputError("codecLettersOnly");
  const codes = letterCodes[format];
  const letters = codeAlphabet(format);
  return input.trim().toUpperCase().split(/\s+/).map((word) =>
    Array.from(word, (character) => {
      const letter = format === "polybius" && character === "J" ? "I" : format === "tap" && character === "K" ? "C" : character;
      return codes[letters.indexOf(letter)];
    }).join(" ")
  ).join(" / ");
}

export function decodeLetterCode(input: string, format: LetterCode) {
  const tokens = input.trim().split(/\s*\/\s*/);
  const codes = letterCodes[format];
  const letters = codeAlphabet(format);
  return tokens.map((word) => {
    if (!word) return "";
    let symbols = word.split(format === "a1z26" ? /[\s,;-]+/ : format === "tap" ? /[\s|]+/ : /\s+/);
    if (format === "bacon") {
      const compact = word.replace(/\s+/g, "");
      if (!/^(?:[ab]{5})+$/i.test(compact)) throw new CodecInputError("codecInvalidLetterCode");
      symbols = compact.match(/.{5}/g) ?? [];
    } else if (format === "polybius") {
      const compact = word.replace(/\s+/g, "");
      if (!/^(?:[1-5]{2})+$/.test(compact)) throw new CodecInputError("codecInvalidLetterCode");
      symbols = compact.match(/.{2}/g) ?? [];
    } else if (format === "tap") {
      if (symbols.length % 2) throw new CodecInputError("codecInvalidLetterCode");
      symbols = symbols.filter((_, index) => index % 2 === 0).map((symbol, index) => symbol + " " + symbols[index * 2 + 1]);
    }
    return symbols.map((symbol) => {
      const normalized = symbol.toLowerCase();
      const index = codes.findIndex((code) => code.toLowerCase() === normalized);
      if (index < 0) throw new CodecInputError("codecInvalidLetterCode");
      return letters[index];
    }).join("");
  }).join(" ");
}

export function readTranspositionKey(key: string) {
  const text = key.trim();
  const value = Number(text);
  if (!/^\d{1,2}$/.test(text) || value < 2 || value > 99) throw new CodecInputError("codecInvalidTranspositionKey");
  return value;
}

export function scytale(input: string, width: number, decode: boolean) {
  const characters = Array.from(input);
  if (characters.length <= width) return input;
  const longColumns = characters.length % width;
  const shortLength = Math.floor(characters.length / width);
  if (decode) {
    const starts = Array.from({ length: width }, (_, column) => column * shortLength + Math.min(column, longColumns));
    return characters.map((_, index) => characters[starts[index % width] + Math.floor(index / width)]).join("");
  }
  const columns = Array.from({ length: width }, () => "");
  for (let index = 0; index < characters.length; index++) columns[index % width] += characters[index];
  return columns.join("");
}

export function encodeCodePoints(input: string) {
  return Array.from(input, (character) => "U+" + character.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")).join(" ");
}

export function decodeCodePoints(input: string) {
  const compact = input.trim();
  if (!/^(?:U\+[0-9a-f]{4,6}[\s,;]*)+$/i.test(compact)) throw new CodecInputError("codecInvalidCodePoint");
  return (compact.match(/[0-9a-f]{4,6}/gi) ?? []).map((token) => {
    const value = Number.parseInt(token, 16);
    if (value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) throw new CodecInputError("codecInvalidCodePoint");
    return String.fromCodePoint(value);
  }).join("");
}
