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
import { MAX_PCAP_PACKETS, inspectFrame, parseClassicPcapPackets, parsePcapngPackets } from "../src/features/pcap/analyzer";
import { decodePacketFrame } from "../src/features/pcap/packetDetail";

function ethernetIpv4Tcp() {
  const frame = new Uint8Array(14 + 20 + 20 + 3);
  const view = new DataView(frame.buffer);
  frame.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]);
  frame[14] = 0x45;
  view.setUint16(16, 43, false);
  frame[22] = 64;
  frame[23] = 6;
  frame.set([10, 0, 0, 1, 10, 0, 0, 2], 26);
  view.setUint16(34, 12345, false);
  view.setUint16(36, 80, false);
  frame[46] = 0x50;
  frame[47] = 0x18;
  frame.set([0x47, 0x45, 0x54], 54);
  return frame;
}

function classicPcap(frames: Uint8Array[]) {
  const bytes = new Uint8Array(24 + frames.reduce((size, frame) => size + 16 + frame.length, 0));
  const view = new DataView(bytes.buffer);
  bytes.set([0xd4, 0xc3, 0xb2, 0xa1]);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true);
  let cursor = 24;
  for (const frame of frames) {
    view.setUint32(cursor, 1, true);
    view.setUint32(cursor + 8, frame.length, true);
    view.setUint32(cursor + 12, frame.length, true);
    bytes.set(frame, cursor + 16);
    cursor += 16 + frame.length;
  }
  return bytes;
}

const inspect = (frame: Uint8Array, linkType = 1) => inspectFrame(frame, 1, "--", null, frame.length, frame.length, linkType);

describe("PCAP frame inspection", () => {
  it("maps Ethernet, IPv4 and TCP fields to exact captured byte ranges", () => {
    const frame = ethernetIpv4Tcp();
    const layers = decodePacketFrame(frame, 1);
    expect(layers.map((layer) => layer.en)).toEqual(["Ethernet", "IPv4", "TCP", "Payload"]);
    expect(layers[1].fields.find((field) => field.en === "Source address")).toMatchObject({ value: "10.0.0.1", offset: 26, length: 4 });
    expect(layers[2].fields.find((field) => field.en === "Destination port")).toMatchObject({ value: "80", offset: 36, length: 2 });
    expect(layers[3]).toMatchObject({ offset: 54, length: 3 });
  });

  it("locates VLAN and UDP DNS header fields without losing absolute offsets", () => {
    const frame = new Uint8Array(14 + 4 + 20 + 8 + 12);
    const view = new DataView(frame.buffer);
    frame.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00]);
    view.setUint16(14, 7, false);
    view.setUint16(16, 0x0800, false);
    frame[18] = 0x45;
    view.setUint16(20, 40, false);
    frame[26] = 64;
    frame[27] = 17;
    view.setUint16(38, 53000, false);
    view.setUint16(40, 53, false);
    view.setUint16(42, 20, false);
    view.setUint16(46, 0x1234, false);
    const layers = decodePacketFrame(frame, 1);
    expect(layers.map((layer) => layer.en)).toEqual(["Ethernet", "VLAN tag", "IPv4", "UDP", "DNS"]);
    expect(layers[1]).toMatchObject({ offset: 14, length: 4 });
    expect(layers[4].fields[0]).toMatchObject({ value: "0x1234", offset: 46, length: 2 });
  });

  it("keeps truncated and unsupported frames bounded", () => {
    expect(decodePacketFrame(new Uint8Array([1, 2, 3]), 1)).toMatchObject([{ en: "Payload", offset: 0, length: 3 }]);
    expect(decodePacketFrame(new Uint8Array([1, 2, 3]), 999)).toMatchObject([{ en: "Unsupported link layer", offset: 0, length: 3 }]);
  });

  it("uses declared ARP address lengths and separates captured bytes from padding", () => {
    const frame = new Uint8Array(60);
    frame.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 6]);
    frame.set([0, 6, 8, 0, 2, 4, 0, 1, 1, 2, 192, 0, 2, 1, 3, 4, 192, 0, 2, 2], 14);
    const layers = decodePacketFrame(frame, 1);
    expect(layers.map(({ en, offset, length }) => [en, offset, length])).toEqual([["Ethernet", 0, 14], ["ARP", 14, 20], ["Padding", 34, 26]]);
    expect(layers[1].fields.find(({ en }) => en === "Address data")).toMatchObject({ offset: 22, length: 12, value: "12 B" });
    expect(layers[1].fields.some(({ en }) => en === "Sender IP")).toBe(false);
    expect(inspect(frame).packet).toMatchObject({ protocol: "ARP", info: "ARP · Opcode 1" });
    const truncated = frame.subarray(0, 25);
    expect(decodePacketFrame(truncated, 1).at(-1)).toMatchObject({ en: "ARP", offset: 14, length: 11 });
    expect(decodePacketFrame(truncated, 1).at(-1)?.fields.at(-1)).toMatchObject({ en: "Address data", offset: 22, length: 3, value: "3 / 12 B" });
    expect(inspect(truncated).packet).toMatchObject({ protocol: "ARP", info: "ARP · Opcode 1 · 11/20 B" });
  });

  it("bounds UDP and DNS by the datagram length and keeps trailing data separate", () => {
    const frame = new Uint8Array(64);
    frame.set(ethernetIpv4Tcp().subarray(0, 34));
    const view = new DataView(frame.buffer);
    view.setUint16(16, 44);
    frame[23] = 17;
    view.setUint16(34, 55000);
    view.setUint16(36, 53);
    view.setUint16(38, 8);
    expect(inspect(frame)).toMatchObject({ packet: { protocol: "UDP", info: "55000 -> 53 Len=0", payloadPreview: "" }, dns: null });
    expect(decodePacketFrame(frame, 1).slice(2).map(({ en, offset, length }) => [en, offset, length])).toEqual([
      ["UDP", 34, 8], ["Trailing IP data", 42, 16], ["Padding", 58, 6],
    ]);
  });

  it("uses the same stacked VLAN and IPv6 extension offsets for packet classification and fields", () => {
    const frame = new Uint8Array(22 + 40 + 8 + 8);
    const view = new DataView(frame.buffer);
    frame.set([0x88, 0xa8, 0, 7, 0x81, 0, 0, 8, 0x86, 0xdd], 12);
    frame[22] = 0x60;
    view.setUint16(26, 16);
    frame[29] = 64;
    frame.set([0x20, 1, 0x0d, 0xb8], 30);
    frame[45] = 1;
    frame.set([0x20, 1, 0x0d, 0xb8], 46);
    frame[61] = 2;
    frame[62] = 17;
    view.setUint16(70, 1234);
    view.setUint16(72, 5000);
    view.setUint16(74, 8);
    expect(decodePacketFrame(frame, 1).map(({ en, offset }) => [en, offset])).toEqual([
      ["Ethernet", 0], ["VLAN tag", 14], ["VLAN tag", 18], ["IPv6", 22], ["IPv6 extension header", 62], ["UDP", 70],
    ]);
    expect(inspect(frame).packet).toMatchObject({ protocol: "UDPv6", source: "2001:db8::1", destination: "2001:db8::2", sourcePort: 1234, destinationPort: 5000 });
  });

  it("shows fragment bytes independently of Ethernet padding and transport decoding", () => {
    const frame = new Uint8Array(60);
    frame.set(ethernetIpv4Tcp().subarray(0, 34));
    const view = new DataView(frame.buffer);
    view.setUint16(16, 36);
    view.setUint16(20, 0x2000);
    frame[23] = 17;
    frame.fill(0x41, 34, 50);
    expect(inspect(frame)).toMatchObject({ packet: { protocol: "IPv4 fragment", sourcePort: null, destinationPort: null }, dns: null, http: null });
    expect(decodePacketFrame(frame, 1).slice(2).map(({ en, offset, length }) => [en, offset, length])).toEqual([
      ["Fragment data", 34, 16], ["Padding", 50, 10],
    ]);

    const ipv6 = new Uint8Array(40 + 8 + 8);
    ipv6[0] = 0x60;
    ipv6[5] = 16;
    ipv6[6] = 44;
    ipv6[40] = 17;
    ipv6[43] = 8;
    expect(inspect(ipv6, 101).packet).toMatchObject({ protocol: "IPv6 fragment", sourcePort: null, destinationPort: null });
    expect(decodePacketFrame(ipv6, 101).map(({ en, offset, length }) => [en, offset, length])).toEqual([
      ["IPv6", 0, 40], ["IPv6 extension header", 40, 8], ["Fragment data", 48, 8],
    ]);
  });

  it("keeps TCP acknowledgments on HTTP ports classified as TCP", () => {
    const frame = ethernetIpv4Tcp().subarray(0, 54);
    new DataView(frame.buffer).setUint16(16, 40);
    frame[47] = 0x10;
    expect(inspect(frame)).toMatchObject({ packet: { protocol: "TCP", tcpFlags: "ACK", tcpPayloadLength: 0, payloadPreview: "" }, http: null });
  });

  it("keeps PCAPNG enhanced-packet frame offsets tied to source bytes", () => {
    const frame = ethernetIpv4Tcp();
    const paddedLength = Math.ceil(frame.length / 4) * 4;
    const epbLength = 32 + paddedLength;
    const bytes = new Uint8Array(28 + 20 + epbLength);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, 0x0a0d0d0a, true);
    view.setUint32(4, 28, true);
    view.setUint32(8, 0x1a2b3c4d, true);
    view.setUint16(12, 1, true);
    view.setUint32(24, 28, true);
    view.setUint32(28, 1, true);
    view.setUint32(32, 20, true);
    view.setUint16(36, 1, true);
    view.setUint32(40, 65535, true);
    view.setUint32(44, 20, true);
    view.setUint32(48, 6, true);
    view.setUint32(52, epbLength, true);
    view.setUint32(64, 1_000_000, true);
    view.setUint32(68, frame.length, true);
    view.setUint32(72, frame.length, true);
    bytes.set(frame, 76);
    view.setUint32(48 + epbLength - 4, epbLength, true);
    const parsed = parsePcapngPackets(bytes);
    expect(parsed.packets[0]).toMatchObject({ frameOffset: 76, linkType: 1, captured: frame.length });
    expect(bytes.subarray(parsed.packets[0].frameOffset, parsed.packets[0].frameOffset! + frame.length)).toEqual(frame);
  });

  it("records the raw frame offset and flags unread packets at the parser limit", () => {
    const one = classicPcap([ethernetIpv4Tcp()]);
    const parsed = parseClassicPcapPackets(one, true, false);
    expect(parsed.packets[0]).toMatchObject({ frameOffset: 40, linkType: 1 });
    expect(one.subarray(parsed.packets[0].frameOffset, parsed.packets[0].frameOffset! + parsed.packets[0].captured)).toEqual(ethernetIpv4Tcp());

    const bytes = classicPcap(Array.from({ length: MAX_PCAP_PACKETS + 1 }, () => new Uint8Array([0])));
    const limited = parseClassicPcapPackets(bytes, true, false);
    expect(limited.packets).toHaveLength(MAX_PCAP_PACKETS);
    expect(limited.packetLimitReached).toBe(true);
    expect(parseClassicPcapPackets(bytes.subarray(0, bytes.length - 17), true, false).packetLimitReached).toBe(false);
  });
});
