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
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import type { PcapTcpStream } from "../src/models";
import { filterPcapProtocols } from "../src/features/pcap/protocolDirectory";
import { parseTlsFromTcpStreams } from "../src/features/pcap/tls";

function uint16(value: number) {
  return [value >>> 8, value & 0xff];
}

function extension(type: number, body: number[]) {
  return [...uint16(type), ...uint16(body.length), ...body];
}

function clientHelloRecord() {
  const host = Array.from(new TextEncoder().encode("example.com"));
  const sniName = [0, ...uint16(host.length), ...host];
  const sni = [...uint16(sniName.length), ...sniName];
  const alpn = [0, 3, 2, 0x68, 0x32];
  const supportedVersions = [4, 0x03, 0x04, 0x03, 0x03];
  const groups = [0, 4, 0, 29, 0, 23];
  const pointFormats = [1, 0];
  const extensions = [
    ...extension(0, sni),
    ...extension(16, alpn),
    ...extension(43, supportedVersions),
    ...extension(10, groups),
    ...extension(11, pointFormats)
  ];
  const body = [
    0x03, 0x03,
    ...new Array(32).fill(0x11),
    0,
    0, 4, 0x13, 0x01, 0x13, 0x02,
    1, 0,
    ...uint16(extensions.length),
    ...extensions
  ];
  const handshake = [1, (body.length >>> 16) & 0xff, (body.length >>> 8) & 0xff, body.length & 0xff, ...body];
  return Uint8Array.from([22, 0x03, 0x01, ...uint16(handshake.length), ...handshake]);
}

function stream(bytes: Uint8Array): PcapTcpStream {
  return {
    key: "10.0.0.1:50000<->93.184.216.34:443",
    endpointA: "10.0.0.1:50000",
    endpointB: "93.184.216.34:443",
    firstTimestamp: "2026-08-16T06:00:00.000Z",
    lastTimestamp: "2026-08-16T06:00:00.000Z",
    packetCount: 1,
    payloadPacketCount: 1,
    bytesAtoB: bytes.length,
    bytesBtoA: 0,
    retransmittedBytes: 0,
    gapBytesAtoB: 0,
    gapBytesBtoA: 0,
    segments: [{
      packetNo: 1,
      timestamp: "2026-08-16T06:00:00.000Z",
      direction: "a-to-b",
      sequence: 1,
      streamOffset: 0,
      gapBefore: 0,
      bytes
    }]
  };
}

function pieces(parts: Array<{ bytes: Uint8Array; gap?: number }>): PcapTcpStream {
  const original = stream(new Uint8Array());
  let offset = 0;
  const segments = parts.map(({ bytes, gap = 0 }, index) => {
    offset += gap;
    const segment = {
      packetNo: index + 1, timestamp: `2026-08-16T06:00:${String(index).padStart(2, "0")}.000Z`,
      direction: "a-to-b" as const, streamOffset: offset, sequence: offset + 1, gapBefore: gap, bytes,
    };
    offset += bytes.length;
    return segment;
  });
  return { ...original, segments, packetCount: segments.length, payloadPacketCount: segments.length,
    lastTimestamp: segments.at(-1)?.timestamp ?? original.lastTimestamp,
    bytesAtoB: segments.reduce((total, part) => total + part.bytes.length, 0),
    gapBytesAtoB: segments.reduce((total, part) => total + part.gapBefore, 0),
  };
}

function record(payload: Uint8Array, version = 0x0303, type = 22) {
  return Uint8Array.from([type, ...uint16(version), ...uint16(payload.length), ...payload]);
}

function uint24(size: number) {
  return Buffer.from([size >>> 16, (size >>> 8) & 0xff, size & 0xff]);
}

function certificateHandshake(entries: Uint8Array[], tls13 = false) {
  const list = Buffer.concat(entries);
  const payload = Buffer.concat([tls13 ? Buffer.from([0]) : Buffer.alloc(0), uint24(list.length), list]);
  return Buffer.concat([Buffer.from([11]), uint24(payload.length), payload]);
}

function der(tag: number, ...contents: Uint8Array[]) {
  const body = Buffer.concat(contents);
  const length = body.length < 128 ? [body.length] : [0x81, body.length];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

function nameAttribute(oid: number[], tag: number, value: Uint8Array) {
  return der(0x30, der(0x06, Buffer.from(oid)), der(tag, value));
}

function readSyntheticCertificateName(...relativeNames: Buffer[]) {
  const algorithm = der(0x30, der(0x06, Buffer.from([0x2a, 0x03])));
  const name = der(0x30, ...relativeNames);
  const tbs = der(0x30, der(0x02, Buffer.of(1)), algorithm, name, der(0x30), name, der(0x30));
  const certificate = der(0x30, tbs, algorithm, der(0x03, Buffer.of(0)));
  const entries = [Buffer.concat([uint24(certificate.length), certificate])];
  const [result] = parseTlsFromTcpStreams([stream(record(certificateHandshake(entries)))]);
  return result.certificates[0];
}

const certificates = readFileSync(new URL("./fixtures/pcap-cert-chain.pem", import.meta.url), "utf8")
  .match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!
  .map((pem) => new X509Certificate(pem));

describe("PCAP TLS metadata parser", () => {
  it("extracts ClientHello SNI, ALPN, versions, cipher suites, and JA3", () => {
    const items = parseTlsFromTcpStreams([stream(clientHelloRecord())]);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      type: "ClientHello",
      sni: "example.com",
      alpn: ["h2"]
    });
    expect(items[0].negotiatedVersion).toContain("TLS 1.3");
    expect(items[0].cipherSuites).toEqual(["0x1301", "0x1302"]);
    expect(items[0].ja3).toContain("771,4865-4866");
    expect(items[0].ja3Hash).toMatch(/^[a-f0-9]{32}$/);
  });

  it("joins consecutive TCP segments and skips a handshake spanning a capture gap", () => {
    const hello = clientHelloRecord();
    const left = hello.subarray(0, 45);
    const right = hello.subarray(45);
    const intact = parseTlsFromTcpStreams([pieces([{ bytes: left }, { bytes: right }])]);
    expect(intact).toMatchObject([{ sni: "example.com", packetNo: 1, frameNumbers: [1, 2] }]);
    const separateHeader = parseTlsFromTcpStreams([pieces([{ bytes: hello.subarray(0, 5) }, { bytes: hello.subarray(5) }])]);
    expect(separateHeader).toMatchObject([{ sni: "example.com", packetNo: 2, frameNumbers: [1, 2] }]);
    const gap = parseTlsFromTcpStreams([pieces([{ bytes: left }, { bytes: right, gap: 8 }])]);
    expect(gap).toEqual([]);
    const recovered = parseTlsFromTcpStreams([pieces([{ bytes: left }, { bytes: right, gap: 8 }, { bytes: hello, gap: 3 }])]);
    expect(recovered).toMatchObject([{ packetNo: 3, timestamp: "2026-08-16T06:00:02.000Z", sni: "example.com" }]);
  });

  it("uses the packet and record version of each message and joins consecutive record fragments", () => {
    const hello = clientHelloRecord();
    const fragmented = record(hello.subarray(5, 29), 0x0301);
    const tail = record(hello.subarray(29));
    const later = record(hello.subarray(5));
    const report = parseTlsFromTcpStreams([pieces([{ bytes: fragmented }, { bytes: tail }, { bytes: later }])]);
    expect(report).toMatchObject([
      { recordVersion: "TLS 1.0", packetNo: 1, timestamp: "2026-08-16T06:00:00.000Z", frameNumbers: [1, 2] },
      { recordVersion: "TLS 1.2", packetNo: 3, timestamp: "2026-08-16T06:00:02.000Z" },
    ]);
    const interrupted = parseTlsFromTcpStreams([pieces([
      { bytes: fragmented }, { bytes: record(Uint8Array.of(0), 0x0303, 23) }, { bytes: tail },
    ])]);
    expect(interrupted).toEqual([]);
  });

  it("reads the ordered chain and SHA-256 of each complete certificate in both certificate list formats", () => {
    expect(certificates[0].verify(certificates[1].publicKey)).toBe(true);
    for (const tls13 of [false, true]) {
      const entries = certificates.map(({ raw }) => Buffer.concat([uint24(raw.length), raw, Buffer.alloc(tls13 ? 2 : 0)]));
      const [result] = parseTlsFromTcpStreams([stream(record(certificateHandshake(entries, tls13)))]);
      expect(result).toMatchObject({ type: "Certificate", certificates: [
        { subject: "CN=fixture.example.test, O=Forensics\\+\\+ QA", issuer: "CN=Fixture Root, O=Forensics\\+\\+ QA", serial: "1001" },
        { subject: "CN=Fixture Root, O=Forensics\\+\\+ QA", issuer: "CN=Fixture Root, O=Forensics\\+\\+ QA", serial: "1000" },
      ] });
      const capture = { httpItems: [], dnsItems: [], tlsItems: [result] };
      expect(filterPcapProtocols(capture, "Forensics++ QA").tls).toEqual([result]);
      expect(filterPcapProtocols(capture, "Forensics\\+\\+ QA").tls).toEqual([result]);
      expect(result.certificatesPartial).toBeUndefined();
      for (const [index, certificate] of certificates.entries()) {
        expect(result.certificates[index]).toMatchObject({
          size: certificate.raw.length,
          sha256: createHash("sha256").update(certificate.raw).digest("hex"),
          validFrom: new Date(certificate.validFrom).toISOString(),
          validTo: new Date(certificate.validTo).toISOString(),
        });
      }
    }
  });

  it("marks incomplete and capped certificate lists without publishing an incomplete entry", () => {
    const { raw } = certificates[0];
    const entry = Buffer.concat([uint24(raw.length), raw]);
    const [partial] = parseTlsFromTcpStreams([stream(record(certificateHandshake([entry, uint24(16)])))]);
    expect(partial.certificates).toHaveLength(1);
    expect(partial.certificatesPartial).toBe(true);
    const [truncatedExtensions] = parseTlsFromTcpStreams([stream(record(certificateHandshake([entry], true)))]);
    expect(truncatedExtensions).toMatchObject({ certificates: [], certificatesPartial: true });
    const longChain = certificateHandshake(Array.from({ length: 33 }, () => entry));
    const [capped] = parseTlsFromTcpStreams([pieces([
      { bytes: record(longChain.subarray(0, 10000)) }, { bytes: record(longChain.subarray(10000)) },
    ])]);
    expect(capped.certificates).toHaveLength(32);
    expect(capped.certificatesPartial).toBe(true);
    const [empty] = parseTlsFromTcpStreams([stream(record(certificateHandshake([])))]);
    expect(empty.certificates).toEqual([]);
    expect(empty.certificatesPartial).toBeUndefined();
  });

  it("keeps an invalid calendar day as captured instead of rolling it into another month", () => {
    const leaf = certificates[0];
    const der = Buffer.from(leaf.raw);
    const encoded = new Date(leaf.validFrom).toISOString().slice(2, 19).replace(/[-T:]/g, "") + "Z";
    const offset = der.indexOf(encoded);
    expect(offset).toBeGreaterThan(0);
    der.write("32", offset + 4, 2, "ascii");
    const [result] = parseTlsFromTcpStreams([stream(record(certificateHandshake([Buffer.concat([uint24(der.length), der])])))]);
    expect(result.certificates[0].validFrom).toBe(encoded.slice(0, 4) + "32" + encoded.slice(6));
  });

  it("keeps Unicode names, custom object identifiers, and relative name boundaries", () => {
    const commonName = nameAttribute([0x55, 0x04, 0x03], 0x1c, Buffer.from([0, 0, 0x8b, 0xc1, 0, 1, 0xf5, 0x0e]));
    const custom = nameAttribute([0x88, 0x37, 0x03], 0x0c, Buffer.from("case, O=notes + 附注"));
    const parsed = readSyntheticCertificateName(der(0x31, commonName, custom));
    const expected = "CN=证🔎+2.999.3=case\\, O\\=notes \\+ 附注";
    expect(parsed).toMatchObject({ subject: expected, issuer: expected });
  });

  it("keeps large OID components exact and does not assign a label to an incomplete OID", () => {
    const largeOid = [0x2a, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    const large = nameAttribute(largeOid, 0x13, Buffer.from("known"));
    const incomplete = nameAttribute([0x55, 0x04, 0x03, 0x81], 0x0c, Buffer.from("unlabeled"));
    const parsed = readSyntheticCertificateName(der(0x31, large), der(0x31, incomplete));
    expect(parsed.subject).toBe("1.2.18446744073709551617=known");
  });

  it("shows the encoded bytes of invalid strings and escapes invisible name controls", () => {
    const invalid = nameAttribute([0x55, 0x04, 0x03], 0x1c, Buffer.from([0, 0, 0xd8, 0]));
    const organization = nameAttribute([0x55, 0x04, 0x0a], 0x0c, Buffer.from("QA\u202E\n"));
    const parsed = readSyntheticCertificateName(der(0x31, invalid), der(0x31, organization));
    expect(parsed.subject).toBe("CN=#1C040000D800, O=QA\\E2\\80\\AE\\0A");
  });
});
