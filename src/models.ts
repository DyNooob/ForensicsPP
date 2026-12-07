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

import type { IsoBox, IsoBoxProblem } from "./features/isobmff/boxes";
import type { ToolId } from "./config/app";
import type { WorkspaceActivity, WorkspaceUnsavedChanges } from "./core/runtime/workspaceActivity";

export type HashBundle = {
  md5: string;
  sha1: string;
  sha256: string;
  sha512: string;
  sha3: string;
  keccak512?: string;
  sm3: string;
};

export type Lang = "zh" | "en";
export type ThemeMode = "light" | "dark" | "auto";
export type OpenWorkspace = { id: ToolId; title: string; unsaved?: WorkspaceUnsavedChanges; activity?: WorkspaceActivity; sessionData?: boolean };
export type AppCommand = {
  id: string;
  toolId?: ToolId;
  group: string;
  label: string;
  hint: string;
  run: () => void;
  close?: { label: string; run: (trigger: HTMLButtonElement) => void };
  stopTask?: { label: string; buttonLabel: string; run: () => void };
};

export type PngChunkInfo = {
  offset: number;
  dataOffset: number;
  endOffset: number;
  type: string;
  length: number;
  crc: string;
  computed: string;
  ok: boolean;
  ancillary: boolean;
  privateUse: boolean;
  safeToCopy: boolean;
  entropy: number;
  hexPreview: string;
  preview: string;
  risk: string[];
};

export type PngTextEntry = {
  chunk: string;
  offset: number;
  keyword: string;
  text: string;
  compressed: boolean;
  languageTag?: string;
  translatedKeyword?: string;
  decodeError?: "header" | "compression" | "data";
};

export type PngAnalysis = {
  name: string;
  size: number;
  rows: Array<[string, string]>;
  chunks: PngChunkInfo[];
  textEntries: PngTextEntry[];
  findings: Array<{ level: string; title: string; detail: string }>;
  trailer: Uint8Array;
  trailerPreview: string;
  trailerSha256: string;
  trailerEntropy: number;
  trailerSignatures: Array<{ label: string; offset: number }>;
  repairNotes: string[];
};

export type ImageAutoInsight = {
  level: string;
  title: string;
  detail: string;
  action: string;
  previewLabel?: string;
  previewSrc?: string;
};

export type ImageDisplayItem = {
  level: string;
  label: string;
  src: string;
  role: string;
  reason: string;
  action: string;
  rows: Array<[string, string]>;
};

export type ImageDecodedSignal = {
  source: string;
  type: string;
  level: string;
  value: string;
  detail: string;
  rows: Array<[string, string]>;
};

export type ImageEvidenceBoardItem = {
  level: string;
  title: string;
  detail: string;
  action: string;
  previewLabel?: string;
  previewSrc?: string;
  rows: Array<[string, string]>;
};

export type ImagePriorityReveal = {
  level: string;
  title: string;
  result: string;
  reason: string;
  previewLabel?: string;
  previewSrc?: string;
  value?: string;
  rows: Array<[string, string]>;
};

export type ImageAutoAssessment = {
  level: string;
  title: string;
  subtitle: string;
  primaryAction: string;
  items: Array<{ label: string; value: string; level: string; detail: string }>;
};

export type ImageTriageRow = {
  area: string;
  verdict: string;
  level: string;
  evidence: string;
  display: string;
  action: string;
};

export type ImageScanStep = {
  stage: string;
  status: string;
  level: string;
  evidence: string;
  display: string;
  next: string;
  previewLabel?: string;
  previewSrc?: string;
};

export type ImageTiffDirectoryRef = { page: number; offset: number };
export type ImageTiffPageSource = ImageTiffDirectoryRef & { width: number; height: number; rendering: "rgba8" | "browser" };
export type ImagePixelScope = { width: number; height: number; sourceWidth: number; sourceHeight: number; tiffPage?: ImageTiffPageSource };

export type ImageRepairCopy = {
  filename: string;
  method: "png-dimensions" | "container-adjustment" | "png-rebuild";
  label: string;
  notes: string[];
  extension: string;
  mime: string;
  bytes: Uint8Array;
  preview?: { src: string; width: number; height: number };
};

export type ImageInfo = {
  name: string;
  size: number;
  type: string;
  decoded: boolean;
  width: number;
  height: number;
  dataUrl: string;
  tiffPixelPreview?: { offset: number; bits: number; orientation: number; compression: number };
  repairStatus: string;
  recoveryRows: Array<[string, string]>;
  exif: Record<string, unknown>;
  containerFindings?: Array<{ level: string; title: string; detail: string }>;
  hiddenFindings?: Array<{ level: string; title: string; detail: string }>;
  structureRows: Array<[string, string]>;
  hiddenRows: Array<[string, string]>;
  trailerBytes: Uint8Array;
  trailerPreview: string;
  trailerText: string;
  lsbCandidates: Array<{ mode: string; text: string }>;
  hiddenPayloads: Array<{ label: string; source: string; offset: number; offsetBasis: "file" | "lsb-stream"; size: number; extension: string; mime: string; preview: string; bytes: Uint8Array }>;
  hiddenScan?: { pixelScope?: ImagePixelScope; tiffDirectory?: ImageTiffDirectoryRef };
  channelScope?: ImagePixelScope;
  dimensionRecovery?: Omit<import("./features/png/dimensionRecovery").PngDimensionRecovery, "candidates"> & { candidates: Array<{ width: number; height: number; crcMatch: boolean }> };
  repairCopies?: ImageRepairCopy[];
  pngTextEntries: PngTextEntry[];
  pngChunks: PngChunkInfo[];
  autoRevealPreviews: Array<{ label: string; src: string; detail: string }>;
  channelDataUrls: {
    red: string;
    green: string;
    blue: string;
    alpha: string;
    lsb: string;
    lsbRed: string;
    lsbGreen: string;
    lsbBlue: string;
    lowBitHeatmap: string;
    noiseMap: string;
    bitPlanes: Array<{ label: string; src: string }>;
  };
  formatLayers: ImageFormatLayer[];
};

export type ImageFinding = { level: "info" | "warn" | "danger"; title: string; detail: string };

export type GifFrame = {
  index: number;
  offset: number;
  dataOffset: number;
  endOffset: number;
  controlOffset: number | null;
  startCentiseconds: number;
  left: number;
  top: number;
  width: number;
  height: number;
  disposalMethod: string;
  transparentFlag: boolean;
  transparentColorIndex: number;
  delayCentiseconds: number;
  localColorTable: boolean;
};
export type GifStructure = {
  version: string;
  logicalEnd: number;
  screenWidth: number;
  screenHeight: number;
  globalColorTable: boolean;
  globalColorTableSize: number;
  backgroundIndex: number;
  pixelAspectRatio: number;
  loopCount: number | null;
  frameCount: number;
  durationCentiseconds: number;
  frames: GifFrame[];
  commentCount: number;
  comments: string[];
  applicationExtensions: string[];
  trailingBytes: number;
};
export type JpegThumbnail = {
  encoding: "jpeg" | "rgb" | "indexed";
  offset: number;
  dataOffset: number;
  endOffset: number;
  width: number;
  height: number;
};
export type JpegMarker = {
  marker: string;
  offset: number;
  dataOffset: number;
  endOffset: number;
  label: string;
  detail?: string;
  thumbnail?: JpegThumbnail;
  invalidThumbnail?: boolean;
};
export type JpegStructure = {
  logicalEnd: number;
  markerCount: number;
  markers: JpegMarker[];
  sof: { width: number; height: number; precision: number; components: number } | null;
  app0: { version: string; density: string } | null;
  hasExif: boolean;
  hasXmp: boolean;
  hasAdobe: boolean | null;
  commentCount: number;
  comments: string[];
  hasThumbnail: boolean;
  thumbnailCount: number;
};
export type WebpChunk = { fourcc: string; size: number; offset: number; dataOffset: number; dataEnd: number; endOffset: number };
export type WebpFrame = {
  index: number;
  offset: number;
  endOffset: number;
  startTimeMs: number | null;
  left: number;
  top: number;
  width: number;
  height: number;
  durationMs: number;
  blend: boolean;
  disposeToBackground: boolean;
  hasAlpha: boolean;
  bitstream: { fourcc: "VP8 " | "VP8L"; offset: number; endOffset: number };
  alpha: { offset: number; endOffset: number } | null;
};
export type WebpStructure = {
  logicalEnd: number;
  declaredEnd: number | null;
  chunkCount: number;
  chunks: WebpChunk[];
  hasVp8x: boolean;
  canvasWidth: number;
  canvasHeight: number;
  hasAlpha: boolean;
  isAnimation: boolean;
  hasExif: boolean;
  hasXmp: boolean;
  hasIcc: boolean;
  declaredFeatures: string[];
  loopCount: number | null;
  backgroundRgba: string | null;
  frameCount: number;
  invalidFrameCount: number;
  durationMs: number;
  frames: WebpFrame[];
};
export type BmpRange = { offset: number; end: number };
export type BmpStructure = {
  dibHeaderType: string;
  width: number;
  height: number;
  planes: number;
  bpp: number;
  compression: number;
  compressionName: string;
  importantColors: number;
  colorMasks: { red: number; green: number; blue: number; alpha: number } | null;
  declaredEnd: number | null;
  logicalEnd: number;
  pixelOffset: number | null;
  rowStride: number | null;
  topDown: boolean | null;
  dib: BmpRange | null;
  masks: BmpRange | null;
  palette: (BmpRange & { entryBytes: 3 | 4; entries: number; declaredEntries: number }) | null;
  pixels: BmpRange | null;
  scanlines: { colorBytes: number; storedRows: number } | null;
  profile: (BmpRange & { kind: "linked" | "embedded" }) | null;
};
export type TiffEntry = {
  tag: number;
  tagName: string;
  type: string;
  count: number;
  value: string | null;
  issue?: "out-of-range" | "unsupported-type" | "empty";
  previewLimited?: boolean;
};
export type TiffDirectoryLink = {
  kind: "next" | "subifd" | "exif" | "gps" | "interop" | "ifd";
  target: number;
  fieldOffset?: number;
};
export type TiffDirectoryRecord = {
  offset: number;
  end: number;
  declaredEnd: number;
  entryCount: number;
  declaredEntryCount: number;
  nextIfdOffset: number | null;
  raster?: { width: number; height: number; orientation: number };
  parent?: { offset: number; kind: TiffDirectoryLink["kind"] };
  links: TiffDirectoryLink[];
};
export type TiffReferencedExtent = { status: "resolved"; end: number; trailingBytes: number }
  | { status: "unresolved"; reason: "header" | "directory" | "cycle" | "limit" | "field" | "range" | "unsupported-offsets" };
export type TiffStructure = {
  endian: "little" | "big" | null;
  magic: number | null;
  ifd0Offset: number | null;
  entryCount: number;
  declaredEntryCount: number | null;
  nextIfdOffset: number | null;
  entries: TiffEntry[];
  directories: TiffDirectoryRecord[];
  directoryLimitReached: boolean;
  referencedExtent: TiffReferencedExtent;
  width: number | null;
  height: number | null;
};
export type HeifDirectoryIssue = {
  parentOffset: number;
  problem: IsoBoxProblem;
} | {
  parentOffset: number;
  declaredChildren: number;
  parsedChildren: number;
};
export type HeifStructure = {
  majorBrand: string;
  minorVersion: number;
  compatibleBrands: string[];
  brandCount: number;
  hasMeta: boolean;
  hasMdia: boolean;
  hasImageData: boolean;
  usesEofBox: boolean;
  width: number | null;
  height: number | null;
  boxCount: number;
  boxes: IsoBox[];
  nestedBoxes: Array<IsoBox & { parentOffset: number }>;
  directoryIssues: HeifDirectoryIssue[];
  parsedEnd: number;
  logicalEnd: number;
  problem: IsoBoxProblem | null;
  nestedProblem: IsoBoxProblem | null;
};
export type ImageFormatLayer =
  | { format: "PNG"; rows: Array<[string, string]>; findings: ImageFinding[] }
  | { format: "GIF"; rows: Array<[string, string]>; findings: ImageFinding[]; gif: GifStructure }
  | { format: "JPEG"; rows: Array<[string, string]>; findings: ImageFinding[]; jpeg: JpegStructure }
  | { format: "WEBP"; rows: Array<[string, string]>; findings: ImageFinding[]; webp: WebpStructure }
  | { format: "BMP"; rows: Array<[string, string]>; findings: ImageFinding[]; bmp: BmpStructure }
  | { format: "TIFF"; rows: Array<[string, string]>; findings: ImageFinding[]; tiff: TiffStructure }
  | { format: "HEIF/AVIF"; rows: Array<[string, string]>; findings: ImageFinding[]; heif: HeifStructure };

export type PcapInfo = {
  name: string;
  size: number;
  signature: string;
  format: string;
  endian: string;
  version: string;
  snaplen: number | null;
  linkType: number | null;
  sha256: string;
  summary: PcapSummary | null;
  packetLimitReached?: boolean;
  captureBytesParsed?: number;
  captureStopReason?: "packet-limit" | "invalid-record";
  packets: PcapPacket[];
  conversations: PcapConversation[];
  tcpStreams: PcapTcpStream[];
  endpoints: PcapEndpointStat[];
  portStats: PcapPortStat[];
  httpItems: PcapHttpItem[];
  dnsItems: PcapDnsItem[];
  tlsItems: PcapTlsHandshake[];
  extractedFiles: PcapExtractedFile[];
  streamBytesLimited?: boolean;
  extractedBytesLimited?: boolean;
  iocs: IocRecord[];
  timeline: PcapTimelineBucket[];
  events: PcapTimelineEvent[];
  evidenceMatrix: PcapEvidenceMatrixRow[];
  briefing: string;
  findings: Array<{ level: string; title: string; detail: string }>;
};

export type PcapEvidenceMatrixRow = {
  area: string;
  verdict: string;
  level: string;
  metric: string;
  evidence: string;
  action: string;
};

export type SqlColumn = {
  name: string;
  type: string;
};

export type SqlDumpRow = Record<string, string | null>;

export type SqlTable = {
  name: string;
  columns: SqlColumn[];
  rows: SqlDumpRow[];
  insertRows: number;
};

export type SqlFinding = {
  table: string;
  column: string;
  type: string;
  sample: string;
};

export type SqlParseResult = {
  name: string;
  size: number;
  statementCount: number;
  unsupportedDataStatements?: number;
  tables: SqlTable[];
  findings: SqlFinding[];
};

export type ArchiveEntry = {
  name: string;
  directory: string;
  extension: string;
  role?: string;
  method: number;
  compressed: number;
  uncompressed: number;
  encrypted: boolean;
  crc: string;
  extractedSize?: number;
  sha256?: string;
  signature?: string;
  preview?: string;
  data?: Uint8Array;
  risk: string[];
};

export type ArchiveEvidenceRow = {
  area: string;
  count: string;
  level: string;
  primary: string;
  risk: string;
  action: string;
};

export type CaseEvidenceFile = {
  name: string;
  size: number;
  type: string;
  lastModified?: string;
  sha256?: string;
  /**
   * Forensic identity. Derived from a SHA-256 digest (`sha256:<hex>`) when one
   * is available, otherwise `pending:<uuid>` to make the unresolved state explicit.
   * Optional for backward compatibility with pre-beta.6 records (.fppcase imports, legacy results).
   */
  /**
   * Forensic identity: a stable object identity assigned by the workbench at
   * acquisition (`evid:<uuid>`), independent of content. The SHA-256 digest is
   * tracked separately in `sha256` and used only as a verification fingerprint —
   * it must never be used as the identity. Optional for backward compatibility
   * with pre-beta.6 records (.fppcase imports, legacy results).
   */
  id?: string;
  /**
   * Provenance of the evidence file within the workbench. Optional for backward compatibility.
   */
  source?: "upload" | "handoff" | "carve" | "case-import" | "case-package" | "unknown";
  /**
   * Verification state. Optional for backward compatibility; defaults to "unverified".
   */
  verification?: "match" | "mismatch" | "missing" | "unverified";
  /**
   * Provenance for a Derived Artifact: traces this evidence back to the Source
   * Evidence / Analysis Run / Artifact it was derived from (via Tool Handoff).
   * Present only when `source` is `"handoff"` or `"carve"`.
   */
  lineage?: {
    originEvidenceId: string;
    originRunId?: string;
    originResultId?: string;
    originArtifactId?: string;
  };
};

export type CaseTimelineEvent = Pick<TimelineEvent,
  "iso" | "local" | "raw" | "format" | "line" | "column" | "source" | "sourceId" | "context" | "contextTruncated" | "matchingContext" | "epochMs" | "timeBasis"
>;

export type CaseNote = {
  id: string;
  tool: string;
  title: string;
  content: string;
  summary?: string;
  markdown?: string;
  description?: string;
  route?: string;
  sourceUrl?: string;
  contentSha256?: string;
  evidenceFiles?: CaseEvidenceFile[];
  timelineEvents?: CaseTimelineEvent[];
  findings?: import("./features/analysis/result").AnalysisFinding[];
  analysisRunId?: string;
  analysisResultId?: string;
  coverage?: import("./features/analysis/result").AnalysisCoverage;
  limitations?: import("./features/analysis/result").AnalysisLimitation[];
  indicators?: import("./features/analysis/result").AnalysisIndicator[];
  artifacts?: import("./features/analysis/result").AnalysisArtifact[];
  createdAt: string;
};

export type CaseRiskLevel = "critical" | "review" | "normal";

export type CaseReportMeta = {
  caseName: string;
  examiner: string;
  organization: string;
  evidenceId: string;
  timezone: string;
  classification: string;
  remarks: string;
};

export type BatchHashRow = {
  index?: number;
  name: string;
  size: number;
  lastModified?: string;
  extension?: string;
  signature?: string;
  mime?: string;
  entropy?: number;
  firstBytes?: string;
  risk?: string[];
  md5?: string;
  sha1?: string;
  sha256?: string;
  sha512?: string;
  sha3?: string;
  keccak512?: string;
  sm3?: string;
  relativePath?: string;
  sm3Skipped?: boolean;
  hashError?: string;
  ambiguousExpectedPath?: boolean;
  matched?: boolean;
  matchedAlgorithms?: string[];
  matchedExpectedHashes?: string[];
  matchedExpectedLabels?: string[];
};

export type BatchHashLedgerRow = {
  claim: string;
  scope: string;
  level: string;
  evidence: string;
  result: string;
  action: string;
};

export type PcapSummary = {
  packetCount: number;
  totalCaptured: number;
  firstTimestamp: string;
  lastTimestamp: string;
  topTalkers: Array<[string, number]>;
  topServices: Array<[string, number]>;
  serviceStats?: PcapServiceStat[];
  unattributedTransport?: { packets: number; bytes: number };
  protocols: Array<[string, number]>;
  dnsNames: string[];
  httpHosts: string[];
};

export type PcapPacket = {
  no: number;
  frameOffset?: number;
  linkType?: number | null;
  timestamp: string;
  deltaMs: number | null;
  captured: number;
  original: number;
  protocol: string;
  source: string;
  destination: string;
  sourcePort: number | null;
  destinationPort: number | null;
  flow: string;
  info: string;
  payloadPreview: string;
  hexPreview?: string;
  payloadBytes: Uint8Array;
  transportProtocol?: "TCP" | "UDP";
  applicationProtocols?: ("DNS" | "HTTP" | "TLS")[];
  tcpSequence?: number;
  tcpAcknowledgment?: number;
  tcpFlags?: string;
  tcpPayloadSequence?: number;
  tcpPayloadLength?: number;
  tcpFinSequence?: number;
  tcpStreamKey?: string;
};

export type PcapTcpStreamSegment = {
  packetNo: number;
  timestamp: string;
  direction: "a-to-b" | "b-to-a";
  sequence: number;
  streamOffset: number;
  gapBefore: number;
  bytes: Uint8Array;
};

export type PcapTcpStream = {
  key: string;
  endpointA: string;
  endpointB: string;
  firstTimestamp: string;
  lastTimestamp: string;
  packetCount: number;
  payloadPacketCount: number;
  bytesAtoB: number;
  bytesBtoA: number;
  retransmittedBytes: number;
  gapBytesAtoB: number;
  gapBytesBtoA: number;
  sequenceBoundsChecked?: true;
  startSequenceAtoB?: number;
  startSequenceBtoA?: number;
  finSequenceAtoB?: number;
  finSequenceBtoA?: number;
  tailGapBytesAtoB?: number;
  tailGapBytesBtoA?: number;
  segments: PcapTcpStreamSegment[];
};

export type PcapConversation = {
  key: string;
  protocol: string;
  applicationProtocols?: string[];
  endpointA: string;
  endpointB: string;
  packets: number;
  bytes: number;
  firstTimestamp: string;
  lastTimestamp: string;
  risk: string[];
};

export type PcapEndpointStat = {
  endpoint: string;
  packetsSent: number;
  packetsReceived: number;
  bytesSent: number;
  bytesReceived: number;
  protocols: string[];
  ports: string[];
  firstTimestamp: string;
  lastTimestamp: string;
  risk: string[];
};

export type PcapPortStat = {
  protocol: string;
  port: number;
  packets: number;
  bytes: number;
  endpoints: string[];
  risk: string[];
};

export type PcapServiceStat = {
  protocol: "TCP" | "UDP";
  port: number;
  packets: number;
  bytes: number;
  endpoints: string[];
  evidence: ("tcp-opening" | "application")[];
};

export type PcapTimelineBucket = {
  index: number;
  label: string;
  startTimestamp: string;
  endTimestamp: string;
  packets: number;
  bytes: number;
  protocols: Array<[string, number]>;
  topProtocol: string;
};

export type PcapTimelineEvent = {
  level: string;
  timestamp: string;
  title: string;
  detail: string;
  packetNo?: number;
  flow?: string;
};

export type PcapHttpItem = {
  packetNo: number;
  frameNumbers?: number[];
  timestamp: string;
  source: string;
  destination: string;
  host: string;
  line: string;
  method: string;
  path: string;
  userAgent: string;
  contentType: string;
  bodySize: number;
  /** Captures from older workspaces may lack framing evidence. */
  bodyState?: "complete" | "partial" | "unverified";
  expectedBodySize?: number;
  bodyPreview: string;
  bodySha256: string;
  risk: string[];
  /** TCP stream key this message belongs to, when known. */
  streamKey: string;
  /** Raw HTTP header block (request or status line + headers). */
  headers: string;
  /** Whether this is a request or a response message. */
  role: "request" | "response";
};

export type PcapExtractedFile = {
  packetNo: number;
  timestamp: string;
  source: string;
  destination: string;
  host: string;
  path: string;
  contentType: string;
  framing?: "content-length" | "chunked" | "connection-close";
  filename: string;
  size: number;
  sha256: string;
  signature: string;
  preview: string;
  risk: string[];
  bytes: Uint8Array;
};


export type X509CertificateFields = {
  subject: string;
  issuer: string;
  serial: string;
  validFrom: string;
  validTo: string;
};

export type PcapTlsCertificate = Partial<X509CertificateFields> & {
  size: number;
  sha256: string;
};

export type PcapTlsHandshake = {
  streamKey: string;
  packetNo?: number;
  frameNumbers?: number[];
  direction: "a-to-b" | "b-to-a";
  timestamp: string;
  source: string;
  destination: string;
  type: "ClientHello" | "ServerHello" | "Certificate";
  recordVersion: string;
  negotiatedVersion: string;
  sni: string;
  alpn: string[];
  cipherSuites: string[];
  extensions: string[];
  ja3?: string;
  ja3Hash?: string;
  ja3s?: string;
  ja3sHash?: string;
  certificates: PcapTlsCertificate[];
  certificatesPartial?: boolean;
};

export type PcapDnsItem = {
  packetNo: number;
  timestamp: string;
  source: string;
  destination: string;
  name: string;
  type: string;
  transport?: "UDP" | "TCP";
  role?: "query" | "response";
  transactionId?: number;
  responseCode?: string;
  truncated?: boolean;
  endPacketNo?: number;
  frameNumbers?: number[];
  answerCount?: number;
  answers?: { name: string; type: string; ttl: number; value?: string }[];
};

export type YaraStringDef = {
  id: string;
  kind: "text" | "hex" | "regex";
  pattern: string;
  modifiers: string[];
  regexFlags?: string;
};

export type YaraRuleDef = {
  name: string;
  namespace: string;
  tags: string[];
  meta: Array<[string, string]>;
  strings: YaraStringDef[];
  condition: string;
  errors: string[];
  isPrivate?: boolean;
  isGlobal?: boolean;
  sourceRange?: { start: number; end: number };
};

export type YaraStringHit = {
  id: string;
  pattern: string;
  count: number;
  countIsLowerBound: boolean;
  offsets: number[];
  matches: Array<{ offset: number; length: number; context?: string }>;
  preview: string;
  contexts: string[];
};

export type YaraRuleResult = {
  rule: YaraRuleDef;
  matched: boolean;
  score: string;
  hits: YaraStringHit[];
  condition: string;
  errors: string[];
};

export type YaraScanResult = {
  rows: Array<[string, string]>;
  results: YaraRuleResult[];
  findings: Array<{ level: string; title: string; detail: string }>;
  warnings: string[];
  coverage: {
    sourceBytes: number;
    sampleOffset: number;
    scannedBytes: number;
    engineMatchLimit: number;
    countConditionsMayBeLimited: boolean;
  };
};

export type YaraBatchRow = {
  name: string;
  size: number;
  matchedRules: string[];
  matchCount: number;
  stringHits: number;
  warnings: string[];
};

export type TimelineTimeBasis =
  | { kind: "explicit" | "date-only"; zone: string; offsetMinutes: number }
  | { kind: "assumed"; zone: string; offsetMinutes: number; assumedYear?: number; alternateIso?: string }
  | { kind: "inferred"; alternatives: number };

export type TimelineEvent = {
  id: string;
  iso: string;
  local: string;
  raw: string;
  format: string;
  category?: string;
  line: number;
  column?: number;
  source: string;
  sourceId?: string;
  context: string;
  contextTruncated?: boolean;
  matchingContext?: { text: string; column: number };
  epochMs?: number;
  timeBasis?: TimelineTimeBasis;
  risk?: string[];
};

export type FileSignatureDef = {
  bytes: string;
  label: string;
  extensions: string[];
  offset?: number;
};

export type FileEmbeddedSignature = {
  label: string;
  offset: number;
  size: number;
  sha256: string;
  extension: string;
  mime: string;
  preview: string;
  risk: string[];
  confidence?: "low" | "medium" | "high";
  extent?: "exact" | "structural" | "heuristic" | "unknown" | "repaired";
  detail?: string;
  repaired?: boolean;
  repairNote?: string;
  parentOffset?: number;
  depth?: number;
  virtualPath?: string;
  sourceOffset?: number | null;
  objectKey?: string;
  parentKey?: string;
  entryNumber?: number;
  origin?: "signature" | "archive-entry" | "decompressed";
  bytes: Uint8Array;
};

export type FileAnalysis = {
  size: number;
  rows: Array<[string, string]>;
  binaryRows: Array<[string, string]>;
  signatures: Array<{ label: string; signature: string; offset: number; extensions: string[] }>;
  embeddedSignatures: FileEmbeddedSignature[];
  stringAnalysis: StringsAnalysis;
  sideEvidenceScope: string;
  findings: Array<{ level: string; title: string; detail: string }>;
  hexPreview: string;
  asciiPreview: string;
  trailerRows: Array<[string, string]>;
  trailerPreview: string;
  trailerBytes: Uint8Array;
  sections: Array<Record<string, string>>;
};

export type IocRecord = {
  id: string;
  type: string;
  value: string;
  normalized: string;
  line: number;
  lines: number[];
  count: number;
  context: string;
  contexts: string[];
  defanged: string;
  risk: string[];
};

export type IocAnalysis = {
  rows: Array<[string, string]>;
  records: IocRecord[];
  findings: Array<{ level: string; title: string; detail: string }>;
  grouped: Record<string, number>;
};

export type IocEvidenceRow = {
  area: string;
  count: string;
  level: string;
  evidence: string;
  risk: string;
  action: string;
};

export type QrAnalysis = {
  name: string;
  size: number;
  type: string;
  width: number;
  height: number;
  previewUrl: string;
  payload: string;
  payloadType: string;
  payloadRefanged: string;
  payloadDefanged: string;
  payloadHex: string;
  payloadBase64: string;
  decodedBytes: number;
  imageEntropy: number;
  rows: Array<[string, string]>;
  cornerRows: Array<[string, string]>;
  geometryRows: Array<[string, string]>;
  findings: Array<{ level: string; title: string; detail: string }>;
  iocs: IocRecord[];
  payloadRows: Array<[string, string]>;
  urlRows: Array<[string, string]>;
  urlHostRows: Array<[string, string]>;
  urlPathRows: Array<[string, string]>;
  urlOutputs: Array<[string, string]>;
  urlParams: Array<{ key: string; value: string; decodedKey: string; decodedValue: string; decodedTwice?: string; length?: number; decodeDepth?: string; notes: string[] }>;
  urlFindings: Array<{ level: string; title: string; detail: string }>;
};

export type JsonPathRow = {
  path: string;
  type: string;
  value: string;
  length: number;
  risk: string[];
  raw: unknown;
};

export type JsonDecodedRow = {
  path: string;
  method: string;
  risk: string[];
  preview: string;
};

export type JsonAnalysis = {
  ok: boolean;
  empty?: boolean;
  mode: string;
  value: unknown;
  normalized: string;
  minified: string;
  jsonl: string;
  rows: Array<[string, string]>;
  paths: JsonPathRow[];
  decodedRows: JsonDecodedRow[];
  iocs: IocRecord[];
  timestamps: TimelineEvent[];
  findings: Array<{ level: string; title: string; detail: string }>;
  error?: string;
};

export type HttpCookieRow = {
  source: string;
  name: string;
  value: string;
  attributes: string;
  risk: string[];
};

export type HttpParamRow = {
  source: string;
  name: string;
  value: string;
  risk: string[];
};

export type HttpHeaderRow = {
  name: string;
  value: string;
  normalizedName: string;
  category: string;
  risk: string[];
};

export type HttpAnalysis = {
  rows: Array<[string, string]>;
  headers: Array<[string, string]>;
  headerRows: HttpHeaderRow[];
  cookies: HttpCookieRow[];
  params: HttpParamRow[];
  authRows: Array<[string, string]>;
  clientRows: Array<[string, string]>;
  securityRows: Array<[string, string]>;
  iocs: IocRecord[];
  bodyJson: JsonAnalysis | null;
  findings: Array<{ level: string; title: string; detail: string }>;
  body: string;
  bodyPreview: string;
  bodyRows: Array<[string, string]>;
  bodyStrings: ExtractedStringRow[];
  bodyTimestamps: TimelineEvent[];
  report: Record<string, unknown>;
};

export type ExtractedStringRow = {
  id: string;
  offset: number;
  encoding: "ASCII" | "UTF-16LE";
  length: number;
  value: string;
  detectedType: string;
  risk: string[];
};

export type StringsAnalysis = {
  rows: Array<[string, string]>;
  typeRows: Array<[string, string]>;
  items: ExtractedStringRow[];
  iocs: IocRecord[];
  timeline: TimelineEvent[];
  findings: Array<{ level: string; title: string; detail: string }>;
  asciiText: string;
  utf16Text: string;
};

export type WindowsArtifactRecord = {
  id: string;
  kind: string;
  fields: Record<string, string>;
  /** Byte span in the original file, when the displayed record has a direct source position. */
  sourceRange?: { offset: number; length: number };
};

export type WindowsArtifactTimelineEvent = TimelineEvent & { recordId?: string };

export type WindowsArtifactFinding = {
  level: "info" | "warn" | "danger";
  title: string;
  detail: string;
};

export type WindowsArtifactAnalysis = {
  name: string;
  size: number;
  artifactType: string;
  rows: Array<[string, string]>;
  timeline: WindowsArtifactTimelineEvent[];
  strings: ExtractedStringRow[];
  textPreview: string;
  records?: WindowsArtifactRecord[];
  findings?: WindowsArtifactFinding[];
  coverage?: { status: "structural" | "partial"; bytesProcessed?: number };
};

export type EntropyBlock = {
  offset: number;
  endOffset: number;
  size: number;
  entropy: number;
  asciiRatio: number;
  zeroRatio: number;
  dominantByte: number;
  dominantRatio: number;
  classification: string;
  level: string;
  note: string;
};

export type EntropyRange = {
  start: number;
  end: number;
  size: number;
  blockCount: number;
  classification: string;
  level: string;
  avgEntropy: number;
  avgAsciiRatio: number;
  avgZeroRatio: number;
  note: string;
};

export type EntropyAnalysis = {
  rows: Array<[string, string]>;
  classRows: Array<[string, string]>;
  blocks: EntropyBlock[];
  ranges: EntropyRange[];
  distribution: Array<{ byte: number; count: number; ratio: number }>;
  findings: Array<{ level: string; title: string; detail: string }>;
};

export type PasswordVerifyRow = {
  candidate: string;
  hashType: string;
  matched: boolean;
  detail: string;
  risk: string[];
};

export type EmailAttachmentRow = {
  filename: string;
  contentType: string;
  size: number;
  extension: string;
  signature: string;
  content: Uint8Array;
};

export type EmailHeaderSpan = { start: number; end: number };

export type EmailAnalysis = {
  rawSize: number;
  rows: Array<[string, string]>;
  headers: Array<[string, string]>;
  rawHeaderSpans?: EmailHeaderSpan[] | null;
  received: string[];
  receivedHops: Array<{ index: number; from: string; by: string; ip: string; date: string; raw: string; risk: string[] }>;
  attachments: EmailAttachmentRow[];
  authAssessments: Array<{ mechanism: string; result: string; domain: string; aligned: string; source: string; verdict: string }>;
  bodyText: string;
  bodyHtml: string;
};

export type SqliteValue = string | number | bigint | null | Uint8Array;
export type SqliteRowId = number | string;

export type SqlitePrimaryKey = Array<{ column: string; value: Exclude<SqliteValue, null>; textBytes?: Uint8Array }>;

export type SqliteRowTarget =
  | { rowid: SqliteRowId; primaryKey?: never }
  | { rowid: null; primaryKey: SqlitePrimaryKey };

export type SqliteTableInfo = {
  name: string;
  type: string;
  sql: string;
  rows: number | null;
  columns: number;
  withoutRowid?: boolean;
};

export type SqliteObjectInfo = {
  name: string;
  type: string;
  tblName: string;
  rootpage: number | null;
  sql: string;
  risk: string[];
};

export type SqliteIndexInfo = {
  name: string;
  unique: boolean;
  origin: string;
  partial: boolean;
  columns: string[];
  terms: Array<{ column: string | null; cid: number; descending: boolean; collation: string; key: boolean }>;
};

export type SqliteColumnInfo = {
  name: string;
  type: string;
  notNull: boolean;
  defaultValue: string | null;
  primaryKey: boolean;
  primaryKeyOrder?: number;
  generated?: boolean;
  hidden?: boolean;
};

export type SqliteDataSet = {
  columns: string[];
  values: SqliteValue[][];
  rowids: Array<SqliteRowId | null>;
  primaryKeys?: Array<SqlitePrimaryKey | null>;
  editable: boolean;
  message: string;
  totalRows: number | null;
  truncated?: boolean;
};

export type SqliteCellSelection = {
  rowIndex: number;
  columnIndex: number;
  column: string;
  rowid: SqliteRowId | null;
  primaryKey?: SqlitePrimaryKey;
  value: SqliteValue;
};

export type SqliteChangeLog = {
  id: string;
  at: string;
  action: "cell-update" | "row-update" | "row-insert" | "row-delete" | "sql-execute";
  table: string;
  rowid: SqliteRowId | null;
  primaryKey?: string;
  column?: string;
  before?: string;
  after?: string;
  detail: string;
};

export type SqliteQueryHistoryEntry = {
  id: string;
  at: string;
  sql: string;
  rows: number;
  columns: number;
  mutating: boolean;
  message: string;
};

export type SqliteQueryTemplate = {
  label: string;
  sql: string;
  detail: string;
  level: string;
};

export type SqliteColumnProfile = {
  column: string;
  type: string;
  nulls: number;
  distinct: number;
  numeric: number;
  text: number;
  blob: number;
  risk: string[];
  sample: string;
};

export type SqliteContentHit = {
  rowIndex: number;
  rowid: SqliteRowId | null;
  column: string;
  type: string;
  value: string;
  risk: string[];
};

export type AndroidExportedState = "true" | "false" | "implicit-true" | "implicit/invalid-on-31+" | "unknown";

export type AndroidComponent = {
  type: string;
  name: string;
  exported: string;
  enabled: string;
  permission: string;
  hasIntentFilters?: boolean;
  effectiveExported?: AndroidExportedState;
  effectivePermissions?: { permission: string | null } | { read: string | null; write: string | null };
  actions: string[];
  categories: string[];
  data: string[];
  risk: string[];
};

export type AndroidApkEntry = {
  name: string;
  directory: string;
  extension: string;
  size: number;
  signature: string;
  role: string;
  risk: string[];
  preview: string;
};

export type AndroidSigningCertificate = X509CertificateFields & {
  size: number;
  sha256: string;
};

export type AndroidSigningAlgorithm = {
  id: number;
  name: string;
  size: number;
  preview: string;
};

export type AndroidSigningSigner = {
  index: number;
  scheme: "v2" | "v3" | "v3.1";
  minSdk: number | null;
  maxSdk: number | null;
  digests: AndroidSigningAlgorithm[];
  signatures: AndroidSigningAlgorithm[];
  certificates: AndroidSigningCertificate[];
  publicKeySize: number;
  publicKeySha256: string;
  attributes: string[];
  notes: string[];
};

export type AndroidSigningSignerVerification = {
  scheme: "v2" | "v3" | "v3.1";
  signerIndex: number;
  verified: boolean;
  signatureVerified: boolean;
  contentDigestVerified: boolean;
  publicKeyMatchesCertificate: boolean;
  selectedAlgorithmId: number | null;
  selectedAlgorithm: string;
  expectedDigest: string;
  actualDigest: string;
  errors: string[];
  warnings: string[];
};

export type AndroidJarV1Verification = {
  present: boolean;
  verified: boolean;
  signerBase: string;
  manifestEntries: number;
  verifiedEntries: number;
  sfManifestDigestVerified: boolean;
  sfManifestDigestPresent?: boolean;
  perSectionTotal?: number;
  perSectionVerified?: number;
  cmsSignatureVerified: boolean;
  signerCertificateSha256: string;
  errors: string[];
  warnings: string[];
};

export type AndroidSigningVerification = {
  status: "verified" | "failed" | "not-signed" | "not-run";
  verified: boolean;
  checkedSchemes: Array<"v1" | "v2" | "v3" | "v3.1">;
  durationMs: number;
  signerResults: AndroidSigningSignerVerification[];
  jarV1?: AndroidJarV1Verification;
  errors: string[];
  warnings: string[];
};

export type AndroidSigningInfo = {
  present: boolean;
  blockOffset: number | null;
  blockSize: number;
  centralDirectoryOffset: number | null;
  schemes: Array<"v2" | "v3" | "v3.1">;
  signers: AndroidSigningSigner[];
  unknownPairIds: string[];
  warnings: string[];
  verified: boolean;
  verification?: AndroidSigningVerification;
};

export type AndroidPermissionDeclaration = {
  tag: "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m";
  minSdk: 1 | 23;
  maxSdkVersion?: string;
};

export type AndroidSkippedApk = {
  name: string;
  reason: "unreadable-apk" | "missing-manifest" | "invalid-manifest";
};

export type AndroidManifestSource = {
  kind: "manifest" | "apk" | "apk-container" | "unknown";
  manifestEncoding: "xml" | "axml" | "unknown";
  nestedApkPath?: string;
  skippedApks?: { count: number; entries: AndroidSkippedApk[] };
};

export type AndroidManifestInfo = {
  name: string;
  size: number;
  sourceFormat: string;
  manifestSource?: AndroidManifestSource;
  packageName: string;
  versionCode: string;
  versionName: string;
  minSdk: string;
  targetSdk: string;
  compileSdk: string;
  appLabel: string;
  appIcon: string;
  appTheme: string;
  debuggable: string;
  allowBackup: string;
  cleartextTraffic: string;
  networkSecurityConfig: string;
  launcherActivity: string;
  permissions: string[];
  permissionRows: Array<{
    permission: string;
    shortName: string;
    labelZh: string;
    labelEn: string;
    descZh: string;
    descEn: string;
    category: string;
    categoryKey: string;
    categoryZh: string;
    categoryEn: string;
    severity: string;
    known: boolean;
    risk: string[];
    declarations?: AndroidPermissionDeclaration[];
  }>;
  features: string[];
  libraries: string[];
  queries: string[];
  componentRows: Array<[string, string]>;
  axmlRows: Array<[string, string]>;
  components: AndroidComponent[];
  apkRows: Array<[string, string]>;
  apkEntries: AndroidApkEntry[];
  signing?: AndroidSigningInfo;
  findings: Array<{ level: string; title: string; detail: string }>;
};
