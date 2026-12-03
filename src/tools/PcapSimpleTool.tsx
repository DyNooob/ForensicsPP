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

import { ErrorNotice, WarningNotice } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { copy } from "../i18n";
import type { PcapConversation, PcapInfo, PcapHttpItem, PcapTcpStream } from "../models";
import { MAX_PCAP_PACKETS, pcapConversationPacketMatch, pcapConversationsToCsv, pcapPacketsToCsv, pcapShortTime, persistablePcapInfo } from "../features/pcap/analyzer";
import { createPcapIpv6Search, networkEndpoint as endpoint, PCAP_PUBLIC_ENDPOINT } from "../features/pcap/endpoint";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { hashBytesInWorker } from "../features/hash/task";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { appVersion } from "../config/app";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { PacketInspector } from "../features/pcap/PacketInspector";
import { CaptureIndexPanel } from "../features/pcap/CaptureIndexPanel";
import { PcapProtocolTables } from "../features/pcap/PcapProtocolTables";
import { PcapProtocolSection } from "../features/pcap/PcapProtocolSection";
import { filterPcapProtocols, pcapProtocolPage, type ProtocolKind } from "../features/pcap/protocolDirectory";
import { PcapConversationList } from "../features/pcap/PcapConversationList";
import { extractedBytesAvailable, extractedFileDigest, PcapExtractedFiles, type ExtractedFilePage } from "../features/pcap/PcapExtractedFiles";
import { FrameJumpForm } from "../features/pcap/FrameJumpForm";
import { revealPcapFrame, revealPcapPage } from "../features/pcap/frameNavigation";
import { emptyPacketFilters, filterPcapPackets, locatePcapPacket, PACKETS_PER_PAGE, sortPcapPackets, type PcapPacketFilters, type PcapPacketSort } from "../features/pcap/packetDirectory";
import { pcapPacketApplications, pcapPacketProtocolOptions, pcapPacketTransport } from "../features/pcap/packetProtocols";
import { restorePcapWorkspace } from "../features/pcap/workspace";
import { PcapEndpointButton, TcpStreamList } from "../features/pcap/TcpStreamList";
import { filterTcpStreams, tcpStreamPage } from "../features/pcap/streamDirectory";
import type { CaptureFrameIndex, CaptureIndexProgress } from "../features/pcap/frameIndex";
import { buildStreamPreview, findStreamMatches, streamSegments, type StreamDirection, type StreamFormat } from "../features/pcap/streamPreview";
import type { CaptureWorkerRequest, CaptureWorkerResult } from "../workers/pcap.worker";

const MAX_PCAP_BYTES = 128 * 1024 * 1024;
const INITIAL_NETWORK_DIRECTORY = { query: "", pages: { http: 0, dns: 0, tls: 0 } };

function PcapTrafficChart({ timeline, t }: { timeline: PcapInfo["timeline"]; t: (typeof copy)["zh"] }) {
  if (!timeline.length) return null;
  const maxBytes = Math.max(...timeline.map((bucket) => bucket.bytes), 1);
  const totalBytes = timeline.reduce((sum, bucket) => sum + bucket.bytes, 0);
  const totalPackets = timeline.reduce((sum, bucket) => sum + bucket.packets, 0);
  const axis = maxBytes > 1 ? [maxBytes, Math.round(maxBytes / 2), 0] : [maxBytes, 0];
  const first = timeline[0].startTimestamp;
  const last = timeline[timeline.length - 1].endTimestamp;
  const multiDay = first.slice(0, 10) !== last.slice(0, 10);
  const axisTime = (timestamp: string) => multiDay ? timestamp.replace("T", " ").replace("Z", "") : pcapShortTime(timestamp);
  const width = 1000;
  const height = 100;
  const slot = width / timeline.length;
  const barWidth = Math.min(100, slot * 0.88);
  return (
    <div className="pcap-traffic-chart">
      <div className="pcap-chart-head">
        <strong>{t.traffic_over_time}</strong>
        <span>{t.packets}: {totalPackets.toLocaleString()} · {formatBytes(totalBytes)} · UTC</span>
      </div>
      <div className="pcap-chart-plot" role="img" aria-label={`${t.traffic_over_time} · ${axisTime(first)} – ${axisTime(last)} UTC · ${totalPackets} ${t.packets} · ${formatBytes(totalBytes)}`}>
        <div className="pcap-chart-scale" aria-hidden="true">
          {axis.map((value) => <span key={value}>{formatBytes(value)}</span>)}
        </div>
        <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
          {axis.map((value) => {
            const y = Math.min(height - 0.25, Math.max(0.25, height - value / maxBytes * height));
            return <line key={value} className="pcap-chart-gridline" x1={0} y1={y} x2={width} y2={y} vectorEffect="non-scaling-stroke" />;
          })}
          {timeline.map((bucket, index) => {
            if (!bucket.bytes) return null;
            const barHeight = Math.max(1, bucket.bytes / maxBytes * height);
            return <rect key={bucket.index} className="pcap-chart-bar" x={index * slot + (slot - barWidth) / 2}
              y={height - barHeight} width={barWidth} height={barHeight}>
              <title>{`${axisTime(bucket.startTimestamp)} UTC · ${t.packets}: ${bucket.packets} · ${formatBytes(bucket.bytes)}`}</title>
            </rect>;
          })}
        </svg>
        <div className="pcap-chart-times" aria-hidden="true">
          <time dateTime={first}>{axisTime(first)}</time>
          {last !== first && <time dateTime={last}>{axisTime(last)}</time>}
        </div>
      </div>
    </div>
  );
}

function canSaveStreamBytes(stream: PcapTcpStream, direction: StreamDirection, bytesLimited?: boolean) {
  if (!stream.sequenceBoundsChecked || bytesLimited || direction === "both") return false;
  return direction === "a-to-b" ? stream.bytesAtoB > 0 && !stream.gapBytesAtoB : stream.bytesBtoA > 0 && !stream.gapBytesBtoA;
}

function joinedDirectionBytes(stream: PcapTcpStream, direction: "a-to-b" | "b-to-a") {
  const segments = streamSegments(stream, direction);
  const total = segments.reduce((sum, segment) => sum + segment.bytes.length, 0);
  const output = new Uint8Array(total);
  let offset = 0;
  for (const segment of segments) {
    output.set(segment.bytes, offset);
    offset += segment.bytes.length;
  }
  return output;
}

function httpBodyAmount(item: PcapHttpItem) {
  const captured = formatBytes(item.bodySize);
  return item.expectedBodySize != null && item.expectedBodySize !== item.bodySize
    ? `${captured} / ${formatBytes(item.expectedBodySize)}` : captured;
}

function httpBodyStatus(item: PcapHttpItem, t: (typeof copy)["zh"]) {
  if (item.bodyState === "complete") return "";
  return item.bodyState === "partial" ? t.httpBodyPartial : t.httpBodyUnverified;
}

type PcapView = "overview" | "conversations" | "streams" | "packets" | "network" | "files";
type PcapPacketNavigation = { kind: "frame"; no: number; filtersCleared: boolean } | { kind: "page" };

export function PcapTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [pcap, setPcap] = React.useState<PcapInfo | null>(null);
  const [indexedCapture, setIndexedCapture] = React.useState<{ file: File; index: CaptureFrameIndex } | null>(null);
  const [captureMode, setCaptureMode] = React.useState<CaptureWorkerRequest["mode"]>("auto");
  const [indexProgress, setIndexProgress] = React.useState<CaptureIndexProgress | null>(null);
  const [selectedPacketNo, setSelectedPacketNo] = React.useState<number | null>(null);
  const [expandedPacketNo, setExpandedPacketNo] = React.useState<number | null>(null);
  const [packetFilters, setPacketFilters] = React.useState(emptyPacketFilters);
  const { query: packetFilter, conversation: packetConversation, protocols: protocolFilters, transports: transportFilters = [], endpoint: packetEndpoint } = packetFilters;
  const [packetSort, setPacketSort] = React.useState<PcapPacketSort>("no");
  const [conversationFilter, setConversationFilter] = React.useState("");
  const [conversationPage, setConversationPage] = React.useState(0);
  const [networkDirectory, setNetworkDirectory] = React.useState(INITIAL_NETWORK_DIRECTORY);
  const networkFilter = networkDirectory.query;
  const [streamFilter, setStreamFilter] = React.useState("");
  const [selectedStreamKey, setSelectedStreamKey] = React.useState("");
  const [requestedStreamPage, setRequestedStreamPage] = React.useState<number | null>(null);
  const streamDetailId = React.useId();
  const [directionChoice, setDirectionChoice] = React.useState<{ key: string; direction: StreamDirection } | null>(null);
  const [streamFormat, setStreamFormat] = React.useState<StreamFormat>("text");
  const [extractedFilePage, setExtractedFilePage] = React.useState<ExtractedFilePage>({ query: "", page: 0 });
  const [extractedHashes, setExtractedHashes] = React.useState<Record<number, string>>({});
  const [extractedHashingIndex, setExtractedHashingIndex] = React.useState<number | null>(null);
  const [extractedHashError, setExtractedHashError] = React.useState("");
  const [view, setView] = React.useState<PcapView>("overview");
  const [endpointOrigin, setEndpointOrigin] = React.useState<Exclude<PcapView, "packets"> | null>(null);
  const [packetPage, setPacketPage] = React.useState(0);
  const [packetNavigation, setPacketNavigation] = React.useState<PcapPacketNavigation | null>(null);
  const packetScroll = React.useRef<HTMLDivElement>(null);
  const packetPagination = React.useRef<HTMLElement>(null);
  const packetNavigationButton = React.useRef<HTMLButtonElement>(null);
  const packetScope = React.useRef<HTMLDivElement>(null);
  const packetScopeFocusRequested = React.useRef(false);
  const returnFocusRequested = React.useRef(false);
  const workspacePanel = React.useRef<HTMLElement>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [httpDetail, setHttpDetail] = React.useState<PcapHttpItem | null>(null);
  const [streamSearch, setStreamSearch] = React.useState("");
  const [streamSearchIndex, setStreamSearchIndex] = React.useState<number | null>(null);
  const [dropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourceFileRef = React.useRef<File | null>(null);
  const streamTextareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);
  const extractedHashAbortRef = React.useRef<AbortController | null>(null);
  const extractedHashRequestRef = React.useRef(0);
  const resetExtractedFiles = React.useCallback(() => {
    extractedHashAbortRef.current?.abort();
    extractedHashAbortRef.current = null;
    extractedHashRequestRef.current += 1;
    setExtractedFilePage({ query: "", page: 0 });
    setExtractedHashes({});
    setExtractedHashingIndex(null);
    setExtractedHashError("");
  }, []);
  const workspace = useToolWorkspace<PcapInfo>({
    id: "pcap",
    version: 3,
    isValid: (value): value is PcapInfo => Boolean(value && typeof value === "object" && Array.isArray((value as PcapInfo).packets) && Array.isArray((value as PcapInfo).tcpStreams)),
    onRestore: (value) => {
      sourceFileRef.current = null;
      const restored = restorePcapWorkspace(value);
      setPcap(restored);
      resetExtractedFiles();
      setSelectedPacketNo(restored.packets[0]?.no ?? null);
      setExpandedPacketNo(null);
      setPacketNavigation(null);
      setPacketFilters(emptyPacketFilters);
      setEndpointOrigin(null);
      setConversationPage(0);
      setNetworkDirectory(INITIAL_NETWORK_DIRECTORY);
      setPacketPage(0);
      setSelectedStreamKey(restored.tcpStreams[0]?.key ?? "");
      setRequestedStreamPage(null);
      setError("");
    }
  });
  const storageState = workspace.state;

  const protocolOptions = React.useMemo(() => pcapPacketProtocolOptions(pcap?.packets ?? []), [pcap?.packets]);
  const untimedPackets = React.useMemo(() => pcap?.packets.reduce((count, packet) => count + Number(packet.deltaMs === null), 0) ?? 0, [pcap?.packets]);
  const packetByNo = React.useMemo(() => new Map(pcap?.packets.map((packet) => [packet.no, packet])),
    [pcap?.packets]);
  const observedAddresses = React.useMemo(() => {
    const addresses = new Set<string>();
    for (const packet of pcap?.packets ?? []) {
      addresses.add(packet.source);
      addresses.add(packet.destination);
    }
    return addresses;
  }, [pcap?.packets]);
  const orderedPackets = React.useMemo(() => sortPcapPackets(pcap?.packets ?? [], packetSort), [pcap?.packets, packetSort]);
  const packets = React.useMemo(() => filterPcapPackets(orderedPackets, packetFilters), [orderedPackets, packetFilters]);
  const packetPageCount = Math.max(1, Math.ceil(packets.length / PACKETS_PER_PAGE));
  const visiblePackets = packets.slice(packetPage * PACKETS_PER_PAGE, (packetPage + 1) * PACKETS_PER_PAGE);
  const selectedPacket = visiblePackets.find((packet) => packet.no === selectedPacketNo);

  const changePacketFilters = (change: Partial<PcapPacketFilters>) => {
    setPacketFilters((filters) => ({ ...filters, ...change }));
    setPacketPage(0);
    setPacketNavigation(null);
    if (change.endpoint === null) setEndpointOrigin(null);
  };

  const goToPacket = (number: number) => {
    const target = packetByNo.get(number);
    if (!target) return false;
    const destination = locatePcapPacket(orderedPackets, packets, target, packetFilters);
    if (!destination) return false;
    setPacketFilters(destination.filters);
    setPacketPage(destination.page);
    setSelectedPacketNo(number);
    setExpandedPacketNo(number);
    setPacketNavigation({ kind: "frame", no: number, filtersCleared: destination.filters !== packetFilters });
    if (!destination.filters.endpoint) setEndpointOrigin(null);
    setView("packets");
    return true;
  };

  const changePacketPage = (page: number) => {
    setPacketPage(page);
    setPacketNavigation({ kind: "page" });
  };

  React.useLayoutEffect(() => {
    if (packetScroll.current) packetScroll.current.scrollTop = 0;
  }, [packets, packetPage, view]);

  React.useLayoutEffect(() => {
    const scroller = packetScroll.current;
    if (!packetNavigation || !scroller) return;
    if (packetNavigation.kind === "page") {
      revealPcapPage(packetPagination.current, scroller, scroller.querySelector<HTMLButtonElement>("tbody button.pcap-packet-toggle"));
      return;
    }
    const button = packetNavigationButton.current;
    if (button) revealPcapFrame(scroller, button);
  }, [packetNavigation]);

  const openEndpoint = (address: string) => {
    packetScopeFocusRequested.current = true;
    if (view !== "packets") setEndpointOrigin(view);
    setPacketFilters({ ...emptyPacketFilters, endpoint: address });
    setPacketPage(0);
    setSelectedPacketNo(null);
    setExpandedPacketNo(null);
    setPacketNavigation(null);
    setView("packets");
  };
  React.useLayoutEffect(() => {
    const scope = packetScope.current;
    if (!scope || !packetScopeFocusRequested.current) return;
    packetScopeFocusRequested.current = false;
    scope.scrollIntoView({ block: "start", inline: "nearest" });
    scope.focus({ preventScroll: true });
  }, [packetFilters, view]);

  const returnFromEndpoint = () => {
    if (!endpointOrigin) return;
    returnFocusRequested.current = true;
    setView(endpointOrigin);
    changePacketFilters({ endpoint: null });
  };

  React.useLayoutEffect(() => {
    if (!returnFocusRequested.current) return;
    returnFocusRequested.current = false;
    const tab = workspacePanel.current?.querySelector<HTMLButtonElement>(".pcap-simple-tabs button[data-selected='true']");
    tab?.scrollIntoView({ block: "start", inline: "nearest" });
    tab?.focus({ preventScroll: true });
  }, [view]);

  const endpointLink = (address: string) => <PcapEndpointButton address={address} label={t.pcapOpenEndpoint} onOpen={openEndpoint} />;
  const frameLink = (number: number, label: React.ReactNode = number, title?: string) => packetByNo.has(number)
    ? <button type="button" className="pcap-packet-toggle" aria-label={`${t.packet_2} #${number}`} title={title}
        onClick={(event) => { event.stopPropagation(); goToPacket(number); }}>{label}</button>
    : label;

  const conversations = React.useMemo(() => {
    const value = conversationFilter.trim().toLowerCase();
    const items = pcap?.conversations ?? [];
    if (!value) return items;
    const terms = value.split(/\s+/).map((term) => ({ term, ipv6: createPcapIpv6Search(term) }));
    return items.filter((item) => {
      const searchable = [item.protocol, ...(item.applicationProtocols ?? []), item.endpointA, item.endpointB].join(" ").toLowerCase();
      return terms.every(({ term, ipv6 }) => ipv6 ? ipv6(item.endpointA) || ipv6(item.endpointB) : searchable.includes(term));
    });
  }, [conversationFilter, pcap]);
  const showConversationPackets = (conversation: PcapConversation) => {
    packetScopeFocusRequested.current = true;
    changePacketFilters({ ...emptyPacketFilters, transports: [], conversation });
    setExpandedPacketNo(null);
    setView("packets");
  };
  const filteredProtocols = React.useMemo(() => filterPcapProtocols(pcap, networkFilter), [pcap, networkFilter]);
  const { http: httpIndex, dns: dnsIndex, tls: tlsIndex } = networkDirectory.pages;
  const httpPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.http, httpIndex), [filteredProtocols.http, httpIndex]);
  const dnsPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.dns, dnsIndex), [filteredProtocols.dns, dnsIndex]);
  const tlsPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.tls, tlsIndex), [filteredProtocols.tls, tlsIndex]);
  const protocolCount = httpPage.total + dnsPage.total + tlsPage.total;
  const changeProtocolPage = (kind: ProtocolKind, index: number) => setNetworkDirectory((directory) => ({
    ...directory, pages: { ...directory.pages, [kind]: index },
  }));
  const streams = React.useMemo(() => filterTcpStreams(pcap?.tcpStreams ?? [], streamFilter), [pcap?.tcpStreams, streamFilter]);
  const streamByKey = React.useMemo(() => new Map((pcap?.tcpStreams ?? []).map((stream) => [stream.key, stream])), [pcap?.tcpStreams]);
  const streamIndexByKey = React.useMemo(() => new Map((pcap?.tcpStreams ?? []).map((stream, index) => [stream.key, index])), [pcap?.tcpStreams]);
  const streamPage = React.useMemo(() => tcpStreamPage(streams, selectedStreamKey, requestedStreamPage),
    [streams, selectedStreamKey, requestedStreamPage]);
  const selectedStream = streamPage.selected;
  const selectedStreamIndex = selectedStream ? streamIndexByKey.get(selectedStream.key) : undefined;
  const streamDirection = directionChoice && directionChoice.key === selectedStream?.key ? directionChoice.direction : "both";
  const chooseStreamDirection = (direction: StreamDirection) => {
    if (selectedStream) setDirectionChoice({ key: selectedStream.key, direction });
  };
  const changeStreamFilter = (value: string) => {
    setStreamFilter(value);
    setRequestedStreamPage(null);
  };
  const followTcpStream = (key: string) => {
    if (!streams.some((stream) => stream.key === key)) setStreamFilter("");
    setRequestedStreamPage(null);
    setSelectedStreamKey(key);
    setView("streams");
  };
  const streamPreview = React.useMemo(
    () => view === "streams" && selectedStream ? buildStreamPreview(selectedStream, streamDirection, streamFormat, t) : null,
    [view, selectedStream, streamDirection, streamFormat, t]
  );
  const selectedStreamTranscript = streamPreview?.text ?? "";
  const streamStartUnknown = selectedStream?.sequenceBoundsChecked && (
    (streamDirection !== "b-to-a" && selectedStream.bytesAtoB > 0 && selectedStream.startSequenceAtoB == null)
    || (streamDirection !== "a-to-b" && selectedStream.bytesBtoA > 0 && selectedStream.startSequenceBtoA == null)
  );

  const httpGroups = React.useMemo(() => {
    const groups = new Map<string, PcapHttpItem[]>();
    for (const item of httpPage.rows) {
      const key = item.streamKey || `__single-${item.packetNo}`;
      const list = groups.get(key);
      if (list) list.push(item);
      else groups.set(key, [item]);
    }
    return Array.from(groups.entries()).map(([key, items]) => ({
      key,
      stream: key.startsWith("__single-") ? null : (streamByKey.get(key) ?? null),
      items
    }));
  }, [httpPage.rows, streamByKey]);

  const streamMatches = React.useMemo(
    () => streamPreview ? findStreamMatches(streamPreview, streamSearch) : [],
    [streamPreview, streamSearch]
  );

  React.useLayoutEffect(() => { setStreamSearchIndex(null); }, [streamMatches]);

  const jumpToStreamMatch = (direction: 1 | -1) => {
    const textarea = streamTextareaRef.current;
    if (!streamMatches.length || !textarea) return;
    const current = streamSearchIndex ?? (direction > 0 ? -1 : 0);
    const index = (current + direction + streamMatches.length) % streamMatches.length;
    const { start, end } = streamMatches[index];
    setStreamSearchIndex(index);
    revealTextareaSelection(textarea, start, end);
  };

  const handleStreamSearchKey = (event: React.KeyboardEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    if (event.key !== "Enter" || event.nativeEvent.isComposing || !streamMatches.length) return;
    event.preventDefault();
    jumpToStreamMatch(event.shiftKey ? -1 : 1);
  };

  const loadFile = async (file?: File, mode = captureMode) => {
    if (!file || !active) return;
    sourceFileRef.current = null;
    workspace.clear();
    clearAnalysisResult("pcap");
    resetExtractedFiles();
    setDropActive(false);
    setError("");
    abortRef.current?.abort();
    setPcap(null);
    setIndexedCapture(null);
    setIndexProgress(null);
    setSelectedPacketNo(null);
    setExpandedPacketNo(null);
    setPacketFilters(emptyPacketFilters);
    setEndpointOrigin(null);
    setPacketNavigation(null);
    setPacketSort("no");
    setConversationFilter("");
    setConversationPage(0);
    setNetworkDirectory(INITIAL_NETWORK_DIRECTORY);
    setStreamFilter("");
    setSelectedStreamKey("");
    setRequestedStreamPage(null);
    setDirectionChoice(null);
    setStreamFormat("text");
    setPacketPage(0);
    setView("overview");
    setLoading(false);
    setStreamSearch("");
    setStreamSearchIndex(null);
    setHttpDetail(null);
    if (file.size <= 0) {
      setError(t.the_capture_file_is_empty);
      return;
    }
    setLoading(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const startedAt = new Date().toISOString();
      const result = await runWorkerTask<CaptureWorkerRequest, CaptureWorkerResult, CaptureIndexProgress>({
        createWorker: () => new Worker(new URL("../workers/pcap.worker.ts", import.meta.url), { type: "module" }),
        request: { file, mode, protocolByteLimit: MAX_PCAP_BYTES },
        signal: controller.signal, onProgress: setIndexProgress,
        timeoutMs: mode === "protocol" && file.size <= MAX_PCAP_BYTES ? 180_000 : undefined,
      });
      if (controller.signal.aborted) return;
      if (result.kind === "index") {
        const { index } = result;
        sourceFileRef.current = file;
        setIndexedCapture({ file, index });
        publishAnalysisResult("pcap", {
          schemaVersion: "1",
          id: `pcap-index-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          analyzer: { id: "pcap", version: appVersion },
          source: [{ name: file.name, size: file.size, type: file.type || "application/vnd.tcpdump.pcap", lastModified: file.lastModified ? new Date(file.lastModified).toISOString() : "" }],
          run: { startedAt, completedAt: new Date().toISOString(), parameters: { mode: "frame-index" } },
          coverage: { status: index.stopReason ? "partial" : "structural", bytesProcessed: index.scannedBytes, totalBytes: index.fileSize },
          summary: {
            title: t.pcapIndexTitle, text: t.pcapIndexScope,
            metrics: [{ label: t.packets, value: String(index.frameCount) }, { label: t.captured, value: formatBytes(index.capturedBytes) }],
          },
          findings: index.stopReason
            ? [{ level: "warn", title: t.pcapIncompleteRecordTitle, detail: t.pcapIncompleteRecord, review: true }] : [],
          limitations: [{ code: "PCAP_INDEX_SCOPE", detail: t.pcapIndexScope }],
          indicators: [], artifacts: [], timeline: [],
          data: { format: index.format.name, packetCount: index.frameCount, scannedBytes: index.scannedBytes, stopReason: index.stopReason },
        }, [file]);
        return;
      }
      const next = result.analysis;
      if (next.format === "Unknown") throw new Error(t.unsupported_or_unrecognized_packet_capture);
      sourceFileRef.current = file;
      setPcap(next);
      const completedAt = new Date().toISOString();
      const sniSources = new Map<string, number | undefined>();
      for (const item of next.tlsItems) {
        if (item.sni && !sniSources.has(item.sni)) sniSources.set(item.sni, item.packetNo);
      }
      const sniValues = [...sniSources.keys()];
      const certificateCount = next.tlsItems.reduce((sum, item) => sum + item.certificates.length, 0);
      const untimedCount = next.packets.reduce((count, packet) => count + Number(packet.deltaMs === null), 0);
      const unverifiedHttp = next.httpItems.filter((item) => item.bodyState !== "complete").length;
      const eventTimes = next.events.map((item) => ({ item, epochMs: Date.parse(item.timestamp) }));
      publishAnalysisResult("pcap", {
        schemaVersion: "1",
        id: `pcap-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        analyzer: { id: "pcap", version: appVersion },
        source: [{ name: file.name, size: file.size, type: file.type || "application/vnd.tcpdump.pcap", lastModified: file.lastModified ? new Date(file.lastModified).toISOString() : "" }],
        run: { startedAt, completedAt, parameters: { maxBytes: MAX_PCAP_BYTES, maxPackets: MAX_PCAP_PACKETS, tcpReassembly: true, tlsHandshakeParsing: true } },
        coverage: { status: next.captureStopReason ? "partial" : "complete", bytesProcessed: next.captureBytesParsed, totalBytes: file.size },
        summary: {
          title: t.packet_capture_analysis,
          text: english
            ? `${next.packets.length} packets, ${next.tcpStreams.length} TCP streams, ${next.httpItems.length} HTTP items, ${next.dnsItems.length} DNS items, ${next.tlsItems.length} TLS handshake items.`
            : `${next.packets.length} 个数据包，${next.tcpStreams.length} 条 TCP 流，${next.httpItems.length} 条 HTTP，${next.dnsItems.length} 条 DNS，${next.tlsItems.length} 条 TLS 握手记录。`,
          metrics: [
            { label: t.packets, value: String(next.packets.length) },
            { label: "TCP streams", value: String(next.tcpStreams.length) },
            { label: "HTTP", value: String(next.httpItems.length) },
            { label: "DNS", value: String(next.dnsItems.length) },
            { label: "TLS", value: String(next.tlsItems.length) }
          ]
        },
        findings: [
          ...(sniValues.length ? [{ level: "info", title: "TLS SNI", detail: sniValues.slice(0, 100).join(", ") }] : []),
          ...(certificateCount ? [{ level: "info", title: "TLS certificates", detail: `${certificateCount} certificate object(s) fingerprinted with SHA-256.` }] : []),
          ...(next.tcpStreams.some((stream) => stream.gapBytesAtoB || stream.gapBytesBtoA) ? [{ level: "warn", title: "TCP capture gaps", detail: "One or more reassembled TCP directions contain capture gaps; application-layer decoding may be incomplete." }] : []),
          ...(next.packetLimitReached ? [{ level: "warn", title: "Packet analysis limit reached", detail: "Analysis stopped after 20,000 packets with unread capture data remaining; later packets may be omitted.", review: true }] : []),
          ...(next.captureStopReason === "invalid-record" ? [{ level: "warn", title: t.pcapIncompleteRecordTitle, detail: t.pcapIncompleteRecord, review: true }] : []),
          ...eventTimes.filter(({ epochMs }) => !Number.isFinite(epochMs)).map(({ item }) => ({
            level: item.level, title: item.title, detail: item.detail, code: "PCAP_UNTIMED_EVENT", review: item.level !== "info",
          })),
        ],
        indicators: [
          ...next.dnsItems.filter((item) => item.name && item.name !== "." && item.name !== "--")
            .map((item) => ({ type: "domain", value: item.name, normalized: item.name.toLowerCase(), source: `packet:${item.packetNo}` })),
          ...next.httpItems.filter((item) => item.host !== "--").map((item) => ({ type: "domain", value: item.host, normalized: item.host.toLowerCase(), source: `packet:${item.packetNo}`, context: item.path })),
          ...Array.from(sniSources, ([value, packetNo]) => ({ type: "domain", value, normalized: value.toLowerCase(), source: packetNo == null ? "tls-sni" : `packet:${packetNo}` }))
        ].slice(0, 2000),
        artifacts: next.extractedFiles.map((item, index) => ({ id: `http-file-${index}-${item.packetNo}`, label: item.filename, kind: "http-extracted-file", size: item.size, sha256: item.sha256 || undefined, mime: item.contentType !== "--" ? item.contentType : undefined, confidence: "high" as const })),
        timeline: eventTimes.filter(({ epochMs }) => Number.isFinite(epochMs)).map(({ item, epochMs }) => ({
          iso: item.timestamp,
          local: item.timestamp,
          raw: item.title,
          format: "PCAP",
          line: item.packetNo ?? 0,
          source: item.flow || file.name,
          context: item.detail,
          epochMs
        })),
        limitations: [
          { code: "PCAP_FULL_BUFFER_LIMIT", detail: t.pcapInputLimit },
          ...(next.packetLimitReached ? [{ code: "PCAP_PACKET_LIMIT", detail: "Analysis stopped after 20,000 packets with unread capture data remaining." }] : []),
          ...(next.captureStopReason === "invalid-record" ? [{ code: "PCAP_INVALID_RECORD", detail: t.pcapIncompleteRecord }] : []),
          ...(untimedCount ? [{ code: "PCAP_UNTIMED_PACKETS", detail: t.pcapUntimedPackets.replace("{count}", untimedCount.toLocaleString()) }] : []),
          ...(unverifiedHttp ? [{ code: "PCAP_HTTP_BODY_UNVERIFIED", detail: t.httpBodyCoverage.replace("{count}", unverifiedHttp.toLocaleString()) }] : []),
          ...(next.tlsItems.length ? [{ code: "TLS_METADATA_ONLY", detail: t.tls_analysis_parses_handshake_metadata_and_certificate_fingerprints_encrypted_application_data_is_not_decrypted }] : [])
        ],
        data: { format: next.format, packetCount: next.packets.length, untimedPacketCount: untimedCount, tcpStreamCount: next.tcpStreams.length, tlsHandshakeCount: next.tlsItems.length,
          serviceStats: next.summary?.serviceStats, unattributedTransport: next.summary?.unattributedTransport }
      }, [file]);
      setSelectedPacketNo(next.packets[0]?.no ?? null);
      setExpandedPacketNo(null);
      setPacketFilters(emptyPacketFilters);
      setPacketNavigation(null);
      setPacketSort("no");
      setConversationFilter("");
      setConversationPage(0);
      setNetworkDirectory(INITIAL_NETWORK_DIRECTORY);
      setStreamFilter("");
      setSelectedStreamKey(next.tcpStreams[0]?.key ?? "");
      setDirectionChoice(null);
      setStreamFormat("text");
      setPacketPage(0);
      setView("overview");
      workspace.save(persistablePcapInfo(next));
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      setPcap(null);
      setSelectedPacketNo(null);
      const message = caught instanceof Error ? caught.message : String(caught);
      setError(message === "CAPTURE_INDEX_FORMAT" ? t.unsupported_or_unrecognized_packet_capture : message);
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setLoading(false);
      }
    }
  };

  const cancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    sourceFileRef.current = null;
    setIndexProgress(null);
    setLoading(false);
  };

  const clear = () => {
    workspace.clear();
    clearAnalysisResult("pcap");
    resetExtractedFiles();
    abortRef.current?.abort();
    abortRef.current = null;
    sourceFileRef.current = null;
    setPcap(null);
    setIndexedCapture(null);
    setIndexProgress(null);
    setSelectedPacketNo(null);
    setExpandedPacketNo(null);
    setPacketFilters(emptyPacketFilters);
    setEndpointOrigin(null);
    setPacketNavigation(null);
    setPacketSort("no");
    setConversationFilter("");
    setConversationPage(0);
    setNetworkDirectory(INITIAL_NETWORK_DIRECTORY);
    setStreamFilter("");
    setSelectedStreamKey("");
    setRequestedStreamPage(null);
    setDirectionChoice(null);
    setStreamFormat("text");
    setPacketPage(0);
    setView("overview");
    setLoading(false);
    setStreamSearch("");
    setStreamSearchIndex(null);
    setHttpDetail(null);
    setError("");
    if (inputRef.current) inputRef.current.value = "";
  };

  const saveExtracted = (index: number) => {
    const file = pcap?.extractedFiles[index];
    if (!file || !extractedBytesAvailable(file)) return;
    const bytes = new Uint8Array(file.bytes.length);
    bytes.set(file.bytes);
    downloadBlob(file.filename || `http-payload-${index + 1}.bin`, new Blob([bytes.buffer], { type: file.contentType !== "--" ? file.contentType : "application/octet-stream" }));
  };

  const hashExtractedFile = async (index: number) => {
    const file = pcap?.extractedFiles[index];
    if (!file || !extractedBytesAvailable(file)) return;
    if (extractedFileDigest(file, extractedHashes[index]) || extractedHashAbortRef.current) return;
    const requestId = ++extractedHashRequestRef.current;
    setExtractedHashingIndex(index);
    setExtractedHashError("");
    const controller = new AbortController();
    extractedHashAbortRef.current = controller;
    try {
      const result = await hashBytesInWorker(file.bytes, ["sha256"], { signal: controller.signal });
      const digest = extractedFileDigest(file, result.sha256 ?? "");
      if (!digest) throw new Error(t.sha_256_calculation_returned_no_result);
      if (controller.signal.aborted || requestId !== extractedHashRequestRef.current) return;
      setExtractedHashes((current) => ({ ...current, [index]: digest }));
    } catch (caught) {
      if (requestId === extractedHashRequestRef.current && !(caught instanceof DOMException && caught.name === "AbortError")) setExtractedHashError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (extractedHashAbortRef.current === controller) extractedHashAbortRef.current = null;
      if (requestId === extractedHashRequestRef.current) setExtractedHashingIndex(null);
    }
  };

  const saveStreamTranscript = () => {
    if (selectedStreamIndex === undefined || !selectedStreamTranscript || pcap?.streamBytesLimited) return;
    downloadBlob(`tcp-stream-${selectedStreamIndex}-${streamDirection}-${streamFormat}.txt`, new Blob([selectedStreamTranscript], { type: "text/plain;charset=utf-8" }));
  };

  const saveStreamBytes = () => {
    if (!selectedStream || selectedStreamIndex === undefined || streamDirection === "both" || !canSaveStreamBytes(selectedStream, streamDirection, pcap?.streamBytesLimited)) return;
    const bytes = joinedDirectionBytes(selectedStream, streamDirection);
    downloadBlob(`tcp-stream-${selectedStreamIndex}-${streamDirection}.bin`, new Blob([bytes.buffer], { type: "application/octet-stream" }));
  };

  const duration = pcap?.summary
    ? Date.parse(pcap.summary.lastTimestamp) - Date.parse(pcap.summary.firstTimestamp)
    : NaN;

  React.useEffect(() => () => {
    abortRef.current?.abort();
    extractedHashAbortRef.current?.abort();
  }, []);

  React.useEffect(() => {
    if (active) return;
    abortRef.current?.abort();
    abortRef.current = null;
    extractedHashAbortRef.current?.abort();
    extractedHashAbortRef.current = null;
    extractedHashRequestRef.current += 1;
    setLoading(false);
    setExtractedHashingIndex(null);
  }, [active]);

  const loadFileRef = React.useRef(loadFile);
  loadFileRef.current = loadFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("pcap");
      if (handoff) loadFileRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("pcap", consume);
  }, [active]);

  return (
    <div className={`tool-grid pcap-workbench ${pcap ? "has-pcap" : "empty-pcap"}`}>
      <section className="tool-panel wide-panel pcap-source-panel">
        <ToolPanelHeader title={pcap || indexedCapture ? t.packet_capture : t.open_packet_capture} actions={<AButton variant="text" disabled={!pcap && !indexedCapture && !error && !loading} onClick={clear}>{t.clear}</AButton>} />
        <input className="hidden-file-input" ref={inputRef} type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        {pcap || indexedCapture ? <div className="pcap-loaded-source">
          <div><strong>{pcap?.name ?? indexedCapture?.file.name}</strong>
            <span>{pcap
              ? `${pcap.format} · ${pcap.packets.length} ${t.packets_2} · ${formatBytes(pcap.size)} · ${storageState === "saved" ? t.saved_locally : storageState === "saving" ? t.saving : storageState === "failed" ? t.not_saved : ""}`
              : indexedCapture && `${indexedCapture.index.format.name} · ${formatBytes(indexedCapture.file.size)}`}</span></div>
          <div className="button-row compact-buttons">
            {pcap && sourceFileRef.current && <AButton variant="outlined" onClick={() => void loadFile(sourceFileRef.current ?? undefined, "index")}>{t.pcapIndexBuild}</AButton>}
            {indexedCapture && indexedCapture.file.size <= MAX_PCAP_BYTES && <AButton variant="outlined" onClick={() => void loadFile(indexedCapture.file, "protocol")}>{t.pcapProtocolMode}</AButton>}
            <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.replace}</AButton>
          </div>
        </div> : <>
        <ASegmentedGroup className="pcap-index-mode" value={captureMode} selects="single" aria-label={t.pcapIndexModeLabel}>
          <ASegmentedButton value="auto" disabled={loading} onClick={() => setCaptureMode("auto")}>{t.pcapAutoMode}</ASegmentedButton>
          <ASegmentedButton value="protocol" disabled={loading} onClick={() => setCaptureMode("protocol")}>{t.pcapProtocolMode}</ASegmentedButton>
          <ASegmentedButton value="index" disabled={loading} onClick={() => setCaptureMode("index")}>{t.pcapIndexMode}</ASegmentedButton>
        </ASegmentedGroup>
        <div className={`desktop-drop-zone ${dropActive ? "active" : ""}`} role="button" tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }} onDragLeave={() => setDropActive(false)}
          onDrop={(event) => { event.preventDefault(); setDropActive(false); void loadFile(event.dataTransfer.files?.[0]); }}>
          <strong>{t.dropFileTitle}</strong>
          <span>{t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" disabled={loading} onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          {loading && <AButton variant="outlined" onClick={cancel}>{t.cancelEdit}</AButton>}
        </div></>}
        {loading && <ALinearProgress />}
        {loading && indexProgress && <p className="tool-storage-note" role="status">
          {t.pcapIndexRun} · {formatBytes(indexProgress.processedBytes)} / {formatBytes(indexProgress.totalBytes)} · {indexProgress.frameCount.toLocaleString()} {t.packets_2}
        </p>}
        {error && <ErrorNotice message={error} />}
      </section>

      {indexedCapture && <CaptureIndexPanel file={indexedCapture.file} index={indexedCapture.index} t={t} />}
      {pcap && <>
        <section ref={workspacePanel} className="tool-panel wide-panel pcap-workspace-panel">
          <ToolPanelHeader title={view === "overview" ? t.summary : view === "conversations" ? t.conversations : view === "streams" ? t.tcp_streams : view === "packets" ? t.packetList : view === "network" ? "HTTP / DNS / TLS" : t.extracted_files} subtitle={`${pcap.name} · ${pcap.format}`}
            actions={view === "network" ? <AButton variant="outlined" disabled={!protocolCount} onClick={() => downloadJsonFile("pcap-network.json", {
              capture: pcap.name, sha256: pcap.sha256, stopReason: pcap.captureStopReason ?? null,
              filter: networkFilter, ...filteredProtocols,
            })}>{t.exportJson}</AButton> : undefined} />
          <ASegmentedGroup className="pcap-simple-tabs" value={view} selects="single">
            <ASegmentedButton value="overview" onClick={() => setView("overview")}>{t.overview}</ASegmentedButton>
            <ASegmentedButton value="conversations" onClick={() => setView("conversations")}>{t.conversations} ({pcap.conversations.length})</ASegmentedButton>
            <ASegmentedButton value="streams" disabled={!pcap.tcpStreams.length} onClick={() => setView("streams")}>{t.tcp_streams} ({pcap.tcpStreams.length})</ASegmentedButton>
            <ASegmentedButton value="packets" onClick={() => setView("packets")}>{t.packetList} ({pcap.packets.length})</ASegmentedButton>
            <ASegmentedButton value="network" onClick={() => setView("network")}>HTTP / DNS / TLS ({pcap.httpItems.length + pcap.dnsItems.length + pcap.tlsItems.length})</ASegmentedButton>
            <ASegmentedButton value="files" disabled={!pcap.extractedFiles.length} onClick={() => setView("files")}>{t.extracted_files} ({pcap.extractedFiles.length})</ASegmentedButton>
          </ASegmentedGroup>

          {view === "overview" && <div className="pcap-simple-overview">
            <div className="pcap-simple-summary">
              <span><small>{t.packets}</small><strong>{pcap.summary?.packetCount ?? pcap.packets.length}</strong></span>
              <span><small>{t.captured}</small><strong>{formatBytes(pcap.summary?.totalCaptured ?? 0)}</strong></span>
              <span><small>{t.duration}</small><strong>{Number.isFinite(duration) ? `${(duration / 1000).toFixed(3)} s` : "--"}</strong></span>
              <span><small>{t.conversations}</small><strong>{pcap.conversations.length}</strong></span>
            </div>
            {pcap.packetLimitReached && <WarningNotice text={t.pcap_packet_limit_notice} />}
            {pcap.captureStopReason === "invalid-record" && <WarningNotice text={t.pcapIncompleteRecord} />}
            {(pcap.streamBytesLimited || pcap.extractedBytesLimited) && <div className="pcap-stream-notice" role="status">{t.this_restored_workspace_keeps_metadata_and_previews_but_not_all_raw_stream_or_extracted_file_bytes_re_analyze_the_capture_before_exporting}</div>}
            <InfoTable rows={[
              [t.format, `${pcap.format} ${pcap.version}`.trim()],
              [t.file_size, formatBytes(pcap.size)],
              ...(pcap.captureBytesParsed == null ? [] : [[t.analysisCoverage, `${formatBytes(pcap.captureBytesParsed)} / ${formatBytes(pcap.size)}`] as [string, string]]),
              ["HTTP / DNS / TLS", `${pcap.httpItems.length} / ${pcap.dnsItems.length} / ${pcap.tlsItems.length}`],
              [t.extracted_files, String(pcap.extractedFiles.length)], [t.events_2, String(pcap.events.length)],
            ]} />
            <PcapTrafficChart timeline={pcap.timeline} t={t} />
            {untimedPackets > 0 && <p className="tool-storage-note">{t.pcapUntimedPackets.replace("{count}", untimedPackets.toLocaleString())}</p>}
            <div className="pcap-simple-stat-grid">
              <section><strong>{t.protocols}</strong><div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{t.protocol}</th><th>{t.packets}</th></tr></thead><tbody>{(pcap.summary?.protocols ?? []).map(([name, count]) => <tr key={name}><td>{name}</td><td>{count}</td></tr>)}</tbody></table></div></section>
              <section className="pcap-top-endpoints">
                <strong>{t.top_endpoints}</strong>
                <div className="table-scroll compact-scroll"><table className="data-table">
                  <thead><tr><th>{t.endpoint}</th><th>{t.traffic}</th></tr></thead>
                  <tbody>{pcap.endpoints.slice(0, 12).map((item) => <tr key={item.endpoint}>
                    <td>{endpointLink(item.endpoint)}{item.risk.includes(PCAP_PUBLIC_ENDPOINT) && <small>{t.pcapPublicEndpoint}</small>}</td>
                    <td>{formatBytes(item.bytesSent + item.bytesReceived)}</td>
                  </tr>)}</tbody>
                </table></div>
              </section>
              <section className="pcap-service-overview"><strong>{t.top_services}</strong>
                {pcap.summary?.serviceStats?.length ? <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{t.port}</th><th>{t.traffic}</th></tr></thead><tbody>{pcap.summary.serviceStats.slice(0, 12).map((item) => <tr key={`${item.protocol}-${item.port}`}><td>{item.protocol}/{item.port}</td><td>{formatBytes(item.bytes)}</td></tr>)}</tbody></table></div> : <p>{t.pcapNoAttributedServices}</p>}
                {!!pcap.summary?.unattributedTransport?.packets && <p>{t.pcapUnattributedServices
                  .replace("{packets}", pcap.summary.unattributedTransport.packets.toLocaleString())
                  .replace("{bytes}", formatBytes(pcap.summary.unattributedTransport.bytes))}</p>}
                {pcap.portStats.length > 0 && <details className="pcap-observed-ports"><summary>{t.pcapObservedPorts}</summary>
                  <p>{t.pcapObservedPortsNote}</p>
                  <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{t.port}</th><th>{t.traffic}</th></tr></thead><tbody>{pcap.portStats.slice(0, 12).map((item) => <tr key={`${item.protocol}-${item.port}`}><td>{item.protocol}/{item.port}</td><td>{formatBytes(item.bytes)}</td></tr>)}</tbody></table></div>
                </details>}
              </section>
            </div>
          </div>}

          {view === "conversations" && <PcapConversationList t={t} conversations={conversations} totalCount={pcap.conversations.length}
            filter={conversationFilter} page={conversationPage} onPage={setConversationPage} endpointLink={endpointLink}
            onFilter={(value) => { setConversationFilter(value); setConversationPage(0); }}
            onOpen={(item) => {
              if (streamByKey.has(item.key)) followTcpStream(item.key);
              else showConversationPackets(item);
            }}
            onExport={() => downloadTextFile("pcap-conversations.csv", pcapConversationsToCsv(conversations), "text/csv;charset=utf-8")} />}

          {view === "streams" && <div className="pcap-stream-workspace">
            <TcpStreamList t={t} page={streamPage} streamIndexByKey={streamIndexByKey}
              matchingCount={streams.length} totalCount={pcap.tcpStreams.length} filter={streamFilter} detailId={streamDetailId}
              onFilter={changeStreamFilter} onSelect={(stream) => setSelectedStreamKey(stream.key)} onEndpoint={openEndpoint} onPageChange={setRequestedStreamPage} />
            {selectedStream && <div className="pcap-stream-detail" id={streamDetailId}>
              <ToolPanelHeader title={t.followTcpStream}
                subtitle={<>#{selectedStreamIndex} · {endpointLink(selectedStream.endpointA)} ↔ {endpointLink(selectedStream.endpointB)}</>}
                actions={<><AButton variant="text" disabled={!selectedStreamTranscript} onClick={() => void copyText(selectedStreamTranscript)}>{t.copy}</AButton><AButton variant="text" disabled={!selectedStreamTranscript || Boolean(pcap.streamBytesLimited)} onClick={saveStreamTranscript}>{t.save_text}</AButton><AButton variant="outlined" disabled={!canSaveStreamBytes(selectedStream, streamDirection, pcap.streamBytesLimited)} onClick={saveStreamBytes}>{t.save_raw_bytes}</AButton></>} />
              <div className="pcap-stream-controls">
                <ASegmentedGroup value={streamDirection} selects="single"><ASegmentedButton value="both" onClick={() => chooseStreamDirection("both")}>{t.both}</ASegmentedButton><ASegmentedButton value="a-to-b" onClick={() => chooseStreamDirection("a-to-b")}>{"A -> B"}</ASegmentedButton><ASegmentedButton value="b-to-a" onClick={() => chooseStreamDirection("b-to-a")}>{"B -> A"}</ASegmentedButton></ASegmentedGroup>
                <ASegmentedGroup value={streamFormat} selects="single"><ASegmentedButton value="text" onClick={() => setStreamFormat("text")}>{t.text}</ASegmentedButton><ASegmentedButton value="hex" onClick={() => setStreamFormat("hex")}>Hex</ASegmentedButton></ASegmentedGroup>
              </div>
              <div className="pcap-stream-search">
                <input className="text-input" value={streamSearch} onChange={(event) => {
                  setStreamSearch(event.currentTarget.value);
                  setStreamSearchIndex(null);
                }} onKeyDown={handleStreamSearchKey} placeholder={t.streamSearch} aria-label={t.streamSearch} />
                <span className="pcap-stream-search-count" role="status" aria-label={t.tcp_stream_matches}>{streamSearchIndex == null ? streamMatches.length : `${streamSearchIndex + 1}/${streamMatches.length}`}</span>
                <AButton variant="text" disabled={!streamMatches.length} onClick={() => jumpToStreamMatch(-1)} aria-label={t.previous_match}>↑</AButton>
                <AButton variant="text" disabled={!streamMatches.length} onClick={() => jumpToStreamMatch(1)} aria-label={t.next_match}>↓</AButton>
              </div>
              <div className="pcap-stream-meta"><span>{t.payload}: {formatBytes(selectedStream.bytesAtoB + selectedStream.bytesBtoA)}</span><span>{t.retransmitted_overlap}: {formatBytes(selectedStream.retransmittedBytes)}</span><span>{t.capture_gaps}: {formatBytes(selectedStream.gapBytesAtoB + selectedStream.gapBytesBtoA)}</span></div>
              {(selectedStream.gapBytesAtoB || selectedStream.gapBytesBtoA) ? <WarningNotice text={t.the_capture_has_sequence_gaps_gap_markers_are_shown_in_the_preview_raw_export_is_available_only_for_a_complete_direction} /> : null}
              {streamStartUnknown ? <div className="pcap-stream-notice">{t.tcp_stream_start_unknown}</div> : null}
              {!selectedStream.sequenceBoundsChecked ? <div className="pcap-stream-notice">{t.tcp_stream_legacy_bounds}</div> : null}
              {pcap.streamBytesLimited ? <div className="pcap-stream-notice">{t.the_restored_workspace_does_not_contain_all_stream_bytes_re_analyze_the_capture_before_exporting}</div> : null}
              <AutoTextarea ref={streamTextareaRef} className="single-textarea pcap-stream-output" value={selectedStreamTranscript || "--"} onKeyDown={handleStreamSearchKey} readOnly aria-label={t.tcp_stream_content} />
            </div>}
          </div>}

          {view === "packets" && <div className="pcap-simple-packets">
            {packetEndpoint && <div ref={packetScope} tabIndex={-1} className="pcap-endpoint-scope button-row compact-buttons">
              <span>{t.endpoint} · {packetEndpoint}</span>
              {endpointOrigin && <AButton variant="text" onClick={returnFromEndpoint}>{t.pcapReturnToSource}</AButton>}
              <AButton variant="text" onClick={() => changePacketFilters({ endpoint: null })}>{t.pcapClearEndpoint}</AButton>
            </div>}
            <div className="pcap-packet-toolbar">
              <input className="text-input pcap-filter" aria-label={t.filter_protocol_host_port_or_text} value={packetFilter} onChange={(event) => changePacketFilters({ query: event.currentTarget.value })} placeholder={t.filter_protocol_host_port_or_text} />
              {!!protocolOptions.transports.length && <div className="pcap-protocol-group" role="group" aria-label={t.pcapTransportFilter}>
                <span>{t.pcapTransportFilter}</span>
                <div className="pcap-protocol-filters">
                  {protocolOptions.transports.map((transport) => {
                    const active = transportFilters.includes(transport);
                    return <button key={transport} type="button" className={`pcap-protocol-chip ${active ? "is-active" : ""}`} aria-pressed={active}
                      onClick={() => changePacketFilters({ transports: active ? transportFilters.filter((item) => item !== transport) : [...transportFilters, transport] })}>{transport}</button>;
                  })}
                </div>
              </div>}
              {!!protocolOptions.protocols.length && <div className="pcap-protocol-group" role="group" aria-label={t.pcapFrameTypeFilter}>
                <span>{t.pcapFrameTypeFilter}</span>
                <div className="pcap-protocol-filters">
                  {protocolOptions.protocols.map((protocol) => {
                    const active = protocolFilters.includes(protocol);
                    return <button key={protocol} type="button" className={`pcap-protocol-chip ${active ? "is-active" : ""}`} aria-pressed={active}
                      onClick={() => changePacketFilters({ protocols: active ? protocolFilters.filter((item) => item !== protocol) : [...protocolFilters, protocol] })}>{protocol}</button>;
                  })}
                </div>
              </div>}
              <div className="pcap-sort-control">
                <span>{t.sort}</span>
                <ASelect aria-label={t.sort} value={packetSort} onChange={(value) => {
                  setPacketSort(value as PcapPacketSort);
                  setPacketPage(0);
                  setPacketNavigation(null);
                }} options={[
                  { value: "no", label: t.packet },
                  { value: "time", label: t.time },
                  { value: "size", label: t.fileSize },
                  { value: "protocol", label: t.protocol }
                ]} />
              </div>
              <div className="button-row compact-buttons">
                <span className="pcap-packet-count" role="status">{packets.length}/{pcap.packets.length}</span>
                <AButton variant="outlined" disabled={!packets.length} onClick={() => downloadTextFile("pcap-packets.csv", pcapPacketsToCsv(packets), "text/csv;charset=utf-8")}>
                  {t.exportMatchesCsv}
                </AButton>
              </div>
            </div>
            <FrameJumpForm t={t} onJump={goToPacket} />
            {packetNavigation?.kind === "frame" && packetNavigation.filtersCleared && <p className="inline-note" role="status">{t.pcapFrameFiltersCleared}</p>}
            {packetConversation && <div ref={packetScope} tabIndex={-1} className="pcap-conversation-scope button-row compact-buttons">
              <span>{[packetConversation.protocol, ...(packetConversation.applicationProtocols ?? [])].join(" / ")} · {packetConversation.endpointA} ↔ {packetConversation.endpointB}</span>
              <AButton variant="text" onClick={() => changePacketFilters({ conversation: null })}>{t.pcapClearConversation}</AButton>
            </div>}
            {packetPageCount > 1 && <nav ref={packetPagination} className="pcap-simple-pagination pcap-packet-pagination" aria-label={t.page}>
              <AButton variant="outlined" disabled={packetPage === 0} onClick={() => changePacketPage(packetPage - 1)}>{t.previous}</AButton>
              <span role="status">{packetPage + 1} / {packetPageCount}</span>
              <AButton variant="outlined" disabled={packetPage + 1 >= packetPageCount} onClick={() => changePacketPage(packetPage + 1)}>{t.next}</AButton>
            </nav>}
            <div ref={packetScroll} className="table-scroll pcap-packet-scroll"><table className="data-table pcap-packet-table" role="table" aria-label={t.packetList}><thead role="rowgroup"><tr role="row"><th>#</th><th>{t.time}</th><th>{t.protocol}</th><th>{t.iocSource}</th><th>{t.destination}</th><th>{t.stringLength}</th><th>{t.levelInfo}</th></tr></thead><tbody role="rowgroup">{visiblePackets.map((packet) => {
              const expanded = expandedPacketNo === packet.no;
              const transport = pcapPacketTransport(packet);
              const applications = pcapPacketApplications(packet);
              const stream = packet.tcpStreamKey ? streamByKey.get(packet.tcpStreamKey) : null;
              const conversation = expanded ? pcap.conversations.find((item) => pcapConversationPacketMatch(item, packet)) : undefined;
              const toggle = () => {
                setSelectedPacketNo(packet.no);
                setExpandedPacketNo(expanded ? null : packet.no);
                setPacketNavigation(null);
              };
              const detailId = `pcap-packet-detail-${packet.no}`;
              return (
                <React.Fragment key={packet.no}>
                  <tr className={packet.no === selectedPacketNo ? "selected-row" : ""} role="row" onClick={toggle}>
                    <td><button type="button" className="pcap-packet-toggle" aria-label={`${t.packet_2} #${packet.no}`} aria-expanded={expanded}
                      ref={packetNavigation?.kind === "frame" && packetNavigation.no === packet.no ? packetNavigationButton : undefined}
                      aria-controls={expanded ? detailId : undefined} onClick={(event) => { event.stopPropagation(); toggle(); }}>{packet.no}</button></td>
                    <td className="pcap-packet-time" title={packet.timestamp}>{packet.timestamp.split("T")[1]?.replace("Z", "") ?? packet.timestamp}</td>
                    <td><div className="pcap-packet-protocol">
                      {(applications.length ? applications : [packet.protocol]).map((protocol) => <span key={protocol} className={`pcap-proto-badge proto-${protocol.toLowerCase().replace(/[^a-z0-9]/g, "_")}`}>{protocol}</span>)}
                      {!!applications.length && transport && <small>{transport}</small>}
                    </div></td>
                    <td>{endpointLink(endpoint(packet.source, packet.sourcePort))}</td>
                    <td>{endpointLink(endpoint(packet.destination, packet.destinationPort))}</td>
                    <td>{packet.captured}</td>
                    <td className="pcap-info-cell" title={packet.info}>{packet.info}</td>
                  </tr>
                  {expanded && (
                    <tr className="pcap-packet-detail-row" role="row">
                      <td colSpan={7}>
                        <div className="pcap-packet-detail" id={detailId}>
                          <div className="pcap-packet-detail-head">
                            <strong>{t.packet_2} #{packet.no}</strong>
                            <div className="pcap-packet-actions">
                              {stream && <AButton variant="text" onClick={() => followTcpStream(stream.key)}>{t.follow_stream}</AButton>}
                              {conversation && <AButton variant="text" onClick={() => showConversationPackets(conversation)}>{t.filter_conversation}</AButton>}
                              <AButton variant="text" onClick={() => void copyText(packet.flow)}>{t.copy} flow</AButton>
                            </div>
                          </div>
                          <div className="pcap-protocol-endpoints pcap-packet-endpoints">
                            <span><small>{t.iocSource}</small> {endpointLink(endpoint(packet.source, packet.sourcePort))}</span>
                            <span><small>{t.destination}</small> {endpointLink(endpoint(packet.destination, packet.destinationPort))}</span>
                          </div>
                          <InfoTable rows={[
                            [t.protocol, applications.length ? applications.join(" / ") : packet.protocol],
                            ...(transport ? [[t.pcapTransportFilter, transport] as [string, string]] : []),
                            [t.levelInfo, packet.info],
                            [t.timestamp_2, packet.timestamp],
                            [t.captured_original, `${packet.captured} / ${packet.original}`],
                            [t.delta, packet.deltaMs == null ? "--" : `${packet.deltaMs.toFixed(3)} ms`],
                            ...(packet.tcpFlags ? [["TCP flags", packet.tcpFlags] as [string, string]] : []),
                            ...(packet.tcpStreamKey ? [[t.tcp_stream, packet.tcpStreamKey] as [string, string]] : [])
                          ]} />
                          <PacketInspector packet={packet} sourceFile={sourceFileRef.current} english={english} />
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}{visiblePackets.length === 0 && <tr role="row"><td colSpan={7}>{t.no_matching_rows}</td></tr>}</tbody></table></div>
          </div>}

          {view === "network" && <div className="pcap-simple-network">
            <div className="pcap-list-filter">
              <input className="text-input" type="search" value={networkFilter}
                onChange={(event) => setNetworkDirectory({ ...INITIAL_NETWORK_DIRECTORY, query: event.currentTarget.value })}
                placeholder={t.filter_http_dns_or_tls} aria-label={t.filter_http_dns_and_tls} />
              <span role="status">{protocolCount.toLocaleString()} / {(pcap.httpItems.length + pcap.dnsItems.length + pcap.tlsItems.length).toLocaleString()}</span>
            </div>
            {httpGroups.length > 0 && <PcapProtocolSection t={t} kind="http" page={httpPage} onPageChange={changeProtocolPage}>
              <div className="pcap-http-groups">
                {httpGroups.map((group) => (
                  <div className="pcap-http-group" key={group.key}>
                    <div className="pcap-http-group-head">
                      <span className="pcap-http-group-title">{group.stream ? <>{endpointLink(group.stream.endpointA)} ↔ {endpointLink(group.stream.endpointB)}</> : t.ungrouped_http}</span>
                      {group.stream && <AButton variant="text" onClick={() => followTcpStream(group.key)}>{t.followTcpStream}</AButton>}
                    </div>
                    <div className="pcap-http-messages">
                      {group.items.map((item, index) => {
                        const title = item.role === "request" ? `${item.method} ${item.path}` : item.line;
                        return (
                          <button type="button" className="pcap-http-message" key={`${item.packetNo}-${index}`} onClick={() => setHttpDetail(item)}>
                            <span className={`pcap-http-role role-${item.role}`}>{item.role === "request" ? (t.req) : (t.res)}</span>
                            <span className="pcap-http-title">{title}</span>
                            <span className="pcap-http-meta">
                              {[item.host, item.contentType || "--", httpBodyAmount(item), httpBodyStatus(item, t)].filter(Boolean).join(" · ")}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </PcapProtocolSection>}
            <PcapProtocolTables t={t} dns={dnsPage} tls={tlsPage} endpointLink={endpointLink} hasEndpoint={(address) => observedAddresses.has(address)}
              frameLink={frameLink} hasStream={(key) => streamByKey.has(key)} followStream={followTcpStream} onPageChange={changeProtocolPage} />
            {protocolCount === 0 && <p className="pcap-protocol-empty" role="status">{t.pcapNoProtocolResults}</p>}
          </div>}

          {view === "files" && <>
            <PcapExtractedFiles files={pcap.extractedFiles} directory={extractedFilePage} hashes={extractedHashes}
              hashingIndex={extractedHashingIndex} bytesLimited={Boolean(pcap.extractedBytesLimited)} t={t} onChange={setExtractedFilePage}
              onHash={(index) => void hashExtractedFile(index)} onSave={saveExtracted} onOpenCapture={() => inputRef.current?.click()}
              frameLink={frameLink} endpointLink={endpointLink} />
            {extractedHashError && <ErrorNotice message={extractedHashError} />}
          </>}
        </section>

        {view === "packets" && selectedPacket && expandedPacketNo !== selectedPacket.no && <section className="tool-panel wide-panel pcap-simple-detail-panel">
          <ToolPanelHeader title={t.selected_packet} subtitle={`#${selectedPacket.no} · ${pcapPacketApplications(selectedPacket).join(" / ") || selectedPacket.protocol}`} />
          <InfoTable rows={[["Flow", selectedPacket.flow], [t.timestamp_2, selectedPacket.timestamp], [t.captured_original, `${selectedPacket.captured} / ${selectedPacket.original}`]]} />
          <PacketInspector packet={selectedPacket} sourceFile={sourceFileRef.current} english={english} />
        </section>}
      </>}
      {httpDetail && <HttpMessageModal item={httpDetail} t={t} onClose={() => setHttpDetail(null)}
        onFollow={streamByKey.has(httpDetail.streamKey) ? () => { followTcpStream(httpDetail.streamKey); setHttpDetail(null); } : undefined}
        onEndpoint={(address) => { openEndpoint(address); setHttpDetail(null); }}
        onOpenFrame={packetByNo.has(httpDetail.packetNo) ? () => { goToPacket(httpDetail.packetNo); setHttpDetail(null); } : undefined} />}
    </div>
  );
}

function HttpMessageModal({ item, t, onClose, onFollow, onOpenFrame, onEndpoint }: {
  item: PcapHttpItem;
  t: (typeof copy)["zh"];
  onClose: () => void;
  onFollow?: () => void;
  onOpenFrame?: () => void;
  onEndpoint: (address: string) => void;
}) {
  React.useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const preview = [item.headers || item.line, item.bodyPreview].filter(Boolean).join("\r\n\r\n");
  const downloadMessage = () => {
    downloadBlob(`http-${item.packetNo}-${item.role}-preview.txt`, new Blob([preview], { type: "text/plain;charset=utf-8" }));
  };
  const title = item.role === "request" ? `${item.method} ${item.path}` : item.line;
  const bodyStatus = httpBodyStatus(item, t);
  return (
    <div className="image-lightbox pcap-http-modal" role="dialog" aria-modal="true" aria-label={title} onClick={onClose}>
      <div className="image-lightbox-inner pcap-http-modal-inner" onClick={(event) => event.stopPropagation()}>
        <div className="image-lightbox-head">
          <strong><span className={`pcap-http-role role-${item.role}`}>{item.role === "request" ? (t.httpRequest) : (t.httpResponse)}</span> {title}</strong>
          <div className="image-lightbox-actions">
            <AButton variant="outlined" onClick={() => void copyText(preview)}>{t.copyMessage}</AButton>
            <AButton variant="outlined" onClick={downloadMessage}>{t.downloadMessage}</AButton>
            {onOpenFrame && <AButton variant="text" onClick={onOpenFrame}>{t.packet_2} #{item.packetNo}</AButton>}
            {onFollow && <AButton variant="text" onClick={onFollow}>{t.followTcpStream}</AButton>}
            <AButton variant="text" onClick={onClose}>{t.closePreview}</AButton>
          </div>
        </div>
        <div className="pcap-http-modal-meta">
          <span>{t.iocSource} <PcapEndpointButton address={item.source} label={t.pcapOpenEndpoint} onOpen={onEndpoint} /></span>
          <span>{t.destination} <PcapEndpointButton address={item.destination} label={t.pcapOpenEndpoint} onOpen={onEndpoint} /></span>
          <span>{t.host}: {item.host}</span>
          <span>{t.componentType}: {item.contentType || "--"}</span>
          <span>{t.httpCapturedBody} · {httpBodyAmount(item)}</span>
          <span>#{item.packetNo}</span>
          {item.streamKey && <span>{t.stream}: {item.streamKey}</span>}
        </div>
        {bodyStatus && <WarningNotice text={bodyStatus} />}
        {item.headers ? (
          <>
            <div className="pcap-http-section-label">{t.httpHeaders}</div>
            <pre className="pcap-http-headers">{item.headers}</pre>
            <div className="pcap-http-section-label">{t.httpBodyPreview}</div>
            <AutoTextarea className="single-textarea pcap-http-body" value={item.bodyPreview || "--"} readOnly aria-label={t.http_body} />
          </>
        ) : (
          <div className="pcap-stream-notice">{t.noHeadersCaptured}</div>
        )}
      </div>
    </div>
  );
}
