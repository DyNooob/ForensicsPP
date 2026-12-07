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

import { ErrorNotice, FileOpenFeedback, WarningNotice } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { PageJump } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { copy } from "../i18n";
import type { PcapConversation, PcapInfo, PcapHttpItem, PcapTcpStream, PcapTlsHandshake } from "../models";
import { MAX_PCAP_PACKETS, pcapConversationPacketMatch, pcapConversationsToCsv, pcapPacketsToCsv, pcapShortTime, persistablePcapInfo } from "../features/pcap/analyzer";
import { createPcapIpv6Search, filterPcapFlowsByEndpoint, networkEndpoint as endpoint } from "../features/pcap/endpoint";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { hashBytesInWorker } from "../features/hash/task";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { appVersion } from "../config/app";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { PacketInspector } from "../features/pcap/PacketInspector";
import { CaptureIndexPanel } from "../features/pcap/CaptureIndexPanel";
import { PcapProtocolTables } from "../features/pcap/PcapProtocolTables";
import { focusPcapProtocol, PcapProtocolSection } from "../features/pcap/PcapProtocolSection";
import { PcapTlsDetails } from "../features/pcap/PcapTlsDetails";
import { filterPcapProtocols, pcapProtocolPage, type ProtocolKind } from "../features/pcap/protocolDirectory";
import { PcapConversationList } from "../features/pcap/PcapConversationList";
import { INITIAL_ENDPOINT_DIRECTORY, PcapEndpointDirectory, type PcapEndpointPage } from "../features/pcap/PcapEndpointDirectory";
import { formatPcapTimeRange, PcapTrafficChart } from "../features/pcap/PcapTrafficChart";
import { extractedBytesAvailable, extractedFileDigest, PcapExtractedFiles, type ExtractedFilePage } from "../features/pcap/PcapExtractedFiles";
import { FrameJumpForm } from "../features/pcap/FrameJumpForm";
import { capturePcapSource, pcapSearchAction, restorePcapSource, restorePcapTlsSource, revealPcapFrame, revealPcapPage, revealPcapResultRow, type PcapSourcePosition } from "../features/pcap/frameNavigation";
import { emptyPacketFilters, filterPcapPackets, locatePcapPacket, PACKETS_PER_PAGE, sortPcapPackets, type PcapPacketFilters, type PcapPacketSort } from "../features/pcap/packetDirectory";
import { pcapPacketApplications, pcapPacketProtocolOptions, pcapPacketTransport } from "../features/pcap/packetProtocols";
import { isStoredPcapReview, restorePacketReview, restorePcapWorkspace, type PcapView, type StoredPcapAnalysis, type StoredPcapReview } from "../features/pcap/workspace";
import { PcapEndpointButton, TcpStreamList } from "../features/pcap/TcpStreamList";
import { filterTcpStreams, tcpStreamPage } from "../features/pcap/streamDirectory";
import type { CaptureFrameIndex, CaptureIndexProgress } from "../features/pcap/frameIndex";
import { buildStreamPreview, findStreamMatches, streamSegments, type StreamDirection, type StreamFormat } from "../features/pcap/streamPreview";
import type { CaptureWorkerRequest, CaptureWorkerResult } from "../workers/pcap.worker";

const MAX_PCAP_BYTES = 128 * 1024 * 1024;
const INITIAL_NETWORK_DIRECTORY = { query: "", pages: { http: 0, dns: 0, tls: 0 } };

function revealStreamDetail(detail: HTMLElement) {
  detail.scrollIntoView({ block: "start", inline: "nearest", behavior: "instant" });
  detail.focus({ preventScroll: true });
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

type PcapPacketNavigation = { kind: "frame"; no: number; filtersCleared: boolean } | { kind: "row"; no: number } | { kind: "page" };
type PcapPacketScope = "endpoint" | "conversation" | "time";
type PcapFlowView = "conversations" | "streams";
type PcapStreamDirection = { key: string; direction: StreamDirection };
type PcapReturnPoint = {
  view: PcapView;
  position: PcapSourcePosition;
  packet: { filters: PcapPacketFilters; page: number; sort: PcapPacketSort; selected: number | null; expanded: number | null; focused: number | null };
  conversations: { filter: string; page: number; endpoint: string | null };
  overview: { bucket: number | null; endpoints: PcapEndpointPage };
  network: typeof INITIAL_NETWORK_DIRECTORY;
  files: ExtractedFilePage;
  stream: {
    key: string; filter: string; page: number | null; endpoint: string | null; direction: PcapStreamDirection | null; format: StreamFormat; search: string;
    matchIndex: number | null; selection: { start: number; end: number } | null;
  };
  http: PcapHttpItem | null;
  tls: PcapTlsHandshake | null;
  previewLauncher: PcapSourcePosition | null;
};

export function PcapTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [pcap, setPcap] = React.useState<PcapInfo | null>(null);
  const [captureReviewId, setCaptureReviewId] = React.useState("");
  const [pendingRestore, setPendingRestore] = React.useState<StoredPcapAnalysis | null>(null);
  const [savedReview, setSavedReview] = React.useState<StoredPcapReview | null>(null);
  const [indexedCapture, setIndexedCapture] = React.useState<{ id: string; file: File; index: CaptureFrameIndex } | null>(null);
  const [captureMode, setCaptureMode] = React.useState<CaptureWorkerRequest["mode"]>("auto");
  const [indexProgress, setIndexProgress] = React.useState<CaptureIndexProgress | null>(null);
  const [selectedPacketNo, setSelectedPacketNo] = React.useState<number | null>(null);
  const [expandedPacketNo, setExpandedPacketNo] = React.useState<number | null>(null);
  const [focusedPacketNo, setFocusedPacketNo] = React.useState<number | null>(null);
  const [packetFilters, setPacketFilters] = React.useState(emptyPacketFilters);
  const { query: packetFilter, conversation: packetConversation, protocols: protocolFilters, transports: transportFilters = [],
    endpoint: packetEndpoint, endpointDirection, timeRange: packetTimeRange } = packetFilters;
  const [trafficBucket, setTrafficBucket] = React.useState<number | null>(null);
  const [endpointDirectory, setEndpointDirectory] = React.useState(INITIAL_ENDPOINT_DIRECTORY);
  const [packetSort, setPacketSort] = React.useState<PcapPacketSort>("no");
  const [conversationFilter, setConversationFilter] = React.useState("");
  const [conversationPage, setConversationPage] = React.useState(0);
  const [conversationEndpoint, setConversationEndpoint] = React.useState<string | null>(null);
  const [networkDirectory, setNetworkDirectory] = React.useState(INITIAL_NETWORK_DIRECTORY);
  const networkFilter = networkDirectory.query;
  const [streamFilter, setStreamFilter] = React.useState("");
  const [streamEndpoint, setStreamEndpoint] = React.useState<string | null>(null);
  const [selectedStreamKey, setSelectedStreamKey] = React.useState("");
  const [requestedStreamPage, setRequestedStreamPage] = React.useState<number | null>(null);
  const streamDetailId = React.useId();
  const [directionChoice, setDirectionChoice] = React.useState<PcapStreamDirection | null>(null);
  const [streamFormat, setStreamFormat] = React.useState<StreamFormat>("text");
  const [extractedFilePage, setExtractedFilePage] = React.useState<ExtractedFilePage>({ query: "", page: 0 });
  const [extractedHashes, setExtractedHashes] = React.useState<Record<number, string>>({});
  const [extractedHashingIndex, setExtractedHashingIndex] = React.useState<number | null>(null);
  const [extractedHashError, setExtractedHashError] = React.useState("");
  const [view, setView] = React.useState<PcapView>("overview");
  const [returnPoints, setReturnPoints] = React.useState<PcapReturnPoint[]>([]);
  const [packetPage, setPacketPage] = React.useState(0);
  const [packetNavigation, setPacketNavigation] = React.useState<PcapPacketNavigation | null>(null);
  const packetScroll = React.useRef<HTMLDivElement>(null);
  const packetPagination = React.useRef<HTMLElement>(null);
  const packetNavigationButton = React.useRef<HTMLButtonElement>(null);
  const packetKeysId = React.useId();
  const restoredFrame = React.useRef<number | null>(null);
  const packetScopes = React.useRef<HTMLDivElement>(null);
  const packetSearch = React.useRef<HTMLInputElement>(null);
  const packetScopeFocusRequested = React.useRef<PcapPacketScope | null>(null);
  const flowScope = React.useRef<HTMLDivElement>(null);
  const flowScopeFocusRequested = React.useRef(false);
  const streamDetail = React.useRef<HTMLDivElement>(null);
  const streamFocusRequested = React.useRef(false);
  const streamListSource = React.useRef<{ trigger: HTMLButtonElement; position: PcapSourcePosition } | null>(null);
  const sourceToRestore = React.useRef<PcapReturnPoint | null>(null);
  const tlsSourceToRestore = React.useRef<PcapSourcePosition | null>(null);
  const previewLauncher = React.useRef<PcapSourcePosition | null>(null);
  const closingTlsLauncher = React.useRef<PcapSourcePosition | null>(null);
  const workbenchRef = React.useRef<HTMLDivElement>(null);
  const protocolView = React.useRef<HTMLDivElement>(null);
  const runtime = useToolRuntime("pcap", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  const [openingFile, setOpeningFile] = React.useState("");
  const [httpDetail, setHttpDetail] = React.useState<PcapHttpItem | null>(null);
  const [tlsDetail, setTlsDetail] = React.useState<PcapTlsHandshake | null>(null);
  const [streamSearch, setStreamSearch] = React.useState("");
  const [streamSearchIndex, setStreamSearchIndex] = React.useState<number | null>(null);
  const [dropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourceFileRef = React.useRef<File | null>(null);
  useWorkspaceSessionData(Boolean(sourceFileRef.current || runtime.retry));
  const streamTextareaRef = React.useRef<HTMLTextAreaElement | null>(null);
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
  const { state: storageState, save: saveCapture, clear: clearCapture } = useToolWorkspace<StoredPcapAnalysis>({
    id: "pcap",
    version: 3,
    isValid: (value): value is StoredPcapAnalysis => Boolean(value && typeof value === "object" && Array.isArray((value as PcapInfo).packets) && Array.isArray((value as PcapInfo).tcpStreams)),
    onRestore: setPendingRestore,
  });
  const { state: reviewState, hydrated: reviewHydrated, save: saveReview, clear: clearReview } = useToolWorkspace<StoredPcapReview>({
    id: "pcap-review",
    version: 1,
    isValid: isStoredPcapReview,
    onRestore: setSavedReview,
  });

  React.useLayoutEffect(() => {
    if (!pendingRestore || !reviewHydrated) return;
    const { reviewId: storedId, ...snapshot } = pendingRestore;
    const restored = restorePcapWorkspace(snapshot);
    const existingId = typeof storedId === "string" ? storedId : "";
    const review = existingId && savedReview?.captureId === existingId ? savedReview : null;
    const packet = review ? restorePacketReview(restored, review.packet) : null;
    const requestedView = review?.view ?? "overview";
    const usableView = (requestedView !== "streams" || restored.tcpStreams.length > 0)
      && (requestedView !== "files" || restored.extractedFiles.length > 0);
    sourceFileRef.current = null;
    setPcap(restored);
    setView(usableView ? requestedView : "overview");
    if (packet) {
      setPacketFilters(packet.filters);
      setPacketSort(packet.sort);
      setPacketPage(packet.page);
      setSelectedPacketNo(packet.selected);
      setExpandedPacketNo(packet.expanded);
      if (requestedView === "packets") restoredFrame.current = packet.selected;
    } else {
      setSelectedPacketNo(restored.packets[0]?.no ?? null);
    }
    if (review) {
      setEndpointDirectory(review.endpoints ?? INITIAL_ENDPOINT_DIRECTORY);
      setConversationFilter(review.conversation.query);
      setConversationPage(review.conversation.page);
      setConversationEndpoint(review.conversation.endpoint ?? null);
      setNetworkDirectory(review.network);
      setStreamFilter(review.stream.query);
      setStreamEndpoint(review.stream.endpoint ?? null);
      setRequestedStreamPage(review.stream.page);
      setDirectionChoice(review.stream.direction);
      setStreamFormat(review.stream.format);
      setStreamSearch(review.stream.search);
      setExtractedFilePage(review.files);
    }
    setSelectedStreamKey(review?.stream.key ?? restored.tcpStreams[0]?.key ?? "");
    const reviewId = existingId || crypto.getRandomValues(new Uint32Array(4)).join("-");
    setCaptureReviewId(reviewId);
    setPendingRestore(null);
    // Older summaries get an identity once. Later review changes only write the smaller record.
    if (!existingId) saveCapture({ ...pendingRestore, reviewId });
  }, [pendingRestore, reviewHydrated, savedReview, saveCapture]);

  React.useEffect(() => {
    if (!pcap || !captureReviewId || !reviewHydrated || storageState !== "saved") return;
    const { conversation, ...filters } = packetFilters;
    saveReview({
      captureId: captureReviewId,
      view,
      packet: { filters: { ...filters, conversationKey: conversation?.key ?? null }, sort: packetSort, page: packetPage, selected: selectedPacketNo, expanded: expandedPacketNo },
      endpoints: endpointDirectory,
      conversation: { query: conversationFilter, page: conversationPage, endpoint: conversationEndpoint },
      network: networkDirectory,
      stream: { query: streamFilter, key: selectedStreamKey, page: requestedStreamPage, endpoint: streamEndpoint, direction: directionChoice, format: streamFormat, search: streamSearch },
      files: extractedFilePage,
    });
  }, [pcap, captureReviewId, reviewHydrated, storageState, saveReview, view, packetFilters, packetSort, packetPage, selectedPacketNo, expandedPacketNo,
    endpointDirectory, conversationFilter, conversationPage, conversationEndpoint, networkDirectory, streamFilter, streamEndpoint, selectedStreamKey,
    requestedStreamPage, directionChoice, streamFormat, streamSearch, extractedFilePage]);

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
  const packetPageStart = packetPage * PACKETS_PER_PAGE;
  const visiblePackets = packets.slice(packetPageStart, packetPageStart + PACKETS_PER_PAGE);
  const selectedPacket = visiblePackets.find((packet) => packet.no === selectedPacketNo);
  const packetTabStop = visiblePackets.some(packet => packet.no === focusedPacketNo) ? focusedPacketNo : selectedPacket?.no ?? visiblePackets[0]?.no;

  const rememberSource = (button: HTMLElement) => {
    const root = workbenchRef.current;
    if (!root) return;
    const transcript = streamTextareaRef.current;
    const source: PcapReturnPoint = {
      view,
      position: capturePcapSource(root, button),
      packet: {
        filters: packetFilters, page: packetPage, sort: packetSort, selected: selectedPacketNo, expanded: expandedPacketNo, focused: focusedPacketNo,
      },
      conversations: { filter: conversationFilter, page: conversationPage, endpoint: conversationEndpoint },
      overview: { bucket: trafficBucket, endpoints: endpointDirectory },
      network: networkDirectory,
      files: extractedFilePage,
      stream: {
        key: selectedStreamKey, filter: streamFilter, page: requestedStreamPage, endpoint: streamEndpoint, direction: directionChoice, format: streamFormat, search: streamSearch,
        matchIndex: streamSearchIndex,
        selection: transcript ? { start: transcript.selectionStart, end: transcript.selectionEnd } : null,
      },
      http: httpDetail,
      tls: tlsDetail,
      previewLauncher: previewLauncher.current,
    };
    setReturnPoints((points) => [...points, source]);
    previewLauncher.current = null;
    setHttpDetail(null);
    setTlsDetail(null);
  };

  const changePacketFilters = (change: Partial<PcapPacketFilters>) => {
    setPacketFilters((filters) => ({ ...filters, ...change }));
    setPacketPage(0);
    setPacketNavigation(null);
  };

  const openPacketScope = (trigger: HTMLElement, scope: PcapPacketScope, filters: Partial<PcapPacketFilters>) => {
    rememberSource(trigger);
    packetScopeFocusRequested.current = scope;
    setPacketFilters((current) => ({ ...(view === "packets" ? current : emptyPacketFilters), ...filters }));
    setPacketPage(0);
    setSelectedPacketNo(null);
    setExpandedPacketNo(null);
    setFocusedPacketNo(null);
    setPacketNavigation(null);
    setView("packets");
  };

  const clearPacketScope = (change: Partial<PcapPacketFilters>) => {
    changePacketFilters(change);
    packetSearch.current?.focus({ preventScroll: true });
    packetSearch.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  };

  const goToPacket = (number: number, trigger?: HTMLElement) => {
    const target = packetByNo.get(number);
    if (!target) return false;
    const destination = locatePcapPacket(orderedPackets, packets, target, packetFilters);
    if (!destination) return false;
    if (trigger) rememberSource(trigger);
    setPacketFilters(destination.filters);
    setPacketPage(destination.page);
    setSelectedPacketNo(number);
    setExpandedPacketNo(number);
    setPacketNavigation({ kind: "frame", no: number, filtersCleared: destination.filters !== packetFilters });
    setView("packets");
    return true;
  };

  const changePacketPage = (page: number) => {
    setPacketPage(page);
    setPacketNavigation({ kind: "page" });
  };

  const handlePacketRowKey = (event: React.KeyboardEvent<HTMLTableElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const button = event.target;
    if (!(button instanceof HTMLButtonElement) || button.dataset.frameNumber === undefined) return;
    const no = Number(button.dataset.frameNumber);
    const row = visiblePackets.findIndex(packet => packet.no === no);
    if (row < 0) return;
    let next: number;
    switch (event.key) {
      case "ArrowUp": next = packetPageStart + row - 1; break;
      case "ArrowDown": next = packetPageStart + row + 1; break;
      case "Home": next = packetPageStart; break;
      case "End": next = packetPageStart + visiblePackets.length - 1; break;
      case "PageUp": next = packetPageStart - PACKETS_PER_PAGE; break;
      case "PageDown": next = packetPageStart + PACKETS_PER_PAGE; break;
      default: return;
    }
    event.preventDefault();
    const target = packets[next];
    const scroller = packetScroll.current;
    if (!target || target.no === no || !scroller) return;
    const nextPage = Math.floor(next / PACKETS_PER_PAGE);
    if (nextPage === packetPage) {
      const targetButton = event.currentTarget.querySelector<HTMLButtonElement>(`button[data-frame-number="${target.no}"]`);
      if (targetButton) revealPcapFrame(scroller, targetButton, { align: "nearest" });
    } else {
      setPacketPage(nextPage);
      setPacketNavigation({ kind: "row", no: target.no });
    }
  };

  React.useLayoutEffect(() => {
    if (packetScroll.current) packetScroll.current.scrollTop = 0;
  }, [packets, packetPage, view]);

  React.useLayoutEffect(() => {
    const number = restoredFrame.current;
    const scroller = packetScroll.current;
    if (!active || number === null || !scroller) return;
    restoredFrame.current = null;
    const button = scroller.querySelector<HTMLButtonElement>(`button[data-frame-number="${number}"]`);
    if (button) revealPcapFrame(scroller, button, { focus: false });
  }, [active, pcap, view]);

  React.useLayoutEffect(() => {
    const scroller = packetScroll.current;
    if (!packetNavigation || !scroller) return;
    if (packetNavigation.kind === "page") {
      revealPcapPage(packetPagination.current, scroller, scroller.querySelector<HTMLButtonElement>("tbody button.pcap-packet-toggle"));
      return;
    }
    const button = packetNavigationButton.current;
    if (button) revealPcapFrame(scroller, button, { align: packetNavigation.kind === "row" ? "nearest" : "start" });
  }, [packetNavigation]);

  const focusPacketScope = (kind: PcapPacketScope) => {
    const scope = packetScopes.current?.querySelector<HTMLElement>(`[data-packet-scope="${kind}"]`);
    if (!scope) return;
    scope.scrollIntoView({ block: "start", inline: "nearest" });
    scope.focus({ preventScroll: true });
  };
  const openEndpoint = (address: string, trigger: HTMLButtonElement) => {
    if (view === "packets" && packetEndpoint === address) {
      focusPacketScope("endpoint");
      return;
    }
    openPacketScope(trigger, "endpoint", { endpoint: address, endpointDirection: undefined });
  };
  React.useLayoutEffect(() => {
    const kind = packetScopeFocusRequested.current;
    if (view !== "packets" || kind === null) return;
    packetScopeFocusRequested.current = null;
    focusPacketScope(kind);
  }, [packetFilters, view]);

  const returnFromSource = () => {
    const source = returnPoints.at(-1);
    if (!source) return;
    sourceToRestore.current = source;
    previewLauncher.current = source.previewLauncher;
    setReturnPoints((points) => points.slice(0, -1));
    setPacketNavigation(null);
    setPacketFilters(source.packet.filters);
    setPacketSort(source.packet.sort);
    setPacketPage(source.packet.page);
    setSelectedPacketNo(source.packet.selected);
    setExpandedPacketNo(source.packet.expanded);
    setFocusedPacketNo(source.packet.focused);
    setConversationFilter(source.conversations.filter);
    setConversationPage(source.conversations.page);
    setConversationEndpoint(source.conversations.endpoint);
    if (source.view === "overview") {
      setTrafficBucket(source.overview.bucket);
      setEndpointDirectory(source.overview.endpoints);
    }
    if (source.view === "network") setNetworkDirectory(source.network);
    if (source.view === "files") setExtractedFilePage(source.files);
    setSelectedStreamKey(source.stream.key);
    setRequestedStreamPage(source.stream.page);
    setStreamFilter(source.stream.filter);
    setStreamEndpoint(source.stream.endpoint);
    setDirectionChoice(source.stream.direction);
    setStreamFormat(source.stream.format);
    setStreamSearch(source.stream.search);
    setStreamSearchIndex(source.stream.matchIndex);
    setView(source.view);
    setHttpDetail(source.http);
    setTlsDetail(source.tls);
  };

  React.useLayoutEffect(() => {
    const source = sourceToRestore.current;
    const root = workbenchRef.current;
    if (!source || !root) return;
    sourceToRestore.current = null;
    const selection = source.stream.selection;
    if (selection) streamTextareaRef.current?.setSelectionRange(selection.start, selection.end);
    restorePcapSource(root, source.position);
    if (source.position.tlsDialog) tlsSourceToRestore.current = source.position;
  }, [returnPoints]);

  const onTlsPreviewOpened = () => {
    if (tlsSourceToRestore.current) restorePcapTlsSource(tlsSourceToRestore.current);
    tlsSourceToRestore.current = null;
  };

  const rememberPreviewLauncher = (trigger: HTMLElement) => {
    if (workbenchRef.current) previewLauncher.current = capturePcapSource(workbenchRef.current, trigger);
  };

  const restorePreviewLauncher = (launcher: PcapSourcePosition | null) => {
    const root = workbenchRef.current;
    if (launcher && root?.getClientRects().length) restorePcapSource(root, launcher);
  };

  const closeHttpPreview = () => {
    const launcher = previewLauncher.current;
    previewLauncher.current = null;
    setHttpDetail(null);
    requestAnimationFrame(() => restorePreviewLauncher(launcher));
  };

  const closeTlsPreview = () => {
    closingTlsLauncher.current = previewLauncher.current;
    previewLauncher.current = null;
    setTlsDetail(null);
  };

  const onTlsPreviewClosed = () => {
    restorePreviewLauncher(closingTlsLauncher.current);
    closingTlsLauncher.current = null;
  };

  const endpointLink = (address: string) => <PcapEndpointButton address={address} label={t.pcapOpenEndpoint} onOpen={openEndpoint} />;
  const frameLink = (number: number, label: React.ReactNode = number, title?: string) => packetByNo.has(number)
    ? <button type="button" className="pcap-packet-toggle" aria-label={`${t.packet_2} #${number}`} title={title}
        onClick={(event) => { event.stopPropagation(); goToPacket(number, event.currentTarget); }}>{label}</button>
    : label;

  const conversations = React.useMemo(() => {
    const value = conversationFilter.trim().toLowerCase();
    const items = filterPcapFlowsByEndpoint(pcap?.conversations ?? [], conversationEndpoint);
    if (!value) return items;
    const terms = value.split(/\s+/).map((term) => ({ term, ipv6: createPcapIpv6Search(term) }));
    return items.filter((item) => {
      const searchable = [item.protocol, ...(item.applicationProtocols ?? []), item.endpointA, item.endpointB].join(" ").toLowerCase();
      return terms.every(({ term, ipv6 }) => ipv6 ? ipv6(item.endpointA) || ipv6(item.endpointB) : searchable.includes(term));
    });
  }, [conversationFilter, conversationEndpoint, pcap?.conversations]);
  const relatedCounts = React.useMemo(() => view === "packets" && packetEndpoint ? {
    conversations: filterPcapFlowsByEndpoint(pcap?.conversations ?? [], packetEndpoint).length,
    streams: filterPcapFlowsByEndpoint(pcap?.tcpStreams ?? [], packetEndpoint).length,
  } : null, [view, packetEndpoint, pcap?.conversations, pcap?.tcpStreams]);
  const showConversationPackets = (conversation: PcapConversation, trigger: HTMLElement) => {
    if (view === "packets" && packetConversation?.key === conversation.key) {
      focusPacketScope("conversation");
      return;
    }
    openPacketScope(trigger, "conversation", { conversation });
  };
  const filteredProtocols = React.useMemo(() => filterPcapProtocols(pcap, networkFilter), [pcap, networkFilter]);
  const { http: httpIndex, dns: dnsIndex, tls: tlsIndex } = networkDirectory.pages;
  const httpPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.http, httpIndex), [filteredProtocols.http, httpIndex]);
  const dnsPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.dns, dnsIndex), [filteredProtocols.dns, dnsIndex]);
  const tlsPage = React.useMemo(() => pcapProtocolPage(filteredProtocols.tls, tlsIndex), [filteredProtocols.tls, tlsIndex]);
  const protocolCount = httpPage.total + dnsPage.total + tlsPage.total;
  const protocolSections = (["http", "dns", "tls"] as const).filter(kind => filteredProtocols[kind].length > 0);
  const navigateProtocolSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const action = pcapSearchAction(event, protocolCount);
    if (!action || !protocolSections.length) return;
    event.preventDefault();
    const button = focusPcapProtocol(protocolView.current, protocolSections[0], true);
    if (action === "open") button?.click();
  };
  const changeProtocolPage = (kind: ProtocolKind, index: number) => setNetworkDirectory((directory) => ({
    ...directory, pages: { ...directory.pages, [kind]: index },
  }));
  const streams = React.useMemo(() => filterTcpStreams(filterPcapFlowsByEndpoint(pcap?.tcpStreams ?? [], streamEndpoint), streamFilter),
    [pcap?.tcpStreams, streamEndpoint, streamFilter]);
  const streamByKey = React.useMemo(() => new Map((pcap?.tcpStreams ?? []).map((stream) => [stream.key, stream])), [pcap?.tcpStreams]);
  const conversationByKey = React.useMemo(() => new Map((pcap?.conversations ?? []).map(item => [item.key, item])), [pcap?.conversations]);
  const hasStream = (key: string) => streamByKey.has(key);
  const streamIndexByKey = React.useMemo(() => new Map((pcap?.tcpStreams ?? []).map((stream, index) => [stream.key, index])), [pcap?.tcpStreams]);
  const scopedStreamIndex = packetConversation ? streamIndexByKey.get(packetConversation.key) : undefined;
  const streamPage = React.useMemo(() => tcpStreamPage(streams, selectedStreamKey, requestedStreamPage),
    [streams, selectedStreamKey, requestedStreamPage]);
  const selectedStream = streamPage.selected;
  const selectedStreamConversation = selectedStream && conversationByKey.get(selectedStream.key);
  const selectedStreamIndex = selectedStream ? streamIndexByKey.get(selectedStream.key) : undefined;
  const streamDirection = directionChoice && directionChoice.key === selectedStream?.key ? directionChoice.direction : "both";
  const chooseStreamDirection = (direction: StreamDirection) => {
    if (selectedStream && direction !== streamDirection) {
      setStreamSearchIndex(null);
      setDirectionChoice({ key: selectedStream.key, direction });
    }
  };
  const chooseStreamFormat = (format: StreamFormat) => {
    if (format !== streamFormat) {
      setStreamSearchIndex(null);
      setStreamFormat(format);
    }
  };
  const selectStream = (key: string) => {
    if (key !== selectedStream?.key) setStreamSearchIndex(null);
    setSelectedStreamKey(key);
  };
  const changeStreamFilter = (value: string) => {
    streamListSource.current = null;
    setStreamSearchIndex(null);
    setStreamFilter(value);
    setRequestedStreamPage(null);
  };
  const followTcpStream = (key: string, trigger: HTMLElement) => {
    const target = streamByKey.get(key);
    if (!target) return;
    streamListSource.current = null;
    rememberSource(trigger);
    if (!filterTcpStreams([target], streamFilter).length) setStreamFilter("");
    if (!filterPcapFlowsByEndpoint([target], streamEndpoint).length) setStreamEndpoint(null);
    setRequestedStreamPage(null);
    selectStream(key);
    streamFocusRequested.current = true;
    setView("streams");
  };
  const openStreamFromList = (stream: PcapTcpStream, trigger: HTMLButtonElement) => {
    const root = workbenchRef.current;
    if (root) streamListSource.current = { trigger, position: capturePcapSource(root, trigger) };
    if (stream.key === selectedStream?.key && streamDetail.current) {
      revealStreamDetail(streamDetail.current);
    } else {
      streamFocusRequested.current = true;
      selectStream(stream.key);
    }
  };
  const returnToStreamList = () => {
    const root = workbenchRef.current;
    const scroll = root?.querySelector<HTMLElement>(".pcap-stream-scroll");
    const button = scroll?.querySelector<HTMLButtonElement>('.pcap-stream-toggle[aria-current="true"]');
    if (!root || !scroll || !button) return;
    const source = streamListSource.current;
    if (source?.trigger === button) restorePcapSource(root, source.position);
    else revealPcapResultRow(scroll, button);
  };
  React.useLayoutEffect(() => {
    const detail = streamDetail.current;
    if (!detail || !streamFocusRequested.current) return;
    streamFocusRequested.current = false;
    revealStreamDetail(detail);
  }, [view, selectedStream]);
  const activeFlowEndpoint = view === "conversations" ? conversationEndpoint : view === "streams" ? streamEndpoint : null;
  const openEndpointFlows = (destination: PcapFlowView, trigger: HTMLElement) => {
    if (!packetEndpoint) return;
    rememberSource(trigger);
    if (destination === "conversations") {
      setConversationEndpoint(packetEndpoint);
      setConversationFilter("");
      setConversationPage(0);
    } else {
      setStreamEndpoint(packetEndpoint);
      changeStreamFilter("");
      setSelectedStreamKey("");
      setDirectionChoice(null);
      setStreamSearch("");
    }
    flowScopeFocusRequested.current = true;
    setView(destination);
  };
  const clearFlowEndpoint = () => {
    if (view === "conversations") {
      setConversationEndpoint(null);
      setConversationPage(0);
    } else {
      setStreamEndpoint(null);
      setSelectedStreamKey(selectedStream?.key ?? "");
      setRequestedStreamPage(null);
    }
    const selector = view === "conversations" ? ".pcap-conversation-filter input" : ".pcap-stream-workspace .pcap-list-filter input";
    workbenchRef.current?.querySelector<HTMLInputElement>(selector)?.focus();
  };
  React.useLayoutEffect(() => {
    if (!flowScopeFocusRequested.current || !flowScope.current) return;
    flowScopeFocusRequested.current = false;
    flowScope.current.scrollIntoView({ block: "start", inline: "nearest" });
    flowScope.current.focus({ preventScroll: true });
  }, [view, activeFlowEndpoint]);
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

  const resetCaptureView = () => {
    restoredFrame.current = null;
    resetExtractedFiles();
    setSelectedPacketNo(null);
    setExpandedPacketNo(null);
    setFocusedPacketNo(null);
    setPacketFilters(emptyPacketFilters);
    setTrafficBucket(null);
    setEndpointDirectory(INITIAL_ENDPOINT_DIRECTORY);
    setReturnPoints([]);
    sourceToRestore.current = null;
    tlsSourceToRestore.current = null;
    previewLauncher.current = null;
    closingTlsLauncher.current = null;
    packetScopeFocusRequested.current = null;
    flowScopeFocusRequested.current = false;
    streamFocusRequested.current = false;
    streamListSource.current = null;
    setPacketNavigation(null);
    setPacketSort("no");
    setConversationFilter("");
    setConversationPage(0);
    setConversationEndpoint(null);
    setNetworkDirectory(INITIAL_NETWORK_DIRECTORY);
    setStreamFilter("");
    setStreamEndpoint(null);
    setSelectedStreamKey("");
    setRequestedStreamPage(null);
    setDirectionChoice(null);
    setStreamFormat("text");
    setPacketPage(0);
    setView("overview");
    setStreamSearch("");
    setStreamSearchIndex(null);
    setHttpDetail(null);
    setTlsDetail(null);
  };

  const applyCaptureResult = (file: File, result: CaptureWorkerResult, startedAt: string) => {
    if (result.kind === "index") {
      const { index } = result;
      const id = `pcap-index-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      resetCaptureView();
      setPendingRestore(null);
      setCaptureReviewId("");
      clearCapture();
      clearReview();
      setPcap(null);
      sourceFileRef.current = file;
      setIndexedCapture({ id, file, index });
      publishAnalysisResult("pcap", {
        schemaVersion: "1",
        id,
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
    resetCaptureView();
    setPendingRestore(null);
    const reviewId = crypto.getRandomValues(new Uint32Array(4)).join("-");
    setCaptureReviewId(reviewId);
    setIndexedCapture(null);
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
    setSelectedStreamKey(next.tcpStreams[0]?.key ?? "");
    saveCapture({ ...persistablePcapInfo(next), reviewId });
  };

  const loadFile = async (file?: File, mode = captureMode) => {
    if (!file || !active) return;
    runtime.cancel();
    setIndexProgress(null);
    setDropActive(false);
    setOpeningFile(file.name);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (file.size <= 0) throw new Error(t.the_capture_file_is_empty);
        const startedAt = new Date().toISOString();
        const result = await runWorkerTask<CaptureWorkerRequest, CaptureWorkerResult, CaptureIndexProgress>({
          createWorker: () => new Worker(new URL("../workers/pcap.worker.ts", import.meta.url), { type: "module" }),
          request: { file, mode, protocolByteLimit: MAX_PCAP_BYTES },
          signal, onProgress: setIndexProgress,
          timeoutMs: mode === "protocol" && file.size <= MAX_PCAP_BYTES ? 180_000 : undefined,
        }).catch(caught => {
          if (caught instanceof Error && caught.message === "CAPTURE_INDEX_FORMAT") {
            throw new Error(t.unsupported_or_unrecognized_packet_capture);
          }
          throw caught;
        });
        runtime.commit(requestId, () => applyCaptureResult(file, result, startedAt));
      }, { recovery: file.size ? "retry" : "reset", retry: () => void loadFile(file, mode) });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };

  const clear = () => {
    runtime.reset();
    clearCapture();
    clearReview();
    setPendingRestore(null);
    setCaptureReviewId("");
    clearAnalysisResult("pcap");
    resetCaptureView();
    setIndexProgress(null);
    sourceFileRef.current = null;
    setPcap(null);
    setIndexedCapture(null);
    setOpeningFile("");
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
    extractedHashAbortRef.current?.abort();
  }, []);

  React.useEffect(() => {
    if (active) return;
    extractedHashAbortRef.current?.abort();
    extractedHashAbortRef.current = null;
    extractedHashRequestRef.current += 1;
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

  const backToSource = returnPoints.length > 0 && <AButton variant="text" onClick={returnFromSource}>{t.pcapReturnToSource}</AButton>;
  const hasPacketScope = Boolean(packetEndpoint || packetConversation || packetTimeRange);
  const hasPacketFilters = hasPacketScope || Boolean(packetFilter.trim()) || protocolFilters.length > 0 || transportFilters.length > 0;
  const backInPacket = view === "packets" && !hasPacketScope && selectedPacket != null && expandedPacketNo === selectedPacket.no;
  const backInStream = view === "streams" && Boolean(selectedStream);
  const backInScope = view === "packets" && hasPacketScope;
  const backInPacketToolbar = view === "packets" && !hasPacketScope && !backInPacket;
  const headerBack = !activeFlowEndpoint && !backInScope && !backInPacket && !backInStream && !backInPacketToolbar && backToSource;

  return (
    <div ref={workbenchRef} className={`tool-grid pcap-workbench ${pcap ? "has-pcap" : "empty-pcap"}`}>
      <section className="tool-panel wide-panel pcap-source-panel">
        <ToolPanelHeader title={pcap || indexedCapture ? t.packet_capture : t.open_packet_capture} actions={<AButton variant="text" disabled={!pcap && !indexedCapture && !error && !loading && !cancelled} onClick={clear}>{t.clear}</AButton>} />
        <input className="hidden-file-input" ref={inputRef} type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        {pcap || indexedCapture ? <div className="pcap-loaded-source">
          <div><strong>{pcap?.name ?? indexedCapture?.file.name}</strong>
            <span>{pcap
              ? `${pcap.format} · ${pcap.packets.length} ${t.packets_2} · ${formatBytes(pcap.size)} · ${storageState === "saved" ? t.saved_locally : storageState === "saving" ? t.saving : storageState === "failed" ? t.not_saved : ""}`
              : indexedCapture && `${indexedCapture.index.format.name} · ${formatBytes(indexedCapture.file.size)}`}</span></div>
          <div className="button-row compact-buttons">
            {pcap && sourceFileRef.current && <AButton variant="outlined" disabled={loading} onClick={() => void loadFile(sourceFileRef.current ?? undefined, "index")}>{t.pcapIndexBuild}</AButton>}
            {indexedCapture && indexedCapture.file.size <= MAX_PCAP_BYTES && <AButton variant="outlined" disabled={loading} onClick={() => void loadFile(indexedCapture.file, "protocol")}>{t.pcapProtocolMode}</AButton>}
            <AButton variant="outlined" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.replace}</AButton>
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
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void loadFile(file);
          }}>
          <strong>{t.dropFileTitle}</strong>
          <span>{t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker disabled={loading} onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
        </div></>}
        {pcap && !sourceFileRef.current && <p className="tool-storage-note">{t.pcapRestoredSource}</p>}
        {storageState === "saved" && reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
        {loading && <ALinearProgress />}
        {loading && indexProgress && <p className="tool-storage-note" role="status">
          {t.pcapIndexRun} · {formatBytes(indexProgress.processedBytes)} / {formatBytes(indexProgress.totalBytes)} · {indexProgress.frameCount.toLocaleString()} {t.packets_2}
        </p>}
        <FileOpenFeedback fileName={openingFile} currentName={pcap?.name ?? indexedCapture?.file.name} loading={loading}
          cancelled={cancelled} error={error} onCancel={runtime.cancel} onRetry={runtime.retry} t={t} />
      </section>

      {indexedCapture && <CaptureIndexPanel key={indexedCapture.id} file={indexedCapture.file} index={indexedCapture.index} t={t} active={active} />}
      {pcap && <>
        <section className="tool-panel wide-panel pcap-workspace-panel">
          <ToolPanelHeader title={view === "overview" ? t.summary : view === "conversations" ? t.conversations : view === "streams" ? t.tcp_streams : view === "packets" ? t.packetList : view === "network" ? "HTTP / DNS / TLS" : t.extracted_files} subtitle={`${pcap.name} · ${pcap.format}`}
            actions={view === "network" ? <>
              {headerBack}
              <AButton variant="outlined" disabled={!protocolCount} onClick={() => downloadJsonFile("pcap-network.json", {
                capture: pcap.name, sha256: pcap.sha256, stopReason: pcap.captureStopReason ?? null,
                filter: networkFilter, ...filteredProtocols,
              })}>{t.exportJson}</AButton>
            </> : headerBack} />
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
            <PcapTrafficChart timeline={pcap.timeline} selected={trafficBucket} onSelect={setTrafficBucket} t={t}
              onOpen={(timeRange, trigger) => openPacketScope(trigger, "time", { timeRange })} />
            {untimedPackets > 0 && <p className="tool-storage-note">{t.pcapUntimedPackets.replace("{count}", untimedPackets.toLocaleString())}</p>}
            <div className="pcap-simple-stat-grid">
              <section><strong>{t.protocols}</strong><div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{t.protocol}</th><th>{t.packets}</th></tr></thead><tbody>{(pcap.summary?.protocols ?? []).map(([name, count]) => <tr key={name}><td>{name}</td><td>{count}</td></tr>)}</tbody></table></div></section>
              <PcapEndpointDirectory t={t} endpoints={pcap.endpoints} position={endpointDirectory}
                onChange={setEndpointDirectory} onOpenEndpoint={openEndpoint} />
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

          {activeFlowEndpoint && <div ref={flowScope} tabIndex={-1} className="pcap-flow-endpoint-scope button-row compact-buttons"
            role="group" aria-label={`${t.endpoint} · ${activeFlowEndpoint}`}>
            <span>{t.endpoint} · {activeFlowEndpoint}</span>
            {backToSource}
            <AButton size="small" variant="text" onClick={clearFlowEndpoint}>{t.pcapClearEndpoint}</AButton>
          </div>}

          {view === "conversations" && <PcapConversationList t={t} conversations={conversations} totalCount={pcap.conversations.length}
            filter={conversationFilter} page={conversationPage} onPage={setConversationPage} endpointLink={endpointLink}
            streamIndexByKey={streamIndexByKey} onOpenPackets={showConversationPackets}
            onFilter={(value) => { setConversationFilter(value); setConversationPage(0); }}
            onOpen={(item, trigger) => {
              if (streamByKey.has(item.key)) followTcpStream(item.key, trigger);
              else showConversationPackets(item, trigger);
            }}
            onExport={() => downloadTextFile("pcap-conversations.csv", pcapConversationsToCsv(conversations), "text/csv;charset=utf-8")} />}

          {view === "streams" && <div className="pcap-stream-workspace">
            <TcpStreamList t={t} page={streamPage} streamIndexByKey={streamIndexByKey}
              streams={streams} totalCount={pcap.tcpStreams.length} filter={streamFilter} detailId={streamDetailId}
              onFilter={changeStreamFilter} onSelect={openStreamFromList} onEndpoint={openEndpoint} onPageChange={(page) => {
                streamListSource.current = null;
                setRequestedStreamPage(page);
                setStreamSearchIndex(null);
              }} />
            {selectedStream && <div ref={streamDetail} tabIndex={-1} className="pcap-stream-detail" id={streamDetailId}
              aria-keyshortcuts="Escape" onKeyDown={event => {
                if (event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
                  || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                event.preventDefault();
                returnToStreamList();
              }}>
              <ToolPanelHeader title={t.followTcpStream}
                subtitle={<>#{selectedStreamIndex} · {endpointLink(selectedStream.endpointA)} ↔ {endpointLink(selectedStream.endpointB)}</>}
                actions={<><AButton variant="text" className="pcap-back-to-streams" onClick={returnToStreamList}>{t.pcapBackToStreams}</AButton>
                  {!activeFlowEndpoint && backToSource}
                  {selectedStreamConversation && <AButton variant="text" className="pcap-stream-packets"
                    onClick={event => showConversationPackets(selectedStreamConversation, event.currentTarget)}>{t.pcapConversationPackets}</AButton>}
                  <AButton variant="text" disabled={!selectedStreamTranscript} onClick={() => void copyText(selectedStreamTranscript)}>{t.copy}</AButton><AButton variant="text" disabled={!selectedStreamTranscript || Boolean(pcap.streamBytesLimited)} onClick={saveStreamTranscript}>{t.save_text}</AButton><AButton variant="outlined" disabled={!canSaveStreamBytes(selectedStream, streamDirection, pcap.streamBytesLimited)} onClick={saveStreamBytes}>{t.save_raw_bytes}</AButton></>} />
              <div className="pcap-stream-controls">
                <ASegmentedGroup value={streamDirection} selects="single"><ASegmentedButton value="both" onClick={() => chooseStreamDirection("both")}>{t.both}</ASegmentedButton><ASegmentedButton value="a-to-b" onClick={() => chooseStreamDirection("a-to-b")}>{"A -> B"}</ASegmentedButton><ASegmentedButton value="b-to-a" onClick={() => chooseStreamDirection("b-to-a")}>{"B -> A"}</ASegmentedButton></ASegmentedGroup>
                <ASegmentedGroup value={streamFormat} selects="single"><ASegmentedButton value="text" onClick={() => chooseStreamFormat("text")}>{t.text}</ASegmentedButton><ASegmentedButton value="hex" onClick={() => chooseStreamFormat("hex")}>Hex</ASegmentedButton></ASegmentedGroup>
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
            {hasPacketScope && <div ref={packetScopes} className="pcap-packet-scopes" role="group" aria-label={t.pcapAppliedPacketFilters}>
              {packetEndpoint && <div data-packet-scope="endpoint" tabIndex={-1} className="pcap-endpoint-scope button-row compact-buttons">
                <span>{t.endpoint} · {packetEndpoint}</span>
                {backToSource}
                <AButton variant="text" onClick={() => clearPacketScope({ endpoint: null, endpointDirection: undefined })}>{t.pcapClearEndpoint}</AButton>
                <div className="pcap-endpoint-direction">
                  <ASegmentedGroup value={endpointDirection ?? "both"} selects="single" aria-label={t.pcapEndpointDirection}>
                    <ASegmentedButton value="both" onClick={() => changePacketFilters({ endpointDirection: undefined })}>{t.all}</ASegmentedButton>
                    <ASegmentedButton value="source" onClick={() => changePacketFilters({ endpointDirection: "source" })}>{t.pcapEndpointAsSource}</ASegmentedButton>
                    <ASegmentedButton value="destination" onClick={() => changePacketFilters({ endpointDirection: "destination" })}>{t.pcapEndpointAsDestination}</ASegmentedButton>
                  </ASegmentedGroup>
                </div>
                {relatedCounts && (relatedCounts.conversations > 0 || relatedCounts.streams > 0) &&
                  <div className="pcap-endpoint-related button-row compact-buttons">
                    {relatedCounts.conversations > 0 && <AButton size="small" variant="outlined"
                      onClick={event => openEndpointFlows("conversations", event.currentTarget)}>
                      {t.pcapRelatedConversations} ({relatedCounts.conversations.toLocaleString()})
                    </AButton>}
                    {relatedCounts.streams > 0 && <AButton size="small" variant="outlined"
                      onClick={event => openEndpointFlows("streams", event.currentTarget)}>
                      {t.pcapRelatedStreams} ({relatedCounts.streams.toLocaleString()})
                    </AButton>}
                  </div>}
              </div>}
              {packetConversation && <div data-packet-scope="conversation" tabIndex={-1} className="pcap-conversation-scope button-row compact-buttons">
                <span>{[
                  scopedStreamIndex === undefined ? packetConversation.protocol : `${packetConversation.protocol} #${scopedStreamIndex}`,
                  ...(packetConversation.applicationProtocols ?? []),
                ].join(" / ")} · {packetConversation.endpointA} ↔ {packetConversation.endpointB}</span>
                {!packetEndpoint && backToSource}
                <AButton variant="text" onClick={() => clearPacketScope({ conversation: null })}>{t.pcapClearConversation}</AButton>
              </div>}
              {packetTimeRange && <div data-packet-scope="time" tabIndex={-1} className="pcap-time-scope button-row compact-buttons">
                <span>{t.pcapTrafficInterval} · {formatPcapTimeRange(packetTimeRange)}</span>
                {!packetEndpoint && !packetConversation && backToSource}
                <AButton variant="text" onClick={() => clearPacketScope({ timeRange: undefined })}>{t.pcapClearTimeRange}</AButton>
              </div>}
            </div>}
            <div className="pcap-packet-toolbar">
              {backInPacketToolbar && backToSource}
              <input ref={packetSearch} className="text-input pcap-filter" aria-label={t.filter_protocol_host_port_or_text} value={packetFilter} onChange={(event) => changePacketFilters({ query: event.currentTarget.value })} placeholder={t.filter_protocol_host_port_or_text} />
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
                {hasPacketFilters && <AButton variant="text" onClick={() => clearPacketScope({
                  ...emptyPacketFilters, transports: undefined, endpointDirection: undefined, timeRange: undefined,
                })}>{t.pcapClearPacketFilters}</AButton>}
                <AButton variant="outlined" disabled={!packets.length} onClick={() => downloadTextFile("pcap-packets.csv", pcapPacketsToCsv(packets), "text/csv;charset=utf-8")}>
                  {t.exportMatchesCsv}
                </AButton>
              </div>
            </div>
            <FrameJumpForm t={t} onJump={goToPacket} />
            {packetNavigation?.kind === "frame" && packetNavigation.filtersCleared && <p className="inline-note" role="status">{t.pcapFrameFiltersCleared}</p>}
            {packetPageCount > 1 && <nav ref={packetPagination} className="pcap-simple-pagination pcap-packet-pagination" aria-label={t.page}>
              <AButton variant="outlined" disabled={packetPage === 0} onClick={() => changePacketPage(packetPage - 1)}>{t.previous}</AButton>
              <span role="status" className="pcap-packet-page-status">{packetPage + 1} / {packetPageCount}</span>
              <AButton variant="outlined" disabled={packetPage + 1 >= packetPageCount} onClick={() => changePacketPage(packetPage + 1)}>{t.next}</AButton>
              <PageJump t={t} page={packetPage} pageCount={packetPageCount} scope={packets} onPageChange={changePacketPage} />
            </nav>}
            {visiblePackets.length > 0 && <p id={packetKeysId} className="tool-storage-note pcap-index-keys">{t.pcapIndexKeyboardHelp}</p>}
            <div ref={packetScroll} className="table-scroll pcap-packet-scroll"><table className="data-table pcap-packet-table" role="table"
              aria-label={t.packetList} aria-describedby={visiblePackets.length > 0 ? packetKeysId : undefined} onKeyDown={handlePacketRowKey}>
              <thead role="rowgroup"><tr role="row"><th>#</th><th>{t.time}</th><th>{t.protocol}</th><th className="pcap-packet-source">{t.iocSource}</th><th className="pcap-packet-destination">{t.destination}</th><th>{t.stringLength}</th><th>{t.levelInfo}</th></tr></thead><tbody role="rowgroup">{visiblePackets.map((packet) => {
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
                    <td><button type="button" className="pcap-packet-toggle" data-frame-number={packet.no} aria-label={`${t.packet_2} #${packet.no}`} aria-expanded={expanded}
                      tabIndex={packetTabStop === packet.no ? 0 : -1} onFocus={() => setFocusedPacketNo(packet.no)}
                      ref={packetNavigation && packetNavigation.kind !== "page" && packetNavigation.no === packet.no ? packetNavigationButton : undefined}
                      aria-controls={expanded ? detailId : undefined} onClick={(event) => { event.stopPropagation(); toggle(); }}>{packet.no}</button></td>
                    <td className="pcap-packet-time" title={packet.timestamp}>{packet.timestamp.split("T")[1]?.replace("Z", "") ?? packet.timestamp}</td>
                    <td><div className="pcap-packet-protocol">
                      {(applications.length ? applications : [packet.protocol]).map((protocol) => <span key={protocol} className={`pcap-proto-badge proto-${protocol.toLowerCase().replace(/[^a-z0-9]/g, "_")}`}>{protocol}</span>)}
                      {!!applications.length && transport && <small>{transport}</small>}
                    </div></td>
                    <td className="pcap-packet-source">{endpointLink(endpoint(packet.source, packet.sourcePort))}</td>
                    <td className="pcap-packet-destination">{endpointLink(endpoint(packet.destination, packet.destinationPort))}</td>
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
                              {backInPacket && backToSource}
                              {stream && <AButton variant="text" onClick={(event) => followTcpStream(stream.key, event.currentTarget)}>{t.follow_stream}</AButton>}
                              {conversation && <AButton variant="text" onClick={(event) => showConversationPackets(conversation, event.currentTarget)}>{t.filter_conversation}</AButton>}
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

          {view === "network" && <div className="pcap-simple-network" ref={protocolView}>
            <div className="pcap-list-filter">
              <input className="text-input" type="search" value={networkFilter}
                onChange={(event) => setNetworkDirectory({ ...INITIAL_NETWORK_DIRECTORY, query: event.currentTarget.value })}
                aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateProtocolSearch}
                placeholder={t.filter_http_dns_or_tls} aria-label={t.filter_http_dns_and_tls} />
              <span role="status">{protocolCount.toLocaleString()} / {(pcap.httpItems.length + pcap.dnsItems.length + pcap.tlsItems.length).toLocaleString()}</span>
            </div>
            {protocolSections.length > 1 && <nav className="button-row compact-buttons pcap-protocol-jumps" aria-label={t.pcapProtocolJump}>
              {protocolSections.map(kind => <AButton key={kind} variant="outlined" size="small" data-protocol-jump={kind}
                onClick={() => focusPcapProtocol(protocolView.current, kind)}>{kind.toUpperCase()}</AButton>)}
            </nav>}
            {httpGroups.length > 0 && <PcapProtocolSection t={t} kind="http" page={httpPage} onPageChange={changeProtocolPage}>
              <div className="pcap-http-groups">
                {httpGroups.map((group) => (
                  <div className="pcap-http-group" key={group.key}>
                    <div className="pcap-http-group-head">
                      <span className="pcap-http-group-title">{group.stream ? <>{endpointLink(group.stream.endpointA)} ↔ {endpointLink(group.stream.endpointB)}</> : t.ungrouped_http}</span>
                      {group.stream && <AButton variant="text" onClick={(event) => followTcpStream(group.key, event.currentTarget)}>{t.followTcpStream}</AButton>}
                    </div>
                    <div className="pcap-http-messages">
                      {group.items.map((item, index) => {
                        const title = item.role === "request" ? `${item.method} ${item.path}` : item.line;
                        return (
                          <button type="button" className="pcap-http-message" key={`${item.packetNo}-${index}`} onClick={(event) => {
                            rememberPreviewLauncher(event.currentTarget);
                            setHttpDetail(item);
                          }}>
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
              frameLink={frameLink} hasStream={hasStream} followStream={followTcpStream}
              openHandshake={(item, trigger) => { rememberPreviewLauncher(trigger); setTlsDetail(item); }}
              onPageChange={changeProtocolPage} />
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
      {pcap && active && <PcapTlsDetails item={tlsDetail} t={t} onClose={closeTlsPreview} onOpened={onTlsPreviewOpened} onClosed={onTlsPreviewClosed} frameLink={frameLink} />}
      {active && httpDetail && <HttpMessageModal item={httpDetail} t={t} onClose={closeHttpPreview}
        onFollow={streamByKey.has(httpDetail.streamKey) ? (trigger) => followTcpStream(httpDetail.streamKey, trigger) : undefined}
        onEndpoint={openEndpoint}
        onOpenFrame={packetByNo.has(httpDetail.packetNo) ? (trigger) => { goToPacket(httpDetail.packetNo, trigger); } : undefined} />}
    </div>
  );
}

function HttpMessageModal({ item, t, onClose, onFollow, onOpenFrame, onEndpoint }: {
  item: PcapHttpItem;
  t: (typeof copy)["zh"];
  onClose: () => void;
  onFollow?: (trigger: HTMLElement) => void;
  onOpenFrame?: (trigger: HTMLElement) => void;
  onEndpoint: (address: string, trigger: HTMLButtonElement) => void;
}) {
  const dialogRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const dialog = dialogRef.current;
    if (dialog && !dialog.contains(document.activeElement)) {
      dialog.querySelector<HTMLButtonElement>(".pcap-http-preview-close")?.focus();
    }
  }, []);

  const handleDialogKey = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onClose();
    }
    if (event.key !== "Tab") return;
    const controls = event.currentTarget.querySelectorAll<HTMLElement>("button:not(:disabled), textarea:not(:disabled)");
    const boundary = event.shiftKey ? controls[0] : controls[controls.length - 1];
    if (event.target !== boundary) return;
    event.preventDefault();
    (event.shiftKey ? controls[controls.length - 1] : controls[0]).focus();
  };
  const preview = [item.headers || item.line, item.bodyPreview].filter(Boolean).join("\r\n\r\n");
  const downloadMessage = () => {
    downloadBlob(`http-${item.packetNo}-${item.role}-preview.txt`, new Blob([preview], { type: "text/plain;charset=utf-8" }));
  };
  const title = item.role === "request" ? `${item.method} ${item.path}` : item.line;
  const bodyStatus = httpBodyStatus(item, t);
  return (
    <div ref={dialogRef} className="image-lightbox pcap-http-modal" role="dialog" aria-modal="true" aria-label={title}
      onClick={onClose} onKeyDown={handleDialogKey}>
      <div className="image-lightbox-inner pcap-http-modal-inner" onClick={(event) => event.stopPropagation()}>
        <div className="image-lightbox-head">
          <strong><span className={`pcap-http-role role-${item.role}`}>{item.role === "request" ? (t.httpRequest) : (t.httpResponse)}</span> {title}</strong>
          <div className="image-lightbox-actions">
            <AButton variant="outlined" onClick={() => void copyText(preview)}>{t.copyMessage}</AButton>
            <AButton variant="outlined" onClick={downloadMessage}>{t.downloadMessage}</AButton>
            {onOpenFrame && <AButton variant="text" onClick={(event) => onOpenFrame(event.currentTarget)}>{t.packet_2} #{item.packetNo}</AButton>}
            {onFollow && <AButton variant="text" onClick={(event) => onFollow(event.currentTarget)}>{t.followTcpStream}</AButton>}
            <AButton variant="text" className="pcap-http-preview-close" onClick={onClose}>{t.closePreview}</AButton>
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
