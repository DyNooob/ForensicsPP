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

import { ErrorNotice, FindingCard } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import { sortFindings } from "../core/analysisPresentation";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { useWorkspaceDirtyState } from "../core/runtime/workspaceActivity";
import {
  AButton,
  APasswordField,
  ACheckbox,
  ASegmentedButton,
  ASegmentedGroup,
  AChip,
  ASelect,
  ATextField,
  InfoTable,
  ToolFactGrid,
  ToolPanelHeader
} from "../components/ui";
import { SampleButton } from "../components/SampleButton";
import { JwtTimeClaims } from "../features/jwt/TimeClaims";
import { copy } from "../i18n";
import { useStoredState } from "../utils/storage";
import {
  MAX_JWT_INPUT_CHARS,
  MAX_JWT_TOKEN_CHARS,
  type JwtSignatureState,
} from "../features/jwt/analyzer";

type Finding = { level: string; title: string; detail: string };
export type JwtToolServices = Pick<typeof import("../features/jwt/analyzer"), "inspectJwtToken" | "scanJwtTokens" |
  "jwtCryptoAlgorithm" | "jwtAlgFamily" | "verifyJwtAsymmetricSignature" | "signJwtHmac" | "signJwtAsymmetric" | "buildNoneToken">;

type Mode = "decode" | "sign";

const ALG_OPTIONS = [
  { label: "HS256", value: "HS256" },
  { label: "HS384", value: "HS384" },
  { label: "HS512", value: "HS512" },
  { label: "RS256", value: "RS256" },
  { label: "RS384", value: "RS384" },
  { label: "RS512", value: "RS512" },
  { label: "ES256", value: "ES256" },
  { label: "ES384", value: "ES384" },
  { label: "ES512", value: "ES512" },
  { label: "PS256", value: "PS256" },
  { label: "PS384", value: "PS384" },
  { label: "PS512", value: "PS512" },
  { label: "none (unsigned)", value: "none" }
];

const DEFAULT_SIGN_HEADER = '{\n  "alg": "HS256",\n  "typ": "JWT"\n}';
const DEFAULT_SIGN_PAYLOAD = "{\n  \n}";
const TOKEN_PAGE_SIZE = 12;
const LIVE_TIME_FINDINGS = new Set(["Token expired", "Token not valid yet", "Issued-at is in the future"]);

const signatureLabels = {
  unverified: "jwtSignatureUnchecked",
  valid: "jwtSignatureMatches",
  invalid: "jwtSignatureMismatch",
  missing: "jwtSignatureMissing",
  unsigned: "jwtSignatureUnsigned",
  unsupported: "jwtSignatureUnsupported",
  malformed: "jwtSignatureMalformed",
  encrypted: "jwtSignatureEncrypted",
} satisfies Record<JwtSignatureState, keyof (typeof copy)["zh"]>;

function findingClass(finding: Finding) {
  const title = finding.title.toLowerCase();
  if (/invalid|unsigned|missing signature|none/.test(title) || finding.level === "risk") return "risk";
  return finding.level; // "warn" | "info"
}


export function JwtTool({ t, services, active = true, onDirtyChange }: {
  t: (typeof copy)["zh"]; services: JwtToolServices; active?: boolean; onDirtyChange?: (dirty: boolean) => void;
}) {
  const {
    inspectJwtToken: inspect,
    scanJwtTokens: scan,
    jwtCryptoAlgorithm: cryptoAlg,
    jwtAlgFamily: algFamily,
    verifyJwtAsymmetricSignature: verifyAsym,
    signJwtHmac: signHmac,
    signJwtAsymmetric: signAsym,
    buildNoneToken: buildNone
  } = services;
  const english = t.jwt_workbench === "JWT workbench";

  const [storedMode, setStoredMode] = useStoredState("jwt.mode", "decode");
  const mode: Mode = storedMode === "sign" ? "sign" : "decode";
  const setMode = (next: Mode) => {
    if (next === mode) return;
    invalidateVerification();
    setStoredMode(next);
  };
  const [savedInput, setSavedInput, savedInputHydrated] = useStoredState("jwt.input.v1", "");
  const [rememberInput, setRememberInput, rememberHydrated] = useStoredState("jwt.rememberInput.v2", false);
  const [tokenInput, setTokenInput] = React.useState("");
  const inputTouchedRef = React.useRef(false);
  const [secret, setSecret] = React.useState("");
  const [verifyKey, setVerifyKey] = React.useState("");
  const [verification, setVerification] = React.useState<{ status: "idle" | "checking" | "valid" | "invalid" | "error"; detail?: string }>({ status: "idle" });
  const [selectedToken, setSelectedToken] = React.useState("");
  const [tokenQuery, setTokenQuery] = React.useState("");
  const [tokenPage, setTokenPage] = React.useState(0);
  const [decodeDraft, setDecodeDraft] = React.useState<{ token: string; header: string; payload: string } | null>(null);
  const [decodeError, setDecodeError] = React.useState("");

  const [storedSignAlg, setSignAlg] = useStoredState("jwt.signAlg", "HS256");
  const signAlg = ALG_OPTIONS.some((option) => option.value === storedSignAlg) ? storedSignAlg : "HS256";
  const [signHeader, setSignHeader] = useStoredState("jwt.signHeader.v1", DEFAULT_SIGN_HEADER);
  const [signPayload, setSignPayload] = useStoredState("jwt.signPayload.v1", DEFAULT_SIGN_PAYLOAD);
  const [signSecret, setSignSecret] = React.useState("");
  const [signKey, setSignKey] = React.useState("");
  const [generatedToken, setGeneratedToken] = React.useState("");
  const [signError, setSignError] = React.useState("");
  const hasUnsavedToken = tokenInput.length > 0 && (!rememberInput || tokenInput !== savedInput);
  useWorkspaceDirtyState(Boolean(hasUnsavedToken || secret || verifyKey || signSecret || signKey || decodeDraft || generatedToken), onDirtyChange);

  useHomeToolDraft("jwt", active, {
    ready: savedInputHydrated && rememberHydrated,
    hasExistingWork: Boolean(tokenInput || decodeDraft || (rememberInput && savedInput)),
    apply: (draft) => {
      setMode("decode");
      updateToken(draft);
    },
  });

  const verificationRequestRef = React.useRef(0);
  const signRequestRef = React.useRef(0);
  const invalidateVerification = () => {
    verificationRequestRef.current += 1;
    setVerification({ status: "idle" });
  };
  const invalidateSignature = () => {
    signRequestRef.current += 1;
    setGeneratedToken("");
    setSignError("");
  };

  React.useEffect(() => {
    if (active) return;
    signRequestRef.current += 1;
    verificationRequestRef.current += 1;
    setVerification({ status: "idle" });
  }, [active]);
  React.useEffect(() => () => { verificationRequestRef.current += 1; }, []);

  React.useEffect(() => {
    if (savedInputHydrated && rememberHydrated && rememberInput && !inputTouchedRef.current) {
      inputTouchedRef.current = true;
      setTokenInput(savedInput);
    }
  }, [savedInputHydrated, rememberHydrated, rememberInput, savedInput]);

  const updateToken = (value: string) => {
    inputTouchedRef.current = true;
    invalidateVerification();
    setTokenInput(value);
    if (rememberInput) setSavedInput(value.length <= MAX_JWT_INPUT_CHARS ? value : "");
    setSelectedToken("");
    setTokenQuery("");
    setTokenPage(0);
    setDecodeDraft(null);
    setDecodeError("");
  };

  const changeRememberInput = (enabled: boolean) => {
    inputTouchedRef.current = true;
    setRememberInput(enabled);
    setSavedInput(enabled && tokenInput.length <= MAX_JWT_INPUT_CHARS ? tokenInput : "");
  };

  const inputTooLarge = tokenInput.length > MAX_JWT_INPUT_CHARS;
  const deferredInput = React.useDeferredValue(tokenInput);
  const scanPending = deferredInput !== tokenInput;
  const scanned = React.useMemo(() => (!active || mode !== "decode" || deferredInput.length > MAX_JWT_INPUT_CHARS
    ? { entries: [], limited: false }
    : scan(deferredInput)), [active, mode, deferredInput, scan]);
  const tokenRows = scanned.entries;
  const activeRow = scanPending ? null : tokenRows.find(row => row.token === selectedToken) ?? tokenRows[0] ?? null;
  const activeToken = activeRow?.token ?? "";
  const activeInspection = React.useMemo(() => inspect(activeToken, ""), [activeToken, inspect]);
  const decodeHeader = decodeDraft?.token === activeToken ? decodeDraft.header : activeInspection.headerText;
  const decodePayload = decodeDraft?.token === activeToken ? decodeDraft.payload : activeInspection.payloadText;
  const activeRows = React.useMemo(() => new Map(activeInspection.rows), [activeInspection.rows]);
  const activeAlg = activeRows.get("alg") ?? "--";
  const canVerify = activeInspection.signatureState === "unverified";
  const asymmetric = canVerify && Boolean(cryptoAlg(activeAlg));
  const isHmac = canVerify && /^HS(?:256|384|512)$/.test(activeAlg);
  const signatureState = verification.status === "valid" || verification.status === "invalid" ? verification.status : activeInspection.signatureState;
  const signatureLabel = verification.status === "checking" ? t.checking : t[signatureLabels[signatureState]];
  const multiToken = tokenRows.length > 1;
  const hasInput = Boolean(tokenInput || savedInput || secret || verifyKey || generatedToken || signSecret || signKey ||
    signHeader !== DEFAULT_SIGN_HEADER || signPayload !== DEFAULT_SIGN_PAYLOAD);
  const needle = tokenQuery.trim().toLowerCase();
  const filteredTokens = tokenRows.map((row, index) => ({ ...row, number: index + 1 }))
    .filter(row => (row.alg + " " + row.sub + " " + row.iss + " #" + row.number).toLowerCase().includes(needle));
  const offset = tokenPage * TOKEN_PAGE_SIZE;

  const parseError = inputTooLarge
    ? (english ? `Input exceeds ${Math.round(MAX_JWT_INPUT_CHARS / 1024 / 1024)} MiB.` : `输入超过 ${Math.round(MAX_JWT_INPUT_CHARS / 1024 / 1024)} MiB。`)
    : !scanPending && active && mode === "decode" && tokenInput.trim() && !tokenRows.length
      ? (() => {
          const direct = inspect(tokenInput.trim(), "");
          const failed = direct.rows.length > 0 && direct.rows[0][0] === "JWT";
          return failed && direct.result
            ? direct.result
            : (english ? `No valid JWT found (single token limit: ${Math.round(MAX_JWT_TOKEN_CHARS / 1024 / 1024)} MiB)` : `未找到有效 JWT（单个 Token 上限 ${Math.round(MAX_JWT_TOKEN_CHARS / 1024 / 1024)} MiB）`);
        })()
      : "";

  const runVerification = async () => {
    if (!active || !activeToken || (!isHmac && !asymmetric)) return;
    const key = isHmac ? secret : verifyKey.trim();
    if (!key) return;
    const requestId = ++verificationRequestRef.current;
    setVerification({ status: "checking" });
    try {
      const status = isHmac ? inspect(activeToken, key).signatureState : (await verifyAsym(activeToken, key)).status;
      if (requestId !== verificationRequestRef.current) return;
      setVerification({ status: status === "valid" || status === "invalid" ? status : "error" });
    } catch (caught) {
      if (active && requestId === verificationRequestRef.current) setVerification({ status: "error", detail: caught instanceof Error ? caught.message : String(caught) });
    }
  };

  const forgeToSign = () => {
    try {
      JSON.parse(decodeHeader);
      JSON.parse(decodePayload);
    } catch {
      setDecodeError(t.jwt_err_invalid_json);
      return;
    }
    invalidateSignature();
    setSignHeader(decodeHeader);
    setSignPayload(decodePayload);
    setSignAlg(algFamily(activeAlg) === "none" ? "HS256" : activeAlg);
    setMode("sign");
  };

  const doSign = async () => {
    invalidateSignature();
    const request = signRequestRef.current;
    try {
      JSON.parse(signHeader);
      JSON.parse(signPayload);
      const family = algFamily(signAlg);
      let token = "";
      if (family === "none") token = buildNone(signHeader, signPayload);
      else if (family === "HS") {
        if (!signSecret) throw new Error(t.enter_a_shared_secret);
        token = signHmac(signAlg, signHeader, signPayload, signSecret);
      } else {
        if (!signKey.trim()) throw new Error(t.jwt_err_private_key);
        token = await signAsym(signAlg, signHeader, signPayload, signKey);
      }
      if (request === signRequestRef.current) setGeneratedToken(token);
    } catch (caught) {
      if (request === signRequestRef.current) setSignError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const clear = () => {
    invalidateSignature();
    updateToken("");
    setSavedInput("");
    setSecret("");
    setVerifyKey("");
    setSignAlg("HS256");
    setSignHeader(DEFAULT_SIGN_HEADER);
    setSignPayload(DEFAULT_SIGN_PAYLOAD);
    setSignSecret("");
    setSignKey("");
    setGeneratedToken("");
    setSignError("");
  };

  const factItems = activeRow
    ? [
        { label: t.jwt_fact_alg, value: <AChip selected>{activeAlg}</AChip>, copyValue: activeAlg },
        { label: t.jwt_fact_typ, value: activeRows.get("typ") ?? "--", copyValue: activeRows.get("typ") ?? "--" },
        { label: t.jwt_fact_kid, value: activeRows.get("kid") ?? "--", copyValue: activeRows.get("kid") ?? "--" },
        ...(activeRow.kind === "encrypted" ? [{ label: t.jwtEncryption, value: activeRows.get("enc") ?? "--" }] : []),
        { label: t.jwt_fact_sig, value: <span data-status={signatureState}>{signatureLabel}</span>, copyValue: signatureLabel },
        { label: t.jwt_fact_len, value: String(activeToken.length), copyValue: String(activeToken.length) },
        { label: t.jwt_fact_seg, value: activeRows.get("segments") ?? "--", copyValue: activeRows.get("segments") ?? "--" }
      ]
    : [];

  return (
    <div className={`tool-grid jwt-workbench ${activeToken || hasInput ? "has-jwt" : "empty-jwt"}`} data-report-private-workspace>
      <div className="tool-panel wide-panel jwt-input-panel">
        <ToolPanelHeader
          title={t.jwt_workbench}
          subtitle={mode === "decode" ? t.jwt_tab_decode : t.jwt_tab_sign}
          actions={
            <AButton variant="text" disabled={!hasInput && !activeToken} onClick={clear}>{t.clear}</AButton>
          }
        />
        <ASegmentedGroup className="jwt-modes" value={mode} selects="single">
          <ASegmentedButton value="decode" onClick={() => setMode("decode")}>{t.jwt_tab_decode}</ASegmentedButton>
          <ASegmentedButton value="sign" onClick={() => setMode("sign")}>{t.jwt_tab_sign}</ASegmentedButton>
        </ASegmentedGroup>

        {mode === "decode" && (
          <>
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title">
                <strong>JWT</strong>
                <div className="mini-actions">
                  <AButton variant="text" disabled={!tokenInput} onClick={() => void copyText(tokenInput)}>{t.copyInput}</AButton>
                  <SampleButton toolId="jwt" english={english} onLoad={updateToken} />
                </div>
              </div>
              <AutoTextarea
                className="single-textarea jwt-token-input"
                aria-label="JWT"
                value={tokenInput}
                onChange={(event) => updateToken(event.currentTarget.value)}
                placeholder={t.jwt_input_placeholder}
              />
            </div>
            <div className="button-row jwt-input-preferences">
              <ACheckbox checked={rememberInput} disabled={!savedInputHydrated || !rememberHydrated || inputTooLarge}
                onChange={event => changeRememberInput(event.target.checked)}>{t.jwtRememberInput}</ACheckbox>
              {!rememberInput && savedInput && <>
                <AButton variant="text" onClick={() => updateToken(savedInput)}>{t.jwtRestoreInput}</AButton>
                <AButton variant="text" onClick={() => setSavedInput("")}>{t.jwtForgetInput}</AButton>
              </>}
            </div>
            {parseError && <ErrorNotice message={parseError} />}
            {scanPending && !inputTooLarge && <p className="status-note" role="status">{t.calculating}</p>}
            {!activeRow && !parseError && !scanPending && (
              <div className="empty-state jwt-guide">
                <p>{t.jwt_no_token}</p>
                <p className="inline-note">{t.jwt_multi_hint}</p>
              </div>
            )}
            {scanned.limited && !scanPending && <p className="status-note" role="status">{t.jwtScanLimit}</p>}
            {multiToken && !scanPending && (
              <div className="jwt-token-browser">
                <ATextField type="search" clearable aria-label={t.jwtSearch} placeholder={t.jwtSearch} value={tokenQuery}
                  onChange={event => { setTokenQuery(event.currentTarget.value); setTokenPage(0); }} />
                <div className="jwt-token-list" role="group" aria-label={t.tokens}>
                {filteredTokens.slice(offset, offset + TOKEN_PAGE_SIZE).map(row => (
                  <button
                    type="button"
                    key={row.number}
                    aria-pressed={row.token === activeToken}
                    className={`jwt-token-pick ${row.token === activeToken ? "active" : ""}`}
                    onClick={() => {
                      if (activeToken !== row.token) invalidateVerification();
                      setSelectedToken(row.token);
                      setDecodeError("");
                    }}
                  >
                    <span className="jwt-token-pick-index">#{row.number}</span>
                    <span className="jwt-token-pick-alg"><AChip>{row.alg}</AChip></span>
                    <span className="jwt-token-pick-meta">
                      <strong>{row.kind === "encrypted" ? t.jwtSignatureEncrypted : row.sub}</strong>
                      {row.iss !== "--" && <em>{row.iss}</em>}
                    </span>
                  </button>
                ))}
                {!filteredTokens.length && <div className="empty-state">{t.no_matching_entries}</div>}
                </div>
                {filteredTokens.length > 0 && <div className="jwt-token-pagination">
                  <span>{offset + 1}–{Math.min(offset + TOKEN_PAGE_SIZE, filteredTokens.length)} / {filteredTokens.length}</span>
                  {filteredTokens.length > TOKEN_PAGE_SIZE && <div className="button-row compact-buttons">
                    <AButton variant="text" disabled={tokenPage === 0} onClick={() => setTokenPage(tokenPage - 1)}>{t.previous}</AButton>
                    <AButton variant="text" disabled={offset + TOKEN_PAGE_SIZE >= filteredTokens.length} onClick={() => setTokenPage(tokenPage + 1)}>{t.next}</AButton>
                  </div>}
                </div>}
              </div>
            )}
          </>
        )}

        {mode === "sign" && (
          <>
            <label className="stack-label">
              {t.jwt_sign_alg}
              <ASelect
                className="jwt-alg-select"
                value={signAlg}
                onChange={(value: string) => { setSignAlg(value); invalidateSignature(); }}
                options={ALG_OPTIONS}
              />
            </label>
            {algFamily(signAlg) === "none" && <p className="inline-note jwt-none-hint">{t.jwt_sign_none_hint}</p>}
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title"><strong>Header</strong></div>
              <AutoTextarea className="compact-textarea jwt-json" aria-label="JWT Header" value={signHeader} onChange={(event) => { setSignHeader(event.currentTarget.value); invalidateSignature(); }} />
            </div>
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title"><strong>Payload</strong></div>
              <AutoTextarea className="single-textarea jwt-json" aria-label="JWT Payload" value={signPayload} onChange={(event) => { setSignPayload(event.currentTarget.value); invalidateSignature(); }} />
            </div>
            {algFamily(signAlg) === "HS" && (
              <label className="stack-label">
                {t.shared_secret}
                <APasswordField className="text-input full-input" value={signSecret} onChange={(event) => { setSignSecret(event.currentTarget.value); invalidateSignature(); }} placeholder={t.jwt_sign_secret_ph} />
              </label>
            )}
            {["RS", "ES", "PS"].includes(algFamily(signAlg)) && (
              <label className="stack-label">
                {t.jwt_sign_key}
                <AutoTextarea className="compact-textarea jwt-key-input" value={signKey} data-report-private onChange={(event) => { setSignKey(event.currentTarget.value); invalidateSignature(); }} placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----" />
              </label>
            )}
            <div className="button-row">
              <AButton variant="filled" disabled={algFamily(signAlg) === "HS" ? !signSecret : ["RS", "ES", "PS"].includes(algFamily(signAlg)) ? !signKey.trim() : false} onClick={() => void doSign()}>{t.generate}</AButton>
            </div>
            {signError && <ErrorNotice message={signError} />}
            {generatedToken && (
              <div className="text-panel jwt-text-panel">
                <div className="text-panel-title">
                  <strong>{t.generated_token}</strong>
                  <div className="mini-actions">
                    <AButton variant="text" onClick={() => void copyText(generatedToken)}>{t.copy}</AButton>
                    <AButton variant="text" onClick={() => { updateToken(generatedToken); setMode("decode"); }}>{t.jwt_open_decode}</AButton>
                  </div>
                </div>
                <AutoTextarea className="single-textarea jwt-generated" value={generatedToken} readOnly />
              </div>
            )}
          </>
        )}
      </div>

      {mode === "decode" && activeRow && (
        <>
          <div className="tool-panel wide-panel jwt-overview-panel">
            <ToolPanelHeader title={t.jwt_overview} />
            <ToolFactGrid copyLabel={t.copy} items={factItems} />
          </div>

          {(isHmac || asymmetric) && (
            <div className="tool-panel wide-panel jwt-verify-panel">
              <ToolPanelHeader title={t.jwt_verify} />
              {isHmac && (
                <label className="stack-label">
                  {t.shared_secret}
                  <APasswordField className="text-input full-input" value={secret}
                    onChange={(event) => { invalidateVerification(); setSecret(event.currentTarget.value); }}
                    placeholder={t.optional_verify_hmac_signature} />
                </label>
              )}
              {asymmetric && (
                <label className="stack-label">
                  {t.public_key_or_jwk}
                  <AutoTextarea className="compact-textarea jwt-key-input" value={verifyKey}
                    onChange={(event) => { invalidateVerification(); setVerifyKey(event.currentTarget.value); }} placeholder="PEM / JWK" />
                </label>
              )}
              <div className="button-row">
                <AButton variant="outlined" disabled={!(isHmac ? secret : verifyKey.trim()) || verification.status === "checking"}
                  onClick={() => void runVerification()}>{t.verify_signature}</AButton>
                <span className="jwt-signature-status" data-status={signatureState} role="status">{signatureLabel}</span>
              </div>
              {verification.status === "error" && <ErrorNotice message={verification.detail || t.parseError} />}
              <p className="inline-note">{t.jwtSignatureScope}</p>
            </div>
          )}

          {activeInspection.payloadObject && <JwtTimeClaims payload={activeInspection.payloadObject} t={t} />}

          <div className="tool-panel wide-panel jwt-decoded-panel">
            <ToolPanelHeader title={t.decoded_token}
              actions={<AButton variant="outlined" onClick={() => void copyText(activeToken)}>{t.copy_token}</AButton>} />
            <p className="inline-note">{activeRow.kind === "encrypted" ? t.jwtEncryptedDetails : t.jwt_edit_hint}</p>
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title">
                <strong>Header</strong>
                <AButton variant="text" disabled={!decodeHeader} onClick={() => void copyText(
                  decodeHeader === activeInspection.headerText ? activeInspection.rawHeader : decodeHeader,
                )}>{t.copy_header}</AButton>
              </div>
              <AutoTextarea className="compact-textarea jwt-json" aria-label="JWT Header" value={decodeHeader} readOnly={activeRow.kind === "encrypted"}
                onChange={event => setDecodeDraft({ token: activeToken, header: event.currentTarget.value, payload: decodePayload })} />
            </div>
            {activeRow.kind === "claims" && <>
              <div className="text-panel jwt-text-panel">
                <div className="text-panel-title">
                  <strong>Payload</strong>
                  <AButton variant="text" disabled={!decodePayload} onClick={() => void copyText(
                    decodePayload === activeInspection.payloadText ? activeInspection.rawPayload : decodePayload,
                  )}>{t.copy_payload}</AButton>
                </div>
                <AutoTextarea className="single-textarea jwt-json" aria-label="JWT Payload" value={decodePayload}
                  onChange={event => setDecodeDraft({ token: activeToken, header: decodeHeader, payload: event.currentTarget.value })} />
              </div>
              {activeInspection.claimRows.length > 103 && <p className="status-note">{t.jwtClaimsPreview}</p>}
              {activeInspection.claimRows.length > 3 && <InfoTable rows={activeInspection.claimRows.slice(3, 103)} />}
              {decodeError && <ErrorNotice message={decodeError} />}
              <div className="button-row">
                <AButton variant="filled" onClick={forgeToSign}>{t.jwt_forge_to_sign}</AButton>
              </div>
            </>}
          </div>

          {activeInspection.findings.some(finding => !LIVE_TIME_FINDINGS.has(finding.title)) && (
            <div className="tool-panel wide-panel jwt-findings-panel">
              <ToolPanelHeader title={t.jwt_findings} />
              <div className="finding-list">
                {sortFindings(activeInspection.findings.filter(finding => !LIVE_TIME_FINDINGS.has(finding.title))
                  .map(finding => ({ ...finding, level: findingClass(finding) }))).map((finding, index) =>
                  <FindingCard finding={finding} key={`${finding.title}-${index}`} />)}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
