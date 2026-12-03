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
import { localizeAnalysisText, sortFindings } from "../core/analysisPresentation";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import {
  AButton,
  APasswordField,
  ASegmentedButton,
  ASegmentedGroup,
  AChip,
  ASelect,
  InfoTable,
  ToolFactGrid,
  ToolPanelHeader
} from "../components/ui";
import { SampleButton } from "../components/SampleButton";
import { copy } from "../i18n";
import { useStoredState } from "../utils/storage";
import {
  MAX_JWT_INPUT_CHARS,
  MAX_JWT_TOKEN_CHARS,
  inspectJwtToken,
  extractJwtTokens,
  jwtCryptoAlgorithm,
  jwtAlgFamily,
  verifyJwtAsymmetricSignature,
  signJwtHmac,
  signJwtAsymmetric,
  buildNoneToken
} from "../features/jwt/analyzer";

type Finding = { level: string; title: string; detail: string };
type JwtInspection = ReturnType<typeof inspectJwtToken>;

export type JwtToolServices = {
  inspectJwtToken: (token: string, secret: string) => JwtInspection;
  extractJwtTokens: (text: string) => string[];
  jwtCryptoAlgorithm: (alg: string) => unknown;
  jwtAlgFamily: (alg: string) => string;
  verifyJwtAsymmetricSignature: (token: string, keyText: string) => Promise<{ status: string; detail: string }>;
  signJwtHS256: (header: string, payload: string, secret: string) => string;
  signJwtHmac: (alg: string, header: string, payload: string, secret: string) => string;
  signJwtAsymmetric: (alg: string, header: string, payload: string, keyText: string) => Promise<string>;
  buildNoneToken: (header: string, payload: string) => string;
};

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

function findingClass(finding: Finding) {
  const title = finding.title.toLowerCase();
  if (/invalid|unsigned|missing signature|none/.test(title) || finding.level === "risk") return "risk";
  return finding.level; // "warn" | "info"
}


export function JwtTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: JwtToolServices; active?: boolean }) {
  const {
    inspectJwtToken: inspect,
    extractJwtTokens: extract,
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
  const setMode = (next: Mode) => setStoredMode(next);
  const [tokenInput, setTokenInput] = useStoredState("jwt.input.v1", "");
  const [secret, setSecret] = React.useState("");
  const [verifyKey, setVerifyKey] = React.useState("");
  const [verification, setVerification] = React.useState<{ status: string; detail: string }>({ status: "idle", detail: "" });
  const [selectedToken, setSelectedToken] = React.useState("");
  const [decodeHeader, setDecodeHeader] = React.useState("");
  const [decodePayload, setDecodePayload] = React.useState("");
  const [decodeError, setDecodeError] = React.useState("");

  const [storedSignAlg, setSignAlg] = useStoredState("jwt.signAlg", "HS256");
  const signAlg = ALG_OPTIONS.some((option) => option.value === storedSignAlg) ? storedSignAlg : "HS256";
  const [signHeader, setSignHeader] = useStoredState("jwt.signHeader.v1", DEFAULT_SIGN_HEADER);
  const [signPayload, setSignPayload] = useStoredState("jwt.signPayload.v1", DEFAULT_SIGN_PAYLOAD);
  const [signSecret, setSignSecret] = React.useState("");
  const [signKey, setSignKey] = React.useState("");
  const [generatedToken, setGeneratedToken] = React.useState("");
  const [signError, setSignError] = React.useState("");

  useHomeToolDraft("jwt", active, (draft) => {
    setMode("decode"); setTokenInput(draft); setSelectedToken("");
  });

  const verificationRequestRef = React.useRef(0);
  const signRequestRef = React.useRef(0);
  const invalidateSignature = () => {
    signRequestRef.current += 1;
    setGeneratedToken("");
    setSignError("");
  };

  React.useEffect(() => {
    if (active) return;
    signRequestRef.current += 1;
    verificationRequestRef.current += 1;
    setVerification({ status: "idle", detail: "" });
  }, [active]);

  const inputTooLarge = tokenInput.length > MAX_JWT_INPUT_CHARS;
  const tokens = React.useMemo(() => (active && !inputTooLarge ? extract(tokenInput).slice(0, 200) : []), [active, extract, inputTooLarge, tokenInput]);
  const tokenRows = React.useMemo(() => tokens.map((token) => {
    const inspection = inspect(token, secret);
    const rows = new Map(inspection.rows);
    const claims = new Map(inspection.claimRows);
    return {
      token,
      alg: rows.get("alg") ?? "--",
      sub: rows.get("sub") ?? "--",
      iss: rows.get("iss") ?? "--",
      exp: claims.get("exp") ?? "--",
      signature: rows.get("signature") ?? "--",
      inspection
    };
  }), [inspect, secret, tokens]);
  const activeRow = React.useMemo(() => tokenRows.find((row) => row.token === selectedToken) ?? tokenRows[0] ?? null, [selectedToken, tokenRows]);
  const activeToken = activeRow?.token ?? "";
  const activeInspection = activeRow?.inspection ?? inspect("", secret);
  const activeRows = React.useMemo(() => new Map(activeInspection.rows), [activeInspection.rows]);
  const activeAlg = activeRows.get("alg") ?? "--";
  const asymmetric = Boolean(cryptoAlg(activeAlg));
  const isHmac = /^HS(?:256|384|512)$/i.test(activeAlg);
  const multiToken = tokenRows.length > 1;
  const hasInput = Boolean(tokenInput || secret || verifyKey || generatedToken || decodeHeader || decodePayload);

  const parseError = inputTooLarge
    ? (english ? `Input exceeds ${Math.round(MAX_JWT_INPUT_CHARS / 1024 / 1024)} MiB.` : `输入超过 ${Math.round(MAX_JWT_INPUT_CHARS / 1024 / 1024)} MiB。`)
    : tokenInput.trim() && !tokens.length
      ? (() => {
          const direct = inspect(tokenInput.trim(), secret);
          const failed = direct.rows.length > 0 && direct.rows[0][0] === "JWT";
          return failed && direct.result
            ? direct.result
            : (english ? `No valid JWT found (single token limit: ${Math.round(MAX_JWT_TOKEN_CHARS / 1024 / 1024)} MiB)` : `未找到有效 JWT（单个 Token 上限 ${Math.round(MAX_JWT_TOKEN_CHARS / 1024 / 1024)} MiB）`);
        })()
      : "";

  React.useEffect(() => {
    if (selectedToken && !tokens.includes(selectedToken)) setSelectedToken("");
    setVerification({ status: "idle", detail: "" });
  }, [multiToken, selectedToken, tokens]);

  React.useEffect(() => {
    if (activeRow) {
      setDecodeHeader(activeInspection.headerText || "{}");
      setDecodePayload(activeInspection.payloadText || "{}");
      setDecodeError("");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeRow?.token]);

  const verifyAsymmetric = async () => {
    if (!active || !activeToken || !verifyKey.trim()) return;
    const requestId = ++verificationRequestRef.current;
    setVerification({ status: "checking", detail: t.checking });
    try {
      const result = await verifyAsym(activeToken, verifyKey.trim());
      if (active && requestId === verificationRequestRef.current) setVerification(result);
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
    verificationRequestRef.current += 1;
    setTokenInput("");
    setSecret("");
    setVerifyKey("");
    setVerification({ status: "idle", detail: "" });
    setSelectedToken("");
    setDecodeHeader("");
    setDecodePayload("");
    setDecodeError("");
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
        { label: t.jwt_fact_exp, value: activeRows.get("exp status") ?? "--", copyValue: activeRows.get("exp status") ?? "--" },
        { label: t.jwt_fact_nbf, value: activeRows.get("nbf status") ?? "--", copyValue: activeRows.get("nbf status") ?? "--" },
        { label: t.jwt_fact_sig, value: activeRows.get("signature") ?? "--", copyValue: activeRows.get("signature") ?? "--" },
        { label: t.jwt_fact_len, value: String(activeToken.length), copyValue: String(activeToken.length) },
        { label: t.jwt_fact_seg, value: activeRows.get("segments") ?? "--", copyValue: activeRows.get("segments") ?? "--" }
      ]
    : [];

  return (
    <div className={`tool-grid jwt-workbench ${activeToken || hasInput ? "has-jwt" : "empty-jwt"}`}>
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
                  <SampleButton toolId="jwt" english={english} onLoad={(text) => { setTokenInput(text); setSelectedToken(""); }} />
                </div>
              </div>
              <AutoTextarea
                className="single-textarea jwt-token-input"
                aria-label="JWT"
                value={tokenInput}
                onChange={(event) => {
                  setTokenInput(event.currentTarget.value);
                  setSelectedToken("");
                }}
                placeholder={t.jwt_input_placeholder}
              />
            </div>
            {parseError && <ErrorNotice message={parseError} />}
            {!activeRow && !parseError && (
              <div className="empty-state jwt-guide">
                <p>{t.jwt_no_token}</p>
                <p className="inline-note">{t.jwt_multi_hint}</p>
              </div>
            )}
            {multiToken && (
              <div className="jwt-token-list">
                {tokenRows.map((row, index) => (
                  <button
                    type="button"
                    key={`${index}-${row.token.slice(0, 18)}`}
                    className={`jwt-token-pick ${row.token === activeToken ? "active" : ""}`}
                    onClick={() => setSelectedToken(row.token)}
                  >
                    <span className="jwt-token-pick-index">{index + 1}</span>
                    <span className="jwt-token-pick-alg"><AChip>{row.alg}</AChip></span>
                    <span className="jwt-token-pick-meta">
                      <strong>{row.sub}</strong>
                      <em>{row.iss} · {row.exp}</em>
                    </span>
                  </button>
                ))}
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
                <AutoTextarea className="compact-textarea jwt-key-input" value={signKey} onChange={(event) => { setSignKey(event.currentTarget.value); invalidateSignature(); }} placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----" />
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
                    <AButton variant="text" onClick={() => { setTokenInput(generatedToken); setMode("decode"); }}>{t.jwt_open_decode}</AButton>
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

          <div className="tool-panel wide-panel jwt-decoded-panel">
            <ToolPanelHeader
              title={t.decoded_token}
              actions={<AButton variant="outlined" onClick={() => void copyText(activeToken)}>{t.copy_token}</AButton>}
            />
            <p className="inline-note">{t.jwt_edit_hint}</p>
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title">
                <strong>Header</strong>
                <AButton variant="text" disabled={!decodeHeader} onClick={() => void copyText(decodeHeader)}>{t.copy_header}</AButton>
              </div>
              <AutoTextarea className="compact-textarea jwt-json" aria-label="JWT Header" value={decodeHeader} onChange={(event) => setDecodeHeader(event.currentTarget.value)} />
            </div>
            <div className="text-panel jwt-text-panel">
              <div className="text-panel-title">
                <strong>Payload</strong>
                <AButton variant="text" disabled={!decodePayload} onClick={() => void copyText(decodePayload)}>{t.copy_payload}</AButton>
              </div>
              <AutoTextarea className="single-textarea jwt-json" aria-label="JWT Payload" value={decodePayload} onChange={(event) => setDecodePayload(event.currentTarget.value)} />
            </div>
            {activeInspection.claimRows.length > 0 && <InfoTable rows={activeInspection.claimRows} />}
            {decodeError && <ErrorNotice message={decodeError} />}
            <div className="button-row">
              <AButton variant="filled" onClick={forgeToSign}>{t.jwt_forge_to_sign}</AButton>
            </div>
          </div>

          {(isHmac || asymmetric) && (
            <div className="tool-panel wide-panel jwt-verify-panel">
              <ToolPanelHeader title={t.jwt_verify} />
              {isHmac && (
                <label className="stack-label">
                  {t.shared_secret}
                  <APasswordField className="text-input full-input" value={secret} onChange={(event) => setSecret(event.currentTarget.value)} placeholder={t.optional_verify_hmac_signature} />
                </label>
              )}
              {asymmetric && (
                <label className="stack-label">
                  {t.public_key_or_jwk}
                  <AutoTextarea className="compact-textarea jwt-key-input" value={verifyKey} onChange={(event) => { setVerifyKey(event.currentTarget.value); setVerification({ status: "idle", detail: "" }); }} placeholder="PEM / JWK" />
                </label>
              )}
              {asymmetric && (
                <div className="button-row">
                  <AButton variant="outlined" disabled={!verifyKey.trim() || verification.status === "checking"} onClick={() => void verifyAsymmetric()}>{t.verify_signature}</AButton>
                  {verification.status !== "idle" && (
                    <AChip selected className={verification.status === "valid" ? "ok" : verification.status === "invalid" ? "bad" : ""}>
                      {localizeAnalysisText(verification.detail)}
                    </AChip>
                  )}
                </div>
              )}
              {isHmac && !secret && (
                <p className="inline-note">{t.jwt_hint_verify_hmac}</p>
              )}
            </div>
          )}

          {activeInspection.findings.length > 0 && (
            <div className="tool-panel wide-panel jwt-findings-panel">
              <ToolPanelHeader title={t.jwt_findings} />
              <div className="finding-list">
                {sortFindings(activeInspection.findings.map(finding => ({ ...finding, level: findingClass(finding) }))).map((finding, index) => <FindingCard finding={finding} key={`${finding.title}-${index}`} />)}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
