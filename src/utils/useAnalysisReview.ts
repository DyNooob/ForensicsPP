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

import React from "react";
import { useToolWorkspace } from "./useToolWorkspace";

type AnalysisRecord<T> = T & { reviewId?: string };
type WrappedAnalysis<T> = { reviewId: string; analysis: T };
type ReviewRecord<T> = { analysisId: string; view: T };

type AnalysisReviewOptions<T extends object, Review> = {
  id: string;
  version: number;
  isValidAnalysis: (value: unknown) => value is T;
  isValidReview: (value: unknown) => value is Review;
  review: Review | null;
  onRestore: (analysis: T, review: Review | null) => void;
};

function wrapsAnalysis(value: unknown): value is WrappedAnalysis<unknown> {
  return typeof value === "object" && value !== null && "analysis" in value
    && "reviewId" in value && typeof value.reviewId === "string" && value.reviewId.length > 0;
}

function newReviewId() {
  return crypto.getRandomValues(new Uint32Array(4)).join("-");
}

function withReviewId<T extends object>(analysis: T, reviewId: string): AnalysisRecord<T> {
  // Preserve the original shape so an older reader still sees an object or array it knows.
  const snapshot = Array.isArray(analysis) ? analysis.slice() : { ...analysis };
  return Object.assign(snapshot, { reviewId }) as AnalysisRecord<T>;
}

/** Keep a small, source-bound view record beside the analysis snapshot. */
export function useAnalysisReview<T extends object, Review>({ id, version, isValidAnalysis, isValidReview, review, onRestore }: AnalysisReviewOptions<T, Review>) {
  const [analysisId, setAnalysisId] = React.useState("");
  const [pending, setPending] = React.useState<{ analysis: T; reviewId: string; needsUpgrade: boolean } | null>(null);
  const [restoredReview, setRestoredReview] = React.useState<ReviewRecord<Review> | null>(null);
  const restore = React.useRef(onRestore);
  restore.current = onRestore;

  const { state, save: saveAnalysis, clear: clearAnalysis } = useToolWorkspace<AnalysisRecord<T> | WrappedAnalysis<T>>({
    id, version,
    isValid: (value): value is AnalysisRecord<T> | WrappedAnalysis<T> => isValidAnalysis(value) || wrapsAnalysis(value) && isValidAnalysis(value.analysis),
    onRestore: (value) => {
      const wrapped = !isValidAnalysis(value) && wrapsAnalysis(value);
      const analysis = wrapped ? (value as WrappedAnalysis<T>).analysis : value as AnalysisRecord<T>;
      const id = typeof value.reviewId === "string" ? value.reviewId : "";
      setPending({ analysis, reviewId: id || newReviewId(), needsUpgrade: wrapped || !id });
    },
  });
  const { hydrated, state: reviewState, save: saveReview, clear: clearReview } = useToolWorkspace<ReviewRecord<Review>>({
    id: `${id}-review`, version: 1,
    isValid: (value): value is ReviewRecord<Review> => typeof value === "object" && value !== null
      && "analysisId" in value && typeof value.analysisId === "string" && "view" in value && isValidReview(value.view),
    onRestore: setRestoredReview,
  });

  React.useLayoutEffect(() => {
    if (!pending || !hydrated) return;
    const { analysis, reviewId, needsUpgrade } = pending;
    restore.current(analysis, restoredReview?.analysisId === reviewId ? restoredReview.view : null);
    setAnalysisId(reviewId);
    setPending(null);
    if (needsUpgrade) saveAnalysis(withReviewId(analysis, reviewId));
  }, [pending, hydrated, restoredReview, saveAnalysis]);

  React.useEffect(() => {
    // Keep the previous view on disk until the new analysis has committed.
    if (analysisId && hydrated && state === "saved" && review !== null) {
      saveReview({ analysisId, view: review });
    }
  }, [analysisId, hydrated, state, review, saveReview]);

  const save = (analysis: T) => {
    const reviewId = newReviewId();
    setPending(null);
    setAnalysisId(reviewId);
    saveAnalysis(withReviewId(analysis, reviewId));
  };
  const clear = () => {
    setPending(null);
    setAnalysisId("");
    clearAnalysis();
    clearReview();
  };
  return { save, clear, state, reviewState };
}
