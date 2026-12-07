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

import { storagePrefix } from "../config/app";

const databaseName = "forensicspp-workspaces";
const databaseVersion = 1;
const sessionStore = "tool-sessions";
export const toolSessionClearKey = `${storagePrefix}storage.clearRevision`;
const appliedClearId = "\0global-clear-revision";
let sessionQueue: Promise<unknown> = Promise.resolve();
let localClearGeneration = 0;
let sessionClear: Promise<void> | undefined;
let appliedClearRevision: string | null = null;

function readClearRevision(key: string) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function markCleared(key: string) {
  try {
    const revision = crypto.getRandomValues(new Uint32Array(4)).join("-");
    window.localStorage.setItem(key, revision);
    return revision;
  } catch {
    return null;
  }
}

export function getToolSessionGeneration() {
  return `${readClearRevision(toolSessionClearKey) ?? ""}:${localClearGeneration}`;
}

type StoredToolSession<T> = {
  id: string;
  savedAt: string;
  clearRevision?: string | null;
  value: T;
};

function clearRevisionKey(id: string) {
  return `${storagePrefix}workspace-clear:${id}`;
}

function storedRevisionId(id: string) {
  return `\0clear-revision:${id}`;
}

export function getToolSessionClearRevision(id: string) {
  return readClearRevision(clearRevisionKey(id));
}

export function markToolSessionCleared(id: string) {
  // The revision survives reload before the IndexedDB deletion commits.
  return markCleared(clearRevisionKey(id));
}

function openSessionDatabase() {
  return new Promise<IDBDatabase>((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is unavailable"));
      return;
    }
    const request = indexedDB.open(databaseName, databaseVersion);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains(sessionStore)) database.createObjectStore(sessionStore, { keyPath: "id" });
    };
    let blocked = false;
    request.onsuccess = () => {
      const database = request.result;
      if (blocked) database.close();
      else resolve(database);
    };
    request.onerror = () => reject(request.error ?? new Error("Unable to open browser storage"));
    request.onblocked = () => {
      blocked = true;
      reject(new Error("Browser storage is blocked by another tab"));
    };
  });
}
function runSessionRequest<T>(
  mode: IDBTransactionMode,
  operation: (store: IDBObjectStore) => IDBRequest<T> | undefined,
  onSuccess?: (value: T, store: IDBObjectStore) => void
) {
  return openSessionDatabase().then((database) => new Promise<T | undefined>((resolve, reject) => {
    try {
      const transaction = database.transaction(sessionStore, mode);
      const store = transaction.objectStore(sessionStore);
      const request = operation(store);
      let callbackError: unknown;
      if (request && onSuccess) request.onsuccess = () => {
        try {
          onSuccess(request.result, store);
        } catch (error) {
          callbackError = error;
          transaction.abort();
        }
      };
      transaction.oncomplete = () => {
        database.close();
        resolve(request?.result);
      };
      transaction.onabort = () => {
        database.close();
        reject(callbackError ?? transaction.error ?? new Error("Browser storage transaction was cancelled"));
      };
    } catch (error) {
      database.close();
      reject(error);
    }
  }));
}

function enqueueSessionOperation<T>(task: () => Promise<T>) {
  const next = sessionQueue.then(task);
  sessionQueue = next.then(() => undefined, () => undefined);
  return next;
}

async function synchronizeSessionClear() {
  let revision = readClearRevision(toolSessionClearKey);
  while (revision !== null && appliedClearRevision !== revision) {
    const requested = revision;
    await runSessionRequest<{ revision: string } | undefined>("readwrite", (store) => store.get(appliedClearId), (applied, store) => {
      if (applied?.revision === requested || readClearRevision(toolSessionClearKey) !== requested) return;
      // The clear and its acknowledgment commit together, even across tabs.
      store.clear();
      store.put({ id: appliedClearId, revision: requested });
    });
    revision = readClearRevision(toolSessionClearKey);
    if (revision === requested) appliedClearRevision = revision;
  }
}

export async function readToolSession<T>(id: string) {
  return (await readToolSessionResult<T>(id)).value;
}

export async function readToolSessionResult<T>(id: string): Promise<{ value: T | null; error: Error | null; savedAt?: string }> {
  const generation = getToolSessionGeneration();
  try {
    const stored = await enqueueSessionOperation(async () => {
      await synchronizeSessionClear();
      return runSessionRequest<StoredToolSession<T> | undefined>("readonly", (store) => store.get(id));
    });
    if (generation !== getToolSessionGeneration()) return { value: null, error: null };
    const revision = getToolSessionClearRevision(id);
    if (stored && revision !== null && stored.clearRevision !== revision) {
      // A reload can interrupt deletion. Retry it without deleting a newer snapshot.
      void removeToolSession(id, generation, revision).catch(() => undefined);
      return { value: null, error: null };
    }
    return { value: stored?.value ?? null, error: null, savedAt: stored?.savedAt };
  } catch (caught) {
    return {
      value: null,
      error: caught instanceof Error ? caught : new Error("Browser storage request failed")
    };
  }
}

export function writeToolSession<T>(id: string, value: T, generation = getToolSessionGeneration(), clearRevision = getToolSessionClearRevision(id)): Promise<boolean> {
  const isCurrent = () => generation === getToolSessionGeneration() && clearRevision === getToolSessionClearRevision(id);
  return enqueueSessionOperation(async () => {
    if (!isCurrent()) return false;
    await synchronizeSessionClear();
    const key = await runSessionRequest<IDBValidKey>("readwrite", (store) => {
      if (!isCurrent()) return undefined;
      return store.put({ id, savedAt: new Date().toISOString(), value, clearRevision } satisfies StoredToolSession<T>);
    }, (_key, store) => {
      // Keep the revision beside the snapshot so deletion need not clone a large payload.
      if (clearRevision !== null) store.put({ id: storedRevisionId(id), clearRevision });
    });
    return key !== undefined && isCurrent();
  });
}

export async function removeToolSession(id: string, generation = getToolSessionGeneration(), clearRevision: string | null = null) {
  await enqueueSessionOperation(async () => {
    if (generation !== getToolSessionGeneration()) return;
    await synchronizeSessionClear();
    const revisionId = storedRevisionId(id);
    if (clearRevision === null) return runSessionRequest<undefined>("readwrite", (store) =>
      generation === getToolSessionGeneration() ? store.delete(id) : undefined, (_value, store) => {
      store.delete(revisionId);
    });
    return runSessionRequest<{ clearRevision: string } | undefined>("readwrite", (store) => store.get(revisionId), (stored, store) => {
      if (generation === getToolSessionGeneration() && clearRevision === getToolSessionClearRevision(id) && stored?.clearRevision !== clearRevision) {
        store.delete(id);
        store.delete(revisionId);
      }
    });
  });
}

export function clearToolSessions() {
  if (sessionClear) return sessionClear;
  const revision = markCleared(toolSessionClearKey);
  if (revision === null) localClearGeneration += 1;
  if (typeof indexedDB === "undefined") return Promise.resolve();
  const generation = getToolSessionGeneration();
  sessionClear = enqueueSessionOperation(async () => {
    if (revision !== null || generation !== getToolSessionGeneration()) {
      await synchronizeSessionClear();
    } else {
      // IndexedDB is still usable in browsers that deny localStorage writes.
      await runSessionRequest<undefined>("readwrite", (store) => generation === getToolSessionGeneration() ? store.clear() : undefined,
        (_value, store) => {
          const existing = readClearRevision(toolSessionClearKey);
          if (existing !== null && generation === getToolSessionGeneration()) store.put({ id: appliedClearId, revision: existing });
        });
    }
  })
    .finally(() => {
      sessionClear = undefined;
    });
  return sessionClear;
}
