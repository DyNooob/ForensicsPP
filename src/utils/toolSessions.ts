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

const databaseName = "forensicspp-workspaces";
const databaseVersion = 1;
const sessionStore = "tool-sessions";
let sessionQueue: Promise<unknown> = Promise.resolve();
let sessionClearGeneration = 0;
let sessionClear: Promise<void> | undefined;

export function getToolSessionGeneration() {
  return sessionClearGeneration;
}

type StoredToolSession<T> = {
  id: string;
  savedAt: string;
  value: T;
};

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
function runSessionRequest<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>) {
  return openSessionDatabase().then((database) => new Promise<T>((resolve, reject) => {
    try {
      const transaction = database.transaction(sessionStore, mode);
      const request = operation(transaction.objectStore(sessionStore));
      transaction.oncomplete = () => {
        database.close();
        resolve(request.result);
      };
      transaction.onabort = () => {
        database.close();
        reject(transaction.error ?? new Error("Browser storage transaction was cancelled"));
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

export async function readToolSession<T>(id: string) {
  return (await readToolSessionResult<T>(id)).value;
}

export async function readToolSessionResult<T>(id: string): Promise<{ value: T | null; error: Error | null }> {
  try {
    const stored = await enqueueSessionOperation(() => runSessionRequest<StoredToolSession<T> | undefined>("readonly", (store) => store.get(id)));
    return { value: stored?.value ?? null, error: null };
  } catch (caught) {
    return {
      value: null,
      error: caught instanceof Error ? caught : new Error("Browser storage request failed")
    };
  }
}

export function writeToolSession<T>(id: string, value: T, generation = sessionClearGeneration): Promise<boolean> {
  return enqueueSessionOperation(async () => {
    if (generation !== sessionClearGeneration) return false;
    await runSessionRequest<IDBValidKey>("readwrite", (store) => store.put({ id, savedAt: new Date().toISOString(), value } satisfies StoredToolSession<T>));
    return generation === sessionClearGeneration;
  });
}

export async function removeToolSession(id: string, generation = sessionClearGeneration) {
  await enqueueSessionOperation(() => {
    if (generation !== sessionClearGeneration) return Promise.resolve(undefined);
    return runSessionRequest<undefined>("readwrite", (store) => store.delete(id));
  });
}

export function clearToolSessions() {
  if (sessionClear) return sessionClear;
  sessionClearGeneration += 1;
  if (typeof indexedDB === "undefined") return Promise.resolve();
  // Clear records inside the existing store instead of deleting the database.
  // Database deletion can be blocked by another open tab and falsely report success.
  sessionClear = enqueueSessionOperation(() => runSessionRequest<undefined>("readwrite", (store) => store.clear()))
    .then(() => undefined)
    .finally(() => {
      sessionClear = undefined;
    });
  return sessionClear;
}
