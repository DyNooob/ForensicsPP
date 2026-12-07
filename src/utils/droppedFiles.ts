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

import { rememberDroppedFilePath } from "./filePaths";

type DropSource = { file: File } | { entry: FileSystemEntry; handle?: Promise<FileSystemHandle | null> } | null;
type DropEntry = FileSystemEntry | FileSystemHandle;
type ItemWithHandle = DataTransferItem & { getAsFileSystemHandle?(): Promise<FileSystemHandle | null> };
type IterableDirectoryHandle = FileSystemDirectoryHandle & { values(): AsyncIterable<FileSystemHandle> };
const parallelFileReads = 8;

export function canChooseFolder() {
  return typeof HTMLInputElement !== "undefined" && "webkitdirectory" in HTMLInputElement.prototype;
}

/** Lets a tool take an ordinary file drop. The workbench handles folders and excess files. */
export function takeToolDropFiles(event: Pick<DragEvent, "dataTransfer" | "defaultPrevented" | "preventDefault">, multiple = false) {
  const transfer = event.dataTransfer;
  if (event.defaultPrevented || !transfer?.files.length || (!multiple && transfer.files.length > 1)) return null;
  if (Array.from(transfer.items).some(item => item.kind === "file" && item.webkitGetAsEntry?.()?.isDirectory)) return null;
  event.preventDefault();
  return transfer.files;
}

/** A drop exposes its items only while the drop event is being handled. */
export function captureDropSources(transfer: Pick<DataTransfer, "files" | "items">): DropSource[] {
  const items = Array.from(transfer.items).filter(item => item.kind === "file");
  if (!items.length) return Array.from(transfer.files, file => ({ file }));
  return items.map((item, index) => {
    const entry = item.webkitGetAsEntry?.();
    if (entry?.isDirectory) {
      const handle = (item as ItemWithHandle).getAsFileSystemHandle?.().catch(() => null);
      return { entry, handle };
    }
    const file = item.getAsFile();
    if (file) return { file };
    if (entry) return { entry };
    return transfer.files[index] ? { file: transfer.files[index] } : null;
  });
}

export function dropContainsDirectory(sources: readonly DropSource[]): boolean {
  return sources.some(source => source && "entry" in source && source.entry.isDirectory);
}

function isDirectory(entry: DropEntry): boolean {
  return "kind" in entry ? entry.kind === "directory" : entry.isDirectory;
}

async function* directoryBatches(entry: DropEntry, signal: AbortSignal): AsyncGenerator<DropEntry[]> {
  if ("kind" in entry) {
    let batch: FileSystemHandle[] = [];
    for await (const child of (entry as IterableDirectoryHandle).values()) {
      signal.throwIfAborted();
      batch.push(child);
      if (batch.length === parallelFileReads) {
        yield batch;
        batch = [];
      }
    }
    if (batch.length) yield batch;
    return;
  }
  const reader = (entry as FileSystemDirectoryEntry).createReader();
  for (;;) {
    signal.throwIfAborted();
    const entries = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
    if (!entries.length) return;
    for (let offset = 0; offset < entries.length; offset += parallelFileReads) {
      yield entries.slice(offset, offset + parallelFileReads);
    }
  }
}

export async function readDropSources(sources: readonly DropSource[], signal: AbortSignal) {
  const files: File[] = [];
  let unreadable = 0;

  const readFile = async (entry: DropEntry) => {
    try {
      return "kind" in entry ? await (entry as FileSystemFileHandle).getFile()
        : await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
    } catch {
      unreadable += 1;
      return null;
    }
  };

  const readDirectory = async (entry: DropEntry, path: string, folder: object) => {
    for await (const batch of directoryBatches(entry, signal)) {
      signal.throwIfAborted();
      const opened = await Promise.all(batch.map(child => isDirectory(child) ? null : readFile(child)));
      for (const [index, child] of batch.entries()) {
        signal.throwIfAborted();
        const childPath = `${path}/${child.name}`;
        const file = opened[index];
        if (file) {
          rememberDroppedFilePath(file, childPath, folder);
          files.push(file);
        } else if (isDirectory(child)) {
          try {
            await readDirectory(child, childPath, folder);
          } catch {
            signal.throwIfAborted();
            unreadable += 1;
          }
        }
      }
    }
  };

  for (const source of sources) {
    signal.throwIfAborted();
    if (!source) unreadable += 1;
    else if ("file" in source) files.push(source.file);
    else if (source.entry.isDirectory) {
      const folder = {};
      const start = files.length;
      const missed = unreadable;
      try {
        await readDirectory(source.entry, source.entry.name, folder);
      } catch {
        signal.throwIfAborted();
        // Chromium can supply a readable handle on file: pages where entry readers fail.
        const handle = files.length === start ? await source.handle : null;
        signal.throwIfAborted();
        if (handle?.kind === "directory") {
          unreadable = missed;
          try {
            await readDirectory(handle, source.entry.name, folder);
            continue;
          } catch {
            signal.throwIfAborted();
          }
        }
        unreadable += 1;
      }
    } else {
      const file = await readFile(source.entry);
      if (file) files.push(file);
    }
  }
  signal.throwIfAborted();
  return { files, unreadable };
}
