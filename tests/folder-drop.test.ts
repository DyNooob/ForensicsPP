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

import { describe, expect, it, vi } from "vitest";
import { captureDropSources, dropContainsDirectory, readDropSources } from "../src/utils/droppedFiles";
import { fileDisplayPath, relativeFilePath } from "../src/utils/filePaths";
import { groupSqliteInputFiles } from "../src/features/sqlite/inputFiles";

type ReadDirectory = FileSystemDirectoryReader["readEntries"];

function directory(name: string, batches: FileSystemEntry[][]): FileSystemDirectoryEntry {
  return {
    name, isDirectory: true, isFile: false,
    createReader() {
      let index = 0;
      const readEntries: ReadDirectory = resolve => resolve(batches[index++] ?? []);
      return { readEntries };
    },
  } as FileSystemDirectoryEntry;
}

function fileEntry(name: string, text = name): FileSystemFileEntry {
  return { name, isFile: true, isDirectory: false,
    file: (resolve: FileCallback) => resolve(new File([text], name)),
  } as FileSystemFileEntry;
}

describe("folder drop intake", () => {
  it("uses the real folder entry and enumerates subsequent pages and nested paths", async () => {
    const first = directory("phone-a", [[fileEntry("index.txt", "original A")]]);
    const second = directory("phone-b", [[fileEntry("index.txt", "original B")]]);
    const root = directory("case-data", [
      [first, ...Array.from({ length: 99 }, (_, index) => fileEntry(`extra-${index}.txt`))],
      [second],
    ]);
    const standalone = new File([], "empty.txt");
    const placeholder = new File([], root.name);
    const getAsFile = vi.fn(() => placeholder);
    const sources = captureDropSources({
      files: [placeholder, standalone] as unknown as FileList,
      items: [{ kind: "file", getAsFile, webkitGetAsEntry: () => root },
        { kind: "file", getAsFile: () => standalone, webkitGetAsEntry: () => null }] as unknown as DataTransferItemList,
    });
    expect(dropContainsDirectory(sources)).toBe(true);
    expect(getAsFile).not.toHaveBeenCalled();
    const { files, unreadable } = await readDropSources(sources, new AbortController().signal);
    expect(unreadable).toBe(0);
    expect(files).toHaveLength(102);
    expect(fileDisplayPath(files[0])).toBe("case-data/phone-a/index.txt");
    expect(fileDisplayPath(files[100])).toBe("case-data/phone-b/index.txt");
    expect(await Promise.all([files[0].text(), files[100].text()])).toEqual(["original A", "original B"]);
    expect(files.at(-1)).toBe(standalone);
    expect(relativeFilePath(standalone)).toBe("");
  });

  it("keeps matching SQLite names isolated between two directories with the same visible path", async () => {
    const split = await readDropSources([
      { entry: directory("case", [[fileEntry("db.sqlite")]]) },
      { entry: directory("case", [[fileEntry("db.sqlite-wal")]]) },
    ], new AbortController().signal);
    expect(groupSqliteInputFiles(split.files).size).toBe(0);
    const paired = await readDropSources(["phone A", "phone B"].map(label => ({
      entry: directory("case", [[fileEntry("db.sqlite", label), fileEntry("db.sqlite-wal", `${label} WAL`)]]),
    })), new AbortController().signal);
    const groups = groupSqliteInputFiles(paired.files);
    expect(groups.get(paired.files[0])?.wal).toBe(paired.files[1]);
    expect(groups.get(paired.files[2])?.wal).toBe(paired.files[3]);
  });

  it("reports unreadable files and directories while preserving readable entries", async () => {
    const failure = new DOMException("unavailable", "NotReadableError");
    const failedFile = { name: "private.txt", isFile: true, isDirectory: false,
      file: (_resolve: FileCallback, reject: ErrorCallback) => reject(failure),
    } as FileSystemFileEntry;
    const failedFolder = { name: "private", isDirectory: true, isFile: false,
      createReader: () => ({ readEntries: (_resolve: FileSystemEntriesCallback, reject: ErrorCallback) => reject(failure) }),
    } as FileSystemDirectoryEntry;
    const root = directory("case", [[failedFile, failedFolder], [fileEntry("readme.txt")]]);
    const { files, unreadable } = await readDropSources([{ entry: root }], new AbortController().signal);
    expect(unreadable).toBe(2);
    expect(files.map(fileDisplayPath)).toEqual(["case/readme.txt"]);
  });

  it("uses the dropped directory handle when local entry enumeration fails", async () => {
    const blocked = { name: "case", isDirectory: true, isFile: false, createReader: () => ({
      readEntries: (_resolve: FileSystemEntriesCallback, reject: ErrorCallback) => reject(new DOMException("unavailable", "EncodingError")),
    }) } as FileSystemDirectoryEntry;
    const handle = { name: "case", kind: "directory", async *values() {
      yield { name: "nested", kind: "directory", async *values() {
        yield { name: "readme.txt", kind: "file", getFile: async () => new File(["same bytes"], "readme.txt") };
      } };
    } } as unknown as FileSystemDirectoryHandle;
    const getAsFileSystemHandle = vi.fn(async () => handle);
    const sources = captureDropSources({ files: [] as unknown as FileList, items: [{
      kind: "file", webkitGetAsEntry: () => blocked, getAsFileSystemHandle,
    }] as unknown as DataTransferItemList });
    expect(getAsFileSystemHandle).toHaveBeenCalledOnce();
    const { files, unreadable } = await readDropSources(sources, new AbortController().signal);
    expect(unreadable).toBe(0);
    expect(files.map(fileDisplayPath)).toEqual(["case/nested/readme.txt"]);
    expect(await files[0].text()).toBe("same bytes");
  });

  it("drops late results after cancellation and stops reading further pages", async () => {
    let finishPage: FileSystemEntriesCallback | undefined;
    const readEntries = vi.fn<ReadDirectory>(resolve => { finishPage = resolve; });
    const root = { name: "case", isDirectory: true, isFile: false,
      createReader: () => ({ readEntries }),
    } as FileSystemDirectoryEntry;
    const controller = new AbortController();
    const pending = readDropSources([{ entry: root }], controller.signal);
    controller.abort();
    finishPage?.([fileEntry("late.txt")]);
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(readEntries).toHaveBeenCalledOnce();
  });
});
