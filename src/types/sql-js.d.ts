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

declare module "sql.js" {
  export type SqlValue = string | number | null | Uint8Array;

  export type QueryExecResult<T = SqlValue> = {
    columns: string[];
    values: T[][];
  };

  export type Statement = {
    bind(values?: SqlValue[] | Record<string, SqlValue>): boolean;
    step(): boolean;
    get(params: null, config: { useBigInt: true }): (SqlValue | bigint)[];
    getAsObject(): Record<string, SqlValue>;
    getColumnNames(): string[];
    free(): void;
  };

  export type Database = {
    exec(sql: string): QueryExecResult[];
    exec(sql: string, params: undefined, config: { useBigInt: true }): QueryExecResult<SqlValue | bigint>[];
    run(sql: string, params?: SqlValue[]): Database;
    create_function(name: string, callback: (...values: SqlValue[]) => SqlValue): Database;
    prepare(sql: string): Statement;
    getRowsModified(): number;
    export(): Uint8Array;
    close(): void;
  };

  export type SqlJsStatic = {
    Database: new (data?: Uint8Array) => Database;
  };

  export default function initSqlJs(config?: {
    locateFile?: (file: string) => string;
    wasmBinary?: ArrayBuffer;
  }): Promise<SqlJsStatic>;
}

declare module "*.wasm?url" {
  const url: string;
  export default url;
}
