export interface VaultDbTx {
  queryAll<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  queryOne<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined>;
  execute(sql: string, params?: unknown[]): Promise<void>;
}

export interface VaultDb extends VaultDbTx {
  dialect: 'sqlite' | 'postgres';
  transaction<T>(fn: (tx: VaultDbTx) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}
