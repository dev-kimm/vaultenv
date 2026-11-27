import { getDatabase } from '@netlify/database';
import type { VaultDb, VaultDbTx } from './dbTypes.ts';

interface PgPoolLike {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>;
  connect(): Promise<{
    query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>;
    release(): void;
  }>;
  end(): Promise<void>;
}

function readNetlifyDbUrl(): string | undefined {
  const netlifyEnv = (
    globalThis as { Netlify?: { env?: { get(key: string): string | undefined } } }
  ).Netlify?.env;
  return netlifyEnv?.get('NETLIFY_DB_URL') ?? process.env.NETLIFY_DB_URL;
}

// Create the Netlify Database client once at module scope, never inside request handlers.
const sharedConnection = readNetlifyDbUrl() ? getDatabase() : null;

export function createPostgresDb(): VaultDb {
  const conn = sharedConnection ?? getDatabase();
  const pool = conn.pool as unknown as PgPoolLike;

  const makeTx = (queryable: {
    query(text: string, values?: unknown[]): Promise<{ rows: unknown[] }>;
  }): VaultDbTx => ({
    async queryAll<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
      const res = await queryable.query(sql, params);
      return res.rows as T[];
    },
    async queryOne<T = Record<string, unknown>>(
      sql: string,
      params: unknown[] = []
    ): Promise<T | undefined> {
      const res = await queryable.query(sql, params);
      return res.rows[0] as T | undefined;
    },
    async execute(sql: string, params: unknown[] = []): Promise<void> {
      await queryable.query(sql, params);
    },
  });

  return {
    dialect: 'postgres',
    ...makeTx(pool),
    async transaction<T>(fn: (tx: VaultDbTx) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const result = await fn(makeTx(client));
        await client.query('COMMIT');
        return result;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },
    async close(): Promise<void> {
      await pool.end();
    },
  };
}
