import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { VaultDb, VaultDbTx } from './dbTypes.ts';

function resolveDbPath(): string {
  const configured = process.env.VAULTENV_DB_PATH?.trim();
  const baseDir = path.resolve(process.cwd(), 'data');
  if (!configured) {
    fs.mkdirSync(baseDir, { recursive: true });
    return path.join(baseDir, 'vaultenv.db');
  }
  const resolved = path.resolve(configured);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  return resolved;
}

function createSchema(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      title TEXT NOT NULL DEFAULT 'Software Engineer',
      avatar_key TEXT,
      password_hash TEXT NOT NULL,
      vault_salt TEXT NOT NULL,
      master_verifier TEXT NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      role_summary TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS project_members (
      project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL,
      env_scopes TEXT NOT NULL,
      wrapped_dek TEXT NOT NULL,
      wrap_iv TEXT NOT NULL,
      joined_at TEXT NOT NULL,
      PRIMARY KEY (project_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS secrets (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      environment TEXT NOT NULL,
      key_name TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      note_ciphertext TEXT,
      note_iv TEXT,
      value_fingerprint TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      updated_by TEXT NOT NULL REFERENCES users(id),
      updated_at TEXT NOT NULL,
      UNIQUE (project_id, environment, key_name)
    );

    CREATE TABLE IF NOT EXISTS secret_versions (
      id TEXT PRIMARY KEY,
      secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
      project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      environment TEXT NOT NULL,
      key_name TEXT NOT NULL,
      version INTEGER NOT NULL,
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      updated_by TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cli_tokens (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      environment TEXT NOT NULL,
      name TEXT NOT NULL,
      token_prefix TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      scope TEXT NOT NULL,
      created_by TEXT NOT NULL REFERENCES users(id),
      last_used_at TEXT,
      expires_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      actor_name TEXT NOT NULL,
      actor_email TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      environment TEXT,
      metadata TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_secrets_proj_env ON secrets(project_id, environment);
    CREATE INDEX IF NOT EXISTS idx_versions_secret ON secret_versions(secret_id, version DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_proj_time ON audit_logs(project_id, created_at DESC);
  `);
}

function toSqliteSql(sql: string): string {
  return sql.replace(/\$(\d+)/g, '?$1');
}

function toSqliteParams(params: unknown[]): SQLInputValue[] {
  return params.map((v) => (v === undefined ? null : (v as SQLInputValue)));
}

export function createSqliteDb(): VaultDb {
  const dbPath = resolveDbPath();
  const db = new DatabaseSync(dbPath);
  createSchema(db);

  const txWrapper: VaultDbTx = {
    async queryAll<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
      return db.prepare(toSqliteSql(sql)).all(...toSqliteParams(params)) as T[];
    },
    async queryOne<T = Record<string, unknown>>(
      sql: string,
      params: unknown[] = []
    ): Promise<T | undefined> {
      return db.prepare(toSqliteSql(sql)).get(...toSqliteParams(params)) as T | undefined;
    },
    async execute(sql: string, params: unknown[] = []): Promise<void> {
      db.prepare(toSqliteSql(sql)).run(...toSqliteParams(params));
    },
  };

  return {
    dialect: 'sqlite',
    ...txWrapper,
    async transaction<T>(fn: (tx: VaultDbTx) => Promise<T>): Promise<T> {
      db.exec('BEGIN IMMEDIATE');
      try {
        const result = await fn(txWrapper);
        db.exec('COMMIT');
        return result;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },
    async close(): Promise<void> {
      db.close();
    },
  };
}
