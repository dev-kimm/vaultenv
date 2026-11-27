import {
  computeValueFingerprint,
  createPassphraseVerifier,
  deriveKekFromPassphrase,
  encryptText,
  generateProjectDek,
  generateSaltBase64,
  wrapProjectDek,
} from '../lib/crypto.ts';
import type { Environment, ProjectRole } from '../types/vault.ts';
import { generateCliToken, generateId, hashPassword } from './auth.ts';
import type { VaultDb } from './dbTypes.ts';

export const DEMO_WORKSPACE_PASSPHRASE = 'vaultenv-demo-workspace';

let dbInstance: VaultDb | null = null;
let initPromise: Promise<VaultDb> | null = null;

function readEnv(key: string): string | undefined {
  const netlifyEnv = (
    globalThis as { Netlify?: { env?: { get(name: string): string | undefined } } }
  ).Netlify?.env;
  return netlifyEnv?.get(key) ?? process.env[key];
}

interface SeedSecretDef {
  key: string;
  note: string;
  values: Partial<Record<Environment, string>>;
  priorProdValue?: string;
}

const ACME_SECRETS: SeedSecretDef[] = [
  {
    key: 'DATABASE_URL',
    note: 'Primary PostgreSQL pooled connection URI',
    values: {
      development: 'postgresql://vault_dev:local_dev_only@127.0.0.1:5432/acme_payments_dev',
      staging: 'postgresql://vault_stg:stg_pool_2026@pg-stg.acme.internal:5432/acme_payments?sslmode=require',
      production: 'postgresql://vault_prod:prod_cluster_v4@pg-prod.acme.internal:5432/acme_payments?sslmode=verify-full',
    },
    priorProdValue: 'postgresql://vault_prod:prod_cluster_v3@pg-prod.acme.internal:5432/acme_payments?sslmode=require',
  },
  {
    key: 'REDIS_SESSION_URL',
    note: 'Idempotency & rate-limit Redis cluster',
    values: {
      development: 'redis://127.0.0.1:6379/0',
      staging: 'rediss://cache-stg.acme.internal:6380/1',
      production: 'rediss://cache-prod.acme.internal:6380/0',
    },
  },
  {
    key: 'PAYMENTS_WEBHOOK_SIGNING',
    note: 'HMAC signing secret for outbound settlement webhooks',
    values: {
      development: 'whsec_local_sandbox_991042a8',
      staging: 'whsec_staging_rot2026_44f81c2b',
      production: 'whsec_prod_rot2026_92e17d40',
    },
    priorProdValue: 'whsec_prod_rot2025_18c02b11',
  },
  {
    key: 'API_TIMEOUT_MS',
    note: 'Upstream gateway request timeout in milliseconds',
    values: {
      development: '15000',
      staging: '8000',
      production: '8000',
    },
  },
  {
    key: 'LEDGER_API_ORIGIN',
    note: 'Internal settlement ledger service endpoint',
    values: {
      development: 'http://localhost:4100',
      staging: 'https://ledger.staging.acme.internal',
      production: 'https://ledger.prod.acme.internal',
    },
  },
  {
    key: 'SMTP_FROM_ADDRESS',
    note: 'Default sender for transactional receipts',
    values: {
      development: 'dev-receipts@acme-payments.example',
      staging: 'staging-receipts@acme-payments.example',
      production: 'receipts@acme-payments.example',
    },
  },
  {
    key: 'WEBHOOK_RETRY_MAX',
    note: 'Maximum exponential backoff delivery attempts',
    values: {
      development: '2',
      staging: '5',
      production: '8',
    },
  },
  {
    key: 'FEATURE_INSTANT_PAYOUTS',
    note: 'Enables sub-minute payout settlement path (staged for Q4 release)',
    values: {
      development: 'true',
      staging: 'true',
    },
  },
  {
    key: 'DEBUG_SQL_EXPLAIN',
    note: 'Logs slow query plans in non-production environments',
    values: {
      development: 'true',
      staging: 'false',
    },
  },
  {
    key: 'AUDIT_ARCHIVE_BUCKET',
    note: 'Immutable WORM compliance storage bucket',
    values: {
      production: 's3://acme-prod-ledger-audit-worm-eu-west',
    },
  },
];

const EDGE_SECRETS: SeedSecretDef[] = [
  {
    key: 'JWT_ISSUER_URL',
    note: 'OIDC issuer claim for access tokens',
    values: {
      development: 'http://localhost:3000/auth',
      staging: 'https://auth.staging.acme.example',
      production: 'https://auth.acme.example',
    },
  },
  {
    key: 'JWKS_CACHE_TTL_SEC',
    note: 'Edge key-set cache window in seconds',
    values: {
      development: '30',
      staging: '300',
      production: '300',
    },
  },
  {
    key: 'ALLOWED_REDIRECT_ORIGINS',
    note: 'Comma-separated OAuth redirect allowlist',
    values: {
      development: 'http://localhost:3000,http://localhost:5173',
      staging: 'https://staging.acme.example',
      production: 'https://app.acme.example,https://admin.acme.example',
    },
  },
  {
    key: 'RATE_LIMIT_RPM',
    note: 'Per-IP token bucket ceiling per minute',
    values: {
      development: '1000',
      staging: '300',
      production: '120',
    },
  },
  {
    key: 'EDGE_TELEMETRY_SINK',
    note: 'Structured auth event collector URL',
    values: {
      staging: 'https://ingest.staging.acme.internal/auth',
      production: 'https://ingest.prod.acme.internal/auth',
    },
  },
];

const STOREFRONT_SECRETS: SeedSecretDef[] = [
  {
    key: 'PUBLIC_API_BASE_URL',
    note: 'Storefront GraphQL & checkout API origin',
    values: {
      development: 'http://localhost:4000/graphql',
      staging: 'https://api.staging.acme.example/graphql',
      production: 'https://api.acme.example/graphql',
    },
  },
  {
    key: 'CDN_ASSET_ORIGIN',
    note: 'Static media distribution domain',
    values: {
      development: 'http://localhost:3000/assets',
      staging: 'https://cdn-stg.acme.example',
      production: 'https://cdn.acme.example',
    },
  },
  {
    key: 'SEARCH_INDEX_NAMESPACE',
    note: 'Catalog search index partition',
    values: {
      development: 'catalog_dev',
      staging: 'catalog_staging',
      production: 'catalog_prod_v2',
    },
  },
  {
    key: 'CHECKOUT_SESSION_TTL',
    note: 'Cart reservation duration in seconds',
    values: {
      development: '3600',
      staging: '1800',
      production: '1800',
    },
  },
];

async function seedDemoWorkspaceIfEmpty(db: VaultDb): Promise<void> {
  const existing = await db.queryOne<{ count: number | string }>(
    'SELECT COUNT(*) as count FROM users'
  );
  if (Number(existing?.count ?? 0) > 0) return;

  const now = new Date();
  const isoAgo = (minutesAgo: number) =>
    new Date(now.getTime() - minutesAgo * 60_000).toISOString();

  const demoUsers: Array<{
    id: string;
    email: string;
    name: string;
    title: string;
    avatarKey: string;
    roleSummary: string;
    role: ProjectRole;
    envScopes: Environment[];
  }> = [
    {
      id: 'usr_maya',
      email: 'maya@vaultenv.dev',
      name: 'Maya Lin',
      title: 'Principal Engineer',
      avatarKey: 'maya',
      roleSummary: 'Owner · All environments',
      role: 'owner',
      envScopes: ['development', 'staging', 'production'],
    },
    {
      id: 'usr_devon',
      email: 'devon@vaultenv.dev',
      name: 'Devon Brooks',
      title: 'Staff Infrastructure',
      avatarKey: 'devon',
      roleSummary: 'Admin · All environments',
      role: 'admin',
      envScopes: ['development', 'staging', 'production'],
    },
    {
      id: 'usr_priya',
      email: 'priya@vaultenv.dev',
      name: 'Priya Nair',
      title: 'Product Engineer',
      avatarKey: 'priya',
      roleSummary: 'Developer · Dev & Staging',
      role: 'developer',
      envScopes: ['development', 'staging'],
    },
    {
      id: 'usr_tomas',
      email: 'tomas@vaultenv.dev',
      name: 'Tomas Novak',
      title: 'Security & QA Analyst',
      avatarKey: 'tomas',
      roleSummary: 'Viewer · Dev & Staging',
      role: 'viewer',
      envScopes: ['development', 'staging'],
    },
  ];

  // Pre-compute cryptographic seed materials before taking a DB write transaction
  const preparedUsers = await Promise.all(
    demoUsers.map(async (u, idx) => {
      const salt = generateSaltBase64();
      const kek = await deriveKekFromPassphrase(DEMO_WORKSPACE_PASSPHRASE, salt);
      const verifier = await createPassphraseVerifier(kek);
      const passHash = hashPassword(DEMO_WORKSPACE_PASSPHRASE);
      return { ...u, salt, kek, verifier, passHash, createdAt: isoAgo(1440 - idx * 60) };
    })
  );

  const userKeks = new Map(preparedUsers.map((u) => [u.id, u.kek]));

  const projectDefs = [
    {
      id: 'proj_acme_api',
      slug: 'acme-api',
      name: 'Acme Payments API',
      description: 'Core settlement service, ledger connections, and outbound webhook signing keys.',
      secrets: ACME_SECRETS,
    },
    {
      id: 'proj_edge_worker',
      slug: 'edge-worker',
      name: 'Edge Auth Worker',
      description: 'Token verification, JWKS caching, and regional edge rate limits.',
      secrets: EDGE_SECRETS,
    },
    {
      id: 'proj_web_storefront',
      slug: 'web-storefront',
      name: 'Web Storefront',
      description: 'Customer-facing commerce frontend runtime endpoints and search namespaces.',
      secrets: STOREFRONT_SECRETS,
    },
  ];

  interface PreparedProject {
    id: string;
    slug: string;
    name: string;
    description: string;
    createdAt: string;
    members: Array<{
      userId: string;
      role: ProjectRole;
      envScopes: string;
      wrappedDek: string;
      wrapIv: string;
      joinedAt: string;
    }>;
    secrets: Array<{
      id: string;
      env: Environment;
      key: string;
      ciphertext: string;
      iv: string;
      noteCiphertext: string | null;
      noteIv: string | null;
      fp: string;
      version: number;
      updatedBy: string;
      updatedAt: string;
      priorEnc: { ciphertext: string; iv: string } | null;
    }>;
    tokens: Array<{
      id: string;
      env: Environment;
      name: string;
      prefix: string;
      hash: string;
      createdBy: string;
      lastUsedAt: string;
      expiresAt: string;
      createdAt: string;
    }>;
    audits: Array<{
      id: string;
      actorId: string;
      actorName: string;
      actorEmail: string;
      action: string;
      target: string;
      env: Environment | null;
      metadata: string;
      createdAt: string;
    }>;
  }

  const preparedProjects: PreparedProject[] = [];

  for (const proj of projectDefs) {
    const dek = await generateProjectDek();
    const members = await Promise.all(
      demoUsers.map(async (member) => {
        const kek = userKeks.get(member.id)!;
        const { wrappedDek, wrapIv } = await wrapProjectDek(dek, kek);
        return {
          userId: member.id,
          role: member.role,
          envScopes: JSON.stringify(member.envScopes),
          wrappedDek,
          wrapIv,
          joinedAt: isoAgo(1100),
        };
      })
    );

    const secrets: PreparedProject['secrets'] = [];
    let secretMinuteOffset = 420;
    for (const def of proj.secrets) {
      const envs: Environment[] = ['development', 'staging', 'production'];
      for (const env of envs) {
        const val = def.values[env];
        if (val === undefined) continue;
        secretMinuteOffset -= 7;
        const encVal = await encryptText(val, dek);
        const encNote = def.note ? await encryptText(def.note, dek) : null;
        const fp = await computeValueFingerprint(val, dek);
        const updatedBy =
          env === 'production' ? 'usr_maya' : env === 'staging' ? 'usr_devon' : 'usr_priya';
        const hasPrior = env === 'production' && Boolean(def.priorProdValue);
        const priorEnc =
          hasPrior && def.priorProdValue ? await encryptText(def.priorProdValue, dek) : null;
        secrets.push({
          id: generateId('sec'),
          env,
          key: def.key,
          ciphertext: encVal.ciphertext,
          iv: encVal.iv,
          noteCiphertext: encNote?.ciphertext ?? null,
          noteIv: encNote?.iv ?? null,
          fp,
          version: hasPrior ? 2 : 1,
          updatedBy,
          updatedAt: isoAgo(Math.max(15, secretMinuteOffset)),
          priorEnc,
        });
      }
    }

    const stgTok = generateCliToken();
    const prodTok = generateCliToken();
    const tokens: PreparedProject['tokens'] = [
      {
        id: generateId('tok'),
        env: 'staging',
        name: 'github-actions-staging',
        prefix: stgTok.prefix,
        hash: stgTok.hash,
        createdBy: 'usr_devon',
        lastUsedAt: isoAgo(42),
        expiresAt: new Date(now.getTime() + 90 * 86_400_000).toISOString(),
        createdAt: isoAgo(600),
      },
      {
        id: generateId('tok'),
        env: 'production',
        name: 'fly-deploy-production',
        prefix: prodTok.prefix,
        hash: prodTok.hash,
        createdBy: 'usr_maya',
        lastUsedAt: isoAgo(14),
        expiresAt: new Date(now.getTime() + 60 * 86_400_000).toISOString(),
        createdAt: isoAgo(480),
      },
    ];

    const auditEntries: Array<[string, string, string, string, string, Environment | null, string, number]> = [
      ['usr_maya', 'Maya Lin', 'maya@vaultenv.dev', 'secret.rotated', 'PAYMENTS_WEBHOOK_SIGNING', 'production', 'Rotated to v2 (AES-256-GCM)', 18],
      ['usr_devon', 'Devon Brooks', 'devon@vaultenv.dev', 'cli.pull', 'github-actions-staging', 'staging', 'Pulled 9 encrypted keys via CLI token', 42],
      ['usr_priya', 'Priya Nair', 'priya@vaultenv.dev', 'secret.updated', 'FEATURE_INSTANT_PAYOUTS', 'staging', 'Updated staging rollout flag', 95],
      ['usr_maya', 'Maya Lin', 'maya@vaultenv.dev', 'member.role_updated', 'priya@vaultenv.dev', null, 'Scoped Developer access to Development & Staging', 210],
      ['usr_maya', 'Maya Lin', 'maya@vaultenv.dev', 'token.created', 'fly-deploy-production', 'production', 'Issued read-only CLI sync token (60d TTL)', 480],
    ];
    const audits = auditEntries.map(
      ([actorId, actorName, actorEmail, action, target, env, metadata, mins]) => ({
        id: generateId('aud'),
        actorId,
        actorName,
        actorEmail,
        action,
        target,
        env,
        metadata,
        createdAt: isoAgo(mins),
      })
    );

    preparedProjects.push({
      id: proj.id,
      slug: proj.slug,
      name: proj.name,
      description: proj.description,
      createdAt: isoAgo(1200),
      members,
      secrets,
      tokens,
      audits,
    });
  }

  await db.transaction(async (tx) => {
    if (db.dialect === 'postgres') {
      await tx.execute('SELECT pg_advisory_xact_lock(78246109)');
    }
    const countRow = await tx.queryOne<{ count: number | string }>(
      'SELECT COUNT(*) as count FROM users'
    );
    if (Number(countRow?.count ?? 0) > 0) return;

    for (const u of preparedUsers) {
      await tx.execute(
        `INSERT INTO users (id, email, name, title, avatar_key, password_hash, vault_salt, master_verifier, is_demo, role_summary, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10)
         ON CONFLICT DO NOTHING`,
        [u.id, u.email, u.name, u.title, u.avatarKey, u.passHash, u.salt, u.verifier, u.roleSummary, u.createdAt]
      );
    }

    for (const proj of preparedProjects) {
      await tx.execute(
        `INSERT INTO projects (id, slug, name, description, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT DO NOTHING`,
        [proj.id, proj.slug, proj.name, proj.description, 'usr_maya', proj.createdAt]
      );

      for (const m of proj.members) {
        await tx.execute(
          `INSERT INTO project_members (project_id, user_id, role, env_scopes, wrapped_dek, wrap_iv, joined_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT DO NOTHING`,
          [proj.id, m.userId, m.role, m.envScopes, m.wrappedDek, m.wrapIv, m.joinedAt]
        );
      }

      for (const s of proj.secrets) {
        await tx.execute(
          `INSERT INTO secrets (id, project_id, environment, key_name, ciphertext, iv, note_ciphertext, note_iv, value_fingerprint, version, updated_by, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
           ON CONFLICT DO NOTHING`,
          [
            s.id,
            proj.id,
            s.env,
            s.key,
            s.ciphertext,
            s.iv,
            s.noteCiphertext,
            s.noteIv,
            s.fp,
            s.version,
            s.updatedBy,
            s.updatedAt,
          ]
        );

        if (s.priorEnc) {
          await tx.execute(
            `INSERT INTO secret_versions (id, secret_id, project_id, environment, key_name, version, ciphertext, iv, updated_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT DO NOTHING`,
            [
              generateId('ver'),
              s.id,
              proj.id,
              s.env,
              s.key,
              1,
              s.priorEnc.ciphertext,
              s.priorEnc.iv,
              'usr_devon',
              isoAgo(900),
            ]
          );
        }

        await tx.execute(
          `INSERT INTO secret_versions (id, secret_id, project_id, environment, key_name, version, ciphertext, iv, updated_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT DO NOTHING`,
          [
            generateId('ver'),
            s.id,
            proj.id,
            s.env,
            s.key,
            s.version,
            s.ciphertext,
            s.iv,
            s.updatedBy,
            s.updatedAt,
          ]
        );
      }

      for (const tok of proj.tokens) {
        await tx.execute(
          `INSERT INTO cli_tokens (id, project_id, environment, name, token_prefix, token_hash, scope, created_by, last_used_at, expires_at, revoked_at, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, $11)
           ON CONFLICT DO NOTHING`,
          [
            tok.id,
            proj.id,
            tok.env,
            tok.name,
            tok.prefix,
            tok.hash,
            'read',
            tok.createdBy,
            tok.lastUsedAt,
            tok.expiresAt,
            tok.createdAt,
          ]
        );
      }

      for (const a of proj.audits) {
        await tx.execute(
          `INSERT INTO audit_logs (id, project_id, actor_id, actor_name, actor_email, action, target, environment, metadata, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT DO NOTHING`,
          [
            a.id,
            proj.id,
            a.actorId,
            a.actorName,
            a.actorEmail,
            a.action,
            a.target,
            a.env,
            a.metadata,
            a.createdAt,
          ]
        );
      }
    }
  });
}

export async function getDb(): Promise<VaultDb> {
  if (dbInstance) return dbInstance;
  if (!initPromise) {
    initPromise = (async () => {
      const hasPg = Boolean(readEnv('NETLIFY_DB_URL'));
      const db = hasPg
        ? (await import('./pgDb.ts')).createPostgresDb()
        : (await import('./sqliteDb.ts')).createSqliteDb();
      await seedDemoWorkspaceIfEmpty(db);
      dbInstance = db;
      return db;
    })();
  }
  return initPromise;
}

export async function closeDb(): Promise<void> {
  const db = dbInstance ?? (initPromise ? await initPromise.catch(() => null) : null);
  dbInstance = null;
  initPromise = null;
  if (db) {
    await db.close();
  }
}
