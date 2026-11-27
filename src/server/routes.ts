import express, { type Request as ExpressRequest, type Response as ExpressResponse } from 'express';
import {
  canManageCliTokens,
  canManageMembers,
  canReadEnvironment,
  canWriteEnvironment,
  defaultEnvScopesForRole,
  ENVIRONMENTS,
} from '../lib/rbac.ts';
import { validateEnvKey } from '../lib/envParser.ts';
import type { CliTokenScope, Environment, ProjectRole } from '../types/vault.ts';
import {
  generateCliToken,
  generateId,
  generateSessionToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from './auth.ts';
import { getDb } from './db.ts';
import type { VaultDbTx } from './dbTypes.ts';

interface AuthenticatedUser {
  id: string;
  email: string;
  name: string;
  title: string;
  avatarKey: string | null;
  vaultSalt: string;
  masterVerifier: string;
  isDemo: boolean;
}

interface RouteContext {
  req: Request;
  url: URL;
  params: Record<string, string>;
  ip: string;
  body: Record<string, unknown>;
  user?: AuthenticatedUser;
}

type RouteHandler = (ctx: RouteContext) => Promise<Response>;

const VALID_ROLES = new Set<ProjectRole>(['owner', 'admin', 'developer', 'viewer']);
const VALID_ENVS = new Set<Environment>(['development', 'staging', 'production']);
const VALID_SCOPES = new Set<CliTokenScope>(['read', 'read_write']);

const SECURITY_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

function readEnv(key: string): string | undefined {
  const netlifyEnv = (
    globalThis as { Netlify?: { env?: { get(name: string): string | undefined } } }
  ).Netlify?.env;
  return netlifyEnv?.get(key) ?? process.env[key];
}

function isDemoDisabled(): boolean {
  return readEnv('VAULTENV_DISABLE_DEMO') === 'true';
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
    },
  });
}

function isValidEnv(val: unknown): val is Environment {
  return typeof val === 'string' && VALID_ENVS.has(val as Environment);
}

function isValidRole(val: unknown): val is ProjectRole {
  return typeof val === 'string' && VALID_ROLES.has(val as ProjectRole);
}

function parseEnvScopes(raw: string): Environment[] {
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is Environment => isValidEnv(item));
  } catch {
    return [];
  }
}

function extractBearer(req: Request): string | null {
  const header = req.headers.get('authorization');
  if (!header) return null;
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length).trim();
  return token || null;
}

function slugify(name: string): string {
  const base = name
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 36);
  return base || `project-${Math.floor(Math.random() * 9000 + 1000)}`;
}

const AUTH_WINDOW_MS = 15 * 60_000;
const AUTH_MAX_ATTEMPTS = 30;
const authAttemptsByIp = new Map<string, { count: number; resetAt: number }>();

function checkAuthRateLimit(ip: string): Response | null {
  const now = Date.now();
  const entry = authAttemptsByIp.get(ip);
  if (!entry || entry.resetAt <= now) {
    authAttemptsByIp.set(ip, { count: 1, resetAt: now + AUTH_WINDOW_MS });
    return null;
  }
  entry.count += 1;
  if (entry.count > AUTH_MAX_ATTEMPTS) {
    return jsonResponse(
      { error: 'Too many authentication attempts. Please try again later.' },
      429
    );
  }
  return null;
}

async function authenticateRequest(
  req: Request
): Promise<{ user: AuthenticatedUser } | { errorResponse: Response }> {
  try {
    const rawToken = extractBearer(req);
    if (!rawToken) {
      return { errorResponse: jsonResponse({ error: 'Authentication required.' }, 401) };
    }

    const db = await getDb();
    const tokenHash = sha256Hex(rawToken);
    const row = await db.queryOne<{
      id: string;
      email: string;
      name: string;
      title: string;
      avatar_key: string | null;
      vault_salt: string;
      master_verifier: string;
      is_demo: number;
      expires_at: string;
    }>(
      `SELECT u.id, u.email, u.name, u.title, u.avatar_key, u.vault_salt, u.master_verifier, u.is_demo, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1`,
      [tokenHash]
    );

    if (!row) {
      return { errorResponse: jsonResponse({ error: 'Session is invalid or expired.' }, 401) };
    }

    if (new Date(row.expires_at).getTime() < Date.now()) {
      await db.execute('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
      return {
        errorResponse: jsonResponse({ error: 'Session expired. Please sign in again.' }, 401),
      };
    }

    return {
      user: {
        id: row.id,
        email: row.email,
        name: row.name,
        title: row.title,
        avatarKey: row.avatar_key,
        vaultSalt: row.vault_salt,
        masterVerifier: row.master_verifier,
        isDemo: Number(row.is_demo) === 1,
      },
    };
  } catch (err) {
    console.error('Auth middleware error:', err);
    return {
      errorResponse: jsonResponse({ error: 'Authentication verification failed.' }, 500),
    };
  }
}

function withAuth(handler: RouteHandler): RouteHandler {
  return async (ctx) => {
    const auth = await authenticateRequest(ctx.req);
    if ('errorResponse' in auth) return auth.errorResponse;
    ctx.user = auth.user;
    return handler(ctx);
  };
}

async function getMembership(
  projectId: string,
  userId: string
): Promise<{
  role: ProjectRole;
  envScopes: Environment[];
  wrappedDek: string;
  wrapIv: string;
} | null> {
  const db = await getDb();
  const row = await db.queryOne<{
    role: ProjectRole;
    env_scopes: string;
    wrapped_dek: string;
    wrap_iv: string;
  }>(
    `SELECT role, env_scopes, wrapped_dek, wrap_iv
     FROM project_members
     WHERE project_id = $1 AND user_id = $2`,
    [projectId, userId]
  );

  if (!row) return null;
  return {
    role: row.role,
    envScopes: parseEnvScopes(row.env_scopes),
    wrappedDek: row.wrapped_dek,
    wrapIv: row.wrap_iv,
  };
}

async function recordAudit(
  params: {
    projectId: string;
    actorId: string | null;
    actorName: string;
    actorEmail: string;
    action: string;
    target: string;
    environment?: Environment | null;
    metadata?: string | null;
  },
  executor?: VaultDbTx
): Promise<void> {
  const db = executor ?? (await getDb());
  await db.execute(
    `INSERT INTO audit_logs (id, project_id, actor_id, actor_name, actor_email, action, target, environment, metadata, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      generateId('aud'),
      params.projectId,
      params.actorId,
      params.actorName,
      params.actorEmail,
      params.action,
      params.target,
      params.environment ?? null,
      params.metadata ?? null,
      new Date().toISOString(),
    ]
  );
}

async function createSessionForUser(userId: string): Promise<string> {
  const db = await getDb();
  const rawToken = generateSessionToken();
  const tokenHash = sha256Hex(rawToken);
  const now = new Date();
  const expires = new Date(now.getTime() + 7 * 86_400_000);
  await db.execute('DELETE FROM sessions WHERE expires_at < $1', [now.toISOString()]);
  await db.execute(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at)
     VALUES ($1, $2, $3, $4)`,
    [tokenHash, userId, expires.toISOString(), now.toISOString()]
  );
  return rawToken;
}

async function listDemoPersonas() {
  const db = await getDb();
  const rows = await db.queryAll<{
    id: string;
    email: string;
    name: string;
    title: string;
    avatar_key: string | null;
    role_summary: string;
  }>(
    `SELECT id, email, name, title, avatar_key, role_summary
     FROM users
     WHERE is_demo = 1
     ORDER BY created_at ASC`
  );

  return rows.map((r) => ({
    id: r.id,
    email: r.email,
    name: r.name,
    title: r.title,
    avatarKey: r.avatar_key,
    roleSummary: r.role_summary,
  }));
}

type BulkSecretInput = {
  keyName: string;
  ciphertext: string;
  iv: string;
  noteCiphertext?: string | null;
  noteIv?: string | null;
  valueFingerprint: string;
};

function validateBulkSecretItems(
  items: unknown
): { ok: true; validated: BulkSecretInput[] } | { ok: false; error: string } {
  if (!Array.isArray(items) || items.length === 0 || items.length > 200) {
    return { ok: false, error: 'Provide between 1 and 200 encrypted secrets.' };
  }
  const validated: BulkSecretInput[] = [];
  for (const item of items) {
    const keyName = String((item as Record<string, unknown>)?.keyName ?? '').trim();
    const keyCheck = validateEnvKey(keyName);
    if (!keyCheck.valid) {
      return { ok: false, error: `Invalid key "${keyName}".` };
    }
    const rec = item as Record<string, unknown>;
    if (
      typeof rec?.ciphertext !== 'string' ||
      !rec.ciphertext ||
      typeof rec?.iv !== 'string' ||
      !rec.iv ||
      typeof rec?.valueFingerprint !== 'string' ||
      !rec.valueFingerprint
    ) {
      return { ok: false, error: `Missing ciphertext fields for "${keyName}".` };
    }
    validated.push({
      keyName,
      ciphertext: rec.ciphertext,
      iv: rec.iv,
      noteCiphertext: typeof rec.noteCiphertext === 'string' ? rec.noteCiphertext : null,
      noteIv: typeof rec.noteIv === 'string' ? rec.noteIv : null,
      valueFingerprint: rec.valueFingerprint,
    });
  }
  return { ok: true, validated };
}

async function applyBulkUpsertTransaction(params: {
  projectId: string;
  environment: Environment;
  actorId: string;
  items: BulkSecretInput[];
}): Promise<{ created: number; updated: number; now: string }> {
  const db = await getDb();
  const now = new Date().toISOString();
  let created = 0;
  let updated = 0;

  await db.transaction(async (tx) => {
    for (const item of params.items) {
      const existing = await tx.queryOne<{ id: string; version: number }>(
        `SELECT id, version FROM secrets
         WHERE project_id = $1 AND environment = $2 AND key_name = $3`,
        [params.projectId, params.environment, item.keyName]
      );

      if (existing) {
        const nextVer = Number(existing.version) + 1;
        await tx.execute(
          `UPDATE secrets
           SET ciphertext = $1, iv = $2, note_ciphertext = $3, note_iv = $4,
               value_fingerprint = $5, version = $6, updated_by = $7, updated_at = $8
           WHERE id = $9`,
          [
            item.ciphertext,
            item.iv,
            item.noteCiphertext ?? null,
            item.noteIv ?? null,
            item.valueFingerprint,
            nextVer,
            params.actorId,
            now,
            existing.id,
          ]
        );
        await tx.execute(
          `INSERT INTO secret_versions (id, secret_id, project_id, environment, key_name, version, ciphertext, iv, updated_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [
            generateId('ver'),
            existing.id,
            params.projectId,
            params.environment,
            item.keyName,
            nextVer,
            item.ciphertext,
            item.iv,
            params.actorId,
            now,
          ]
        );
        updated += 1;
      } else {
        const newId = generateId('sec');
        await tx.execute(
          `INSERT INTO secrets (id, project_id, environment, key_name, ciphertext, iv, note_ciphertext, note_iv, value_fingerprint, version, updated_by, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
          [
            newId,
            params.projectId,
            params.environment,
            item.keyName,
            item.ciphertext,
            item.iv,
            item.noteCiphertext ?? null,
            item.noteIv ?? null,
            item.valueFingerprint,
            1,
            params.actorId,
            now,
          ]
        );
        await tx.execute(
          `INSERT INTO secret_versions (id, secret_id, project_id, environment, key_name, version, ciphertext, iv, updated_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [
            generateId('ver'),
            newId,
            params.projectId,
            params.environment,
            item.keyName,
            1,
            item.ciphertext,
            item.iv,
            params.actorId,
            now,
          ]
        );
        created += 1;
      }
    }
  });

  return { created, updated, now };
}

interface CompiledRoute {
  method: string;
  segments: string[];
  handler: RouteHandler;
}

const ROUTES: CompiledRoute[] = [];

function registerRoute(method: string, pattern: string, handler: RouteHandler): void {
  const segments = pattern.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  ROUTES.push({ method: method.toUpperCase(), segments, handler });
}

function matchRoute(
  method: string,
  pathname: string
): { handler: RouteHandler; params: Record<string, string> } | null {
  const normalized = pathname.replace(/^\/(?:\.netlify\/functions\/api|api)(?=\/|$)/, '') || '/';
  const pathSegments = normalized.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  const upperMethod = method.toUpperCase();

  for (const route of ROUTES) {
    if (route.method !== upperMethod) continue;
    if (route.segments.length !== pathSegments.length) continue;

    const params: Record<string, string> = {};
    let matched = true;
    for (let i = 0; i < route.segments.length; i += 1) {
      const expected = route.segments[i];
      const actual = pathSegments[i];
      if (expected.startsWith(':')) {
        params[expected.slice(1)] = decodeURIComponent(actual);
      } else if (expected !== actual) {
        matched = false;
        break;
      }
    }
    if (matched) return { handler: route.handler, params };
  }
  return null;
}

// --- Route Definitions ---

registerRoute('GET', '/health', async () => {
  try {
    const db = await getDb();
    await db.queryOne('SELECT 1 as ok');
    return jsonResponse({ ok: true, service: 'vaultenv', demoEnabled: !isDemoDisabled() });
  } catch (err) {
    console.error('Health check failed:', err);
    return jsonResponse({ ok: false, service: 'vaultenv' }, 503);
  }
});

// --- Authentication Routes ---

registerRoute('GET', '/auth/demo-personas', async () => {
  if (isDemoDisabled()) {
    return jsonResponse({ personas: [], demoEnabled: false });
  }
  const personas = await listDemoPersonas();
  return jsonResponse({ personas, demoEnabled: true });
});

registerRoute('POST', '/auth/demo-session', async ({ body }) => {
  try {
    if (isDemoDisabled()) {
      return jsonResponse(
        { error: 'Demo workspace is disabled in this environment.', code: 'DEMO_DISABLED' },
        403
      );
    }

    const requestedEmail =
      typeof body?.email === 'string' && body.email.trim()
        ? body.email.trim().toLowerCase()
        : 'maya@vaultenv.dev';

    const db = await getDb();
    const row = await db.queryOne<{
      id: string;
      email: string;
      name: string;
      title: string;
      avatar_key: string | null;
      vault_salt: string;
      master_verifier: string;
      is_demo: number;
    }>(
      `SELECT id, email, name, title, avatar_key, vault_salt, master_verifier, is_demo
       FROM users
       WHERE email = $1 AND is_demo = 1`,
      [requestedEmail]
    );

    if (!row) {
      return jsonResponse({ error: 'Demo persona not found.' }, 404);
    }

    const token = await createSessionForUser(row.id);
    const personas = await listDemoPersonas();
    return jsonResponse({
      token,
      user: {
        id: row.id,
        email: row.email,
        name: row.name,
        title: row.title,
        avatarKey: row.avatar_key,
        vaultSalt: row.vault_salt,
        masterVerifier: row.master_verifier,
        isDemo: true,
      },
      demoPersonas: personas,
    });
  } catch (err) {
    console.error('Demo session error:', err);
    return jsonResponse({ error: 'Unable to start workspace session.' }, 500);
  }
});

registerRoute('POST', '/auth/register', async ({ body, ip }) => {
  const limited = checkAuthRateLimit(ip);
  if (limited) return limited;

  try {
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    const password = typeof body?.password === 'string' ? body.password : '';
    const vaultSalt = typeof body?.vaultSalt === 'string' ? body.vaultSalt.trim() : '';
    const masterVerifier =
      typeof body?.masterVerifier === 'string' ? body.masterVerifier.trim() : '';
    const initialProjectWrappedDek =
      typeof body?.initialProjectWrappedDek === 'string'
        ? body.initialProjectWrappedDek.trim()
        : '';
    const initialProjectWrapIv =
      typeof body?.initialProjectWrapIv === 'string' ? body.initialProjectWrapIv.trim() : '';

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return jsonResponse({ error: 'Enter a valid email address.' }, 400);
    }
    if (!name || name.length < 2 || name.length > 80) {
      return jsonResponse({ error: 'Name must be between 2 and 80 characters.' }, 400);
    }
    if (password.length < 8) {
      return jsonResponse({ error: 'Account password must be at least 8 characters.' }, 400);
    }
    if (!vaultSalt || !masterVerifier || !initialProjectWrappedDek || !initialProjectWrapIv) {
      return jsonResponse({ error: 'Client encryption material is required.' }, 400);
    }

    const db = await getDb();
    const exists = await db.queryOne('SELECT id FROM users WHERE email = $1', [email]);
    if (exists) {
      return jsonResponse({ error: 'An account with this email already exists.' }, 409);
    }

    const userId = generateId('usr');
    const now = new Date().toISOString();
    const passwordHash = hashPassword(password);
    const projId = generateId('proj');
    const slug = `${slugify(name.split(' ')[0])}-api-${userId.slice(-4)}`;

    await db.transaction(async (tx) => {
      await tx.execute(
        `INSERT INTO users (id, email, name, title, avatar_key, password_hash, vault_salt, master_verifier, is_demo, role_summary, created_at)
         VALUES ($1, $2, $3, 'Workspace Owner', NULL, $4, $5, $6, 0, 'Owner', $7)`,
        [userId, email, name, passwordHash, vaultSalt, masterVerifier, now]
      );
      await tx.execute(
        `INSERT INTO projects (id, slug, name, description, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          projId,
          slug,
          'Personal API Vault',
          'End-to-end encrypted .env workspace created with your personal master passphrase.',
          userId,
          now,
        ]
      );
      await tx.execute(
        `INSERT INTO project_members (project_id, user_id, role, env_scopes, wrapped_dek, wrap_iv, joined_at)
         VALUES ($1, $2, 'owner', $3, $4, $5, $6)`,
        [projId, userId, JSON.stringify(ENVIRONMENTS), initialProjectWrappedDek, initialProjectWrapIv, now]
      );
      await recordAudit(
        {
          projectId: projId,
          actorId: userId,
          actorName: name,
          actorEmail: email,
          action: 'project.created',
          target: slug,
          metadata: 'Initialized zero-knowledge project vault',
        },
        tx
      );
    });

    const token = await createSessionForUser(userId);
    return jsonResponse(
      {
        token,
        user: {
          id: userId,
          email,
          name,
          title: 'Workspace Owner',
          avatarKey: null,
          vaultSalt,
          masterVerifier,
          isDemo: false,
        },
        demoPersonas: [],
      },
      201
    );
  } catch (err) {
    console.error('Register error:', err);
    return jsonResponse({ error: 'Unable to create account.' }, 500);
  }
});

registerRoute('POST', '/auth/login', async ({ body, ip }) => {
  const limited = checkAuthRateLimit(ip);
  if (limited) return limited;

  try {
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body?.password === 'string' ? body.password : '';

    if (!email || !password) {
      return jsonResponse({ error: 'Email and password are required.' }, 400);
    }

    const db = await getDb();
    const row = await db.queryOne<{
      id: string;
      email: string;
      name: string;
      title: string;
      avatar_key: string | null;
      password_hash: string;
      vault_salt: string;
      master_verifier: string;
      is_demo: number;
    }>(
      `SELECT id, email, name, title, avatar_key, password_hash, vault_salt, master_verifier, is_demo
       FROM users
       WHERE email = $1`,
      [email]
    );

    if (!row || !verifyPassword(password, row.password_hash)) {
      return jsonResponse({ error: 'Invalid email or password.' }, 401);
    }

    const token = await createSessionForUser(row.id);
    const isDemo = Number(row.is_demo) === 1;
    const demoPersonas = isDemo && !isDemoDisabled() ? await listDemoPersonas() : [];
    return jsonResponse({
      token,
      user: {
        id: row.id,
        email: row.email,
        name: row.name,
        title: row.title,
        avatarKey: row.avatar_key,
        vaultSalt: row.vault_salt,
        masterVerifier: row.master_verifier,
        isDemo,
      },
      demoPersonas,
    });
  } catch (err) {
    console.error('Login error:', err);
    return jsonResponse({ error: 'Sign-in failed.' }, 500);
  }
});

registerRoute(
  'POST',
  '/auth/logout',
  withAuth(async ({ req }) => {
    const rawToken = extractBearer(req);
    if (rawToken) {
      const db = await getDb();
      await db.execute('DELETE FROM sessions WHERE token_hash = $1', [sha256Hex(rawToken)]);
    }
    return jsonResponse({ ok: true });
  })
);

registerRoute(
  'GET',
  '/auth/me',
  withAuth(async ({ user }) => {
    const u = user!;
    const demoPersonas = u.isDemo && !isDemoDisabled() ? await listDemoPersonas() : [];
    return jsonResponse({ user: u, demoPersonas });
  })
);

// --- Projects Routes ---

registerRoute(
  'GET',
  '/projects',
  withAuth(async ({ user }) => {
    const db = await getDb();
    const rows = await db.queryAll<{
      id: string;
      slug: string;
      name: string;
      description: string;
      created_at: string;
      role: ProjectRole;
      env_scopes: string;
      wrapped_dek: string;
      wrap_iv: string;
      member_count: number | string;
    }>(
      `SELECT p.id, p.slug, p.name, p.description, p.created_at,
              pm.role, pm.env_scopes, pm.wrapped_dek, pm.wrap_iv,
              (SELECT COUNT(*) FROM project_members pm2 WHERE pm2.project_id = p.id) as member_count
       FROM projects p
       JOIN project_members pm ON pm.project_id = p.id
       WHERE pm.user_id = $1
       ORDER BY p.created_at ASC`,
      [user!.id]
    );

    const projectIds = rows.map((r) => r.id);
    const countsByProj = new Map<string, Record<Environment, number>>();
    for (const id of projectIds) {
      countsByProj.set(id, { development: 0, staging: 0, production: 0 });
    }

    if (projectIds.length > 0) {
      const envRows = await db.queryAll<{
        project_id: string;
        environment: Environment;
        count: number | string;
      }>(
        `SELECT s.project_id, s.environment, COUNT(*) as count
         FROM secrets s
         JOIN project_members pm ON pm.project_id = s.project_id AND pm.user_id = $1
         GROUP BY s.project_id, s.environment`,
        [user!.id]
      );
      for (const er of envRows) {
        const bucket = countsByProj.get(er.project_id);
        if (bucket && isValidEnv(er.environment)) {
          bucket[er.environment] = Number(er.count);
        }
      }
    }

    return jsonResponse({
      projects: rows.map((row) => ({
        id: row.id,
        slug: row.slug,
        name: row.name,
        description: row.description,
        role: row.role,
        envScopes: parseEnvScopes(row.env_scopes),
        wrappedDek: row.wrapped_dek,
        wrapIv: row.wrap_iv,
        memberCount: Number(row.member_count),
        counts: countsByProj.get(row.id) ?? { development: 0, staging: 0, production: 0 },
        createdAt: row.created_at,
      })),
    });
  })
);

registerRoute(
  'POST',
  '/projects',
  withAuth(async ({ user, body }) => {
    try {
      const u = user!;
      const name = typeof body?.name === 'string' ? body.name.trim() : '';
      const description =
        typeof body?.description === 'string' ? body.description.trim().slice(0, 240) : '';
      const wrappedDek = typeof body?.wrappedDek === 'string' ? body.wrappedDek.trim() : '';
      const wrapIv = typeof body?.wrapIv === 'string' ? body.wrapIv.trim() : '';

      if (!name || name.length < 2 || name.length > 64) {
        return jsonResponse({ error: 'Project name must be between 2 and 64 characters.' }, 400);
      }
      if (!wrappedDek || !wrapIv) {
        return jsonResponse({ error: 'Wrapped project encryption key is required.' }, 400);
      }

      const db = await getDb();
      let slug = slugify(name);
      const clash = await db.queryOne('SELECT id FROM projects WHERE slug = $1', [slug]);
      if (clash) {
        slug = `${slug}-${Math.floor(Math.random() * 900 + 100)}`;
      }

      const id = generateId('proj');
      const now = new Date().toISOString();

      await db.transaction(async (tx) => {
        await tx.execute(
          `INSERT INTO projects (id, slug, name, description, created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [id, slug, name, description, u.id, now]
        );
        await tx.execute(
          `INSERT INTO project_members (project_id, user_id, role, env_scopes, wrapped_dek, wrap_iv, joined_at)
           VALUES ($1, $2, 'owner', $3, $4, $5, $6)`,
          [id, u.id, JSON.stringify(ENVIRONMENTS), wrappedDek, wrapIv, now]
        );
        await recordAudit(
          {
            projectId: id,
            actorId: u.id,
            actorName: u.name,
            actorEmail: u.email,
            action: 'project.created',
            target: slug,
            metadata: 'Created encrypted project vault',
          },
          tx
        );
      });

      return jsonResponse(
        {
          project: {
            id,
            slug,
            name,
            description,
            role: 'owner',
            envScopes: ENVIRONMENTS,
            wrappedDek,
            wrapIv,
            memberCount: 1,
            counts: { development: 0, staging: 0, production: 0 },
            createdAt: now,
          },
        },
        201
      );
    } catch (err) {
      console.error('Create project error:', err);
      return jsonResponse({ error: 'Failed to create project.' }, 500);
    }
  })
);

registerRoute(
  'PATCH',
  '/projects/:projectId',
  withAuth(async ({ user, params, body }) => {
    const u = user!;
    const projectId = params.projectId;
    const membership = await getMembership(projectId, u.id);
    if (!membership || (membership.role !== 'owner' && membership.role !== 'admin')) {
      return jsonResponse({ error: 'Only Owners and Admins can update project settings.' }, 403);
    }

    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    const description =
      typeof body?.description === 'string' ? body.description.trim().slice(0, 240) : '';

    if (!name || name.length < 2 || name.length > 64) {
      return jsonResponse({ error: 'Project name must be between 2 and 64 characters.' }, 400);
    }

    const db = await getDb();
    await db.execute('UPDATE projects SET name = $1, description = $2 WHERE id = $3', [
      name,
      description,
      projectId,
    ]);

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'project.updated',
      target: name,
      metadata: 'Updated project name or description',
    });

    return jsonResponse({ ok: true, name, description });
  })
);

registerRoute(
  'DELETE',
  '/projects/:projectId',
  withAuth(async ({ user, params }) => {
    const projectId = params.projectId;
    const membership = await getMembership(projectId, user!.id);
    if (!membership || membership.role !== 'owner') {
      return jsonResponse({ error: 'Only a project Owner can delete this project.' }, 403);
    }

    const db = await getDb();
    const existing = await db.queryOne('SELECT id FROM projects WHERE id = $1', [projectId]);
    if (!existing) {
      return jsonResponse({ error: 'Project not found.' }, 404);
    }

    await db.execute('DELETE FROM projects WHERE id = $1', [projectId]);
    return jsonResponse({ ok: true });
  })
);

// --- Secrets Routes (Zero-Knowledge Ciphertext Only) ---

registerRoute(
  'GET',
  '/projects/:projectId/secrets',
  withAuth(async ({ user, params, url }) => {
    const projectId = params.projectId;
    const envParam = url.searchParams.get('env');

    if (!isValidEnv(envParam)) {
      return jsonResponse({ error: 'Invalid environment specified.' }, 400);
    }

    const membership = await getMembership(projectId, user!.id);
    if (!membership) {
      return jsonResponse(
        { error: 'You do not have access to this project.', code: 'PROJECT_FORBIDDEN' },
        403
      );
    }

    if (!canReadEnvironment(membership.role, membership.envScopes, envParam)) {
      return jsonResponse(
        {
          error: `Your role (${membership.role}) does not include ${envParam} environment access.`,
          code: 'ENV_FORBIDDEN',
        },
        403
      );
    }

    const db = await getDb();
    const rows = await db.queryAll<{
      id: string;
      project_id: string;
      environment: Environment;
      key_name: string;
      ciphertext: string;
      iv: string;
      note_ciphertext: string | null;
      note_iv: string | null;
      value_fingerprint: string;
      version: number;
      updated_at: string;
      updated_by_name: string | null;
    }>(
      `SELECT s.id, s.project_id, s.environment, s.key_name, s.ciphertext, s.iv,
              s.note_ciphertext, s.note_iv, s.value_fingerprint, s.version,
              s.updated_at, u.name as updated_by_name
       FROM secrets s
       LEFT JOIN users u ON u.id = s.updated_by
       WHERE s.project_id = $1 AND s.environment = $2
       ORDER BY s.key_name ASC`,
      [projectId, envParam]
    );

    return jsonResponse({
      secrets: rows.map((r) => ({
        id: r.id,
        projectId: r.project_id,
        environment: r.environment,
        keyName: r.key_name,
        ciphertext: r.ciphertext,
        iv: r.iv,
        noteCiphertext: r.note_ciphertext,
        noteIv: r.note_iv,
        valueFingerprint: r.value_fingerprint,
        version: Number(r.version),
        updatedByName: r.updated_by_name ?? 'Unknown',
        updatedAt: r.updated_at,
      })),
    });
  })
);

registerRoute(
  'GET',
  '/projects/:projectId/secrets/all',
  withAuth(async ({ user, params }) => {
    const projectId = params.projectId;
    const membership = await getMembership(projectId, user!.id);
    if (!membership) {
      return jsonResponse({ error: 'Project access denied.' }, 403);
    }

    const allowedEnvs = ENVIRONMENTS.filter((env) =>
      canReadEnvironment(membership.role, membership.envScopes, env)
    );

    const db = await getDb();
    const byEnv: Record<Environment, unknown[]> = {
      development: [],
      staging: [],
      production: [],
    };

    if (allowedEnvs.length > 0) {
      const rows = await db.queryAll<{
        id: string;
        project_id: string;
        environment: Environment;
        key_name: string;
        ciphertext: string;
        iv: string;
        note_ciphertext: string | null;
        note_iv: string | null;
        value_fingerprint: string;
        version: number;
        updated_at: string;
        updated_by_name: string | null;
      }>(
        `SELECT s.id, s.project_id, s.environment, s.key_name, s.ciphertext, s.iv,
                s.note_ciphertext, s.note_iv, s.value_fingerprint, s.version,
                s.updated_at, u.name as updated_by_name
         FROM secrets s
         LEFT JOIN users u ON u.id = s.updated_by
         WHERE s.project_id = $1
         ORDER BY s.key_name ASC`,
        [projectId]
      );

      const allowedSet = new Set(allowedEnvs);
      for (const r of rows) {
        if (!allowedSet.has(r.environment)) continue;
        byEnv[r.environment].push({
          id: r.id,
          projectId: r.project_id,
          environment: r.environment,
          keyName: r.key_name,
          ciphertext: r.ciphertext,
          iv: r.iv,
          noteCiphertext: r.note_ciphertext,
          noteIv: r.note_iv,
          valueFingerprint: r.value_fingerprint,
          version: Number(r.version),
          updatedByName: r.updated_by_name ?? 'Unknown',
          updatedAt: r.updated_at,
        });
      }
    }

    return jsonResponse({ allowedEnvs, byEnv });
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/secrets',
  withAuth(async ({ user, params, body }) => {
    try {
      const u = user!;
      const projectId = params.projectId;
      const { environment, keyName, ciphertext, iv, noteCiphertext, noteIv, valueFingerprint } =
        body ?? {};

      if (!isValidEnv(environment)) {
        return jsonResponse({ error: 'Invalid environment.' }, 400);
      }
      const keyCheck = validateEnvKey(String(keyName ?? ''));
      if (!keyCheck.valid) {
        return jsonResponse({ error: keyCheck.error || 'Invalid variable key.' }, 400);
      }
      if (
        typeof ciphertext !== 'string' ||
        !ciphertext ||
        typeof iv !== 'string' ||
        !iv ||
        typeof valueFingerprint !== 'string' ||
        !valueFingerprint
      ) {
        return jsonResponse(
          { error: 'Encrypted ciphertext, IV, and fingerprint are required.' },
          400
        );
      }

      const membership = await getMembership(projectId, u.id);
      if (!membership || !canWriteEnvironment(membership.role, membership.envScopes, environment)) {
        return jsonResponse(
          {
            error: `Write permission denied for ${environment} environment.`,
            code: 'ENV_WRITE_FORBIDDEN',
          },
          403
        );
      }

      const db = await getDb();
      const now = new Date().toISOString();
      const normalizedKey = String(keyName).trim();

      let secretId = '';
      let nextVersion = 1;
      let action = 'secret.created';
      let existed = false;

      await db.transaction(async (tx) => {
        const existing = await tx.queryOne<{ id: string; version: number }>(
          `SELECT id, version FROM secrets
           WHERE project_id = $1 AND environment = $2 AND key_name = $3`,
          [projectId, environment, normalizedKey]
        );

        if (existing) {
          existed = true;
          secretId = existing.id;
          nextVersion = Number(existing.version) + 1;
          action = 'secret.updated';
          await tx.execute(
            `UPDATE secrets
             SET ciphertext = $1, iv = $2, note_ciphertext = $3, note_iv = $4,
                 value_fingerprint = $5, version = $6, updated_by = $7, updated_at = $8
             WHERE id = $9`,
            [
              ciphertext,
              iv,
              typeof noteCiphertext === 'string' ? noteCiphertext : null,
              typeof noteIv === 'string' ? noteIv : null,
              valueFingerprint,
              nextVersion,
              u.id,
              now,
              secretId,
            ]
          );
        } else {
          secretId = generateId('sec');
          await tx.execute(
            `INSERT INTO secrets (id, project_id, environment, key_name, ciphertext, iv, note_ciphertext, note_iv, value_fingerprint, version, updated_by, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
            [
              secretId,
              projectId,
              environment,
              normalizedKey,
              ciphertext,
              iv,
              typeof noteCiphertext === 'string' ? noteCiphertext : null,
              typeof noteIv === 'string' ? noteIv : null,
              valueFingerprint,
              nextVersion,
              u.id,
              now,
            ]
          );
        }

        await tx.execute(
          `INSERT INTO secret_versions (id, secret_id, project_id, environment, key_name, version, ciphertext, iv, updated_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [
            generateId('ver'),
            secretId,
            projectId,
            environment,
            normalizedKey,
            nextVersion,
            ciphertext,
            iv,
            u.id,
            now,
          ]
        );

        await recordAudit(
          {
            projectId,
            actorId: u.id,
            actorName: u.name,
            actorEmail: u.email,
            action,
            target: normalizedKey,
            environment,
            metadata: `Stored AES-256-GCM payload (v${nextVersion})`,
          },
          tx
        );
      });

      return jsonResponse(
        {
          secret: {
            id: secretId,
            projectId,
            environment,
            keyName: normalizedKey,
            ciphertext,
            iv,
            noteCiphertext: typeof noteCiphertext === 'string' ? noteCiphertext : null,
            noteIv: typeof noteIv === 'string' ? noteIv : null,
            valueFingerprint,
            version: nextVersion,
            updatedByName: u.name,
            updatedAt: now,
          },
        },
        existed ? 200 : 201
      );
    } catch (err) {
      console.error('Upsert secret error:', err);
      return jsonResponse({ error: 'Failed to save encrypted secret.' }, 500);
    }
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/secrets/bulk',
  withAuth(async ({ user, params, body }) => {
    try {
      const u = user!;
      const projectId = params.projectId;
      const { environment, items, reason } = body ?? {};

      if (!isValidEnv(environment)) {
        return jsonResponse({ error: 'Invalid target environment.' }, 400);
      }

      const membership = await getMembership(projectId, u.id);
      if (!membership || !canWriteEnvironment(membership.role, membership.envScopes, environment)) {
        return jsonResponse(
          {
            error: `Write permission denied for ${environment} environment.`,
            code: 'ENV_WRITE_FORBIDDEN',
          },
          403
        );
      }

      const check = validateBulkSecretItems(items);
      if (!check.ok) {
        return jsonResponse({ error: check.error }, 400);
      }

      const { created, updated } = await applyBulkUpsertTransaction({
        projectId,
        environment,
        actorId: u.id,
        items: check.validated,
      });

      await recordAudit({
        projectId,
        actorId: u.id,
        actorName: u.name,
        actorEmail: u.email,
        action: reason === 'env_diff_sync' ? 'secret.synced' : 'secret.bulk_import',
        target: `${created + updated} keys`,
        environment,
        metadata: `${created} created, ${updated} updated (AES-256-GCM)`,
      });

      return jsonResponse({ created, updated });
    } catch (err) {
      console.error('Bulk upsert error:', err);
      return jsonResponse({ error: 'Bulk secret import failed.' }, 500);
    }
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/secrets/bulk-delete',
  withAuth(async ({ user, params, body }) => {
    try {
      const u = user!;
      const projectId = params.projectId;
      const { environment, secretIds } = body ?? {};

      if (!isValidEnv(environment)) {
        return jsonResponse({ error: 'Invalid target environment.' }, 400);
      }
      if (!Array.isArray(secretIds) || secretIds.length === 0 || secretIds.length > 200) {
        return jsonResponse({ error: 'Provide between 1 and 200 secret IDs to delete.' }, 400);
      }

      const membership = await getMembership(projectId, u.id);
      if (!membership || !canWriteEnvironment(membership.role, membership.envScopes, environment)) {
        return jsonResponse(
          { error: `Write permission denied for ${environment} environment.` },
          403
        );
      }

      const cleanIds = Array.from(
        new Set(secretIds.map((id: unknown) => String(id ?? '').trim()).filter(Boolean))
      );
      if (cleanIds.length === 0) {
        return jsonResponse({ error: 'No valid secret IDs provided.' }, 400);
      }

      const db = await getDb();
      const deletedKeys: string[] = [];

      await db.transaction(async (tx) => {
        for (const id of cleanIds) {
          const row = await tx.queryOne<{ id: string; key_name: string }>(
            'SELECT id, key_name FROM secrets WHERE id = $1 AND project_id = $2 AND environment = $3',
            [id, projectId, environment]
          );
          if (!row) continue;
          await tx.execute(
            'DELETE FROM secrets WHERE id = $1 AND project_id = $2 AND environment = $3',
            [id, projectId, environment]
          );
          deletedKeys.push(row.key_name);
        }
      });

      if (deletedKeys.length > 0) {
        await recordAudit({
          projectId,
          actorId: u.id,
          actorName: u.name,
          actorEmail: u.email,
          action: 'secret.bulk_delete',
          target: `${deletedKeys.length} keys`,
          environment,
          metadata: `Removed: ${deletedKeys.slice(0, 6).join(', ')}${deletedKeys.length > 6 ? ` (+${deletedKeys.length - 6} more)` : ''}`,
        });
      }

      return jsonResponse({ deleted: deletedKeys.length });
    } catch (err) {
      console.error('Bulk delete error:', err);
      return jsonResponse({ error: 'Bulk secret deletion failed.' }, 500);
    }
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/secrets/:secretId/rename',
  withAuth(async ({ user, params, body }) => {
    try {
      const u = user!;
      const projectId = params.projectId;
      const secretId = params.secretId;
      const newKeyName = String(body?.newKeyName ?? '').trim();

      const keyCheck = validateEnvKey(newKeyName);
      if (!keyCheck.valid) {
        return jsonResponse({ error: keyCheck.error || 'Invalid target variable key.' }, 400);
      }

      const db = await getDb();
      const row = await db.queryOne<{ id: string; environment: Environment; key_name: string }>(
        'SELECT id, environment, key_name FROM secrets WHERE id = $1 AND project_id = $2',
        [secretId, projectId]
      );

      if (!row) {
        return jsonResponse({ error: 'Secret not found.' }, 404);
      }

      const membership = await getMembership(projectId, u.id);
      if (!membership || !canWriteEnvironment(membership.role, membership.envScopes, row.environment)) {
        return jsonResponse(
          { error: 'Permission denied for renaming secrets in this environment.' },
          403
        );
      }

      if (row.key_name === newKeyName) {
        return jsonResponse({ ok: true, keyName: newKeyName });
      }

      const clash = await db.queryOne(
        'SELECT id FROM secrets WHERE project_id = $1 AND environment = $2 AND key_name = $3 AND id != $4',
        [projectId, row.environment, newKeyName, secretId]
      );
      if (clash) {
        return jsonResponse(
          { error: `Key "${newKeyName}" already exists in ${row.environment}.` },
          409
        );
      }

      const now = new Date().toISOString();
      await db.transaction(async (tx) => {
        await tx.execute(
          'UPDATE secrets SET key_name = $1, updated_by = $2, updated_at = $3 WHERE id = $4',
          [newKeyName, u.id, now, secretId]
        );
        await tx.execute('UPDATE secret_versions SET key_name = $1 WHERE secret_id = $2', [
          newKeyName,
          secretId,
        ]);
      });

      await recordAudit({
        projectId,
        actorId: u.id,
        actorName: u.name,
        actorEmail: u.email,
        action: 'secret.renamed',
        target: newKeyName,
        environment: row.environment,
        metadata: `Renamed from ${row.key_name}`,
      });

      return jsonResponse({ ok: true, keyName: newKeyName });
    } catch (err) {
      console.error('Rename secret error:', err);
      return jsonResponse({ error: 'Failed to rename secret.' }, 500);
    }
  })
);

registerRoute(
  'DELETE',
  '/projects/:projectId/secrets/:secretId',
  withAuth(async ({ user, params }) => {
    const u = user!;
    const projectId = params.projectId;
    const secretId = params.secretId;

    const db = await getDb();
    const row = await db.queryOne<{ id: string; environment: Environment; key_name: string }>(
      'SELECT id, environment, key_name FROM secrets WHERE id = $1 AND project_id = $2',
      [secretId, projectId]
    );

    if (!row) {
      return jsonResponse({ error: 'Secret not found.' }, 404);
    }

    const membership = await getMembership(projectId, u.id);
    if (!membership || !canWriteEnvironment(membership.role, membership.envScopes, row.environment)) {
      return jsonResponse(
        { error: 'Permission denied for deleting secrets in this environment.' },
        403
      );
    }

    await db.execute('DELETE FROM secrets WHERE id = $1', [secretId]);

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'secret.deleted',
      target: row.key_name,
      environment: row.environment,
      metadata: 'Permanently removed ciphertext record',
    });

    return jsonResponse({ ok: true });
  })
);

registerRoute(
  'GET',
  '/projects/:projectId/secrets/:secretId/versions',
  withAuth(async ({ user, params }) => {
    const projectId = params.projectId;
    const secretId = params.secretId;

    const db = await getDb();
    const secret = await db.queryOne<{ environment: Environment }>(
      'SELECT environment FROM secrets WHERE id = $1 AND project_id = $2',
      [secretId, projectId]
    );

    if (!secret) {
      return jsonResponse({ error: 'Secret not found.' }, 404);
    }

    const membership = await getMembership(projectId, user!.id);
    if (!membership || !canReadEnvironment(membership.role, membership.envScopes, secret.environment)) {
      return jsonResponse({ error: 'Access denied for this environment.' }, 403);
    }

    const rows = await db.queryAll<{
      id: string;
      secret_id: string;
      version: number;
      ciphertext: string;
      iv: string;
      created_at: string;
      updated_by_name: string | null;
    }>(
      `SELECT sv.id, sv.secret_id, sv.version, sv.ciphertext, sv.iv, sv.created_at, u.name as updated_by_name
       FROM secret_versions sv
       LEFT JOIN users u ON u.id = sv.updated_by
       WHERE sv.secret_id = $1
       ORDER BY sv.version DESC`,
      [secretId]
    );

    return jsonResponse({
      versions: rows.map((r) => ({
        id: r.id,
        secretId: r.secret_id,
        version: Number(r.version),
        ciphertext: r.ciphertext,
        iv: r.iv,
        updatedByName: r.updated_by_name ?? 'Unknown',
        createdAt: r.created_at,
      })),
    });
  })
);

// --- Team & RBAC Routes ---

registerRoute(
  'GET',
  '/projects/:projectId/members',
  withAuth(async ({ user, params }) => {
    const projectId = params.projectId;
    const membership = await getMembership(projectId, user!.id);
    if (!membership) {
      return jsonResponse({ error: 'Project access denied.' }, 403);
    }

    const db = await getDb();
    const rows = await db.queryAll<{
      user_id: string;
      role: ProjectRole;
      env_scopes: string;
      joined_at: string;
      email: string;
      name: string;
      title: string;
      avatar_key: string | null;
    }>(
      `SELECT pm.user_id, pm.role, pm.env_scopes, pm.joined_at,
              u.email, u.name, u.title, u.avatar_key
       FROM project_members pm
       JOIN users u ON u.id = pm.user_id
       WHERE pm.project_id = $1
       ORDER BY pm.joined_at ASC`,
      [projectId]
    );

    return jsonResponse({
      members: rows.map((r) => ({
        userId: r.user_id,
        email: r.email,
        name: r.name,
        title: r.title,
        avatarKey: r.avatar_key,
        role: r.role,
        envScopes: parseEnvScopes(r.env_scopes),
        joinedAt: r.joined_at,
      })),
    });
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/members',
  withAuth(async ({ user, params, body }) => {
    try {
      const u = user!;
      const projectId = params.projectId;
      const membership = await getMembership(projectId, u.id);

      if (!membership || !canManageMembers(membership.role)) {
        return jsonResponse({ error: 'Only project Owners and Admins can invite members.' }, 403);
      }

      const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
      const name = typeof body?.name === 'string' ? body.name.trim() : '';
      const role = body?.role;
      const envScopesInput = Array.isArray(body?.envScopes) ? body.envScopes : null;

      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return jsonResponse({ error: 'Enter a valid team member email address.' }, 400);
      }
      if (!isValidRole(role)) {
        return jsonResponse({ error: 'Invalid role selected.' }, 400);
      }
      if (role === 'owner' && membership.role !== 'owner') {
        return jsonResponse({ error: 'Only an Owner can assign the Owner role.' }, 403);
      }

      const envScopes: Environment[] =
        role === 'owner'
          ? [...ENVIRONMENTS]
          : envScopesInput
            ? envScopesInput.filter((e: unknown): e is Environment => isValidEnv(e))
            : defaultEnvScopesForRole(role);

      if (envScopes.length === 0) {
        return jsonResponse({ error: 'Assign at least one environment scope.' }, 400);
      }

      const db = await getDb();
      let targetUser = await db.queryOne<{
        id: string;
        email: string;
        name: string;
        title: string;
        avatar_key: string | null;
      }>('SELECT id, email, name, title, avatar_key FROM users WHERE email = $1', [email]);

      const now = new Date().toISOString();
      if (!targetUser) {
        const displayName =
          name ||
          email
            .split('@')[0]
            .replace(/[._-]+/g, ' ')
            .replace(/\b\w/g, (c: string) => c.toUpperCase());
        const newUserId = generateId('usr');
        await db.execute(
          `INSERT INTO users (id, email, name, title, avatar_key, password_hash, vault_salt, master_verifier, is_demo, role_summary, created_at)
           VALUES ($1, $2, $3, 'Team Member', NULL, 'invited:pending:claim', $4, 'pending', 0, '', $5)`,
          [newUserId, email, displayName, generateId('salt'), now]
        );
        targetUser = {
          id: newUserId,
          email,
          name: displayName,
          title: 'Team Member',
          avatar_key: null,
        };
      }

      const existingMember = await db.queryOne(
        'SELECT user_id FROM project_members WHERE project_id = $1 AND user_id = $2',
        [projectId, targetUser.id]
      );
      if (existingMember) {
        return jsonResponse({ error: 'This user is already a member of the project.' }, 409);
      }

      const wrappedDek =
        typeof body?.wrappedDek === 'string' && body.wrappedDek
          ? body.wrappedDek
          : membership.wrappedDek;
      const wrapIv =
        typeof body?.wrapIv === 'string' && body.wrapIv ? body.wrapIv : membership.wrapIv;

      await db.execute(
        `INSERT INTO project_members (project_id, user_id, role, env_scopes, wrapped_dek, wrap_iv, joined_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [projectId, targetUser.id, role, JSON.stringify(envScopes), wrappedDek, wrapIv, now]
      );

      await recordAudit({
        projectId,
        actorId: u.id,
        actorName: u.name,
        actorEmail: u.email,
        action: 'member.invited',
        target: targetUser.email,
        metadata: `Assigned ${role} (${envScopes.join(', ')})`,
      });

      return jsonResponse(
        {
          member: {
            userId: targetUser.id,
            email: targetUser.email,
            name: targetUser.name,
            title: targetUser.title,
            avatarKey: targetUser.avatar_key,
            role,
            envScopes,
            joinedAt: now,
          },
        },
        201
      );
    } catch (err) {
      console.error('Invite member error:', err);
      return jsonResponse({ error: 'Failed to invite team member.' }, 500);
    }
  })
);

registerRoute(
  'PATCH',
  '/projects/:projectId/members/:userId',
  withAuth(async ({ user, params, body }) => {
    const u = user!;
    const projectId = params.projectId;
    const targetUserId = params.userId;

    const membership = await getMembership(projectId, u.id);
    if (!membership || !canManageMembers(membership.role)) {
      return jsonResponse({ error: 'Only project Owners and Admins can update roles.' }, 403);
    }

    const role = body?.role;
    const envScopesRaw = body?.envScopes;
    if (!isValidRole(role)) {
      return jsonResponse({ error: 'Invalid role.' }, 400);
    }
    if (role === 'owner' && membership.role !== 'owner') {
      return jsonResponse({ error: 'Only an Owner can promote another Owner.' }, 403);
    }

    const envScopes: Environment[] =
      role === 'owner'
        ? [...ENVIRONMENTS]
        : Array.isArray(envScopesRaw)
          ? envScopesRaw.filter((e: unknown): e is Environment => isValidEnv(e))
          : defaultEnvScopesForRole(role);

    if (envScopes.length === 0) {
      return jsonResponse({ error: 'At least one environment scope is required.' }, 400);
    }

    const db = await getDb();
    const targetRow = await db.queryOne<{ role: ProjectRole; email: string }>(
      `SELECT pm.role, u.email
       FROM project_members pm
       JOIN users u ON u.id = pm.user_id
       WHERE pm.project_id = $1 AND pm.user_id = $2`,
      [projectId, targetUserId]
    );

    if (!targetRow) {
      return jsonResponse({ error: 'Member not found.' }, 404);
    }

    if (targetRow.role === 'owner' && role !== 'owner') {
      const owners = await db.queryOne<{ count: number | string }>(
        "SELECT COUNT(*) as count FROM project_members WHERE project_id = $1 AND role = 'owner'",
        [projectId]
      );
      if (Number(owners?.count ?? 0) <= 1) {
        return jsonResponse({ error: 'Cannot demote the only Owner of this project.' }, 400);
      }
    }

    await db.execute(
      `UPDATE project_members
       SET role = $1, env_scopes = $2
       WHERE project_id = $3 AND user_id = $4`,
      [role, JSON.stringify(envScopes), projectId, targetUserId]
    );

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'member.role_updated',
      target: targetRow.email,
      metadata: `Updated to ${role} (${envScopes.join(', ')})`,
    });

    return jsonResponse({ ok: true, role, envScopes });
  })
);

registerRoute(
  'DELETE',
  '/projects/:projectId/members/:userId',
  withAuth(async ({ user, params }) => {
    const u = user!;
    const projectId = params.projectId;
    const targetUserId = params.userId;

    const membership = await getMembership(projectId, u.id);
    if (!membership || !canManageMembers(membership.role)) {
      return jsonResponse({ error: 'Only Owners and Admins can remove team members.' }, 403);
    }

    const db = await getDb();
    const targetRow = await db.queryOne<{ role: ProjectRole; email: string }>(
      `SELECT pm.role, u.email
       FROM project_members pm
       JOIN users u ON u.id = pm.user_id
       WHERE pm.project_id = $1 AND pm.user_id = $2`,
      [projectId, targetUserId]
    );

    if (!targetRow) {
      return jsonResponse({ error: 'Member not found.' }, 404);
    }
    if (targetRow.role === 'owner') {
      const owners = await db.queryOne<{ count: number | string }>(
        "SELECT COUNT(*) as count FROM project_members WHERE project_id = $1 AND role = 'owner'",
        [projectId]
      );
      if (Number(owners?.count ?? 0) <= 1) {
        return jsonResponse({ error: 'Cannot remove the only Owner of this project.' }, 400);
      }
    }

    await db.execute('DELETE FROM project_members WHERE project_id = $1 AND user_id = $2', [
      projectId,
      targetUserId,
    ]);

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'member.removed',
      target: targetRow.email,
      metadata: 'Revoked project vault access',
    });

    return jsonResponse({ ok: true });
  })
);

// --- CLI Tokens & Audit Log Routes ---

registerRoute(
  'GET',
  '/projects/:projectId/cli-tokens',
  withAuth(async ({ user, params }) => {
    const projectId = params.projectId;
    const membership = await getMembership(projectId, user!.id);
    if (!membership) {
      return jsonResponse({ error: 'Project access denied.' }, 403);
    }

    const db = await getDb();
    const rows = await db.queryAll<{
      id: string;
      project_id: string;
      environment: Environment;
      name: string;
      token_prefix: string;
      scope: CliTokenScope;
      last_used_at: string | null;
      expires_at: string | null;
      revoked_at: string | null;
      created_at: string;
      created_by_name: string | null;
    }>(
      `SELECT t.id, t.project_id, t.environment, t.name, t.token_prefix, t.scope,
              t.last_used_at, t.expires_at, t.revoked_at, t.created_at,
              u.name as created_by_name
       FROM cli_tokens t
       LEFT JOIN users u ON u.id = t.created_by
       WHERE t.project_id = $1
       ORDER BY t.created_at DESC`,
      [projectId]
    );

    return jsonResponse({
      tokens: rows
        .filter((r) => canReadEnvironment(membership.role, membership.envScopes, r.environment))
        .map((r) => ({
          id: r.id,
          projectId: r.project_id,
          environment: r.environment,
          name: r.name,
          tokenPrefix: r.token_prefix,
          scope: r.scope,
          createdByName: r.created_by_name ?? 'Unknown',
          lastUsedAt: r.last_used_at,
          expiresAt: r.expires_at,
          revokedAt: r.revoked_at,
          createdAt: r.created_at,
        })),
    });
  })
);

registerRoute(
  'POST',
  '/projects/:projectId/cli-tokens',
  withAuth(async ({ user, params, body }) => {
    const u = user!;
    const projectId = params.projectId;
    const { name, environment, scope, expiresInDays } = body ?? {};

    const cleanName = typeof name === 'string' ? name.trim() : '';
    if (!cleanName || cleanName.length < 2 || cleanName.length > 64) {
      return jsonResponse({ error: 'Token name must be between 2 and 64 characters.' }, 400);
    }
    if (!isValidEnv(environment)) {
      return jsonResponse({ error: 'Invalid environment selected.' }, 400);
    }
    const cleanScope: CliTokenScope =
      typeof scope === 'string' && VALID_SCOPES.has(scope as CliTokenScope)
        ? (scope as CliTokenScope)
        : 'read';

    const membership = await getMembership(projectId, u.id);
    if (!membership || !canManageCliTokens(membership.role, membership.envScopes, environment)) {
      return jsonResponse(
        { error: `You do not have permission to create CLI tokens for ${environment}.` },
        403
      );
    }

    const ttlDays =
      typeof expiresInDays === 'number' && Number.isFinite(expiresInDays) && expiresInDays > 0
        ? Math.min(365, Math.floor(expiresInDays))
        : 30;

    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlDays * 86_400_000).toISOString();
    const { rawToken, prefix, hash } = generateCliToken();
    const id = generateId('tok');

    const db = await getDb();
    await db.execute(
      `INSERT INTO cli_tokens (id, project_id, environment, name, token_prefix, token_hash, scope, created_by, last_used_at, expires_at, revoked_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, NULL, $10)`,
      [id, projectId, environment, cleanName, prefix, hash, cleanScope, u.id, expiresAt, now.toISOString()]
    );

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'token.created',
      target: cleanName,
      environment,
      metadata: `Issued ${cleanScope} CLI sync token (${ttlDays}d TTL)`,
    });

    return jsonResponse(
      {
        rawToken,
        token: {
          id,
          projectId,
          environment,
          name: cleanName,
          tokenPrefix: prefix,
          scope: cleanScope,
          createdByName: u.name,
          lastUsedAt: null,
          expiresAt,
          revokedAt: null,
          createdAt: now.toISOString(),
        },
      },
      201
    );
  })
);

registerRoute(
  'DELETE',
  '/projects/:projectId/cli-tokens/:tokenId',
  withAuth(async ({ user, params }) => {
    const u = user!;
    const projectId = params.projectId;
    const tokenId = params.tokenId;

    const db = await getDb();
    const row = await db.queryOne<{ id: string; name: string; environment: Environment }>(
      'SELECT id, name, environment FROM cli_tokens WHERE id = $1 AND project_id = $2',
      [tokenId, projectId]
    );

    if (!row) {
      return jsonResponse({ error: 'CLI token not found.' }, 404);
    }

    const membership = await getMembership(projectId, u.id);
    if (!membership || !canManageCliTokens(membership.role, membership.envScopes, row.environment)) {
      return jsonResponse({ error: 'Permission denied for revoking this CLI token.' }, 403);
    }

    const now = new Date().toISOString();
    await db.execute('UPDATE cli_tokens SET revoked_at = $1 WHERE id = $2', [now, tokenId]);

    await recordAudit({
      projectId,
      actorId: u.id,
      actorName: u.name,
      actorEmail: u.email,
      action: 'token.revoked',
      target: row.name,
      environment: row.environment,
      metadata: 'Token immediately invalidated',
    });

    return jsonResponse({ ok: true, revokedAt: now });
  })
);

registerRoute(
  'GET',
  '/projects/:projectId/audit',
  withAuth(async ({ user, params, url }) => {
    const projectId = params.projectId;
    const membership = await getMembership(projectId, user!.id);
    if (!membership) {
      return jsonResponse({ error: 'Project access denied.' }, 403);
    }

    const envFilter = (url.searchParams.get('env') ?? '').trim();
    const categoryFilter = (url.searchParams.get('category') ?? '').trim();
    const queryFilter = (url.searchParams.get('q') ?? '').trim().toLowerCase();
    const rawLimit = Number(url.searchParams.get('limit') ?? 50);
    const rawOffset = Number(url.searchParams.get('offset') ?? 0);
    const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, Math.floor(rawLimit))) : 50;
    const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;

    const conditions = ['project_id = $1'];
    const sqlParams: Array<string | number> = [projectId];

    const pushParam = (val: string | number) => {
      sqlParams.push(val);
      return `$${sqlParams.length}`;
    };

    if (isValidEnv(envFilter)) {
      conditions.push(`environment = ${pushParam(envFilter)}`);
    }
    if (categoryFilter && /^[a-z]+$/.test(categoryFilter)) {
      conditions.push(`action LIKE ${pushParam(`${categoryFilter}.%`)}`);
    }
    if (queryFilter) {
      const pattern = `%${queryFilter}%`;
      const p1 = pushParam(pattern);
      const p2 = pushParam(pattern);
      const p3 = pushParam(pattern);
      const p4 = pushParam(pattern);
      conditions.push(
        `(LOWER(actor_name) LIKE ${p1} OR LOWER(target) LIKE ${p2} OR LOWER(action) LIKE ${p3} OR LOWER(COALESCE(metadata, '')) LIKE ${p4})`
      );
    }

    const whereSql = conditions.join(' AND ');
    const db = await getDb();
    const totalRow = await db.queryOne<{ total: number | string }>(
      `SELECT COUNT(*) as total FROM audit_logs WHERE ${whereSql}`,
      sqlParams
    );
    const total = Number(totalRow?.total ?? 0);

    const limitParam = `$${sqlParams.length + 1}`;
    const offsetParam = `$${sqlParams.length + 2}`;
    const rows = await db.queryAll<{
      id: string;
      project_id: string;
      actor_name: string;
      actor_email: string;
      action: string;
      target: string;
      environment: Environment | null;
      metadata: string | null;
      created_at: string;
    }>(
      `SELECT id, project_id, actor_name, actor_email, action, target, environment, metadata, created_at
       FROM audit_logs
       WHERE ${whereSql}
       ORDER BY created_at DESC
       LIMIT ${limitParam} OFFSET ${offsetParam}`,
      [...sqlParams, limit, offset]
    );

    return jsonResponse({
      logs: rows.map((r) => ({
        id: r.id,
        projectId: r.project_id,
        actorName: r.actor_name,
        actorEmail: r.actor_email,
        action: r.action,
        target: r.target,
        environment: r.environment,
        metadata: r.metadata,
        createdAt: r.created_at,
      })),
      total,
      hasMore: offset + rows.length < total,
    });
  })
);

// --- REAL One-Command CLI Sync API (/api/v1/cli/*) ---

registerRoute('GET', '/v1/cli/pull', async ({ req, url }) => {
  try {
    const rawToken = extractBearer(req);
    if (!rawToken || !rawToken.startsWith('vlt_tok_')) {
      return jsonResponse({ error: 'Missing or malformed VaultEnv CLI Bearer token.' }, 401);
    }

    const db = await getDb();
    const tokenHash = sha256Hex(rawToken);
    const tokenRow = await db.queryOne<{
      id: string;
      project_id: string;
      environment: Environment;
      name: string;
      scope: CliTokenScope;
      expires_at: string | null;
      revoked_at: string | null;
      project_slug: string;
      project_name: string;
      creator_id: string | null;
      creator_name: string | null;
      creator_email: string | null;
    }>(
      `SELECT t.id, t.project_id, t.environment, t.name, t.scope, t.expires_at, t.revoked_at,
              p.slug as project_slug, p.name as project_name,
              u.id as creator_id, u.name as creator_name, u.email as creator_email
       FROM cli_tokens t
       JOIN projects p ON p.id = t.project_id
       LEFT JOIN users u ON u.id = t.created_by
       WHERE t.token_hash = $1`,
      [tokenHash]
    );

    if (!tokenRow) {
      return jsonResponse({ error: 'Invalid CLI token.' }, 401);
    }
    if (tokenRow.revoked_at) {
      return jsonResponse({ error: 'This CLI token has been revoked.' }, 401);
    }
    if (tokenRow.expires_at && new Date(tokenRow.expires_at).getTime() < Date.now()) {
      return jsonResponse({ error: 'This CLI token has expired.' }, 401);
    }

    const requestedProject = (url.searchParams.get('project') ?? '').trim();
    const requestedEnv = (url.searchParams.get('env') ?? '').trim();

    if (requestedProject && requestedProject !== tokenRow.project_slug) {
      return jsonResponse({ error: 'Token is not scoped to the requested project.' }, 403);
    }
    if (requestedEnv && requestedEnv !== tokenRow.environment) {
      return jsonResponse({ error: 'Token is not scoped to the requested environment.' }, 403);
    }

    const secretRows = await db.queryAll<{
      key_name: string;
      ciphertext: string;
      iv: string;
      version: number;
      updated_at: string;
    }>(
      `SELECT key_name, ciphertext, iv, version, updated_at
       FROM secrets
       WHERE project_id = $1 AND environment = $2
       ORDER BY key_name ASC`,
      [tokenRow.project_id, tokenRow.environment]
    );

    const now = new Date().toISOString();
    await db.execute('UPDATE cli_tokens SET last_used_at = $1 WHERE id = $2', [now, tokenRow.id]);

    await recordAudit({
      projectId: tokenRow.project_id,
      actorId: tokenRow.creator_id,
      actorName: `CLI (${tokenRow.name})`,
      actorEmail: tokenRow.creator_email ?? 'cli@vaultenv.dev',
      action: 'cli.pull',
      target: tokenRow.name,
      environment: tokenRow.environment,
      metadata: `Delivered ${secretRows.length} AES-256-GCM encrypted records`,
    });

    return jsonResponse({
      protocol: 'vaultenv-e2ee-v1',
      cipher: 'AES-256-GCM',
      project: tokenRow.project_slug,
      projectName: tokenRow.project_name,
      environment: tokenRow.environment,
      pulledAt: now,
      secrets: secretRows.map((r) => ({
        key: r.key_name,
        ciphertext: r.ciphertext,
        iv: r.iv,
        version: Number(r.version),
        updatedAt: r.updated_at,
      })),
    });
  } catch (err) {
    console.error('CLI pull error:', err);
    return jsonResponse({ error: 'CLI pull failed.' }, 500);
  }
});

registerRoute('POST', '/v1/cli/push', async ({ req, body }) => {
  try {
    const rawToken = extractBearer(req);
    if (!rawToken || !rawToken.startsWith('vlt_tok_')) {
      return jsonResponse({ error: 'Missing or malformed VaultEnv CLI Bearer token.' }, 401);
    }

    const db = await getDb();
    const tokenHash = sha256Hex(rawToken);
    const tokenRow = await db.queryOne<{
      id: string;
      project_id: string;
      environment: Environment;
      name: string;
      scope: CliTokenScope;
      expires_at: string | null;
      revoked_at: string | null;
      project_slug: string;
      creator_id: string | null;
      creator_email: string | null;
    }>(
      `SELECT t.id, t.project_id, t.environment, t.name, t.scope, t.expires_at, t.revoked_at,
              p.slug as project_slug,
              u.id as creator_id, u.email as creator_email
       FROM cli_tokens t
       JOIN projects p ON p.id = t.project_id
       LEFT JOIN users u ON u.id = t.created_by
       WHERE t.token_hash = $1`,
      [tokenHash]
    );

    if (!tokenRow) {
      return jsonResponse({ error: 'Invalid CLI token.' }, 401);
    }
    if (tokenRow.revoked_at) {
      return jsonResponse({ error: 'This CLI token has been revoked.' }, 401);
    }
    if (tokenRow.expires_at && new Date(tokenRow.expires_at).getTime() < Date.now()) {
      return jsonResponse({ error: 'This CLI token has expired.' }, 401);
    }
    if (tokenRow.scope !== 'read_write') {
      return jsonResponse(
        { error: 'CLI token is read-only; issue a read_write token to push encrypted secrets.' },
        403
      );
    }

    const check = validateBulkSecretItems(body?.items);
    if (!check.ok) {
      return jsonResponse({ error: check.error }, 400);
    }

    const actorId = tokenRow.creator_id ?? 'usr_maya';
    const { created, updated, now } = await applyBulkUpsertTransaction({
      projectId: tokenRow.project_id,
      environment: tokenRow.environment,
      actorId,
      items: check.validated,
    });

    await db.execute('UPDATE cli_tokens SET last_used_at = $1 WHERE id = $2', [now, tokenRow.id]);

    await recordAudit({
      projectId: tokenRow.project_id,
      actorId: tokenRow.creator_id,
      actorName: `CLI (${tokenRow.name})`,
      actorEmail: tokenRow.creator_email ?? 'cli@vaultenv.dev',
      action: 'cli.push',
      target: tokenRow.name,
      environment: tokenRow.environment,
      metadata: `Pushed ${created + updated} AES-256-GCM records (${created} created, ${updated} updated)`,
    });

    return jsonResponse({
      created,
      updated,
      project: tokenRow.project_slug,
      environment: tokenRow.environment,
    });
  } catch (err) {
    console.error('CLI push error:', err);
    return jsonResponse({ error: 'CLI push failed.' }, 500);
  }
});

registerRoute('GET', '/v1/cli/script', async () => {
  const script = `#!/usr/bin/env node
// VaultEnv Zero-Knowledge CLI Sync (Node.js 20+ Web Crypto)
// Usage (.env stdout):
//   VAULTENV_URL="http://localhost:3000" VAULTENV_TOKEN="vlt_tok_..." VAULTENV_KEY="<dek>" node vaultenv-sync.mjs > .env.local
// Usage (ephemeral process injection without writing .env to disk):
//   VAULTENV_URL="http://localhost:3000" VAULTENV_TOKEN="vlt_tok_..." VAULTENV_KEY="<dek>" node vaultenv-sync.mjs --run -- npm start

import { spawn } from "node:child_process";

const url = process.env.VAULTENV_URL;
const token = process.env.VAULTENV_TOKEN;
const keyB64 = process.env.VAULTENV_KEY;

if (!url || !token || !keyB64) {
  console.error("Missing VAULTENV_URL, VAULTENV_TOKEN, or VAULTENV_KEY.");
  process.exit(1);
}

const args = process.argv.slice(2);
const runIndex = args.indexOf("--run");
const sepIndex = args.indexOf("--");
const formatJson = args.includes("--format=json");

const b64ToBytes = (b64) => Uint8Array.from(Buffer.from(b64, "base64"));

async function main() {
  const res = await fetch(\`\${url.replace(/\\/$/, "")}/api/v1/cli/pull\`, {
    headers: { Authorization: \`Bearer \${token}\` },
  });
  if (!res.ok) {
    const err = await res.text();
    console.error(\`VaultEnv pull failed (\${res.status}): \${err}\`);
    process.exit(1);
  }
  const bundle = await res.json();
  const key = await crypto.subtle.importKey(
    "raw",
    b64ToBytes(keyB64),
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const decrypted = {};
  for (const item of bundle.secrets) {
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(item.iv) },
      key,
      b64ToBytes(item.ciphertext)
    );
    decrypted[item.key] = new TextDecoder().decode(plainBuf);
  }

  if (runIndex !== -1) {
    const cmdStart = sepIndex !== -1 ? sepIndex + 1 : runIndex + 1;
    const cmdArgs = args.slice(cmdStart);
    if (cmdArgs.length === 0) {
      console.error("Specify a command after --run -- <command>");
      process.exit(1);
    }
    const child = spawn(cmdArgs[0], cmdArgs.slice(1), {
      stdio: "inherit",
      env: { ...process.env, ...decrypted },
      shell: process.platform === "win32",
    });
    child.on("exit", (code) => process.exit(code ?? 0));
    return;
  }

  if (formatJson) {
    process.stdout.write(JSON.stringify(decrypted, null, 2) + "\\n");
    return;
  }

  process.stdout.write(\`# Synced from VaultEnv (\${bundle.project} / \${bundle.environment}) at \${bundle.pulledAt}\\n\`);
  for (const [k, val] of Object.entries(decrypted)) {
    const needsQuotes = val === "" || /[\\s#"'\\\\$]/.test(val) || val.includes("\\n");
    const formatted = needsQuotes
      ? \`"\${val.replace(/\\\\/g, "\\\\\\\\").replace(/"/g, '\\\\"').replace(/\\n/g, "\\\\n")}"\`
      : val;
    process.stdout.write(\`\${k}=\${formatted}\\n\`);
  }
}

main().catch((err) => {
  console.error("VaultEnv decryption failed:", err.message);
  process.exit(1);
});
`;
  return new Response(script, {
    status: 200,
    headers: {
      'Content-Type': 'application/javascript; charset=utf-8',
      ...SECURITY_HEADERS,
    },
  });
});

// --- Public Web Request / Response Entrypoint (Netlify Functions + Node) ---

export async function handleApiRequest(
  req: Request,
  options: { ip?: string; parsedBody?: Record<string, unknown> } = {}
): Promise<Response> {
  const url = new URL(req.url);
  const matched = matchRoute(req.method, url.pathname);
  if (!matched) {
    return jsonResponse({ error: 'API endpoint not found.' }, 404);
  }

  let body: Record<string, unknown> = options.parsedBody ?? {};
  if (
    options.parsedBody === undefined &&
    req.method !== 'GET' &&
    req.method !== 'HEAD' &&
    req.method !== 'DELETE'
  ) {
    const raw = await req.text();
    if (raw.trim()) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
        }
      } catch {
        return jsonResponse({ error: 'Malformed JSON request body.' }, 400);
      }
    }
  }

  const ip =
    options.ip ||
    req.headers.get('x-nf-client-connection-ip') ||
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    'unknown';

  return matched.handler({
    req,
    url,
    params: matched.params,
    ip,
    body,
  });
}

// --- Express Router Adapter (Local server.ts + Express integration tests) ---

export function createApiRouter(): express.Router {
  const router = express.Router();

  router.use(async (req: ExpressRequest, res: ExpressResponse) => {
    try {
      const origin = `${req.protocol || 'http'}://${req.get('host') || 'localhost'}`;
      const fullUrl = new URL(req.originalUrl || req.url, origin);

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(', '));
      }

      const webReq = new Request(fullUrl.toString(), {
        method: req.method,
        headers,
      });

      const parsedBody =
        req.body && typeof req.body === 'object' && !Array.isArray(req.body)
          ? (req.body as Record<string, unknown>)
          : {};

      const webRes = await handleApiRequest(webReq, {
        ip: req.ip || req.socket.remoteAddress || 'unknown',
        parsedBody,
      });

      res.status(webRes.status);
      webRes.headers.forEach((val, key) => {
        res.setHeader(key, val);
      });
      const text = await webRes.text();
      res.send(text);
    } catch (err) {
      console.error('API adapter error:', err);
      res.status(500).json({ error: 'Internal server error.' });
    }
  });

  return router;
}
