import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import express from 'express';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultenv-test-'));
process.env.VAULTENV_DB_PATH = path.join(tmpDir, 'vaultenv.test.db');

import { createApiRouter } from './routes.ts';
import { getDb } from './db.ts';

let baseUrl = '';
let server: ReturnType<express.Express['listen']>;

test.before(async () => {
  await getDb();
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use('/api', createApiRouter());
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  const db = await getDb();
  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

async function apiJson(
  urlPath: string,
  options: { method?: string; token?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {};
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = (await res.json()) as Record<string, unknown>;
  return { status: res.status, headers: res.headers, data };
}

test('health endpoint returns ok with no-store cache policy', async () => {
  const res = await apiJson('/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.data.ok, true);
  assert.equal(res.headers.get('cache-control'), 'no-store');
});

test('RBAC, bulk upsert, rename, bulk-delete, CLI push/pull, audit pagination, and project deletion work end-to-end', async () => {
  // Login as Maya (owner) and Priya (developer scoped to dev & staging)
  const mayaAuth = await apiJson('/api/auth/demo-session', {
    method: 'POST',
    body: { email: 'maya@vaultenv.dev' },
  });
  assert.equal(mayaAuth.status, 200);
  const mayaToken = String(mayaAuth.data.token);

  const priyaAuth = await apiJson('/api/auth/demo-session', {
    method: 'POST',
    body: { email: 'priya@vaultenv.dev' },
  });
  assert.equal(priyaAuth.status, 200);
  const priyaToken = String(priyaAuth.data.token);

  // Create a dedicated test project as Maya
  const createProj = await apiJson('/api/projects', {
    method: 'POST',
    token: mayaToken,
    body: {
      name: 'V2 Test Vault',
      description: 'Integration test vault',
      wrappedDek: 'wrapped_test_dek',
      wrapIv: 'wrapped_test_iv',
    },
  });
  assert.equal(createProj.status, 201);
  const projId = String((createProj.data.project as { id: string }).id);
  const projSlug = String((createProj.data.project as { slug: string }).slug);

  // Non-owner cannot delete project
  const priyaDeleteProj = await apiJson(`/api/projects/${projId}`, {
    method: 'DELETE',
    token: priyaToken,
  });
  assert.equal(priyaDeleteProj.status, 403);

  // Bulk upsert 3 secrets transactionally
  const bulkRes = await apiJson(`/api/projects/${projId}/secrets/bulk`, {
    method: 'POST',
    token: mayaToken,
    body: {
      environment: 'staging',
      items: [
        { keyName: 'TEST_KEY_ONE', ciphertext: 'ct1', iv: 'iv1', valueFingerprint: 'fp1' },
        { keyName: 'TEST_KEY_TWO', ciphertext: 'ct2', iv: 'iv2', valueFingerprint: 'fp2' },
        { keyName: 'TEST_KEY_THREE', ciphertext: 'ct3', iv: 'iv3', valueFingerprint: 'fp3' },
      ],
    },
  });
  assert.equal(bulkRes.status, 200);
  assert.equal(bulkRes.data.created, 3);

  const listed = await apiJson(`/api/projects/${projId}/secrets?env=staging`, {
    token: mayaToken,
  });
  assert.equal(listed.status, 200);
  const secretRows = listed.data.secrets as Array<{ id: string; keyName: string }>;
  assert.equal(secretRows.length, 3);

  // Rename TEST_KEY_ONE -> TEST_KEY_RENAMED
  const renameRes = await apiJson(
    `/api/projects/${projId}/secrets/${secretRows[0].id}/rename`,
    {
      method: 'POST',
      token: mayaToken,
      body: { newKeyName: 'TEST_KEY_RENAMED' },
    }
  );
  assert.equal(renameRes.status, 200);
  assert.equal(renameRes.data.keyName, 'TEST_KEY_RENAMED');

  // Bulk delete two keys
  const bulkDel = await apiJson(`/api/projects/${projId}/secrets/bulk-delete`, {
    method: 'POST',
    token: mayaToken,
    body: {
      environment: 'staging',
      secretIds: [secretRows[1].id, secretRows[2].id],
    },
  });
  assert.equal(bulkDel.status, 200);
  assert.equal(bulkDel.data.deleted, 2);

  // CLI Tokens: read-only token rejected on push; read_write succeeds
  const roTok = await apiJson(`/api/projects/${projId}/cli-tokens`, {
    method: 'POST',
    token: mayaToken,
    body: { name: 'ro-ci', environment: 'staging', scope: 'read', expiresInDays: 7 },
  });
  assert.equal(roTok.status, 201);
  const roRaw = String(roTok.data.rawToken);

  const rwTok = await apiJson(`/api/projects/${projId}/cli-tokens`, {
    method: 'POST',
    token: mayaToken,
    body: { name: 'rw-ci', environment: 'staging', scope: 'read_write', expiresInDays: 7 },
  });
  assert.equal(rwTok.status, 201);
  const rwRaw = String(rwTok.data.rawToken);

  const deniedPush = await apiJson('/api/v1/cli/push', {
    method: 'POST',
    token: roRaw,
    body: {
      items: [{ keyName: 'CLI_PUSHED', ciphertext: 'ct_cli', iv: 'iv_cli', valueFingerprint: 'fp_cli' }],
    },
  });
  assert.equal(deniedPush.status, 403);

  const okPush = await apiJson('/api/v1/cli/push', {
    method: 'POST',
    token: rwRaw,
    body: {
      items: [{ keyName: 'CLI_PUSHED', ciphertext: 'ct_cli', iv: 'iv_cli', valueFingerprint: 'fp_cli' }],
    },
  });
  assert.equal(okPush.status, 200);
  assert.equal(okPush.data.created, 1);

  const cliPull = await apiJson(`/api/v1/cli/pull?project=${projSlug}&env=staging`, {
    token: roRaw,
  });
  assert.equal(cliPull.status, 200);
  const pulledKeys = (cliPull.data.secrets as Array<{ key: string }>).map((s) => s.key);
  assert.deepEqual(pulledKeys, ['CLI_PUSHED', 'TEST_KEY_RENAMED']);

  // Audit log pagination
  const auditPage = await apiJson(`/api/projects/${projId}/audit?limit=3&offset=0`, {
    token: mayaToken,
  });
  assert.equal(auditPage.status, 200);
  assert.equal((auditPage.data.logs as unknown[]).length, 3);
  assert.equal(auditPage.data.hasMore, true);
  assert.ok(Number(auditPage.data.total) >= 6);

  // CLI script endpoint includes --run support
  const scriptRes = await fetch(`${baseUrl}/api/v1/cli/script`);
  const scriptText = await scriptRes.text();
  assert.equal(scriptRes.status, 200);
  assert.ok(scriptText.includes('--run'));

  // Delete project as Owner
  const delProj = await apiJson(`/api/projects/${projId}`, {
    method: 'DELETE',
    token: mayaToken,
  });
  assert.equal(delProj.status, 200);
});

test('user registration/login works and VAULTENV_DISABLE_DEMO disables demo endpoints', async () => {
  const reg = await apiJson('/api/auth/register', {
    method: 'POST',
    body: {
      name: 'Deploy Tester',
      email: 'deploy-test@vaultenv.dev',
      password: 'strong-password-123',
      vaultSalt: 'salt_b64_test',
      masterVerifier: 'iv.ct_verifier',
      initialProjectWrappedDek: 'wrapped_dek',
      initialProjectWrapIv: 'wrap_iv',
    },
  });
  assert.equal(reg.status, 201);
  assert.ok(reg.data.token);

  const login = await apiJson('/api/auth/login', {
    method: 'POST',
    body: {
      email: 'deploy-test@vaultenv.dev',
      password: 'strong-password-123',
    },
  });
  assert.equal(login.status, 200);
  assert.ok(login.data.token);

  const prev = process.env.VAULTENV_DISABLE_DEMO;
  process.env.VAULTENV_DISABLE_DEMO = 'true';
  try {
    const personas = await apiJson('/api/auth/demo-personas');
    assert.equal(personas.status, 200);
    assert.equal(personas.data.demoEnabled, false);
    assert.deepEqual(personas.data.personas, []);

    const deniedDemo = await apiJson('/api/auth/demo-session', {
      method: 'POST',
      body: { email: 'maya@vaultenv.dev' },
    });
    assert.equal(deniedDemo.status, 403);
    assert.equal(deniedDemo.data.code, 'DEMO_DISABLED');
  } finally {
    if (prev === undefined) delete process.env.VAULTENV_DISABLE_DEMO;
    else process.env.VAULTENV_DISABLE_DEMO = prev;
  }
});
