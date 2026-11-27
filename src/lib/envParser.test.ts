import test from 'node:test';
import assert from 'node:assert/strict';
import { computeEnvDiff, parseDotEnv, serializeDotEnv, validateEnvKey } from './envParser';
import type { DecryptedSecret } from '../types/vault';

function makeSecret(keyName: string, value: string, env: 'staging' | 'production'): DecryptedSecret {
  return {
    id: `${env}-${keyName}`,
    projectId: 'proj-1',
    environment: env,
    keyName,
    value,
    note: '',
    ciphertext: 'cipher',
    iv: 'iv',
    valueFingerprint: `fp-${value}`,
    version: 1,
    updatedByName: 'Maya Lin',
    updatedAt: '2026-11-26T10:00:00.000Z',
  };
}

test('validateEnvKey accepts valid keys and suggests normalized alternatives', () => {
  assert.equal(validateEnvKey('DATABASE_URL').valid, true);
  assert.equal(validateEnvKey('_INTERNAL_PORT_2').valid, true);

  const bad = validateEnvKey('stripe-api key');
  assert.equal(bad.valid, false);
  assert.equal(bad.suggestion, 'STRIPE_API_KEY');
});

test('parseDotEnv handles export prefix, comments, quotes, multiline values, and errors', () => {
  const input = [
    '# Primary database connection',
    'DATABASE_URL=postgres://localhost:5432/dev # local db',
    'export APP_NAME="VaultEnv Console"',
    'PRIVATE_CERT="line1\\nline2"',
    "SINGLE_QUOTED='literal $VALUE # kept'",
    'invalid-key=123',
  ].join('\n');

  const result = parseDotEnv(input);
  assert.equal(result.entries.length, 4);
  assert.equal(result.errors.length, 1);

  assert.equal(result.entries[0].key, 'DATABASE_URL');
  assert.equal(result.entries[0].value, 'postgres://localhost:5432/dev');
  assert.equal(result.entries[0].note, 'Primary database connection');
  assert.equal(result.entries[1].key, 'APP_NAME');
  assert.equal(result.entries[1].value, 'VaultEnv Console');
  assert.equal(result.entries[2].value, 'line1\nline2');
  assert.equal(result.entries[3].value, 'literal $VALUE # kept');
});

test('serializeDotEnv quotes values with spaces or newlines and sorts keys', () => {
  const output = serializeDotEnv([
    { keyName: 'Z_HOST', value: 'api.internal' },
    { keyName: 'A_BANNER', value: 'hello world' },
    { keyName: 'M_CERT', value: 'line1\nline2' },
  ]);

  assert.equal(
    output,
    'A_BANNER="hello world"\nM_CERT="line1\\nline2"\nZ_HOST=api.internal\n'
  );
});

test('computeEnvDiff classifies identical, modified, missing_in_target, and missing_in_source accurately', () => {
  const staging = [
    makeSecret('API_TIMEOUT_MS', '5000', 'staging'),
    makeSecret('DATABASE_URL', 'postgres://staging', 'staging'),
    makeSecret('FEATURE_FLAG_BETA', 'true', 'staging'),
  ];
  const production = [
    makeSecret('API_TIMEOUT_MS', '5000', 'production'),
    makeSecret('DATABASE_URL', 'postgres://prod', 'production'),
    makeSecret('PROD_AUDIT_BUCKET', 's3://audit-prod', 'production'),
  ];

  const { rows, summary } = computeEnvDiff(staging, production);
  assert.deepEqual(summary, {
    total: 4,
    identical: 1,
    modified: 1,
    missingInTarget: 1,
    missingInSource: 1,
  });

  const byKey = Object.fromEntries(rows.map((r) => [r.keyName, r.status]));
  assert.equal(byKey.API_TIMEOUT_MS, 'identical');
  assert.equal(byKey.DATABASE_URL, 'modified');
  assert.equal(byKey.FEATURE_FLAG_BETA, 'missing_in_target');
  assert.equal(byKey.PROD_AUDIT_BUCKET, 'missing_in_source');
});
