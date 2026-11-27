import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeProjectHygiene, extractKeyGroup } from './hygiene';
import type { DecryptedSecret, Environment } from '../types/vault';

function makeSecret(
  keyName: string,
  value: string,
  env: Environment,
  fp = `fp_${env}_${value}`
): DecryptedSecret {
  return {
    id: `${env}_${keyName}`,
    projectId: 'proj_test',
    environment: env,
    keyName,
    value,
    note: '',
    ciphertext: 'ct',
    iv: 'iv',
    valueFingerprint: fp,
    version: 1,
    updatedByName: 'Maya Lin',
    updatedAt: '2026-11-27T01:00:00.000Z',
  };
}

test('extractKeyGroup extracts prefix category or falls back to GENERAL', () => {
  assert.equal(extractKeyGroup('DATABASE_URL'), 'DATABASE');
  assert.equal(extractKeyGroup('payments_webhook_signing'), 'PAYMENTS');
  assert.equal(extractKeyGroup('PORT'), 'GENERAL');
});

test('analyzeProjectHygiene flags placeholders, non-TLS prod URLs, reuse, low entropy, and prod drift', () => {
  const allSecrets: Record<Environment, DecryptedSecret[]> = {
    development: [
      makeSecret('PAYMENTS_API_KEY', 'sk_shared_prod_and_dev_1234567890abcd', 'development', 'same_fp'),
      makeSecret('DEV_ONLY_FLAG', 'true', 'development'),
    ],
    staging: [
      makeSecret('LEDGER_ORIGIN', 'https://ledger.staging.example', 'staging'),
    ],
    production: [
      makeSecret('PAYMENTS_API_KEY', 'sk_shared_prod_and_dev_1234567890abcd', 'production', 'same_fp'),
      makeSecret('LEDGER_ORIGIN', 'http://localhost:4100', 'production'),
      makeSecret('JWT_SECRET', '12345', 'production'),
    ],
  };

  const result = analyzeProjectHygiene(allSecrets, ['development', 'staging', 'production']);
  const codes = new Set(result.issues.map((i) => i.code));

  assert.ok(codes.has('reused_across_envs'));
  assert.ok(codes.has('placeholder_in_prod'));
  assert.ok(codes.has('insecure_url_in_prod'));
  assert.ok(codes.has('low_entropy'));
  assert.equal(result.prodDriftCount, 1);
  assert.ok(result.score < 100);
});

test('analyzeProjectHygiene yields 100 score when secrets are isolated, strong, and aligned', () => {
  const allSecrets: Record<Environment, DecryptedSecret[]> = {
    development: [
      makeSecret('JWT_SECRET', '9c3e8b7a6f1d2e4c5a8b0d9f7e6c4b2a1d3f5e7a9c1b3d5e7f9a0c2e4b6d8f0a', 'development', 'fp_dev'),
    ],
    staging: [
      makeSecret('JWT_SECRET', 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90', 'staging', 'fp_stg'),
    ],
    production: [
      makeSecret('JWT_SECRET', 'f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f', 'production', 'fp_prod'),
    ],
  };

  const result = analyzeProjectHygiene(allSecrets, ['development', 'staging', 'production']);
  assert.equal(result.issues.length, 0);
  assert.equal(result.prodDriftCount, 0);
  assert.equal(result.score, 100);
});
