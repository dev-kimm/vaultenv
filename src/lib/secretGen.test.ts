import test from 'node:test';
import assert from 'node:assert/strict';
import {
  estimateEntropyBits,
  generateEnvExample,
  generateSecureSecret,
  getEntropyStrength,
} from './secretGen';

test('generateSecureSecret produces expected formats, byte lengths, and high entropy', () => {
  const hex = generateSecureSecret('hex32');
  assert.match(hex, /^[0-9a-f]{64}$/);
  assert.ok(estimateEntropyBits(hex) >= 200);

  const hex16 = generateSecureSecret('hex32', 16);
  assert.match(hex16, /^[0-9a-f]{32}$/);

  const b64 = generateSecureSecret('base64url');
  assert.match(b64, /^[A-Za-z0-9_-]{43}$/);

  const wh = generateSecureSecret('webhook');
  assert.ok(wh.startsWith('whsec_'));
  assert.ok(wh.length >= 36);

  const apiKey = generateSecureSecret('api_key');
  assert.ok(apiKey.startsWith('vlt_live_'));
  assert.ok(apiKey.length >= 38);

  const uuid = generateSecureSecret('uuid');
  assert.match(
    uuid,
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
  );
  assert.notEqual(generateSecureSecret('hex32'), generateSecureSecret('hex32'));
});

test('getEntropyStrength classifies weak, fair, strong, and cryptographic secrets', () => {
  assert.equal(getEntropyStrength(24).label, 'Weak');
  assert.equal(getEntropyStrength(60).label, 'Fair');
  assert.equal(getEntropyStrength(100).label, 'Strong');
  assert.equal(getEntropyStrength(256).label, 'Cryptographic');
});

test('generateEnvExample omits all secret values and sorts keys cleanly', () => {
  const output = generateEnvExample(
    [
      { keyName: 'REDIS_URL', note: 'Cache endpoint' },
      { keyName: 'DATABASE_URL', note: '' },
    ],
    'acme-api'
  );
  assert.ok(output.includes('# acme-api'));
  assert.ok(output.includes('DATABASE_URL=\n'));
  assert.ok(output.includes('# Cache endpoint\nREDIS_URL=\n'));
});
