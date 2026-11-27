import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeValueFingerprint,
  createPassphraseVerifier,
  decryptText,
  deriveKekFromPassphrase,
  encryptText,
  generateProjectDek,
  generateSaltBase64,
  unwrapProjectDek,
  verifyPassphrase,
  wrapProjectDek,
} from './crypto';

test('AES-256-GCM encrypt/decrypt round-trip preserves exact UTF-8 plaintext', async () => {
  const dek = await generateProjectDek();
  const secret = 'postgresql://app:local_pass_2026@db.internal:5432/payments?sslmode=require';
  const encrypted = await encryptText(secret, dek);

  assert.notEqual(encrypted.ciphertext, secret);
  assert.ok(encrypted.iv.length >= 16);

  const decrypted = await decryptText(encrypted.ciphertext, encrypted.iv, dek);
  assert.equal(decrypted, secret);
});

test('decrypting with a different project DEK throws an authentication error', async () => {
  const dekA = await generateProjectDek();
  const dekB = await generateProjectDek();
  const encrypted = await encryptText('top-secret-value', dekA);

  await assert.rejects(() => decryptText(encrypted.ciphertext, encrypted.iv, dekB));
});

test('PBKDF2 key derivation wraps and unwraps project DEKs and verifies passphrases', async () => {
  const salt = generateSaltBase64();
  const kek = await deriveKekFromPassphrase('correct-horse-battery-staple', salt);
  const wrongKek = await deriveKekFromPassphrase('wrong-passphrase', salt);

  const verifier = await createPassphraseVerifier(kek);
  assert.equal(await verifyPassphrase(kek, verifier), true);
  assert.equal(await verifyPassphrase(wrongKek, verifier), false);

  const dek = await generateProjectDek();
  const { wrappedDek, wrapIv } = await wrapProjectDek(dek, kek);
  const unwrapped = await unwrapProjectDek(wrappedDek, wrapIv, kek);

  const enc = await encryptText('webhook_signing_example', dek);
  const dec = await decryptText(enc.ciphertext, enc.iv, unwrapped);
  assert.equal(dec, 'webhook_signing_example');
});

test('HMAC value fingerprint is deterministic for equal values and distinct for different values', async () => {
  const dek = await generateProjectDek();
  const fp1 = await computeValueFingerprint('same-value', dek);
  const fp2 = await computeValueFingerprint('same-value', dek);
  const fp3 = await computeValueFingerprint('different-value', dek);

  assert.equal(fp1, fp2);
  assert.notEqual(fp1, fp3);
});
