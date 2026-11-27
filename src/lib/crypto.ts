/**
 * End-to-End Encryption primitives built strictly on the standard Web Crypto API
 * (AES-256-GCM + PBKDF2-SHA256 + HMAC-SHA256).
 *
 * Works identically in browser contexts and Node.js 22+ for unit testing and CLI sync.
 */

const PBKDF2_ITERATIONS = 150_000;
const VERIFIER_PLAINTEXT = 'vaultenv:key-check:v1';

function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment.');
  }
  return globalThis.crypto.subtle;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const bytes = new Uint8Array(buffer);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function generateSaltBase64(): string {
  return bytesToBase64(randomBytes(16));
}

export async function generateProjectDek(): Promise<CryptoKey> {
  return getSubtle().generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function exportKeyBase64(key: CryptoKey): Promise<string> {
  const raw = await getSubtle().exportKey('raw', key);
  return bytesToBase64(new Uint8Array(raw));
}

export async function importAesKeyBase64(b64: string, extractable = true): Promise<CryptoKey> {
  const raw = base64ToBytes(b64);
  if (raw.byteLength !== 32) {
    throw new Error('Invalid AES-256 key length.');
  }
  return getSubtle().importKey(
    'raw',
    raw,
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function deriveKekFromPassphrase(
  passphrase: string,
  saltBase64: string
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await getSubtle().importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return getSubtle().deriveKey(
    {
      name: 'PBKDF2',
      salt: base64ToBytes(saltBase64),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function encryptText(
  plaintext: string,
  key: CryptoKey
): Promise<{ ciphertext: string; iv: string }> {
  const iv = randomBytes(12);
  const encoded = new TextEncoder().encode(plaintext);
  const encrypted = await getSubtle().encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoded
  );
  return {
    ciphertext: bytesToBase64(new Uint8Array(encrypted)),
    iv: bytesToBase64(iv),
  };
}

export async function decryptText(
  ciphertextBase64: string,
  ivBase64: string,
  key: CryptoKey
): Promise<string> {
  const decrypted = await getSubtle().decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(ivBase64) },
    key,
    base64ToBytes(ciphertextBase64)
  );
  return new TextDecoder().decode(decrypted);
}

export async function wrapProjectDek(
  dek: CryptoKey,
  kek: CryptoKey
): Promise<{ wrappedDek: string; wrapIv: string }> {
  const rawDekB64 = await exportKeyBase64(dek);
  const { ciphertext, iv } = await encryptText(rawDekB64, kek);
  return { wrappedDek: ciphertext, wrapIv: iv };
}

export async function unwrapProjectDek(
  wrappedDek: string,
  wrapIv: string,
  kek: CryptoKey
): Promise<CryptoKey> {
  const rawDekB64 = await decryptText(wrappedDek, wrapIv, kek);
  return importAesKeyBase64(rawDekB64, true);
}

export async function createPassphraseVerifier(kek: CryptoKey): Promise<string> {
  const payload = await encryptText(VERIFIER_PLAINTEXT, kek);
  return `${payload.iv}.${payload.ciphertext}`;
}

export async function verifyPassphrase(
  kek: CryptoKey,
  verifier: string
): Promise<boolean> {
  const parts = verifier.split('.');
  if (parts.length !== 2) return false;
  try {
    const plain = await decryptText(parts[1], parts[0], kek);
    return plain === VERIFIER_PLAINTEXT;
  } catch {
    return false;
  }
}

/**
 * Computes a keyed HMAC-SHA256 fingerprint of a secret value using the project DEK.
 * Allows blind equality comparisons without ever sending plaintext to the server.
 */
export async function computeValueFingerprint(
  plaintext: string,
  dek: CryptoKey
): Promise<string> {
  const rawDek = await getSubtle().exportKey('raw', dek);
  const hmacKey = await getSubtle().importKey(
    'raw',
    rawDek,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await getSubtle().sign(
    'HMAC',
    hmacKey,
    new TextEncoder().encode(plaintext)
  );
  return bytesToBase64(new Uint8Array(sig)).slice(0, 24);
}
