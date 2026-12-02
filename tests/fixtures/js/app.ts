// A TypeScript file used by the tests. Comments are ignored by the scanner.
import { createCipheriv, createHash } from 'crypto';

export async function wrap(key: CryptoKey) {
  const pair = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array());
  const dynamic = await crypto.subtle.generateKey(opts, true, usages);
  return { pair, sig, dynamic };
}

export function legacy(secret: Buffer, iv: Buffer) {
  const c = createCipheriv('aes-128-cbc', secret, iv);
  const h = createHash('md5');
  const token = Math.random().toString(36);
  return { c, h, token };
}

export const tls = { minVersion: 'TLSv1', rejectUnauthorized: false };
