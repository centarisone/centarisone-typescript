import { fromBase64Url, isObject } from './text.js';

const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;
const MIN_KEY_BITS = 2048;

/** The keys that can check a token, by `kid`. */
export type KeySet = ReadonlyMap<string, CryptoKey>;

/** `undefined` when the document holds no usable key. */
export async function readKeySet(document: unknown): Promise<KeySet | undefined> {
  const keys = isObject(document) ? document['keys'] : undefined;
  if (!Array.isArray(keys)) return undefined;
  const usable = (await Promise.all(keys.map(readKey))).filter((entry) => entry !== undefined);
  // The first of two keys with one name counts.
  return usable.length === 0 ? undefined : new Map(usable.toReversed());
}

async function readKey(jwk: unknown): Promise<[string, CryptoKey] | undefined> {
  if (!isObject(jwk)) return undefined;
  const { kid, kty, alg = 'RS256', use = 'sig', n, e } = jwk;
  if (kty !== 'RSA' || alg !== 'RS256' || use !== 'sig') return undefined;
  if (typeof kid !== 'string' || kid === '' || typeof n !== 'string' || typeof e !== 'string')
    return undefined;
  if (!isSafeExponent(e)) return undefined;
  try {
    const key = await crypto.subtle.importKey('jwk', { kty, n, e, alg }, RS256, false, ['verify']);
    const { modulusLength } = key.algorithm as RsaKeyAlgorithm;
    return modulusLength >= MIN_KEY_BITS ? [kid, key] : undefined;
  } catch {
    return undefined;
  }
}

/** Odd and more than 1: with 1, anybody can write a signature. */
function isSafeExponent(e: string): boolean {
  const bytes = fromBase64Url(e);
  const last = bytes?.at(-1);
  if (bytes === undefined || last === undefined) return false;
  return last % 2 === 1 && (last > 1 || bytes.subarray(0, -1).some((byte) => byte !== 0));
}

export async function isSignedBy(
  key: CryptoKey,
  signature: Uint8Array<ArrayBuffer>,
  content: Uint8Array<ArrayBuffer>
): Promise<boolean> {
  try {
    return await crypto.subtle.verify(RS256, key, signature, content);
  } catch {
    return false;
  }
}
