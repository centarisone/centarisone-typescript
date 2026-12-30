import { isSignedBy } from './key-set.js';
import { fromBase64Url, fromUtf8, isObject, parseJson, toBytes, type JsonObject } from './text.js';

export type JwtOutcome =
  | { outcome: 'ok'; typ: unknown; claims: JsonObject }
  | { outcome: 'unknown_kid' | 'unsupported_alg' | 'bad_signature' | 'malformed' };

function readObject(segment: string): JsonObject | undefined {
  const bytes = fromBase64Url(segment);
  const text = bytes && fromUtf8(bytes);
  const value = text === undefined ? undefined : parseJson(text);
  return isObject(value) ? value : undefined;
}

/**
 * Checks the signature and nothing else: `typ`, `iss`, `exp` and the other claims are up to the caller.
 * `findKey` is asked only for a token that a key could make valid.
 */
export async function verifySignature(
  token: string,
  findKey: (kid: string) => Promise<CryptoKey | undefined>
): Promise<JwtOutcome> {
  const segments = typeof token === 'string' ? token.split('.', 4) : [];
  const [encodedHeader = '', encodedClaims = '', encodedSignature = ''] = segments;
  const [header, claims] = [readObject(encodedHeader), readObject(encodedClaims)];
  const signature = fromBase64Url(encodedSignature);
  if (segments.length !== 3 || header === undefined || claims === undefined || signature === undefined) {
    return { outcome: 'malformed' };
  }
  // RFC 7515 4.1.11: an extension that is not understood must be refused, and none is.
  if (Object.hasOwn(header, 'crit')) return { outcome: 'malformed' };
  if (header['alg'] !== 'RS256') return { outcome: 'unsupported_alg' };

  const { kid } = header;
  if (kid !== undefined && typeof kid !== 'string') return { outcome: 'malformed' };
  const key = kid === undefined ? undefined : await findKey(kid);
  if (key === undefined) return { outcome: 'unknown_kid' };

  const isValid = await isSignedBy(key, signature, toBytes(`${encodedHeader}.${encodedClaims}`));
  return isValid ? { outcome: 'ok', typ: header['typ'], claims } : { outcome: 'bad_signature' };
}
