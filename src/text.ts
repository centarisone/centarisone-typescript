const encoder = new TextEncoder();
const strictDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export type JsonObject = Record<string, unknown>;

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Text that can go into a request: not blank, and without a half of a surrogate pair. */
export function isUsable(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '' && value.isWellFormed();
}

export function toBytes(text: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(text);
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

/** `undefined` for padding, other characters, and a second spelling of the same bytes. */
export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> | undefined {
  if (!/^[\w-]*$/.test(text) || text.length % 4 === 1) return undefined;
  const binary = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return toBase64Url(bytes) === text ? bytes : undefined;
}

export function fromUtf8(bytes: Uint8Array): string | undefined {
  try {
    return strictDecoder.decode(bytes);
  } catch {
    return undefined;
  }
}

function isFinite(value: unknown): boolean {
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value !== 'object' || value === null) return true;
  return Object.values(value).every(isFinite);
}

/** `undefined` when it is not JSON, or holds a number that a 64-bit float cannot. */
export function parseJson(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    return isFinite(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** An `http` or `https` address in plain ASCII, without a user name or fragment. */
export function parseUrl(text: unknown): URL | undefined {
  if (typeof text !== 'string' || !/^https?:\/\/[^/?@]+(?:[/?]|$)/i.test(text)) return undefined;
  if (!/^[!-~]+$/.test(text) || /[\\#]/.test(text) || !URL.canParse(text)) return undefined;
  return new URL(text);
}

const LOCAL_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);

/** Tokens and secrets go there: `https`, or `http` to this machine. */
export function isHttpsOrLocal(url: URL): boolean {
  return url.protocol === 'https:' || LOCAL_HOSTS.has(url.hostname);
}

/** In constant time for texts of the same length. `false` for anything that is not text, or empty. */
export function isSameSecret(received: unknown, expected: string): boolean {
  if (typeof received !== 'string' || received === '') return false;
  const [a, b] = [toBytes(received), toBytes(expected)];
  if (a.length !== b.length) return false;
  let difference = 0;
  for (const [index, byte] of a.entries()) difference |= byte ^ (b[index] ?? 0);
  return difference === 0;
}

export async function sha256(text: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', toBytes(text))));
}

/** 256 bits, as 43 characters. */
export function randomText(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

/** `address` with `params` added to its query. One without a value is left out. */
export function withQuery(address: string, params: Record<string, string | undefined>): string {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) if (value !== undefined) query.append(name, value);
  return `${address}${address.includes('?') ? '&' : '?'}${query}`;
}

/** Puts `hidden` on `shown` so that neither debug output nor `JSON.stringify` shows it. */
export function withHidden<Shown extends object, Hidden extends object>(
  shown: Shown,
  hidden: Hidden
): Shown & Hidden {
  const properties = Object.entries(hidden).map(([name, value]) => [name, { value, enumerable: false }]);
  return Object.defineProperties(shown, Object.fromEntries(properties)) as Shown & Hidden;
}
