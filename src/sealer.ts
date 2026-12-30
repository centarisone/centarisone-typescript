import { InvalidArgumentError } from './errors.js';
import { fromBase64Url, fromUtf8, parseJson, toBase64Url, toBytes } from './text.js';

const IV_BYTES = 12;
const MIN_SECRET_LENGTH = 32;
/** Browsers drop a cookie over 4096 bytes without a word. */
const MAX_SEALED_LENGTH = 4000;

/**
 * Encrypts what your server keeps in a cookie, with AES-256-GCM. The browser can neither read nor change it,
 * but it can send an old one again: put the time in the value when that matters.
 */
export class Sealer {
  readonly #secret: string;
  #key: CryptoKey | undefined;

  /** `secret`: at least 32 random characters that only your server knows. A new one ends every session. */
  constructor(secret: string) {
    if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH || !secret.isWellFormed()) {
      throw new InvalidArgumentError(`the secret is shorter than ${MIN_SECRET_LENGTH} characters`);
    }
    this.#secret = secret;
  }

  /** `purpose`, such as the name of the cookie: only the same one opens the value again. */
  async seal(purpose: string, value: unknown): Promise<string> {
    const text = toJson(value);
    if (text === undefined) throw new InvalidArgumentError('the value is not JSON');
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const algorithm = { name: 'AES-GCM', iv, additionalData: toBytes(purpose) };
    const encrypted = await crypto.subtle.encrypt(algorithm, await this.#getKey(), toBytes(text));
    const sealed = toBase64Url(new Uint8Array([...iv, ...new Uint8Array(encrypted)]));
    if (sealed.length > MAX_SEALED_LENGTH)
      throw new InvalidArgumentError('the value is too large for a cookie');
    return sealed;
  }

  /** `undefined` for anything that this secret did not seal for `purpose`. */
  async open(purpose: string, sealed: string | null | undefined): Promise<unknown> {
    const bytes = typeof sealed === 'string' ? fromBase64Url(sealed) : undefined;
    if (bytes === undefined || bytes.length <= IV_BYTES) return undefined;
    const algorithm = { name: 'AES-GCM', iv: bytes.slice(0, IV_BYTES), additionalData: toBytes(purpose) };
    const key = await this.#getKey();
    try {
      const text = fromUtf8(
        new Uint8Array(await crypto.subtle.decrypt(algorithm, key, bytes.slice(IV_BYTES)))
      );
      return text === undefined ? undefined : parseJson(text);
    } catch {
      return undefined;
    }
  }

  async #getKey(): Promise<CryptoKey> {
    if (this.#key !== undefined) return this.#key;
    const secret = await crypto.subtle.importKey('raw', toBytes(this.#secret), 'HKDF', false, ['deriveKey']);
    const derivation = {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: toBytes('centarisone cookies v1')
    };
    const kind = { name: 'AES-GCM', length: 256 };
    this.#key = await crypto.subtle.deriveKey(derivation, secret, kind, false, ['encrypt', 'decrypt']);
    return this.#key;
  }
}

function toJson(value: unknown): string | undefined {
  try {
    return JSON.stringify(value) as string | undefined;
  } catch {
    return undefined;
  }
}
