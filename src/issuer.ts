import { parseDiscovery, type Discovery } from './discovery.js';
import { InvalidArgumentError, UnavailableError } from './errors.js';
import type { Http } from './http.js';
import { verifySignature, type JwtOutcome } from './jwt.js';
import { KeyCache } from './key-cache.js';
import { readKeySet, type KeySet } from './key-set.js';
import { afterSeconds, monotonicSeconds, SharedCall, within, type Clock } from './shared-call.js';
import { isHttpsOrLocal, parseJson, parseUrl } from './text.js';

const KEYS_TTL_SECONDS = 300;
const DOCUMENT_TTL_SECONDS = 3600;
const DOCUMENT_RETRY_SECONDS = 60;
const AVAILABLE_LIMIT_SECONDS = 3;

const withoutLastSlash = (address: string) => address.replace(/\/$/, '');

/** Equal, except for one `/` at the end. Not for the `iss` of a token, which must be the same text. */
export function isSameIssuer(a: string, b: string): boolean {
  return withoutLastSlash(a) === withoutLastSlash(b);
}

/** One issuer, with its discovery document and its keys. It sends no request until it is asked something. */
export class Issuer {
  /** As configured, without a `/` at the end. */
  readonly base: string;
  readonly #http: Http;
  readonly #clock: Clock;
  readonly #keys: KeyCache;
  readonly #firstRead: SharedCall<Discovery>;
  #document: Discovery | undefined;
  #readAgainAt = 0;

  constructor(issuer: string, http: Http, clock: Clock = monotonicSeconds) {
    const url = parseUrl(issuer);
    if (url === undefined || issuer.includes('?') || !isHttpsOrLocal(url)) {
      throw new InvalidArgumentError('issuer is not an https address');
    }
    this.base = withoutLastSlash(issuer);
    this.#http = http;
    this.#clock = clock;
    this.#firstRead = new SharedCall(http.timeoutSeconds, clock);
    this.#keys = new KeyCache({
      fetchKeys: () => this.#readKeys(),
      ttlSeconds: KEYS_TTL_SECONDS,
      // The document can come before the keys.
      fetchLimitSeconds: 2 * http.timeoutSeconds,
      clock
    });
  }

  async discovery(): Promise<Discovery> {
    const known = this.#document;
    if (known === undefined) {
      const read =
        this.#firstRead.running ??
        this.#firstRead.start(
          () => this.#readDocument(),
          () => {}
        );
      return within(read.answer, read.startedAt + this.#firstRead.limitSeconds - this.#clock(), afterSeconds);
    }
    if (this.#clock() < this.#readAgainAt) return known;
    // The others go on with the old document while this caller reads it again.
    this.#readAgainAt = this.#clock() + DOCUMENT_RETRY_SECONDS;
    return this.#readDocument().catch(() => known);
  }

  /** Reads all that is needed to check a token, so that no code is spent on an answer that cannot be checked. */
  async prepare(): Promise<Discovery> {
    const document = await this.discovery();
    await this.#keys.warm();
    return document;
  }

  /** Asks CentarisOne now, whatever is in the cache. */
  async isAvailable(): Promise<boolean> {
    try {
      await this.#readDocument(Math.min(AVAILABLE_LIMIT_SECONDS, this.#http.timeoutSeconds));
      return true;
    } catch {
      return false;
    }
  }

  /** For a token that anybody can send. */
  verify(token: string): Promise<JwtOutcome> {
    return verifySignature(token, (kid) => this.#keys.find(kid));
  }

  /** Only for a token that just came from the token endpoint. */
  async verifyIssued(token: string): Promise<JwtOutcome> {
    try {
      return await verifySignature(token, (kid) => this.#keys.findIssued(kid));
    } catch (error) {
      if (!(error instanceof UnavailableError)) throw error;
      throw new UnavailableError(error.detail, { ...statusOf(error), requestSent: true });
    }
  }

  /** The `iss` that a token must have. Keys come after a document, so one is known when a signature is good. */
  get iss(): string {
    return this.#document?.issuer ?? this.base;
  }

  async #readKeys(): Promise<KeySet> {
    const { jwksUri } = await this.discovery();
    const keys = await readKeySet(await this.#getJson(jwksUri));
    if (keys === undefined) throw unusable('the key set has no usable key');
    return keys;
  }

  async #readDocument(timeoutSeconds?: number): Promise<Discovery> {
    const address = `${this.base}/.well-known/openid-configuration`;
    const document = parseDiscovery(await this.#getJson(address, timeoutSeconds));
    if (document === undefined) throw unusable('the discovery document is not usable');
    if (!isSameIssuer(document.issuer, this.base))
      throw unusable('the discovery document is of another issuer');
    this.#document = document;
    this.#readAgainAt = this.#clock() + DOCUMENT_TTL_SECONDS;
    return document;
  }

  async #getJson(url: string, timeoutSeconds?: number): Promise<unknown> {
    const { status, body } = await this.#http.get(url, timeoutSeconds);
    if (status < 200 || status >= 300) {
      throw new UnavailableError(`status ${status}`, { status, requestSent: false });
    }
    return parseJson(body);
  }
}

function unusable(detail: string): UnavailableError {
  return new UnavailableError(detail, { requestSent: false });
}

function statusOf({ status }: UnavailableError): { status?: number } {
  return status === undefined ? {} : { status };
}
