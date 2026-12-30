import { UnavailableError } from './errors.js';
import type { KeySet } from './key-set.js';
import { afterSeconds, monotonicSeconds, SharedCall, within, type After, type Clock } from './shared-call.js';
import { toBytes } from './text.js';

const MAX_KID_BYTES = 256;
const MAX_MISSING = 1000;
const PAUSE_SECONDS = 10;
const FAILURE_SECONDS = 1;
const WAIT_WHILE_FRESH_SECONDS = 2;

type Options = {
  fetchKeys: () => Promise<KeySet>;
  ttlSeconds: number;
  fetchLimitSeconds: number;
  clock?: Clock;
  after?: After;
};

/** The keys of an issuer. The rules are in `contract/auth/core/jwks-cache.md`. */
export class KeyCache {
  readonly #fetchKeys: () => Promise<KeySet>;
  readonly #ttlSeconds: number;
  readonly #clock: Clock;
  readonly #after: After;
  readonly #fetch: SharedCall<KeySet>;
  #keys: KeySet = new Map();
  #fetchedAt: number | undefined;
  /** Confirmed missing from `#keys`, the oldest first. */
  #missing = new Set<string>();
  #unknownKidEndedAt: number | undefined;
  /** Of the last fetch, if it failed. */
  #failure: { at: number; error: UnavailableError } | undefined;

  constructor({ fetchKeys, ttlSeconds, fetchLimitSeconds, clock, after }: Options) {
    this.#fetchKeys = fetchKeys;
    this.#ttlSeconds = ttlSeconds;
    this.#clock = clock ?? monotonicSeconds;
    this.#after = after ?? afterSeconds;
    this.#fetch = new SharedCall(fetchLimitSeconds, this.#clock);
  }

  /** For a token that anybody can send. `undefined`: the issuer has no such key. */
  async find(kid: string): Promise<CryptoKey | undefined> {
    if (!isPossible(kid)) return undefined;
    const isFresh = this.#isFresh();
    if (isFresh) {
      const key = this.#keys.get(kid);
      if (key !== undefined || this.#missing.has(kid)) return key;
    }
    this.#throwRecentFailure();

    const running = this.#fetch.running;
    if (running === undefined && isFresh && this.#isPausing()) {
      // After a failed fetch nobody knows whether the issuer has this key.
      if (this.#failure !== undefined) throw this.#failure.error;
      return undefined;
    }
    const fetch = running ?? this.#start(kid);
    const keys = await this.#wait(fetch, isFresh ? WAIT_WHILE_FRESH_SECONDS : this.#fetch.limitSeconds);
    return keys.get(kid);
  }

  /**
   * Only for a token that just came from the token endpoint: it waits for the whole fetch, and asks again
   * without a pause.
   */
  async findIssued(kid: string): Promise<CryptoKey | undefined> {
    if (!isPossible(kid)) return undefined;
    if (this.#isFresh() && this.#keys.has(kid)) return this.#keys.get(kid);
    this.#throwRecentFailure();

    const running = this.#fetch.running;
    if (running !== undefined) {
      const key = (await this.#wait(running, this.#fetch.limitSeconds)).get(kid);
      if (key !== undefined) return key;
      // That fetch can be one that began before the token was signed.
    }
    const own = this.#fetch.running ?? this.#start();
    return (await this.#wait(own, this.#fetch.limitSeconds)).get(kid);
  }

  /** Fetches the keys when there are no fresh ones. */
  async warm(): Promise<void> {
    if (this.#isFresh()) return;
    this.#throwRecentFailure();
    await this.#wait(this.#fetch.running ?? this.#start(), this.#fetch.limitSeconds);
  }

  #isFresh(): boolean {
    return this.#fetchedAt !== undefined && this.#clock() < this.#fetchedAt + this.#ttlSeconds;
  }

  #isPausing(): boolean {
    return this.#unknownKidEndedAt !== undefined && this.#clock() < this.#unknownKidEndedAt + PAUSE_SECONDS;
  }

  #throwRecentFailure(): void {
    if (this.#failure !== undefined && this.#clock() < this.#failure.at + FAILURE_SECONDS) {
      throw this.#failure.error;
    }
  }

  /** `seconds` counts from the start of the fetch, not of the wait. */
  #wait(fetch: { startedAt: number; answer: Promise<KeySet> }, seconds: number): Promise<KeySet> {
    return within(fetch.answer, fetch.startedAt + seconds - this.#clock(), this.#after);
  }

  #start(kid?: string) {
    const startedAt = this.#clock();
    const isForUnknownKid = this.#isFresh();
    return this.#fetch.start(this.#fetchKeys, (result) => {
      if (isForUnknownKid) this.#unknownKidEndedAt = this.#clock();
      if (result.status === 'rejected') {
        this.#failure = { at: this.#clock(), error: asUnavailable(result.reason) };
        return;
      }
      this.#failure = undefined;
      this.#keys = result.value;
      this.#fetchedAt = startedAt;
      const missing = kid === undefined ? [...this.#missing] : [...this.#missing, kid];
      this.#missing = new Set(missing.filter((name) => !result.value.has(name)).slice(-MAX_MISSING));
    });
  }
}

function isPossible(kid: string): boolean {
  return kid !== '' && toBytes(kid).length <= MAX_KID_BYTES;
}

function asUnavailable(reason: unknown): UnavailableError {
  return reason instanceof UnavailableError
    ? reason
    : new UnavailableError('the keys cannot be read', { requestSent: false });
}
