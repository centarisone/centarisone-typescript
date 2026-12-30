import { InvalidArgumentError } from './errors.js';
import { LoginAttempt } from './login-attempt.js';
import { safeReturnTo } from './return-to.js';
import type { Sealer } from './sealer.js';
import { isHttpsOrLocal, isObject, isSameSecret, parseUrl, sha256 } from './text.js';

const MAX_AGE_SECONDS = 600;
const MAX_WAITING = 5;
/** Of the hash of `state`, after the prefix. */
const NAME_LENGTH = 10;
/** Of all of them, so that they fit in a header of 8 KB next to the session of the application. */
const MAX_TOTAL_LENGTH = 3600;

export type PendingSignIn = { attempt: LoginAttempt; returnTo: string };

type Waiting = PendingSignIn & { createdAt: number };
type CookieHeader = string | null | undefined;

// Not `trim`: it also takes Unicode spaces, and with one in front another host may set a `__Host-` name.
const PAIR = /^[ \t]*([\w-]+)=([\w-]*)[ \t]*$/;

/**
 * Keeps each sign-in that waits for its callback in a sealed cookie of its own, so that two tabs do not
 * disturb each other. The methods return the text of `Set-Cookie` headers; your application sends them.
 *
 * A cookie cannot be taken out in one step: when one callback arrives twice at the same moment, both can send
 * the code, and CentarisOne then ends that sign-in. Keep the attempts in a store of your own to rule that out.
 */
export class PendingSignIns {
  readonly #sealer: Sealer;
  readonly #origin: string;
  readonly #prefix: string;
  readonly #attributes: string;

  /** `origin`: the address of your application, such as `https://app.example.com`. */
  constructor({ sealer, origin }: { sealer: Sealer; origin: string }) {
    const url = parseUrl(origin);
    if (url === undefined || !isHttpsOrLocal(url)) {
      throw new InvalidArgumentError('origin is not https, or http on this machine');
    }
    const isHttps = url.protocol === 'https:';
    this.#sealer = sealer;
    this.#origin = url.origin;
    // Browsers accept `__Host-` over https only.
    this.#prefix = `${isHttps ? '__Host-' : ''}centarisone_sign_in_`;
    this.#attributes = `HttpOnly; SameSite=Lax${isHttps ? '; Secure' : ''}`;
  }

  /** For the answer that sends the browser to `authorizeUrl`. `cookieHeader` is the `Cookie` of the request. */
  async add(cookieHeader: CookieHeader, attempt: LoginAttempt, returnTo?: string | null): Promise<string[]> {
    const stored = attempt.toStored();
    const name = await this.#nameOf(stored.state);
    const value = await this.#sealer.seal(name, {
      attempt: stored,
      returnTo: safeReturnTo(returnTo, this.#origin),
      createdAt: Date.now()
    });
    const dropped = await this.#findSurplus(cookieHeader, name, name.length + value.length);
    return [
      this.#setCookie(name, value, MAX_AGE_SECONDS),
      ...dropped.map((other) => this.#setCookie(other, '', 0))
    ];
  }

  /** The sign-in that a callback with this `state` belongs to, if this browser started one. */
  async find(
    cookieHeader: CookieHeader,
    state: string | null | undefined
  ): Promise<PendingSignIn | undefined> {
    if (typeof state !== 'string' || state === '') return undefined;
    const name = await this.#nameOf(state);
    const waiting = await this.#open(name, this.#read(cookieHeader).get(name));
    if (waiting === undefined || !isSameSecret(state, waiting.attempt.toStored().state)) return undefined;
    return { attempt: waiting.attempt, returnTo: waiting.returnTo };
  }

  /** For every answer to a callback that passed `checkCallback`. */
  async remove(attempt: LoginAttempt): Promise<string> {
    return this.#setCookie(await this.#nameOf(attempt.toStored().state), '', 0);
  }

  /** For the sign-out: no tab that still waits may sign the person in again. */
  removeAll(cookieHeader: CookieHeader): string[] {
    return [...this.#read(cookieHeader).keys()].map((name) => this.#setCookie(name, '', 0));
  }

  async #findSurplus(cookieHeader: CookieHeader, own: string, ownLength: number): Promise<string[]> {
    const others = await Promise.all(
      [...this.#read(cookieHeader)]
        .filter(([name]) => name !== own)
        .map(async ([name, value]) => {
          const createdAt = (await this.#open(name, value))?.createdAt ?? -Infinity;
          return { name, length: name.length + value.length, createdAt };
        })
    );
    let [count, total] = [1, ownLength];
    return others
      .toSorted((a, b) => b.createdAt - a.createdAt)
      .filter(({ length, createdAt }) => {
        count += 1;
        total += length;
        return createdAt === -Infinity || count > MAX_WAITING || total > MAX_TOTAL_LENGTH;
      })
      .map(({ name }) => name);
  }

  async #open(name: string, sealed: string | undefined): Promise<Waiting | undefined> {
    const value = await this.#sealer.open(name, sealed);
    if (!isObject(value)) return undefined;
    const { attempt, returnTo, createdAt } = value;
    if (typeof returnTo !== 'string' || typeof createdAt !== 'number') return undefined;
    if (Date.now() - createdAt >= MAX_AGE_SECONDS * 1000) return undefined;
    return { attempt: LoginAttempt.fromStored(attempt), returnTo, createdAt };
  }

  async #nameOf(state: string): Promise<string> {
    return `${this.#prefix}${(await sha256(state)).slice(0, NAME_LENGTH)}`;
  }

  #read(cookieHeader: CookieHeader): Map<string, string> {
    const pairs = (cookieHeader ?? '').split(';').flatMap((pair): [string, string][] => {
      const [, name = '', value = ''] = PAIR.exec(pair) ?? [];
      const isOurs = name.startsWith(this.#prefix) && name.length === this.#prefix.length + NAME_LENGTH;
      return isOurs ? [[name, value]] : [];
    });
    return new Map(pairs);
  }

  #setCookie(name: string, value: string, maxAge: number): string {
    return `${name}=${value}; Path=/; Max-Age=${maxAge}; ${this.#attributes}`;
  }
}
