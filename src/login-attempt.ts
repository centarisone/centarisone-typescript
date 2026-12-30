import { InvalidArgumentError } from './errors.js';
import { isObject, isUsable, randomText } from './text.js';

/** What `toStored` gives: the secrets of a sign-in in plain text. */
export type StoredAttempt = {
  state: string;
  nonce: string;
  code_verifier: string;
  redirect_uri: string;
  issuer: string;
  client_id: string;
};

const FIELDS = ['state', 'nonce', 'code_verifier', 'redirect_uri', 'issuer', 'client_id'] as const;

/**
 * One sign-in between `beginLogin` and `exchangeCode`. Keep it for the callback, tied to the browser that
 * started it, for example with `PendingSignIns`. Debug output and `JSON.stringify` show nothing of it.
 */
export class LoginAttempt {
  readonly #stored: StoredAttempt;

  private constructor(stored: StoredAttempt) {
    this.#stored = stored;
  }

  /** @internal */
  static create(target: Pick<StoredAttempt, 'redirect_uri' | 'issuer' | 'client_id'>): LoginAttempt {
    return new LoginAttempt({
      state: randomText(),
      nonce: randomText(),
      code_verifier: randomText(),
      ...target
    });
  }

  /** The attempt that `toStored` was made from. */
  static fromStored(value: unknown): LoginAttempt {
    if (!isObject(value) || !FIELDS.every((name) => isUsable(value[name]))) {
      throw new InvalidArgumentError('not a stored sign-in attempt');
    }
    const stored = Object.fromEntries(FIELDS.map((name) => [name, value[name]]));
    return new LoginAttempt(stored as StoredAttempt);
  }

  toStored(): StoredAttempt {
    return { ...this.#stored };
  }
}
