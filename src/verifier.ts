import { checkAccessToken, type AccessClaims } from './access-token.js';
import { InvalidArgumentError } from './errors.js';
import { Http, type HttpOptions } from './http.js';
import { Issuer } from './issuer.js';

export type VerifierOptions = HttpOptions & {
  /** The address of CentarisOne, such as `https://auth.example.com`. */
  issuer: string;
  /** The 16 digits of your project. A token for another project is refused. */
  projectNumber: string;
};

export function isNumber16(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9]{16}$/.test(value);
}

/** Checks the access tokens that an API receives. Make one at start-up and share it: it keeps the keys. */
export class Verifier {
  readonly #issuer: Issuer;
  readonly #projectNumber: string;

  /** Sends no request. */
  constructor({ issuer, projectNumber, ...http }: VerifierOptions) {
    if (!isNumber16(projectNumber)) throw new InvalidArgumentError('projectNumber is not 16 digits');
    this.#issuer = new Issuer(issuer, new Http(http));
    this.#projectNumber = projectNumber;
  }

  /**
   * An `AccessTokenRefusedError` is a 401. An `UnavailableError` is a 503, not a 401: the token may be good.
   */
  async verifyAccessToken(token: string): Promise<AccessClaims> {
    const outcome = await this.#issuer.verify(token);
    const now = Date.now() / 1000;
    return checkAccessToken(outcome, { issuer: this.#issuer.iss, audience: this.#projectNumber, now });
  }
}
