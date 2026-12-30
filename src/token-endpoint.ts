import { checkAccessToken, type AccessClaims } from './access-token.js';
import { AccessTokenRefusedError, InvalidArgumentError } from './errors.js';
import { Http, type Answer, type HttpOptions } from './http.js';
import { Issuer } from './issuer.js';
import { isUsable, withHidden } from './text.js';
import { readTokenAnswer, type TokenAnswer } from './token-answer.js';
import { isNumber16 } from './verifier.js';

export type ServiceClientOptions = HttpOptions & {
  /** The address of CentarisOne, such as `https://auth.example.com`. */
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** The 16 digits of your project. */
  projectNumber: string;
};

/** The token of the application's own service account. It has no refresh token. */
export type ServiceToken = {
  accessToken: string;
  /** Seconds. */
  expiresIn: number | undefined;
  accessClaims: AccessClaims;
};

/** What every client with a secret shares. */
export class TokenEndpoint {
  readonly issuer: Issuer;
  readonly #clientId: string;
  readonly #authorization: string;
  readonly #projectNumber: string;
  readonly #http: Http;

  constructor({ issuer, clientId, clientSecret, projectNumber, ...http }: ServiceClientOptions) {
    if (!isUsable(clientId)) throw new InvalidArgumentError('clientId is empty');
    if (!isUsable(clientSecret)) throw new InvalidArgumentError('clientSecret is empty');
    if (!isNumber16(projectNumber)) throw new InvalidArgumentError('projectNumber is not 16 digits');
    this.#clientId = clientId;
    this.#authorization = basicAuthorization(clientId, clientSecret);
    this.#projectNumber = projectNumber;
    this.#http = new Http(http);
    this.issuer = new Issuer(issuer, this.#http);
  }

  async clientCredentials(): Promise<ServiceToken> {
    const { accessToken, expiresIn } = await this.ask({ grant_type: 'client_credentials' });
    const accessClaims = await this.checkAccessToken(accessToken, this.#clientId);
    return withHidden({ expiresIn, accessClaims }, { accessToken });
  }

  post(url: string, form: Record<string, string>): Promise<Answer> {
    return this.#http.postForm(url, this.#authorization, form);
  }

  async ask(form: Record<string, string>): Promise<TokenAnswer> {
    const { tokenEndpoint } = await this.issuer.prepare();
    return readTokenAnswer(await this.post(tokenEndpoint, form));
  }

  async checkAccessToken(token: string, subject?: string): Promise<AccessClaims> {
    const outcome = await this.issuer.verifyIssued(token);
    const expected = { issuer: this.issuer.iss, audience: this.#projectNumber, now: Date.now() / 1000 };
    const claims = checkAccessToken(outcome, expected);
    if (claims.client_id !== this.#clientId) throw new AccessTokenRefusedError('wrong_client');
    if (subject !== undefined && claims.sub !== subject) throw new AccessTokenRefusedError('wrong_subject');
    return claims;
  }
}

const formEncode = (text: string) => new URLSearchParams([['', text]]).toString().slice(1);

/** RFC 6749 2.3.1: each part is form-encoded before the two are joined. */
function basicAuthorization(clientId: string, clientSecret: string): string {
  return `Basic ${btoa(`${formEncode(clientId)}:${formEncode(clientSecret)}`)}`;
}
