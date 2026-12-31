import type { AccessClaims } from './access-token.js';
import {
  AttemptMismatchError,
  InvalidArgumentError,
  IssuerMismatchError,
  MissingEndpointError,
  StateMismatchError,
  UnexpectedAnswerError
} from './errors.js';
import { checkIdToken, type IdClaims } from './id-token.js';
import { isSameIssuer, type Issuer } from './issuer.js';
import { LoginAttempt } from './login-attempt.js';
import { isHttpsOrLocal, isSameSecret, isUsable, parseUrl, sha256, withHidden, withQuery } from './text.js';
import { requireSuccess } from './token-answer.js';
import { TokenEndpoint, type ServiceClientOptions, type ServiceToken } from './token-endpoint.js';
import { isNumber16 } from './verifier.js';

const DEFAULT_SCOPES = ['openid', 'email', 'profile', 'offline_access'];

export type WebClientOptions = ServiceClientOptions & {
  /** Where the browser comes back: `https`, or `http` on this machine. */
  redirectUri: string;
};

export type LoginOptions = {
  /** The 16 digits of the organization to sign in to. */
  organizationNumber?: string | undefined;
  /** The default is `openid email profile offline_access`. Your own must hold `openid`. */
  scopes?: readonly string[] | undefined;
  idpHint?: string | undefined;
  loginHint?: string | undefined;
  prompt?: string | undefined;
  /**
   * Opens a page of the account in place of an ordinary sign-in, such as `add_second_factor`. The server
   * accepts it only from My Account. This SDK sends `prompt=login` by default, even though the server accepts
   * an open session for second-factor actions. `connect_provider` also needs `idpHint`.
   */
  accountAction?: string | undefined;
};

export type Login = {
  attempt: LoginAttempt;
  /** Send the browser there. It holds secrets of the attempt, so do not log it. */
  authorizeUrl: string;
};

/** The query of the callback, as it came. `URLSearchParams.get` gives the right values. */
export type Callback = {
  code?: string | null | undefined;
  state: string | null | undefined;
  iss: string | null | undefined;
};

/** Debug output, `JSON.stringify` and a spread (`{ ...tokens }`) leave the tokens out. */
export type WebTokens = {
  accessToken: string;
  idToken: string;
  /** Only when `offline_access` was granted. */
  refreshToken: string | undefined;
  /** Seconds. */
  expiresIn: number | undefined;
  accessClaims: AccessClaims;
  idClaims: IdClaims;
};

/** Store `refreshToken` before anything else: the old one is used up. */
export type RefreshedTokens = Pick<WebTokens, 'accessToken' | 'expiresIn' | 'accessClaims'> & {
  refreshToken: string;
};

export type SignOutOptions = {
  idToken?: string | undefined;
  /** An address that is registered for the application. */
  returnTo?: string | undefined;
  state?: string | undefined;
};

/**
 * Signs people in to one application that has a server. Make one at start-up and share it: it keeps the
 * discovery document and the keys. It stores no token and sets no cookie.
 */
export class WebClient {
  readonly #clientId: string;
  readonly #redirectUri: string;
  readonly #issuer: Issuer;
  readonly #endpoint: TokenEndpoint;

  /** Sends no request. */
  constructor({ redirectUri, ...options }: WebClientOptions) {
    const address = parseUrl(redirectUri);
    if (address === undefined || !isHttpsOrLocal(address)) {
      throw new InvalidArgumentError('redirectUri is not https, or http on this machine');
    }
    this.#endpoint = new TokenEndpoint(options);
    this.#clientId = options.clientId;
    this.#issuer = this.#endpoint.issuer;
    this.#redirectUri = redirectUri;
  }

  async beginLogin(options: LoginOptions = {}): Promise<Login> {
    const { organizationNumber, scopes = DEFAULT_SCOPES, idpHint, loginHint, accountAction } = options;
    const prompt = options.prompt ?? (accountAction === undefined ? undefined : 'login');
    if (organizationNumber !== undefined && !isNumber16(organizationNumber)) {
      throw new InvalidArgumentError('organizationNumber is not 16 digits');
    }
    const scope = scopes.join(' ');
    if (!scope.split(' ').includes('openid')) throw new InvalidArgumentError('scopes must hold openid');
    if (accountAction === '') throw new InvalidArgumentError('accountAction is empty');
    if (accountAction !== undefined && !prompt?.split(' ').includes('login')) {
      throw new InvalidArgumentError('accountAction needs the prompt login');
    }

    const { authorizationEndpoint } = await this.#issuer.discovery();
    const attempt = LoginAttempt.create({
      redirect_uri: this.#redirectUri,
      issuer: this.#issuer.base,
      client_id: this.#clientId
    });
    const { state, nonce, code_verifier } = attempt.toStored();
    const authorizeUrl = withQuery(authorizationEndpoint, {
      response_type: 'code',
      client_id: this.#clientId,
      redirect_uri: this.#redirectUri,
      scope,
      state,
      nonce,
      code_challenge: await sha256(code_verifier),
      code_challenge_method: 'S256',
      organization_number: organizationNumber,
      idp_hint: idpHint,
      login_hint: loginHint,
      prompt,
      centarisone_action: accountAction
    });
    return withHidden({ attempt }, { authorizeUrl });
  }

  /**
   * Also for a callback with `error` in place of `code`. Until this passes, ignore the callback and keep the
   * attempt: otherwise anybody could end a sign-in with a link.
   */
  checkCallback(attempt: LoginAttempt, { state, iss }: Callback): void {
    const stored = attempt.toStored();
    if (!isSameIssuer(stored.issuer, this.#issuer.base) || stored.client_id !== this.#clientId) {
      throw new AttemptMismatchError();
    }
    if (!isSameSecret(state, stored.state)) throw new StateMismatchError();
    if (typeof iss !== 'string' || !isSameIssuer(iss, this.#issuer.base)) throw new IssuerMismatchError();
  }

  /**
   * Checks the callback and sends its code once, whatever happens. Take the attempt out of your store before
   * this call, and give the browser a new session after it.
   */
  async exchangeCode(attempt: LoginAttempt, callback: Callback): Promise<WebTokens> {
    this.checkCallback(attempt, callback);
    const { code } = callback;
    if (!isUsable(code)) throw new InvalidArgumentError('the callback has no code');

    const { nonce, redirect_uri, code_verifier } = attempt.toStored();
    const form = { grant_type: 'authorization_code', code, redirect_uri, code_verifier };
    const { accessToken, idToken, refreshToken, expiresIn } = await this.#endpoint.ask(form);
    if (idToken === undefined) throw new UnexpectedAnswerError('no ID token', 200);
    const outcome = await this.#issuer.verifyIssued(idToken);
    const expected = { issuer: this.#issuer.iss, clientId: this.#clientId, nonce, now: Date.now() / 1000 };
    const idClaims = checkIdToken(outcome, expected);
    const accessClaims = await this.#endpoint.checkAccessToken(accessToken, idClaims.sub);
    return withHidden({ expiresIn, accessClaims, idClaims }, { accessToken, idToken, refreshToken });
  }

  /**
   * Sends the refresh token once, whatever happens. Let one refresh run at a time for each sign-in: a refresh
   * token that is used twice ends the whole sign-in.
   */
  async refresh(refreshToken: string): Promise<RefreshedTokens> {
    requireToken(refreshToken);
    const answer = await this.#endpoint.ask({ grant_type: 'refresh_token', refresh_token: refreshToken });
    const { accessToken, refreshToken: newToken, expiresIn } = answer;
    if (newToken === undefined) throw new UnexpectedAnswerError('no refresh token', 200);
    if (isSameSecret(newToken, refreshToken)) throw new UnexpectedAnswerError('the old refresh token', 200);
    const accessClaims = await this.#endpoint.checkAccessToken(accessToken);
    return withHidden({ expiresIn, accessClaims }, { accessToken, refreshToken: newToken });
  }

  /** A token for the application itself, without a person. */
  clientCredentials(): Promise<ServiceToken> {
    return this.#endpoint.clientCredentials();
  }

  /** Ends the refresh token, and with it the sign-in. */
  async revoke(refreshToken: string): Promise<void> {
    requireToken(refreshToken);
    const { revocationEndpoint } = await this.#issuer.discovery();
    if (revocationEndpoint === undefined) throw new MissingEndpointError('revocation_endpoint');
    const form = { token: refreshToken, token_type_hint: 'refresh_token' };
    requireSuccess(await this.#endpoint.post(revocationEndpoint, form));
  }

  /** Send the browser there to end the session at CentarisOne. It holds the ID token, so do not log it. */
  async signOutUrl({ idToken, returnTo, state }: SignOutOptions = {}): Promise<string> {
    const { endSessionEndpoint } = await this.#issuer.discovery();
    if (endSessionEndpoint === undefined) throw new MissingEndpointError('end_session_endpoint');
    return withQuery(endSessionEndpoint, {
      client_id: this.#clientId,
      id_token_hint: idToken,
      post_logout_redirect_uri: returnTo,
      state
    });
  }

  /**
   * Asks CentarisOne now, for at most 3 seconds. Call it before a sign-in or a sign-out, so that you can show a
   * message of your own when it is down. `true` says that CentarisOne answers, not that it ended a session.
   */
  isAvailable(): Promise<boolean> {
    return this.#issuer.isAvailable();
  }
}

function requireToken(refreshToken: string): void {
  if (!isUsable(refreshToken)) throw new InvalidArgumentError('refreshToken is empty');
}
