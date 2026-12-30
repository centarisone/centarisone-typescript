import type { AccessTokenReason } from './access-token.js';
import type { IdTokenReason } from './id-token.js';

/** Base of every error of this SDK. No message holds a secret, code, verifier, nonce, state or token. */
export class CentarisoneError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** A setting or an argument is refused. No request went out. */
export class InvalidArgumentError extends CentarisoneError {}

/** The attempt was made for another issuer or client. No request went out. */
export class AttemptMismatchError extends CentarisoneError {
  constructor() {
    super('the attempt was made for another client');
  }
}

/** The callback has another `state` than the attempt. No request went out. */
export class StateMismatchError extends CentarisoneError {
  constructor() {
    super('state is not that of this attempt');
  }
}

/** The callback names another issuer, or none (RFC 9207). No request went out. */
export class IssuerMismatchError extends CentarisoneError {
  constructor() {
    super('iss of the callback is not the configured issuer');
  }
}

export class IdTokenRefusedError extends CentarisoneError {
  constructor(readonly reason: IdTokenReason) {
    super(`ID token refused: ${reason}`);
  }
}

/** An API answers 401. */
export class AccessTokenRefusedError extends CentarisoneError {
  constructor(readonly reason: AccessTokenReason) {
    super(`access token refused: ${reason}`);
  }
}

/** The code or refresh token is used, expired or revoked: the person signs in again. */
export class InvalidGrantError extends CentarisoneError {
  constructor() {
    super('invalid_grant: the person must sign in again');
  }
}

export class InvalidClientError extends CentarisoneError {
  constructor() {
    super('invalid_client: the client ID or the client secret is wrong');
  }
}

/** CentarisOne cannot be reached, or answered with 429 or 5xx. An API answers 503. */
export class UnavailableError extends CentarisoneError {
  readonly status: number | undefined;
  /**
   * `false`: no code or refresh token went out, so the same call can be made again.
   * `true`: it may be used up. Never send it again; the person signs in again.
   */
  readonly requestSent: boolean;

  constructor(
    readonly detail: string,
    { status, requestSent }: { status?: number; requestSent: boolean }
  ) {
    super(`CentarisOne is not available: ${detail}`);
    this.status = status;
    this.requestSent = requestSent;
  }
}

/** An answer that is none of the known ones. */
export class UnexpectedAnswerError extends CentarisoneError {
  constructor(
    readonly detail: string,
    readonly status: number,
    /** The OAuth `error`, when it is a registered one. */
    readonly oauthError?: string
  ) {
    super(`unexpected answer (status ${status}): ${detail}`);
  }
}

/** The discovery document does not name the endpoint that this call needs. */
export class MissingEndpointError extends CentarisoneError {
  constructor(readonly endpoint: string) {
    super(`the discovery document has no ${endpoint}`);
  }
}

/** The permission check answered 401: the access token is not valid or has expired. */
export class UnauthorizedError extends CentarisoneError {
  constructor() {
    super('the access token is not valid or has expired');
  }
}

/** The permission check answered 403: the token names no organization, or access to it ended. */
export class ForbiddenError extends CentarisoneError {
  constructor() {
    super('the access token names no organization, or access to it ended');
  }
}
