import { InvalidClientError, InvalidGrantError, UnavailableError, UnexpectedAnswerError } from './errors.js';
import type { Answer } from './http.js';
import { isObject, parseJson } from './text.js';

export type TokenAnswer = {
  accessToken: string;
  idToken: string | undefined;
  refreshToken: string | undefined;
  expiresIn: number | undefined;
};

// RFC 6749, 7009 and 8707. An error shows no other text, since the server could echo what it got.
const OAUTH_ERRORS = new Set([
  'invalid_request',
  'invalid_client',
  'invalid_grant',
  'invalid_scope',
  'invalid_target',
  'unauthorized_client',
  'unsupported_grant_type',
  'unsupported_token_type',
  'access_denied',
  'server_error',
  'temporarily_unavailable'
]);

/** Throws for every status other than 200. */
export function requireSuccess({ status, body }: Answer): void {
  if (status === 200) return;
  if (status === 429 || status >= 500) {
    throw new UnavailableError(`status ${status}`, { status, requestSent: true });
  }
  const document = status >= 400 ? parseJson(body) : undefined;
  const error = isObject(document) ? document['error'] : undefined;
  if (error === 'invalid_grant') throw new InvalidGrantError();
  if (error === 'invalid_client') throw new InvalidClientError();
  const known = typeof error === 'string' && OAUTH_ERRORS.has(error) ? error : undefined;
  throw new UnexpectedAnswerError(known ?? 'no known OAuth error', status, known);
}

export function readTokenAnswer(answer: Answer): TokenAnswer {
  requireSuccess(answer);
  const refuse = (detail: string) => new UnexpectedAnswerError(detail, answer.status);
  const document = parseJson(answer.body);
  if (!isObject(document)) throw refuse('not a JSON object');

  const { access_token, token_type, id_token, refresh_token, expires_in } = document;
  if (typeof access_token !== 'string' || access_token === '') throw refuse('no access token');
  if (typeof token_type !== 'string' || token_type.toLowerCase() !== 'bearer') {
    throw refuse('the token type is not Bearer');
  }
  const isWholeNumber = typeof expires_in === 'number' && Number.isSafeInteger(expires_in) && expires_in >= 0;
  return {
    accessToken: access_token,
    idToken: readOptionalToken(id_token, refuse),
    refreshToken: readOptionalToken(refresh_token, refuse),
    expiresIn: isWholeNumber ? expires_in : undefined
  };
}

function readOptionalToken(value: unknown, refuse: (detail: string) => Error): string | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value !== 'string') throw refuse('a token is not text');
  return value;
}
