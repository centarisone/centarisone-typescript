import { defined, isLater, isStarted, numberOrNothing } from './claims.js';
import { AccessTokenRefusedError } from './errors.js';
import type { JwtOutcome } from './jwt.js';
import type { JsonObject } from './text.js';

export type AccessTokenReason =
  | 'signature'
  | 'wrong_typ'
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'expired'
  | 'not_yet_valid'
  | 'malformed_claims'
  /** Only from `WebClient`: the token is for another application. */
  | 'wrong_client'
  /** Only from `WebClient`: the token is for another person than the ID token. */
  | 'wrong_subject';

/**
 * The claims of an access token that passed every check.
 *
 * `roles` and `permissions` hold the grants without a condition, for the organization `org_id`, as they were
 * when the token was issued. They know nothing of policies: a project that uses conditions or policies asks
 * `checkPermission`.
 */
export type AccessClaims = {
  iss: string;
  /** The person, or the client ID for a service account. */
  sub: string;
  /** The project number. */
  aud: string;
  exp: number;
  iat: number;
  nbf?: number;
  jti: string;
  client_id: string;
  scope: string;
  /** Empty for a service account. */
  sid: string;
  email?: string;
  name?: string;
  org_id?: string;
  roles: string[];
  permissions: string[];
};

type Expected = { issuer: string; audience: string; now: number };

const refuse = (reason: AccessTokenReason) => new AccessTokenRefusedError(reason);

export function checkAccessToken(outcome: JwtOutcome, { issuer, audience, now }: Expected): AccessClaims {
  if (outcome.outcome !== 'ok') throw refuse('signature');
  if (outcome.typ !== 'at+jwt') throw refuse('wrong_typ');
  const { claims } = outcome;
  if (claims['iss'] !== issuer) throw refuse('wrong_issuer');
  if (claims['aud'] !== audience) throw refuse('wrong_audience');
  if (!isLater(claims['exp'], now)) throw refuse('expired');
  if (!isStarted(claims, now)) throw refuse('not_yet_valid');
  const read = readClaims(claims);
  if (read === undefined) throw refuse('malformed_claims');
  return read;
}

const isText = (value: unknown): value is string => typeof value === 'string';
const isTexts = (value: unknown): value is string[] => Array.isArray(value) && value.every(isText);
const isTextOrAbsent = (value: unknown): value is string | undefined => value === undefined || isText(value);

function readClaims(claims: JsonObject): AccessClaims | undefined {
  const { iss, sub, aud, exp, iat, jti, client_id, scope, sid, email, name, org_id } = claims;
  const { roles = [], permissions = [] } = claims;
  if (!isText(sub) || sub === '' || !isText(client_id) || client_id === '') return undefined;
  if (!isText(iss) || !isText(aud) || !isText(jti) || !isText(scope) || !isText(sid)) return undefined;
  if (typeof exp !== 'number' || typeof iat !== 'number') return undefined;
  if (!isTextOrAbsent(email) || !isTextOrAbsent(name) || !isTextOrAbsent(org_id)) return undefined;
  if (!isTexts(roles) || !isTexts(permissions)) return undefined;
  const optional = defined({ email, name, org_id, nbf: numberOrNothing(claims['nbf']) });
  return { iss, sub, aud, exp, iat, jti, client_id, scope, sid, roles, permissions, ...optional };
}
