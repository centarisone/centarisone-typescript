import { defined, isLater, isStarted, numberOrNothing, textOrNothing } from './claims.js';
import { IdTokenRefusedError } from './errors.js';
import type { JwtOutcome } from './jwt.js';
import { isObject, isSameSecret, withHidden } from './text.js';

export type IdTokenReason =
  | 'signature'
  | 'wrong_typ'
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'expired'
  | 'not_yet_valid'
  | 'wrong_nonce'
  | 'no_subject';

export type Organization = { organization_number: string; slug: string; name: string };

/** The claims of an ID token that passed every check. An optional claim of a wrong type is absent. */
export type IdClaims = {
  iss: string;
  /** The person. */
  sub: string;
  /** The client ID. */
  aud: string;
  exp: number;
  /** Left out of debug output and JSON. */
  nonce: string;
  iat?: number;
  nbf?: number;
  auth_time?: number;
  sid?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  /** The organization that the person works in. Absent when they have none, or have to pick one. */
  org_id?: string;
  /** The organizations that the person can pick. */
  organizations?: Organization[];
};

type Expected = { issuer: string; clientId: string; nonce: string; now: number };

const refuse = (reason: IdTokenReason) => new IdTokenRefusedError(reason);

export function checkIdToken(outcome: JwtOutcome, { issuer, clientId, nonce, now }: Expected): IdClaims {
  if (outcome.outcome !== 'ok') throw refuse('signature');
  if (outcome.typ !== undefined && outcome.typ !== 'JWT') throw refuse('wrong_typ');
  const { claims } = outcome;
  const { exp, sub, email_verified } = claims;
  if (claims['iss'] !== issuer) throw refuse('wrong_issuer');
  if (claims['aud'] !== clientId) throw refuse('wrong_audience');
  if (typeof exp !== 'number' || !isLater(exp, now)) throw refuse('expired');
  if (!isStarted(claims, now)) throw refuse('not_yet_valid');
  if (!isSameSecret(claims['nonce'], nonce)) throw refuse('wrong_nonce');
  if (typeof sub !== 'string' || sub === '') throw refuse('no_subject');

  const optional = defined({
    iat: numberOrNothing(claims['iat']),
    nbf: numberOrNothing(claims['nbf']),
    auth_time: numberOrNothing(claims['auth_time']),
    sid: textOrNothing(claims['sid']),
    email: textOrNothing(claims['email']),
    email_verified: typeof email_verified === 'boolean' ? email_verified : undefined,
    name: textOrNothing(claims['name']),
    org_id: textOrNothing(claims['org_id']),
    organizations: readOrganizations(claims['organizations'])
  });
  return withHidden({ iss: issuer, sub, aud: clientId, exp, ...optional }, { nonce });
}

function readOrganizations(value: unknown): Organization[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const organizations = value.map((item) => {
    if (!isObject(item)) return undefined;
    const { organization_number, slug, name } = item;
    if (typeof organization_number !== 'string' || typeof slug !== 'string' || typeof name !== 'string') {
      return undefined;
    }
    return { organization_number, slug, name };
  });
  return organizations.every((item) => item !== undefined) ? organizations : undefined;
}
