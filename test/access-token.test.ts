import { describe, expect, it } from 'vitest';
import { checkAccessToken } from '../src/access-token.js';
import { AccessTokenRefusedError } from '../src/errors.js';
import { verifySignature } from '../src/jwt.js';
import { readKeySet } from '../src/key-set.js';
import { vectors } from './contract.js';

type Vectors = {
  jwks: unknown;
  configured_issuer: string;
  configured_audience: string;
  now: number;
  cases: { name: string; token: string; claims?: object; reason?: string }[];
};

const {
  jwks,
  configured_issuer: issuer,
  configured_audience: audience,
  now,
  cases
} = vectors<Vectors>('verify/testcases/access-token.json');

describe('checkAccessToken', () => {
  it.each(cases)('$name', async ({ token, claims, reason }) => {
    const keys = await readKeySet(jwks);
    const outcome = await verifySignature(token, async (kid) => keys?.get(kid));
    const check = () => checkAccessToken(outcome, { issuer, audience, now });
    if (reason !== undefined) {
      expect(check).toThrow(new AccessTokenRefusedError(reason as never));
    } else {
      expect(check()).toEqual({ roles: [], permissions: [], ...claims });
    }
  });
});
