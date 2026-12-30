import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import { IdTokenRefusedError } from '../src/errors.js';
import { checkIdToken } from '../src/id-token.js';
import { verifySignature } from '../src/jwt.js';
import { readKeySet } from '../src/key-set.js';
import { vectors } from './contract.js';

type Vectors = {
  jwks: unknown;
  configured_issuer: string;
  client_id: string;
  nonce: string;
  now: number;
  cases: { name: string; token: string; claims?: object; reason?: string }[];
};

const {
  jwks,
  configured_issuer: issuer,
  client_id: clientId,
  nonce,
  now,
  cases
} = vectors<Vectors>('verify/testcases/id-token.json');

describe('checkIdToken', () => {
  it.each(cases)('$name', async ({ token, claims, reason }) => {
    const keys = await readKeySet(jwks);
    const outcome = await verifySignature(token, async (kid) => keys?.get(kid));
    const check = () => checkIdToken(outcome, { issuer, clientId, nonce, now });
    if (reason !== undefined) {
      expect(check).toThrow(new IdTokenRefusedError(reason as never));
      return;
    }
    const checked = check();
    expect({ ...checked, nonce: checked.nonce }).toEqual(claims);
    expect(inspect(checked) + JSON.stringify(checked)).not.toContain(nonce);
  });
});
