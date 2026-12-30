import { describe, expect, it } from 'vitest';
import { parseDiscovery } from '../src/discovery.js';
import { vectors } from './contract.js';

type Case = { name: string; document: unknown; error?: boolean } & Record<string, unknown>;

const FIELDS = {
  issuer: 'issuer',
  authorizationEndpoint: 'authorization_endpoint',
  tokenEndpoint: 'token_endpoint',
  jwksUri: 'jwks_uri',
  revocationEndpoint: 'revocation_endpoint',
  endSessionEndpoint: 'end_session_endpoint'
} as const;

describe('parseDiscovery', () => {
  it.each(vectors<Case[]>('core/testcases/discovery.json'))('$name', (vector) => {
    const found = parseDiscovery(vector.document);
    expect(found === undefined).toBe(vector.error === true);
    if (found === undefined) return;
    for (const [field, claim] of Object.entries(FIELDS)) {
      if (claim in vector) expect(found[field as keyof typeof FIELDS]).toBe(vector[claim]);
    }
  });
});
