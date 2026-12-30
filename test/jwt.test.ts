import { describe, expect, it, vi } from 'vitest';
import { readKeySet } from '../src/key-set.js';
import { verifySignature } from '../src/jwt.js';
import { vectors } from './contract.js';
import { newKey } from './fake-issuer.js';

type Vectors = { jwks: unknown; cases: { name: string; token: string; outcome: string; claims?: unknown }[] };

const { jwks, cases } = vectors<Vectors>('core/testcases/jwt-verify.json');

describe('verifySignature', () => {
  it.each(cases)('$name', async ({ token, outcome, claims }) => {
    const keys = await readKeySet(jwks);
    const result = await verifySignature(token, async (kid) => keys?.get(kid));
    expect(result.outcome).toBe(outcome);
    if (result.outcome === 'ok') expect(result.claims).toEqual(claims);
  });

  it.each(cases.filter(({ outcome }) => ['malformed', 'unsupported_alg'].includes(outcome)))(
    'looks up no key for $name',
    async ({ token }) => {
      const find = vi.fn<() => Promise<undefined>>(async () => undefined);
      await verifySignature(token, find);
      expect(find).not.toHaveBeenCalled();
    }
  );

  it('refuses a second spelling of the same token', async () => {
    const keys = await readKeySet(jwks);
    const token = cases[0]?.token ?? '';
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(token.at(-1) ?? '');
    const respelled = token.slice(0, -1) + alphabet[last + 1];
    expect(Buffer.from(respelled.split('.')[2] ?? '', 'base64url')).toEqual(
      Buffer.from(token.split('.')[2] ?? '', 'base64url')
    );
    const result = await verifySignature(respelled, async (kid) => keys?.get(kid));
    expect(result.outcome).toBe('malformed');
  });
});

describe('readKeySet', () => {
  const [key] = (jwks as { keys: Record<string, unknown>[] }).keys;

  it('keeps only keys that can check RS256', async () => {
    const short = { ...key, kid: 'short', n: Buffer.alloc(128, 0xff).toString('base64url') };
    const keys = await readKeySet({
      keys: [
        key,
        short,
        { ...key, kid: 'one', e: 'AQ' },
        { ...key, kid: 'enc', use: 'enc' },
        { ...key, kid: 'es', alg: 'ES256' },
        { ...key, kid: 'ec', kty: 'EC' },
        { ...key, kid: '' },
        { ...key, kid: 'no-n', n: undefined },
        { ...key, kid: 'bad-n', n: '***' },
        'text',
        null
      ]
    });
    expect([...(keys?.keys() ?? [])]).toEqual(['test-1']);
  });

  it('takes the first of two keys with one name', async () => {
    const { n } = newKey('x').jwk as { n: string };
    const [first, both] = await Promise.all([
      readKeySet({ keys: [key] }),
      readKeySet({ keys: [key, { ...key, n }] })
    ]);
    const token = cases[0]?.token ?? '';
    expect(first?.size).toBe(1);
    expect((await verifySignature(token, async (kid) => both?.get(kid))).outcome).toBe('ok');
  });

  it.each([null, [], {}, { keys: {} }, { keys: [] }, 'text'])('finds nothing usable in %j', async (value) => {
    expect(await readKeySet(value)).toBeUndefined();
  });
});
