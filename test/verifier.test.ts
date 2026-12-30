import { describe, expect, it } from 'vitest';
import { AccessTokenRefusedError, InvalidArgumentError, UnavailableError, Verifier } from '../src/index.js';
import { FakeIssuer, PERSON, PROJECT } from './fake-issuer.js';

function setUp() {
  const issuer = new FakeIssuer();
  return {
    issuer,
    verifier: new Verifier({ issuer: issuer.url, projectNumber: PROJECT, fetch: issuer.fetch })
  };
}

describe('Verifier', () => {
  it('gives the claims, and fetches the keys once', async () => {
    const { issuer, verifier } = setUp();
    const tokens = [issuer.accessToken(), issuer.accessToken(), issuer.accessToken()];
    const claims = await Promise.all(tokens.map((token) => verifier.verifyAccessToken(token)));
    expect(claims.map(({ sub }) => sub)).toEqual([PERSON, PERSON, PERSON]);
    expect(issuer.requests).toHaveLength(2);
  });

  it('accepts only the iss of the discovery document', async () => {
    const { issuer, verifier } = setUp();
    const token = issuer.accessToken({ iss: `${issuer.url}/` });
    await expect(verifier.verifyAccessToken(token)).rejects.toMatchObject({ reason: 'wrong_issuer' });
  });

  it.each(['', 'x', 'a.b.c', undefined, 1, {}])('refuses %j without a request', async (token) => {
    const { issuer, verifier } = setUp();
    await expect(verifier.verifyAccessToken(token as string)).rejects.toThrow(AccessTokenRefusedError);
    expect(issuer.requests).toEqual([]);
  });

  it('tells a token that nobody can check from a bad one', async () => {
    const { issuer, verifier } = setUp();
    issuer.answers.set('/oauth/v2/keys', { status: 500, body: '' });
    await expect(verifier.verifyAccessToken(issuer.accessToken())).rejects.toThrow(UnavailableError);
  });

  it('fetches once for many made-up key IDs', async () => {
    const { issuer, verifier } = setUp();
    await verifier.verifyAccessToken(issuer.accessToken());
    const { key } = issuer;
    for (const kid of ['made-up-1', 'made-up-2', 'made-up-3']) {
      issuer.key = { ...key, kid };
      const refused = verifier.verifyAccessToken(issuer.accessToken());
      await expect(refused).rejects.toMatchObject({ reason: 'signature' });
    }
    expect(issuer.sentTo('/oauth/v2/keys')).toHaveLength(2);
  });

  it.each(['/.well-known/openid-configuration', '/oauth/v2/keys'])(
    'asks once when the answer of %s is too large',
    async (path) => {
      const { issuer, verifier } = setUp();
      issuer.answers.set(path, { status: 200, body: 'x'.repeat(1024 * 1024 + 1) });
      await expect(verifier.verifyAccessToken(issuer.accessToken())).rejects.toThrow(UnavailableError);
      expect(issuer.sentTo(path)).toHaveLength(1);
    }
  );

  it('takes the slash that only the discovery document has', async () => {
    const { issuer, verifier } = setUp();
    const iss = `${issuer.url}/`;
    const document = {
      issuer: iss,
      authorization_endpoint: `${issuer.url}/oauth/v2/authorize`,
      token_endpoint: `${issuer.url}/oauth/v2/token`,
      jwks_uri: `${issuer.url}/oauth/v2/keys`
    };
    issuer.answers.set('/.well-known/openid-configuration', { status: 200, body: JSON.stringify(document) });
    expect((await verifier.verifyAccessToken(issuer.accessToken({ iss }))).sub).toBe(PERSON);
    const refused = verifier.verifyAccessToken(issuer.accessToken());
    await expect(refused).rejects.toMatchObject({ reason: 'wrong_issuer' });
  });

  it('needs a project number', () => {
    expect(() => new Verifier({ issuer: 'https://a.example.com', projectNumber: '' })).toThrow(
      InvalidArgumentError
    );
  });
});
