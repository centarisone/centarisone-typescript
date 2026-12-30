import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PendingSignIns, Sealer, ServiceClient, WebClient } from '../src/index.js';
import { CLIENT_ID, CLIENT_SECRET, FakeIssuer, PROJECT } from './fake-issuer.js';

const MARK = 'marked-secret-0123456789abcdef-0123456789';

function shown(value: unknown): string {
  const text = value instanceof Error ? `${value.message}${value.stack}` : '';
  return `${text}${inspect(value, { depth: 10, getters: true })}${JSON.stringify(value)}${String(value)}`;
}

describe('no secret shows', () => {
  const issuer = new FakeIssuer();
  const client = new WebClient({
    issuer: issuer.url,
    clientId: CLIENT_ID,
    clientSecret: MARK,
    redirectUri: 'https://app.example.com/callback',
    projectNumber: PROJECT,
    fetch: issuer.fetch
  });

  it('in a client, a sealer or the cookies', () => {
    const sealer = new Sealer(MARK);
    const pending = new PendingSignIns({ sealer, origin: 'https://app.example.com' });
    const { url, fetch } = issuer;
    const service = new ServiceClient({
      issuer: url,
      clientId: CLIENT_ID,
      clientSecret: MARK,
      projectNumber: PROJECT,
      fetch
    });
    expect([client, service, sealer, pending].map(shown).join('')).not.toContain(MARK);
  });

  it('in an attempt', async () => {
    const login = await client.beginLogin();
    const { state, nonce, code_verifier } = login.attempt.toStored();
    for (const secret of [state, nonce, code_verifier]) {
      expect(shown(login) + shown(login.attempt)).not.toContain(secret);
    }
    expect(login.authorizeUrl).toContain(state);
  });

  it('in the tokens', async () => {
    const own = new FakeIssuer();
    const web = new WebClient({
      issuer: own.url,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      redirectUri: 'https://app.example.com/callback',
      projectNumber: PROJECT,
      fetch: own.fetch
    });
    const { attempt, authorizeUrl } = await web.beginLogin();
    const tokens = await web.exchangeCode(attempt, own.authorize(authorizeUrl));
    const refreshed = await web.refresh(tokens.refreshToken ?? '');
    const service = await web.clientCredentials();
    const text = [tokens, refreshed, service].map(shown).join('');
    const { accessToken, idToken, refreshToken } = tokens;
    for (const secret of [accessToken, idToken, refreshToken, refreshed.refreshToken, service.accessToken]) {
      expect(secret).toBeTruthy();
      expect(text).not.toContain(secret);
    }
  });

  it('in an error that quotes what was sent', async () => {
    for (const answer of [
      new TypeError(`failed: ${MARK}`, { cause: new Error(MARK) }),
      { status: 400, body: JSON.stringify({ error: MARK, error_description: MARK }) },
      { status: 200, body: MARK },
      { status: 500, body: MARK }
    ]) {
      issuer.answers.set('/oauth/v2/token', answer);
      const error: unknown = await client.refresh(MARK).catch((reason: unknown) => reason);
      expect(error).toBeInstanceOf(Error);
      expect(shown(error)).not.toContain(MARK);
    }
  });
});
