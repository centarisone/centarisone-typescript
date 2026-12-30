import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { text } from 'node:stream/consumers';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { unstable_startWorker } from 'wrangler';
import { CLIENT_ID, CLIENT_SECRET, FakeIssuer, newKey, PERSON, PROJECT } from '../fake-issuer.js';

const plain = (value: string) => ({ type: 'plain_text', value }) as const;

describe('in the runtime of Cloudflare Workers', () => {
  let server: Server;
  let issuer: FakeIssuer;
  let worker: Awaited<ReturnType<typeof unstable_startWorker>>;
  let base: URL;
  let delay = 150;

  beforeAll(async () => {
    server = createServer(async (request, response) => {
      const body = await text(request);
      const headers = new Headers(request.headers as Record<string, string>);
      const answer = await issuer.fetch(`${issuer.url}${request.url}`, {
        method: request.method ?? '',
        headers,
        body
      });
      setTimeout(async () => response.writeHead(answer.status).end(await answer.text()), delay);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    issuer = new FakeIssuer(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    worker = await unstable_startWorker({
      name: 'centarisone-test',
      entrypoint: join(import.meta.dirname, 'worker.ts'),
      compatibilityDate: '2025-04-01',
      compatibilityFlags: ['nodejs_compat'],
      bindings: {
        ISSUER: plain(issuer.url),
        CLIENT_ID: plain(CLIENT_ID),
        CLIENT_SECRET: plain(CLIENT_SECRET),
        PROJECT: plain(PROJECT)
      },
      dev: { logLevel: 'error', watch: false, server: { port: 0 }, inspector: false }
    });
    base = await worker.url;
  }, 60_000);

  afterAll(async () => {
    await worker?.dispose();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  });

  const get = (path: string, headers: Record<string, string> = {}) => fetch(new URL(path, base), { headers });
  /** `fetch` sends no character over 255 in a header. */
  const fromAnotherHost = (path: string, cookie: string) =>
    get(path, { cookie: Buffer.from(cookie).toString('latin1') }).then((response) => response.text());
  const check = async (token: string) => {
    const response = await get('/api', { authorization: `Bearer ${token}` });
    return response.ok ? ((await response.json()) as { sub: string }).sub : response.text();
  };

  it('checks tokens of requests that arrive together, with one fetch of the keys', async () => {
    const tokens = Array.from({ length: 8 }, () => issuer.accessToken());
    expect(await Promise.all(tokens.map(check))).toEqual(tokens.map(() => PERSON));
    expect(issuer.sentTo('/oauth/v2/keys')).toHaveLength(1);
  });

  it('follows a new signing key for requests that arrive together', async () => {
    issuer.key = newKey('key-2');
    issuer.published = [...issuer.published, issuer.key.jwk];
    const tokens = Array.from({ length: 8 }, () => issuer.accessToken());
    expect(await Promise.all(tokens.map(check))).toEqual(tokens.map(() => PERSON));
  });

  it('learns a new signing key also when core is slow', async () => {
    delay = 2500;
    issuer.key = newKey('key-3');
    issuer.published = [...issuer.published, issuer.key.jwk];
    await expect.poll(() => check(issuer.accessToken()), { timeout: 15_000 }).toBe(PERSON);
    delay = 150;
  }, 20_000);

  it('says that CentarisOne is not available when the request that asked for a new key has ended', async () => {
    await get('/api?restart', { authorization: `Bearer ${issuer.accessToken()}` });
    delay = 1000;
    issuer.key = newKey('key-4');
    issuer.published = [...issuer.published, issuer.key.jwk];
    const authorization = `Bearer ${issuer.accessToken()}`;
    await get('/leave', { authorization });
    expect(await check(issuer.accessToken())).toMatch(/^UnavailableError/);
    const before = issuer.sentTo('/oauth/v2/keys').length;
    // A failed fetch holds others back for a second; the pause goes on after it.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    for (const kid of ['made-up-1', 'made-up-2', 'made-up-3']) {
      issuer.key = newKey(kid);
      await get('/leave', { authorization: `Bearer ${issuer.accessToken()}` });
    }
    expect(issuer.sentTo('/oauth/v2/keys')).toHaveLength(before);
    issuer.key = newKey('key-5');
    issuer.published = [...issuer.published, issuer.key.jwk];
    delay = 150;
  }, 15_000);

  it('reads the keys again when the request that asked for them has ended', async () => {
    delay = 1000;
    await get('/leave?restart', { authorization: `Bearer ${issuer.accessToken()}` });
    const tokens = Array.from({ length: 4 }, () => issuer.accessToken());
    expect(await Promise.all(tokens.map(check))).toEqual(tokens.map(() => PERSON));
    delay = 150;
  }, 15_000);

  it('spends no code without keys when the request that asked for them has ended', async () => {
    delay = 1000;
    await get('/leave?restart&sign-in');
    const response = await get('/service');
    expect(await response.json()).toEqual({ sub: CLIENT_ID });
    delay = 150;
  }, 15_000);

  it('signs a person in', async () => {
    const start = (await (await get('/start')).json()) as { authorizeUrl: string; cookie: string };
    const callback = new URLSearchParams(issuer.authorize(start.authorizeUrl));
    const cookie = start.cookie.split(';')[0] ?? '';
    const planted = await fromAnotherHost(`/callback?${callback}`, `\u2000${cookie}`);
    expect(planted).toBe('no sign-in');
    const response = await get(`/callback?${callback}`, { cookie });
    expect(await response.json()).toEqual({
      sub: PERSON,
      returnTo: '/orders',
      refreshToken: expect.stringMatching(/^refresh-/) as string
    });
  });
});
