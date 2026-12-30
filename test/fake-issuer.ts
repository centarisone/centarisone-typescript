import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import type { Fetch } from '../src/index.js';

export const PROJECT = '1234567890123456';
export const CLIENT_ID = `${PROJECT}-abc.app-client.centarisone.com`;
export const CLIENT_SECRET = 's3cret:+/ %é';
export const PERSON = '1000000000000001';
export const ORGANIZATION = '2000000000000001';

export type Sent = { method: string; path: string; headers: Headers; form: Record<string, string> };
type Answer = { status: number; body: string };
type Key = { kid: string; privateKey: KeyObject; jwk: object };

const json = (value: unknown, status = 200): Answer => ({ status, body: JSON.stringify(value) });
const base64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

export function newKey(kid: string): Key {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' } };
}

const mainKey = newKey('key-1');

/**
 * An issuer that behaves as CentarisOne does: a code and a refresh token work once, PKCE and HTTP Basic are
 * checked, and tokens are signed with its own key.
 */
export class FakeIssuer {
  readonly requests: Sent[] = [];
  /** An answer in place of the real one, by path. An error is thrown. */
  readonly answers = new Map<string, Answer | Error>();
  readonly revoked: string[] = [];
  key = mainKey;
  published = [mainKey.jwk];
  documentChanges: Record<string, unknown> = {};
  idTokenChanges: Record<string, unknown> = {};
  accessTokenChanges: Record<string, unknown> = {};
  answerChanges: Record<string, unknown> = {};
  readonly #codes = new Map<string, Record<string, string>>();
  readonly #refreshTokens = new Map<string, string>();

  constructor(readonly url = 'https://auth.example.com') {}

  readonly fetch: Fetch = async (url, init) => {
    const path = new URL(url).pathname;
    const form = typeof init.body === 'string' ? Object.fromEntries(new URLSearchParams(init.body)) : {};
    const sent = { method: init.method ?? 'GET', path, headers: new Headers(init.headers), form };
    this.requests.push(sent);
    const answer = this.answers.get(path) ?? this.#answer(sent);
    if (answer instanceof Error) throw answer;
    return new Response(answer.body, { status: answer.status });
  };

  sentTo(path: string): Sent[] {
    return this.requests.filter((request) => request.path === path);
  }

  get tokenRequests(): Sent[] {
    return this.sentTo('/oauth/v2/token');
  }

  /** What the browser does: it opens the address, signs in, and comes back with a query. */
  authorize(url: string): { code: string; state: string; iss: string } {
    const asked = Object.fromEntries(new URL(url).searchParams);
    if (asked['response_type'] !== 'code' || asked['code_challenge_method'] !== 'S256') {
      throw new Error('not a sign-in with PKCE');
    }
    const code = `code-${randomBytes(16).toString('hex')}`;
    this.#codes.set(code, asked);
    return { code, state: asked['state'] ?? '', iss: this.url };
  }

  sign(claims: object, typ: string): string {
    const content = `${base64url({ alg: 'RS256', kid: this.key.kid, typ })}.${base64url(claims)}`;
    return `${content}.${sign('sha256', Buffer.from(content), this.key.privateKey).toString('base64url')}`;
  }

  accessToken(changes: Record<string, unknown> = {}): string {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: this.url,
      sub: PERSON,
      aud: PROJECT,
      exp: now + 900,
      iat: now,
      jti: randomBytes(11).toString('hex'),
      client_id: CLIENT_ID,
      scope: 'openid',
      sid: 'sid0000000000000000001',
      ...this.accessTokenChanges,
      ...changes
    };
    return this.sign(claims, 'at+jwt');
  }

  #answer(sent: Sent): Answer {
    if (sent.path === '/.well-known/openid-configuration') {
      return json({
        issuer: this.url,
        authorization_endpoint: `${this.url}/oauth/v2/authorize`,
        token_endpoint: `${this.url}/oauth/v2/token`,
        jwks_uri: `${this.url}/oauth/v2/keys`,
        revocation_endpoint: `${this.url}/oauth/v2/revoke`,
        end_session_endpoint: `${this.url}/oidc/v1/end_session`,
        ...this.documentChanges
      });
    }
    if (sent.path === '/oauth/v2/keys') return json({ keys: this.published });
    if (sent.method !== 'POST') return { status: 404, body: '' };
    if (!isOurClient(sent)) return json({ error: 'invalid_client' }, 401);
    if (sent.path === '/oauth/v2/token') return this.#tokens(sent.form);
    if (sent.path !== '/oauth/v2/revoke') return { status: 404, body: '' };
    this.revoked.push(sent.form['token'] ?? '');
    return { status: 200, body: '' };
  }

  #tokens(form: Record<string, string>): Answer {
    if (form['grant_type'] === 'client_credentials') {
      return this.#tokenAnswer({ access_token: this.accessToken({ sub: CLIENT_ID, sid: '' }) });
    }
    if (form['grant_type'] === 'refresh_token') {
      const scope = this.#refreshTokens.get(form['refresh_token'] ?? '');
      this.#refreshTokens.delete(form['refresh_token'] ?? '');
      if (scope === undefined) return json({ error: 'invalid_grant' }, 400);
      return this.#tokenAnswer({
        access_token: this.accessToken(),
        refresh_token: this.#newRefreshToken(scope)
      });
    }
    const asked = this.#codes.get(form['code'] ?? '');
    this.#codes.delete(form['code'] ?? '');
    const challenge = createHash('sha256')
      .update(form['code_verifier'] ?? '')
      .digest('base64url');
    if (asked?.['code_challenge'] !== challenge || asked['redirect_uri'] !== form['redirect_uri']) {
      return json({ error: 'invalid_grant' }, 400);
    }
    const scope = asked['scope'] ?? '';
    return this.#tokenAnswer({
      access_token: this.accessToken({ scope }),
      id_token: this.#idToken(asked['nonce']),
      refresh_token: scope.split(' ').includes('offline_access') ? this.#newRefreshToken(scope) : undefined
    });
  }

  #tokenAnswer(tokens: object): Answer {
    return json({ token_type: 'Bearer', expires_in: 900, ...tokens, ...this.answerChanges });
  }

  #newRefreshToken(scope: string): string {
    const token = `refresh-${randomBytes(16).toString('hex')}`;
    this.#refreshTokens.set(token, scope);
    return token;
  }

  #idToken(nonce: string | undefined): string {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: this.url,
      sub: PERSON,
      aud: CLIENT_ID,
      exp: now + 900,
      iat: now,
      auth_time: now,
      sid: 'sid0000000000000000001',
      nonce,
      email: 'person@example.com',
      organizations: [{ organization_number: ORGANIZATION, slug: 'one', name: 'One' }],
      ...this.idTokenChanges
    };
    return this.sign(claims, 'JWT');
  }
}

function isOurClient({ headers }: Sent): boolean {
  const [scheme, value = ''] = (headers.get('authorization') ?? '').split(' ');
  const pair = Buffer.from(value, 'base64').toString().split(':');
  const [clientId, secret] = pair.map((part) => decodeURIComponent(part.replaceAll('+', ' ')));
  return scheme === 'Basic' && pair.length === 2 && clientId === CLIENT_ID && secret === CLIENT_SECRET;
}
