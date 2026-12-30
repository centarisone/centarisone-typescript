import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AccessTokenRefusedError,
  AttemptMismatchError,
  IdTokenRefusedError,
  InvalidArgumentError,
  InvalidClientError,
  InvalidGrantError,
  IssuerMismatchError,
  LoginAttempt,
  MissingEndpointError,
  ServiceClient,
  StateMismatchError,
  UnavailableError,
  UnexpectedAnswerError,
  WebClient,
  type ServiceClientOptions,
  type WebClientOptions
} from '../src/index.js';
import { sha256 } from '../src/text.js';
import { readTokenAnswer } from '../src/token-answer.js';
import { vectors } from './contract.js';
import {
  CLIENT_ID,
  CLIENT_SECRET,
  FakeIssuer,
  newKey,
  ORGANIZATION,
  PERSON,
  PROJECT
} from './fake-issuer.js';

const TOKEN = '/oauth/v2/token';
const KEYS = '/oauth/v2/keys';
const DISCOVERY = '/.well-known/openid-configuration';

let issuer: FakeIssuer;
let client: WebClient;

function newClient(changes: Partial<WebClientOptions> = {}): WebClient {
  return new WebClient({
    issuer: issuer.url,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri: 'https://app.example.com/callback',
    projectNumber: PROJECT,
    fetch: issuer.fetch,
    ...changes
  });
}

function newService(changes: Partial<ServiceClientOptions> = {}): ServiceClient {
  return new ServiceClient({
    issuer: issuer.url,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    projectNumber: PROJECT,
    fetch: issuer.fetch,
    ...changes
  });
}

/** A sign-in up to the callback. */
async function atCallback() {
  const { attempt, authorizeUrl } = await client.beginLogin();
  return { attempt, callback: issuer.authorize(authorizeUrl) };
}

async function signIn() {
  const { attempt, callback } = await atCallback();
  return client.exchangeCode(attempt, callback);
}

beforeEach(() => {
  issuer = new FakeIssuer();
  client = newClient();
});

describe('the settings', () => {
  type Case = { name: string; redirect_uri: string; allowed: boolean };
  it.each(vectors<Case[]>('pkce/testcases/web-redirect-uri.json'))('redirectUri: $name', (vector) => {
    const make = () => newClient({ redirectUri: vector.redirect_uri });
    if (vector.allowed) expect(make).not.toThrow();
    else expect(make).toThrow(InvalidArgumentError);
  });

  it.each([
    { clientId: '' },
    { clientSecret: ' ' },
    { clientSecret: undefined as never },
    { projectNumber: '123' },
    { projectNumber: `${PROJECT}\n` },
    { issuer: 'http://auth.example.com' },
    { issuer: 'https://auth.example.com?x=1' },
    { timeoutSeconds: 0 },
    { timeoutSeconds: Number.NaN }
  ])('refuses %j', (changes) => {
    expect(() => newClient(changes)).toThrow(InvalidArgumentError);
  });

  it('sends no request until it is used', () => {
    expect(issuer.requests).toEqual([]);
  });
});

describe('beginLogin', () => {
  type Case = { name: string; input: Record<string, string>; params?: Record<string, string>; error?: true };
  it.each(vectors<Case[]>('pkce/testcases/authorize-url.json'))('$name', async ({ input, params, error }) => {
    issuer.documentChanges = { authorization_endpoint: input['authorization_endpoint'] };
    client = newClient({ clientId: input['client_id'] ?? '', redirectUri: input['redirect_uri'] ?? '' });
    const login = client.beginLogin({
      ...(input['organization_number'] !== undefined && { organizationNumber: input['organization_number'] }),
      ...(input['scope'] !== undefined && { scopes: input['scope'].split(' ') }),
      ...(input['idp_hint'] !== undefined && { idpHint: input['idp_hint'] }),
      ...(input['login_hint'] !== undefined && { loginHint: input['login_hint'] }),
      ...(input['prompt'] !== undefined && { prompt: input['prompt'] })
    });
    if (error) {
      await expect(login).rejects.toThrow(InvalidArgumentError);
      expect(issuer.requests).toEqual([]);
      return;
    }
    const { authorizeUrl, attempt } = await login;
    expect(authorizeUrl.startsWith(input['authorization_endpoint'] ?? '?')).toBe(true);
    const { state, nonce, code_verifier } = attempt.toStored();
    const own = { state, nonce, code_challenge: await sha256(code_verifier) };
    const endpointParams = Object.fromEntries(new URL(input['authorization_endpoint'] ?? '').searchParams);
    expect(Object.fromEntries(new URL(authorizeUrl).searchParams)).toEqual({
      ...endpointParams,
      ...params,
      ...own
    });
  });

  it.each([undefined, 'login', 'login select_account'])(
    'sends an account action with prompt %s',
    async (prompt) => {
      const { authorizeUrl } = await client.beginLogin({ accountAction: 'add_second_factor', prompt });
      const params = new URL(authorizeUrl).searchParams;
      expect(params.get('centarisone_action')).toBe('add_second_factor');
      expect(params.get('prompt')).toBe(prompt ?? 'login');
    }
  );

  it('sends no account action and no prompt of its own', async () => {
    const params = new URL((await client.beginLogin()).authorizeUrl).searchParams;
    expect(params.has('centarisone_action')).toBe(false);
    expect(params.has('prompt')).toBe(false);
  });

  it('reads the discovery document once for sign-ins that start together', async () => {
    await Promise.all([client.beginLogin(), client.beginLogin(), client.beginLogin()]);
    expect(issuer.sentTo(DISCOVERY)).toHaveLength(1);
  });

  it('makes new secrets for every attempt', async () => {
    const [a, b] = [await client.beginLogin(), await client.beginLogin()].map(({ attempt }) =>
      attempt.toStored()
    );
    for (const name of ['state', 'nonce', 'code_verifier'] as const) {
      expect(a?.[name]).toMatch(/^[\w-]{43}$/);
      expect(a?.[name]).not.toBe(b?.[name]);
    }
  });

  it.each([
    { organizationNumber: '1' },
    { organizationNumber: '' },
    { scopes: [] },
    { scopes: ['email', 'openid2'] },
    { accountAction: '' },
    { accountAction: 'add_email', prompt: 'none' },
    { accountAction: 'add_email', prompt: '' }
  ])('refuses %j without a request', async (options) => {
    await expect(client.beginLogin(options)).rejects.toThrow(InvalidArgumentError);
    expect(issuer.requests).toEqual([]);
  });
});

describe('PKCE and HTTP Basic', () => {
  type Challenge = { name: string; code_verifier: string; code_challenge: string };
  it.each(vectors<Challenge[]>('pkce/testcases/pkce-challenge.json'))('$name', async (vector) => {
    expect(await sha256(vector.code_verifier)).toBe(vector.code_challenge);
  });

  type Basic = { name: string; client_id: string; client_secret: string; authorization: string };
  it.each(vectors<Basic[]>('pkce/testcases/basic-auth.json'))('$name', async (vector) => {
    client = newClient({ clientId: vector.client_id, clientSecret: vector.client_secret });
    await expect(client.clientCredentials()).rejects.toThrow(InvalidClientError);
    expect(issuer.tokenRequests[0]?.headers.get('authorization')).toBe(vector.authorization);
  });
});

describe('exchangeCode', () => {
  it('signs a person in', async () => {
    const tokens = await signIn();
    expect(tokens.idClaims).toMatchObject({
      sub: PERSON,
      email: 'person@example.com',
      organizations: [{ organization_number: ORGANIZATION, slug: 'one', name: 'One' }]
    });
    expect(tokens.accessClaims).toMatchObject({ sub: PERSON, aud: PROJECT, client_id: CLIENT_ID });
    expect(tokens.refreshToken).toMatch(/^refresh-/);
    expect(tokens.expiresIn).toBe(900);
    expect(issuer.requests.map(({ path }) => path)).toEqual([DISCOVERY, KEYS, TOKEN]);
    expect(Object.keys(issuer.tokenRequests[0]?.form ?? {})).toEqual([
      'grant_type',
      'code',
      'redirect_uri',
      'code_verifier'
    ]);
  });

  it('goes on with an attempt that was stored', async () => {
    const { attempt, callback } = await atCallback();
    const stored: unknown = JSON.parse(JSON.stringify(attempt.toStored()));
    const tokens = await client.exchangeCode(LoginAttempt.fromStored(stored), callback);
    expect(tokens.idClaims.sub).toBe(PERSON);
  });

  it.each([null, 'text', {}, { state: 'a' }])('refuses %j as a stored attempt', (value) => {
    expect(() => LoginAttempt.fromStored(value)).toThrow(InvalidArgumentError);
  });

  type Flow = { name: string; attempt_state: string; returned_state: string; expect_outcome: string };
  it.each(vectors<Flow[]>('pkce/testcases/pkce-flow.json'))('$name', async (vector) => {
    const { attempt } = await atCallback();
    const stored = LoginAttempt.fromStored({ ...attempt.toStored(), state: vector.attempt_state });
    const callback = { code: 'x', state: vector.returned_state, iss: issuer.url };
    const expected = vector.expect_outcome === 'proceeds' ? InvalidGrantError : StateMismatchError;
    await expect(client.exchangeCode(stored, callback)).rejects.toThrow(expected);
    expect(issuer.tokenRequests).toHaveLength(vector.expect_outcome === 'proceeds' ? 1 : 0);
  });

  it.each([
    ['no state', { state: null }, StateMismatchError],
    ['no iss', { iss: undefined }, IssuerMismatchError],
    ['an iss of somebody else', { iss: 'https://evil.example.com' }, IssuerMismatchError],
    ['no code', { code: null }, InvalidArgumentError],
    ['a blank code', { code: ' ' }, InvalidArgumentError]
  ])('refuses a callback with %s before any request', async (_, change, expected) => {
    const { attempt, callback } = await atCallback();
    await expect(client.exchangeCode(attempt, { ...callback, ...change })).rejects.toThrow(expected);
    expect(issuer.tokenRequests).toEqual([]);
  });

  it('refuses an attempt of another client', async () => {
    const { attempt, callback } = await atCallback();
    const other = newClient({ clientId: 'other' });
    await expect(other.exchangeCode(attempt, callback)).rejects.toThrow(AttemptMismatchError);
    const elsewhere = { ...attempt.toStored(), issuer: 'https://other.example.com' };
    const refused = client.exchangeCode(LoginAttempt.fromStored(elsewhere), callback);
    await expect(refused).rejects.toThrow(AttemptMismatchError);
    expect(issuer.tokenRequests).toEqual([]);
  });

  it('accepts an iss that differs in the last slash only', async () => {
    const { attempt, callback } = await atCallback();
    expect(() => client.checkCallback(attempt, { ...callback, iss: `${issuer.url}/` })).not.toThrow();
  });

  it.each([
    [{ nonce: 'other' }, 'wrong_nonce'],
    [{ nonce: undefined }, 'wrong_nonce'],
    [{ iss: 'https://evil.example.com' }, 'wrong_issuer'],
    [{ aud: 'other' }, 'wrong_audience'],
    [{ exp: 1 }, 'expired'],
    [{ sub: '' }, 'no_subject']
  ])('refuses an ID token with %j', async (changes, reason) => {
    issuer.idTokenChanges = changes;
    await expect(signIn()).rejects.toMatchObject({ name: 'IdTokenRefusedError', reason });
    await expect(signIn()).rejects.toThrow(IdTokenRefusedError);
  });

  it.each([
    [{ client_id: 'other' }, 'wrong_client'],
    [{ sub: 'other' }, 'wrong_subject'],
    [{ aud: '9999999999999999' }, 'wrong_audience']
  ])('refuses an access token with %j', async (changes, reason) => {
    issuer.accessTokenChanges = changes;
    await expect(signIn()).rejects.toMatchObject({ name: 'AccessTokenRefusedError', reason });
  });

  it('needs an ID token', async () => {
    issuer.answerChanges = { id_token: undefined };
    await expect(signIn()).rejects.toThrow(UnexpectedAnswerError);
  });

  it('follows new signing keys, also two in a moment', async () => {
    await signIn();
    for (const kid of ['key-2', 'key-3']) {
      issuer.key = newKey(kid);
      issuer.published = [...issuer.published, issuer.key.jwk];
      expect((await signIn()).idClaims.sub).toBe(PERSON);
    }
  });
});

describe('the answer of the token endpoint', () => {
  type Case = {
    name: string;
    status: number;
    body: string;
    outcome: string;
    access_token?: string;
    id_token?: string;
    refresh_token?: string;
    expires_in?: number;
  };
  const errors: Record<string, unknown> = {
    unexpected: UnexpectedAnswerError,
    invalid_grant: InvalidGrantError,
    invalid_client: InvalidClientError,
    unavailable: UnavailableError
  };

  it.each(vectors<Case[]>('pkce/testcases/token-response.json'))('$name', (vector) => {
    const read = () => readTokenAnswer({ status: vector.status, body: vector.body });
    if (vector.outcome !== 'tokens') {
      expect(read).toThrow(errors[vector.outcome] as never);
      return;
    }
    expect(read()).toEqual({
      accessToken: vector.access_token,
      idToken: vector.id_token,
      refreshToken: vector.refresh_token,
      expiresIn: vector.expires_in
    });
  });

  it('shows only a known OAuth error', async () => {
    issuer.answers.set(TOKEN, { status: 400, body: '{"error":"invalid_scope"}' });
    await expect(client.clientCredentials()).rejects.toMatchObject({
      status: 400,
      oauthError: 'invalid_scope'
    });
    issuer.answers.set(TOKEN, { status: 400, body: '{"error":"echo-of-a-secret"}' });
    await expect(client.clientCredentials()).rejects.toMatchObject({ status: 400, oauthError: undefined });
  });
});

describe('when CentarisOne does not answer', () => {
  const refused = new TypeError('fetch failed', {
    cause: Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
  });
  const dropped = new TypeError('fetch failed', {
    cause: Object.assign(new Error('x'), { code: 'ECONNRESET' })
  });

  it.each([DISCOVERY, KEYS])('spends no code without %s', async (path) => {
    const { attempt, callback } = await atCallback();
    client = newClient();
    issuer.answers.set(path, { status: 503, body: '' });
    const exchange = client.exchangeCode(attempt, callback);
    await expect(exchange).rejects.toMatchObject({ name: 'UnavailableError', requestSent: false });
    expect(issuer.tokenRequests).toEqual([]);
  });

  it.each([
    ['a refused connection', refused, false],
    ['a dropped connection', dropped, true],
    ['another error', new Error('x'), true]
  ])('says after %s whether the code went out', async (_, error, requestSent) => {
    const { attempt, callback } = await atCallback();
    issuer.answers.set(TOKEN, error);
    await expect(client.exchangeCode(attempt, callback)).rejects.toMatchObject({
      name: 'UnavailableError',
      requestSent
    });
    expect(issuer.tokenRequests).toHaveLength(1);
  });

  it('counts the code as sent when the keys to check the answer are missing', async () => {
    await signIn();
    const { attempt, callback } = await atCallback();
    issuer.key = newKey('key-3');
    issuer.answers.set(KEYS, { status: 503, body: '' });
    await expect(client.exchangeCode(attempt, callback)).rejects.toMatchObject({
      name: 'UnavailableError',
      requestSent: true
    });
  });

  it('goes on with the old discovery document', async () => {
    vi.useFakeTimers({ toFake: ['performance', 'Date'] });
    try {
      await signIn();
      vi.advanceTimersByTime(3600_000);
      issuer.answers.set(DISCOVERY, { status: 503, body: '' });
      await signIn();
      await signIn();
      expect(issuer.sentTo(DISCOVERY)).toHaveLength(2);
      vi.advanceTimersByTime(60_000);
      await signIn();
      expect(issuer.sentTo(DISCOVERY)).toHaveLength(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('refuses the discovery document of another issuer', async () => {
    issuer.documentChanges = {
      issuer: 'https://evil.example.com',
      authorization_endpoint: 'https://evil.example.com/a',
      token_endpoint: 'https://evil.example.com/t',
      jwks_uri: 'https://evil.example.com/k',
      revocation_endpoint: undefined,
      end_session_endpoint: undefined
    };
    await expect(client.beginLogin()).rejects.toThrow(UnavailableError);
  });

  it('isAvailable waits at most 3 seconds, and stops the request', async () => {
    vi.useFakeTimers();
    try {
      let signal: AbortSignal | null | undefined;
      client = newClient({
        fetch: (_, init) => {
          signal = init.signal;
          return new Promise(() => {});
        }
      });
      const answer = client.isAvailable();
      await vi.advanceTimersByTimeAsync(2999);
      expect(signal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(await answer).toBe(false);
      expect(signal?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('leaves no timer behind', async () => {
    vi.useFakeTimers();
    try {
      await signIn();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('no answer comes from a cache of fetch', async () => {
    const caches: unknown[] = [];
    client = newClient({
      fetch: (url, init) => {
        caches.push(init.cache);
        return issuer.fetch(url, init);
      }
    });
    await signIn();
    expect(caches).toEqual(['no-store', 'no-store', 'no-store']);
  });

  it('isAvailable asks every time', async () => {
    expect(await client.isAvailable()).toBe(true);
    issuer.answers.set(DISCOVERY, { status: 503, body: '' });
    expect(await client.isAvailable()).toBe(false);
    issuer.answers.set(DISCOVERY, { status: 200, body: '<html>' });
    expect(await client.isAvailable()).toBe(false);
    expect(issuer.requests).toHaveLength(3);
  });
});

describe('after the sign-in', () => {
  it('refreshes once with each refresh token', async () => {
    const { refreshToken = '' } = await signIn();
    const refreshed = await client.refresh(refreshToken);
    expect(refreshed.refreshToken).not.toBe(refreshToken);
    expect(refreshed.accessClaims.sub).toBe(PERSON);
    await expect(client.refresh(refreshToken)).rejects.toThrow(InvalidGrantError);
    await expect(client.refresh('')).rejects.toThrow(InvalidArgumentError);
  });

  it('refuses a refresh without a new refresh token', async () => {
    const { refreshToken = '' } = await signIn();
    issuer.answerChanges = { refresh_token: undefined };
    await expect(client.refresh(refreshToken)).rejects.toThrow(UnexpectedAnswerError);
    issuer.answerChanges = {};
    const again = (await signIn()).refreshToken ?? '';
    issuer.answerChanges = { refresh_token: again };
    await expect(client.refresh(again)).rejects.toThrow(UnexpectedAnswerError);
  });

  it('gets a token for its own service account', async () => {
    const { accessClaims } = await client.clientCredentials();
    expect(accessClaims).toMatchObject({ sub: CLIENT_ID, sid: '' });
    issuer.accessTokenChanges = { client_id: 'other' };
    await expect(client.clientCredentials()).rejects.toThrow(AccessTokenRefusedError);
    issuer.accessTokenChanges = {};
    vi.spyOn(issuer, 'accessToken').mockReturnValueOnce(issuer.accessToken({ sub: PERSON }));
    await expect(client.clientCredentials()).rejects.toMatchObject({ reason: 'wrong_subject' });
  });

  it('gets a token for a service that has no redirect address', async () => {
    const service = newService();
    expect(issuer.requests).toEqual([]);
    const { accessToken, accessClaims } = await service.clientCredentials();
    expect(accessToken).toMatch(/^ey/);
    expect(accessClaims).toMatchObject({ sub: CLIENT_ID, client_id: CLIENT_ID, aud: PROJECT });
    expect(issuer.tokenRequests.map(({ form }) => form)).toEqual([{ grant_type: 'client_credentials' }]);
    vi.spyOn(issuer, 'accessToken').mockReturnValueOnce(issuer.accessToken({ sub: PERSON }));
    await expect(service.clientCredentials()).rejects.toMatchObject({ reason: 'wrong_subject' });
  });

  it.each([
    { issuer: 'http://auth.example.com' },
    { clientId: '' },
    { clientSecret: '' },
    { projectNumber: '123' }
  ])('refuses a service with %j', (wrong) => {
    expect(() => newService(wrong)).toThrow(InvalidArgumentError);
  });

  it('revokes', async () => {
    await client.revoke('refresh-1');
    expect(issuer.revoked).toEqual(['refresh-1']);
    expect(issuer.sentTo('/oauth/v2/revoke')[0]?.form).toEqual({
      token: 'refresh-1',
      token_type_hint: 'refresh_token'
    });
    issuer.answers.set('/oauth/v2/revoke', { status: 500, body: '' });
    await expect(client.revoke('refresh-1')).rejects.toThrow(UnavailableError);
    await expect(client.revoke('')).rejects.toThrow(InvalidArgumentError);
  });

  type Case = { name: string; input: Record<string, string>; params: Record<string, string> };
  it.each(vectors<Case[]>('pkce/testcases/sign-out-url.json'))(
    'signOutUrl: $name',
    async ({ input, params }) => {
      client = newClient({ clientId: input['client_id'] ?? '' });
      const url = await client.signOutUrl({
        idToken: input['id_token'],
        returnTo: input['return_to'],
        state: input['state']
      });
      expect(url.split('?')[0]).toBe(input['end_session_endpoint']);
      expect(Object.fromEntries(new URL(url).searchParams)).toEqual(params);
    }
  );

  it('says which endpoint is missing', async () => {
    issuer.documentChanges = { revocation_endpoint: null, end_session_endpoint: undefined };
    await expect(client.revoke('x')).rejects.toThrow(new MissingEndpointError('revocation_endpoint'));
    await expect(client.signOutUrl()).rejects.toThrow(new MissingEndpointError('end_session_endpoint'));
  });
});
