# CentarisOne TypeScript SDK

Official CentarisOne SDK for JavaScript servers. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API and no client for a desktop program.

Docs: [Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

## Overview

- `WebClient` signs people in to an application that keeps a client secret on its server.
- `ServiceClient` gets tokens for a service account without a person.
- `Verifier` checks access tokens, and `checkPermission` asks CentarisOne for a decision.
- `PendingSignIns` and `Sealer` build encrypted cookies. Your application sends them. The SDK stores no token.
- It runs on Node.js 22 or later and on Cloudflare Workers. It has no runtime dependency.
- It does not run in a browser, because a browser must never hold a token.
- For a frontend without a server of its own (such as Vue or React), use the SDK in the language of your API.

## Requirements

- Node.js 22 or later, or Cloudflare Workers with compatibility date `2025-04-01` or later and the flag `nodejs_compat`.
- A CentarisOne application with its client ID, client secret, callback address and project number.

## Install

Install the package from npm:

```bash
pnpm add centarisone
```

To install an unreleased version from GitHub, clone `https://github.com/centarisone/centarisone-typescript`, pack it, and install the tarball by its path:

```bash
pnpm install && pnpm build && pnpm pack
pnpm add <path-to-repo>/centarisone-<version>.tgz
```

## Web application

The examples use `Request` and `Response`, which SvelteKit, Hono, Next.js and Workers all support. Every code block compiles in CI (`test/readme.test.ts`).

### Set up

```ts
// auth.ts
import { PendingSignIns, Sealer, WebClient } from 'centarisone';

export type Session = { sub: string; accessToken: string; refreshToken: string; expiresAt: number; startedAt: number };

function setting(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is missing`);
  return value;
}

export const origin = 'https://app.example.com';

// Make these one time and share them. They send no request until you use them.
export const client = new WebClient({
  issuer: setting('CENTARISONE_ISSUER'),
  clientId: setting('CENTARISONE_CLIENT_ID'),
  clientSecret: setting('CENTARISONE_CLIENT_SECRET'),
  projectNumber: setting('CENTARISONE_PROJECT_NUMBER'),
  redirectUri: `${origin}/auth/callback`
});
export const pending = new PendingSignIns({ sealer: new Sealer(setting('COOKIE_SECRET')), origin });

// Replace this with a store that all your servers share, such as a database. Encrypt what you store.
export const sessions = new Map<string, Session>();
export const SESSION_SECONDS = 30 * 24 * 3600;
export const sessionCookie = (id: string, seconds: number) =>
  `__Host-session=${id}; Path=/; Max-Age=${seconds}; HttpOnly; Secure; SameSite=Lax`;

export function redirect(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ location, 'cache-control': 'no-store' });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(null, { status: 303, headers });
}
```

### Sign in

```ts
// sign-in.ts
import { CentarisoneError } from 'centarisone';
import { client, pending, redirect, SESSION_SECONDS, sessionCookie, sessions } from './auth.js';
import { endSession } from './session.js';

// GET /auth/start?return_to=/orders
export async function start(request: Request): Promise<Response> {
  if (!(await client.isAvailable())) return redirect('/sign-in?error=unavailable');
  const returnTo = new URL(request.url).searchParams.get('return_to');
  const { attempt, authorizeUrl } = await client.beginLogin();
  return redirect(authorizeUrl, await pending.add(request.headers.get('cookie'), attempt, returnTo));
}

// GET /auth/callback
export async function callback(request: Request): Promise<Response> {
  const query = new URL(request.url).searchParams;
  const answer = { code: query.get('code'), state: query.get('state'), iss: query.get('iss') };
  const waiting = await pending.find(request.headers.get('cookie'), answer.state);
  if (waiting === undefined) return redirect('/sign-in?error=expired');

  try {
    client.checkCallback(waiting.attempt, answer);
  } catch {
    return new Response('This is not the answer to your sign-in.', { status: 400 });
  }

  const done = await pending.remove(waiting.attempt);
  if (query.has('error')) return redirect('/sign-in?error=refused', [done]);
  try {
    // Before the code goes out: a `revoke` after it also ends the new refresh token.
    const earlier = /(?:^|; )__Host-session=([\w-]+)/.exec(request.headers.get('cookie') ?? '');
    if (earlier?.[1]) await endSession(earlier[1]);
    const tokens = await client.exchangeCode(waiting.attempt, answer);
    const { accessToken, refreshToken = '', expiresIn = 0 } = tokens;
    const id = crypto.randomUUID();
    const startedAt = Date.now();
    const expiresAt = startedAt + expiresIn * 1000;
    sessions.set(id, { sub: tokens.idClaims.sub, accessToken, refreshToken, expiresAt, startedAt });
    return redirect(waiting.returnTo, [done, sessionCookie(id, SESSION_SECONDS)]);
  } catch (error) {
    if (error instanceof CentarisoneError) return redirect('/sign-in?error=failed', [done]);
    throw error;
  }
}
```

My Account can also pass `accountAction` to `beginLogin` (such as `add_second_factor`), which sets `prompt=login` by default. CentarisOne refuses `centarisone_action` from any other application.

### Use and renew the session

```ts
// session.ts
import { InvalidClientError, UnavailableError } from 'centarisone';
import { client, SESSION_SECONDS, sessions, type Session } from './auth.js';

const renewals = new Map<string, Promise<Session | undefined>>();
const isLive = ({ expiresAt }: Session) => expiresAt > Date.now() + 30_000;

// `undefined`: the person signs in again. An error: log it, answer 503 and keep the session.
export async function liveSession(id: string): Promise<Session | undefined> {
  const session = sessions.get(id);
  if (session !== undefined && Date.now() > session.startedAt + SESSION_SECONDS * 1000) {
    await endSession(id);
    return undefined;
  }
  if (session === undefined || isLive(session)) return session;
  const renewal = renewals.get(id) ?? renew(id).finally(() => renewals.delete(id));
  renewals.set(id, renewal);
  return renewal;
}

export async function endSession(id: string): Promise<void> {
  const session = sessions.get(id);
  sessions.delete(id);
  try {
    if (session?.refreshToken) await client.revoke(session.refreshToken);
  } catch (error) {
    console.error('the refresh token is not revoked', error);
  }
}

async function renew(id: string): Promise<Session | undefined> {
  // Read it again: somebody else can have renewed it since.
  const session = sessions.get(id);
  if (session === undefined || isLive(session)) return session;
  try {
    const { accessToken, refreshToken, expiresIn = 0, accessClaims } = await client.refresh(session.refreshToken);
    if (accessClaims.sub !== session.sub) throw new Error('the token is for another person');
    if (!sessions.has(id)) return undefined; // signed out in the meantime
    const renewed = { ...session, accessToken, refreshToken, expiresAt: Date.now() + expiresIn * 1000 };
    sessions.set(id, renewed);
    return renewed;
  } catch (error) {
    if (error instanceof InvalidClientError) throw error;
    if (error instanceof UnavailableError && !error.requestSent) throw error;
    sessions.delete(id);
    return undefined;
  }
}
```

`renewals` keeps one renewal at a time in one Node.js process. On Cloudflare Workers, or with more than one server, use a lock in your store instead:

1. Take the lock of the session, then call `renew`. It reads the session again so an old refresh token never goes out twice.
2. Store the renewed session with an update that does not insert, so an ended session does not return.

### Sign out

```ts
// sign-out.ts
import { client, origin, pending, redirect, sessionCookie } from './auth.js';
import { endSession } from './session.js';

// POST only, with the CSRF check of your framework: a link may not sign a person out.
export async function signOut(request: Request, sessionId: string): Promise<Response> {
  if (!(await client.isAvailable())) {
    return new Response('CentarisOne does not answer. You are still signed in.', { status: 503 });
  }
  const url = await client.signOutUrl({ returnTo: `${origin}/bye` });
  // The browser can fail to reach CentarisOne, so this ends the refresh token too.
  await endSession(sessionId);
  return redirect(url, [sessionCookie('', 0), ...pending.removeAll(request.headers.get('cookie'))]);
}
```

`isAvailable` checks whether CentarisOne answers, not whether it ended a session. If CentarisOne is down, do not clear the local session alone. On a shared computer, the session at CentarisOne stays open, so the next sign-in passes without a password. `revoke` can take up to `timeoutSeconds`; on Workers, pass it to `waitUntil`. Give an open route that calls `isAvailable` a rate limit.

### What your application must do

- Send the cookies of `pending` to the browser that started the sign-in.
- Call `checkCallback` before acting on a callback with `error`. If it throws, ignore the callback and keep the attempt.
- Never send a token to the browser in page data.
- Read tokens from a result by property name. `{ ...tokens }` and `JSON.stringify(tokens)` omit them so logs do not show them.
- `revoke` ends every refresh token that your application has from the same sign-in at CentarisOne.
- Store the new refresh token from `refresh` before anything else, and run one `refresh` at a time per sign-in.
- If an `UnavailableError` has `requestSent: true`, do not send the code or refresh token again. The person signs in again.
- A cookie cannot be deleted atomically. If two copies of one callback arrive together, keep `attempt.toStored()` in a store with atomic read-and-delete.

## Service

A job or an API that signs nobody in uses the service account of its own application. It needs no callback address.

```ts
// service.ts
import { ServiceClient } from 'centarisone';

const service = new ServiceClient({
  issuer: 'https://auth.example.com',
  clientId: process.env['CENTARISONE_CLIENT_ID'] ?? '',
  clientSecret: process.env['CENTARISONE_CLIENT_SECRET'] ?? '',
  projectNumber: '1234567890123456'
});

export async function readOrders(): Promise<Response> {
  const { accessToken } = await service.clientCredentials();
  return fetch('https://api.example.com/orders', { headers: { authorization: `Bearer ${accessToken}` } });
}
```

The SDK keeps no token, and there is no refresh token. Ask again before `expiresIn` seconds pass. `WebClient` has `clientCredentials` too.

## API

Check access tokens locally with `Verifier`, and call `checkPermission` when your project uses conditions or policies.

```ts
// api.ts
import { AccessTokenRefusedError, checkPermission, ForbiddenError, UnauthorizedError, Verifier } from 'centarisone';

const issuer = 'https://auth.example.com';
const verifier = new Verifier({ issuer, projectNumber: '1234567890123456' });

export async function updateStock(request: Request): Promise<Response> {
  const accessToken = request.headers.get('authorization')?.replace(/^Bearer /i, '') ?? '';
  try {
    const { sub } = await verifier.verifyAccessToken(accessToken);
    const resource = { type: 'stock', id: '42', attributes: { outlet: 'north' } };
    const decision = await checkPermission({ issuer, accessToken, permission: 'stock.update', resource });
    if (!decision.allowed) return new Response(null, { status: 403 });
    return Response.json({ updatedBy: sub });
  } catch (error) {
    if (error instanceof AccessTokenRefusedError || error instanceof UnauthorizedError) {
      return new Response(null, { status: 401 });
    }
    if (error instanceof ForbiddenError) return new Response(null, { status: 403 });
    // CentarisOne did not answer. That says nothing about the token.
    return new Response(null, { status: 503 });
  }
}
```

`Verifier` also accepts tokens from a service account of your project. If only people may call your API, refuse a token whose `sub` equals `client_id`. `roles` and `permissions` do not include conditions or deny policies; call `checkPermission` when your project uses them.

## Errors

Every error extends `CentarisoneError` and holds no secret, code, verifier, nonce, state or token.

| Error | Meaning |
| --- | --- |
| `AttemptMismatchError`, `StateMismatchError`, `IssuerMismatchError` | The callback does not match the attempt or issuer. No request went out. |
| `IdTokenRefusedError`, `AccessTokenRefusedError` | A token check failed. `reason` names the failed check. |
| `InvalidGrantError` | The code or refresh token no longer works. The person signs in again. |
| `InvalidClientError` | The client ID or client secret is wrong. |
| `UnavailableError` | CentarisOne could not be reached, or answered 429 or 5xx. `requestSent` says whether the code or refresh token may be used up. |
| `UnauthorizedError`, `ForbiddenError` | `checkPermission` refused the token (401) or the organization access (403). |
| `UnexpectedAnswerError`, `MissingEndpointError`, `InvalidArgumentError` | An answer outside the contract, a missing discovery endpoint, or a wrong argument. |

## Configuration

- `fetch`: a function in place of the global `fetch`. A container uses it to reach CentarisOne at another address.
- `timeoutSeconds`: the limit for one request with its answer. The default is 10.

## Project structure

```text
src/                 the SDK, with one file for each subject
test/                tests that run in Node.js
test/workers/        tests that run in the runtime of Cloudflare Workers
contract/auth/       a copy of the contract that all SDKs share
```

## Checks

```bash
pnpm check
pnpm test:workers
```

## Troubleshooting

- **`issuer is not an https address`:** plain `http` works for `localhost`, `127.0.0.1` and `[::1]` only, not for a name such as `auth.localhost`.
- **`the value is too large for a cookie`:** a browser refuses a cookie over 4 KB. Keep tokens in a server store and only the session ID in the cookie.
