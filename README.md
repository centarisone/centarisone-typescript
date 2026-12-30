# centarisone-typescript

The CentarisOne SDK for a server that runs JavaScript: sign-in, token checks and permission checks.

Status: in development. It is not published yet.

Docs: [Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

## Overview

- `WebClient` signs people in to an application that keeps a client secret on its server.
- `Verifier` checks the access tokens that an API receives, and `checkPermission` asks CentarisOne for a decision.
- `PendingSignIns` and `Sealer` make encrypted cookies. Your application sends them. The SDK stores no token.
- It runs on Node.js 22 or later and on Cloudflare Workers. It has no dependency.
- It does not run in a browser, because a browser must never hold a token. It has no client for a desktop program.

### Which frontend needs it

- **A frontend with a server that runs JavaScript, such as SvelteKit:** use this SDK on that server.
- **A frontend without its own server, such as a Vue application:** use the SDK in the language of your API. The browser only opens the sign-in address of that API and gets an `HttpOnly` cookie.

## Prerequisites

- Node.js 22 or later, or Cloudflare Workers with a compatibility date of 2025-04-01 or later and the flag `nodejs_compat`.
- An application in CentarisOne, with its client ID, client secret, callback address and project number.

## Install

The package is not published. Until then, build a file from this repository and add that file to your application:

```bash
pnpm install && pnpm build && pnpm pack
```

## Usage

The examples use `Request` and `Response`, which SvelteKit, Hono, Next.js and Workers all have.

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

`renewals` keeps one renewal at a time in one Node.js process. On Cloudflare Workers, or with more than one server, use a lock in your store in place of it:

1. Take the lock of the session, and then call `renew`. It reads the session again, because the old refresh token must not go out a second time.
2. Store the renewed session with an update that does not insert, so that a session that ended does not come back.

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

`isAvailable` says that CentarisOne answers. It does not say that CentarisOne ended the session. `revoke` can hold this answer for `timeoutSeconds`; on Workers, give it to `waitUntil` in place of `await`. If people share a computer, decide if a sign-out must also work while CentarisOne is down: it then ends your session, and the next sign-in can go through without a question. Give an open route that calls `isAvailable` a rate limit: each call sends a request.

### Call an API from a service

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

The SDK keeps no token, and there is no refresh token. If you keep one, ask again before `expiresIn` seconds are over. A `WebClient` has `clientCredentials` too.

### Protect an API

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

### What your application must do

- Send the cookies of `pending` to the browser that started the sign-in. Without them, a link can sign a person in to the account of somebody else.
- Before you act on a callback with `error`, call `checkCallback`. If it throws, ignore the callback and keep the attempt.
- Never send a token to the browser in the data of a page.
- Take the tokens out of an answer by name. `{ ...tokens }` and `JSON.stringify(tokens)` leave them out, so that no log shows them.
- `revoke` ends every refresh token that your application has from the same sign-in at CentarisOne, not only the one you send.
- Before you do anything else with the answer of `refresh`, store the new refresh token. The old one is used up.
- Let one `refresh` run at a time for each sign-in. A refresh token that is used twice ends the whole sign-in.
- If an `UnavailableError` has `requestSent: true`, do not send the code or refresh token again. The person signs in again.
- A `Verifier` also accepts the token of a service account of your project. If only people may call your API, refuse a token whose `sub` is equal to its `client_id`.
- `roles` and `permissions` of a token do not show conditions and policies. If your project uses them, call `checkPermission`.

Limit: a cookie cannot be used up in one step. If one callback arrives twice at the same moment, both can send the code, and CentarisOne ends that sign-in. The person signs in again. To prevent this, keep `attempt.toStored()` in a store of your own that reads and deletes in one step.

## Configuration

- `fetch`: a function in place of the global `fetch`. A container uses it to reach CentarisOne at another address.
- `timeoutSeconds`: the limit for one request with its answer. The default is 10.

## Project Structure

```text
src/                 the SDK, with one file for each subject
test/                tests that run in Node.js
test/workers/        tests that run in the runtime of Cloudflare Workers
contract/auth/       a copy of the contract that all SDKs share
```

## Test

```bash
pnpm check
```

`pnpm test:workers` runs the tests in the runtime of Cloudflare Workers.

## Troubleshooting

- **`issuer is not an https address`:** plain `http` works for `localhost`, `127.0.0.1` and `[::1]` only, not for a name such as `auth.localhost`.
- **`the value is too large for a cookie`:** a browser refuses a cookie over 4 KB. The access token of a person with many permissions can be larger. Keep the tokens in a store, and only the ID of the session in the cookie.
