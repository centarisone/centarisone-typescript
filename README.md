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

- Node.js 22 or later, or Cloudflare Workers with a compatibility date of 2024-10-14 or later.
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
export const sealer = new Sealer(setting('COOKIE_SECRET'));
export const pending = new PendingSignIns({ sealer, origin });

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
import { client, pending, redirect, sealer } from './auth.js';

// GET /auth/start?return_to=/orders
export async function start(request: Request): Promise<Response> {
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
    const { accessToken, idClaims, expiresIn = 0 } = await client.exchangeCode(waiting.attempt, answer);
    const session = { sub: idClaims.sub, accessToken, expiresAt: Date.now() + expiresIn * 1000 };
    const value = await sealer.seal('session', session);
    const cookie = `__Host-session=${value}; Path=/; HttpOnly; Secure; SameSite=Lax`;
    return redirect(waiting.returnTo, [done, cookie]);
  } catch (error) {
    if (error instanceof CentarisoneError) return redirect('/sign-in?error=failed', [done]);
    throw error;
  }
}
```

To read the session, call `await sealer.open('session', value)`. It gives `undefined` for a cookie that is not yours. Check `expiresAt` yourself.

### Sign out

```ts
// sign-out.ts
import { client, origin, pending, redirect } from './auth.js';

export async function signOut(request: Request): Promise<Response> {
  if (!(await client.isAvailable())) {
    return new Response('CentarisOne does not answer. You are still signed in.', { status: 503 });
  }
  const url = await client.signOutUrl({ returnTo: `${origin}/bye` });
  const endSession = '__Host-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax';
  return redirect(url, [endSession, ...pending.removeAll(request.headers.get('cookie'))]);
}
```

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
- Before you do anything else with the answer of `refresh`, store the new refresh token. The old one is used up.
- Let one `refresh` run at a time for each sign-in. A refresh token that is used twice ends the whole sign-in.
- If an `UnavailableError` has `requestSent: true`, do not send the code or refresh token again. The person signs in again.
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
- **`the value is too large for a cookie`:** a browser refuses a cookie over 4 KB. Keep the tokens in a store on your server, and only the ID of the session in the cookie.
