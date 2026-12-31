# Constraints: guardrails and guidelines

The CentarisOne SDK for JavaScript servers. The checks run in `.github/workflows/ci.yml` and with `pnpm check`.

## Guardrails

### Must

- **Format, lint, types, tests and build pass:** `pnpm check`.
- **The Workers tests pass:** `pnpm test:workers`.
- **The contract decides the behavior:** every file in `contract/auth/` matches its checksum, and every vector file has a test with its number of cases. Check: `test/contract.test.ts`.
  - Exception: `begin-login-redirect-uri.json` and `redirect-uri.json` are for a desktop program, which this SDK does not support. Owner: Nanda. Until a product needs it.
  - Exception: the caller that starts a fetch of the keys waits for the whole fetch, not for 2 seconds as in `jwks-cache.md`. On Cloudflare Workers the fetch ends with that caller, and the SDK cannot see where it runs. Everybody else waits 2 seconds. A fetch that ends early counts as failed, so somebody who sends made-up key IDs and leaves can delay a new key, for 5 minutes at most. Owner: Nanda. Until the contract says it.
  - Exception: `accountAction` of `beginLogin` sends `centarisone_action`, which `web-client.md` does not name. Only My Account may use it, and without it the address is that of the contract. Owner: Nanda. Until the contract says it.
- **No runtime dependency:** `package.json` has no `dependencies`. Check: `test/package.test.ts`.
- **No `node:` import in `src`:** the types of Node.js are not in `tsconfig.build.json`. Check: `pnpm typecheck`.
- **No secret shows:** a new type or error that touches a secret, code, verifier, `state`, `nonce` or token gets a case in `test/secrets.test.ts`.
- **The examples in the README compile:** `test/readme.test.ts`.
- **A wrong `state` or `iss` sends no request:** `test/web-client.test.ts`.
- **A code or refresh token goes out one time:** no retry and no redirect. Check: `test/http.test.ts` and `test/web-client.test.ts`.

### Won't

- Weaken this file to make a change pass.
- Accept an algorithm other than RS256: `test/jwt.test.ts`.
- Read a claim that is not in the contract: checked in review.
- Store a token, or set a cookie without the application: checked in review.
- Write to the console: the rule `no-console` in `.oxlintrc.json`.

## Guidelines

### Should

- **One helper for all frameworks:** use `Request`, `Response` and plain text, not the types of one framework.
- **Test through the public functions** with `test/fake-issuer.ts`, not through a mock of an internal part.
