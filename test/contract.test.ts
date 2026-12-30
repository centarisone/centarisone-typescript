import { appendFileSync, cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CONTRACT, filesOf, problemsOf, vectors } from './contract.js';

/** The number of cases of each vector file, so that a new case is not passed over unseen. */
const CASES: Record<string, number> = {
  'core/testcases/discovery.json': 17,
  'core/testcases/jwks-cache.json': 7,
  'core/testcases/jwt-verify.json': 16,
  'pkce/testcases/authorize-url.json': 8,
  'pkce/testcases/basic-auth.json': 3,
  'pkce/testcases/pkce-challenge.json': 3,
  'pkce/testcases/pkce-flow.json': 3,
  'pkce/testcases/sign-out-url.json': 3,
  'pkce/testcases/token-response.json': 23,
  'pkce/testcases/web-redirect-uri.json': 18,
  'verify/testcases/access-token.json': 28,
  'verify/testcases/authz-check.json': 15,
  'verify/testcases/id-token.json': 30
};

/** Rules of a program on the person's own machine, which this SDK does not support. */
const DESKTOP_ONLY = ['pkce/testcases/begin-login-redirect-uri.json', 'pkce/testcases/redirect-uri.json'];

describe('the copy of the contract', () => {
  let copy: string;

  beforeEach(() => {
    copy = join(mkdtempSync(join(tmpdir(), 'contract-')), 'contract');
    cpSync(CONTRACT, copy, { recursive: true });
  });

  afterEach(() => rmSync(join(copy, '..'), { recursive: true }));

  it('matches its checksums', () => {
    expect(problemsOf(CONTRACT)).toEqual([]);
  });

  it('shows a changed, an extra and a missing file', () => {
    appendFileSync(join(copy, 'auth/README.md'), ' ');
    writeFileSync(join(copy, 'auth/pkce/testcases/more.json'), '[]');
    rmSync(join(copy, 'auth/core/discovery.md'));
    expect(problemsOf(copy).toSorted()).toEqual([
      'changed: auth/README.md',
      'extra: auth/pkce/testcases/more.json',
      'missing: auth/core/discovery.md'
    ]);
  });

  it('has a known number of cases in each vector file', () => {
    const files = filesOf(CONTRACT)
      .filter((file) => file.endsWith('.json'))
      .map((file) => file.slice('auth/'.length));
    expect(files).toEqual([...Object.keys(CASES), ...DESKTOP_ONLY].toSorted());
    for (const [file, count] of Object.entries(CASES)) {
      const content = vectors<unknown[] | { cases: unknown[] }>(file);
      expect((Array.isArray(content) ? content : content.cases).length, file).toBe(count);
    }
  });
});
