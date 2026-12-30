import { describe, expect, it } from 'vitest';
import {
  CentarisoneError,
  checkPermission,
  ForbiddenError,
  InvalidArgumentError,
  UnauthorizedError,
  UnavailableError,
  UnexpectedAnswerError,
  type Fetch
} from '../src/index.js';
import { vectors } from './contract.js';

type Case = {
  name: string;
  status: number;
  body: string;
  allowed?: boolean;
  reason: string;
  by?: string | null;
};

const REFUSALS: Record<string, new (...args: never[]) => CentarisoneError> = {
  unauthorized: UnauthorizedError,
  forbidden: ForbiddenError,
  unexpected: UnexpectedAnswerError
};

const answering =
  (status: number, body: string): Fetch =>
  async () =>
    new Response(body, { status });

const noRequest: Fetch = async () => expect.fail('a request went out');
const failing: Fetch = async () => Promise.reject(new TypeError('fetch failed'));

const question = { issuer: 'https://auth.example.com/', accessToken: 'a.b.c', permission: 'stock.update' };

describe('checkPermission', () => {
  it.each(vectors<Case[]>('verify/testcases/authz-check.json'))('$name', async (vector) => {
    const check = checkPermission({ ...question, fetch: answering(vector.status, vector.body) });
    if (vector.allowed === undefined) {
      await expect(check).rejects.toThrow(REFUSALS[vector.reason]);
    } else {
      const { allowed, reason, by } = vector;
      expect(await check).toEqual({ allowed, reason, by: by ?? undefined });
    }
  });

  it('sends the question once, with the token as bearer', async () => {
    const sent: [string, RequestInit | undefined][] = [];
    const resource = { type: 'outlet', id: 'o1', attributes: { outlet_id: 'o1' } };
    await checkPermission({
      ...question,
      resource,
      context: { ip: '10.0.0.1' },
      fetch: async (url, init) => {
        sent.push([url, init]);
        return new Response(
          '{"type":"success","code":"success","data":{"allowed":true,"reason":"role","by":"manager"}}'
        );
      }
    });
    expect(sent).toHaveLength(1);
    const [url, init] = sent[0] ?? [];
    expect(url).toBe('https://auth.example.com/api/v1/authz/check');
    expect(init).toMatchObject({ method: 'POST', redirect: 'manual' });
    expect(new Headers(init?.headers).get('authorization')).toBe('Bearer a.b.c');
    expect(JSON.parse(String(init?.body))).toEqual({
      permission: 'stock.update',
      resource,
      context: { ip: '10.0.0.1' }
    });
  });

  it.each(['', 'a b', 'a\r\nx: y', 'tokén'])(
    'refuses the token %j without a request',
    async (accessToken) => {
      await expect(checkPermission({ ...question, accessToken, fetch: noRequest })).rejects.toThrow(
        UnauthorizedError
      );
    }
  );

  it('refuses an issuer without https, and a resource that is not JSON', async () => {
    const plain = checkPermission({ ...question, issuer: 'http://auth.example.com', fetch: noRequest });
    await expect(plain).rejects.toThrow(InvalidArgumentError);
    const attributes = { size: 1n };
    const notJson = checkPermission({
      ...question,
      resource: { type: 'a', id: 'b', attributes },
      fetch: noRequest
    });
    await expect(notJson).rejects.toThrow(InvalidArgumentError);
  });

  it('says that there was no answer', async () => {
    await expect(checkPermission({ ...question, fetch: failing })).rejects.toThrow(UnavailableError);
  });
});
