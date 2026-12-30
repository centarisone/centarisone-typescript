import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { InvalidArgumentError, LoginAttempt, PendingSignIns, safeReturnTo, Sealer } from '../src/index.js';

const SECRET = 'a secret of the application, long enough';
const ORIGIN = 'https://app.example.com';

/** Keeps cookies as a browser does. */
class Browser {
  readonly jar = new Map<string, string>();

  get header(): string {
    return [...this.jar].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  take(setCookies: string[]): void {
    for (const cookie of setCookies) {
      const [pair = '', ...attributes] = cookie.split('; ');
      const [name = '', value = ''] = pair.split(/=(.*)/s);
      if (attributes.includes('Max-Age=0')) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }
}

const attemptOf = (state: string) =>
  LoginAttempt.fromStored({
    state,
    nonce: 'n'.repeat(43),
    code_verifier: 'v'.repeat(43),
    redirect_uri: `${ORIGIN}/callback`,
    issuer: 'https://auth.example.com',
    client_id: '1234567890123456-abcdefghijklmnopqrstuvwxyz012345.app-client.centarisone.com'
  });

describe('PendingSignIns', () => {
  const pending = new PendingSignIns({ sealer: new Sealer(SECRET), origin: ORIGIN });
  let browser: Browser;

  beforeEach(() => {
    browser = new Browser();
    vi.useFakeTimers({ toFake: ['Date'], now: 1_800_000_000_000 });
  });

  afterEach(() => void vi.useRealTimers());

  async function start(state: string, returnTo?: string) {
    browser.take(await pending.add(browser.header, attemptOf(state), returnTo));
    vi.advanceTimersByTime(1000);
  }

  const isWaiting = async (state: string) => (await pending.find(browser.header, state)) !== undefined;

  it('keeps two tabs apart', async () => {
    await start('one', '/orders?page=2');
    await start('two');
    const one = await pending.find(browser.header, 'one');
    expect(one?.attempt.toStored()).toEqual(attemptOf('one').toStored());
    expect(one?.returnTo).toBe('/orders?page=2');
    browser.take([await pending.remove(attemptOf('one'))]);
    expect([await isWaiting('one'), await isWaiting('two')]).toEqual([false, true]);
  });

  it('writes cookies that only this host gets, over https', async () => {
    const [cookie = ''] = await pending.add(null, attemptOf('one'));
    expect(cookie).toMatch(
      /^__Host-centarisone_sign_in_[\w-]{10}=[\w-]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/
    );
    expect(cookie).not.toContain('n'.repeat(43));
    const local = new PendingSignIns({ sealer: new Sealer(SECRET), origin: 'http://localhost:3000' });
    const [plain = ''] = await local.add(undefined, attemptOf('one'));
    expect(plain).toMatch(/^centarisone_sign_in_/);
    expect(plain).not.toContain('Secure');
  });

  it('drops the oldest of six', async () => {
    const states = ['1', '2', '3', '4', '5', '6'];
    for (const state of states) await start(state);
    const found = await Promise.all(states.map(isWaiting));
    expect(found).toEqual([false, true, true, true, true, true]);
    expect(browser.header.length).toBeLessThan(4000);
  });

  it('drops old ones when the addresses to return to are long', async () => {
    const states = ['1', '2', '3', '4', '5'];
    for (const state of states) await start(state, `/${'x'.repeat(900)}`);
    expect(browser.header.length).toBeLessThan(4000);
    expect(await isWaiting('5')).toBe(true);
  });

  it('forgets one after ten minutes, and cleans up', async () => {
    await start('old');
    vi.advanceTimersByTime(600_000);
    expect(await isWaiting('old')).toBe(false);
    await start('new');
    expect(browser.jar.size).toBe(1);
  });

  it('refuses a cookie that was changed, moved or sealed by another', async () => {
    await start('one');
    await start('two');
    const [[one = '', valueOne = ''] = [], [two = '', valueTwo = ''] = []] = [...browser.jar];
    browser.jar.set(one, valueTwo);
    browser.jar.set(two, `${valueOne.slice(0, -2)}AA`);
    expect([await isWaiting('one'), await isWaiting('two')]).toEqual([false, false]);
    browser.jar.clear();
    const other = new PendingSignIns({ sealer: new Sealer(`${SECRET}2`), origin: ORIGIN });
    browser.take(await other.add('', attemptOf('one')));
    expect(await isWaiting('one')).toBe(false);
  });

  it.each([null, undefined, '', 'other'])('finds nothing for the state %j', async (state) => {
    await start('one');
    expect(await pending.find(browser.header, state)).toBeUndefined();
  });

  it('compares the whole state, not only the name of the cookie', async () => {
    await start('one');
    const [name = ''] = [...browser.jar.keys()];
    const value = { attempt: attemptOf('other').toStored(), returnTo: '/', createdAt: Date.now() };
    browser.jar.set(name, await new Sealer(SECRET).seal(name, value));
    expect(await isWaiting('one')).toBe(false);
  });

  it.each(['\u2000', '\u00a0', '\u3000', '\ufeff', '\v', '\f', 'x', '\u2000 '])(
    'passes over a name with %j before it, which another host of the domain can set',
    async (before) => {
      await start('one');
      const planted = `${before}${browser.header}`;
      expect(await pending.find(planted, 'one')).toBeUndefined();
      expect(pending.removeAll(planted)).toEqual([]);
      expect(await pending.find(`theme=dark; \t${browser.header}`, 'one')).toBeDefined();
    }
  );

  it.each(['', ' b', '=', 'é'])('writes back no name that it did not make: %j', (after) => {
    expect(pending.removeAll(`__Host-centarisone_sign_in_a${after}=x`)).toEqual([]);
  });

  it('forgets all at the sign-out, and leaves other cookies alone', async () => {
    browser.jar.set('theme', 'dark');
    await start('one');
    await start('two');
    browser.take(pending.removeAll(browser.header));
    expect([...browser.jar.keys()]).toEqual(['theme']);
  });

  it('never keeps an address of another site', async () => {
    await start('one', 'https://evil.example.com');
    expect((await pending.find(browser.header, 'one'))?.returnTo).toBe('/');
  });

  it.each(['app', 'http://app.example.com'])('refuses the origin %j', (origin) => {
    expect(() => new PendingSignIns({ sealer: new Sealer(SECRET), origin })).toThrow(InvalidArgumentError);
  });
});

describe('Sealer', () => {
  const sealer = new Sealer(SECRET);

  it('opens what it sealed for the same purpose', async () => {
    const sealed = await sealer.seal('session', { name: 'é', list: [1] });
    expect(sealed).toMatch(/^[\w-]+$/);
    expect(await sealer.open('session', sealed)).toEqual({ name: 'é', list: [1] });
    expect(await sealer.open('other', sealed)).toBeUndefined();
    expect(await new Sealer(`${SECRET}2`).open('session', sealed)).toBeUndefined();
    expect(await sealer.seal('session', 1)).not.toBe(await sealer.seal('session', 1));
  });

  it.each(['', 'x', '***', 'A'.repeat(100), undefined, null])('opens nothing from %j', async (text) => {
    expect(await sealer.open('session', text)).toBeUndefined();
  });

  it('refuses what a browser would drop, and what is not JSON', async () => {
    await expect(sealer.seal('session', 'x'.repeat(3000))).rejects.toThrow(InvalidArgumentError);
    await expect(sealer.seal('session', undefined)).rejects.toThrow(InvalidArgumentError);
    await expect(sealer.seal('session', 1n)).rejects.toThrow(InvalidArgumentError);
  });

  it('refuses a short secret', () => {
    expect(() => new Sealer('x'.repeat(31))).toThrow(InvalidArgumentError);
  });
});

describe('safeReturnTo', () => {
  it.each(['/', '/orders', '/orders?page=2#row-3', '/a//b'])('keeps %j', (value) => {
    expect(safeReturnTo(value, ORIGIN)).toBe(value);
  });

  it.each([
    'https://evil.example.com',
    '//evil.example.com',
    '/\\evil.example.com',
    '/\t/evil.example.com',
    '/.//evil.example.com',
    '/x/..//evil.example.com',
    '\\\\evil.example.com',
    'javascript:alert(1)',
    'orders',
    '',
    `/${'x'.repeat(1024)}`,
    null,
    undefined
  ])('gives / for %j', (value) => {
    expect(safeReturnTo(value, ORIGIN)).toBe('/');
  });
});
