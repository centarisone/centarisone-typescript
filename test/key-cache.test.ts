import { describe, expect, it } from 'vitest';
import { UnavailableError } from '../src/errors.js';
import { KeyCache } from '../src/key-cache.js';
import type { KeySet } from '../src/key-set.js';
import { vectors } from './contract.js';

type Step = { at_secs: number; lookup_kid: string; expect_fetch_count: number; expect_found: boolean };
type Case = { name: string; ttl_secs: number; fetches: string[][]; steps: Step[] };

const setOf = (...kids: string[]): KeySet =>
  new Map(kids.map((kid) => [kid, { kid } as unknown as CryptoKey]));
const refusal = new UnavailableError('status 500', { requestSent: false });
const settled = () => new Promise((resolve) => setImmediate(resolve));

/** The test looks at a refusal later than it comes. */
function quiet<T>(lookup: Promise<T>): Promise<T> {
  lookup.catch(() => {});
  return lookup;
}

/** A cache whose clock and fetches the test drives. */
function setUp(ttlSeconds = 300) {
  const pending: { resolve: (keys: KeySet) => void; reject: (error: Error) => void }[] = [];
  const time = { now: 0 };
  const timers: { at: number; run: () => void }[] = [];
  const cache = new KeyCache({
    fetchKeys: () => new Promise((resolve, reject) => void pending.push({ resolve, reject })),
    ttlSeconds,
    fetchLimitSeconds: 10,
    clock: () => time.now,
    after: (seconds, run) => {
      const timer = { at: time.now + seconds, run };
      timers.push(timer);
      return () => void timers.splice(timers.indexOf(timer), 1);
    }
  });
  return {
    cache: {
      find: (kid: string) => quiet(cache.find(kid)),
      findIssued: (kid: string) => quiet(cache.findIssued(kid)),
      warm: () => quiet(cache.warm())
    },
    pending,
    time,
    fetched: () => pending.length,
    async answer(...kids: string[]) {
      pending.at(-1)?.resolve(setOf(...kids));
      await settled();
    },
    async fail() {
      pending.at(-1)?.reject(refusal);
      await settled();
    },
    async goTo(now: number) {
      time.now = now;
      for (const timer of timers.filter(({ at }) => at <= now)) timer.run();
      await settled();
    }
  };
}

/** What a lookup has come to so far. */
async function stateOf(lookup: Promise<CryptoKey | undefined>): Promise<string> {
  const answer = lookup.then(
    (key) => (key === undefined ? 'unknown' : 'found'),
    (error: unknown) => (error instanceof UnavailableError ? 'unavailable' : 'broken')
  );
  return Promise.race([answer, settled().then(() => 'waiting')]);
}

describe('KeyCache', () => {
  it.each(vectors<Case[]>('core/testcases/jwks-cache.json'))(
    '$name',
    async ({ ttl_secs, fetches, steps }) => {
      const { cache, fetched, answer, goTo } = setUp(ttl_secs);
      for (const step of steps) {
        await goTo(step.at_secs);
        const before = fetched();
        const lookup = cache.find(step.lookup_kid);
        if (fetched() > before) await answer(...(fetches[before] ?? []));
        expect(await stateOf(lookup)).toBe(step.expect_found ? 'found' : 'unknown');
        expect(fetched()).toBe(step.expect_fetch_count);
      }
    }
  );

  it('shares one fetch, and a lookup that the cache can answer does not wait for it', async () => {
    const { cache, fetched, answer } = setUp();
    const first = [cache.find('a'), cache.find('b')];
    expect(fetched()).toBe(1);
    await answer('a');
    expect(await Promise.all(first.map(stateOf))).toEqual(['found', 'unknown']);

    const rotated = [cache.find('new'), cache.find('new'), cache.find('made-up')];
    expect(fetched()).toBe(2);
    expect(await stateOf(cache.find('a'))).toBe('found');
    await answer('a', 'new');
    expect(await Promise.all(rotated.map(stateOf))).toEqual(['found', 'found', 'unknown']);
    expect(fetched()).toBe(2);
  });

  it('lets the others wait at most 2 seconds from the start of a fetch while the set is fresh', async () => {
    const { cache, answer, goTo, fetched } = setUp();
    void cache.find('a');
    await answer('a');
    await goTo(20);
    const leader = cache.find('x');
    await goTo(21);
    const follower = cache.find('y');
    expect(await stateOf(follower)).toBe('waiting');
    await goTo(22);
    expect(await stateOf(follower)).toBe('unavailable');
    expect(await stateOf(cache.find('z'))).toBe('unavailable');
    expect(await stateOf(cache.find('a'))).toBe('found');
    expect(await stateOf(leader), 'on Workers its fetch ends with it').toBe('waiting');
    await answer('a', 'x');
    expect(await stateOf(leader)).toBe('found');
    expect(fetched()).toBe(2);
  });

  it('counts the 10 seconds from the end of the fetch', async () => {
    const { cache, answer, goTo, fetched } = setUp();
    void cache.find('a');
    await answer('a');
    void cache.find('x');
    await goTo(5);
    await answer('a');
    await goTo(14);
    expect(await stateOf(cache.find('y'))).toBe('unknown');
    expect(fetched()).toBe(2);
    await goTo(15);
    void cache.find('y');
    expect(fetched()).toBe(3);
  });

  it('keeps the old set after a failed fetch, and gives the failure for a second', async () => {
    const { cache, answer, fail, goTo, fetched } = setUp();
    void cache.find('a');
    await answer('a');
    const failed = cache.find('x');
    await fail();
    expect(await stateOf(failed)).toBe('unavailable');
    expect(await stateOf(cache.find('a'))).toBe('found');
    await goTo(5);
    expect(await stateOf(cache.find('y')), 'nobody knows whether it is new').toBe('unavailable');
    expect(fetched()).toBe(2);
  });

  it('asks again a second after a failed first fetch', async () => {
    const { cache, fail, goTo, fetched } = setUp();
    const failed = cache.find('a');
    await fail();
    expect(await stateOf(failed)).toBe('unavailable');
    await goTo(0.9);
    expect(await stateOf(cache.find('a'))).toBe('unavailable');
    expect(fetched()).toBe(1);
    await goTo(1);
    void cache.find('a');
    expect(fetched()).toBe(2);
  });

  it('gives up a fetch that never ends, and starts a new one', async () => {
    const { cache, answer, goTo, fetched, pending } = setUp();
    const stuck = cache.find('a');
    await goTo(10);
    expect(await stateOf(stuck)).toBe('unavailable');
    await goTo(11);
    const next = cache.find('a');
    expect(fetched()).toBe(2);
    await answer('a');
    expect(await stateOf(next)).toBe('found');
    pending[0]?.resolve(setOf('old'));
    await settled();
    expect(await stateOf(cache.find('a')), 'a late answer changes nothing').toBe('found');
  });

  it('never fetches for a kid that is empty or over 256 bytes', async () => {
    const { cache, fetched } = setUp();
    expect(await stateOf(cache.find(''))).toBe('unknown');
    expect(await stateOf(cache.find('é'.repeat(129)))).toBe('unknown');
    expect(await stateOf(cache.findIssued('x'.repeat(257)))).toBe('unknown');
    expect(fetched()).toBe(0);
  });

  it('forgets the oldest of many made-up kids', async () => {
    const { cache, answer, goTo, fetched } = setUp(1e9);
    for (let i = 0; i <= 1000; i += 1) {
      await goTo(i * 10);
      void cache.find(`x${i}`);
      await answer('a');
    }
    const before = fetched();
    await goTo(10_010);
    expect(await stateOf(cache.find('x1000'))).toBe('unknown');
    expect(fetched()).toBe(before);
    void cache.find('x0');
    expect(fetched()).toBe(before + 1);
  });

  it('for a token that was just issued waits for the whole fetch and makes one of its own', async () => {
    const { cache, answer, goTo, fetched } = setUp();
    void cache.find('a');
    await answer('a');
    void cache.find('x');
    const issued = cache.findIssued('new');
    await goTo(5);
    expect(await stateOf(issued)).toBe('waiting');
    await answer('a');
    expect(fetched()).toBe(3);
    await answer('a', 'new');
    expect(await stateOf(issued)).toBe('found');
  });

  it('for a token that was just issued does not mind the 10 seconds', async () => {
    const { cache, answer, fetched } = setUp();
    void cache.find('a');
    await answer('a');
    void cache.find('x');
    await answer('a');
    const issued = cache.findIssued('new');
    expect(fetched()).toBe(3);
    await answer('a');
    expect(await stateOf(issued)).toBe('unknown');
    expect(fetched()).toBe(3);
  });

  it('counts the time to live from the start of the fetch', async () => {
    const { cache, answer, goTo, fetched } = setUp(300);
    void cache.find('a');
    await goTo(5);
    await answer('a');
    await goTo(299);
    expect(await stateOf(cache.find('a'))).toBe('found');
    await goTo(300);
    void cache.find('a');
    expect(fetched()).toBe(2);
  });

  it('gives a recent failure to every kind of caller', async () => {
    const { cache, fail, fetched } = setUp();
    void cache.find('a');
    await fail();
    const lookups = [cache.find('a'), cache.findIssued('a'), cache.warm().then(() => undefined)];
    expect(await Promise.all(lookups.map(stateOf))).toEqual(lookups.map(() => 'unavailable'));
    expect(fetched()).toBe(1);
  });

  it('forgets a failure after a good fetch', async () => {
    const { cache, answer, fail, goTo } = setUp();
    void cache.find('a');
    await fail();
    await goTo(1);
    void cache.find('a');
    await answer('a');
    void cache.find('x');
    await answer('a');
    expect(await stateOf(cache.find('y'))).toBe('unknown');
  });

  it('shares the second fetch of tokens that were just issued', async () => {
    const { cache, answer, fetched } = setUp();
    void cache.find('a');
    const issued = [cache.findIssued('new'), cache.findIssued('new')];
    await answer('a');
    expect(fetched()).toBe(2);
    await answer('a', 'new');
    expect(await Promise.all(issued.map(stateOf))).toEqual(['found', 'found']);
  });

  it('leaves no failure that nobody handles', async () => {
    const seen: unknown[] = [];
    const note = (reason: unknown) => void seen.push(reason);
    process.on('unhandledRejection', note);
    try {
      const { cache, fail, goTo } = setUp();
      const stuck = cache.find('a');
      await goTo(10);
      expect(await stateOf(stuck)).toBe('unavailable');
      await fail();
      await settled();
      expect(seen).toEqual([]);
    } finally {
      process.off('unhandledRejection', note);
    }
  });

  it('warms once', async () => {
    const { cache, answer, fetched } = setUp();
    const warm = [cache.warm(), cache.warm()];
    await answer('a');
    await Promise.all(warm);
    await cache.warm();
    expect(fetched()).toBe(1);
  });
});
