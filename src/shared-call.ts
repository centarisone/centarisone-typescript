import { UnavailableError } from './errors.js';

export type Clock = () => number;
/** Runs `run` after `seconds`, unless the function it returns is called first. */
export type After = (seconds: number, run: () => void) => () => void;

export const monotonicSeconds: Clock = () => performance.now() / 1000;

export const afterSeconds: After = (seconds, run) => {
  const timer = setTimeout(run, seconds * 1000);
  return () => clearTimeout(timer);
};

const tooLong = () => new UnavailableError('it took too long', { requestSent: false });

/** The answer of `call`, or an `UnavailableError` after `seconds`. */
export async function within<T>(call: Promise<T>, seconds: number, after: After): Promise<T> {
  if (seconds <= 0) throw tooLong();
  const limit = Promise.withResolvers<never>();
  const stop = after(seconds, () => limit.reject(tooLong()));
  return Promise.race([call, limit.promise]).finally(stop);
}

/**
 * One call at a time, shared by everyone who needs its answer.
 *
 * A call that runs longer than `limitSeconds` counts as dead. Cloudflare Workers can cancel the request
 * that a call belongs to, and then its promise never settles.
 */
export class SharedCall<T> {
  #running: { startedAt: number; answer: Promise<T> } | undefined;

  constructor(
    readonly limitSeconds: number,
    private readonly clock: Clock
  ) {}

  /** The running call, if there is one. */
  get running(): { startedAt: number; answer: Promise<T> } | undefined {
    const running = this.#running;
    return running && this.clock() <= running.startedAt + this.limitSeconds ? running : undefined;
  }

  /** `settle` runs once, before anybody gets the answer, and not for a call that was given up. */
  start(call: () => Promise<T>, settle: (result: PromiseSettledResult<T>) => void) {
    const end = (result: PromiseSettledResult<T>) => {
      if (this.#running !== running) return;
      this.#running = undefined;
      settle(result);
    };
    const answer = call().then(
      (value) => {
        end({ status: 'fulfilled', value });
        return value;
      },
      (reason: unknown) => {
        end({ status: 'rejected', reason });
        throw reason;
      }
    );
    // Everyone who waits can have given up by the time it fails.
    answer.catch(() => {});
    const running = { startedAt: this.clock(), answer };
    this.#running = running;
    return running;
  }
}
