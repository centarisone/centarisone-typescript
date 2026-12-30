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

export async function within<T>(call: Promise<T>, seconds: number, after: After): Promise<T> {
  if (seconds <= 0) throw tooLong();
  const limit = Promise.withResolvers<never>();
  const stop = after(seconds, () => limit.reject(tooLong()));
  return Promise.race([call, limit.promise]).finally(stop);
}

export type Running<T> = { startedAt: number; answer: Promise<T> };

/** On Workers a call ends without an answer when the request that started it ends. */
export class SharedCall<T> {
  #running: Running<T> | undefined;

  constructor(
    readonly limitSeconds: number,
    private readonly clock: Clock,
    private readonly after: After
  ) {}

  get running(): Running<T> | undefined {
    const running = this.#running;
    return running && this.clock() <= running.startedAt + this.limitSeconds ? running : undefined;
  }

  /** `settle` runs once, before anybody gets the answer, and not for a call that was given up. */
  start(call: () => Promise<T>, settle: (result: PromiseSettledResult<T>) => void): Running<T> {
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
        const error = asUnavailable(reason);
        end({ status: 'rejected', reason: error });
        throw error;
      }
    );
    const running = { startedAt: this.clock(), answer };
    this.#running = running;
    return running;
  }

  /** `undefined`: the call ended without an answer, and is forgotten. */
  async wait(running: Running<T>, secondsFromStart = this.limitSeconds): Promise<T | undefined> {
    try {
      return await within(running.answer, running.startedAt + secondsFromStart - this.clock(), this.after);
    } catch (error) {
      if (error instanceof UnavailableError) throw error;
      if (this.#running === running) this.#running = undefined;
      return undefined;
    }
  }
}

function asUnavailable(reason: unknown): UnavailableError {
  return reason instanceof UnavailableError
    ? reason
    : new UnavailableError('the answer cannot be read', { requestSent: false });
}
