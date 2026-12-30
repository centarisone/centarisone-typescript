import { InvalidArgumentError, UnavailableError, UnexpectedAnswerError } from './errors.js';
import { afterSeconds, within } from './shared-call.js';

/**
 * The network of the SDK: the global `fetch`, or one of your own, for example to reach CentarisOne at
 * another address inside a container. It must follow no redirect, send nothing twice, and log nothing.
 */
export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export type HttpOptions = {
  fetch?: Fetch | undefined;
  /** The limit for one request with its answer. The default is 10 seconds. */
  timeoutSeconds?: number | undefined;
};

export type Answer = { status: number; body: string };

const MAX_ANSWER_BYTES = 1024 * 1024;
const DEFAULT_TIMEOUT_SECONDS = 10;

/** Errors of Node that come before a request can go out: DNS, the connection and the certificate. */
const NOT_SENT = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE'
]);

export class Http {
  readonly #fetch: Fetch;
  readonly timeoutSeconds: number;

  constructor({ fetch, timeoutSeconds = DEFAULT_TIMEOUT_SECONDS }: HttpOptions) {
    if (!(timeoutSeconds > 0 && timeoutSeconds <= 300)) {
      throw new InvalidArgumentError('timeoutSeconds is not between 0 and 300');
    }
    this.#fetch = fetch ?? ((url, init) => globalThis.fetch(url, init));
    this.timeoutSeconds = timeoutSeconds;
  }

  get(url: string, timeoutSeconds = this.timeoutSeconds): Promise<Answer> {
    return this.#send(url, { method: 'GET' }, timeoutSeconds, false);
  }

  /** `requestSent` of its `UnavailableError` says whether the form can have gone out. */
  postForm(url: string, authorization: string, form: Record<string, string>): Promise<Answer> {
    const headers = { authorization, 'content-type': 'application/x-www-form-urlencoded' };
    const body = new URLSearchParams(form).toString();
    return this.#send(url, { method: 'POST', headers, body }, this.timeoutSeconds, true);
  }

  postJson(url: string, bearerToken: string, body: string): Promise<Answer> {
    const headers = { authorization: `Bearer ${bearerToken}`, 'content-type': 'application/json' };
    return this.#send(url, { method: 'POST', headers, body }, this.timeoutSeconds, true);
  }

  async #send(url: string, init: RequestInit, timeoutSeconds: number, canBeUsedUp: boolean): Promise<Answer> {
    const controller = new AbortController();
    const headers = { accept: 'application/json', 'user-agent': 'centarisone-typescript', ...init.headers };
    const request = async () => {
      const options = {
        ...init,
        headers,
        redirect: 'manual',
        cache: 'no-store',
        signal: controller.signal
      } as const;
      const response = await this.#fetch(url, options);
      return { status: response.status, body: await readBody(response) };
    };
    try {
      return await within(request(), timeoutSeconds, afterSeconds);
    } catch (error) {
      controller.abort();
      if (error instanceof UnexpectedAnswerError) throw error;
      const detail = error instanceof UnavailableError ? error.detail : 'the request failed';
      // Without the cause: its text can quote a header or a body.
      throw new UnavailableError(detail, { requestSent: canBeUsedUp && !isNotSent(error) });
    }
  }
}

async function readBody(response: Response): Promise<string> {
  if (response.body === null) return '';
  const decoder = new TextDecoder();
  const reader = response.body.getReader();
  let [text, size] = ['', 0];
  for (;;) {
    // eslint-disable-next-line no-await-in-loop -- the parts of a stream come one after another
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > MAX_ANSWER_BYTES) throw new UnexpectedAnswerError('larger than 1 MiB', response.status);
    text += decoder.decode(value, { stream: true });
  }
}

function isNotSent(error: unknown): boolean {
  const cause = error instanceof Error ? error.cause : undefined;
  return cause instanceof Error && 'code' in cause && NOT_SENT.has(String(cause.code));
}
