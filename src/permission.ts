import { ForbiddenError, InvalidArgumentError, UnauthorizedError, UnexpectedAnswerError } from './errors.js';
import { Http, type Answer, type HttpOptions } from './http.js';
import { Issuer } from './issuer.js';
import { isObject, parseJson } from './text.js';

/** Whether each reason allows. */
const REASONS = { role: true, policy: true, denied_by_policy: false, no_grant: false } as const;

/** Read `allowed`. The decision itself is always truthy, also when it is a no. */
export type Decision = {
  allowed: boolean;
  reason: keyof typeof REASONS;
  /** The role key or the name of the policy, when there is one. */
  by: string | undefined;
};

/** Take the attributes from data that your server trusts, never from the request. */
export type Resource = { type: string; id: string; attributes?: Record<string, unknown> | undefined };

export type PermissionQuestion = HttpOptions & {
  issuer: string;
  accessToken: string;
  permission: string;
  resource?: Resource | undefined;
  context?: Record<string, unknown> | undefined;
};

/**
 * Asks CentarisOne, which knows the conditions and policies that a token does not show.
 *
 * `UnauthorizedError` is a 401 and `ForbiddenError` a 403. An `UnavailableError`, and an
 * `UnexpectedAnswerError` with status 429 or 5xx, is a 503.
 */
export async function checkPermission(question: PermissionQuestion): Promise<Decision> {
  const { issuer, accessToken, permission, resource, context, ...http } = question;
  const client = new Http(http);
  const { base } = new Issuer(issuer, client);
  // Anything else is no token, and must not reach a header.
  if (typeof accessToken !== 'string' || !/^[!-~]+$/.test(accessToken)) throw new UnauthorizedError();
  const body = toJson({ permission, resource: resource && { attributes: {}, ...resource }, context });
  return readDecision(await client.postJson(`${base}/api/v1/authz/check`, accessToken, body));
}

function toJson(value: object): string {
  try {
    return JSON.stringify(value);
  } catch {
    throw new InvalidArgumentError('resource or context is not JSON');
  }
}

function readDecision({ status, body }: Answer): Decision {
  const refuse = (detail: string) => new UnexpectedAnswerError(detail, status);
  if (status === 401) throw new UnauthorizedError();
  if (status === 403) throw new ForbiddenError();
  if (status !== 200) throw refuse('not a decision');

  const envelope = parseJson(body);
  if (!isObject(envelope) || envelope['type'] !== 'success' || envelope['code'] !== 'success') {
    throw refuse('not the envelope of a success');
  }
  const decision = envelope['data'];
  if (!isObject(decision) || !isReason(decision['reason'])) throw refuse('no decision in the envelope');
  const { allowed, reason, by } = decision;
  if (allowed !== REASONS[reason]) throw refuse('the decision contradicts its reason');
  return { allowed, reason, by: typeof by === 'string' && reason !== 'no_grant' ? by : undefined };
}

function isReason(value: unknown): value is keyof typeof REASONS {
  return typeof value === 'string' && Object.hasOwn(REASONS, value);
}
