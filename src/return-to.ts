const MAX_LENGTH = 1024;

/** `value` as a path on `origin`, or `/` for an address of another site and for a very long one. */
export function safeReturnTo(value: unknown, origin: string): string {
  if (typeof value !== 'string' || !value.startsWith('/') || !URL.canParse(value, origin)) return '/';
  const url = new URL(value, origin);
  const path = `${url.pathname}${url.search}${url.hash}`;
  // `/.//evil.example.com` has the right origin, but its path is an address of another site.
  const isOurs = url.origin === new URL(origin).origin && !path.startsWith('//');
  return isOurs && path.length <= MAX_LENGTH ? path : '/';
}
