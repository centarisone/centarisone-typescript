/** `exp`: a number later than `now`, without leeway. */
export function isLater(value: unknown, now: number): boolean {
  return typeof value === 'number' && value > now;
}

/** `nbf`: absent, or a number not later than `now`. */
export function isStarted(claims: Record<string, unknown>, now: number): boolean {
  if (!Object.hasOwn(claims, 'nbf')) return true;
  return typeof claims['nbf'] === 'number' && claims['nbf'] <= now;
}

export function textOrNothing(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

export function numberOrNothing(value: unknown): number | undefined {
  return typeof value === 'number' ? value : undefined;
}

type Defined<T> = { [Name in keyof T]?: Exclude<T[Name], undefined> };

/** Without the entries that have no value. */
export function defined<T extends object>(values: T): Defined<T> {
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== undefined)) as Defined<T>;
}
