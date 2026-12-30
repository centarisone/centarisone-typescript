import { isObject, parseUrl } from './text.js';

export type Discovery = {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  revocationEndpoint: string | undefined;
  endSessionEndpoint: string | undefined;
};

/** `undefined` when a field is missing, or an endpoint is not on the origin of the issuer. */
export function parseDiscovery(document: unknown): Discovery | undefined {
  if (!isObject(document)) return undefined;
  const origin = parseUrl(document['issuer'])?.origin;
  if (origin === undefined) return undefined;

  const isOurs = (value: unknown): value is string => parseUrl(value)?.origin === origin;
  const {
    issuer,
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
    jwks_uri: jwksUri
  } = document;
  const revocationEndpoint = document['revocation_endpoint'] ?? undefined;
  const endSessionEndpoint = document['end_session_endpoint'] ?? undefined;

  if (!isOurs(issuer) || !isOurs(authorizationEndpoint) || !isOurs(tokenEndpoint) || !isOurs(jwksUri)) {
    return undefined;
  }
  if (revocationEndpoint !== undefined && !isOurs(revocationEndpoint)) return undefined;
  if (endSessionEndpoint !== undefined && !isOurs(endSessionEndpoint)) return undefined;
  return { issuer, authorizationEndpoint, tokenEndpoint, jwksUri, revocationEndpoint, endSessionEndpoint };
}
