import { TokenEndpoint, type ServiceClientOptions, type ServiceToken } from './token-endpoint.js';

/**
 * Gets tokens for the service account of an application that signs nobody in, such as a job. Make one and
 * share it. It keeps no token.
 */
export class ServiceClient {
  readonly #endpoint: TokenEndpoint;

  /** Sends no request. */
  constructor(options: ServiceClientOptions) {
    this.#endpoint = new TokenEndpoint(options);
  }

  /** A checked token. There is no refresh token: ask again before it expires. */
  clientCredentials(): Promise<ServiceToken> {
    return this.#endpoint.clientCredentials();
  }
}
