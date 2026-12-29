/**
 * `invalid_client` answered in place at the authorization endpoint and the
 * consent step (CIMD -03 §5 and §6.1, #1178): the client's metadata document
 * was refused. A `400`, not the token endpoint's `401`: the endpoint answers a
 * browser, and there is no authentication scheme to challenge it with. Never
 * redirected: the document's `redirect_uris` are exactly what was refused.
 */
export class CimdClientRefusedError extends Error {
  readonly statusCode = 400;
  readonly code = 'INVALID_CLIENT';
  readonly errorDescription =
    "the client's metadata document could not be used";

  constructor() {
    super('invalid_client');
    this.name = 'CimdClientRefusedError';
    Object.setPrototypeOf(this, CimdClientRefusedError.prototype);
  }
}
