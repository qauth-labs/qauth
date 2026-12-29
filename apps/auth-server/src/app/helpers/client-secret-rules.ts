import { BadRequestError } from '@qauth-labs/shared-errors';

/**
 * The rules of a client's secrets (#606) that read nothing: which client
 * takes one, how many it holds, and their refusals. Apart from
 * `client-secrets.ts`, so the error classes' registry, which every process
 * loads, and the admin operation registry, which the approval and
 * interaction routes load, reach no repository and no hasher through them.
 */

/**
 * The methods a client authenticates with a secret by, as client
 * authentication (`acceptsClientSecret`) and migration 0102 read them. A
 * stored client always names its method.
 */
const SECRET_METHODS: ReadonlySet<string> = new Set([
  'client_secret_basic',
  'client_secret_post',
]);

/** The most secrets a client holds at once. */
export const CLIENT_SECRETS_MAX = 2;

/**
 * Refuse a client that does not authenticate with a secret (`none`,
 * `private_key_jwt`): a secret added to it would be a credential nothing
 * accepts. 400.
 */
export function assertTakesSecret(client: {
  readonly tokenEndpointAuthMethod: string;
}): void {
  if (!SECRET_METHODS.has(client.tokenEndpointAuthMethod)) {
    throw new BadRequestError(
      `The client does not authenticate with a secret (token_endpoint_auth_method is "${client.tokenEndpointAuthMethod}")`
    );
  }
}

/**
 * The client already holds two secrets: one is retired before another is
 * added. 409, the `conflict` problem document.
 */
export class ClientSecretLimitError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super(
      'The client holds two secrets already: retire one before you add another'
    );
    this.name = 'ClientSecretLimitError';
  }
}

/**
 * The secret is the client's only one: a client that authenticates with a
 * secret keeps one, so another is added first. 409, the `conflict` problem
 * document.
 */
export class LastClientSecretError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super(
      "The secret is the client's only one: add another before you retire it"
    );
    this.name = 'LastClientSecretError';
  }
}
