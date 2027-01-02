import {
  CREDENTIAL_ADAPTER_ERROR_CODES,
  type CredentialAdapterErrorCode,
} from './contract.js';

/**
 * The errors of the credential adapter contract (#1657).
 *
 * @experimental
 */

/**
 * What every member of an adapter rejects with when it cannot do what it was
 * asked: one code of the closed list, and a message for the operator's log. The
 * message never holds an assertion, a credential or the platform's whole
 * answer, which may hold one.
 *
 * ```ts
 * if (answer.status === 404)
 *   throw new CredentialAdapterError('not_found', `no repository at ${location}`);
 * ```
 *
 * @experimental
 */
export class CredentialAdapterError extends Error {
  override readonly name = 'CredentialAdapterError';
  readonly code: CredentialAdapterErrorCode;

  constructor(
    code: CredentialAdapterErrorCode,
    message: string,
    options?: { cause?: unknown }
  ) {
    super(message, options);
    this.code = code;
  }
}

/**
 * The code of `error` when it is a {@link CredentialAdapterError}, or
 * `undefined`. Use it in place of `instanceof`: an adapter's package may bring
 * a copy of this SDK of its own, whose class is another one.
 *
 * @experimental
 */
export function credentialAdapterErrorCode(
  error: unknown
): CredentialAdapterErrorCode | undefined {
  if (!(error instanceof Error) || error.name !== 'CredentialAdapterError') {
    return undefined;
  }
  const { code } = error as { code?: unknown };
  return CREDENTIAL_ADAPTER_ERROR_CODES.find((known) => known === code);
}

/**
 * An adapter, or the manifest of its package, does not meet the contract.
 * Thrown where the manifest is made and by the contract test kit.
 *
 * @experimental
 */
export class CredentialAdapterContractError extends Error {
  override readonly name = 'CredentialAdapterContractError';
  /** Every problem found, one sentence each. */
  readonly problems: readonly string[];

  constructor(subject: string, problems: readonly string[]) {
    super(
      `${subject} does not meet the credential adapter contract:\n- ${problems.join('\n- ')}`
    );
    this.problems = Object.freeze([...problems]);
  }
}
