import type { CredentialRefusalCode } from '@qauth-labs/shared-validation';

import { PROBLEM_CODES } from '../api-conventions/problem';

/**
 * The credential service gives no credential, for a reason its caller acts on (ADR-014
 * §9, #1716): a problem document whose `code` is the refusal's own. Every other class
 * has one code (`api-conventions/error-classes.ts`); this one has that of its refusal.
 */
export class CredentialRefusedError extends Error {
  readonly statusCode: number;
  readonly refusal: CredentialRefusalCode;

  constructor(refusal: CredentialRefusalCode = 'no_identity') {
    super(PROBLEM_CODES[refusal].description);
    this.name = 'CredentialRefusedError';
    this.refusal = refusal;
    this.statusCode = PROBLEM_CODES[refusal].status;
  }
}
