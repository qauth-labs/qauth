/**
 * The refusal of a change of a realm's keys (ADR-019 Decision 9, issue
 * #1510), answered as a problem document (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * A rotation or a retirement the realm's keys do not allow as they stand:
 * `409`, the `conflict` problem document. Its message names the state, such as
 * a key that signs no more or one retired already, never key material.
 */
export class RealmKeyConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(message: string) {
    super(message);
    this.name = 'RealmKeyConflictError';
  }
}
