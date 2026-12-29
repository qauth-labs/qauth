/**
 * The refusals of applying an import (ADR-019 Decision 11, issue #531), apart
 * from `./apply.ts` so the error registry (`api-conventions/error-classes.ts`)
 * reads them without loading the apply.
 */

/**
 * The realm no longer holds what the plan was made against, or the request
 * names another plan: nothing was applied. The admin API answers it 409
 * `plan_changed`.
 */
export class PlanChangedError extends Error {
  override readonly name = 'PlanChangedError';
  readonly statusCode = 409;
  readonly code = 'PLAN_CHANGED';

  constructor(what: string) {
    super(
      `The realm changed since the import was planned: ${what}; plan the import again`
    );
  }
}

/** The plan cannot be applied as it stands: it was not made by this release's planner. */
export class ImportApplyError extends Error {
  override readonly name = 'ImportApplyError';
}
