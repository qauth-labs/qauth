import { createServerFn } from '@tanstack/react-start';

import {
  INTERACTION_API_PREFIX,
  INTERACTION_ID_PATTERN,
  type StepRead,
} from '../contract';

/** What a ceremony page renders from: the step read, or why there is none. */
export type StepReadResult =
  | {
      readonly kind: 'step';
      readonly interactionId: string;
      readonly read: StepRead;
    }
  | { readonly kind: 'gone' };

/**
 * The auth server's base URL as the ceremony app's server reaches it. The only
 * setting the app has: no secret and no key (ADR-019 Decision 5).
 */
function interactionApiUrl(): string {
  const url = process.env['INTERACTION_API_URL'];
  if (!url) throw new Error('INTERACTION_API_URL is not set');
  return url;
}

/**
 * Read the interaction's current step with its id alone, as the ceremony app's
 * server does (ADR-019 Decision 6): no cookie reaches this server, so the read
 * carries none, and the answer holds no personal data.
 */
export const readStep = createServerFn({ method: 'GET' })
  .validator((id: unknown): string => {
    if (typeof id !== 'string' || !INTERACTION_ID_PATTERN.test(id)) {
      throw new Error('not an interaction id');
    }
    return id;
  })
  .handler(async ({ data: interactionId }): Promise<StepReadResult> => {
    const response = await fetch(
      `${interactionApiUrl()}${INTERACTION_API_PREFIX}/${interactionId}`,
      {
        headers: { accept: 'application/json' },
        redirect: 'error',
      }
    );
    if (response.status === 404 || response.status === 410)
      return { kind: 'gone' };
    if (!response.ok) throw new Error(`step read failed: ${response.status}`);
    const body = (await response.json()) as StepRead;
    const read: StepRead = {
      step: body.step,
      csrf: body.csrf,
      expiresAt: body.expiresAt,
      ...(body.error === undefined ? {} : { error: body.error }),
      ...(body.formAction === undefined ? {} : { formAction: body.formAction }),
    };
    return { kind: 'step', interactionId, read };
  });
