import {
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';

import { type InteractionInBrowser, readInteractionStep } from './e2e-harness';
import type { SoftPasskeyCreation } from './soft-passkey';

/**
 * TEST SUPPORT: the creation options a ceremony page hands the browser at the
 * `webauthn_create` step (#651): the step's own options, which name nobody,
 * and, from the personal-data read, the account's user entity and the
 * passkeys it has.
 */

const WEBAUTHN_CREATE = stepUrn('webauthn_create');

/** The options of a passkey creation, as the browser's ceremony gets them. */
export type PasskeyCreationOptions = SoftPasskeyCreation & {
  readonly user: { readonly id: string; readonly name: string };
};

/**
 * Read them as the page in the browser holding the interaction does.
 *
 * @throws Error when the interaction is not at `webauthn_create`.
 */
export async function passkeyCreationOptions(
  app: FastifyInstance,
  { jar, interactionId }: InteractionInBrowser
): Promise<PasskeyCreationOptions> {
  const { step, params } = await readInteractionStep(app, interactionId);
  if (step !== WEBAUTHN_CREATE)
    throw new Error(`the interaction is at ${step}`);
  const personal = await app.inject({
    method: 'GET',
    url: `${INTERACTION_API_PREFIX}/${interactionId}/personal`,
    headers: { cookie: jar.header() ?? '', 'sec-fetch-site': 'same-origin' },
  });
  if (personal.statusCode !== 200) {
    throw new Error(
      `the personal read answered ${personal.statusCode}: ${personal.body}`
    );
  }
  const { data } = personal.json<{
    data: Record<string, Record<string, unknown>>;
  }>();
  return {
    ...(params[WEBAUTHN_CREATE]?.['options'] as SoftPasskeyCreation),
    ...(data[WEBAUTHN_CREATE] as Pick<PasskeyCreationOptions, 'user'>),
  };
}
