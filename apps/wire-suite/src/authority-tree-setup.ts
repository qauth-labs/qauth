import type { TestProject } from 'vitest/node';

import { readAuthorityTreeConfig, requireAuthorityTree } from './config';
import { NOTES_API } from './fixtures/authority-tree-clients';
import { authorizationRequest } from './fixtures/authorization';
import { signUp } from './fixtures/sign-up';
import { newUser } from './fixtures/users';

/**
 * Vitest global setup of the project `authority-tree`, which talks to the
 * second server of a run.
 *
 * It stops the run unless that server has the Authority Tree on, before a test
 * is collected and before it writes anything there. Then it signs up the one
 * account the project has at that server, which shares no account with the first
 * (`fixtures/users.ts` says why one). Every test of the project signs in, so a
 * sign-up that fails stops the run too.
 */
export default async function setup(project: TestProject): Promise<void> {
  const { baseUrl, mailUrl } = readAuthorityTreeConfig();
  await requireAuthorityTree(baseUrl);
  console.log(`wire-suite: target with the Authority Tree on ${baseUrl}`);
  const { user } = await signUp(
    mailUrl,
    newUser(),
    authorizationRequest(
      {
        redirect_uri: NOTES_API.redirectUri,
        scope: NOTES_API.scope,
        prompt: 'create',
      },
      NOTES_API,
      baseUrl
    )
  );
  project.provide('wireAccount', { user });
}
