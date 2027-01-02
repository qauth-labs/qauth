import type { TestProject } from 'vitest/node';

import { readAuthorityTreeConfig, requireAuthorityTree } from './config';
import { LEAD, NOTES_API } from './fixtures/authority-tree-clients';
import { authorizationRequest, authorizeAs } from './fixtures/authorization';
import { signUp } from './fixtures/sign-up';
import { newUser } from './fixtures/users';
import { Browser } from './helpers/browser';

/**
 * Vitest global setup of the project `authority-tree`, which talks to the
 * second server of a run.
 *
 * It stops the run unless that server has the Authority Tree on, before a test
 * is collected and before it writes anything there. Then it signs up the two
 * accounts the project has at that server, which shares no account with the first:
 * the one the tests sign in with, and the one whose agents a test may end all at once
 * (`fixtures/users.ts` says why no more). With the first of them it allows `lead`
 * once. Test files that run at the same time then find that consent stored, instead
 * of each storing the first one. Every test of the project signs in, so a step that
 * fails stops the run too.
 */
export default async function setup(project: TestProject): Promise<void> {
  const { baseUrl, mailUrl } = readAuthorityTreeConfig();
  await requireAuthorityTree(baseUrl);
  console.log(`wire-suite: target with the Authority Tree on ${baseUrl}`);
  const newAccount = async () => {
    const request = authorizationRequest(
      {
        redirect_uri: NOTES_API.redirectUri,
        scope: NOTES_API.scope,
        prompt: 'create',
      },
      NOTES_API,
      baseUrl
    );
    return (await signUp(mailUrl, newUser(), request)).user;
  };
  const user = await newAccount();
  const owner = await newAccount();
  const { params, url } = await authorizeAs(
    { browser: new Browser(), credentials: user },
    authorizationRequest(
      { redirect_uri: LEAD.redirectUri, scope: LEAD.scope },
      LEAD,
      baseUrl
    )
  );
  if (!params.get('code'))
    throw new Error(
      `the first authorization of ${LEAD.id} returned no code: ${url.href}`
    );
  project.provide('wireAccount', { user });
  project.provide('wireOwner', owner);
}
