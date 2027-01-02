/**
 * The adapter meets the credential adapter contract: `npm test` runs this with
 * Node's own test runner (`node --test`). The kit works in any runner.
 */
import { test } from 'node:test';

import {
  CREDENTIAL_ADAPTER_EXPORT,
  credentialAdapterManifest,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { checkCredentialAdapter } from '@qauth-labs/plugin-sdk/testing/credential-adapter';

import * as plugin from './index.ts';
import { createScenario } from './scenario.ts';

test('the package exports its adapter as credentialAdapter', () => {
  if (!(CREDENTIAL_ADAPTER_EXPORT in plugin))
    throw new Error(`the package must export ${CREDENTIAL_ADAPTER_EXPORT}`);
});

test('the package has a manifest', () => {
  // Throws a CredentialAdapterContractError that lists what it cannot say.
  credentialAdapterManifest(plugin);
});

test('the adapter meets the credential adapter contract', async () => {
  // Rejects with a CredentialAdapterContractError that lists every problem.
  await checkCredentialAdapter(plugin.credentialAdapter, createScenario());
});
