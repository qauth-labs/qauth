import { beforeAll, describe, it } from 'vitest';

import { authorityTreeConfig } from '../../config';
import { newRoot, shown, type TreeToken } from '../../fixtures/authority-tree';
import { WIDGETS } from '../../fixtures/authority-tree-clients';
import { expectProblem } from '../../helpers/error-shape';
import { call, operationAt } from '../../helpers/operations';
import { newSigningKey } from '../../helpers/signing-key';

/**
 * The credential service (ADR-014 §9), on a server that loads no credential adapter: an
 * adapter is a plugin, and the server's image has none. So an agent gets no credential
 * here, and no adapter is known to anybody.
 *
 * What an agent gets where one is loaded is in the auth server's
 * `credentials.integration.test.ts`, with the example adapter and its code host.
 */

const CREDENTIAL = operationAt('POST /credentials/v1-rc.0/{adapter}', {
  adapter: 'example-host',
});
const ASKED = { resources: [WIDGETS], permissions: ['contents:read'] };

let root: TreeToken;

beforeAll(async () => {
  root = await newRoot(await newSigningKey());
});

describe('[POST /credentials/v1-rc.0/{adapter}] an adapter that is not loaded', () => {
  it('is not found, and an agent that proves itself is told the same as anybody', async () => {
    const { baseUrl } = authorityTreeConfig();

    for (const headers of [{}, await shown(root, CREDENTIAL)]) {
      await expectProblem(
        await call(CREDENTIAL, { baseUrl, headers, json: ASKED }),
        { status: 404, code: 'not_found' }
      );
    }
  });

  it('takes no request without both lists', async () => {
    const { baseUrl } = authorityTreeConfig();

    for (const json of [{}, { resources: ASKED.resources }]) {
      await expectProblem(await call(CREDENTIAL, { baseUrl, json }), {
        status: 400,
        code: 'validation_error',
      });
    }
  });
});
