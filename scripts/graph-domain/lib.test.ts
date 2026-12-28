/**
 * The domain rules of `graphs:check` (#564): the graphs under graphs/ keep them, so a pull request
 * that breaks one fails here, and a copy with one more file breaks each.
 */
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { beforeAll, describe, expect, it } from 'vitest';

import { readGraphs } from './check.mjs';
import { findingsOf, secretsOf } from './lib.mjs';

const ROOT = resolve(__dirname, '../..');

interface GraphFile {
  readonly file: string;
  readonly text: string;
}
let graphs: { readonly domain: GraphFile[]; readonly graphs: GraphFile[] };

beforeAll(() => {
  graphs = readGraphs(join(ROOT, 'graphs'));
});

/** The findings in `file` once it stands beside the real graphs. */
function findingsIn(file: string, text: string): string[] {
  const kind = /(?:flow|ui)\.yaml$/.test(file) ? 'graphs' : 'domain';
  return findingsOf({ ...graphs, [kind]: [...graphs[kind], { file, text }] });
}

describe('the graphs under graphs/', () => {
  it('keep every rule', () => {
    expect(graphs.domain.length).toBeGreaterThan(8);
    expect(graphs.graphs.length).toBeGreaterThan(100);
    expect(findingsOf(graphs)).toEqual([]);
  });

  // Read column by column from libs/infra/db/src/lib/schema. The name rule finds a new `…Hash`; it
  // would not notice a mark that goes from `credentialData` or `ciphertext`.
  it('mark each column known to be secret', () => {
    expect(secretsOf(graphs.domain)).toEqual(
      expect.arrayContaining([
        'AdminApproval.nonce',
        'AdminEnrolment.tokenHash',
        'ApiKey.keyHash',
        'AuthorizationCode.code',
        'Client.clientSecretHash',
        'ClientSecret.secretHash',
        'EmailVerificationToken.tokenHash',
        'Oid4vpRequestState.responseCodeHash',
        'Oid4vpRequestState.responseEncryptionPrivateJwk',
        'Oid4vpRequestState.stateHash',
        'RealmAuthMethodPlugin.secrets',
        'RealmKey.ciphertext',
        'RealmKey.iv',
        'RealmKey.wrappedDek',
        'RealmSecret.ciphertext',
        'RealmUpstreamProvider.config',
        'RefreshToken.previousTokenHash',
        'RefreshToken.tokenHash',
        'SsfStream.authorizationHeader',
        'UserCredential.credentialData',
        'UserDevice.deviceHash',
        'UserInvitation.tokenHash',
        'UserRecoveryCode.codeHash',
        'UserRecoveryCode.lookupDigest',
      ])
    );
  });

  it('give the actors the scopes the auth server defines', () => {
    const scopesIn = (text: string) => new Set(text.match(/(?<!urn:)\bqauth:\w+:\w+\b/g));
    const actors = graphs.domain.find(({ file }) => file.endsWith('/actors.yaml'));
    const code = ['helpers/admin-scopes.ts', 'api-conventions/families.ts'].map((file) =>
      readFileSync(join(ROOT, 'apps/auth-server/src/app', file), 'utf8')
    );
    expect(scopesIn(actors?.text ?? '')).toEqual(scopesIn(code.join('\n')));
  });
});

describe('a domain file', () => {
  it.each([
    [
      'a secret in the read list of a policy',
      `policies:
  - actor: developer
    needs: qauth:developer:read
    read: [Client, Client.clientSecretHash]
`,
      '4:20: error: a policy lets developer read Client.clientSecretHash [secret-projected]',
    ],
    [
      'the same secret by its field alone',
      `policies:
  - actor: developer
    needs: qauth:developer:read
    read: [clientSecretHash]
`,
      '4:12: error: a policy lets developer read Client.clientSecretHash [secret-projected]',
    ],
    [
      'a secret in an example',
      `entities:
  ApiKey:
    examples:
      - prefix: qauth_1
        keyHash: $argon2id$
`,
      '5:9: error: an example gives the secret ApiKey.keyHash [secret-projected]',
    ],
    [
      'a secret in the result of a route',
      `actions:
  Client.read:
    route: GET /developer/clients/{id}
    result:
      type: object
      properties:
        secret: { $ref: Client.clientSecretHash }
`,
      '4:5: error: the answer of Client.read gives Client.clientSecretHash [secret-projected]',
    ],
    [
      'an overlay of a field no column generates',
      `entities:
  Client:
    fields:
      clientSecretHahs: { sensitivity: credential }
`,
      '4:7: error: no column generates Client.clientSecretHahs [overlay-unknown]',
    ],
    [
      'an overlay of an entity no table generates',
      `entities:
  Cleint:
    fields:
      clientSecretHash: { sensitivity: credential }
`,
      '2:3: error: no table generates the entity Cleint [overlay-unknown]',
    ],
    [
      'an admin policy with the scope of another actor',
      `policies:
  - actor: admin
    needs: qauth:developer:write
    write: [Client]
`,
      '3:5: error: the actor admin holds no scope qauth:developer:write [scope-unknown]',
    ],
  ])('fails for %s', (_what, text, finding) => {
    expect(findingsIn('probe.yaml', text)).toEqual([`probe.yaml:${finding}`]);
  });

  it('passes an admin policy with an admin scope, and an internal action that reads a secret', () => {
    const text = `policies:
  - actor: admin
    needs: qauth:admin:security
    read: [Client]
actions:
  Client.verifySecret:
    result: { type: string, description: Client.clientSecretHash }
`;
    expect(findingsIn('probe.yaml', text)).toEqual([]);
  });
});

describe('a new column whose name reads like a secret', () => {
  const column = (name: string) => `entities:
  RefreshToken:
    fields:
      ${name}: { type: string }
`;

  it.each([
    'refreshHash',
    'hash',
    'appSecret',
    'pushToken',
    'keyJwk',
    'code',
    'smtpPassword',
    'keyPrivatePart',
  ])('fails for %s with no sensitivity', (name) => {
    expect(findingsIn('new.generated.yaml', column(name))).toEqual([
      `new.generated.yaml:4:7: error: RefreshToken.${name} reads like a secret and says neither a sensitivity nor \`not secret: <why>\` in its note [sensitivity-missing]`,
    ]);
  });

  it.each(['label', 'tokenCount', 'hashedAt'])('passes %s', (name) => {
    expect(findingsIn('new.generated.yaml', column(name))).toEqual([]);
  });

  it.each([
    ['a sensitivity', '{ sensitivity: internal }', 0],
    ['a note that says it is not secret', "{ note: 'not secret: a counter' }", 0],
    ['a note that gives no reason', "{ note: 'not secret:' }", 1],
    ['another note', '{ note: the hash }', 1],
  ])('with %s', (_what, mark, count) => {
    const overlay = {
      file: 'overlay.yaml',
      text: `entities:\n  RefreshToken:\n    fields:\n      refreshHash: ${mark}\n`,
    };
    const generated = { file: 'new.generated.yaml', text: column('refreshHash') };
    const domain = [...graphs.domain, overlay, generated];
    expect(findingsOf({ ...graphs, domain })).toHaveLength(count);
  });
});

describe('a flow and its screens', () => {
  const screen = (node: string) => `nodes:\n  key: { ${node}, holds: ApiKey.keyHash }\n`;

  it.each(['type: text', "type: field, value: { literal: 'qauth_1' }"])(
    'fail for a node that shows a secret: %s',
    (node) => {
      expect(findingsIn('ui.yaml', screen(node))).toEqual([
        expect.stringMatching(
          /^ui\.yaml:2:\d+: error: key shows ApiKey\.keyHash \[secret-projected\]$/
        ),
      ]);
    }
  );

  it.each(['type: field', "type: field, value: { literal: '' }"])(
    'pass a field a secret is typed into: %s',
    (node) => {
      expect(findingsIn('ui.yaml', screen(node))).toEqual([]);
    }
  );

  it('fail for a response that points at a secret, and pass one with a field of its name', () => {
    const flow = (body: string) =>
      `states:\n  done:\n    type: final\n    response: { status: 200, body: ${body} }\n`;
    expect(findingsIn('flow.yaml', flow('{ code: AuthorizationCode.code }'))).toEqual([
      'flow.yaml:4:5: error: the response of done gives AuthorizationCode.code [secret-projected]',
    ]);
    expect(findingsIn('flow.yaml', flow('{ code: access_denied }'))).toEqual([]);
    expect(findingsIn('flow.yaml', flow('{ challenge: AuthorizationCode.codeChallenge }'))).toEqual(
      []
    );
  });
});
