/**
 * What the contract test kit runs the adapter on: the mock host in the same
 * process, with an app on one account and a stranger's installation of it. Test
 * support, never published (see the package's `files`).
 */
import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';

import type {
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import type {
  CredentialAdapterKitAnswerOptions,
  CredentialAdapterKitScenario,
} from '@qauth-labs/plugin-sdk/testing/credential-adapter';

import { answerApi, readTokenRequest } from './mock-host/api.ts';
import { ExampleHost, type Fault } from './mock-host/host.ts';

const ORIGIN = 'https://code.example';

/** The key of an app: in a deployment QAuth's signer holds it, never the adapter. */
export const createAppKey = () =>
  generateKeyPairSync('rsa', { modulusLength: 2048 });

/** An app assertion, as QAuth's signer makes one: a JWT signed with RS256. */
export function signAssertion(
  privateKey: KeyObject,
  claims: Readonly<Record<string, unknown>>
): string {
  const part = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString('base64url');
  const signed = `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}`;
  const signature = sign('sha256', Buffer.from(signed), privateKey);
  return `${signed}.${signature.toString('base64url')}`;
}

/** What the adapter's egress gets from a host in the same process. */
export function askInProcess(
  host: ExampleHost,
  { method, url, headers = {}, body = '' }: CredentialAdapterEgressRequest
): CredentialAdapterEgressResponse {
  const { pathname, search } = new URL(url);
  const answer = answerApi(host, {
    method,
    path: `${pathname}${search}`,
    headers,
    body: typeof body === 'string' ? Buffer.from(body) : Buffer.from(body),
  });
  if (answer === undefined) throw new Error('the host did not answer');
  return answer;
}

/** What the kit has the platform do wrong, in the words of the mock host. */
function faultOf({
  alsoGrant,
  withoutLists,
}: CredentialAdapterKitAnswerOptions): Fault | undefined {
  if (withoutLists) return { kind: 'without-lists' };
  if (alsoGrant === undefined) return undefined;
  const [name = '', level = ''] = alsoGrant.permission.split(':');
  return {
    kind: 'wider',
    repositoryIds: [alsoGrant.resourceId],
    permissions: { [name]: level },
  };
}

/** A scenario on a host of its own: the kit deletes what it finds there. */
export function createScenario(): CredentialAdapterKitScenario {
  const { publicKey, privateKey } = createAppKey();
  const host = new ExampleHost();
  const app = host.addApp(
    'example',
    publicKey.export({ type: 'spki', format: 'pem' }).toString()
  );
  const account = host.addAccount('acme-labs');
  const first = host.addRepository(account.id, 'first');
  host.addRepository(account.id, 'two');
  host.renameRepository(first.id, 'one');
  host.renameAccount(account.id, 'acme');
  const stranger = host.addAccount('globex');
  const foreign = host.install(app.id, stranger.id);
  host.install(app.id, account.id);

  return {
    config: {},
    identity: { upstreamId: app.id },
    locations: [`${ORIGIN}/acme/one`, `${ORIGIN}/acme/two`],
    account: { id: account.id, login: 'acme' },
    // In other letters, and by the former name of each of its halves.
    otherSpellings: [
      `${ORIGIN}/Acme/One`,
      `${ORIGIN}/acme/first`,
      `${ORIGIN}/acme-labs/one`,
    ],
    permissions: ['sources:read', 'tasks:write'],
    missingLocation: `${ORIGIN}/acme/none`,
    ownIdentities: {
      otherInstallation: {
        id: foreign.id,
        account: { id: stranger.id, login: 'globex' },
      },
      isListPaged: true,
    },
    egress(request, options) {
      host.fault = faultOf(options);
      return askInProcess(host, request);
    },
    credentialRequest({ method, url, body }) {
      if (method !== 'POST' || !new URL(url).pathname.endsWith('/tokens'))
        return undefined;
      const asked = readTokenRequest(String(body));
      return {
        resourceIds: asked.repositoryIds,
        permissions:
          asked.permissions &&
          Object.entries(asked.permissions).map(
            ([name, level]) => `${name}:${level}`
          ),
      };
    },
    signAppAssertion: (claims) => signAssertion(privateKey, claims),
  };
}
