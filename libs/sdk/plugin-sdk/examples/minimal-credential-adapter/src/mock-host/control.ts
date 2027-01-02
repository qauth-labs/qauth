/**
 * The control path of the mock host: how a test fills the host, changes it,
 * makes it fail and reads what it received. Nothing of it is part of the host an
 * adapter knows.
 *
 * `POST /control/<action>` takes a JSON object and answers one. Ids are text or
 * numbers in both directions, as in the host's API.
 */
import { createHmac } from 'node:crypto';

import {
  type HostAnswer,
  type HostRequest,
  json,
  numeric,
  readObject,
} from './api.ts';
import { type ExampleHost, type Fault, HostError } from './host.ts';

type Body = Readonly<Record<string, unknown>>;

/** How the host signs a notice: what the adapter says in `installationNotice`. */
const SIGNATURE_HEADER = 'x-notice-signature';
const SIGNATURE_PREFIX = 'hmac=';

/** A request the host received, as it came. */
export interface ReceivedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers: HostRequest['headers'];
  readonly body: string;
}

const withId = ({ id }: { readonly id: string }) => ({ id: numeric(id) });

type Action = (host: ExampleHost, body: Body) => unknown;

/** A map: in an object, a name such as `toString` would find what it inherits. */
const ACTIONS: ReadonlyMap<string, Action> = new Map(
  Object.entries<Action>({
    'add-account': (host, body) => withId(host.addAccount(text(body, 'login'))),
    'rename-account': (host, body) =>
      host.renameAccount(text(body, 'id'), text(body, 'login')),
    'add-repository': (host, body) =>
      withId(host.addRepository(text(body, 'account_id'), text(body, 'name'))),
    'rename-repository': (host, body) =>
      host.renameRepository(text(body, 'id'), text(body, 'name')),
    'add-app': (host, body) =>
      withId(host.addApp(text(body, 'name'), text(body, 'public_key'))),
    install: (host, body) =>
      withId(host.install(text(body, 'app_id'), text(body, 'account_id'))),
    'set-token-lifetime': (host, body) => {
      host.tokenLifetimeSeconds = Number(text(body, 'seconds'));
    },
    'set-fault': (host, body) => {
      host.fault = faultOf(body);
    },
    notify,
  })
);

/** What the control path answers, for a host that has received `requests`. */
export async function answerControl(
  host: ExampleHost,
  requests: readonly ReceivedRequest[],
  { method, path, body }: HostRequest
): Promise<HostAnswer> {
  const action = path.slice('/control/'.length);
  if (method === 'GET' && action === 'requests') return json(200, { requests });
  const run = method === 'POST' ? ACTIONS.get(action) : undefined;
  // `typeof`, since CodeQL takes no other check for a call by a name from outside.
  if (typeof run !== 'function')
    return json(404, { message: `no action ${action}` });
  const answer = await run(host, readObject(body.toString('utf8')));
  return json(200, answer ?? {});
}

/** The text of a member of the body. A number is text here too. */
function text(body: Body, member: string): string {
  const value = body[member];
  if (typeof value !== 'string')
    throw new HostError(400, `${member} must be text or a number`);
  return value;
}

function faultOf(body: Body): Fault | undefined {
  const kind = text(body, 'kind');
  switch (kind) {
    case 'none':
      return undefined;
    case 'not-found':
    case 'forbidden':
    case 'rate-limited':
    case 'silent':
    case 'without-lists':
      return { kind };
    case 'wider':
      return {
        kind,
        repositoryIds: (body['repository_ids'] ?? []) as readonly string[],
        permissions: (body['permissions'] ?? {}) as Record<string, string>,
      };
    default:
      throw new HostError(400, `no fault ${kind}`);
  }
}

/**
 * Send the notice that an installation is new to `url`, signed with `secret`, and
 * answer the status it got there.
 */
async function notify(host: ExampleHost, body: Body): Promise<unknown> {
  const installation = host.installations.get(text(body, 'installation_id'));
  if (installation === undefined) throw new HostError(404, 'no installation');
  const { account, app } = installation;
  const notice = JSON.stringify({
    event: 'installation-added',
    app: withId(app),
    installation: {
      ...withId(installation),
      account: { ...withId(account), login: account.login },
    },
  });
  const signature = createHmac('sha256', text(body, 'secret'))
    .update(notice)
    .digest('hex');
  // oxlint-disable-next-line qauth/no-direct-network -- the mock is no code of the server
  const response = await fetch(text(body, 'url'), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      [SIGNATURE_HEADER]: `${SIGNATURE_PREFIX}${signature}`,
    },
    body: notice,
    signal: AbortSignal.timeout(10_000),
  });
  await response.body?.cancel();
  return { status: response.status };
}
