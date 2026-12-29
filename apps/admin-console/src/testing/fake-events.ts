/**
 * TEST SUPPORT: a realm's events (#706) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's event viewers: `events.list` with its cursor and every
 * filter, `eventTypes.list` with the readable title of each type, and
 * `eventRetention.get`. The operator realm holds a few user events and admin
 * events with fixed times, so a screen reads the same on every run: sign-ins
 * through two clients from an IPv4 and an IPv6 address, a refused sign-in, a
 * consent, a sign-out, and admin changes with their diff, a secret masked as
 * the admin API masks it, and their approvals. Every other realm holds none.
 *
 * The rules are the admin API's, kept to what a screen shows: the events come
 * oldest first from a cursor, the filters narrow a page and never move the
 * cursor, a cursor of another realm or one that does not parse is 400
 * `invalid_cursor`, and nothing changes or deletes an event. The types are a
 * few of the registry's, with its titles (`libs/shared/events`), which the
 * fake, run with Node's type stripping, cannot import. Erasable TypeScript
 * only. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';

export interface FakeEvents {
  /** The event request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
}

export interface FakeEventsOptions {
  readonly operatorRealmId: string;
  /** The signed-in admin's account, in the operator realm: the requester of the admin changes. */
  readonly adminSubject: string;
  /** Another security admin of the operator realm: the second approver. */
  readonly secondAdminSubject: string;
}

/** The user events' and admin events' ids of the operator realm, in stream order. */
export const GRACE_SIGNED_IN_EVENT_ID = 'e7000000-0000-4000-8000-000000000001';
export const GRACE_TOKENS_EVENT_ID = 'e7000000-0000-4000-8000-000000000002';
export const ALAN_REFUSED_EVENT_ID = 'e7000000-0000-4000-8000-000000000003';
/** An admin change of the realm's policies: an SMTP host and password, the password masked. */
export const POLICY_CHANGE_EVENT_ID = 'e7000000-0000-4000-8000-000000000004';
export const ALAN_CONSENT_EVENT_ID = 'e7000000-0000-4000-8000-000000000005';
/** An account disabled by the signed-in admin: an admin event about its subject. */
export const ALAN_DISABLED_EVENT_ID = 'e7000000-0000-4000-8000-000000000006';
export const GRACE_SIGNED_OUT_EVENT_ID = 'e7000000-0000-4000-8000-000000000007';
/** A service account's change of a client, approved by one admin. */
export const CLIENT_CHANGE_EVENT_ID = 'e7000000-0000-4000-8000-000000000008';

/** The accounts the user events are about. */
export const GRACE_EVENT_USER_ID = 'e1000000-0000-4000-8000-000000000001';
export const ALAN_EVENT_USER_ID = 'e1000000-0000-4000-8000-000000000002';

/** The passkey credentials the admin changes were approved with. */
export const ADMIN_PASSKEY_ID = '3f1e2d3c-4b5a-4968-8776-655443322110';
export const SECOND_ADMIN_PASSKEY_ID = '4a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';

/** The SMTP password before and after the policy change: the fake never answers either. */
export const SMTP_PASSWORD_BEFORE = 'fake-smtp-password-before';
export const SMTP_PASSWORD_AFTER = 'fake-smtp-password-after';

const type = (name: string) => `urn:qauth:event:${name}:v1-rc.0`;

/** The event types the fake answers, in the registry's order, with the registry's titles. */
export const EVENT_TYPES: readonly {
  readonly type: string;
  readonly title: string;
  readonly description: string;
  readonly category: 'user' | 'admin';
  readonly severity: 'info' | 'warning' | 'critical';
}[] = [
  {
    type: type('user.signed_in'),
    title: 'Signed in',
    description:
      'A person signed in: the credential checked out and QAuth started a browser session or issued tokens.',
    category: 'user',
    severity: 'info',
  },
  {
    type: type('user.sign_in_failed'),
    title: 'Sign-in refused',
    description:
      'A sign-in was refused: an unknown identifier, a wrong credential, a locked or disabled account.',
    category: 'user',
    severity: 'warning',
  },
  {
    type: type('user.signed_out'),
    title: 'Signed out',
    description: 'A person signed out, and QAuth ended their browser sessions.',
    category: 'user',
    severity: 'info',
  },
  {
    type: type('user.disabled'),
    title: 'Account disabled',
    description:
      'An operator or an admin disabled an account: it can no longer sign in or obtain tokens.',
    category: 'admin',
    severity: 'warning',
  },
  {
    type: type('consent.granted'),
    title: 'Consent granted',
    description: 'A user granted a client the scopes it asked for.',
    category: 'user',
    severity: 'info',
  },
  {
    type: type('token.issued'),
    title: 'Tokens issued',
    description:
      'The token endpoint issued tokens: for an authorization code, a refresh, client credentials, a token exchange or a JWT bearer assertion.',
    category: 'user',
    severity: 'info',
  },
  {
    type: type('admin.change_applied'),
    title: 'Admin change applied',
    description:
      'An administrator, a service account or an operator changed something in the realm through an admin operation. Emitted for every such change, in its transaction; no setting turns it off. The admin events of a realm form one hash chain.',
    category: 'admin',
    severity: 'info',
  },
  {
    type: type('webhook.test'),
    title: 'Webhook test event',
    description:
      "An admin asked for a test event on one of the realm's webhook subscriptions (`webhooks.test`).",
    category: 'user',
    severity: 'info',
  },
];

/** The masked value of a secret, as the admin API answers it. */
const MASKED = '***';

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0006',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
    },
  });

const invalidCursor = () => problem(400, 'invalid_cursor', 'Bad Request');
const validation = () => problem(400, 'validation_error', 'Bad Request');

/** An event, as the admin API answers it: its envelope. */
type FakeEvent = Readonly<Record<string, unknown>> & {
  readonly id: string;
  readonly type: string;
  readonly time: string;
  readonly category: 'user' | 'admin';
};

/** The operator realm's events, in stream order, as `events.list` answers them, every secret masked. */
function operatorEvents(
  realm: string,
  options: FakeEventsOptions
): FakeEvent[] {
  const { adminSubject, secondAdminSubject } = options;
  const grace = { type: 'user', id: GRACE_EVENT_USER_ID };
  const alan = { type: 'user', id: ALAN_EVENT_USER_ID };
  const docs = { id: 'docs-app' };
  const notes = { id: 'notes-app' };
  const fromIpv4 = {
    ip: '203.0.113.7',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0',
  };
  const fromIpv6 = {
    ip: '2001:db8::5',
    userAgent: 'Mozilla/5.0 (Macintosh) Safari/605.1.15',
  };
  return [
    {
      id: GRACE_SIGNED_IN_EVENT_ID,
      type: type('user.signed_in'),
      time: '2026-12-01T08:00:00.000Z',
      realm,
      category: 'user',
      actor: grace,
      subject: grace,
      client: docs,
      request: { traceId: '4bf92f3577b34da6a3ce929d0e0e4736', ...fromIpv4 },
      data: { method: 'password' },
    },
    {
      id: GRACE_TOKENS_EVENT_ID,
      type: type('token.issued'),
      time: '2026-12-01T08:00:05.000Z',
      realm,
      category: 'user',
      // An agent acting for Grace through docs-app (RFC 8693): the drawer's JSON shows its chain.
      actor: {
        type: 'client',
        id: 'docs-app',
        delegationChain: ['research-agent'],
      },
      subject: grace,
      client: docs,
      request: fromIpv4,
      data: { grantType: 'authorization_code', scopes: ['openid', 'profile'] },
    },
    {
      id: ALAN_REFUSED_EVENT_ID,
      type: type('user.sign_in_failed'),
      time: '2026-12-01T09:15:00.000Z',
      realm,
      category: 'user',
      subject: alan,
      client: notes,
      request: fromIpv6,
      data: { method: 'password', reason: 'invalid_credentials' },
    },
    {
      id: POLICY_CHANGE_EVENT_ID,
      type: type('admin.change_applied'),
      time: '2026-12-01T12:00:00.000Z',
      realm,
      category: 'admin',
      actor: { type: 'user', id: adminSubject },
      client: { id: 'admin-console' },
      request: fromIpv4,
      data: {
        operation: 'realms.policies.update',
        target: { type: 'realm', id: realm },
        diff: [
          {
            path: '/email/smtp/host',
            before: 'smtp.example.com',
            after: 'mail.example.com',
          },
          { path: '/email/smtp/password', before: MASKED, after: MASKED },
          { path: '/email/smtp/port', after: 587 },
        ],
        approvals: [
          {
            approverId: adminSubject,
            credentialId: ADMIN_PASSKEY_ID,
            approverCreatedBy: { type: 'system' },
            approvedAt: '2026-12-01T11:58:00.000Z',
          },
          {
            approverId: secondAdminSubject,
            credentialId: SECOND_ADMIN_PASSKEY_ID,
            approverCreatedBy: { type: 'user', id: adminSubject },
            approvedAt: '2026-12-01T11:59:30.000Z',
          },
        ],
      },
    },
    {
      id: ALAN_CONSENT_EVENT_ID,
      type: type('consent.granted'),
      time: '2026-12-02T10:30:00.000Z',
      realm,
      category: 'user',
      actor: alan,
      subject: alan,
      client: notes,
      request: fromIpv6,
      data: { scopes: ['openid', 'email'], remembered: true },
    },
    {
      id: ALAN_DISABLED_EVENT_ID,
      type: type('user.disabled'),
      time: '2026-12-02T14:20:00.000Z',
      realm,
      category: 'admin',
      actor: { type: 'user', id: adminSubject },
      subject: alan,
      client: { id: 'admin-console' },
      request: fromIpv4,
      data: {},
    },
    {
      id: GRACE_SIGNED_OUT_EVENT_ID,
      type: type('user.signed_out'),
      time: '2026-12-02T18:45:00.000Z',
      realm,
      category: 'user',
      actor: grace,
      subject: grace,
      client: docs,
      request: fromIpv4,
      data: {},
    },
    {
      id: CLIENT_CHANGE_EVENT_ID,
      type: type('admin.change_applied'),
      time: '2026-12-03T09:00:00.000Z',
      realm,
      category: 'admin',
      actor: { type: 'client', id: 'ci-deployer' },
      data: {
        operation: 'clients.update',
        target: { type: 'client', id: 'docs-app' },
        diff: [
          {
            path: '/redirect_uris',
            before: ['https://docs.example.com/callback'],
            after: [
              'https://docs.example.com/callback',
              'https://docs.example.com/v2/callback',
            ],
          },
        ],
        approvals: [
          {
            approverId: secondAdminSubject,
            credentialId: SECOND_ADMIN_PASSKEY_ID,
            approverCreatedBy: { type: 'user', id: adminSubject },
            approvedAt: '2026-12-03T08:58:00.000Z',
          },
        ],
      },
    },
  ];
}

/**
 * An IP address in the one spelling events record, as the admin API compares addresses: an
 * IPv4-mapped one in its IPv4 form, an IPv6 one as the URL parser writes it (lower case, the
 * longest run of zeros as `::`); `undefined` for what is no address.
 */
function addressOf(ip: string): string | undefined {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  const text = mapped ? (mapped[1] as string) : ip;
  try {
    if (text.includes(':'))
      return new URL(`http://[${text}]/`).hostname.slice(1, -1);
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(text)) return undefined;
    const host = new URL(`http://${text}/`).hostname;
    return host === text ? text : undefined;
  } catch {
    return undefined;
  }
}

export function createFakeEvents(options: FakeEventsOptions): FakeEvents {
  const { operatorRealmId } = options;
  const streams = new Map<string, FakeEvent[]>([
    [operatorRealmId, operatorEvents(operatorRealmId, options)],
  ]);
  const streamOf = (realmId: string): FakeEvent[] => streams.get(realmId) ?? [];
  const retention = (realmId: string) =>
    realmId === operatorRealmId
      ? { user: 90, admin: 365 }
      : { user: 30, admin: 400 };

  const cursorOf = (realmId: string, index: number) =>
    Buffer.from(JSON.stringify({ r: realmId, i: index }), 'utf8').toString(
      'base64url'
    );

  /**
   * The index a read starts after; `expired` for a cursor before events the
   * retention deleted, which the fake writes with a negative index; or
   * `undefined` for a cursor the realm did not hand out.
   */
  function startOf(
    realmId: string,
    cursor: string | null
  ): number | 'expired' | undefined {
    const events = streamOf(realmId);
    if (cursor === null || cursor === 'earliest') return 0;
    if (cursor === 'latest') return events.length;
    try {
      const parsed = JSON.parse(
        Buffer.from(cursor, 'base64url').toString('utf8')
      ) as {
        r?: unknown;
        i?: unknown;
      };
      if (
        parsed.r !== realmId ||
        typeof parsed.i !== 'number' ||
        !Number.isInteger(parsed.i)
      ) {
        return undefined;
      }
      if (parsed.i < 0) return 'expired';
      return parsed.i <= events.length ? parsed.i : undefined;
    } catch {
      return undefined;
    }
  }

  /** Whether `event` passes the filters of `query`; `undefined` for a filter the admin API refuses. */
  function matcher(
    query: URLSearchParams
  ): ((event: FakeEvent) => boolean) | undefined {
    const category = query.get('category');
    const types = query.getAll('type');
    const subject = query.get('subject');
    const client = query.get('client');
    const actor = query.get('actor');
    const target = query.get('target');
    const ipText = query.get('ip');
    const from = query.get('from');
    const to = query.get('to');
    if (category !== null && category !== 'user' && category !== 'admin')
      return undefined;
    if (types.some((value) => !value.startsWith('urn:qauth:event:')))
      return undefined;
    const ip = ipText === null ? null : addressOf(ipText);
    if (ip === undefined) return undefined;
    const fromTime = from === null ? null : Date.parse(from);
    const toTime = to === null ? null : Date.parse(to);
    if (Number.isNaN(fromTime) || Number.isNaN(toTime)) return undefined;
    const member = (event: FakeEvent, name: string) =>
      event[name] as { readonly id?: string; readonly ip?: string } | undefined;
    return (event) => {
      const data = event['data'] as
        | { readonly target?: { readonly id?: string } }
        | undefined;
      const time = Date.parse(event.time);
      return (
        (category === null || event.category === category) &&
        (types.length === 0 || types.includes(event.type)) &&
        (subject === null || member(event, 'subject')?.id === subject) &&
        (client === null || member(event, 'client')?.id === client) &&
        (actor === null || member(event, 'actor')?.id === actor) &&
        (ip === null || member(event, 'request')?.ip === ip) &&
        (target === null ||
          (event.category === 'admin' &&
            (data?.target?.id === target ||
              member(event, 'subject')?.id === target))) &&
        (fromTime === null || time >= fromTime) &&
        (toTime === null || time < toTime)
      );
    };
  }

  function list(realmId: string, query: URLSearchParams): Response {
    const limitText = query.get('limit') ?? '50';
    const limit = /^\d+$/.test(limitText) ? Number(limitText) : Number.NaN;
    if (!(limit >= 1 && limit <= 200)) return validation();
    const start = startOf(realmId, query.get('cursor'));
    if (start === undefined) return invalidCursor();
    if (start === 'expired') return problem(410, 'cursor_expired', 'Gone');
    const matches = matcher(query);
    if (matches === undefined) return validation();
    const events = streamOf(realmId);
    const items: FakeEvent[] = [];
    let at = start;
    while (at < events.length && items.length < limit) {
      const event = events[at] as FakeEvent;
      at += 1;
      if (matches(event)) items.push(event);
    }
    return json(200, { items, nextCursor: cursorOf(realmId, at) });
  }

  function listTypes(query: URLSearchParams): Response {
    const category = query.get('category');
    if (category !== null && category !== 'user' && category !== 'admin')
      return validation();
    return json(200, {
      items: EVENT_TYPES.filter(
        (entry) => category === null || entry.category === category
      ),
      nextCursor: null,
    });
  }

  function getRetention(realmId: string): Response {
    const events = streamOf(realmId);
    const days = retention(realmId);
    const oldest = (category: 'user' | 'admin') =>
      events.find((event) => event.category === category)?.time ?? null;
    return json(200, {
      user: { retentionDays: days.user, oldestEventTime: oldest('user') },
      admin: { retentionDays: days.admin, oldestEventTime: oldest('admin') },
    });
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id] = rest;
    if (id !== undefined || method !== 'GET') return undefined;
    const read = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    if (resource === 'events')
      return read('events.list', () => list(realmId, query));
    if (resource === 'event-types')
      return read('eventTypes.list', () => listTypes(query));
    if (resource === 'event-retention') {
      return read('eventRetention.get', () => getRetention(realmId));
    }
    return undefined;
  }

  return { route };
}
