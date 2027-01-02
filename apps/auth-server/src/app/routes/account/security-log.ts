import { WRONG_TOTP_CODE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  SECURITY_LOG_KIND_NAMES,
  SECURITY_LOG_KINDS,
  type SecurityLogKindName,
} from '@qauth-labs/shared-account-contract';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { EVENT_TYPES, type EventEnvelope } from '@qauth-labs/shared-events';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { env } from '../../../config/env';
import { type PagePosition, readPage } from '../../api-conventions/cursor';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { SecurityLogReportConflictError } from '../../helpers/account-operation-errors';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import {
  endAccountSession,
  shownClientName,
} from '../../helpers/account-sessions';
import { clientDisplay } from '../../helpers/client-display';
import { deviceLabelOf } from '../../helpers/device-label';
import {
  approximateLocationOf,
  type DeviceLocator,
  deviceLocator,
} from '../../helpers/device-location';
import { requestRealm } from '../../helpers/request-realm';
import { emitUserEvent } from '../../helpers/user-events';
import { tokenSessionIdOf, tokenUserIdOf } from './token-subject';

/**
 * The account API's security log (#689; ADR-018 §3, ADR-020 §3): what
 * happened to the token's account, newest first, and "this wasn't me".
 *
 *   GET  /security-log                     — a page of the log
 *   POST /security-log/{entryId}/report    — report a sign-in
 *
 * The log is read from the event store, never kept on its own: each entry is
 * one of the account's own user events (its subject the account), of a type
 * the contract's allowlist (`SECURITY_LOG_KINDS`) names, and its id is the
 * event's. A failed sign-in is listed only when it was a wrong
 * authenticator-app code after an accepted first factor: a log of every
 * failed sign-in would tell an attacker which guesses reached the account.
 * The log reaches back as far as the realm keeps its user events
 * (`retention.userEventDays`, 90 days by default), and no further.
 *
 * An entry shows the device label and the approximate location the event's
 * request gives, from the offline location database the sessions read
 * (#688). Never the address itself: no response carries it.
 *
 * "This wasn't me" is a sign-in's (`signed_in` or `new_device`) that names
 * its browser session, not reported yet, and not the session the token came
 * through. It ends the session with its refresh-token families, adds the
 * `update_password` required action, so the next sign-in asks for a new
 * password, and records `user.sign_in_reported`. Its two entries (the
 * sign-in and its new device) are then no longer reportable.
 */

/** The list's name in its cursors. */
const LIST = 'account.securityLog';

/** The longest device label the contract's `Device.label` holds. */
const DEVICE_LABEL_MAX_LENGTH = 96;

/** The longest region name the contract's `Location.region` holds. */
const REGION_MAX_LENGTH = 64;

/** A day, in milliseconds. */
const DAY_MS = 24 * 60 * 60 * 1000;

/** A UUID, as a token's `sid` and an event's data name a session. */
const SESSION_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const SIGN_IN_REPORTED = 'urn:qauth:event:user.sign_in_reported:v1-rc.0';

const CONSENT_GRANTED = 'urn:qauth:event:consent.granted:v1-rc.0';

/**
 * The data rule of each source the contract lists with `only`: the members
 * its events must hold to be entries of the kind.
 */
const ONLY_DATA: Readonly<
  Partial<Record<SecurityLogKindName, Readonly<Record<string, string>>>>
> = {
  // A wrong code at the TOTP step, as the sign-in engine records it.
  second_factor_failed: WRONG_TOTP_CODE,
};

/** One event type of the log: its kind, and the data rule its events must meet. */
interface LoggedType {
  readonly kind: SecurityLogKindName;
  readonly data?: Readonly<Record<string, string>>;
}

/**
 * The event types of the log, from the contract's registered sources. A
 * source the contract restricts with `only` and this module has no data rule
 * for fails here, at load: never listed whole.
 */
const LOGGED_TYPES: ReadonlyMap<string, LoggedType> = (() => {
  const types = new Map<string, LoggedType>();
  for (const kind of SECURITY_LOG_KIND_NAMES) {
    for (const source of SECURITY_LOG_KINDS[kind].sources) {
      if (source.status !== 'registered') continue;
      const definition = EVENT_TYPES.find(
        (candidate) => candidate.name === source.event
      );
      if (definition === undefined) {
        throw new Error(
          `security log: ${source.event} is not a registered event type`
        );
      }
      const data = ONLY_DATA[kind];
      if ('only' in source && source.only !== undefined && data === undefined) {
        throw new Error(
          `security log: ${source.event} has an \`only\` rule this module lacks`
        );
      }
      types.set(definition.type, {
        kind,
        ...(data === undefined ? {} : { data }),
      });
    }
  }
  return types;
})();

/** The kinds "this wasn't me" may be reported on: a sign-in. */
const REPORTABLE_KINDS: ReadonlySet<SecurityLogKindName> = new Set(
  SECURITY_LOG_KIND_NAMES.filter((kind) => SECURITY_LOG_KINDS[kind].reportable)
);

/** The kinds whose entries name a credential, as the contract requires. */
const CREDENTIAL_KINDS: ReadonlySet<SecurityLogKindName> = new Set([
  'credential_added',
  'credential_removed',
  'credential_disabled',
]);

const CREDENTIAL_TYPES = [
  'password',
  'passkey',
  'totp',
  'recovery_codes',
] as const;

type CredentialType = (typeof CREDENTIAL_TYPES)[number];

/** The matches of the log, or of one kind of it, for the store's read. */
function matchesOf(kind: SecurityLogKindName | undefined) {
  return [...LOGGED_TYPES]
    .filter(([, logged]) => kind === undefined || logged.kind === kind)
    .map(([type, logged]) => ({
      type,
      ...(logged.data === undefined ? {} : { data: logged.data }),
    }));
}

/** An entry, as the contract's `SecurityLogEntry` states it. */
const entrySchema = z.object({
  id: z.uuid().meta({
    description: 'The entry’s id: the id of the event it was built from.',
  }),
  kind: z.enum(SECURITY_LOG_KIND_NAMES).meta({ description: 'What happened.' }),
  occurredAt: z.iso.datetime().meta({ description: 'When it happened.' }),
  initiator: z.enum(['user', 'admin', 'policy', 'system']).meta({
    description:
      'Who caused it: the person, an admin, a realm policy, or QAuth itself.',
  }),
  delegated: z.boolean().meta({
    description:
      'Whether it came through an act-chain token: an agent acting for the person.',
  }),
  device: z
    .object({ label: z.string().min(1).max(DEVICE_LABEL_MAX_LENGTH) })
    .optional()
    .meta({
      description:
        'The device, labelled from the user agent the event recorded.',
    }),
  location: z
    .object({
      country: z.string().regex(/^[A-Z]{2}$/),
      region: z.string().min(1).max(REGION_MAX_LENGTH).optional(),
    })
    .optional()
    .meta({
      description:
        'An approximate location from an offline address database, absent when unknown. Never the address itself.',
    }),
  client: z
    .object({
      client_id: z.string().min(1),
      client_name: z.string().min(1).optional(),
    })
    .optional()
    .meta({ description: 'The app the entry concerns.' }),
  credentialType: z.enum(CREDENTIAL_TYPES).optional().meta({
    description:
      'For `credential_added`, `credential_removed` and `credential_disabled`.',
  }),
  newAgentGrant: z.boolean().optional().meta({
    description:
      'For `consent_granted`, and only when true: the app is an AI agent, and this approval started a new Authority Tree.',
  }),
  reportable: z.boolean().meta({
    description:
      'Whether "this wasn’t me" may be reported on it: a sign-in not yet reported.',
  }),
});

type Entry = z.infer<typeof entrySchema>;

/** The list's query: a page, and one kind. */
const listQuerySchema = pageQuerySchema.extend({
  kind: z
    .enum(SECURITY_LOG_KIND_NAMES)
    .optional()
    .meta({ description: 'Only entries of this kind.' }),
});

type ListQuery = z.infer<typeof listQuerySchema>;

/** The path parameters of one entry. */
const entryParamsSchema = z.object({ entryId: z.uuid() });

type EntryParams = z.infer<typeof entryParamsSchema>;

/** The offline location database the sessions read, opened once per process. */
function logLocator(request: FastifyRequest): Promise<DeviceLocator> {
  return deviceLocator(
    {
      ...(env.DEVICE_LOCATION_DB_PATH === undefined
        ? {}
        : { location: env.DEVICE_LOCATION_DB_PATH }),
      ...(env.DEVICE_NETWORK_DB_PATH === undefined
        ? {}
        : { network: env.DEVICE_NETWORK_DB_PATH }),
    },
    request.log
  );
}

/** The start of the realm's log: as far back as the realm keeps its user events. */
function windowStartOf(request: FastifyRequest): number {
  return Date.now() - requestRealm(request).userEventRetentionDays * DAY_MS;
}

/** The browser session a sign-in's event names, lowercase; `undefined` for none. */
function sessionOf(event: EventEnvelope): string | undefined {
  const sid = (event.data as Record<string, unknown>)['sid'];
  if (typeof sid !== 'string') return undefined;
  const normalised = sid.toLowerCase();
  return SESSION_ID.test(normalised) ? normalised : undefined;
}

/** The sign-in a sign-in entry names: its browser session, and when the person proved who they are. */
interface LoggedSignIn {
  readonly sid: string;
  /** The session's `auth_time`, epoch milliseconds. */
  readonly authTime: number;
}

/**
 * The sign-in the event names, from its `sid` and `authenticatedAt`;
 * `undefined` for an event that names no session, or no time with it.
 */
function signInOf(event: EventEnvelope): LoggedSignIn | undefined {
  const sid = sessionOf(event);
  const authenticatedAt = (event.data as Record<string, unknown>)[
    'authenticatedAt'
  ];
  if (sid === undefined || typeof authenticatedAt !== 'string')
    return undefined;
  const authTime = Date.parse(authenticatedAt);
  return Number.isFinite(authTime) ? { sid, authTime } : undefined;
}

/** What the caller's token says of the sign-in it came from. */
interface TokenSignIn {
  /** The session its `sid` names; a refreshed token names none. */
  readonly sid: string | undefined;
  /** Its `auth_time`, epoch milliseconds to the second, which a refresh keeps. */
  readonly authTime: number | undefined;
}

function tokenSignInOf(request: FastifyRequest): TokenSignIn {
  const authTime = request.jwtPayload?.authTime;
  return {
    sid: tokenSessionIdOf(request),
    authTime: typeof authTime === 'number' ? authTime : undefined,
  };
}

/**
 * Whether the token came from `signIn`, which "this wasn't me" never ends:
 * its `sid` names the session. A refreshed token names none, but keeps the
 * `auth_time` of the sign-in its refresh family came from, as the family
 * does, which is how a report finds the families it ends: such a token came
 * from the sign-in at that time, to the second the claim keeps.
 */
function isTokenSignIn(token: TokenSignIn, signIn: LoggedSignIn): boolean {
  if (token.sid !== undefined) return signIn.sid === token.sid;
  return (
    token.authTime !== undefined &&
    Math.floor(signIn.authTime / 1000) * 1000 === token.authTime
  );
}

/** The entry's kind, when the event is one of the log's; `undefined` otherwise. */
function kindOf(event: EventEnvelope): SecurityLogKindName | undefined {
  const logged = LOGGED_TYPES.get(event.type);
  if (logged === undefined) return undefined;
  if (logged.data !== undefined) {
    const data = event.data as Record<string, unknown>;
    for (const [member, value] of Object.entries(logged.data)) {
      if (data[member] !== value) return undefined;
    }
  }
  return logged.kind;
}

/**
 * Who caused the event, as the contract's `initiator` names it: the person
 * when the actor is the account, or an agent acting for it through an
 * act-chain token; QAuth itself for a system actor or none; an admin for
 * every other actor (another account, a client acting on its own, the
 * operator's command line).
 */
function initiatorOf(event: EventEnvelope, userId: string): Entry['initiator'] {
  const actor = event.actor;
  if (actor === undefined || actor.type === 'system') return 'system';
  if (actor.type === 'user' && actor.id === userId) return 'user';
  if (actor.type === 'client' && (actor.delegationChain?.length ?? 0) > 0)
    return 'user';
  return 'admin';
}

/** Which credential a credential entry concerns. */
function credentialTypeOf(event: EventEnvelope): CredentialType | undefined {
  if (event.type === 'urn:qauth:event:user.recovery_codes_removed:v1-rc.0')
    return 'recovery_codes';
  const type = (event.data as Record<string, unknown>)['type'];
  return (CREDENTIAL_TYPES as readonly unknown[]).includes(type)
    ? (type as CredentialType)
    : undefined;
}

/** Whether the event is a consent that started an agent's new grant (#1688). */
function isNewAgentGrant(event: EventEnvelope): boolean {
  return (
    event.type === CONSENT_GRANTED &&
    (event.data as Record<string, unknown>)['startsTree'] === true
  );
}

/** What one page's entries need besides their events. */
interface PageContext {
  readonly userId: string;
  readonly locator: DeviceLocator;
  readonly token: TokenSignIn;
  readonly reported: ReadonlySet<string>;
  readonly clientNames: ReadonlyMap<string, string>;
}

/** Whether "this wasn't me" may be reported on the entry. */
function reportableIn(
  kind: SecurityLogKindName,
  signIn: LoggedSignIn | undefined,
  context: Pick<PageContext, 'token' | 'reported'>
): boolean {
  return (
    REPORTABLE_KINDS.has(kind) &&
    signIn !== undefined &&
    !isTokenSignIn(context.token, signIn) &&
    !context.reported.has(signIn.sid)
  );
}

/**
 * The entry of `event`, which is one of the log's. The device and the
 * place are those of the request that caused it, so only an entry the
 * person caused carries them: an admin's change names no admin's browser
 * or whereabouts to the account.
 */
function entryOf(
  event: EventEnvelope,
  kind: SecurityLogKindName,
  context: PageContext
): Entry {
  const initiator = initiatorOf(event, context.userId);
  const request = initiator === 'user' ? event.request : undefined;
  const userAgent = request?.userAgent;
  const location = approximateLocationOf(context.locator, request?.ip ?? null);
  const clientId = event.client?.id;
  const clientName =
    clientId === undefined ? undefined : context.clientNames.get(clientId);
  const credentialType = CREDENTIAL_KINDS.has(kind)
    ? credentialTypeOf(event)
    : undefined;
  return {
    id: event.id,
    kind,
    occurredAt: rfc3339(Date.parse(event.time)),
    initiator,
    delegated: (event.actor?.delegationChain?.length ?? 0) > 0,
    ...(userAgent === undefined
      ? {}
      : {
          device: {
            label: deviceLabelOf(userAgent).slice(0, DEVICE_LABEL_MAX_LENGTH),
          },
        }),
    ...(location === undefined ? {} : { location }),
    ...(clientId === undefined
      ? {}
      : {
          client: {
            client_id: clientId,
            ...(clientName === undefined ? {} : { client_name: clientName }),
          },
        }),
    ...(credentialType === undefined ? {} : { credentialType }),
    ...(isNewAgentGrant(event) ? { newAgentGrant: true } : {}),
    reportable: reportableIn(kind, signInOf(event), context),
  };
}

/**
 * The clients a page's events came through, by `client_id`, named by the
 * display rules the sessions use: a client since deleted keeps no name.
 */
async function clientNamesOf(
  fastify: FastifyInstance,
  realmId: string,
  events: readonly EventEnvelope[]
): Promise<ReadonlyMap<string, string>> {
  const named = new Map<string, string>();
  const ids = new Set(
    events.flatMap((event) =>
      event.client === undefined ? [] : [event.client.id]
    )
  );
  for (const clientId of ids) {
    const client = await fastify.repositories.oauthClients.findByClientId(
      realmId,
      clientId
    );
    if (client === undefined) continue;
    named.set(
      clientId,
      shownClientName(
        clientDisplay({
          clientId: client.clientId,
          name: client.name,
          metadata: client.metadata as Record<string, unknown> | null,
          dynamicRegisteredAt: client.dynamicRegisteredAt,
          createdAt: client.createdAt,
          provisionedByOperator: client.provisionedByOperator,
          verifiedDomain: client.verifiedDomain,
        })
      )
    );
  }
  return named;
}

export function registerAccountSecurityLogRoutes(
  fastify: FastifyInstance
): void {
  const list = accountOperation({
    operationId: 'account.securityLog.list',
    operationClass: 'read',
    permission: 'securityLog.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const report = accountOperation({
    operationId: 'account.securityLog.report',
    operationClass: 'write',
    permission: 'securityLog.report',
    freshAuthentication: 'none',
    actChain: 'refused',
  });
  const tags = ['Account API'];

  fastify.get<{ Querystring: ListQuery }>('/security-log', {
    preValidation: list.guard,
    schema: {
      description:
        "The token's account's security log, newest first: its sign-ins, new devices, wrong second factors after a right password, ended sessions and security changes, as far back as the realm keeps its user events (90 days by default). An entry the person caused carries the device label and the approximate location its request gave, never the address; one an admin, a policy or QAuth caused carries neither. `kind` filters by one kind.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...list.schema,
      'x-qauth-errors': [400, 401, 403],
      querystring: listQuerySchema,
      response: { 200: pageSchema(entrySchema) },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const realmId = requestRealm(request).id;
      const userId = tokenUserIdOf(request);
      const fromTime = windowStartOf(request);
      const matches = matchesOf(request.query.kind);
      const locator = await logLocator(request);
      const page = await readPage<EventEnvelope, EventEnvelope>(
        {
          list:
            request.query.kind === undefined
              ? LIST
              : `${LIST}.${request.query.kind}`,
          limit: request.query.limit,
          cursor: request.query.cursor,
          position: (event): PagePosition => ({
            at: Date.parse(event.time),
            id: event.id,
          }),
          item: (event) => event,
        },
        ({ limit, after }) =>
          fastify.repositories.events.readSecurityLog(realmId, userId, {
            matches,
            fromTime,
            ...(after === undefined
              ? {}
              : { before: { time: after.at, id: after.id } }),
            limit,
          })
      );
      const sids = page.items.flatMap((event) => {
        const sid = sessionOf(event);
        return sid === undefined ? [] : [sid];
      });
      const context: PageContext = {
        userId,
        locator,
        token: tokenSignInOf(request),
        reported: await fastify.repositories.events.reportedSessions(
          realmId,
          userId,
          SIGN_IN_REPORTED,
          [...new Set(sids)]
        ),
        clientNames: await clientNamesOf(fastify, realmId, page.items),
      };
      // `Cache-Control: no-store` comes from the account API's own hook.
      return reply.send({
        items: page.items.flatMap((event) => {
          const kind = kindOf(event);
          return kind === undefined ? [] : [entryOf(event, kind, context)];
        }),
        nextCursor: page.nextCursor,
      });
    },
  });

  fastify.post<{ Params: EntryParams }>('/security-log/:entryId/report', {
    preValidation: report.guard,
    schema: {
      description:
        'Report a sign-in the person does not recognise ("this wasn’t me"): the browser session it started ends with the refresh-token families its sign-in opened, those of agents the person allowed in it too, found by the sign-in’s time even once the session is gone, the account’s next sign-in on the sign-in engine’s pages asks for a new password (the `update_password` required action), and the report is recorded (`user.sign_in_reported`). Only an entry the list marks `reportable`: another is `conflict`, and an entry that is not the account’s, or no longer in the log, is 404. It refuses an act-chain token.',
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...report.schema,
      'x-qauth-errors': [400, 401, 403, 404, 409],
      params: entryParamsSchema,
      response: { 204: z.null() },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const realmId = requestRealm(request).id;
      const userId = tokenUserIdOf(request);
      const entryId = request.params.entryId.toLowerCase();
      const event = await fastify.repositories.events.findSecurityLogEntry(
        realmId,
        userId,
        entryId
      );
      const kind = event === undefined ? undefined : kindOf(event);
      // Not the account's, not an entry of the log, or past its window.
      if (
        event === undefined ||
        kind === undefined ||
        Date.parse(event.time) < windowStartOf(request)
      ) {
        throw new NotFoundError('Security log entry', entryId);
      }
      const signIn = signInOf(event);
      const before = await fastify.repositories.events.reportedSessions(
        realmId,
        userId,
        SIGN_IN_REPORTED,
        signIn === undefined ? [] : [signIn.sid]
      );
      if (
        signIn === undefined ||
        !reportableIn(kind, signIn, {
          token: tokenSignInOf(request),
          reported: before,
        })
      ) {
        throw new SecurityLogReportConflictError('the entry is not reportable');
      }
      const { sid } = signIn;
      const owner = {
        realmId,
        userId,
        clientId: request.jwtPayload?.clientId ?? null,
      };
      // The session ends first: ending it again is harmless, so a report
      // that fails after this leaves it to its retry, which ends nothing
      // twice and records the report then. Someone else may have allowed an
      // agent in that session, so its agents end with it (#1726).
      const ended = await endAccountSession(fastify, request, owner, sid, {
        trees: 'end',
      });
      // A session QAuth no longer holds (purged once it had ended for
      // SESSION_RETENTION_DAYS, shorter than the log's window) is not found,
      // and ended nothing; yet a confidential client's refresh family
      // outlives it. The families its sign-in opened carry its time. For a
      // session that had ended, the end swept them already, and this sweep,
      // which revokes only live families, ends nothing more.
      if (ended.kind === 'not_found') {
        await fastify.repositories.refreshTokens.revokeFamiliesOfSignIns(
          userId,
          [signIn.authTime],
          'session_ended',
          { trees: 'end' }
        );
      }
      const recorded = await fastify.db.transaction(async (tx) => {
        // Two reports of one sign-in at once: the second waits here and
        // finds the first's event.
        if (
          await fastify.repositories.events.lockSessionReport(
            realmId,
            userId,
            SIGN_IN_REPORTED,
            sid,
            tx
          )
        ) {
          return false;
        }
        await fastify.repositories.userRequiredActions.add(
          { realmId, userId, action: 'update_password', source: 'user_report' },
          tx
        );
        await emitUserEvent(
          request,
          SIGN_IN_REPORTED,
          { entry: event.id, sid },
          { realmId, userId, clientId: owner.clientId, actor: 'user', tx }
        );
        return true;
      });
      if (!recorded)
        throw new SecurityLogReportConflictError(
          'the sign-in was reported already'
        );
      reply.code(204);
      return reply.send(null);
    },
  });
}
