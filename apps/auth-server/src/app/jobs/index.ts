import type { RepositoryName } from '@qauth-labs/fastify-plugin-db';
import {
  DEFAULT_EVENT_RETENTION_POLICY,
  type EventRetentionPolicy,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import {
  ACCOUNT_APPROVAL_SWEEP_JOB_NAME,
  ACCOUNT_APPROVAL_SWEEP_ROLE,
  createAccountApprovalSweepJob,
} from './account-approval-sweep';
import {
  AGENT_DENYLIST_REPAIR_JOB_NAME,
  AGENT_DENYLIST_REPAIR_ROLE,
  createAgentDenylistRepairJob,
} from './agent-denylist-repair';
import {
  AGENT_END_ANNOUNCEMENT_JOB_NAME,
  AGENT_END_ANNOUNCEMENT_REPOSITORIES,
  AGENT_END_ANNOUNCEMENT_ROLE,
  createAgentEndAnnouncementJob,
} from './agent-end-announcement';
import {
  AGENT_LEDGER_PURGE_JOB_NAME,
  AGENT_LEDGER_PURGE_ROLE,
  createAgentLedgerPurgeJob,
  DEFAULT_AGENT_LEDGER_RETENTION_DAYS,
} from './agent-ledger-purge';
import {
  APPROVAL_EXPIRY_JOB_NAME,
  APPROVAL_EXPIRY_ROLE,
  createApprovalExpiryJob,
} from './approval-expiry';
import {
  APPROVAL_PURGE_JOB_NAME,
  APPROVAL_PURGE_ROLE,
  createApprovalPurgeJob,
} from './approval-purge';
import {
  createEventRetentionJob,
  EVENT_RETENTION_JOB_NAME,
  EVENT_RETENTION_ROLE,
  type RetentionRoute,
} from './event-retention';
import {
  createInteractionExpiryJob,
  INTERACTION_EXPIRY_JOB_NAME,
  INTERACTION_EXPIRY_ROLE,
} from './interaction-expiry';
import {
  type JobDefinition,
  SERVICE_ROLES,
  type ServiceRole,
} from './job-runner';
import {
  createKeyRotationJob,
  KEY_ROTATION_JOB_NAME,
  KEY_ROTATION_REPOSITORIES,
  KEY_ROTATION_ROLE,
} from './key-rotation';
import {
  createPurgeExpiredJob,
  PURGE_EXPIRED_JOB_NAME,
  PURGE_EXPIRED_REPOSITORIES,
  PURGE_EXPIRED_ROLE,
} from './purge-expired';
import {
  createRealmSignOutJob,
  REALM_SIGN_OUT_JOB_NAME,
  REALM_SIGN_OUT_REPOSITORIES,
  REALM_SIGN_OUT_ROLE,
} from './realm-sign-out';
import {
  createSessionExpiryJob,
  SESSION_EXPIRY_JOB_NAME,
  SESSION_EXPIRY_ROLE,
} from './session-expiry';
import {
  createSessionPurgeJob,
  DEFAULT_SESSION_RETENTION_DAYS,
  SESSION_PURGE_JOB_NAME,
  SESSION_PURGE_ROLE,
} from './session-purge';
import {
  createSsfPollSetExpiryJob,
  SSF_POLL_SET_EXPIRY_JOB_NAME,
  SSF_POLL_SET_EXPIRY_ROLE,
} from './ssf-poll-set-expiry';
import {
  createSsfSubjectSweepJob,
  SSF_SUBJECT_SWEEP_JOB_NAME,
  SSF_SUBJECT_SWEEP_ROLE,
} from './ssf-subject-sweep';
import {
  createWebhookSecretOverlapJob,
  WEBHOOK_SECRET_OVERLAP_JOB_NAME,
  WEBHOOK_SECRET_OVERLAP_REPOSITORIES,
  WEBHOOK_SECRET_OVERLAP_ROLE,
} from './webhook-secret-overlap';

export * from './account-approval-sweep';
export * from './advisory-lock';
export * from './agent-denylist-repair';
export * from './agent-end-announcement';
export * from './agent-ledger-purge';
export * from './approval-expiry';
export * from './approval-purge';
export * from './event-retention';
export * from './interaction-expiry';
export * from './job-runner';
export * from './key-rotation';
export * from './purge-expired';
export * from './realm-sign-out';
export * from './session-expiry';
export * from './session-purge';
export * from './ssf-poll-set-expiry';
export * from './ssf-subject-sweep';
export * from './webhook-secret-overlap';

/** What the server's jobs need beside the Fastify instance. */
export interface ServerJobSettings {
  /** The delivery routes (#460): event retention reads their enabled destinations. */
  readonly deliveryRoutes?: readonly RetentionRoute[];
  /**
   * Route kinds no node serves, such as `ssf` while its switch is off: they
   * hold no event back from retention.
   */
  readonly unservedDeliveryKinds?: readonly string[];
  /**
   * The event retention of a realm whose row is gone (#536): the seeds a new
   * realm gets. Defaults to 90 days of user events and 365 of admin events.
   */
  readonly eventRetentionFallback?: EventRetentionPolicy;
  /**
   * `SESSION_RETENTION_DAYS` (#550): how long the session purge keeps an
   * ended session's row. Defaults to 30.
   */
  readonly sessionRetentionDays?: number;
  /**
   * `AGENT_LEDGER_RETENTION_DAYS` (#1672): how long the agent ledger purge
   * keeps the row of an expired token. Defaults to 90.
   */
  readonly agentLedgerRetentionDays?: number;
  /**
   * `SESSION_COOKIE_TTL` (#542): the key rotation keeps a retired cookie key
   * at least as long as a browser session of a realm without its own
   * lifespan. Defaults to a day, the variable's default.
   */
  readonly sessionCookieTtlSeconds?: number;
  /**
   * `SESSION_LAST_SEEN_INTERVAL` (#1510): a realm-wide sign-out of what was
   * used since a time counts a use recorded this much earlier. Defaults to a
   * minute, the variable's default.
   */
  readonly sessionLastSeenIntervalSeconds?: number;
  /**
   * How often the key rotation runs, in ms, when a test shortens the
   * rotation's day (`keyRotationIntervalMs`, #543). Defaults to an hour.
   */
  readonly keyRotationIntervalMs?: number;
}

/**
 * Where one of the server's jobs runs (ADR-019 Decision 8, #495): its role,
 * the repositories it reads and writes, and how to build it. A process builds
 * only the jobs of its roles, so it never builds a job over a repository it
 * does not load. The key rotation (#542) runs on `signer`, which holds the KEK.
 */
export interface ServerJobPlacement {
  readonly name: string;
  readonly role: ServiceRole;
  readonly repositories: readonly RepositoryName[];
  create(fastify: FastifyInstance, settings: ServerJobSettings): JobDefinition;
}

/** Every job the auth server defines, with its role. */
export const SERVER_JOBS: readonly ServerJobPlacement[] = [
  {
    name: PURGE_EXPIRED_JOB_NAME,
    role: PURGE_EXPIRED_ROLE,
    repositories: PURGE_EXPIRED_REPOSITORIES,
    create: (fastify) => createPurgeExpiredJob(fastify.repositories),
  },
  {
    name: EVENT_RETENTION_JOB_NAME,
    role: EVENT_RETENTION_ROLE,
    repositories: ['eventRetention'],
    create: (fastify, settings) =>
      createEventRetentionJob({
        retention: fastify.repositories.eventRetention,
        routes: settings.deliveryRoutes ?? [],
        unservedKinds: settings.unservedDeliveryKinds ?? [],
        fallback:
          settings.eventRetentionFallback ?? DEFAULT_EVENT_RETENTION_POLICY,
        deleted: fastify.metrics.eventsRetentionDeleted,
      }),
  },
  {
    // The SSF user subjects whose relation has ended (#540).
    name: SSF_SUBJECT_SWEEP_JOB_NAME,
    role: SSF_SUBJECT_SWEEP_ROLE,
    repositories: ['ssfStreams'],
    create: (fastify) => createSsfSubjectSweepJob(fastify.repositories),
  },
  {
    // The SETs of poll streams nobody acknowledged in seven days (#1659).
    name: SSF_POLL_SET_EXPIRY_JOB_NAME,
    role: SSF_POLL_SET_EXPIRY_ROLE,
    repositories: ['ssfPollSets'],
    create: (fastify) => createSsfPollSetExpiryJob(fastify.repositories),
  },
  {
    // The agent token ledger past its retention (#1672), and what was reported of
    // the agents' actions (#1678).
    name: AGENT_LEDGER_PURGE_JOB_NAME,
    role: AGENT_LEDGER_PURGE_ROLE,
    repositories: ['agentTokenLedger', 'agentActions'],
    create: (fastify, settings) =>
      createAgentLedgerPurgeJob(
        fastify.repositories,
        settings.agentLedgerRetentionDays ?? DEFAULT_AGENT_LEDGER_RETENTION_DAYS
      ),
  },
  {
    // The denylist, from what the ledger has revoked (#1702).
    name: AGENT_DENYLIST_REPAIR_JOB_NAME,
    role: AGENT_DENYLIST_REPAIR_ROLE,
    repositories: ['agentTokenLedger'],
    create: (fastify) => createAgentDenylistRepairJob(fastify),
  },
  {
    // The security events of what ended in an Authority Tree (#1736).
    name: AGENT_END_ANNOUNCEMENT_JOB_NAME,
    role: AGENT_END_ANNOUNCEMENT_ROLE,
    repositories: AGENT_END_ANNOUNCEMENT_REPOSITORIES,
    create: (fastify) => createAgentEndAnnouncementJob(fastify),
  },
  {
    // The approvals for security operations that expired unused (#901):
    // marked expired, their nonce overwritten.
    name: APPROVAL_EXPIRY_JOB_NAME,
    role: APPROVAL_EXPIRY_ROLE,
    repositories: ['adminApprovals'],
    create: (fastify) => createApprovalExpiryJob(fastify.repositories),
  },
  {
    // The approvals closed long ago (#903): deleted 90 days after their expiry.
    name: APPROVAL_PURGE_JOB_NAME,
    role: APPROVAL_PURGE_ROLE,
    repositories: ['adminApprovals'],
    create: (fastify) => createApprovalPurgeJob(fastify.repositories),
  },
  {
    // The approvals of account operations (#1665): the expired ones closed,
    // and the closed ones deleted 30 days after their expiry.
    name: ACCOUNT_APPROVAL_SWEEP_JOB_NAME,
    role: ACCOUNT_APPROVAL_SWEEP_ROLE,
    repositories: ['accountApprovals'],
    create: (fastify) => createAccountApprovalSweepJob(fastify.repositories),
  },
  {
    // The realm-wide sign-outs whose process stopped (#1510): taken over from
    // where they stood.
    name: REALM_SIGN_OUT_JOB_NAME,
    role: REALM_SIGN_OUT_ROLE,
    repositories: REALM_SIGN_OUT_REPOSITORIES,
    create: (fastify, settings) =>
      createRealmSignOutJob(fastify, {
        lastSeenIntervalSeconds:
          settings.sessionLastSeenIntervalSeconds ??
          DEFAULT_SESSION_LAST_SEEN_INTERVAL_SECONDS,
      }),
  },
  {
    // The Interaction API's expired interactions (#592): audited and cleared.
    name: INTERACTION_EXPIRY_JOB_NAME,
    role: INTERACTION_EXPIRY_ROLE,
    repositories: ['events'],
    create: (fastify) =>
      createInteractionExpiryJob({
        redis: fastify.redis,
        events: fastify.repositories.events,
      }),
  },
  {
    // Marks the sessions past an end (#550), through the session service,
    // which reads `sessions` and `realms`.
    name: SESSION_EXPIRY_JOB_NAME,
    role: SESSION_EXPIRY_ROLE,
    repositories: [],
    create: (fastify) =>
      createSessionExpiryJob({ sessions: fastify.sessionService }),
  },
  {
    // The realms' keys on schedule (#542): a next key when one is due, and
    // the switch to it once its window has run, through the signer's
    // scheduled rotation; each step writes its audit event.
    name: KEY_ROTATION_JOB_NAME,
    role: KEY_ROTATION_ROLE,
    repositories: KEY_ROTATION_REPOSITORIES,
    create: (fastify, settings) =>
      createKeyRotationJob({
        rotation: fastify.keyRotation,
        events: fastify.repositories.events,
        realms: fastify.repositories.realms,
        sessionCookieTtlSeconds:
          settings.sessionCookieTtlSeconds ??
          DEFAULT_SESSION_COOKIE_TTL_SECONDS,
        ...(settings.keyRotationIntervalMs === undefined
          ? {}
          : { intervalMs: settings.keyRotationIntervalMs }),
      }),
  },
  {
    // The webhook secret rotations whose overlap ran out (#537): the new
    // secret becomes the only one, through the signer's webhook secrets.
    name: WEBHOOK_SECRET_OVERLAP_JOB_NAME,
    role: WEBHOOK_SECRET_OVERLAP_ROLE,
    repositories: WEBHOOK_SECRET_OVERLAP_REPOSITORIES,
    create: (fastify) =>
      createWebhookSecretOverlapJob({
        secrets: fastify.webhookSecrets,
        subscriptions: fastify.repositories.webhookSubscriptions,
        transaction: (work) => fastify.db.transaction(work),
      }),
  },
  {
    // Deletes the rows of sessions ended long ago (#550), the same way.
    name: SESSION_PURGE_JOB_NAME,
    role: SESSION_PURGE_ROLE,
    repositories: [],
    create: (fastify, settings) =>
      createSessionPurgeJob({
        sessions: fastify.sessionService,
        retentionDays:
          settings.sessionRetentionDays ?? DEFAULT_SESSION_RETENTION_DAYS,
      }),
  },
];

/** `SESSION_COOKIE_TTL`'s default, in seconds: a day. */
const DEFAULT_SESSION_COOKIE_TTL_SECONDS = 86_400;

/** `SESSION_LAST_SEEN_INTERVAL`'s default, in seconds: a minute. */
const DEFAULT_SESSION_LAST_SEEN_INTERVAL_SECONDS = 60;

/**
 * The jobs of `roles`, built. The job runner starts those whose role this node
 * holds; building only those keeps a job's repositories out of a process that
 * does not run it.
 *
 * @param roles - the roles this process holds; every role by default
 */
export function serverJobs(
  fastify: FastifyInstance,
  settings: ServerJobSettings = {},
  roles: readonly ServiceRole[] = SERVICE_ROLES
): JobDefinition[] {
  return SERVER_JOBS.filter((job) => roles.includes(job.role)).map((job) =>
    job.create(fastify, settings)
  );
}
