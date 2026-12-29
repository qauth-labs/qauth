import type { SecurityOperationActor } from '@qauth-labs/fastify-plugin-signer';
import { getEventType } from '@qauth-labs/shared-events';
import type { FastifyInstance } from 'fastify';

/**
 * THE HOST'S RECORD OF A SECURITY OPERATION (ADR-019 Decision 7, issues #551
 * and #1137): how a command run on a host that holds the database
 * credentials and the KEK records and announces a security operation it
 * approved itself.
 *
 * Whoever holds the host and the KEK stands outside the approval rule, on
 * the condition that each use is recorded and announced. So, in the
 * transaction that uses the run's approval up and before anything changes,
 * each realm the run acts on gets:
 *
 * - its critical security events, which every event route of the realm
 *   sends (the event API and SSF streams read the event store);
 * - the run's row in its admin audit log, which names the operating-system
 *   user (actor kind `break_glass_operator`).
 *
 * Either write throws when it cannot be made, which rolls the transaction
 * back, and the operation with it: a run that cannot announce changes
 * nothing.
 *
 * The emergency retirement (`keys:retire`, #551) and the KEK rotation
 * (`keys:rewrap`, #1137) record through here. The events are written first,
 * then the audit row, the order the admin API's pipeline takes the realm's
 * two chain locks in.
 */

type Repositories = FastifyInstance['repositories'];
type AdminAuditLog = Repositories['adminAuditLog'];

/** One row of the admin audit log, as the repository takes it. */
export type HostAuditEntry = Parameters<AdminAuditLog['appendAdminAudit']>[1];

/** The transaction the run's approval is used up in, which its record commits in. */
export type HostRecordTransaction = Parameters<
  AdminAuditLog['appendAdminAudit']
>[0];

/** An event as the event store takes it. */
export type HostSecurityEvent = Parameters<Repositories['events']['emit']>[1];

/** Where a host run's record goes: the realm's event store and its admin audit log. */
export interface HostSecurityRecordLog {
  readonly events: Pick<Repositories['events'], 'emit'>;
  readonly adminAuditLog: Pick<AdminAuditLog, 'appendAdminAudit'>;
}

/** What one realm records of a host run. */
export interface HostSecurityRecord {
  /** The critical security events that announce the run in the realm, at least one. */
  readonly events: readonly HostSecurityEvent[];
  /** The run's row in the realm's admin audit log. */
  readonly audit: HostAuditEntry;
}

/** The event actor of a security operation's requester. */
export function eventActorOf(actor: SecurityOperationActor) {
  return actor.kind === 'break_glass'
    ? { type: 'operator_cli' as const, id: actor.operatingSystemUser }
    : { type: 'user' as const, id: actor.accountId };
}

/**
 * Check a realm's record of a host run before anything is written: an audit
 * row of a security operation by the host's operator, and events of
 * critical security types of the same realm, by the same operator.
 *
 * @throws TypeError naming what does not fit
 */
export function checkHostSecurityRecord(record: HostSecurityRecord): void {
  const { audit, events } = record;
  if (
    audit.actorKind !== 'break_glass_operator' ||
    audit.operationClass !== 'security'
  ) {
    throw new TypeError(
      "A host record is a security operation by this host's operator"
    );
  }
  if (events.length === 0) {
    throw new TypeError(
      'A host run is announced by at least one critical security event'
    );
  }
  for (const event of events) {
    const definition = getEventType(event.type);
    if (
      definition === undefined ||
      definition.category !== 'admin' ||
      definition.severity !== 'critical' ||
      definition.security !== true
    ) {
      throw new TypeError(
        `${event.type} is not a critical security event of the admin category`
      );
    }
    if (event.realm !== audit.realmId) {
      throw new TypeError(
        `${event.type} is announced in another realm than the run's audit row`
      );
    }
    if (
      event.actor?.type !== 'operator_cli' ||
      event.actor.id !== audit.actorId
    ) {
      throw new TypeError(
        `${event.type} names another actor than the run's audit row`
      );
    }
  }
}

/**
 * Record and announce a host run in one realm, in `tx`: each event, then the
 * audit row. See the module comment.
 *
 * @throws TypeError for a record {@link checkHostSecurityRecord} refuses,
 *   with nothing written
 * @throws the repositories' errors, which roll `tx` back
 */
export async function recordHostSecurityOperation(
  log: HostSecurityRecordLog,
  tx: HostRecordTransaction,
  record: HostSecurityRecord
): Promise<void> {
  checkHostSecurityRecord(record);
  for (const event of record.events) await log.events.emit(tx, event);
  await log.adminAuditLog.appendAdminAudit(tx, record.audit);
}
