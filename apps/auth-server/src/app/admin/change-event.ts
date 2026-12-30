import type { JsonObject } from '@qauth-labs/shared-events';
import type { FastifyRequest } from 'fastify';

import { writeChangeEvent } from './applied-change';
import {
  adminEventActor,
  adminTransaction,
  requestAdminCaller,
} from './pipeline';

/**
 * AN `admin.change_applied` EVENT A HANDLER WRITES ITSELF (ADR-020 §3, #459).
 *
 * The pipeline writes one for every change a handler records (#1841,
 * `./applied-change.ts`). A handler writes its own only where that one would
 * not do: the realm lifecycle routes (#517) act on another realm than the one
 * whose chain keeps the event, or on two, and a realm-file import (#518)
 * shows each of its changes at its own path. The pipeline then writes none.
 */

/** What an `admin.change_applied` event records. */
export interface AdminChangeEvent {
  /** The realm whose chain the event joins; the realm the path names when left out. */
  readonly realm?: string;
  /** The operation's id, such as `realms.create`. */
  readonly operation: string;
  /** What the operation changed: a `snake_case` kind and its identifier. */
  readonly target: { readonly type: string; readonly id: string };
  /** The thing before and after the change; `null` for one created or removed. */
  readonly before: object | null;
  readonly after: object | null;
}

/**
 * Write the call's `admin.change_applied` event in its transaction, after the
 * rows it changed.
 */
export async function emitAdminChangeEvent(
  request: FastifyRequest,
  change: AdminChangeEvent
): Promise<void> {
  const caller = requestAdminCaller(request);
  await writeChangeEvent(request, adminTransaction(request), {
    realm: change.realm ?? caller.targetRealm.id,
    actor: adminEventActor(caller),
    operation: change.operation,
    target: { type: change.target.type, id: change.target.id },
    before: change.before as JsonObject | null,
    after: change.after as JsonObject | null,
  });
}
