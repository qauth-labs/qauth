import { isDeepStrictEqual } from 'node:util';

import {
  classifyRequest,
  type OperationClassification,
  type OperationRegistry,
  operationStateVersion,
} from '../../helpers/admin-operations';
import type { PreviewedChange } from '../change-preview';
import { clientsDirection } from '../resource-servers/preview';
import { applyScopePatch, SCOPE_OPERATION_IDS } from './operations';
import type { AdminScope } from './representation';

/**
 * THE PREVIEW OF A SCOPE CATALOG UPDATE (ADR-020 §3, issue #702): what
 * `scopes.update` would change and need for the same patch against the same
 * scope, computed by the update's own code and written nowhere. It answers
 * the shape every preview answers (`AdminChangePreview`, #589).
 *
 * - The changes are the members the patched settings (`applyScopePatch`)
 *   hold differently: `text`, `sensitive`, then `clients`.
 * - Every change is a security change with the effect `token-content`: the
 *   update declares it on every request, a narrowing too, so each change
 *   needs what the update needs, and the patch as a whole what the pipeline
 *   would classify it as (`classifyRequest` over the registry's
 *   `scopes.update`, against the version read).
 * - A change of a consent text loosens: it changes what the user consents
 *   to. Clearing the sensitive flag loosens and setting it tightens. A change
 *   of the clients loosens when it opens the scope to any client or lists a
 *   client more, and tightens when it only takes clients away.
 *
 * Kept apart from `./operations.ts`, which the registry imports: this module
 * reads the registry.
 */

/** What a scope patch would change and need. */
export interface ScopePatchPreview {
  /** The patch, as `scopes.update` classifies it against `state`. */
  readonly classification: OperationClassification;
  /** Each member it changes: `text`, `sensitive`, then `clients`. */
  readonly changes: readonly PreviewedChange[];
}

/**
 * Preview `body`, a merge patch of the scope `scopeId` of the realm
 * `realmId`, against `state`, as `scopes.update` reads it.
 *
 * @throws {Error} when the registry holds no `scopes.update`
 */
export function previewScopePatch(
  registry: OperationRegistry,
  params: { readonly realmId: string; readonly scopeId: string },
  body: unknown,
  state: AdminScope
): ScopePatchPreview {
  const update = registry.get(SCOPE_OPERATION_IDS.update);
  if (update === undefined) {
    throw new Error(
      `The admin operation registry holds no ${SCOPE_OPERATION_IDS.update}`
    );
  }
  const settings = applyScopePatch(state, body);
  const classification = classifyRequest(
    registry,
    update,
    { method: 'PATCH', params, query: {}, body },
    state,
    operationStateVersion(update, state)
  );
  const declared = {
    class: update.class,
    effects: [...update.effects],
    permissions: [...update.permissions],
  };
  const change = (
    path: string,
    before: unknown,
    after: unknown,
    direction: PreviewedChange['direction']
  ) => ({
    path,
    before,
    after,
    direction,
    classification: declared,
    secret: false,
    environmentBound: false,
  });
  const changes: PreviewedChange[] = [];
  if (!isDeepStrictEqual(state.text, settings.text)) {
    changes.push(change('text', state.text, settings.text, 'loosening'));
  }
  if (state.sensitive !== settings.sensitive) {
    changes.push(
      change(
        'sensitive',
        state.sensitive,
        settings.sensitive,
        settings.sensitive ? 'tightening' : 'loosening'
      )
    );
  }
  if (!isDeepStrictEqual(state.clients, settings.clients)) {
    changes.push(
      change(
        'clients',
        state.clients,
        settings.clients,
        clientsDirection(state.clients, settings.clients)
      )
    );
  }
  return { classification, changes };
}
