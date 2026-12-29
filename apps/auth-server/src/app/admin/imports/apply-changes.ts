import { urlCredentialPaths } from '@qauth-labs/realm-file';

import { ImportApplyError } from './errors';
import type { ImportChange, ImportPlan } from './plan';
import type { ImportChangeDraft } from './section';

/**
 * What the steps of applying an import plan share (`./apply.ts`,
 * `./apply-identity-providers.ts`): the changes of one section, how two sets
 * of changes compare, and the refusal of a URL that carries a credential.
 */

/** The changes of `section`, by their item's key, each item's in the plan's order. */
export function changesByKey(
  plan: ImportPlan,
  section: string
): Map<string, ImportChange[]> {
  const byKey = new Map<string, ImportChange[]>();
  for (const change of plan.changes) {
    if (change.section !== section) continue;
    if (change.key === null)
      throw new ImportApplyError(`A ${section} change names no item`);
    byKey.set(change.key, [...(byKey.get(change.key) ?? []), change]);
  }
  return byKey;
}

/** What decides a change: what it writes and what it needs, by path. */
export function comparableChanges(
  changes: readonly Pick<
    ImportChangeDraft,
    | 'path'
    | 'op'
    | 'before'
    | 'after'
    | 'direction'
    | 'class'
    | 'effects'
    | 'environmentBound'
    | 'needsSecret'
  >[]
): unknown[] {
  return [...changes]
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((change) => ({
      path: change.path,
      op: change.op,
      before: change.before,
      after: change.after,
      direction: change.direction,
      class: change.class,
      effects: [...change.effects],
      environmentBound: change.environmentBound,
      needsSecret: change.needsSecret,
    }));
}

/** Throw unless `value` holds no URL with a user name or password, at any depth. */
export function assertNoCredentials(value: unknown, where: string): void {
  if (urlCredentialPaths(value).length > 0) {
    throw new ImportApplyError(
      `${where} holds a URL with a user name or password, which an import never writes`
    );
  }
}
