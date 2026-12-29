import type { RealmFile } from '@qauth-labs/realm-file';
import type { FastifyRequest } from 'fastify';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { assertProviderAddresses } from '../upstream-providers/provider-operations';
import { oidcViewOf } from '../upstream-providers/provider-representation';
import { providerTypeOf } from './apply-identity-providers';
import { settingsOfEntry } from './identity-providers-section';
import type { ImportPlan } from './plan';
import type { ImportState } from './section';

/**
 * What the admin API checks of an identity provider beside its settings, for
 * the providers an import writes (#714): that each address the import sets
 * anew is one the server may call, as `upstreamProviders.create` and
 * `.update` check it through the egress client, and that no account is still
 * linked under the alias of a provider it creates. The import grants nothing
 * the single operations would not.
 */

/** The members of a plan's change that set an address. */
const ADDRESS_MEMBERS: ReadonlySet<string> = new Set([
  '',
  'issuer',
  'endpoints',
]);

/** The settings of a file's entry, which the plan has checked. */
function settingsOf(entry: Parameters<typeof settingsOfEntry>[0]) {
  const check = settingsOfEntry(entry);
  if (!check.ok)
    throw new Error(
      'An import checks the providers of a file its plan refused'
    );
  return check.settings;
}

/** What those checks refuse of the providers `plan` writes, each a JSON Pointer into the body. */
export async function importedProviderProblems(
  request: FastifyRequest,
  realm: { readonly id: string; readonly name: string },
  file: RealmFile,
  plan: ImportPlan,
  state: ImportState,
  tx?: Parameters<
    FastifyRequest['server']['repositories']['realmUpstreamProviders']['find']
  >[2]
): Promise<UnprocessableField[]> {
  const written = new Map(
    plan.changes
      .filter(
        ({ section, op, path }) =>
          section === 'identityProviders' &&
          op !== 'delete' &&
          ADDRESS_MEMBERS.has(path)
      )
      .map(({ key, op }) => [key, op] as const)
  );
  const problems: UnprocessableField[] = [];
  for (const [index, entry] of (file.identityProviders ?? []).entries()) {
    const op = written.get(entry.alias);
    if (op === undefined) continue;
    const at = `/file/identityProviders/${index}`;
    const held = state.identityProviders.find(
      (provider) => provider.entry.alias === entry.alias
    );
    try {
      await assertProviderAddresses(
        request.server,
        settingsOf(entry),
        held === undefined ? null : oidcViewOf(settingsOf(held.entry), false),
        realm.name
      );
    } catch (error) {
      if (!(error instanceof UnprocessableContentError)) throw error;
      problems.push(
        ...error.fields.map(({ pointer, message }) => ({
          pointer: `${at}${pointer.replace(/^\/oidc/, '')}`,
          message,
        }))
      );
    }
    if (op !== 'create') continue;
    const links =
      await request.server.repositories.realmUpstreamProviders.countLinks(
        realm.id,
        providerTypeOf(entry.alias),
        tx
      );
    if (links > 0) {
      problems.push({
        pointer: `${at}/alias`,
        message:
          'accounts are still linked under this alias to a provider the realm no longer has: choose another alias',
      });
    }
  }
  return problems;
}
