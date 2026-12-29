import { isDeepStrictEqual } from 'node:util';

import { storeUpstreamOidcSettings } from '@qauth-labs/fastify-plugin-federation';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  assertNoCredentials,
  changesByKey,
  comparableChanges,
} from './apply-changes';
import { ImportApplyError, PlanChangedError } from './errors';
import {
  canonicalProviderMapper,
  IDENTITY_PROVIDER_CHANGE_MEMBERS,
  IDENTITY_PROVIDER_SETTINGS,
  identityProviderUpdateDrafts,
  type ImportIdentityProvider,
  MAPPER_PATH_PREFIX,
  realmFileIdentityProviderOf,
  settingsOfEntry,
  type StoredIdentityProvider,
  storedIdentityProviderOf,
  type StoredProviderMapper,
  trustChanges,
  UPLOADED_ICON,
} from './identity-providers-section';
import type { ImportChange, ImportPlan } from './plan';
import { identityProviderOfRow } from './state';

/**
 * APPLYING THE IDENTITY PROVIDERS OF AN IMPORT PLAN (ADR-020 §3, issue #714),
 * the last step of `applyPlan` (`./apply.ts`): the providers the plan deletes,
 * then those it changes, then those it creates, each with its mappers.
 *
 * - **What a provider trusts is locked first** ({@link lockProviderTrust}),
 *   before the import writes anything: a sign-in that is linking an account
 *   ends before, and its link is counted; one that comes after reads the
 *   provider again.
 * - A provider the plan changes or deletes is read again, and must hold what
 *   the plan replaces. A change of what it trusts is applied only while no
 *   account is linked: the plan refuses it otherwise, and one linked since
 *   makes the plan stale.
 * - **No client secret is written.** The stored one stays while the settings
 *   still send it to the same place, and is dropped otherwise.
 * - A deletion ends every link to the provider first, each with its account's
 *   `user.upstream_unlinked`, so a later provider of the same alias signs
 *   nobody of this one in.
 */

type Repositories = FastifyInstance['repositories'];
type Transaction = Parameters<
  Repositories['adminAuditLog']['appendAdminAudit']
>[0];
type ProviderRow = NonNullable<
  Awaited<ReturnType<Repositories['realmUpstreamProviders']['find']>>
>;

/** The event of an account whose link a deleted provider ended. */
export interface ImportUnlinkEvent {
  readonly type: 'urn:qauth:event:user.upstream_unlinked:v1-rc.0';
  readonly userId: string;
  readonly data: { readonly provider: string; readonly credentialId: string };
}

/** What the step writes with. */
export interface ProviderApplyContext {
  readonly tx: Transaction;
  readonly plan: ImportPlan;
  readonly repositories: Pick<
    Repositories,
    | 'realmUpstreamProviders'
    | 'upstreamProviderMappers'
    | 'upstreamProviderIcons'
  >;
  /** The names of the realm's profile fields, as the import's policies leave them. */
  readonly profileFields: () => Promise<ReadonlySet<string>>;
  readonly emit: (event: ImportUnlinkEvent) => Promise<void>;
}

/** The type of the provider `alias`. */
export const providerTypeOf = (alias: string): string => `oidc_${alias}`;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether a change may end what a provider trusts. */
const touchesTrust = (change: ImportChange): boolean =>
  change.op === 'delete' ||
  change.path === 'issuer' ||
  change.path === 'endpoints';

/**
 * Take the trust's lock of each provider the plan deletes or may give another
 * trust, by type, so two imports take them alike.
 */
export async function lockProviderTrust(
  context: ProviderApplyContext
): Promise<void> {
  const aliases = [...changesByKey(context.plan, 'identityProviders')]
    .filter(([, changes]) =>
      changes.some(
        (change) =>
          !change.path.startsWith(MAPPER_PATH_PREFIX) && touchesTrust(change)
      )
    )
    .map(([alias]) => alias)
    .sort();
  for (const alias of aliases) {
    await context.repositories.realmUpstreamProviders.lockTrust(
      context.plan.realmId,
      providerTypeOf(alias),
      'change',
      context.tx
    );
  }
}

/** The provider `alias` as a create of the plan gives it. */
function plannedProvider(
  alias: string,
  value: unknown
): StoredIdentityProvider {
  const missing = IDENTITY_PROVIDER_CHANGE_MEMBERS.some(
    (member) => !isRecord(value) || value[member] === undefined
  );
  if (missing || !isRecord(value) || value['alias'] !== alias) {
    throw new ImportApplyError(
      `The plan gives the identity provider ${alias} no provider to store`
    );
  }
  return value as unknown as StoredIdentityProvider;
}

/** The settings a planned provider stores. */
function plannedSettings(provider: StoredIdentityProvider) {
  const check = settingsOfEntry(realmFileIdentityProviderOf(provider));
  if (!check.ok) {
    throw new ImportApplyError(
      `The plan gives the identity provider ${provider.alias} settings the client refuses: ${check.problems
        .map(({ message }) => message)
        .join('; ')}`
    );
  }
  return check.settings;
}

/** The display columns of a planned provider. */
const displayColumns = (provider: StoredIdentityProvider) => ({
  displayName: provider.display_name,
  displayOrder: provider.order,
  hidden: provider.hidden,
  enabled: provider.enabled,
  marksVerified: provider.marks_verified,
});

/** The mapper of a change of the plan, or `undefined` for one that is none. */
function mapperIn(value: unknown): StoredProviderMapper | undefined {
  return isRecord(value) &&
    typeof value['name'] === 'string' &&
    isRecord(value['definition'])
    ? (value as unknown as StoredProviderMapper)
    : undefined;
}

/** Applies the identity provider changes of one plan. */
class ProviderApplication {
  private readonly context: ProviderApplyContext;

  constructor(context: ProviderApplyContext) {
    this.context = context;
  }

  private get realmId(): string {
    return this.context.plan.realmId;
  }

  private get providers() {
    return this.context.repositories.realmUpstreamProviders;
  }

  async run(): Promise<void> {
    const byKey = [...changesByKey(this.context.plan, 'identityProviders')];
    const whole = (changes: readonly ImportChange[]) =>
      changes.find((change) => change.path === '')?.op;
    for (const [alias, changes] of byKey) {
      if (whole(changes) === 'delete') await this.delete(alias, changes);
    }
    for (const [alias, changes] of byKey) {
      if (whole(changes) === undefined) await this.update(alias, changes);
    }
    for (const [alias, changes] of byKey) {
      if (whole(changes) === 'create') await this.create(alias, changes);
    }
  }

  /** The provider `alias` as the realm holds it, in the transaction. */
  private async held(alias: string): Promise<{
    row: ProviderRow;
    held: ImportIdentityProvider;
    stored: StoredIdentityProvider;
  }> {
    const type = providerTypeOf(alias);
    const { tx, repositories } = this.context;
    const row = await this.providers.find(this.realmId, type, tx);
    if (row === undefined)
      throw new PlanChangedError(`the identity provider ${alias} is gone`);
    const held = identityProviderOfRow(row, {
      linkedCredentials: await this.providers.countLinks(
        this.realmId,
        type,
        tx
      ),
      mappers: await repositories.upstreamProviderMappers.listByProvider(
        this.realmId,
        { providerType: type },
        tx
      ),
    });
    if (held === undefined) {
      throw new PlanChangedError(
        `the identity provider ${alias} has settings that cannot be read`
      );
    }
    return {
      row,
      held,
      stored: storedIdentityProviderOf(held.entry, held.uploadedIcon),
    };
  }

  private async delete(
    alias: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    const [change] = changes;
    if (change === undefined || changes.length > 1) {
      throw new ImportApplyError(
        `The plan deletes the identity provider ${alias} and changes it`
      );
    }
    const { row, stored } = await this.held(alias);
    if (!isDeepStrictEqual(stored, change.before)) {
      throw new PlanChangedError(`the identity provider ${alias} changed`);
    }
    const { tx, emit } = this.context;
    for (const { userId, credentialId } of await this.providers.endLinks(
      this.realmId,
      row.type,
      tx
    )) {
      await emit({
        type: 'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
        userId,
        data: { provider: row.type, credentialId },
      });
    }
    const deleted = await this.providers.delete(
      this.realmId,
      row.type,
      { expectedVersion: row.version },
      tx
    );
    if (!deleted)
      throw new PlanChangedError(`the identity provider ${alias} changed`);
  }

  private async create(
    alias: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    const [change, ...mappers] = changes;
    if (change === undefined) {
      throw new ImportApplyError(
        `The plan holds no change of the identity provider ${alias}`
      );
    }
    const provider = plannedProvider(alias, change.after);
    assertNoCredentials(provider, `The identity provider ${alias}`);
    const type = providerTypeOf(alias);
    // A deletion ends a provider's links. Ones that outlived a provider
    // removed another way must not become the new one's.
    if (
      (await this.providers.countLinks(this.realmId, type, this.context.tx)) > 0
    ) {
      throw new ImportApplyError(
        `Accounts are still linked under the alias ${alias} to a provider the realm no longer has: choose another alias`
      );
    }
    try {
      await this.providers.create(
        {
          realmId: this.realmId,
          type,
          ...displayColumns(provider),
          iconName: provider.icon,
          iconSha256: null,
          config: { ...storeUpstreamOidcSettings(plannedSettings(provider)) },
        },
        this.context.tx
      );
    } catch (error) {
      if (error instanceof UniqueConstraintError) {
        throw new PlanChangedError(
          `an identity provider ${alias} was created meanwhile`
        );
      }
      throw error;
    }
    await this.assertStored(alias, provider);
    await this.mappers(alias, mappers);
  }

  private async update(
    alias: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    const members = changes.filter(
      (change) => !change.path.startsWith(MAPPER_PATH_PREFIX)
    );
    if (members.length > 0) await this.updateMembers(alias, members);
    await this.mappers(
      alias,
      changes.filter((change) => change.path.startsWith(MAPPER_PATH_PREFIX))
    );
  }

  private async updateMembers(
    alias: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    const { row, held, stored } = await this.held(alias);
    const next: Record<string, unknown> = { ...stored };
    for (const change of changes) {
      if (
        !(IDENTITY_PROVIDER_CHANGE_MEMBERS as readonly string[]).includes(
          change.path
        )
      ) {
        throw new ImportApplyError(
          `The plan changes the identity provider ${alias}'s ${change.path}, no field of one`
        );
      }
      if (
        !isDeepStrictEqual(
          stored[change.path as keyof StoredIdentityProvider],
          change.before
        )
      ) {
        throw new PlanChangedError(
          `the identity provider ${alias}'s ${change.path} changed`
        );
      }
      assertNoCredentials(
        change.after,
        `The change of ${alias}'s ${change.path}`
      );
      next[change.path] = structuredClone(change.after);
    }
    const after = plannedProvider(alias, next);
    if (trustChanges(stored, after) && held.linkedCredentials > 0) {
      throw new PlanChangedError(
        `accounts were linked to the identity provider ${alias}`
      );
    }
    // Made again from the provider as it stands, the changes must be the
    // plan's, each as the plan classified it.
    const replanned = identityProviderUpdateDrafts(
      stored,
      after,
      changes.some((change) => change.needsSecret)
    );
    if (
      !isDeepStrictEqual(
        comparableChanges(replanned),
        comparableChanges(changes)
      )
    ) {
      throw new PlanChangedError(`the identity provider ${alias} changed`);
    }
    const { tx, repositories } = this.context;
    const iconChanges = stored.icon !== after.icon;
    const written = await this.providers.update(
      this.realmId,
      row.type,
      {
        ...displayColumns(after),
        ...(iconChanges ? { iconName: after.icon, iconSha256: null } : {}),
        ...(changes.some((change) =>
          IDENTITY_PROVIDER_SETTINGS.has(change.path)
        )
          ? {
              config: {
                ...storeUpstreamOidcSettings(
                  plannedSettings(after),
                  row.config
                ),
              },
            }
          : {}),
      },
      { expectedVersion: row.version },
      tx
    );
    if (written === undefined) {
      throw new PlanChangedError(`the identity provider ${alias} changed`);
    }
    if (iconChanges && stored.icon === UPLOADED_ICON) {
      await repositories.upstreamProviderIcons.delete(
        this.realmId,
        { providerType: row.type },
        tx
      );
    }
    await this.assertStored(alias, after);
  }

  /** Refuse a write that did not store what the plan says, so a second import plans nothing. */
  private async assertStored(
    alias: string,
    planned: StoredIdentityProvider
  ): Promise<void> {
    const { stored } = await this.held(alias);
    if (!isDeepStrictEqual(stored, planned)) {
      throw new ImportApplyError(
        `The identity provider ${alias} cannot be stored as the plan gives it`
      );
    }
  }

  /** Remove, change and add the mappers of the provider, in the plan's order. */
  private async mappers(
    alias: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    if (changes.length === 0) return;
    const { tx, repositories, profileFields } = this.context;
    const provider = { providerType: providerTypeOf(alias) };
    const fields = await profileFields();
    const rows = new Map(
      (
        await repositories.upstreamProviderMappers.listByProvider(
          this.realmId,
          provider,
          tx
        )
      ).map((row) => [row.name, row] as const)
    );
    for (const change of changes) {
      const before = mapperIn(change.before);
      const after = mapperIn(change.after);
      const name = (after ?? before)?.name;
      if (
        name === undefined ||
        change.path !== `${MAPPER_PATH_PREFIX}${name}`
      ) {
        throw new ImportApplyError(
          `The plan's change of ${alias}'s ${change.path} names no mapper`
        );
      }
      const moved = () =>
        new PlanChangedError(`the mapper ${name} of ${alias} changed`);
      const row = rows.get(name);
      if (before !== undefined) {
        if (
          row === undefined ||
          !isDeepStrictEqual(
            canonicalProviderMapper({ name, definition: row.definition }),
            change.before
          )
        ) {
          throw moved();
        }
      }
      if (after === undefined) {
        if (
          row === undefined ||
          !(await repositories.upstreamProviderMappers.delete(
            this.realmId,
            provider,
            row.id,
            row.version,
            tx
          ))
        ) {
          throw moved();
        }
        rows.delete(name);
        continue;
      }
      assertNoCredentials(after, `The mapper ${name} of ${alias}`);
      const settings = { name, definition: structuredClone(after.definition) };
      const result =
        before === undefined || row === undefined
          ? await repositories.upstreamProviderMappers.create(
              this.realmId,
              provider,
              settings,
              fields,
              tx
            )
          : await repositories.upstreamProviderMappers.update(
              this.realmId,
              provider,
              row.id,
              settings,
              fields,
              row.version,
              tx
            );
      if (result.ok) continue;
      if (result.reason !== 'invalid') throw moved();
      throw new ImportApplyError(
        `The plan gives the mapper ${name} of ${alias} a definition the mapper language refuses: ${result.problems
          .map((problem) => problem.message)
          .join('; ')}`
      );
    }
  }
}

/** Apply the identity provider changes of the plan. */
export async function applyIdentityProviders(
  context: ProviderApplyContext
): Promise<void> {
  await new ProviderApplication(context).run();
}
