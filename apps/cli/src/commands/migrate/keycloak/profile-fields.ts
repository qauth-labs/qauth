import {
  ATTRIBUTE_NAME_PATTERN,
  isReservedClaim,
} from '@qauth-labs/shared-claim-mappers';
import {
  isServerSetClaim,
  PROFILE_MAX_FIELDS,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import { z } from 'zod';

import type { KeycloakGroup, KeycloakRealm } from './export-model';

/**
 * The attributes of a person that a mapper reads (#1340): in QAuth, a field of
 * the realm's user profile (`policies.userProfile.fields`). The realm file
 * adds a field for each one a converted mapper reads.
 */

/** The component that holds a realm's user profile, and its setting that is the profile as JSON. */
const USER_PROFILE_PROVIDER = 'org.keycloak.userprofile.UserProfileProvider';
const USER_PROFILE_CONFIG = 'kc.user.profile.config';

const userProfileModel = z.looseObject({
  attributes: z.array(z.looseObject({ name: z.string() })).nullish(),
  unmanagedAttributePolicy: z.string().nullish(),
});

/** The component of a directory, or of another store of people. */
const USER_STORAGE_PROVIDER = 'org.keycloak.storage.UserStorageProvider';
/** The setting of a directory's mapper that names the attribute it writes. */
const DIRECTORY_ATTRIBUTE = 'user.model.attribute';
/** The stores that write an attribute through such a mapper alone. */
const KNOWN_STORES: ReadonlySet<string | null | undefined> = new Set([
  'ldap',
  'kerberos',
]);

/** The names of the attributes the groups of a tree have. */
const groupAttributes = (groups: readonly KeycloakGroup[]): string[] =>
  groups.flatMap((group) => [
    ...Object.keys(group.attributes ?? {}),
    ...groupAttributes(group.subGroups ?? []),
  ]);

/**
 * Whether a mapper of `realm` may find the attribute `name`. Keycloak reads
 * what a person has, and then what their groups have, and asks no user
 * profile. So it may when the profile declares it or takes any, when a person
 * (`ofPeople`) or a group of the export has it, or when a directory writes it.
 * An export that holds no profile has Keycloak's default one, which declares
 * none beside the name, the address and the user name.
 */
export function attributesOf(
  realm: KeycloakRealm,
  ofPeople: ReadonlySet<string>
): (name: string) => boolean {
  const configs = (realm.components?.[USER_PROFILE_PROVIDER] ?? []).flatMap(
    ({ config }) => config?.[USER_PROFILE_CONFIG] ?? []
  );
  const declared = new Set<string>([
    ...ofPeople,
    ...groupAttributes(realm.groups ?? []),
  ]);
  for (const store of realm.components?.[USER_STORAGE_PROVIDER] ?? []) {
    if (!KNOWN_STORES.has(store.providerId)) return () => true;
    for (const { config } of Object.values(store.subComponents ?? {}).flatMap(
      (list) => list ?? []
    )) {
      for (const name of config?.[DIRECTORY_ATTRIBUTE] ?? [])
        if (name !== null) declared.add(name);
    }
  }
  // Keycloak keeps the language a person chose as this attribute.
  if (realm.internationalizationEnabled === true) declared.add('locale');
  for (const config of configs) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(config ?? '{}');
    } catch {
      return () => true;
    }
    const profile = userProfileModel.safeParse(parsed);
    if (!profile.success) return () => true;
    const policy = profile.data.unmanagedAttributePolicy;
    if (typeof policy === 'string' && policy !== 'DISABLED') return () => true;
    for (const { name } of profile.data.attributes ?? []) declared.add(name);
  }
  return (name) => declared.has(name);
}

/**
 * The name of the field for the attribute `attribute`: the same one when a
 * field may have it, and otherwise its words in lower camelCase, so
 * `cost_center` becomes `costCenter`. `undefined` when that gives none.
 */
export function fieldNameOf(attribute: string): string | undefined {
  if (ATTRIBUTE_NAME_PATTERN.test(attribute)) return attribute;
  // A letter outside ASCII would be lost, and two attributes could become one.
  if (!/^[\x20-\x7e]*$/.test(attribute)) return undefined;
  const [first = '', ...rest] = attribute
    .split(/[^A-Za-z0-9]+/)
    .filter((word) => word !== '');
  const name = [
    first === first.toUpperCase()
      ? first.toLowerCase()
      : first[0]?.toLowerCase() + first.slice(1),
    ...rest.map((word) => word[0]?.toUpperCase() + word.slice(1)),
  ].join('');
  return ATTRIBUTE_NAME_PATTERN.test(name) ? name : undefined;
}

/** The fields of a profile, each for one attribute. */
export class ProfileFields {
  /** By the field's name in lower case: QAuth takes no two names that differ in case alone. */
  readonly #fields: Map<
    string,
    { readonly attribute: string; readonly name: string }
  >;

  /** No field yet, or those of `fields`. */
  constructor(fields?: ProfileFields) {
    this.#fields = new Map(fields === undefined ? [] : fields.#fields);
  }

  /** The name of the field for `attribute`, or why it can have none. Nothing is added yet. */
  nameFor(
    attribute: string
  ): { readonly name: string } | { readonly problem: string } {
    const name = fieldNameOf(attribute);
    if (name === undefined) {
      return {
        problem:
          'QAuth takes no such name for a field of a person’s profile: letters and digits alone, a letter first, at most 64.',
      };
    }
    if (isServerSetClaim(name) || isReservedClaim(name)) {
      return {
        problem:
          'QAuth keeps this name for a claim it sets itself, so no profile field has it.',
      };
    }
    const taken = this.#fields.get(name.toLowerCase());
    if (taken !== undefined && taken.attribute !== attribute) {
      return {
        problem:
          'Another attribute has the field of this name in realm.json already.',
      };
    }
    // The display name every new realm has is one of them (`convert.ts`).
    if (taken === undefined && this.#fields.size >= PROFILE_MAX_FIELDS - 1) {
      return {
        problem: `A profile of QAuth has at most ${PROFILE_MAX_FIELDS} fields.`,
      };
    }
    return { name };
  }

  add(attribute: string, name: string): void {
    this.#fields.set(name.toLowerCase(), { attribute, name });
  }

  /**
   * The fields as the realm file holds them. An admin edits them, not the
   * person: a mapper puts what a field says in tokens that others trust.
   */
  get all(): ProfileField[] {
    return [...this.#fields.values()].map(({ name }) => ({
      name,
      label: name,
      help: null,
      type: 'text',
      required: false,
      editor: 'admin',
      validators: [],
    }));
  }
}
