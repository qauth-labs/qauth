import type { RealmFileIdentityProvider } from '@qauth-labs/realm-file';
import {
  checkUpstreamClaimMapper,
  MAX_UPSTREAM_MAPPERS_PER_PROVIDER,
} from '@qauth-labs/shared-claim-mappers';

import type {
  KeycloakIdentityProviderMapper,
  KeycloakRealm,
} from './export-model';
import { claimPathOf, mapperNameFor } from './mappers';
import type { ProfileFields } from './profile-fields';
import { elementOf, type Finding } from './report';
import { isOff, type Ledger, OFF } from './rules';
import { writesSubject } from './upstream-links';
import {
  elementNamed,
  filled,
  holdsSecret,
  textsOf,
  tooLongToApprove,
} from './values';

/**
 * The mappers of the identity providers of an export (#1339): the `mappers` of
 * their entries in the realm file, and the profile fields they write.
 *
 * A mapper of a QAuth provider copies one claim to one attribute (#713). It
 * gives no role and no group, which come from QAuth's own records alone, and no
 * fixed value. So a Keycloak mapper that does stays out, and its line says so.
 */

const MEMBER = 'identityProviderMappers';

/** A mapper of an entry, before the realm file's parser reads it. */
export type ProviderMapperEntry = NonNullable<
  RealmFileIdentityProvider['mappers']
>[number];

/** What became of a provider, as its mappers need to know it. */
export type ProviderOutcome =
  /** `realm.json` holds it. */
  | 'converted'
  /** A plugin of QAuth signs people in with it, whose settings are outside a realm file. */
  | 'plugin'
  | 'left out';

const noRole = (what: string): Finding => ({
  status: 'unsupported',
  detail: `QAuth gives no ${what} because of what a provider sends, and takes none away at a sign-in: they come from its own records alone. The people of the export keep the ones they have. From then on, an admin gives and takes them, for whoever loses them at the provider too.`,
});
const ROLE = noRole('role');
const GROUP = noRole('group');
const FIXED_VALUE: Finding = {
  status: 'unsupported',
  detail:
    'It gives everybody who signs in with the provider the same value, and a mapper of QAuth only copies a claim. Have the provider send the value as a claim, or have an admin enter it.',
};
const SESSION_NOTE: Finding = {
  status: 'unsupported',
  detail: 'It writes a note of Keycloak’s session, and QAuth keeps none.',
};
const USER_NAME: Finding = {
  status: 'dropped',
  detail:
    'QAuth has no user names: people sign in with their email address, or with the provider.',
};
/** The same mapper, when it writes the id under which Keycloak keeps a person's link. */
const OTHER_SUBJECT: Finding = {
  status: 'needs-operator',
  detail:
    'It has Keycloak know a person at the provider by another text than the `sub` (`BROKER_ID`), and QAuth knows them by the `sub` alone. So the links of the people do not carry over: they sign in with a password once, or an admin invites them, and then link the provider anew.',
};
const UNKNOWN_MAPPER: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this kind of mapper. Check in Keycloak what it writes, and whether your apps need it. If it changes the id of a person at the provider, take the provider’s `upstream_links` out of users.jsonl: they would not be the `sub`.',
};
const WRITES_NOTHING: Finding = {
  status: 'dropped',
  detail: 'It is not complete, so it writes nothing in Keycloak either.',
};

/** The mapper that copies a claim to an attribute, the one kind both have. */
const ATTRIBUTE = 'oidc-user-attribute-idp-mapper';

/** What becomes of the mappers of the other types an OpenID Connect provider can have. */
const OTHER_MAPPERS: ReadonlyMap<string, Finding> = new Map([
  ['oidc-role-idp-mapper', ROLE],
  ['oidc-advanced-role-idp-mapper', ROLE],
  ['oidc-hardcoded-role-idp-mapper', ROLE],
  ['keycloak-oidc-role-to-role-idp-mapper', ROLE],
  ['oidc-advanced-group-idp-mapper', GROUP],
  ['oidc-hardcoded-group-idp-mapper', GROUP],
  ['hardcoded-attribute-idp-mapper', FIXED_VALUE],
  ['hardcoded-user-session-attribute-idp-mapper', SESSION_NOTE],
  ['oidc-user-session-note-idp-mapper', SESSION_NOTE],
  ['oidc-username-idp-mapper', USER_NAME],
]);

/**
 * What QAuth reads by itself of what Keycloak keeps of a person beside
 * attributes: the claim it takes it from. Keycloak compares these names without
 * their case.
 */
const PERSON: ReadonlyMap<string, string> = new Map([
  ['email', 'email'],
  ['firstname', 'given_name'],
  ['lastname', 'family_name'],
]);

/** The conversion of the mappers of one realm. */
class MapperConversion {
  readonly #fields: ProfileFields;
  readonly #secrets: readonly string[];
  /** By the alias of their provider in Keycloak. */
  readonly mappers = new Map<string, ProviderMapperEntry[]>();

  constructor(fields: ProfileFields, secrets: readonly string[]) {
    this.#fields = fields;
    this.#secrets = secrets;
  }

  /** Convert `mapper` of a provider with `outcome`, and write what it becomes. */
  convert(
    mapper: KeycloakIdentityProviderMapper,
    outcome: ProviderOutcome | undefined
  ): Finding {
    if (outcome === undefined) {
      return {
        status: 'dropped',
        detail: 'The export does not hold its provider.',
      };
    }
    if (outcome === 'left out') {
      return {
        status: 'dropped',
        detail: 'Its provider is not in realm.json.',
      };
    }
    const type = filled(mapper.identityProviderMapper) ?? '';
    if (writesSubject(mapper)) return OTHER_SUBJECT;
    const other = OTHER_MAPPERS.get(type);
    if (other !== undefined) return other;
    if (outcome === 'plugin') {
      return {
        status: 'needs-operator',
        detail:
          'Its provider becomes a plugin, whose mappers are not in a realm file. If it copies a claim that you need, add it on the provider’s Mappers tab in the admin console.',
      };
    }
    return type === ATTRIBUTE ? this.#attribute(mapper) : UNKNOWN_MAPPER;
  }

  #attribute(mapper: KeycloakIdentityProviderMapper): Finding {
    const claimName = filled(mapper.config?.['claim']);
    const attribute = filled(mapper.config?.['user.attribute']);
    if (claimName === undefined || attribute === undefined)
      return WRITES_NOTHING;
    if (
      [claimName, attribute].some((text) => holdsSecret(text, this.#secrets))
    ) {
      return {
        status: 'needs-operator',
        detail:
          'It names a secret, or a URL with a user name or a password, so it stays in the export.',
      };
    }
    const claim = claimPathOf(claimName);
    const person = this.#person(claim, attribute.toLowerCase());
    if (person !== undefined) return { value: attribute, ...person };

    const value = { value: `${claimName} → ${attribute}` };
    const field = this.#fields.nameFor(attribute);
    if ('problem' in field) {
      return {
        status: 'needs-operator',
        ...value,
        detail: `${field.problem} Add a field of another name to \`policies.userProfile.fields\`, and a mapper that writes it to the provider’s \`mappers\`.`,
      };
    }
    const check = checkUpstreamClaimMapper({ claim, attribute: field.name });
    if (!check.ok) {
      const [problem] = check.problems;
      return {
        status: 'needs-operator',
        ...value,
        detail: `QAuth does not take it as it is: \`${problem?.path[0] ?? 'definition'}\` ${problem?.message ?? 'is not valid'}. If you need the claim, write another mapper in the provider’s \`mappers\`.`,
      };
    }
    const definition = { ...check.mapper, claim: [...check.mapper.claim] };
    const texts = [JSON.stringify(definition), ...textsOf(definition)];
    const alias = mapper.identityProviderAlias ?? '';
    const own = this.mappers.get(alias) ?? [];
    if (
      texts.some((text) => holdsSecret(text, this.#secrets)) ||
      tooLongToApprove({ definition }).length > 0
    ) {
      return {
        status: 'needs-operator',
        detail:
          'It holds a secret, or is too long for an approval, which shows each value whole. It stays in the export.',
      };
    }
    if (own.length >= MAX_UPSTREAM_MAPPERS_PER_PROVIDER) {
      return {
        status: 'needs-operator',
        ...value,
        detail: `A provider of QAuth has at most ${MAX_UPSTREAM_MAPPERS_PER_PROVIDER} mappers, and this one is beyond them.`,
      };
    }
    const names = new Set(own.map(({ name }) => name));
    const name = mapperNameFor(mapper.name ?? '', names, this.#secrets);
    this.mappers.set(alias, [...own, { name, definition }]);
    this.#fields.add(attribute, field.name);
    return {
      status: 'changed',
      ...value,
      target: elementOf('policies.userProfile.fields', field.name),
      detail:
        'A mapper of the provider, which writes this profile field at every sign-in: realm.json adds it. QAuth keeps the value beside the one an admin entered or the import brought, with the provider as its source, and the tokens have only that other one. So a change at the provider reaches no token: when an app decides by this attribute, an admin must keep it up to date. A claim that is a list gives nothing, unless you add `"transform": "first"`, which takes its first value.',
    };
  }

  /** What becomes of a mapper that writes a part of a person that is no attribute. */
  #person(claim: readonly string[], name: string): Finding | undefined {
    if (name === 'username') return USER_NAME;
    const own = PERSON.get(name);
    if (own === undefined) return undefined;
    const isSame = claim.length === 1 && claim[0] === own;
    if (name === 'email') {
      return isSame
        ? {
            status: 'dropped',
            detail:
              'QAuth takes the address from this claim by itself, when a sign-in makes the account.',
          }
        : {
            status: 'needs-operator',
            detail:
              'QAuth takes the address from the claim `email` alone, and no mapper writes it. Have the provider send it there.',
          };
    }
    return isSame
      ? {
          status: 'dropped',
          detail:
            'QAuth reads this claim without a mapper of yours, when `policies.userProfile.fields` has a field for it: `givenName` or `familyName`.',
        }
      : {
          status: 'needs-operator',
          detail:
            'QAuth reads the names of a person from the claims `name`, `given_name` and `family_name`. If the provider cannot send those, add a field such as `givenName` to `policies.userProfile.fields`, and a mapper that writes it to the provider’s `mappers`.',
        };
  }
}

/**
 * Convert the mappers of the realm's identity providers, with their lines:
 * those of each provider that `outcomes` says is converted, by its alias in
 * Keycloak. `fields` gets the profile fields they write.
 */
export function convertProviderMappers(
  realm: KeycloakRealm,
  outcomes: ReadonlyMap<string, ProviderOutcome>,
  fields: ProfileFields,
  ledger: Ledger,
  secrets: readonly string[]
): ReadonlyMap<string, readonly ProviderMapperEntry[]> {
  const list = realm.identityProviderMappers;
  if (list !== undefined && isOff(list)) ledger.add(MEMBER, OFF);
  const conversion = new MapperConversion(fields, secrets);
  for (const [index, mapper] of (list ?? []).entries()) {
    const alias = mapper.identityProviderAlias ?? '';
    const type = filled(mapper.identityProviderMapper);
    ledger.add(
      MEMBER,
      {
        ...(type === undefined ? {} : { value: type }),
        ...conversion.convert(mapper, outcomes.get(alias)),
      },
      elementNamed(MEMBER, `${alias}/${mapper.name ?? ''}`, index, secrets)
    );
  }
  return conversion.mappers;
}
