import {
  IMPORT_HASH_LIMITS,
  isKeptAccountId,
  normalizeEmail,
  personNameSchema,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { KeycloakCredential, KeycloakUser } from './export-model';
import { convertPassword } from './password-hash';
import { ProfileFields } from './profile-fields';
import type { KeycloakExport } from './read-export';
import { elementOf, type Finding } from './report';
import type { RoleReference } from './role-graph';
import type { ConvertedAccess } from './roles-groups';
import {
  dropped,
  isOff,
  type Ledger,
  type MemberRule,
  ruleIn,
  type RuleTable,
  UNKNOWN_MEMBER,
} from './rules';
import { totpSecretOf } from './totp-secret';
import {
  type ConvertedLink,
  convertLinksOf,
  type UpstreamLink,
} from './upstream-links';
import { elementNamed, filled, holdsSecret } from './values';

/**
 * The people of an export as the records `db:import-users` reads (#1341), with
 * a line for each who cannot be imported. The report names a person by the id
 * Keycloak gave them, never by a name or an address, and holds no hash and no
 * key. What a person has beside an address, a name and a password (#1343) is
 * counted, one line for each kind, whether it carries over or not.
 */

/** How the people are converted, as the operator asked. */
export interface UserOptions {
  /** `--new-ids`: no record carries an id, so each account gets a new one. */
  readonly newIds: boolean;
  /** `--keycloak-max-padding-length`: the `max-padding-length` of Keycloak's PBKDF2 providers. */
  readonly maxPaddingLength: number;
}

/**
 * One line of the users file. The import's own model is `importRecordSchema`
 * in `apps/auth-server` (`helpers/import-users-record.ts`).
 */
export interface UserRecord {
  readonly email: string;
  readonly identity_proved: boolean;
  /** Absent for a person who signs in with an identity provider alone. */
  readonly password_hash?: string;
  /** The person's id in Keycloak: their `sub` there. */
  readonly source_subject?: string;
  /** The id the account keeps, and so its `sub`. */
  readonly id?: string;
  readonly first_name?: string;
  readonly last_name?: string;
  readonly enabled?: false;
  /** The key of their authenticator app, in base32. */
  readonly totp_secret?: string;
  readonly upstream_links?: readonly UpstreamLink[];
  readonly required_actions?: readonly RequiredAction[];
  readonly roles?: readonly RoleReference[];
  /** Every group they are in: an account the import makes is in no other. */
  readonly groups?: readonly string[];
  /** By the name of the profile field. */
  readonly attributes?: Readonly<Record<string, string>>;
}

/** What the rest of the conversion says of what people have. */
export interface ConvertedRealm {
  readonly assignmentsOf: ConvertedAccess['assignmentsOf'];
  /** Whether the realm file has groups: an export may say nothing of them. */
  readonly hasGroups: boolean;
  /** The profile fields of the realm file. */
  readonly fields: ProfileFields;
}

/** The users file, as the report names it. */
export const USERS_FILE = 'users.jsonl';

const inUsersFile = { target: USERS_FILE } as const;

/** An address QAuth takes for an account: the import's own rule. */
const addressSchema = z.string().max(254, { abort: true }).check(z.email());

/** The address of `user` as QAuth keeps it: Keycloak too compares addresses in lower case. */
export function addressOf(user: KeycloakUser): string | undefined {
  const email = filled(user.email);
  return email === undefined ? undefined : normalizeEmail(email);
}

/** Whether `user` stands for an app, whose client carries over in its place. */
export const isServiceAccount = (user: KeycloakUser): boolean =>
  filled(user.serviceAccountClientId) !== undefined;

const passkey = dropped(
  'A passkey works only for the domain it was made for, so the person makes a new one in QAuth.'
);
const ASKED_FOR_A_FACTOR =
  'Whoever has a password must set up a second factor at the next sign-in, unless they have another: until then the password alone signs them in.';
/** Keycloak's `webauthn` is asked for after the password; its passkey is `webauthn-passwordless`. */
const securityKey: MemberRule = () => ({
  status: 'changed',
  detail: `A security key works only for the domain it was set up on, so it does not carry over. ${ASKED_FOR_A_FACTOR}`,
});
const recoveryCodes: MemberRule = () => ({
  status: 'changed',
  detail: `Recovery codes do not carry over: the person makes new ones. ${ASKED_FOR_A_FACTOR}`,
});
const roles: MemberRule = () => ({
  ...inUsersFile,
  status: 'mapped',
  detail:
    'The roles and groups as realm.json has them: every role within a composite, and every group on the path of a group. The import gives them, so import realm.json first. What realm.json leaves out has a line under `roles` or `groups`, and nobody gets it.',
});
const NEVER_WRITTEN = dropped(
  'Keycloak 24 to 26 writes it under another name.'
);
const issuedCredentials: MemberRule = () => ({
  status: 'unsupported',
  detail: 'QAuth issues no verifiable credentials.',
});

/**
 * What becomes of a member of a person that no record holds, for everyone who
 * has it: each line's value is how many do. `UserRepresentation` of Keycloak 24
 * to 26.
 */
const MEMBER_RULES: RuleTable = Object.freeze({
  username: dropped(
    'QAuth has no user names. These people have one that is not their email address: tell them to sign in with the address.'
  ),
  createdTimestamp: dropped('An imported account is as old as its import.'),
  notBefore: dropped(
    'QAuth takes no token Keycloak issued, so there is none to revoke.'
  ),
  totp: dropped(
    'It says that the person has an authenticator app: see `users.credentials`.'
  ),
  disableableCredentialTypes: dropped(
    'Keycloak works it out from the credentials.'
  ),
  socialLinks: NEVER_WRITTEN,
  realmRoles: roles,
  clientRoles: roles,
  applicationRoles: NEVER_WRITTEN,
  groups: roles,
  clientConsents: dropped('Each app asks the person for consent again.'),
  verifiableCredentials: issuedCredentials,
  issuedVerifiableCredentials: issuedCredentials,
  userProfileMetadata: dropped('Keycloak writes it for its own pages.'),
  self: dropped('A link to the person in Keycloak.'),
  origin: dropped('Keycloak writes it for its own pages.'),
  access: dropped('Who may manage the person in Keycloak.'),
});

/** The members a record holds, or that have lines of their own. */
const READ: ReadonlySet<string> = new Set([
  'id',
  'email',
  'emailVerified',
  'firstName',
  'lastName',
  'enabled',
  'credentials',
  'requiredActions',
  'federatedIdentities',
  'attributes',
  // Who has one has no record.
  'federationLink',
  'serviceAccountClientId',
]);

/** What becomes of a credential that is not the password, by its type. */
const CREDENTIAL_RULES: RuleTable = Object.freeze({
  webauthn: securityKey,
  'webauthn-passwordless': passkey,
  'recovery-authn-codes': recoveryCodes,
  'password-history': dropped('QAuth keeps no hash of an old password.'),
});

const UNKNOWN_CREDENTIAL: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this kind of credential. Check in Keycloak what it is for: the people who have it sign in to QAuth without it.',
};

/** The credentials Keycloak asks for after the password. */
const SECOND_FACTORS: ReadonlySet<string> = new Set([
  'otp',
  'webauthn',
  'recovery-authn-codes',
]);

/** What QAuth can ask of a person at the next sign-in. */
type RequiredAction =
  | 'complete_profile'
  | 'setup_mfa'
  | 'setup_passkey'
  | 'update_password';

/** Keycloak's action that says an address is still to be verified. */
const VERIFY_EMAIL = 'VERIFY_EMAIL';

const PASSKEY_FROM_THE_ACTION: Finding = {
  ...inUsersFile,
  status: 'mapped',
  detail:
    'They must set up a passkey at the next sign-in. Run the import with `WEBAUTHN_ENABLED` as the server has it: where passkeys are off, it leaves the action out and says so.',
};

/** What becomes of what Keycloak would ask at the next sign-in, by its name for it (#1343). */
const REQUIRED_ACTIONS: ReadonlyMap<
  string,
  { action?: RequiredAction; finding: Finding }
> = new Map([
  [
    'UPDATE_PASSWORD',
    {
      action: 'update_password',
      finding: {
        ...inUsersFile,
        status: 'mapped',
        detail:
          'They must choose a new password at the next sign-in. The import leaves the action out for a person who has no password, and says so.',
      },
    },
  ],
  [
    'CONFIGURE_TOTP',
    {
      action: 'setup_mfa',
      finding: {
        ...inUsersFile,
        status: 'mapped',
        detail:
          'They must set up a second factor at the next sign-in, unless they have one by then.',
      },
    },
  ],
  [
    'webauthn-register',
    { action: 'setup_passkey', finding: PASSKEY_FROM_THE_ACTION },
  ],
  [
    'webauthn-register-passwordless',
    { action: 'setup_passkey', finding: PASSKEY_FROM_THE_ACTION },
  ],
  [
    'UPDATE_PROFILE',
    {
      action: 'complete_profile',
      finding: {
        ...inUsersFile,
        status: 'changed',
        detail:
          'The next sign-in asks for the profile fields that the person edits: their name, in the field `name` of `realm.json`. An admin edits the others there; give one to the person first to ask for it too.',
      },
    },
  ],
  [
    VERIFY_EMAIL,
    {
      finding: {
        ...inUsersFile,
        status: 'mapped',
        detail:
          'Their address counts as one nobody has proved, whatever `emailVerified` says: QAuth verifies it.',
      },
    },
  ],
]);

const UNKNOWN_ACTION: Finding = {
  status: 'unsupported',
  detail: 'QAuth has no such action, so it does not ask these people for it.',
};

/** What became of the passwords hashed with `algorithm` that are in the file. */
function passwordFinding(
  algorithm: string,
  { maxPaddingLength }: UserOptions
): Finding {
  if (algorithm === 'argon2') {
    return {
      ...inUsersFile,
      status: 'mapped',
      detail:
        'Argon2id hashes. The people sign in with the password they have.',
    };
  }
  return {
    ...inUsersFile,
    status: 'mapped',
    detail: [
      'PBKDF2 hashes. The people sign in with the password they have, and the first sign-in replaces the hash with an Argon2id one.',
      maxPaddingLength > 0
        ? `Each says that Keycloak pads a password to ${maxPaddingLength} characters.`
        : 'If the PBKDF2 providers of this Keycloak have a `max-padding-length`, as in FIPS mode, convert again with `--keycloak-max-padding-length`: without it no password would match.',
    ].join(' '),
  };
}

const NO_DIRECTORY =
  'Keycloak keeps this person for a directory (LDAP, Kerberos) or another user store, which holds the password. QAuth has no user federation.';

/** Why a person is not in the file. The first that holds is the one the report gives. */
const REFUSALS = Object.freeze({
  directory: { status: 'unsupported', detail: NO_DIRECTORY },
  'no address': {
    status: 'needs-operator',
    detail:
      'The person has no email address, which is what people sign in to QAuth with. Give them one in Keycloak and convert a new export.',
  },
  'bad address': {
    status: 'needs-operator',
    detail:
      'QAuth does not take the person’s email address. Correct it in Keycloak and convert a new export.',
  },
  'shared address': {
    status: 'needs-operator',
    detail:
      'Somebody else of the realm has the same email address, and in QAuth an address is one account. Give each an address of their own in Keycloak and convert a new export.',
  },
  'only a link': {
    status: 'needs-operator',
    detail:
      'The person has no password and signs in with an identity provider, and that link does not carry over: see `users.federatedIdentities`. Invite them from QAuth’s admin console.',
  },
  'no password': {
    status: 'needs-operator',
    detail:
      'The person has no password in the export, so there is none to carry over. Invite them from QAuth’s admin console.',
  },
  unsupported: {
    status: 'unsupported',
    detail:
      'QAuth does not read this kind of password hash. Invite the person from the admin console, so they set a new password.',
  },
  'Argon2id out of limits': {
    status: 'unsupported',
    detail: `The person’s Argon2id hash is past what QAuth takes, since every sign-in pays its cost: at most ${IMPORT_HASH_LIMITS.memoryCost} KiB of memory, ${IMPORT_HASH_LIMITS.timeCost} iterations and ${IMPORT_HASH_LIMITS.parallelism} lanes. Invite the person from the admin console, so they set a new password.`,
  },
  'PBKDF2 out of limits': {
    status: 'unsupported',
    detail: `The person’s PBKDF2 hash is outside what QAuth takes: at least ${IMPORT_HASH_LIMITS.pbkdf2Iterations.min} iterations, since fewer protect a password too little, and at most ${IMPORT_HASH_LIMITS.pbkdf2Iterations.max}, since every sign-in pays their cost. Invite the person from the admin console, so they set a new password.`,
  },
  unreadable: {
    status: 'needs-operator',
    detail:
      'The person’s password credential is not what Keycloak writes, so its hash is not carried over. Invite them from the admin console, so they set a new password.',
  },
} as const satisfies Readonly<Record<string, Finding>>);

type Refusal = keyof typeof REFUSALS;

const WITHOUT_THE_PASSWORD =
  'QAuth cannot take over the hash of this person’s password: its kind, its cost or its form. They are in the file without it, and sign in with their identity provider alone.';

/** How many people each line that counts them speaks of. */
class Tally {
  readonly #lines = new Map<
    string,
    { readonly finding: Finding; people: number }
  >();

  add(element: string, finding: Finding): void {
    const line = this.#lines.get(element);
    if (line === undefined) this.#lines.set(element, { finding, people: 1 });
    else line.people += 1;
  }

  *lines(): Generator<readonly [element: string, finding: Finding]> {
    for (const [element, { finding, people }] of this.#lines) {
      yield [element, { ...finding, value: people }];
    }
  }
}

/** Count what `user`, who is in the file, has that no other line counts. */
function countTheRest(
  user: KeycloakUser,
  { email, password_hash }: UserRecord,
  { tally, secrets }: Counting
) {
  for (const [member, value] of Object.entries(user)) {
    if (READ.has(member) || isOff(value)) continue;
    // Who has no password types no name.
    if (
      member === 'username' &&
      (password_hash === undefined || normalizeEmail(String(value)) === email)
    ) {
      continue;
    }
    tally.add(
      `users.${member}`,
      ruleIn(MEMBER_RULES, member)?.(value) ?? UNKNOWN_MEMBER
    );
  }
  // Of several of one type, such as two passkeys, a person has one line.
  const types = new Set((user.credentials ?? []).map(({ type }) => type ?? ''));
  types.delete('password');
  types.delete('otp');
  for (const [index, type] of [...types].entries()) {
    tally.add(
      elementNamed('users.credentials', type, index, secrets),
      ruleIn(CREDENTIAL_RULES, type)?.(undefined) ?? UNKNOWN_CREDENTIAL
    );
  }
}

/** Keycloak checks the first password credential a person has, and writes one. */
const passwordOf = (user: KeycloakUser): KeycloakCredential | undefined =>
  user.credentials?.find(({ type }) => type === 'password');

/** Why `user` cannot be imported, but for the hash of their password. */
function refusalOf(
  user: KeycloakUser,
  address: string | undefined,
  sharedAddresses: ReadonlySet<string>,
  links: readonly UpstreamLink[]
): Refusal | undefined {
  if (filled(user.federationLink) !== undefined) return 'directory';
  if (address === undefined) return 'no address';
  if (!addressSchema.safeParse(address).success) return 'bad address';
  if (sharedAddresses.has(address)) return 'shared address';
  if (passwordOf(user) !== undefined || links.length > 0) return undefined;
  return isOff(user.federatedIdentities) ? 'no password' : 'only a link';
}

/** Where a name of the export went in a record: the name too, unless no output may show it. */
const inRecord = (
  member: keyof UserRecord,
  name: string,
  secrets: readonly string[]
): { readonly target: string } => ({
  target: holdsSecret(name, secrets)
    ? USERS_FILE
    : `${USERS_FILE}: ${elementOf(member, name)}`,
});

const SEVERAL_VALUES: Finding = {
  status: 'needs-operator',
  detail:
    'A field of a QAuth profile holds one value, and these people have several, so they get none of them.',
};

/** Where the lines that count people go, and what they may not show. */
interface Counting {
  readonly tally: Tally;
  readonly secrets: readonly string[];
}

/** Count the links of a person to identity providers, one line for each provider. */
function countLinks(
  links: readonly ConvertedLink[],
  { tally, secrets }: Counting
): void {
  for (const [index, { provider, finding, kind, link }] of links.entries()) {
    const element = elementNamed(
      'users.federatedIdentities',
      provider,
      index,
      secrets
    );
    tally.add(kind === 'unreadable' ? `${element}.userId` : element, {
      ...finding,
      ...(link === undefined
        ? {}
        : inRecord('upstream_links', link.alias, secrets)),
    });
  }
}

/** The attributes of `user` as values of profile fields, one line for each attribute. */
function attributesOf(
  user: KeycloakUser,
  {
    fields,
    inRealmFile,
  }: { fields: ProfileFields; inRealmFile: ReadonlySet<string> },
  { tally, secrets }: Counting
): Record<string, string> {
  const written: Record<string, string> = {};
  for (const [index, [attribute, value]] of Object.entries(
    user.attributes ?? {}
  ).entries()) {
    const values = (Array.isArray(value) ? value : [value]).filter(
      (one): one is string => typeof one === 'string' && one.trim() !== ''
    );
    const [first] = values;
    if (first === undefined) continue;
    const element = elementNamed('users.attributes', attribute, index, secrets);
    const field = fields.nameFor(attribute);
    if ('problem' in field) {
      tally.add(element, {
        status: 'needs-operator',
        detail: `The values do not carry over. ${field.problem}`,
      });
      continue;
    }
    fields.add(attribute, field.name);
    if (values.length > 1) {
      tally.add(`${element}.several`, SEVERAL_VALUES);
      continue;
    }
    written[field.name] = first;
    tally.add(element, {
      ...inRecord('attributes', field.name, secrets),
      ...(inRealmFile.has(field.name)
        ? {
            status:
              field.name === attribute
                ? ('mapped' as const)
                : ('changed' as const),
            detail:
              'The target names the field of the realm’s user profile. realm.json has it, since a mapper reads it.',
          }
        : {
            status: 'needs-operator' as const,
            detail:
              'No mapper reads it, so realm.json has no field for it. To keep the values, add a field of the target’s name to `policies.userProfile.fields` before the import: without it the import leaves them out and says so.',
          }),
    });
  }
  return written;
}

/** The key of the first authenticator app of `user` that QAuth can use, with the lines of their apps. */
function totpOf(user: KeycloakUser, { tally }: Counting): string | undefined {
  const apps = (user.credentials ?? []).filter(({ type }) => type === 'otp');
  if (apps.length === 0) return undefined;
  const element = elementOf('users.credentials', 'otp');
  const secret = apps.map(totpSecretOf).find((found) => found !== undefined);
  if (secret === undefined) {
    tally.add(`${element}.other`, {
      status: 'changed',
      detail: `QAuth takes an authenticator app whose codes are time-based, with HMAC-SHA-1, 6 digits and 30 seconds, and whose key has 20 bytes. These people have another one, which does not carry over. ${ASKED_FOR_A_FACTOR}`,
    });
    return undefined;
  }
  tally.add(element, {
    ...inUsersFile,
    status: 'mapped',
    detail:
      'The people keep their authenticator app, and QAuth asks for its code. A person has one app in QAuth: the first that Keycloak lists of those it can use. The import seals the key, so it needs the key-encryption key of the server.',
  });
  return secret;
}

/** What the next sign-in asks `user` for, with a line for each action of Keycloak. */
function actionsOf(
  user: KeycloakUser,
  has: { readonly password: boolean; readonly totp: boolean },
  { tally, secrets }: Counting
): RequiredAction[] {
  const actions = new Set<RequiredAction>();
  for (const [index, name] of [
    ...new Set(user.requiredActions ?? []),
  ].entries()) {
    const known = REQUIRED_ACTIONS.get(name);
    tally.add(
      elementNamed('users.requiredActions', name, index, secrets),
      known?.finding ?? UNKNOWN_ACTION
    );
    if (known?.action !== undefined) actions.add(known.action);
  }
  // Keycloak asks for a second factor after the password alone.
  const lostFactor =
    has.password &&
    !has.totp &&
    user.credentials?.some(({ type }) => SECOND_FACTORS.has(type ?? '')) ===
      true;
  if (lostFactor) actions.add('setup_mfa');
  return [...actions].sort();
}

/** What the export says of its people as a whole. */
export interface People {
  readonly people: number;
  /** The addresses more than one of them has. */
  readonly sharedAddresses: ReadonlySet<string>;
}

/** The line for the people as a whole: `imported` of them are in the file. */
function peopleFinding(
  imported: number,
  people: number,
  { newIds }: UserOptions
): Finding {
  if (imported === 0) {
    return {
      status: 'needs-operator',
      value: 0,
      detail: `QAuth can import none of the ${people} people, so there is no \`${USERS_FILE}\`: each has a line.`,
    };
  }
  return {
    ...inUsersFile,
    status: newIds ? 'changed' : 'mapped',
    value: imported,
    detail: [
      `The people in \`${USERS_FILE}\`, each with their address, whether Keycloak verified it, their name, whether they are disabled, how they sign in, what they must do at the next sign-in, and their roles, groups and attributes.`,
      newIds
        ? 'Each gets a new `sub`: the report of `db:import-users` maps their id in Keycloak to it, and each app replaces it from there.'
        : 'Each keeps their id in Keycloak as the `sub`, so an app changes the issuer alone.',
      ...(people > imported
        ? [`${people - imported} more cannot be imported: each has a line.`]
        : []),
    ].join(' '),
  };
}

/**
 * The records of the people in `source`, in its order, one of its files at a
 * time. `secrets` are the realm's, which no line may show.
 */
export async function convertUsers(
  source: KeycloakExport,
  { people, sharedAddresses }: People,
  ledger: Ledger,
  secrets: readonly string[],
  options: UserOptions,
  realm: ConvertedRealm
): Promise<UserRecord[]> {
  const records: UserRecord[] = [];
  const tally = new Tally();
  const counting = { tally, secrets };
  const linksOf = convertLinksOf(source.realm);
  // A field for each attribute people have, beside those the realm file has.
  const profile = {
    fields: new ProfileFields(realm.fields),
    inRealmFile: new Set(realm.fields.all.map(({ name }) => name)),
  };
  const own: (readonly [element: string, finding: Finding])[] = [];
  let index = -1;

  for await (const page of source.users()) {
    for (const user of page.users) {
      index += 1;
      if (isServiceAccount(user)) {
        tally.add('users.serviceAccountClientId', {
          status: 'dropped',
          detail:
            'Service accounts are not people. Each carries over as its client.',
        });
        continue;
      }
      const id = filled(user.id);
      const canKeep = id !== undefined && isKeptAccountId(id);
      // An id somebody chose may be a name, and the report names no person.
      const element = canKeep ? elementOf('users', id) : `users[${index}]`;
      const address = addressOf(user);
      const converted = linksOf(user);
      const links = converted.flatMap(({ link }) => link ?? []);
      const refusal = refusalOf(user, address, sharedAddresses, links);
      if (refusal !== undefined) {
        own.push([element, REFUSALS[refusal]]);
        if (refusal === 'only a link') countLinks(converted, counting);
        continue;
      }
      const credential = passwordOf(user);
      const password =
        credential === undefined
          ? undefined
          : convertPassword(credential, options.maxPaddingLength);
      const hash =
        password === undefined || 'problem' in password
          ? undefined
          : password.hash;
      if (password !== undefined && 'problem' in password) {
        const value =
          password.problem === 'unsupported' ? password.algorithm : undefined;
        const finding = {
          ...REFUSALS[password.problem],
          ...(value === undefined ? {} : { value }),
        };
        if (links.length === 0) {
          own.push([element, finding]);
          continue;
        }
        own.push([
          `${element}.credentials["password"]`,
          { ...finding, detail: WITHOUT_THE_PASSWORD },
        ]);
      }

      const nameOf = (member: 'firstName' | 'lastName'): string | undefined => {
        const name = filled(user[member])?.trim();
        if (name === undefined || personNameSchema.safeParse(name).success)
          return name;
        own.push([
          `${element}.${member}`,
          {
            status: 'needs-operator',
            detail:
              'QAuth takes a name of one line, at most 255 characters and none that is invisible, so the account has none. Write it in the admin console after the import.',
          },
        ]);
        return undefined;
      };
      const firstName = nameOf('firstName');
      const lastName = nameOf('lastName');
      if (!options.newIds && !canKeep) {
        own.push([
          `${element}.id`,
          {
            status: 'needs-operator',
            detail:
              'The person’s id in Keycloak is not a UUID in lower case, so QAuth cannot keep it: they get a new `sub`. The report of `db:import-users` maps the old one to it, and each app must replace it.',
          },
        ]);
      }
      const totpSecret = totpOf(user, counting);
      const actions = actionsOf(
        user,
        { password: hash !== undefined, totp: totpSecret !== undefined },
        counting
      );
      const attributes = attributesOf(user, profile, counting);
      const { groups, roles: given } = realm.assignmentsOf(user);
      const record: UserRecord = {
        email: address as string,
        identity_proved:
          user.emailVerified === true &&
          user.requiredActions?.includes(VERIFY_EMAIL) !== true,
        ...(hash === undefined ? {} : { password_hash: hash }),
        ...(id === undefined ? {} : { source_subject: id }),
        ...(!options.newIds && canKeep ? { id } : {}),
        ...(firstName === undefined ? {} : { first_name: firstName }),
        ...(lastName === undefined ? {} : { last_name: lastName }),
        // Keycloak's own import takes a person without the member for a disabled one.
        ...(user.enabled === true ? {} : { enabled: false as const }),
        ...(totpSecret === undefined ? {} : { totp_secret: totpSecret }),
        ...(links.length === 0 ? {} : { upstream_links: links }),
        ...(actions.length === 0 ? {} : { required_actions: actions }),
        ...(given.length === 0 ? {} : { roles: given }),
        // Also when they are in none: a new account joins the default groups otherwise.
        ...(realm.hasGroups ? { groups } : {}),
        ...(Object.keys(attributes).length === 0 ? {} : { attributes }),
      };
      records.push(record);
      if (password !== undefined && 'hash' in password) {
        tally.add(
          `${elementOf('users.credentials', 'password')}.${password.algorithm}`,
          passwordFinding(password.algorithm, options)
        );
      }
      countLinks(converted, counting);
      countTheRest(user, record, counting);
    }
  }

  if (people > 0)
    ledger.add('users', peopleFinding(records.length, people, options));
  for (const [element, finding] of [...tally.lines(), ...own]) {
    ledger.add('users', finding, element);
  }
  return records;
}

/** The line for the people whom a user store alone holds, of whom an export has no address or password. */
export const inUserStore = (people: number): Finding => ({
  status: 'unsupported',
  value: people,
  detail:
    'People a directory (LDAP, Kerberos) or another user store holds, with their passwords. QAuth has no user federation, so none is in the users file.',
});
