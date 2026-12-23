import {
  IMPORT_HASH_LIMITS,
  isKeptAccountId,
  normalizeEmail,
  personNameSchema,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { KeycloakCredential, KeycloakUser } from './export-model';
import { convertPassword } from './password-hash';
import type { KeycloakExport } from './read-export';
import { elementOf, type Finding } from './report';
import {
  dropped,
  isOff,
  type Ledger,
  type MemberRule,
  ruleIn,
  type RuleTable,
  UNKNOWN_MEMBER,
} from './rules';
import { elementNamed, filled } from './values';

/**
 * The people of an export as the records `db:import-users` reads (#1341), with
 * a line for each who cannot be imported. The report names a person by the id
 * Keycloak gave them, never by a name or an address, and holds no hash. What a
 * person has beside an address, a name and a password is counted, one line for
 * each kind: #1343 carries it over. Whoever QAuth must ask something of until
 * then has a line of their own.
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
  readonly password_hash: string;
  /** The person's id in Keycloak: their `sub` there. */
  readonly source_subject?: string;
  /** The id the account keeps, and so its `sub`. */
  readonly id?: string;
  readonly first_name?: string;
  readonly last_name?: string;
  readonly enabled?: false;
}

/** The users file, as the report names it. */
export const USERS_FILE = 'users.jsonl';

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

/** What the converter carries over once #1343 is done. */
const notYet =
  (detail: string): MemberRule =>
  () => ({ status: 'unsupported', issue: 1343, detail });

const passkey = dropped(
  'A passkey works only for the domain it was made for, so the person makes a new one in QAuth.'
);
/** Keycloak's `webauthn` is asked for after the password; its passkey is `webauthn-passwordless`. */
const securityKey: MemberRule = () => ({
  status: 'needs-operator',
  detail:
    'A security key works only for the domain it was set up on, so it does not carry over, and a password alone signs the person in until they set up a second factor in QAuth. Each of them has a line.',
});
const links = notYet(
  'Links to identity providers are not carried over yet: the person signs in with the password.'
);
const roles = notYet(
  'The roles and groups of people are not carried over yet. Every imported account joins the default groups that the realm has by then.'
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
  notBefore: dropped('QAuth takes no token Keycloak issued, so there is none to revoke.'),
  totp: dropped('It says that the person has an authenticator app: see `users.credentials`.'),
  disableableCredentialTypes: dropped('Keycloak works it out from the credentials.'),
  requiredActions: notYet(
    'What Keycloak would ask the person at the next sign-in, such as a new password, is not carried over yet. Each person QAuth can ask it of has a line.'
  ),
  federatedIdentities: links,
  socialLinks: links,
  realmRoles: roles,
  clientRoles: roles,
  applicationRoles: roles,
  groups: roles,
  attributes: notYet('The attributes of people are not carried over yet.'),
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
  // Who has one has no record.
  'federationLink',
  'serviceAccountClientId',
]);

/** What becomes of a credential that is not the password, by its type. */
const CREDENTIAL_RULES: RuleTable = Object.freeze({
  otp: notYet(
    'An authenticator app is not carried over yet, so a password alone signs the person in until they set one up again. Each of them has a line.'
  ),
  webauthn: securityKey,
  'webauthn-passwordless': passkey,
  'recovery-authn-codes': dropped('Recovery codes do not carry over: the person makes new ones.'),
  'password-history': dropped('QAuth keeps no hash of an old password.'),
});

const UNKNOWN_CREDENTIAL: Finding = {
  status: 'needs-operator',
  detail:
    'This converter does not know this kind of credential. Check in Keycloak what it is for: the people who have it sign in to QAuth without it.',
};

/** The credentials Keycloak asks for after the password. */
const SECOND_FACTORS: ReadonlySet<string> = new Set(['otp', 'webauthn']);

/** What QAuth can ask at the next sign-in, by Keycloak's name for it: as #1343 maps them. */
const REQUIRED_ACTIONS: ReadonlyMap<unknown, string> = new Map([
  ['CONFIGURE_TOTP', 'setup_mfa'],
  ['UPDATE_PASSWORD', 'update_password'],
  ['webauthn-register', 'setup_passkey'],
  ['webauthn-register-passwordless', 'setup_passkey'],
]);

/** The actions to require of `user`, who is in the file, in QAuth. */
function actionsFor(user: KeycloakUser): string[] {
  const asked: unknown = user['requiredActions'];
  const actions = (Array.isArray(asked) ? asked : []).flatMap(
    (action) => REQUIRED_ACTIONS.get(action) ?? []
  );
  const hadSecondFactor = user.credentials?.some(({ type }) => SECOND_FACTORS.has(type ?? ''));
  return [...new Set([...(hadSecondFactor === true ? ['setup_mfa'] : []), ...actions])].sort();
}

const inUsersFile = { target: USERS_FILE } as const;

/** What became of the passwords hashed with `algorithm` that are in the file. */
function passwordFinding(algorithm: string, { maxPaddingLength }: UserOptions): Finding {
  if (algorithm === 'argon2') {
    return {
      ...inUsersFile,
      status: 'mapped',
      detail: 'Argon2id hashes. The people sign in with the password they have.',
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
    status: 'unsupported',
    issue: 1343,
    detail:
      'The person has no password and signs in with an identity provider. Such accounts are not carried over yet.',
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

/** How many people each line that counts them speaks of. */
class Tally {
  readonly #lines = new Map<string, { readonly finding: Finding; people: number }>();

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

/** Count what `user`, who is in the file, has that the file does not hold. */
function countTheRest(
  user: KeycloakUser,
  address: string,
  secrets: readonly string[],
  tally: Tally
) {
  for (const [member, value] of Object.entries(user)) {
    if (READ.has(member) || isOff(value)) continue;
    if (member === 'username' && normalizeEmail(String(value)) === address) continue;
    tally.add(`users.${member}`, ruleIn(MEMBER_RULES, member)?.(value) ?? UNKNOWN_MEMBER);
  }
  // Of several of one type, such as two passkeys, a person has one line.
  const types = new Set((user.credentials ?? []).map(({ type }) => type ?? ''));
  types.delete('password');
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
  sharedAddresses: ReadonlySet<string>
): Refusal | undefined {
  if (filled(user.federationLink) !== undefined) return 'directory';
  if (address === undefined) return 'no address';
  if (!addressSchema.safeParse(address).success) return 'bad address';
  if (sharedAddresses.has(address)) return 'shared address';
  if (passwordOf(user) !== undefined) return undefined;
  return isOff(user['federatedIdentities']) ? 'no password' : 'only a link';
}

/** What the export says of its people as a whole. */
export interface People {
  readonly people: number;
  /** The addresses more than one of them has. */
  readonly sharedAddresses: ReadonlySet<string>;
}

/** The line for the people as a whole: `imported` of them are in the file. */
function peopleFinding(imported: number, people: number, { newIds }: UserOptions): Finding {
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
      `The people in \`${USERS_FILE}\`, each with their address, whether Keycloak verified it, their name, their password’s hash and whether they are disabled.`,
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
  options: UserOptions
): Promise<UserRecord[]> {
  const records: UserRecord[] = [];
  const tally = new Tally();
  const own: (readonly [element: string, finding: Finding])[] = [];
  let index = -1;

  for await (const page of source.users()) {
    for (const user of page.users) {
      index += 1;
      if (isServiceAccount(user)) {
        tally.add('users.serviceAccountClientId', {
          status: 'dropped',
          detail: 'Service accounts are not people. Each carries over as its client.',
        });
        continue;
      }
      const id = filled(user.id);
      const canKeep = id !== undefined && isKeptAccountId(id);
      // An id somebody chose may be a name, and the report names no person.
      const element = canKeep ? elementOf('users', id) : `users[${index}]`;
      const address = addressOf(user);
      const refusal = refusalOf(user, address, sharedAddresses);
      if (refusal !== undefined) {
        own.push([element, REFUSALS[refusal]]);
        continue;
      }
      const password = convertPassword(
        passwordOf(user) as KeycloakCredential,
        options.maxPaddingLength
      );
      if ('problem' in password) {
        const value = password.problem === 'unsupported' ? password.algorithm : undefined;
        own.push([
          element,
          { ...REFUSALS[password.problem], ...(value === undefined ? {} : { value }) },
        ]);
        continue;
      }

      const nameOf = (member: 'firstName' | 'lastName'): string | undefined => {
        const name = filled(user[member])?.trim();
        if (name === undefined || personNameSchema.safeParse(name).success) return name;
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
      records.push({
        email: address as string,
        identity_proved: user.emailVerified === true,
        password_hash: password.hash,
        ...(id === undefined ? {} : { source_subject: id }),
        ...(!options.newIds && canKeep ? { id } : {}),
        ...(firstName === undefined ? {} : { first_name: firstName }),
        ...(lastName === undefined ? {} : { last_name: lastName }),
        // Keycloak's own import takes a person without the member for a disabled one.
        ...(user.enabled === true ? {} : { enabled: false as const }),
      });
      tally.add(
        `${elementOf('users.credentials', 'password')}.${password.algorithm}`,
        passwordFinding(password.algorithm, options)
      );
      countTheRest(user, address as string, secrets, tally);
      const actions = actionsFor(user);
      if (actions.length > 0) {
        own.push([
          element,
          {
            status: 'needs-operator',
            value: actions.join(', '),
            detail: `The person is in \`${USERS_FILE}\`, but not what Keycloak asks of them beside the password. Require these actions of them in QAuth once the import has ended, and before the apps move: until then the password alone signs them in.`,
          },
        ]);
      }
    }
  }

  if (people > 0) ledger.add('users', peopleFinding(records.length, people, options));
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
