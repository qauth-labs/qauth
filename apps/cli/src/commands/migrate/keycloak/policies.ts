import {
  MAX_ACCESS_TOKEN_LIFESPAN_SECONDS,
  MAX_FAILED_LOGIN_ATTEMPTS,
  MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
  MAX_REFRESH_TOKEN_LIFESPAN_SECONDS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
} from '@qauth-labs/server-config';
import type { ProfileField } from '@qauth-labs/shared-user-profile';
import {
  DEFAULT_PASSWORD_MIN_LENGTH,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH_CEILING,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { KeycloakRealm } from './export-model';
import { elementOf } from './report';
import {
  dropped,
  isOff,
  type Ledger,
  OFF,
  ruleIn,
  type RuleTable,
  UNKNOWN_MEMBER,
  whenSet,
} from './rules';
import {
  clearSecrets,
  filled,
  holdsSecret,
  needsAllowedHost,
  SECRET_PLACE,
  secretState,
} from './values';

/**
 * The realm policies an export sets (#1337): token lifetimes, sign-up and
 * verification, brute force, the password's length and mail. Each rule writes
 * its policies and records a line for its member. A policy no rule writes
 * takes QAuth's default.
 */

/** The `policies` of the realm file, before its parser fills in the defaults. */
export interface PoliciesInput {
  tokens?: {
    accessTokenLifespanSeconds?: number;
    refreshTokenLifespanSeconds?: number;
  };
  accounts?: { allowSignUp?: boolean; requireVerifiedAccount?: boolean };
  bruteForce?: { maxAttempts?: number; lockoutSeconds?: number };
  password?: { minLength?: number };
  mail?: {
    provider?: 'smtp';
    fromAddress?: string;
    fromName?: string;
    smtp?: { host?: string; port?: number; secure?: boolean; user?: string };
  };
  /** The fields that the converted mappers read (`mappers.ts`). */
  userProfile?: { fields: readonly ProfileField[] };
}

/** The settings of the realm {@link convertPolicies} takes a number from. */
type NumberMember =
  | 'accessTokenLifespan'
  | 'ssoSessionMaxLifespan'
  | 'failureFactor'
  | 'maxFailureWaitSeconds';

/**
 * The number of `member`, held to the bounds QAuth sets, with its line: a
 * number out of them moves to the nearest, and one that is no positive number
 * is left to the operator, with QAuth's default in its place.
 */
function boundedNumber(
  realm: KeycloakRealm,
  ledger: Ledger,
  member: NumberMember,
  rule: {
    readonly target: string;
    readonly min: number;
    readonly max: number;
    /** What is different in QAuth, whatever the number. */
    readonly changed?: string;
  }
): number | undefined {
  const value = realm[member];
  if (value === null || value === undefined) return undefined;
  if (value < 1) {
    ledger.add(member, {
      status: 'needs-operator',
      value,
      detail: `Not a number QAuth can use. \`${rule.target}\` keeps its default: set the one you want.`,
    });
    return undefined;
  }
  const bounded = Math.min(Math.max(value, rule.min), rule.max);
  const moved =
    bounded === value
      ? undefined
      : `QAuth takes ${rule.min} to ${rule.max}, so this became ${bounded}.`;
  const detail = [moved, rule.changed]
    .filter((part) => part !== undefined)
    .join(' ');
  ledger.add(member, {
    status: detail === '' ? 'mapped' : 'changed',
    value,
    target: `policies.${rule.target}`,
    detail: detail === '' ? 'The same in QAuth.' : detail,
  });
  return bounded;
}

function tokens(realm: KeycloakRealm, ledger: Ledger): PoliciesInput['tokens'] {
  return {
    accessTokenLifespanSeconds: boundedNumber(
      realm,
      ledger,
      'accessTokenLifespan',
      {
        target: 'tokens.accessTokenLifespanSeconds',
        min: 1,
        max: MAX_ACCESS_TOKEN_LIFESPAN_SECONDS,
      }
    ),
    refreshTokenLifespanSeconds: boundedNumber(
      realm,
      ledger,
      'ssoSessionMaxLifespan',
      {
        target: 'tokens.refreshTokenLifespanSeconds',
        min: 1,
        max: MAX_REFRESH_TOKEN_LIFESPAN_SECONDS,
        changed:
          'Keycloak counts this from the sign-in. QAuth counts it from the issue of each refresh token, and every use issues a new one, so an app in use can stay signed in for longer (one that runs in the browser alone cannot). Set `sessions.maxLifespanSeconds` to end a session a fixed time after its sign-in.',
      }
    ),
  };
}

function accounts(
  realm: KeycloakRealm,
  ledger: Ledger
): PoliciesInput['accounts'] {
  const { registrationAllowed, verifyEmail } = realm;
  if (typeof registrationAllowed === 'boolean') {
    ledger.add('registrationAllowed', {
      status: registrationAllowed ? 'needs-operator' : 'mapped',
      value: registrationAllowed,
      target: 'policies.accounts.allowSignUp',
      detail: registrationAllowed
        ? 'Carried over, but a person can sign up only from an app whose client has `hosted_flows: ["register"]`. An import refuses that member: set it on each such client with the seed manifest, on the host.'
        : 'The same in QAuth.',
    });
  }
  if (typeof verifyEmail === 'boolean') {
    ledger.add('verifyEmail', {
      status: 'mapped',
      value: verifyEmail,
      target: 'policies.accounts.requireVerifiedAccount',
      detail: verifyEmail
        ? 'The same in QAuth.'
        : 'The same in QAuth: a person signs in with an address nobody verified.',
    });
  }
  return {
    allowSignUp: registrationAllowed ?? undefined,
    requireVerifiedAccount: verifyEmail ?? undefined,
  };
}

/**
 * What differs in a carried-over lockout number: QAuth's failure ladder starts
 * with a wait of one second that doubles with each further wrong password, and
 * Keycloak's wait grows by `waitIncrementSeconds` (ADR-017 Decision 7, #1603).
 */
const LADDER_NUMBERS = {
  failureFactor:
    'After this many wrong passwords in a row QAuth’s first wait is one second, and each further one doubles it.',
  maxFailureWaitSeconds: 'QAuth’s wait doubles from one second up to this.',
} as const;

/** Keycloak's memory of a failure, which the ladder has no number for. */
const NO_WINDOW =
  'QAuth counts wrong passwords in a row, and forgets them after a right one or once none came for some days, which no setting changes.';

function bruteForce(
  realm: KeycloakRealm,
  ledger: Ledger
): PoliciesInput['bruteForce'] {
  if (realm.bruteForceProtected !== true) {
    ledger.add('bruteForceProtected', {
      status: 'changed',
      value: false,
      detail:
        'Off in the export. QAuth slows wrong passwords down in every realm, which no setting turns off; the `bruteForce` policies can only make it stricter.',
    });
    for (const member of [
      'failureFactor',
      'maxDeltaTimeSeconds',
      'maxFailureWaitSeconds',
    ] as const) {
      const value = realm[member];
      if (value === null || value === undefined) continue;
      ledger.add(member, {
        status: 'dropped',
        value,
        detail: 'Not in force: the export’s brute force protection is off.',
      });
    }
    return undefined;
  }
  ledger.add('bruteForceProtected', {
    status: 'mapped',
    value: true,
    detail:
      'QAuth slows wrong passwords down in every realm, so there is nothing to turn on.',
  });
  const window = realm.maxDeltaTimeSeconds;
  if (window !== null && window !== undefined) {
    ledger.add('maxDeltaTimeSeconds', {
      status: 'dropped',
      value: window,
      detail: NO_WINDOW,
    });
  }
  return {
    maxAttempts: boundedNumber(realm, ledger, 'failureFactor', {
      target: 'bruteForce.maxAttempts',
      min: 1,
      max: MAX_FAILED_LOGIN_ATTEMPTS,
      changed: LADDER_NUMBERS.failureFactor,
    }),
    lockoutSeconds: boundedNumber(realm, ledger, 'maxFailureWaitSeconds', {
      target: 'bruteForce.lockoutSeconds',
      min: MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
      max: MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
      changed: LADDER_NUMBERS.maxFailureWaitSeconds,
    }),
  };
}

const composition = dropped(
  'QAuth has no composition rules. It checks a new password’s length, a blocklist with words of the person and the realm, its strength (zxcvbn) and, when `password.breachListSource` says so, a breach list.'
);
const hashing = dropped(
  'QAuth hashes passwords with Argon2id, whatever Keycloak used.'
);

/** What becomes of the clauses of `passwordPolicy` but `length`. */
export const PASSWORD_POLICY_RULES: RuleTable = Object.freeze({
  digits: composition,
  lowerCase: composition,
  upperCase: composition,
  specialChars: composition,
  regexPattern: composition,
  notUsername: composition,
  notEmail: composition,
  notContainsUsername: composition,
  passwordBlacklist: dropped(
    'QAuth has a blocklist of its own. The file Keycloak reads does not carry over.'
  ),
  maxLength: dropped(
    `QAuth takes up to ${PASSWORD_MAX_LENGTH} characters, in every realm.`
  ),
  hashAlgorithm: hashing,
  hashIterations: hashing,
  passwordHistory: dropped(
    'QAuth keeps no old passwords, so it compares with none.'
  ),
  forceExpiredPasswordChange: dropped('A password does not expire in QAuth.'),
  maxAuthAge: dropped(
    'QAuth asks for a fresh sign-in before a password change by itself.'
  ),
  recoveryCodesWarningThreshold: dropped('Not a setting in QAuth.'),
});

/** Keycloak's length when `length` names none (`LengthPasswordPolicyProviderFactory`). */
const KEYCLOAK_DEFAULT_LENGTH = 8;

/** The clauses of a password policy, `length(12) and digits(1)`, as Keycloak splits them. */
function clausesOf(
  policy: string
): { readonly name: string; readonly config: string }[] {
  return policy.split(' and ').map((part) => {
    const clause = part.trim();
    const open = clause.indexOf('(');
    return open === -1
      ? { name: clause, config: '' }
      : {
          name: clause.slice(0, open).trim(),
          config: clause.slice(open + 1, -1),
        };
  });
}

function password(
  realm: KeycloakRealm,
  ledger: Ledger
): PoliciesInput['password'] {
  const policy = realm.passwordPolicy;
  if (policy === null || policy === undefined) return undefined;
  if (isOff(policy)) {
    ledger.add('passwordPolicy', OFF);
    return undefined;
  }
  let minLength: number | undefined;
  for (const { name, config } of clausesOf(policy)) {
    const element = elementOf('passwordPolicy', name);
    if (name !== 'length') {
      const rule = ruleIn(PASSWORD_POLICY_RULES, name);
      ledger.add('passwordPolicy', rule?.(config) ?? UNKNOWN_MEMBER, element);
      continue;
    }
    const length =
      config.trim() === '' ? KEYCLOAK_DEFAULT_LENGTH : Number(config);
    if (!Number.isInteger(length)) {
      ledger.add(
        'passwordPolicy',
        {
          status: 'needs-operator',
          detail:
            'Not a number. `password.minLength` keeps its default: set the one you want.',
        },
        element
      );
      continue;
    }
    if (length < DEFAULT_PASSWORD_MIN_LENGTH) {
      ledger.add(
        'passwordPolicy',
        {
          status: 'dropped',
          value: length,
          detail: `Shorter than QAuth’s default, ${DEFAULT_PASSWORD_MIN_LENGTH}, which stays.`,
        },
        element
      );
      continue;
    }
    minLength = Math.min(length, PASSWORD_MIN_LENGTH_CEILING);
    ledger.add(
      'passwordPolicy',
      {
        status: minLength === length ? 'mapped' : 'changed',
        value: length,
        target: 'policies.password.minLength',
        detail:
          minLength === length
            ? 'The same in QAuth.'
            : `QAuth takes at most ${PASSWORD_MIN_LENGTH_CEILING}, so this became ${minLength}.`,
      },
      element
    );
  }
  return minLength === undefined ? undefined : { minLength };
}

const noMailSetting = whenSet({
  status: 'unsupported',
  detail: 'QAuth’s mail has no such setting. No issue adds one yet.',
});
const mailTuning = whenSet({
  status: 'dropped',
  detail: 'QAuth sets this for its mail itself.',
});
const tokenSignIn = whenSet({
  status: 'dropped',
  detail:
    'QAuth signs in to a mail server with a user name and a password only.',
});

/** What becomes of the members of `smtpServer` that no mail policy takes. */
export const SMTP_RULES: RuleTable = Object.freeze({
  replyTo: noMailSetting,
  replyToDisplayName: noMailSetting,
  envelopeFrom: noMailSetting,
  auth: dropped('QAuth always signs in to the mail server.'),
  authType: dropped('QAuth always signs in with a user name and a password.'),
  authTokenUrl: tokenSignIn,
  authTokenScope: tokenSignIn,
  authTokenClientId: tokenSignIn,
  authTokenClientSecret: tokenSignIn,
  allowutf8: mailTuning,
  debug: mailTuning,
  timeout: mailTuning,
  connectionTimeout: mailTuning,
  writeTimeout: mailTuning,
});

/** The port Jakarta Mail, and so Keycloak, connects to when the export names none. */
const defaultSmtpPort = (tls: boolean): number => (tls ? 465 : 25);

const hostSchema = z
  .string()
  .max(253)
  .regex(/^[^\s/@]+$/);
const portSchema = z
  .string()
  .regex(/^\d+$/)
  .transform(Number)
  .pipe(z.number().min(1).max(65_535));
const addressSchema = z.email().max(254);
const userSchema = z
  .string()
  .max(255)
  .regex(/^[^\r\n]+$/);
const senderNameSchema = z
  .string()
  .max(100)
  .regex(/^[^\r\n]+$/);

/** The settings of `smtpServer` QAuth's transport is made of. */
const TRANSPORT_MEMBERS = [
  'host',
  'port',
  'from',
  'fromDisplayName',
  'user',
  'ssl',
  'starttls',
];

function mail(realm: KeycloakRealm, ledger: Ledger): PoliciesInput['mail'] {
  const server = realm.smtpServer;
  if (server === null || server === undefined) return undefined;
  if (Object.values(server).every((value) => filled(value) === undefined)) {
    ledger.add('smtpServer', OFF);
    return undefined;
  }
  const read = (member: string) => filled(server[member]);
  const add = (member: string, finding: Parameters<Ledger['add']>[1]) =>
    ledger.add('smtpServer', finding, `smtpServer.${member}`);

  const host = hostSchema.safeParse(read('host'));
  const secure = read('ssl') === 'true';
  const port = portSchema.safeParse(
    read('port') ?? String(defaultSmtpPort(secure))
  );
  const from = addressSchema.safeParse(read('from'));
  const user = userSchema.safeParse(read('user'));
  const signsIn = read('auth') === 'true' && read('authType') !== 'token';
  // Some mail services take one token for both, so the user name is the secret too.
  const secrets = clearSecrets([server['password']]);
  const secretUser = user.success && holdsSecret(user.data, secrets);
  const missing = [
    ...(host.success ? [] : ['`host`']),
    ...(port.success ? [] : ['`port`']),
    ...(from.success ? [] : ['`from`']),
    ...(signsIn && user.success
      ? []
      : ['a sign-in with `user` and `password`']),
    ...(secretUser ? ['a `user` that is no secret'] : []),
  ];

  const passwordState = secretState(server['password']);
  let policies: PoliciesInput['mail'];
  if (
    host.success &&
    port.success &&
    from.success &&
    user.success &&
    missing.length === 0
  ) {
    policies = {
      provider: 'smtp',
      fromAddress: from.data,
      smtp: { host: host.data, port: port.data, secure, user: user.data },
    };
    const same = 'The same in QAuth.';
    add('host', {
      status: needsAllowedHost(host.data) ? 'needs-operator' : 'mapped',
      value: host.data,
      target: 'policies.mail.smtp.host',
      detail: needsAllowedHost(host.data)
        ? 'Not a public host, which QAuth refuses. Name it in the deployment’s `SMTP_ALLOWED_HOSTS` before the import.'
        : same,
    });
    add('port', {
      status: read('port') === undefined ? 'changed' : 'mapped',
      value: port.data,
      target: 'policies.mail.smtp.port',
      detail:
        read('port') === undefined
          ? `The export names none, so this is the port Keycloak uses: ${port.data}.`
          : same,
    });
    add('from', {
      status: 'mapped',
      value: from.data,
      target: 'policies.mail.fromAddress',
      detail: same,
    });
    add('user', {
      status: 'mapped',
      value: user.data,
      target: 'policies.mail.smtp.user',
      detail: same,
    });
    const name = read('fromDisplayName');
    if (
      name !== undefined &&
      senderNameSchema.safeParse(name).success &&
      !holdsSecret(name, secrets)
    ) {
      policies.fromName = name;
      add('fromDisplayName', {
        status: 'mapped',
        value: name,
        target: 'policies.mail.fromName',
        detail: same,
      });
    } else {
      add('fromDisplayName', {
        status: 'changed',
        target: 'policies.mail.fromName',
        detail: `${name === undefined ? 'The export names none' : 'QAuth takes one line of at most 100 characters, with no secret in it'}, so mail comes from “QAuth”. Set the name people should see.`,
      });
    }
    if (secure) {
      add('ssl', {
        status: 'mapped',
        value: true,
        target: 'policies.mail.smtp.secure',
        detail: same,
      });
      if (read('starttls') !== undefined) {
        add('starttls', {
          status: 'dropped',
          detail: '`ssl` is on, so TLS is on from the start.',
        });
      }
    } else {
      if (read('ssl') !== undefined) add('ssl', OFF);
      const starttls = read('starttls') === 'true';
      add('starttls', {
        status: starttls ? 'mapped' : 'changed',
        value: starttls,
        target: 'policies.mail.smtp.secure',
        detail: starttls
          ? 'With `secure: false`, QAuth connects in clear and then requires STARTTLS.'
          : 'Keycloak sends without TLS. QAuth requires STARTTLS, so the server must offer it.',
      });
    }
    add('password', {
      status: 'needs-secret',
      target: 'policies.mail.smtp.password',
      detail: `The SMTP password. ${SECRET_PLACE[passwordState]} The import is refused until the realm holds it: first set this server, its user and its password on the realm, in one policy update through the admin API.`,
    });
  } else {
    ledger.add('smtpServer', {
      status: 'needs-operator',
      detail: `QAuth’s SMTP transport needs a host, a port, a sender address and a sign-in with a user name and a password. Missing or not usable here: ${missing.join(', ')}. So realm.json sets no mail server, and the realm sends no mail until you set one.`,
    });
    // A value QAuth cannot read may hold anything, a password too.
    const readable: Readonly<Record<string, boolean>> = {
      host: host.success,
      port: port.success,
      from: from.success,
      user: user.success,
    };
    for (const member of TRANSPORT_MEMBERS) {
      const value = read(member);
      if (value === undefined) continue;
      add(
        member,
        member === 'user' && secretUser
          ? {
              status: 'needs-secret',
              detail:
                'It holds the password, or a URL with one, so it stays in the export.',
            }
          : {
              status: 'dropped',
              ...(readable[member] === true ? { value } : {}),
              detail: 'Not carried over: see `smtpServer`.',
            }
      );
    }
    if (passwordState !== 'absent') {
      add('password', {
        status: 'needs-secret',
        detail: `The SMTP password. ${SECRET_PLACE[passwordState]} Give it with the mail server you set.`,
      });
    }
  }

  for (const [member, value] of Object.entries(server)) {
    if (member === 'password' || TRANSPORT_MEMBERS.includes(member)) continue;
    add(member, ruleIn(SMTP_RULES, member)?.(value) ?? UNKNOWN_MEMBER);
  }
  return policies;
}

/** The realm policies `realm` sets, with a line in `ledger` for each member read. */
export function convertPolicies(
  realm: KeycloakRealm,
  ledger: Ledger
): PoliciesInput {
  return {
    tokens: tokens(realm, ledger),
    accounts: accounts(realm, ledger),
    bruteForce: bruteForce(realm, ledger),
    password: password(realm, ledger),
    mail: mail(realm, ledger),
  };
}
