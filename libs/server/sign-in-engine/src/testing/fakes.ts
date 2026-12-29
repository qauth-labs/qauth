import { createHmac } from 'node:crypto';

import {
  createPasswordPolicyValidator,
  type PasswordNormalization,
} from '@qauth-labs/shared-validation';

import type {
  AccountDirectory,
  AccountProfileForm,
  AccountProfiles,
  AccountRegistration,
  AccountRegistrations,
  AccountReset,
  AccountResetOutcome,
  AccountResets,
  AddressVerification,
  AddressVerifier,
  BoundFactor,
  BreachCheckVerdict,
  BreachedPasswordCheck,
  ClientSignInPolicy,
  EmailCodeDigest,
  IdentifierDigest,
  MfaMode,
  NewPasswordCheck,
  PasswordReplacement,
  PasswordUpdates,
  PasswordVerifier,
  ProfileSaveOutcome,
  RealmSignInPolicy,
  RequiredAction,
  RequiredActionSource,
  RequiredActionStore,
  SessionEpochReader,
  SignInAccount,
  SignInAuditRecord,
  SignInCandidate,
  SignInPolicy,
  SignInPolicyReader,
  UnclaimedAccountEnd,
  UnclaimedAccountOutcome,
  UnclaimedAccounts,
} from '../lib/ports';
import { DEFAULT_SIGN_IN_POLICY } from '../lib/ports';
import type { EmailCodeSender, EmailCodeSendOutcome } from '../lib/round';
import type { MemoryPasskey } from './memory-passkeys';

/**
 * Fakes of the engine's ports, for tests of the engine and of the
 * transports that call it. Each records what it was asked, so a test can
 * prove what the engine did not do (no verification, no read).
 */

/** The hash a {@link FakePasswords} accepts `password` against. */
export function fakeHash(password: string): string {
  return `fake-argon2id$${Buffer.from(password, 'utf8').toString('base64url')}`;
}

/** A password verifier over {@link fakeHash}, counting real and dummy verifications. */
export class FakePasswords implements PasswordVerifier {
  readonly verified: string[] = [];
  decoys = 0;

  async verify(hash: string, presented: string): Promise<boolean> {
    this.verified.push(hash);
    return hash === fakeHash(presented);
  }

  async verifyDecoy(): Promise<void> {
    this.decoys += 1;
  }

  /** How many Argon2id verifications ran, real or dummy. */
  get verifications(): number {
    return this.verified.length + this.decoys;
  }
}

/** One account of a {@link FakeDirectory}: what both of its reads return, in one record. */
export interface FakeAccount {
  readonly userId: string;
  readonly enabled: boolean;
  readonly verified: boolean;
  /**
   * Whether its address was proved by its mailbox, as `SignInCandidate`
   * holds it; `verified` when absent. `false` beside a `true` `verified` is
   * an account an operator verified (#1052).
   */
  readonly addressProved?: boolean;
  /**
   * Whether it is unclaimed (#641), as `SignInCandidate` holds it: its
   * password created it, and neither its address nor the account was
   * verified. `false` when absent.
   */
  readonly unclaimed?: boolean;
  readonly admin: boolean;
  /** The password, as `SignInCandidate` holds it; `null` for an account without one. */
  readonly password: SignInCandidate['password'];
  /** Every other bound factor: passkeys, TOTP. */
  readonly others: readonly BoundFactor[];
  /** The required actions it holds (#635); none when absent. */
  readonly requiredActions?: readonly RequiredAction[];
  /** Who asked for its `update_password` action (#645), when it holds one; none when absent. */
  readonly updatePasswordSource?: RequiredActionSource;
}

/** An account directory over a map of normalised identifiers, recording each read. */
export class FakeDirectory implements AccountDirectory {
  readonly accounts: Map<string, FakeAccount>;
  readonly reads: string[] = [];

  constructor(accounts: Map<string, FakeAccount> = new Map()) {
    this.accounts = accounts;
  }

  async findByIdentifier(
    realmId: string,
    identifier: string
  ): Promise<SignInCandidate | null> {
    this.reads.push(`identifier:${realmId}:${identifier}`);
    const account = this.accounts.get(identifier);
    if (account === undefined) return null;
    const { userId, enabled, verified, password } = account;
    return {
      userId,
      enabled,
      verified,
      addressProved: account.addressProved ?? verified,
      ...(account.unclaimed === undefined
        ? {}
        : { unclaimed: account.unclaimed }),
      password,
    };
  }

  async findByUserId(
    realmId: string,
    userId: string
  ): Promise<SignInAccount | null> {
    this.reads.push(`user:${realmId}:${userId}`);
    const found = [...this.accounts.entries()].find(
      ([, entry]) => entry.userId === userId
    );
    if (found === undefined) return null;
    const [identifier, account] = found;
    return {
      userId,
      enabled: account.enabled,
      admin: account.admin,
      verified: account.verified,
      addressProved: account.addressProved ?? account.verified,
      factors: [
        ...(account.password === null
          ? []
          : [
              {
                type: 'password' as const,
                disabled: account.password.disabled,
              },
            ]),
        ...account.others,
      ],
      requiredActions: [...(account.requiredActions ?? [])],
      ...(account.updatePasswordSource === undefined ||
      !(account.requiredActions ?? []).includes('update_password')
        ? {}
        : { updatePasswordSource: account.updatePasswordSource }),
      // The password credential's identifier, as the server's directory reads it (#651).
      ...(account.password === null ? {} : { identifier }),
    };
  }
}

/**
 * A breach list over a set of passwords (#635), recording every password it
 * was asked about. `failure` makes every check fail with it; `throws` makes
 * the port throw.
 */
export class FakeBreachList implements BreachedPasswordCheck {
  readonly listed: Set<string>;
  readonly checked: { readonly realmId: string; readonly password: string }[] =
    [];
  failure:
    | Extract<BreachCheckVerdict, { kind: 'failed' }>['failure']
    | undefined;
  throws = false;
  off = false;

  constructor(listed: Set<string> = new Set()) {
    this.listed = listed;
  }

  async check(input: {
    readonly realmId: string;
    readonly password: string;
  }): Promise<BreachCheckVerdict> {
    this.checked.push(Object.freeze({ ...input }));
    if (this.throws) throw new Error('fake breach list: down');
    if (this.off) return { kind: 'off' };
    if (this.failure !== undefined)
      return { kind: 'failed', failure: this.failure };
    return this.listed.has(input.password)
      ? { kind: 'listed' }
      : { kind: 'not_listed' };
  }
}

/**
 * The forced update's ports over a {@link FakeDirectory} (#635): the real
 * password policy at `minLength`, and a replacement that rewrites the
 * account's hash and clears its `update_password` required action.
 */
export class FakePasswordUpdates implements PasswordUpdates {
  readonly directory: FakeDirectory;
  public minimum: number;
  readonly checks: string[] = [];
  readonly replaced: {
    readonly realmId: string;
    readonly clientId: string;
    readonly userId: string;
    readonly identifier: string;
    readonly password: string;
    readonly normalization: PasswordNormalization;
  }[] = [];

  /** The cutoff the next replacements say they left for the account's other sign-ins. */
  endedBefore: number | undefined;

  constructor(directory: FakeDirectory, minimum = 15) {
    this.directory = directory;
    this.minimum = minimum;
  }

  async minLength(): Promise<number> {
    return this.minimum;
  }

  async check(input: {
    readonly realmId: string;
    readonly identifier: string;
    readonly password: string;
  }): Promise<NewPasswordCheck> {
    this.checks.push(input.password);
    const checked = createPasswordPolicyValidator({
      minLength: this.minimum,
    }).check(input.password, { email: input.identifier });
    return checked.valid
      ? {
          kind: 'accepted',
          password: checked.password,
          normalization: checked.normalization,
        }
      : { kind: 'rejected', reasons: checked.reasons };
  }

  async isCurrent(input: {
    readonly realmId: string;
    readonly userId: string;
    readonly identifier: string;
    readonly password: string;
  }): Promise<boolean> {
    const account = this.directory.accounts.get(input.identifier);
    return (
      account?.userId === input.userId &&
      account.password?.hash === fakeHash(input.password)
    );
  }

  async replace(input: {
    readonly realmId: string;
    readonly clientId: string;
    readonly userId: string;
    readonly identifier: string;
    readonly password: string;
    readonly normalization: PasswordNormalization;
  }): Promise<PasswordReplacement> {
    const account = this.directory.accounts.get(input.identifier);
    if (
      account === undefined ||
      account.userId !== input.userId ||
      account.password === null
    ) {
      return { kind: 'refused', reason: 'subject_mismatch' };
    }
    if (!account.enabled)
      return { kind: 'refused', reason: 'account_disabled' };
    this.replaced.push(Object.freeze({ ...input }));
    this.directory.accounts.set(input.identifier, {
      ...account,
      password: {
        disabled: false,
        hash: fakeHash(input.password),
        normalization: input.normalization,
      },
      requiredActions: (account.requiredActions ?? []).filter(
        (action) => action !== 'update_password'
      ),
    });
    return {
      kind: 'replaced',
      ...(this.endedBefore === undefined
        ? {}
        : { endedBefore: this.endedBefore }),
    };
  }
}

/**
 * The required actions' clear over a {@link FakeDirectory} (#700): it takes
 * the action off the account the directory holds, recording each call.
 */
export class FakeRequiredActions implements RequiredActionStore {
  private readonly directory: FakeDirectory;
  readonly cleared: Parameters<RequiredActionStore['clear']>[0][] = [];

  constructor(directory: FakeDirectory) {
    this.directory = directory;
  }

  async clear(
    input: Parameters<RequiredActionStore['clear']>[0]
  ): Promise<void> {
    this.cleared.push(Object.freeze({ ...input }));
    for (const [key, account] of this.directory.accounts) {
      if (account.userId !== input.userId) continue;
      this.directory.accounts.set(key, {
        ...account,
        requiredActions: (account.requiredActions ?? []).filter(
          (action) => action !== input.action
        ),
      });
    }
  }
}

/** One field of a {@link FakeProfiles}' schema: what the step carries, and who may edit it. */
export type FakeProfileField = AccountProfileForm['fields'][number] & {
  /** A field only an admin edits: never in the step, and refused by name. */
  readonly adminOnly?: true;
};

/**
 * The accounts' profile details over a schema and a map of values by user id
 * (#1506). `provided` is what an upstream provider sent, shown while the
 * account has no value of its own. A value is refused when it is longer than
 * its field's `max_length`. Each read and each accepted save is recorded.
 */
export class FakeProfiles implements AccountProfiles {
  public schema: readonly FakeProfileField[];
  readonly values = new Map<string, Record<string, string>>();
  readonly provided = new Map<string, Record<string, string>>();
  readonly reads: string[] = [];
  readonly saved: Parameters<AccountProfiles['save']>[0][] = [];
  /** Answers the next save in place of storing it. */
  outcome?: ProfileSaveOutcome;

  constructor(schema: readonly FakeProfileField[] = []) {
    this.schema = schema;
  }

  private editable(): AccountProfileForm['fields'] {
    return this.schema.filter((field) => field.adminOnly !== true);
  }

  async required(): Promise<boolean> {
    return this.editable().some((field) => field.required);
  }

  async read({
    userId,
  }: {
    readonly userId: string;
  }): Promise<AccountProfileForm> {
    this.reads.push(userId);
    const own = this.values.get(userId) ?? {};
    const fields = this.editable();
    return {
      fields,
      values: { ...this.provided.get(userId), ...own },
      incomplete: fields.some(
        (field) => field.required && own[field.name] === undefined
      ),
    };
  }

  async save(
    input: Parameters<AccountProfiles['save']>[0]
  ): Promise<ProfileSaveOutcome> {
    if (this.outcome !== undefined) return this.outcome;
    const next = { ...this.values.get(input.userId) };
    const rejected: {
      field: string;
      code: 'required' | 'unknown' | 'read_only' | 'too_long';
    }[] = [];
    for (const [name, value] of Object.entries(input.values)) {
      const field = this.schema.find((held) => held.name === name);
      if (field === undefined) rejected.push({ field: name, code: 'unknown' });
      else if (field.adminOnly === true)
        rejected.push({ field: name, code: 'read_only' });
      else if (value.length > (field.max_length ?? 255)) {
        rejected.push({ field: name, code: 'too_long' });
      } else if (value === '') delete next[name];
      else next[name] = value;
    }
    for (const field of this.editable()) {
      if (field.required && next[field.name] === undefined) {
        if (!rejected.some((held) => held.field === field.name)) {
          rejected.push({ field: field.name, code: 'required' });
        }
      }
    }
    if (rejected.length > 0) return { kind: 'rejected', rejected };
    this.values.set(input.userId, next);
    this.saved.push(Object.freeze({ ...input }));
    return { kind: 'saved' };
  }
}

/**
 * The default sign-in policy with `realm`'s members in place of its own, and
 * what the client sets: its MFA mode alone, or any of its members (#1511).
 */
export function signInPolicy(
  realm: Partial<RealmSignInPolicy> = {},
  client: MfaMode | Partial<ClientSignInPolicy> = {}
): SignInPolicy {
  return {
    realm: { ...DEFAULT_SIGN_IN_POLICY.realm, ...realm },
    client: {
      ...DEFAULT_SIGN_IN_POLICY.client,
      ...(typeof client === 'string' ? { mfa: client } : client),
    },
  };
}

/** A policy reader that returns `policy`, counting its reads. */
export class FakePolicy implements SignInPolicyReader {
  public policy: SignInPolicy;
  reads = 0;

  constructor(policy: SignInPolicy = signInPolicy()) {
    this.policy = policy;
  }

  async read(): Promise<SignInPolicy> {
    this.reads += 1;
    return this.policy;
  }
}

/** The identifier HMAC under a fixed test key. */
export const fakeIdentifierDigest: IdentifierDigest = async ({
  realmId,
  identifier,
}) =>
  createHmac('sha256', 'sign-in-engine-test-key')
    .update(`${realmId}\u0000${identifier}`)
    .digest('base64url');

/** The email code's HMAC under a fixed test key, as the plugin's digest computes it. */
export const fakeEmailCodeDigest: EmailCodeDigest = async ({
  realmId,
  salt,
  code,
}) =>
  createHmac('sha256', 'sign-in-engine-test-email-code-key')
    .update(`${realmId}\u0000${salt}\u0000${code}`)
    .digest('base64url');

/** One code a {@link FakeCodeSender} was handed. */
export type SentCode = Parameters<EmailCodeSender>[0];

/**
 * A capped sender that keeps every code it was handed, as the mailbox would,
 * and answers `outcome` (accepted by default).
 */
export class FakeCodeSender {
  readonly sent: SentCode[] = [];
  outcome: EmailCodeSendOutcome = { kind: 'accepted' };

  readonly send: EmailCodeSender = async (mail) => {
    this.sent.push(Object.freeze({ ...mail }));
    return this.outcome;
  };

  /** The last code mailed. */
  get last(): string {
    const mail = this.sent.at(-1);
    if (mail === undefined) throw new Error('fake sender: no code was sent');
    return mail.code;
  }
}

/**
 * An address verifier over a {@link FakeDirectory}: it marks the account the
 * identifier names verified when it is the user's and enabled, recording
 * each call. For an upstream provider's account (`upstream` set, #639) it
 * marks the user's account, whatever its key.
 */
export class FakeAddresses implements AddressVerifier {
  readonly directory: FakeDirectory;
  readonly calls: {
    readonly realmId: string;
    readonly userId: string;
    readonly identifier: string;
    readonly upstream?: string;
  }[] = [];

  constructor(directory: FakeDirectory) {
    this.directory = directory;
  }

  async markVerified(input: {
    readonly realmId: string;
    readonly userId: string;
    readonly identifier: string;
    readonly upstream?: string;
  }): Promise<AddressVerification> {
    this.calls.push(Object.freeze({ ...input }));
    if (input.upstream !== undefined) {
      const entry = [...this.directory.accounts].find(
        ([, held]) => held.userId === input.userId
      );
      if (entry === undefined)
        return { kind: 'refused', reason: 'subject_mismatch' };
      const [key, held] = entry;
      if (!held.enabled) return { kind: 'refused', reason: 'account_disabled' };
      this.directory.accounts.set(key, { ...held, verified: true });
      return { kind: 'verified' };
    }
    const account = this.directory.accounts.get(input.identifier);
    if (
      account === undefined ||
      account.userId !== input.userId ||
      account.password === null
    ) {
      return { kind: 'refused', reason: 'subject_mismatch' };
    }
    if (!account.enabled)
      return { kind: 'refused', reason: 'account_disabled' };
    this.directory.accounts.set(input.identifier, {
      ...account,
      verified: true,
      addressProved: true,
    });
    return { kind: 'verified' };
  }
}

/** An audit sink that keeps every record. */
export function recordingAudit(): {
  readonly records: SignInAuditRecord[];
  readonly sink: (record: SignInAuditRecord) => Promise<void>;
} {
  const records: SignInAuditRecord[] = [];
  return {
    records,
    sink: async (record) => {
      records.push(record);
    },
  };
}

/** A password-only account: enabled, verified, not an admin. */
export function passwordAccount(
  userId: string,
  password: string,
  overrides: Partial<FakeAccount> = {}
): FakeAccount {
  return {
    userId,
    enabled: true,
    verified: true,
    admin: false,
    password: { disabled: false, hash: fakeHash(password) },
    others: [],
    ...overrides,
  };
}

/**
 * Registration's ports over a {@link FakeDirectory} (#640): a gate that
 * answers `allows`, and a creation that adds a verified password account,
 * recording each call. An address the directory holds, or `conflict`, is a
 * unique-constraint race.
 */
export class FakeRegistrations implements AccountRegistrations {
  readonly directory: FakeDirectory;
  allows = true;
  conflict = false;
  readonly gates: { readonly realmId: string; readonly clientId: string }[] =
    [];
  readonly created: {
    readonly realmId: string;
    readonly clientId: string;
    readonly identifier: string;
    readonly password: string;
    readonly normalization: PasswordNormalization;
    readonly userId: string;
  }[] = [];

  constructor(directory: FakeDirectory) {
    this.directory = directory;
  }

  async allowed(input: {
    readonly realmId: string;
    readonly clientId: string;
  }): Promise<boolean> {
    this.gates.push(Object.freeze({ ...input }));
    return this.allows;
  }

  async create(input: {
    readonly realmId: string;
    readonly clientId: string;
    readonly identifier: string;
    readonly password: string;
    readonly normalization: PasswordNormalization;
    readonly userId?: string;
  }): Promise<AccountRegistration> {
    if (this.conflict || this.directory.accounts.has(input.identifier))
      return { kind: 'conflict' };
    const userId =
      input.userId ??
      `0199fa20-5e1a-7000-8000-${String(900 + this.created.length).padStart(12, '0')}`;
    this.created.push(Object.freeze({ ...input, userId }));
    this.directory.accounts.set(input.identifier, {
      userId,
      enabled: true,
      verified: true,
      admin: false,
      password: {
        disabled: false,
        hash: fakeHash(input.password),
        normalization: input.normalization,
      },
      others: [],
    });
    return { kind: 'created', userId };
  }

  /** The passkeys a registration by passkey (#655) binds to the account it creates. */
  passkeys?: { readonly passkeys: Map<string, MemoryPasskey> };
  readonly createdWithPasskey: {
    readonly realmId: string;
    readonly clientId: string;
    readonly credentialId: string;
    readonly userId: string;
  }[] = [];

  /**
   * Create an account with no address from a registration the memory
   * passkeys verified with no account named (#655): its passkey, held under
   * `passkey:<userId>` in the directory with no password.
   */
  async createWithPasskey(input: {
    readonly realmId: string;
    readonly clientId: string;
    readonly registration: string;
  }): Promise<AccountRegistration> {
    const held = JSON.parse(input.registration) as {
      id?: unknown;
      userId?: unknown;
      nickname?: unknown;
    };
    if (typeof held.id !== 'string' || held.userId !== undefined) {
      throw new Error('not the registration of a new account');
    }
    if (this.conflict || this.passkeys?.passkeys.has(held.id) === true)
      return { kind: 'conflict' };
    const count = this.created.length + this.createdWithPasskey.length;
    const userId = `0199fa20-5e1a-7000-8000-${String(900 + count).padStart(12, '0')}`;
    this.createdWithPasskey.push(
      Object.freeze({
        realmId: input.realmId,
        clientId: input.clientId,
        credentialId: held.id,
        userId,
      })
    );
    this.passkeys?.passkeys.set(held.id, {
      id: held.id,
      userId,
      disabled: false,
      ...(typeof held.nickname === 'string' ? { nickname: held.nickname } : {}),
    });
    this.directory.accounts.set(`passkey:${userId}`, {
      userId,
      enabled: true,
      verified: true,
      admin: false,
      password: null,
      others: [{ type: 'passkey', disabled: false }],
    });
    return { kind: 'created', userId };
  }
}

/**
 * The end of an unclaimed account over a {@link FakeDirectory} (#641): it
 * removes the account the address names while it is still unclaimed and
 * enabled, and names a successor; `keeps` keeps every account. Each call is
 * recorded.
 */
export class FakeUnclaimedAccounts implements UnclaimedAccounts {
  readonly directory: FakeDirectory;
  keeps = false;
  readonly ends: (UnclaimedAccountEnd & {
    readonly outcome: UnclaimedAccountOutcome;
  })[] = [];

  constructor(directory: FakeDirectory) {
    this.directory = directory;
  }

  async end(input: UnclaimedAccountEnd): Promise<UnclaimedAccountOutcome> {
    const account = this.directory.accounts.get(input.identifier);
    const outcome: UnclaimedAccountOutcome =
      this.keeps ||
      account === undefined ||
      account.userId !== input.userId ||
      account.unclaimed !== true ||
      !account.enabled
        ? { kind: 'kept' }
        : {
            kind: 'ended',
            successor: `0199fa20-5e1a-7000-8000-${String(800 + this.ends.length).padStart(12, '0')}`,
          };
    if (outcome.kind === 'ended')
      this.directory.accounts.delete(input.identifier);
    this.ends.push(Object.freeze({ ...input, outcome }));
    return outcome;
  }
}

/**
 * The reset's ports over a {@link FakeDirectory} (#642): a gate that answers
 * `allows`, and a write that replaces the password of the account the
 * address names when it is the user's and enabled, clearing its disabled
 * mark and its `update_password` action and verifying its address, and
 * advancing the user's epoch in `epochs` at `now()`. Each call is recorded.
 */
export class FakeResets implements AccountResets {
  readonly directory: FakeDirectory;
  readonly epochs?: FakeSessionEpochs;
  readonly now: () => number;
  allows = true;
  readonly gates: { readonly realmId: string; readonly clientId: string }[] =
    [];
  readonly resets: AccountReset[] = [];
  /** Each user's session epoch, as the resets advanced it. */
  readonly epochOf = new Map<string, number>();

  constructor(
    directory: FakeDirectory,
    epochs?: FakeSessionEpochs,
    now: () => number = Date.now
  ) {
    this.directory = directory;
    this.epochs = epochs;
    this.now = now;
  }

  async allowed(input: {
    readonly realmId: string;
    readonly clientId: string;
  }): Promise<boolean> {
    this.gates.push(Object.freeze({ ...input }));
    return this.allows;
  }

  async reset(input: AccountReset): Promise<AccountResetOutcome> {
    const account = this.directory.accounts.get(input.identifier);
    if (
      account === undefined ||
      account.userId !== input.userId ||
      account.password === null
    ) {
      return { kind: 'refused', reason: 'subject_mismatch' };
    }
    if (!account.enabled)
      return { kind: 'refused', reason: 'account_disabled' };
    this.resets.push(Object.freeze({ ...input }));
    this.directory.accounts.set(input.identifier, {
      ...account,
      verified: true,
      password: {
        disabled: false,
        hash: fakeHash(input.password),
        normalization: input.normalization,
      },
      requiredActions: (account.requiredActions ?? []).filter(
        (action) => action !== 'update_password'
      ),
    });
    this.epochs?.advance(input.userId, this.now());
    const epoch = (this.epochOf.get(input.userId) ?? 0) + 1;
    this.epochOf.set(input.userId, epoch);
    return { kind: 'reset', epoch };
  }
}

/** Session epochs in memory (#642): `notBefore` is the last advance, recording each read. */
export class FakeSessionEpochs implements SessionEpochReader {
  readonly reads: string[] = [];
  readonly advancedAt = new Map<string, number>();

  advance(userId: string, at: number): void {
    this.advancedAt.set(userId, at);
  }

  async notBefore(input: {
    readonly realmId: string;
    readonly userId: string;
  }): Promise<number | null> {
    this.reads.push(input.userId);
    return this.advancedAt.get(input.userId) ?? null;
  }
}
