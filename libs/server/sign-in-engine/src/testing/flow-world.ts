import {
  STEP_NAMES,
  STEP_URNS,
  type StepName,
} from '@qauth-labs/server-step-grammar';
import type {
  WalkEvent,
  WalkPath,
  WalkPlan,
} from '@qauth-labs/shared-testing/flow-walk';

import type { BotChallengeProvider } from '../lib/bot-challenge';
import {
  createSignInEngine,
  type SignInEngine,
  type SignInEngineDependencies,
} from '../lib/engine';
import type {
  CredentialLimitVerdict,
  LimitVerdict,
  RequestVerdict,
} from '../lib/hooks';
import type {
  BoundFactor,
  Clock,
  LadderCounter,
  UpstreamProviderEntry,
} from '../lib/ports';
import type {
  RoundAnswer,
  RoundContext,
  RoundResult,
  UpstreamProof,
} from '../lib/round';
import { createCaptchaStep } from '../lib/steps/captcha';
import type { SignInTransaction } from '../lib/transaction';
import {
  type FakeAccount,
  FakeAddresses,
  FakeBreachList,
  FakeCodeSender,
  FakeDirectory,
  fakeEmailCodeDigest,
  fakeIdentifierDigest,
  FakePasswords,
  FakePasswordUpdates,
  FakePolicy,
  FakeProfiles,
  FakeRegistrations,
  FakeRequiredActions,
  FakeResets,
  FakeUnclaimedAccounts,
  passwordAccount,
  recordingAudit,
} from './fakes';
import { createMemoryLadder } from './memory-ladder';
import {
  createMemoryPasskeys,
  fakeAssertion,
  fakeRegistration,
} from './memory-passkeys';
import { createMemoryRecoveryCodes } from './memory-recovery-codes';
import { createMemoryTotp } from './memory-totp';

/**
 * TEST SUPPORT — the engine with every port over memory, and what plays a walk of a flow graph on it:
 * the walks of `core.sign-in`, `core.sign-up`, `core.password-reset`, `core.account-verification`,
 * `core.profile-completion`, `core.passkey-sign-up`, `core.passkey` and `core.totp` share it.
 */

export const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
export const CLIENT = 'web-client';
export const USER = '0199fa20-5e1a-7000-8000-000000000001';
export const PASSWORD = 'a quiet violet tram crosses nine rivers';
export const NEW_PASSWORD = 'seven copper kettles hum under the bridge';
/** A new password on the realm's breach list. */
export const LISTED_PASSWORD = 'eleven paper lanterns drift past the harbour';
export const IDENTIFIER = 'alice@example.com';
export const OTHER_IDENTIFIER = 'mallory@example.com';
export const PASSKEY = 'credential-held';
export const NEW_PASSKEY = 'credential-new';
export const PROVIDER: UpstreamProviderEntry = {
  provider: 'oidc_corp',
  name: 'Example Corp',
};
export const MINUTE = 60_000;
const T0 = 1_800_000_000_000;

/** The FiPA endpoint has none of these: `served` without them is a transport that is not the hosted pages. */
export const servedWithout = (
  ...steps: readonly StepName[]
): readonly StepName[] => STEP_NAMES.filter((step) => !steps.includes(step));

function manualClock(): Clock & { advance(ms: number): void } {
  let now = T0;
  return {
    now: () => now,
    sleep: async (ms) => {
      now += ms;
    },
    advance: (ms) => {
      now += ms;
    },
  };
}

/** The limiters, each of whose answers a test sets. */
export class FakeLimits {
  roundVerdict: LimitVerdict = { kind: 'continue' };
  startVerdict: LimitVerdict = { kind: 'continue' };
  /** The wait of a delay or a hard limit, when one holds a credential round. */
  heldFor: number | undefined;
  readonly settled: string[] = [];

  async round(): Promise<LimitVerdict> {
    return this.roundVerdict;
  }

  async reserve(): Promise<CredentialLimitVerdict> {
    if (this.heldFor !== undefined)
      return { kind: 'throttled', retryAfterSeconds: this.heldFor };
    return {
      kind: 'reserved',
      settle: async (outcome) => {
        this.settled.push(outcome);
      },
    };
  }

  async reserveRegistrationStart(): Promise<LimitVerdict> {
    return this.startVerdict;
  }
}

/** A bot challenge a token `solved` answers. */
class FakeChallenge implements BotChallengeProvider {
  async params() {
    return {
      provider: 'hosted' as const,
      name: 'turnstile',
      site_key: '0x4AAAAAAA',
    };
  }

  async verify({ token }: { readonly token: string }) {
    return token === 'solved';
  }
}

/** The engine, its ports and one person's rounds on it. */
export function flowWorld(
  accounts: Readonly<Record<string, FakeAccount>> = {}
) {
  const clock = manualClock();
  const directory = new FakeDirectory(new Map(Object.entries(accounts)));
  /** Adds a factor to the account `userId`, as the binding's own write does. */
  const bound = (userId: string, factor: BoundFactor) => {
    for (const [key, account] of directory.accounts) {
      if (account.userId !== userId) continue;
      const others = account.others.filter((held) => held.type !== factor.type);
      directory.accounts.set(key, { ...account, others: [...others, factor] });
    }
  };
  const passkeys = createMemoryPasskeys([
    { id: PASSKEY, userId: USER, disabled: false },
  ]);
  passkeys.onBind = ({ userId }) =>
    bound(userId, { type: 'passkey', disabled: false });
  // The optional offer after a sign-in is `core.passkey`'s.
  passkeys.offerAfterSignIn = async () => false;
  const totp = createMemoryTotp(clock);
  const codes = createMemoryRecoveryCodes(clock.now, {
    findable: ({ userId }) =>
      [...directory.accounts.values()].some(
        (account) => account.userId === userId && account.password === null
      ),
  });
  const addresses = new FakeAddresses(directory);
  const registrations = Object.assign(new FakeRegistrations(directory), {
    challenge: false,
    async challengeRequired(): Promise<boolean> {
      return this.challenge;
    },
  });
  registrations.passkeys = passkeys;
  const policy = new FakePolicy();
  const ladder = createMemoryLadder(clock.now);
  const limits = new FakeLimits();
  const challenge = new FakeChallenge();
  const audit = recordingAudit();
  const settings = {
    mailReaches: true,
    challengeDue: false,
    request: { kind: 'continue' } as RequestVerdict,
    providers: [] as readonly UpstreamProviderEntry[],
  };
  const ports = {
    accounts: directory,
    passwords: new FakePasswords(),
    policy,
    emailCodes: {
      digest: fakeEmailCodeDigest,
      addresses,
      deliverable: async () => settings.mailReaches,
    },
    breachCheck: new FakeBreachList(new Set([LISTED_PASSWORD])),
    passwordUpdates: new FakePasswordUpdates(directory),
    requiredActions: new FakeRequiredActions(directory),
    profiles: new FakeProfiles(),
    registrations,
    resets: new FakeResets(directory, undefined, clock.now),
    unclaimedAccounts: new FakeUnclaimedAccounts(directory),
    passwordRehash: { passwordProved: async (): Promise<void> => undefined },
    recoveryCodes: codes,
    passkeys,
    totp,
    upstream: { offered: async () => settings.providers },
  } satisfies Partial<SignInEngineDependencies>;
  const sender = new FakeCodeSender();
  const reported: string[] = [];

  const world = {
    ...ports,
    clock,
    directory,
    codes,
    addresses,
    ladder,
    limits,
    challenge,
    settings,
    sender,
    /** What the engine reported of a store that failed. */
    reported,
    records: audit.records,
    /** What the transport hands every round. */
    context: {
      realm: { id: REALM },
      client: { id: CLIENT },
      audit: audit.sink,
      sendCode: sender.send,
      startUpstream: async () => ({
        kind: 'started' as const,
        redirectTo: 'https://idp.example.com/authorize?state=s',
      }),
      switchFlows: true,
    } as RoundContext,
    last: undefined as RoundResult | undefined,
    requireVerified: true,
    /** The account the address names. */
    get account(): FakeAccount {
      const account = directory.accounts.get(IDENTIFIER);
      if (account === undefined)
        throw new Error('no account holds the address');
      return account;
    },
    change(changes: Partial<FakeAccount>): void {
      directory.accounts.set(IDENTIFIER, { ...world.account, ...changes });
    },
    /** The engine, over the ports as they are now. */
    engine(): SignInEngine {
      return createSignInEngine({
        ...ports,
        identifierDigest: fakeIdentifierDigest,
        requireVerifiedAccount: world.requireVerified,
        steps: [createCaptchaStep(challenge)],
        clock,
        onUnavailable: (error) => reported.push(error.port),
        hooks: {
          ladder,
          limits,
          request: async () => settings.request,
          botChallenge: async () => ({
            kind: settings.challengeDue ? 'due' : 'not_due',
          }),
        },
      });
    },
    /** The transaction the last round kept. */
    held(): SignInTransaction | null {
      const held = world.last === undefined ? null : world.last.transaction;
      if (world.last !== undefined && held === null)
        throw new Error('the transaction is over');
      return held;
    },
    /** One round, on that transaction. */
    async round(answer: RoundAnswer | null): Promise<RoundResult> {
      world.last = await world
        .engine()
        .advance(world.held(), answer, world.context);
      return world.last;
    },
    /** The round of an upstream provider's callback. */
    async callback(proof: UpstreamProof): Promise<RoundResult> {
      world.last = await world
        .engine()
        .completeUpstream(world.held(), proof, world.context);
      return world.last;
    },
    /**
     * Counts wrong answers on the address's ladder, or the account's for its recovery codes and its TOTP,
     * until its wait holds for minutes.
     */
    async lockOut(factor: LadderCounter): Promise<void> {
      const subject =
        factor === 'recovery_code' || factor === 'totp'
          ? { userId: USER }
          : {
              identifierHmac: await fakeIdentifierDigest({
                realmId: REALM,
                identifier: IDENTIFIER,
              }),
            };
      for (;;) {
        const reserved = await ladder.reserve({
          realmId: REALM,
          ...subject,
          factor,
        });
        if (reserved.kind === 'reserved') await reserved.settle('failure');
        else if (reserved.retryAfterSeconds > 120) return;
        else clock.advance(reserved.retryAfterSeconds * 1000);
      }
    },
  };
  return world;
}
export type FlowWorld = ReturnType<typeof flowWorld>;

export const answer = (
  step: StepName,
  fields: Record<string, unknown>
): RoundAnswer => ({
  step: STEP_URNS[step],
  fields,
});

/** The params of `step` as the last round offered it. */
export function offeredParams({ last }: FlowWorld, step: StepName): unknown {
  if (last?.kind !== 'step') throw new Error(`a ${last?.kind}, not a step`);
  const offered = [last.offer.current, ...last.offer.alternatives].find(
    (entry) => entry.step === step
  );
  if (offered === undefined) throw new Error(`${step} was not offered`);
  return offered.params;
}

/** The step the last round asks for. */
export function currentStep({ last }: FlowWorld): StepName {
  if (last?.kind !== 'step') throw new Error(`a ${last?.kind}, not a step`);
  return last.offer.current.step;
}

export const assertion = (world: FlowWorld, credential: string): RoundAnswer =>
  answer('webauthn_get', {
    webauthn_response: fakeAssertion(
      credential,
      offeredParams(world, 'webauthn_get')
    ),
  });

export const creation = (
  world: FlowWorld,
  credential: string,
  userVerified = true
): RoundAnswer =>
  answer('webauthn_create', {
    webauthn_response: fakeRegistration(
      credential,
      offeredParams(world, 'webauthn_create'),
      {
        userVerified,
      }
    ),
  });

/** A code that is not the last one mailed. */
export function wrongCode({ sender }: FlowWorld): string {
  const { last } = sender;
  return `${last.startsWith('1') ? '2' : '1'}${last.slice(1)}`;
}

/** A verified account with the test's password. */
export const account = (changes: Partial<FakeAccount> = {}): FakeAccount =>
  passwordAccount(USER, PASSWORD, changes);

type Played = RoundAnswer | null | void;

/** What a person does at an event of the graph: a round's answer, or something that happens beside it. */
export type Play = (world: FlowWorld) => Played | Promise<Played>;

const nameOf = (event: WalkEvent): string =>
  typeof event === 'string' ? event : event.event;

export interface PlayOptions {
  /** The round before the first event, in a flow that starts inside one. */
  readonly first?: Play;
  /** Brings about what an event of the walk changes by chance (`then`), before its round. */
  readonly changed?: (world: FlowWorld, then: Given) => void | Promise<void>;
  /**
   * What happens beside the rounds, right before one: the round whose calls the first `FAIL.*` of the
   * walk belongs to, or the last one.
   */
  readonly meanwhile?: ((world: FlowWorld) => void) | undefined;
}

/**
 * Plays a walk: a round for each event `plays` names, in order. `DONE` and `FAIL.*` are what the
 * engine's own calls answer inside a round, so nobody plays them. A play that answers `undefined` ran
 * its round itself.
 */
export async function play(
  world: FlowWorld,
  plan: Pick<WalkPlan, 'events'>,
  plays: Readonly<Record<string, Play>>,
  { first, changed, meanwhile }: PlayOptions = {}
): Promise<RoundResult> {
  const names = plan.events.map(nameOf);
  const failure = names.findIndex((name) => name.startsWith('FAIL.'));
  const rounds: {
    readonly at: number;
    readonly run: Play;
    readonly then?: Given;
  }[] = [];
  if (first !== undefined) rounds.push({ at: -1, run: first });
  for (const [at, event] of plan.events.entries()) {
    const name = nameOf(event);
    if (name === 'DONE' || name.startsWith('FAIL.')) continue;
    const run = plays[name];
    if (run === undefined) throw new Error(`nobody plays ${name}`);
    rounds.push({
      at,
      run,
      ...(typeof event === 'string' ? {} : { then: event.then }),
    });
  }
  const beside =
    failure < 0
      ? rounds.at(-1)
      : rounds.filter(({ at }) => at < failure).at(-1);
  for (const round of rounds) {
    if (round.then !== undefined) await changed?.(world, round.then);
    if (round === beside) meanwhile?.(world);
    const sent = await round.run(world);
    if (sent !== undefined) await world.round(sent);
  }
  if (world.last === undefined) throw new Error('no round was played');
  return world.last;
}

export type Given = WalkPath['given'];

/** Makes `change` happen right before the next call of `method`, as another request of the person would. */
export function beforeNext<T extends object>(
  owner: T,
  method: keyof T & string,
  change: () => void
): void {
  const original = owner[method] as (...args: unknown[]) => unknown;
  const own = Object.getOwnPropertyDescriptor(owner, method);
  Object.defineProperty(owner, method, {
    configurable: true,
    writable: true,
    value: (...args: unknown[]) => {
      if (own === undefined) delete owner[method];
      else Object.defineProperty(owner, method, own);
      change();
      return original.apply(owner, args);
    },
  });
}

/** Takes the store behind `method` away for one call: its next one, or the one after `skip` more. */
export function failNext<T extends object>(
  owner: T,
  method: keyof T & string,
  skip = 0
): void {
  beforeNext(owner, method, () => {
    if (skip === 0) throw new Error('the store is down');
    failNext(owner, method, skip - 1);
  });
}

/** A set of recovery codes the account `USER` saved. */
export async function savedCodes({
  codes,
}: FlowWorld): Promise<readonly string[]> {
  const account = { realmId: REALM, userId: USER };
  const { codes: set, setId } = await codes.replace(account);
  await codes.confirm({ ...account, setId });
  return set;
}

/** What a walk of a table of walks says beside its plan. */
export interface FlowWalk {
  readonly given?: Given;
  readonly events: readonly WalkEvent[];
  readonly ends: string;
  readonly meanwhile?: (world: FlowWorld) => void;
  /** The reason of the last audit record. */
  readonly reason?: string;
  readonly check?: (world: FlowWorld) => void;
}
