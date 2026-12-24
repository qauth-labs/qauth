import {
  CLIENT_SIGN_IN_POLICY_SCHEMA,
  type ClientSignInPolicy,
  NO_CLIENT_SIGN_IN_POLICY,
  type RealmPolicyStoreOfRealms,
} from '@qauth-labs/fastify-plugin-realm-policy';
import {
  DEFAULT_SIGN_IN_POLICY,
  effectiveSignInPolicy,
  type RealmSignInPolicy,
  type SignInMethod,
  type SignInPolicy,
  type SignInPolicyReader,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import type { AccountRequest, InteractionRecord, InteractionRequest } from './interaction-record';

/** The transaction a policy read may join. */
type PolicyTransaction = Parameters<RealmPolicyStoreOfRealms['get']>[1];

/**
 * Whose sign-in a policy is asked about: one in the realm, named by its id,
 * or one to a client of it, whose own policy then counts too (#1511). A
 * `clientId` left out asks about the realm alone.
 */
export type SignInScope =
  | string
  | { readonly realmId: string; readonly clientId?: string | undefined };

/**
 * Where the auth server reads the sign-in policy: the sign-in engines on
 * every round (`read`), and the steps no engine runs: what stands in the realm
 * alone (`ofRealm`), such as the set-up links, and what is for a client
 * (`ofScope`), such as a wallet sign-in, an upstream provider's callback and
 * the step-up gates.
 */
export interface ServerSignInPolicyReader extends SignInPolicyReader {
  /** The stricter of the realm's policy and, for a client's sign-in, the client's (#1511). */
  ofScope(scope: SignInScope, tx?: PolicyTransaction): Promise<RealmSignInPolicy>;
  /** The realm's own policy, read now, in `tx` when one is given. */
  ofRealm(realmId: string, tx?: PolicyTransaction): Promise<RealmSignInPolicy>;
}

/**
 * TEST SUPPORT: the MFA modes a suite sets in place of the realm's
 * `signIn.mfa` and of the client's own.
 */
export interface MfaPolicySource {
  read(input: { readonly realmId: string; readonly clientId: string }): Promise<{
    readonly realm: RealmSignInPolicy['mfa'];
    readonly client: SignInPolicy['client']['mfa'];
  }>;
}

/**
 * The client's own sign-in policy, as its row holds it (#1511); one that sets
 * nothing when the row holds none.
 *
 * @throws when the stored value is no policy: the caller refuses the sign-in,
 *   and never reads a policy it cannot read as one that asks for nothing
 */
export function signInPolicyOfClient(client: {
  readonly signInPolicy: unknown;
}): ClientSignInPolicy {
  const stored = client.signInPolicy ?? null;
  return stored === null ? NO_CLIENT_SIGN_IN_POLICY : CLIENT_SIGN_IN_POLICY_SCHEMA.parse(stored);
}

/**
 * The realm's sign-in policy (ADR-020 §2 B, ADR-017 Decision 4; #696,
 * #1504), its whole `signIn` group, and the client's own (#1511): both read
 * from their rows every time, never from the transaction or a cache, so a
 * change an admin saves reaches the next round of every live transaction, on
 * every node.
 *
 * A client id the realm has no client of sets nothing of its own: the
 * account's pages and a mailed pass run rounds under an id no client can
 * hold, and a client deleted meanwhile is refused when its request is decided.
 *
 * A realm the store cannot find, a client policy that is none, or a read that
 * fails, throws: the engine refuses the round, as for a store outage (ADR-017
 * Decision 7), and never reads a missing policy as one that allows everything.
 */
export function realmSignInPolicyReader(sources: {
  readonly policyStore: Pick<RealmPolicyStoreOfRealms, 'get'>;
  readonly clients: Pick<FastifyInstance['repositories']['oauthClients'], 'findByClientId'>;
  readonly mfa?: MfaPolicySource;
}): ServerSignInPolicyReader {
  const ofRealm = async (realmId: string, tx?: PolicyTransaction): Promise<RealmSignInPolicy> => {
    const snapshot = await (tx === undefined
      ? sources.policyStore.get(realmId)
      : sources.policyStore.get(realmId, tx));
    if (snapshot === undefined) {
      throw new Error('the realm of the sign-in has no policies to read');
    }
    return snapshot.policies.signIn;
  };
  const read = async (
    { realmId, clientId }: { readonly realmId: string; readonly clientId: string },
    tx?: PolicyTransaction
  ): Promise<SignInPolicy> => {
    const [realm, row, mfa] = await Promise.all([
      ofRealm(realmId, tx),
      tx === undefined
        ? sources.clients.findByClientId(realmId, clientId)
        : sources.clients.findByClientId(realmId, clientId, tx),
      sources.mfa?.read({ realmId, clientId }),
    ]);
    const client = row === undefined ? NO_CLIENT_SIGN_IN_POLICY : signInPolicyOfClient(row);
    return Object.freeze({
      realm: mfa === undefined ? realm : { ...realm, mfa: mfa.realm },
      client: mfa === undefined ? client : { ...client, mfa: mfa.client },
    });
  };
  return Object.freeze({
    ofRealm,
    ofScope: scopedReader(ofRealm, read),
    read: (input: { readonly realmId: string; readonly clientId: string }) => read(input),
  });
}

/** {@link ServerSignInPolicyReader.ofScope} over the two reads a reader makes. */
export function scopedReader(
  ofRealm: ServerSignInPolicyReader['ofRealm'],
  read: (
    input: { readonly realmId: string; readonly clientId: string },
    tx?: PolicyTransaction
  ) => Promise<SignInPolicy>
): ServerSignInPolicyReader['ofScope'] {
  return async (scope, tx) => {
    const { realmId, clientId } = typeof scope === 'string' ? { realmId: scope } : scope;
    if (clientId === undefined) return ofRealm(realmId, tx);
    return effectiveSignInPolicy(await read({ realmId, clientId }, tx));
  };
}

/** The defaults, for a test's bare instance: `app.ts` always decorates the server with a reader. */
const DEFAULT_READER: ServerSignInPolicyReader = Object.freeze({
  read: async () => DEFAULT_SIGN_IN_POLICY,
  ofRealm: async () => DEFAULT_SIGN_IN_POLICY.realm,
  ofScope: async () => DEFAULT_SIGN_IN_POLICY.realm,
});

/** The server's sign-in policy reader (`fastify.signInPolicy`). */
export function signInPolicyReaderOf(
  fastify: Pick<FastifyInstance, 'signInPolicy'>
): ServerSignInPolicyReader {
  return fastify.signInPolicy ?? DEFAULT_READER;
}

/**
 * The client an interaction signs the person in to (#1511), whose own policy
 * the sign-in must meet: the one of its authorization request, or of the
 * device code entry an account sign-in carries (#660). `undefined` for every
 * other interaction, which only the realm's policy decides.
 */
export function signInClientOf(
  state: Pick<InteractionRecord, 'purpose' | 'request'>
): string | undefined {
  switch (state.purpose) {
    case 'authorization':
      return (state.request as InteractionRequest).client_id;
    case 'account':
      return (state.request as AccountRequest).device?.clientId;
    default:
      return undefined;
  }
}

/**
 * Whether `method` signs people in now (`signIn.methods`, #1504), in the
 * realm or, in a client's scope, to that client too (#1511): for the places
 * no engine round decides. A read that fails throws.
 */
export async function signInMethodAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy'>,
  scope: SignInScope,
  method: SignInMethod,
  tx?: PolicyTransaction
): Promise<boolean> {
  return (await signInPolicyReaderOf(fastify).ofScope(scope, tx)).methods.includes(method);
}

/**
 * Whether a wallet signs people in now, as {@link signInMethodAllowed}, for
 * the client of `scope` when it names one. A wallet proves no second factor
 * this server can name (its sign-in carries no `amr`), so a client that asks
 * MFA of everyone (#1511) takes none: the session it made would not meet the
 * client's policy, and the person would be sent to sign in again.
 */
export async function walletSignInAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy'>,
  scope: SignInScope
): Promise<boolean> {
  const reader = signInPolicyReaderOf(fastify);
  if (typeof scope === 'string' || scope.clientId === undefined) {
    return signInMethodAllowed(fastify, scope, 'wallet');
  }
  const { realmId, clientId } = scope;
  const policy = await reader.read({ realmId, clientId });
  return (
    policy.client.mfa !== 'required' && effectiveSignInPolicy(policy).methods.includes('wallet')
  );
}

/**
 * Whether passkeys sign people in: the server signs in with them
 * (`WEBAUTHN_ENABLED`) and the policy of `scope` allows them (#1504). What
 * every place that would bind one asks first. A server that has them off
 * reads no policy.
 */
export async function passkeysAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy' | 'passkeySignIn'>,
  scope: SignInScope,
  tx?: PolicyTransaction
): Promise<boolean> {
  return (
    fastify.passkeySignIn === true && (await signInMethodAllowed(fastify, scope, 'passkey', tx))
  );
}

/**
 * Whether the policy of `scope` allows a first factor the sign-in engine asks
 * for: a password, or a passkey on a server that signs in with them. Where it
 * allows neither, only an upstream provider or a wallet signs anyone in
 * (#1504).
 */
export async function firstFactorAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy' | 'passkeySignIn'>,
  scope: SignInScope
): Promise<boolean> {
  const { methods } = await signInPolicyReaderOf(fastify).ofScope(scope);
  return (
    methods.includes('password') || (fastify.passkeySignIn === true && methods.includes('passkey'))
  );
}

/**
 * How long a sign-in counts as fresh for a step-up, in milliseconds
 * (`signIn.stepUp.freshSignInSeconds`, #1504; ADR-007 §2): the realm's
 * window, or the client's own when it is shorter (#1511).
 *
 * When a request asks for a fresh sign-in (`prompt=login`, a dangerous scope,
 * or a client that forces one), one made within this window is accepted. That
 * ends the login → authorize → login loop once the person signed in again,
 * and bounds how long one sign-in stays good for a dangerous grant.
 *
 * Any sign-in within the window counts, an unrelated one a moment earlier
 * included: the window is a usability relaxation of the gate, not a promise
 * of a prompt. A relying party that needs an exact age sends `max_age`, which
 * is held to its own value and never widened by this window.
 */
export async function stepUpWindowMs(
  fastify: Pick<FastifyInstance, 'signInPolicy'>,
  scope: SignInScope
): Promise<number> {
  return (await signInPolicyReaderOf(fastify).ofScope(scope)).stepUp.freshSignInSeconds * 1000;
}

/** Whether `mode` asks a second factor of the account: `required_for_admins` of one with a live admin grant. */
async function asksSecondFactor(
  fastify: Pick<FastifyInstance, 'repositories'>,
  mode: RealmSignInPolicy['mfa'],
  account: { readonly realmId: string; readonly userId: string }
): Promise<boolean> {
  if (mode === 'required') return true;
  if (mode !== 'required_for_admins') return false;
  return (
    (await fastify.repositories.adminGrants.listLive(account.realmId, account.userId)).length > 0
  );
}

/**
 * Whether the MFA policy the engines read asks a second factor of the
 * account, as the engine decides it (`secondFactorRequired`): `required`, or
 * `required_for_admins` for an account that holds a live admin grant in the
 * realm, for the stricter of the realm's and the client's policy. A read that
 * fails throws.
 */
export async function secondFactorRequiredOf(
  fastify: FastifyInstance,
  input: { readonly realmId: string; readonly userId: string; readonly clientId: string }
): Promise<boolean> {
  const { mfa } = await signInPolicyReaderOf(fastify).ofScope({
    realmId: input.realmId,
    clientId: input.clientId,
  });
  return asksSecondFactor(fastify, mfa, input);
}

/** What a browser session proved, as {@link unmetClientSignInPolicy} reads it. */
export interface ProvedSignIn {
  readonly realmId: string;
  readonly userId: string;
  /** Absent for a user an interaction just registered or reset, whom no sign-in authenticated. */
  readonly sid?: string;
  readonly amr?: readonly string[];
  readonly upstream?: string | null;
}

/**
 * Why a sign-in does not meet a client's own policy: the reason its
 * `step_up.required` event carries.
 */
export type UnmetClientPolicy = 'client_method_not_allowed' | 'client_mfa_required';

/**
 * The sign-in methods a browser session proved. A sign-in that proved none
 * this server can name is a wallet's, unless it took a recovery code alone:
 * that one bound a new passkey in place of the lost one (#655), which its
 * `amr` does not say and its row does.
 */
async function provedMethods(
  fastify: Pick<FastifyInstance, 'repositories'>,
  session: ProvedSignIn & { readonly sid: string }
): Promise<SignInMethod[]> {
  const amr = session.amr ?? [];
  const methods: SignInMethod[] = [
    ...(amr.includes('pwd') ? (['password'] as const) : []),
    ...(amr.includes('pop') ? (['passkey'] as const) : []),
    ...((session.upstream ?? null) === null ? [] : (['upstream'] as const)),
  ];
  if (methods.length > 0) return methods;
  const row = await fastify.repositories.sessions.findById(session.realmId, session.sid);
  return row?.recoveryCodeUsed === true ? ['passkey'] : ['wallet'];
}

/**
 * Whether a browser session meets the client's own sign-in policy (#1511), or
 * why it does not. The engine holds a sign-in to that policy while it runs; a
 * session made for another client, or for the account's pages, was held to
 * another one, so the request it would answer asks this first, wherever a
 * code or a device approval is given on it.
 *
 * - `methods`: one of the methods it proved is one the client allows.
 * - `mfa`: its `amr` carries `mfa`, where the client asks it of the account.
 *
 * Only what the client sets of its own is read: a change of the realm's
 * policy reaches the next sign-in and leaves live sessions, as before. A user
 * an interaction just registered or reset has proved no method, and only a
 * client that asks for MFA sends them to a sign-in.
 *
 * @throws when the client's stored policy cannot be read
 */
export async function unmetClientSignInPolicy(
  fastify: Pick<FastifyInstance, 'repositories'>,
  client: { readonly signInPolicy: unknown },
  subject: ProvedSignIn
): Promise<UnmetClientPolicy | null> {
  const { methods, mfa } = signInPolicyOfClient(client);
  const { sid } = subject;
  if (methods !== null && sid !== undefined) {
    const proved = await provedMethods(fastify, { ...subject, sid });
    if (!proved.some((method) => methods.includes(method))) return 'client_method_not_allowed';
  }
  if (
    mfa !== null &&
    subject.amr?.includes('mfa') !== true &&
    (await asksSecondFactor(fastify, mfa, subject))
  ) {
    return 'client_mfa_required';
  }
  return null;
}
