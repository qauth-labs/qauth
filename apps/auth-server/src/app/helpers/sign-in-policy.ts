import type { RealmPolicyStoreOfRealms } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  DEFAULT_SIGN_IN_POLICY,
  type RealmSignInPolicy,
  type SignInMethod,
  type SignInPolicy,
  type SignInPolicyReader,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

/** The transaction a policy read may join. */
type PolicyTransaction = Parameters<RealmPolicyStoreOfRealms['get']>[1];

/**
 * Where the auth server reads a realm's sign-in policy: the sign-in engines
 * on every round (`read`), and the steps no engine runs (`ofRealm`): a wallet
 * sign-in, an upstream provider's callback, the set-up links and the step-up
 * gates.
 */
export interface ServerSignInPolicyReader extends SignInPolicyReader {
  /** The realm's own policy, read now, in `tx` when one is given. */
  ofRealm(realmId: string, tx?: PolicyTransaction): Promise<RealmSignInPolicy>;
}

/**
 * TEST SUPPORT: the MFA modes a suite sets in place of the realm's
 * `signIn.mfa` and of the client's own, which no client stores yet.
 */
export interface MfaPolicySource {
  read(input: { readonly realmId: string; readonly clientId: string }): Promise<{
    readonly realm: RealmSignInPolicy['mfa'];
    readonly client: SignInPolicy['client']['mfa'];
  }>;
}

/**
 * The realm's sign-in policy (ADR-020 §2 B, ADR-017 Decision 4; #696,
 * #1504): its whole `signIn` group, read from the realm row every time, never
 * from the transaction or a cache, so a change an admin saves reaches the
 * next round of every live transaction, on every node.
 *
 * The client's own policy is `off` until a client can hold one (the client
 * screens, ADM-15 and ADM-16): the engine applies the stricter of the two,
 * so the realm's alone decides.
 *
 * A realm the store cannot find, or a read that fails, throws: the engine
 * refuses the round, as for a store outage (ADR-017 Decision 7), and never
 * reads a missing policy as one that allows everything.
 */
export function realmSignInPolicyReader(sources: {
  readonly policyStore: Pick<RealmPolicyStoreOfRealms, 'get'>;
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
  return Object.freeze({
    ofRealm,
    async read({
      realmId,
      clientId,
    }: {
      readonly realmId: string;
      readonly clientId: string;
    }): Promise<SignInPolicy> {
      const [realm, mfa] = await Promise.all([
        ofRealm(realmId),
        sources.mfa?.read({ realmId, clientId }),
      ]);
      return Object.freeze({
        realm: mfa === undefined ? realm : { ...realm, mfa: mfa.realm },
        client: { mfa: mfa?.client ?? 'off' },
      });
    },
  });
}

/** The defaults, for a test's bare instance: `app.ts` always decorates the server with a reader. */
const DEFAULT_READER: ServerSignInPolicyReader = Object.freeze({
  read: async () => DEFAULT_SIGN_IN_POLICY,
  ofRealm: async () => DEFAULT_SIGN_IN_POLICY.realm,
});

/** The server's sign-in policy reader (`fastify.signInPolicy`). */
export function signInPolicyReaderOf(
  fastify: Pick<FastifyInstance, 'signInPolicy'>
): ServerSignInPolicyReader {
  return fastify.signInPolicy ?? DEFAULT_READER;
}

/**
 * Whether the realm allows `method` now (`signIn.methods`, #1504), for the
 * places no engine round decides. A read that fails throws.
 */
export async function signInMethodAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy'>,
  realmId: string,
  method: SignInMethod,
  tx?: PolicyTransaction
): Promise<boolean> {
  return (await signInPolicyReaderOf(fastify).ofRealm(realmId, tx)).methods.includes(method);
}

/**
 * Whether the realm signs people in with passkeys: the server does
 * (`WEBAUTHN_ENABLED`) and the realm allows them (#1504). What every place
 * that would bind one asks first. A server that has them off reads no policy.
 */
export async function passkeysAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy' | 'passkeySignIn'>,
  realmId: string,
  tx?: PolicyTransaction
): Promise<boolean> {
  return (
    fastify.passkeySignIn === true && (await signInMethodAllowed(fastify, realmId, 'passkey', tx))
  );
}

/**
 * Whether the realm allows a first factor the sign-in engine asks for: a
 * password, or a passkey on a server that signs in with them. Where it allows
 * neither, only an upstream provider or a wallet signs anyone in (#1504).
 */
export async function firstFactorAllowed(
  fastify: Pick<FastifyInstance, 'signInPolicy' | 'passkeySignIn'>,
  realmId: string
): Promise<boolean> {
  const { methods } = await signInPolicyReaderOf(fastify).ofRealm(realmId);
  return (
    methods.includes('password') || (fastify.passkeySignIn === true && methods.includes('passkey'))
  );
}

/**
 * How long a sign-in counts as fresh for a step-up in the realm, in
 * milliseconds (`signIn.stepUp.freshSignInSeconds`, #1504; ADR-007 §2).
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
  realmId: string
): Promise<number> {
  return (await signInPolicyReaderOf(fastify).ofRealm(realmId)).stepUp.freshSignInSeconds * 1000;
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
  const policy = await signInPolicyReaderOf(fastify).read({
    realmId: input.realmId,
    clientId: input.clientId,
  });
  const modes = [policy.realm.mfa, policy.client.mfa];
  if (modes.includes('required')) return true;
  if (!modes.includes('required_for_admins')) return false;
  return (await fastify.repositories.adminGrants.listLive(input.realmId, input.userId)).length > 0;
}
