import type { SignInMethod } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import {
  asksSecondFactor,
  signInPolicyOfClient,
  signInPolicyReaderOf,
} from './sign-in-policy';

/**
 * THE CLIENT'S OWN SIGN-IN POLICY AND A LIVE SESSION (#1511): whether what a
 * browser session proved meets the policy of the client it is about to
 * answer. Apart from `./sign-in-policy.ts`, which every route that names a
 * sign-in method imports, since it reads the session's row.
 */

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
 * Why a sign-in does not meet the policy: the reason its `step_up.required`
 * event carries. `realm_mfa_required` is a registration's or a reset's alone.
 */
export type UnmetClientPolicy =
  | 'client_method_not_allowed'
  | 'client_mfa_required'
  | 'realm_mfa_required';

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
  const row = await fastify.repositories.sessions.findById(
    session.realmId,
    session.sid
  );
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
 * Of a session, only what the client sets of its own is asked: a change of the
 * realm's policy reaches the next sign-in and leaves live sessions, as before.
 *
 * A user an interaction just registered or reset has proved no method and no
 * factor, and the engine completes both without its MFA rule. So for them the
 * realm's MFA policy is asked here too (ADR-017 Decision 4): where either asks
 * for a second factor they sign in, and the engine asks it there. So does an
 * account that owes a required `setup_mfa` or `setup_passkey` (#700), which
 * only a sign-in asks for.
 *
 * @throws when the client's stored policy or the realm's cannot be read
 */
export async function unmetClientSignInPolicy(
  fastify: Pick<FastifyInstance, 'repositories' | 'signInPolicy'>,
  client: { readonly clientId: string; readonly signInPolicy: unknown },
  subject: ProvedSignIn
): Promise<UnmetClientPolicy | null> {
  const { methods, mfa } = signInPolicyOfClient(client);
  const { sid } = subject;
  if (methods !== null && sid !== undefined) {
    const proved = await provedMethods(fastify, { ...subject, sid });
    if (!proved.some((method) => methods.includes(method)))
      return 'client_method_not_allowed';
  }
  if (
    mfa !== null &&
    subject.amr?.includes('mfa') !== true &&
    (await asksSecondFactor(fastify, mfa, subject))
  ) {
    return 'client_mfa_required';
  }
  if (sid === undefined) {
    const { realmId } = subject;
    const scope = { realmId, clientId: client.clientId };
    const policy = await signInPolicyReaderOf(fastify).ofScope(scope);
    if (await asksSecondFactor(fastify, policy.mfa, subject))
      return 'realm_mfa_required';
    const owed = await fastify.repositories.userRequiredActions.listForUser(
      realmId,
      subject.userId
    );
    if (
      owed.some(
        ({ action }) => action === 'setup_mfa' || action === 'setup_passkey'
      )
    ) {
      return 'realm_mfa_required';
    }
  }
  return null;
}
